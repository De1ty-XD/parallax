#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""有状态 API Producer -> Consumer 资源依赖图与受控测试自建对象账本。

- 自动归并资源族、推导输入输出槽位并按 graphlib.TopologicalSorter 计算依赖层级；
- 显式区分测试自建对象（created_by_test=True）与目标存量对象，剥离凭据值并输出清理台账；
- 安全红线：仅允许已认证测试账号对非破坏性创建类 POST 接口每资源族最多自建 2 条记录；
  严禁 DELETE/PUT/PATCH 及敏感动作接口作为 Producer；支持 --strict-readonly / FX_STATEFUL_CREATE=0。
"""
from __future__ import annotations

import copy
import graphlib
import json
import os
import re
import urllib.parse

try:
    from . import contracts, state
except ImportError:
    import contracts, state  # type: ignore[no-redef]

MAX_SELF_CREATE_PER_RESOURCE = 2
MAX_LIVE_BINDINGS_PER_RESOURCE = 24
MAX_LIVE_BINDINGS_TOTAL = 256

_API_PREFIX_SEGS = frozenset({"api", "rest", "public", "private", "internal", "service", "services", "svc"})
_VERSION_SEG_RE = re.compile(r"\Av\d+(?:\.\d+)*\Z", re.I)
_CREATE_SUFFIX_SEGS = frozenset({"create", "new", "add", "submit", "register_item"})
_UNSAFE_PRODUCER_SEG_RE = re.compile(
    r"(?:delete|remove|destroy|drop|purge|wipe|erase|truncate|reset|logout|signout|sign[-_]?out|"
    r"revoke|disable|deactivate|suspend|ban|lock|unlock|password|passwd|pwd|2fa|mfa|totp|otp|"
    r"login|signin|sign[-_]?in|auth|token|refresh|oauth|callback|admin|role|roles|permission|"
    r"permissions|grant|escalate|promote|transfer|pay|payment|checkout|charge|refund|approve|"
    r"reject|confirm|cancel|close|archive|verify|search|query|graphql|filter|export|download|"
    r"import|upload|webhook|invite|email|mail|notify|send)",
    re.I,
)
_UNSAFE_PRODUCER_SUB_RE = re.compile(
    r"(?:delete|remove|destroy|reset|disable|revoke|logout|password|passwd|2fa|mfa|transfer|checkout|pay|charge|wipe|purge)",
    re.I,
)
_ID_FIELD_PRIORITY = ("id", "uuid", "guid", "code", "slug", "key", "ref", "number", "no")
_WRAPPER_KEYS = ("data", "item", "result", "record", "object", "entity", "payload", "created")
_SECRET_BINDING_VAL_RE = re.compile(r"(?:\AeyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|bearer\s+|basic\s+|-----BEGIN\s)", re.I)
_ID_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.-]*)\}|<([A-Za-z_][A-Za-z0-9_.-]*)>|:([A-Za-z_][A-Za-z0-9_-]*)")
_FORBIDDEN_ID_VALUES = frozenset({"", "null", "none", "true", "false", "undefined", "nan", "inf", "anonymous", "guest", "admin", "root"})
_PATH_ID_QUERY_KEYS = frozenset({"id", "uid", "uuid", "item_id", "object_id", "record_id", "ref", "code", "slug"})

def stateful_create_enabled(meta_cfg: dict | None = None) -> bool:
    """判定当前是否允许低权账号非破坏性自建测试对象（fail-closed 支持 --strict-readonly）。"""
    if os.environ.get("FX_STATEFUL_CREATE", "1").strip() == "0":
        return False
    return not (isinstance(meta_cfg, dict) and meta_cfg.get("strict_readonly") is True)

def _singular_token(token: str) -> str:
    s = re.sub(r"[^a-z0-9_]", "", str(token or "").strip().lower()).strip("_")
    if s.endswith("ies") and len(s) > 4:
        return s[:-3] + "y"
    if s.endswith("ses") and len(s) > 4:
        return s[:-2]
    return s[:-1] if (s.endswith("s") and not s.endswith("ss") and len(s) > 3) else s

def _ep_url(ep: dict | str | None, *extra_keys: str) -> str:
    if isinstance(ep, dict):
        return next((str(v).strip() for k in ("url", "endpoint", *extra_keys) if (v := ep.get(k))), "")
    return str(ep or "").strip()

def _norm_path_segments(path_or_url: str) -> list[str]:
    return contracts._nonzero_segs(contracts.url_path(str(path_or_url or "")))

def _is_placeholder_seg(seg: str) -> bool:
    return bool(_ID_PLACEHOLDER_RE.fullmatch(seg))

def _is_param_or_id_seg(seg: str) -> bool:
    return _is_placeholder_seg(seg) or bool(contracts.ID_SEG_RE.fullmatch(seg))

def _resource_family_from_path(path_or_url: str) -> str:
    """从路径提取规范化资源族名，如 /api/v1/orders/{id} -> 'orders'。"""
    cleaned: list[str] = []
    for seg in _norm_path_segments(path_or_url):
        low = seg.lower()
        if _VERSION_SEG_RE.fullmatch(low) or low in _API_PREFIX_SEGS or _is_param_or_id_seg(seg):
            continue
        if not (low in _CREATE_SUFFIX_SEGS and cleaned) and not contracts.STATIC_EXT_RE.search(seg):
            cleaned.append(low)
    return cleaned[-1] if cleaned else ""

def _template_path(path_or_url: str) -> str:
    segs = _norm_path_segments(path_or_url)
    return ("/" + "/".join("{id}" if _is_param_or_id_seg(s) else s for s in segs)) if segs else "/"

def _norm_endpoint_origin(url: str) -> str:
    return contracts.url_origin(str(url or "")) or ""

def is_safe_self_create_producer(ep: dict | str, *, method: str | None = None) -> bool:
    """严格判定端点是否允许作为低权账号非破坏性自建 Producer。"""
    url = _ep_url(ep, "template")
    meth = str(method or (ep.get("method") if isinstance(ep, dict) else None) or "GET").upper()
    if meth != "POST" or not (segs := _norm_path_segments(url)):
        return False
    if any(not _is_param_or_id_seg(s) and (_UNSAFE_PRODUCER_SEG_RE.fullmatch(s) or _UNSAFE_PRODUCER_SUB_RE.search(s)) for s in segs):
        return False
    return not _is_param_or_id_seg(segs[-1]) and not contracts.STATIC_EXT_RE.search(segs[-1]) and bool(_resource_family_from_path(url))

def _is_valid_object_id(value) -> bool:
    if isinstance(value, (bool, float)) or value is None:
        return False
    s = str(value).strip()
    if not s or len(s) > 96 or s.lower() in _FORBIDDEN_ID_VALUES or _SECRET_BINDING_VAL_RE.search(s) or _is_placeholder_seg(s):
        return False
    return not any(ch in s for ch in ("/", "\\", " ", "\n", "\r", "?", "#"))

def _candidate_id_pointers_for_resource(resource: str) -> list[str]:
    sing = _singular_token(resource)
    keys = list(dict.fromkeys(["id", *([f"{sing}{s}" for s in ("_id", "Id", "ID", "_uuid", "_code", "_slug")] if sing else []), *_ID_FIELD_PRIORITY]))
    return ([f"/{k}" for k in keys] + [f"/{wk}/{k}" for wk in _WRAPPER_KEYS for k in keys[:5]])[:24]

def extract_object_id_from_response(body, headers=None, *, resource: str = "") -> tuple[str, str]:
    """从创建/查询响应 JSON 或 Location 头安全提取新对象 ID，返回 (object_id, source_pointer)。"""
    doc = body if isinstance(body, (dict, list)) else None
    if doc is None and isinstance(body, str) and (s := body.strip()).startswith(("{", "[")):
        try:
            doc = json.loads(s)
        except (ValueError, TypeError):
            doc = None

    sing = _singular_token(resource)
    sing_keys = frozenset({f"{sing}_id", f"{sing}id", f"{sing}_uuid", f"{sing}_code", f"{sing}_slug"}) if sing else frozenset()

    def _pick(obj: dict, prefix: str = "") -> tuple[str, str]:
        if sing_keys:
            for rk, rv in obj.items():
                if isinstance(rk, str) and rk.lower() in sing_keys and _is_valid_object_id(rv):
                    return str(rv).strip(), f"{prefix}/{rk}"
        for pk in _ID_FIELD_PRIORITY:
            for rk, rv in obj.items():
                if isinstance(rk, str) and rk.lower() == pk and _is_valid_object_id(rv):
                    return str(rv).strip(), f"{prefix}/{rk}"
        for wk in _WRAPPER_KEYS:
            for rk, rv in obj.items():
                if isinstance(rk, str) and rk.lower() == wk and isinstance(rv, dict) and (hit := _pick(rv, f"{prefix}/{rk}"))[0]:
                    return hit
        return "", ""

    if isinstance(doc, dict) and (hit := _pick(doc))[0]:
        return hit
    if isinstance(headers, dict):
        loc = next((hv.strip() for hk, hv in headers.items() if isinstance(hk, str) and hk.lower() == "location" and isinstance(hv, str)), "")
        if loc and (segs := _norm_path_segments(loc)) and _is_valid_object_id(last := segs[-1]) and contracts.ID_SEG_RE.fullmatch(last):
            return last, "header:Location"
    return "", ""

def _consumer_param_slot(url: str, ep: dict | None = None) -> str:
    for seg in _norm_path_segments(url):
        if m := _ID_PLACEHOLDER_RE.fullmatch(seg):
            return f"path:{m.group(1) or m.group(2) or m.group(3) or 'id'}"
    if (sp := contracts._safe_urlsplit(url)) is not None and sp.query:
        for k in contracts.extract_named_query_keys(sp.query):
            if (kl := k.lower()) in _PATH_ID_QUERY_KEYS or kl.endswith("_id") or kl.endswith("id"):
                return f"query:{k}"
    if isinstance(ep, dict) and isinstance(rc := ep.get("request_contract"), dict):
        for k in (rc.get("query_params") or ()):
            if isinstance(k, str) and ((kl := k.lower()) in _PATH_ID_QUERY_KEYS or kl.endswith("_id")):
                return f"query:{k}"
    return ""

def _empty_graph() -> dict:
    return {"schema": 1, "resources": {}, "live_bindings": [], "edges": [], "layers": []}

def _mk_binding(res: str, oid: str, owner: str = "", *, created_by_test: bool = False, source_ref: str = "", endpoint: str = "") -> dict:
    return {
        "resource": res, "object_id": oid, "owner_identity": owner,
        "created_by_test": bool(created_by_test), "source_ref": str(source_ref or "")[:160], "endpoint": str(endpoint or "")[:240],
    }

def _dedupe_live_bindings(bindings: list[dict]) -> list[dict]:
    out, seen, per_res = [], set(), {}
    for item in bindings or ():
        if not isinstance(item, dict):
            continue
        res, oid, owner = str(item.get("resource") or "").strip().lower(), str(item.get("object_id") or "").strip(), str(item.get("owner_identity") or "").strip()
        if not res or not _is_valid_object_id(oid) or (key := (res, oid, owner)) in seen:
            continue
        if per_res.get(res, 0) >= MAX_LIVE_BINDINGS_PER_RESOURCE or len(out) >= MAX_LIVE_BINDINGS_TOTAL:
            continue
        seen.add(key)
        per_res[res] = per_res.get(res, 0) + 1
        out.append(_mk_binding(res, oid, owner, created_by_test=(item.get("created_by_test") is True), source_ref=item.get("source_ref"), endpoint=item.get("endpoint")))
    return out

def compute_resource_layers(resources: dict) -> tuple[list[dict], list[list[str]]]:
    """根据资源族之间的 Producer -> Consumer 引用关系计算拓扑边与分层。"""
    edges: list[dict] = []
    deps: dict[str, set[str]] = {}
    seen_edges: set[tuple[str, str, str]] = set()
    for res_name, info in sorted((resources or {}).items()):
        if not isinstance(info, dict):
            continue
        for prod in (info.get("producers") or ()):
            if not isinstance(prod, dict):
                continue
            p_key = f"{prod.get('method', 'POST')} {prod.get('template', '/')}"
            deps.setdefault(p_key, set())
            for cons in (info.get("consumers") or ()):
                if not isinstance(cons, dict):
                    continue
                c_key = f"{cons.get('method', 'GET')} {cons.get('template', '/')}"
                if c_key == p_key:
                    continue
                if (ek := (p_key, c_key, res_name)) not in seen_edges:
                    seen_edges.add(ek)
                    edges.append({"producer": p_key, "consumer": c_key, "resource": res_name, "param_slot": str(cons.get("param_slot") or "path:id")})
                deps.setdefault(c_key, set()).add(p_key)
    if not deps:
        return edges, []
    sorter = graphlib.TopologicalSorter(deps)
    layers: list[list[str]] = []
    try:
        sorter.prepare()
        while sorter.is_active():
            if ready := sorted(sorter.get_ready()):
                layers.append(ready)
            sorter.done(*ready)
    except graphlib.CycleError:
        layers = [sorted(deps.keys())]
    return edges, layers

def build_resource_graph(endpoints, *, l0_ids=None, blackboard=None, existing_graph=None) -> dict:
    """从 L0/OpenAPI/动态抓包端点列表与已观测 ID 构建确定性资源依赖图。"""
    prev = existing_graph if isinstance(existing_graph, dict) else {}
    prev_resources = prev.get("resources") if isinstance(prev.get("resources"), dict) else {}
    prev_bindings = list(prev.get("live_bindings") or []) if isinstance(prev.get("live_bindings"), list) else []
    resources: dict[str, dict] = {}

    def _ensure_res(name: str, origin: str = "") -> dict:
        rn = str(name or "").strip().lower()
        if rn not in resources:
            p_res = prev_resources.get(rn) if isinstance(prev_resources.get(rn), dict) else {}
            resources[rn] = {
                "origin": origin or str(p_res.get("origin") or ""), "producers": [], "consumers": [],
                "quota_max": int(p_res.get("quota_max") or MAX_SELF_CREATE_PER_RESOURCE),
                "created_count": int(p_res.get("created_count") or 0), "_prod_seen": set(), "_cons_seen": set(),
            }
        elif origin and not resources[rn]["origin"]:
            resources[rn]["origin"] = origin
        return resources[rn]

    for raw_ep in (endpoints or ()):
        if not isinstance(raw_ep, dict) or not (url := _ep_url(raw_ep, "declared_path")) or not (res_name := _resource_family_from_path(url)):
            continue
        method, origin, tpl = str(raw_ep.get("method") or "GET").upper(), _norm_endpoint_origin(url), _template_path(url)
        entry = _ensure_res(res_name, origin)
        if is_safe_self_create_producer(raw_ep, method=method):
            if (pkey := (method, tpl)) not in entry["_prod_seen"]:
                entry["_prod_seen"].add(pkey)
                rc = raw_ep.get("request_contract") if isinstance(raw_ep.get("request_contract"), dict) else {}
                entry["producers"].append({
                    "method": method, "template": tpl, "url": url.split("#", 1)[0], "origin": origin,
                    "id_pointers": _candidate_id_pointers_for_resource(res_name),
                    "request_contract": copy.deepcopy(rc) if rc else {}, "safe_self_create": True,
                })
        elif "{id}" in tpl or _consumer_param_slot(url, raw_ep):
            eff_slot = _consumer_param_slot(url, raw_ep) or "path:id"
            if (ckey := (method, tpl, eff_slot)) not in entry["_cons_seen"]:
                entry["_cons_seen"].add(ckey)
                entry["consumers"].append({"method": method, "template": tpl, "url": url.split("#", 1)[0], "origin": origin, "param_slot": eff_slot})

    if isinstance(l0_ids, dict):
        for bucket_key, items in l0_ids.items():
            if not isinstance(bucket_key, str) or not isinstance(items, list):
                continue
            res_guess = _singular_token(bucket_key)
            if not (matched_rn := next((rn for rn in resources if _singular_token(rn) == res_guess or rn == bucket_key.strip().lower()), "")):
                continue
            for it in items[:8]:
                if isinstance(it, dict) and _is_valid_object_id(val := it.get("value")):
                    prev_bindings.append(_mk_binding(
                        matched_rn, str(val).strip(), str(it.get("owner") or it.get("owner_identity") or "").strip(),
                        source_ref=str(it.get("source_ref") or it.get("ref") or ""), endpoint=str(it.get("endpoint") or ""),
                    ))

    if isinstance(blackboard, dict):
        for rn, info in resources.items():
            if isinstance(info, dict):
                for b_key in (f"{rn}_ids", f"{_singular_token(rn)}_ids"):
                    if isinstance(vals := blackboard.get(b_key), list):
                        prev_bindings.extend(_mk_binding(rn, str(v).strip(), source_ref="site_blackboard.json") for v in vals[:6] if _is_valid_object_id(v))

    clean_resources = {
        rn: {k: info[k] for k in ("origin", "producers", "consumers", "quota_max", "created_count")}
        for rn, info in resources.items() if info["producers"] or info["consumers"]
    }
    edges, layers = compute_resource_layers(clean_resources)
    return {"schema": 1, "resources": clean_resources, "live_bindings": _dedupe_live_bindings(prev_bindings), "edges": edges, "layers": layers}

def save_resource_graph(rundir: str, graph: dict) -> dict:
    """以 0o600 原子落盘 resource_graph.json。"""
    safe = graph if isinstance(graph, dict) else _empty_graph()
    state.write(rundir, "resource_graph", safe)
    return safe

def load_resource_graph(rundir: str) -> dict:
    """容错加载 resource_graph.json。"""
    g = state.read(rundir, "resource_graph")
    if not isinstance(g, dict):
        return _empty_graph()
    g["resources"] = g["resources"] if isinstance(g.get("resources"), dict) else {}
    for lk in ("live_bindings", "edges", "layers"):
        g[lk] = g[lk] if isinstance(g.get(lk), list) else []
    return g

def register_live_binding(
    rundir: str, *, resource: str, object_id, owner_identity: str = "",
    created_by_test: bool = False, source_ref: str = "", endpoint: str = "",
) -> dict | None:
    """线程/进程安全地向 resource_graph.json 登记真实对象绑定与自建配额计数。"""
    rn = str(resource or "").strip().lower()
    if not rundir or not rn or not _is_valid_object_id(object_id):
        return None
    oid, owner, rec_out = str(object_id).strip(), str(owner_identity or "").strip(), {}

    def _mutate(cur):
        g = dict(cur) if isinstance(cur, dict) else _empty_graph()
        res_map = dict(g.get("resources")) if isinstance(g.get("resources"), dict) else {}
        r_info = dict(res_map.get(rn)) if isinstance(res_map.get(rn), dict) else {
            "origin": _norm_endpoint_origin(endpoint), "producers": [], "consumers": [],
            "quota_max": MAX_SELF_CREATE_PER_RESOURCE, "created_count": 0,
        }
        bindings = list(g.get("live_bindings") or []) if isinstance(g.get("live_bindings"), list) else []
        existing = next((
            b for b in bindings if isinstance(b, dict) and str(b.get("resource") or "").lower() == rn
            and str(b.get("object_id") or "") == oid and str(b.get("owner_identity") or "") == owner
        ), None)
        if existing is None:
            item = _mk_binding(rn, oid, owner, created_by_test=created_by_test, source_ref=source_ref, endpoint=endpoint)
            bindings.append(item)
            if created_by_test:
                r_info["created_count"] = int(r_info.get("created_count") or 0) + 1
            rec_out.update(item)
        else:
            rec_out.update(existing)
        res_map[rn] = r_info
        g["resources"], g["live_bindings"] = res_map, _dedupe_live_bindings(bindings)
        return g

    state.update(rundir, "resource_graph", _mutate, default=_empty_graph())
    return rec_out or None

def resolve_consumer_binding(
    graph: dict | None, consumer_url_or_ep, *, preferred_owner: str | None = None, exclude_owner: str | None = None,
) -> dict | None:
    """为 Consumer 端点解析最匹配的真实对象绑定。"""
    if not isinstance(graph, dict) or not (rn := _resource_family_from_path(_ep_url(consumer_url_or_ep))):
        return None
    bindings = [
        b for b in (graph.get("live_bindings") or ())
        if isinstance(b, dict) and str(b.get("resource") or "").lower() == rn and _is_valid_object_id(b.get("object_id"))
    ]
    if not bindings:
        return None
    if preferred_owner and (hit := next((b for b in bindings if b.get("owner_identity") == preferred_owner), None)):
        return hit
    if exclude_owner and (hit := next((b for b in bindings if b.get("owner_identity") and b.get("owner_identity") != exclude_owner), None)):
        return hit
    bindings.sort(key=lambda x: (0 if x.get("owner_identity") else 1, 0 if x.get("created_by_test") else 1))
    return bindings[0]

def bind_url_placeholder(url: str, object_id: str) -> str:
    """将 URL 路径中的第一个占位符（{id}/<id>/:id）替换为安全对象 ID。"""
    if not _is_valid_object_id(object_id) or (sp := contracts._safe_urlsplit(url)) is None:
        return str(url or "")
    safe_id = urllib.parse.quote(str(object_id).strip(), safe="-_.")
    new_path = _ID_PLACEHOLDER_RE.sub(safe_id, sp.path, count=1)
    if new_path == sp.path and sp.query:
        replaced, new_pairs = False, []
        for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True):
            if not replaced and _ID_PLACEHOLDER_RE.fullmatch(v or ""):
                new_pairs.append((k, str(object_id).strip()))
                replaced = True
            else:
                new_pairs.append((k, v))
        return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, urllib.parse.urlencode(new_pairs), sp.fragment))
    return urllib.parse.urlunsplit((sp.scheme, sp.netloc, new_path, sp.query, sp.fragment))

def get_producer_for_resource(graph: dict | None, resource: str) -> dict | None:
    """返回资源族下配额未耗尽且安全的自建 Producer 定义。"""
    if not isinstance(graph, dict) or not isinstance(res_info := (graph.get("resources") or {}).get(str(resource or "").strip().lower()), dict):
        return None
    if int(res_info.get("created_count") or 0) >= int(res_info.get("quota_max") or MAX_SELF_CREATE_PER_RESOURCE):
        return None
    return next((
        prod for prod in (res_info.get("producers") or ())
        if isinstance(prod, dict) and prod.get("safe_self_create") is True and is_safe_self_create_producer(prod)
    ), None)

def _build_safe_create_body(producer: dict, tag: str) -> tuple[dict | None, dict]:
    """根据 Producer 契约构造无害自建 JSON/Form 请求体。"""
    rc = producer.get("request_contract") if isinstance(producer.get("request_contract"), dict) else {}
    if isinstance(skeleton := rc.get("body_skeleton"), dict) and skeleton:
        return copy.deepcopy(skeleton), {}
    body_params = rc.get("body_params") if isinstance(rc.get("body_params"), list) else []
    defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    payload: dict = {k: v for k, v in defaults.items() if isinstance(k, str) and v is not None}
    for bp in body_params[:8]:
        if not isinstance(bp, str) or bp in payload:
            continue
        bl = bp.lower()
        if any(tok in bl for tok in ("title", "name", "subject", "label", "summary")):
            payload[bp] = f"parallax-probe-{tag}"
        elif any(tok in bl for tok in ("body", "content", "desc", "note", "message", "text")):
            payload[bp] = f"parallax-test-record-{tag}"
        elif "email" in bl:
            payload[bp] = f"probe-{tag}@example.invalid"
        elif any(tok in bl for tok in ("count", "qty", "quantity", "amount")):
            payload[bp] = 1
        elif bl.startswith(("is_", "has_")):
            payload[bp] = False
        else:
            payload[bp] = f"probe-{tag}"
    return (payload or {"title": f"parallax-probe-{tag}", "description": "parallax stateful probe"}), {}

def try_self_create_for_consumer(
    rundir: str, consumer_ep: dict | str, *, request_fn,
    actor: dict | None = None, meta_cfg: dict | None = None, audit_fn=None,
) -> dict | None:
    """在安全配额与非严格只读前提下，为缺少真实 ID 的 Consumer 触发 1 次低权 Producer 创建并登记绑定。"""
    if not rundir or not callable(request_fn) or not stateful_create_enabled(meta_cfg):
        return None
    if not isinstance(actor, dict) or not (actor_id := str(actor.get("identity_id") or "")):
        return None
    url = _ep_url(consumer_ep)
    if not (rn := _resource_family_from_path(url)):
        return None
    graph = load_resource_graph(rundir)
    if (existing := resolve_consumer_binding(graph, url, preferred_owner=actor_id)) and existing.get("owner_identity") == actor_id:
        return existing

    producer = get_producer_for_resource(graph, rn)
    prod_url = str((producer or {}).get("url") or "")
    if not producer or not prod_url:
        return None
    cons_orig, prod_orig = _norm_endpoint_origin(url), _norm_endpoint_origin(prod_url)
    if cons_orig and prod_orig and cons_orig != prod_orig:
        return None

    tag = re.sub(r"[^a-z0-9]", "", actor_id.lower())[:8] or "test"
    payload, _ = _build_safe_create_body(producer, tag)
    rc = producer.get("request_contract") if isinstance(producer.get("request_contract"), dict) else {}
    body_key = "data" if "application/x-www-form-urlencoded" in str(rc.get("content_type") or "").lower() else "json"
    try:
        resp = request_fn("POST", prod_url, timeout=10, verify=False, **{body_key: payload})
    except Exception:                                             # noqa: BLE001
        return None
    if not isinstance(st := getattr(resp, "status_code", None), int) or st not in (200, 201, 202):
        return None
    body_text = getattr(resp, "text", "") or ""
    oid, src_ptr = extract_object_id_from_response(body_text, dict(getattr(resp, "headers", None) or {}), resource=rn)
    if not oid:
        return None
    sref = ""
    if callable(audit_fn):
        try:
            ref_res = audit_fn(
                rundir, method="POST", url=prod_url, status=st, body=body_text[:1200],
                identity=actor_id, source="stateful_self_create",
                redact_body=True, extra={"resource": rn, "object_id": oid, "pointer": src_ptr},
            )
            if isinstance(ref_res, tuple) and ref_res:
                sref = str(ref_res[0] or "")
        except Exception:                                         # noqa: BLE001
            sref = ""
    return register_live_binding(rundir, resource=rn, object_id=oid, owner_identity=actor_id, created_by_test=True, source_ref=sref, endpoint=prod_url)

def format_test_objects_appendix(rundir: str) -> str:
    """生成 L5 报告末尾脱敏的测试自建对象台账 Markdown（供测试后清理核对，零凭据）。"""
    created = [b for b in (load_resource_graph(rundir).get("live_bindings") or ()) if isinstance(b, dict) and b.get("created_by_test") is True]
    if not created:
        return ""
    rows = [
        f"| `{b.get('resource', '')}` | `{b.get('object_id', '')}` | `{b.get('owner_identity', '') or '—'}` | `{b.get('endpoint', '') or '—'}` | `{b.get('source_ref', '') or '—'}` |"
        for b in created
    ]
    return "\n".join(["## 【测试自建对象台账（供清理核对）】", "", "| 资源族 | 对象 ID | 属主测试身份 | 创建端点 | 证据引用 |", "|---|---|---|---|---|", *rows, ""])
