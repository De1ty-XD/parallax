#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""有状态 API Producer -> Consumer 资源依赖图与受控测试自建对象账本。

设计要点：
- 借鉴 Schemathesis (dependencies/{inputs,outputs,layers}.py) 自动归并资源族、推导输入输出槽位并按
  graphlib.TopologicalSorter 计算依赖层级；
- 借鉴 Strix (test_objects) 显式区分测试自建对象（created_by_test=True）与目标存量对象，严格
  剥离凭据值，并在报告附录提供清理台账；
- 严守安全红线：默认仅允许已认证测试账号对非破坏性创建类 POST 接口每资源族最多自建 2 条记录；
  严禁 DELETE / PUT / PATCH 及敏感状态变更接口作为自建 Producer；支持 --strict-readonly /
  FX_STATEFUL_CREATE=0 一键纯只读。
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
    import contracts
    import state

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

_ID_FIELD_PRIORITY = (
    "id", "uuid", "guid", "code", "slug", "key", "ref", "number", "no",
)
_WRAPPER_KEYS = ("data", "item", "result", "record", "object", "entity", "payload", "created")
_SECRET_BINDING_VAL_RE = re.compile(
    r"(?:\AeyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|bearer\s+|basic\s+|-----BEGIN\s)",
    re.I,
)
_ID_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.-]*)\}|<([A-Za-z_][A-Za-z0-9_.-]*)>|:([A-Za-z_][A-Za-z0-9_-]*)")
_FORBIDDEN_ID_VALUES = frozenset({
    "", "null", "none", "true", "false", "undefined", "nan", "inf", "anonymous", "guest", "admin", "root",
})
_PATH_ID_QUERY_KEYS = frozenset({"id", "uid", "uuid", "item_id", "object_id", "record_id", "ref", "code", "slug"})


def stateful_create_enabled(meta_cfg: dict | None = None) -> bool:
    """判定当前是否允许低权账号非破坏性自建测试对象（fail-closed 支持 --strict-readonly）。"""
    if os.environ.get("FX_STATEFUL_CREATE", "1").strip() == "0":
        return False
    if isinstance(meta_cfg, dict) and meta_cfg.get("strict_readonly") is True:
        return False
    return True


def _singular_token(token: str) -> str:
    s = re.sub(r"[^a-z0-9_]", "", str(token or "").strip().lower()).strip("_")
    if not s:
        return ""
    if s.endswith("ies") and len(s) > 4:
        return s[:-3] + "y"
    if s.endswith("ses") and len(s) > 4:
        return s[:-2]
    if s.endswith("s") and not s.endswith("ss") and len(s) > 3:
        return s[:-1]
    return s


def _norm_path_segments(path_or_url: str) -> list[str]:
    p = contracts.url_path(str(path_or_url or ""))
    return [seg for seg in p.split("/") if seg]


def _is_placeholder_seg(seg: str) -> bool:
    return bool(_ID_PLACEHOLDER_RE.fullmatch(seg))


def _is_param_or_id_seg(seg: str) -> bool:
    return _is_placeholder_seg(seg) or bool(contracts.ID_SEG_RE.fullmatch(seg))


def _resource_family_from_path(path_or_url: str) -> str:
    """从路径提取规范化资源族名，如 /api/v1/orders/{id} -> 'orders'，/api/v1/projects/{id}/notes -> 'notes'。"""
    segs = _norm_path_segments(path_or_url)
    cleaned = []
    for seg in segs:
        low = seg.lower()
        if _VERSION_SEG_RE.fullmatch(low) or low in _API_PREFIX_SEGS:
            continue
        if _is_param_or_id_seg(seg):
            continue
        if low in _CREATE_SUFFIX_SEGS and cleaned:
            continue
        if not contracts.STATIC_EXT_RE.search(seg):
            cleaned.append(low)
    if not cleaned:
        return ""
    # 取最末端语义集合名词作为资源族
    return cleaned[-1]


def _template_path(path_or_url: str) -> str:
    segs = _norm_path_segments(path_or_url)
    if not segs:
        return "/"
    out = []
    for seg in segs:
        if _is_placeholder_seg(seg) or contracts.ID_SEG_RE.fullmatch(seg):
            out.append("{id}")
        else:
            out.append(seg)
    return "/" + "/".join(out)


def _norm_endpoint_origin(url: str) -> str:
    orig = contracts.url_origin(str(url or ""))
    return orig or ""


def is_safe_self_create_producer(ep: dict | str, *, method: str | None = None) -> bool:
    """严格判定端点是否允许作为低权账号非破坏性自建 Producer。"""
    if isinstance(ep, dict):
        url = str(ep.get("url") or ep.get("endpoint") or ep.get("template") or "")
        meth = str(method or ep.get("method") or "GET").upper()
    else:
        url = str(ep or "")
        meth = str(method or "GET").upper()
    if meth != "POST":
        return False
    segs = _norm_path_segments(url)
    if not segs:
        return False
    # 拒绝包含任何危险/鉴权/破坏/导出/搜索动作段
    for seg in segs:
        if _is_param_or_id_seg(seg):
            continue
        if _UNSAFE_PRODUCER_SEG_RE.fullmatch(seg):
            return False
        if re.search(r"(?:delete|remove|destroy|reset|disable|revoke|logout|password|passwd|2fa|mfa|transfer|checkout|pay|charge|wipe|purge)", seg, re.I):
            return False
    # 集合创建端点应以资源名词或 /create /new /add 结尾，且不以 ID 占位符结尾
    last = segs[-1]
    if _is_param_or_id_seg(last):
        return False
    if contracts.STATIC_EXT_RE.search(last):
        return False
    return bool(_resource_family_from_path(url))


def _is_valid_object_id(value) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, float):
        return False
    s = str(value).strip()
    if not s or len(s) > 96:
        return False
    if s.lower() in _FORBIDDEN_ID_VALUES:
        return False
    if _SECRET_BINDING_VAL_RE.search(s):
        return False
    if _is_placeholder_seg(s):
        return False
    if any(ch in s for ch in ("/", "\\", " ", "\n", "\r", "?", "#")):
        return False
    return True


def _candidate_id_pointers_for_resource(resource: str) -> list[str]:
    sing = _singular_token(resource)
    keys = ["id"]
    if sing:
        for suf in ("_id", "Id", "ID", "_uuid", "_code", "_slug"):
            cand = sing + suf
            if cand not in keys:
                keys.append(cand)
    for k in _ID_FIELD_PRIORITY:
        if k not in keys:
            keys.append(k)
    ptrs = []
    for k in keys:
        ptrs.append("/" + k)
    for wk in _WRAPPER_KEYS:
        for k in keys[:5]:
            ptrs.append(f"/{wk}/{k}")
    return ptrs[:24]


def extract_object_id_from_response(body, headers=None, *, resource: str = "") -> tuple[str, str]:
    """从创建/查询响应 JSON 或 Location 头安全提取新对象 ID，返回 (object_id, source_pointer)。"""
    # 1. 优先从 JSON 响应提取（严格校验 dict/list 类型）
    doc = None
    if isinstance(body, (dict, list)):
        doc = body
    elif isinstance(body, str):
        s = body.strip()
        if s.startswith(("{", "[")):
            try:
                doc = json.loads(s)
            except (ValueError, TypeError):
                doc = None

    sing = _singular_token(resource)
    target_keys = set(_ID_FIELD_PRIORITY)
    if sing:
        target_keys.update({
            f"{sing}_id", f"{sing}id", f"{sing}_uuid", f"{sing}_code", f"{sing}_slug",
        })

    def _pick_from_dict(obj: dict, prefix: str = "") -> tuple[str, str]:
        # 第一优先：resource 专属主键（如 ticket_id）
        if sing:
            for rk, rv in obj.items():
                if not isinstance(rk, str):
                    continue
                rk_low = rk.lower()
                if rk_low in (f"{sing}_id", f"{sing}id", f"{sing}_uuid", f"{sing}_code", f"{sing}_slug"):
                    if _is_valid_object_id(rv):
                        return str(rv).strip(), f"{prefix}/{rk}"
        # 第二优先：通用主键 id / uuid / code / slug
        for pk in _ID_FIELD_PRIORITY:
            for rk, rv in obj.items():
                if isinstance(rk, str) and rk.lower() == pk and _is_valid_object_id(rv):
                    return str(rv).strip(), f"{prefix}/{rk}"
        # 第三优先：单层包裹容器（data/item/result/record）
        for wk in _WRAPPER_KEYS:
            for rk, rv in obj.items():
                if isinstance(rk, str) and rk.lower() == wk and isinstance(rv, dict):
                    oid, ptr = _pick_from_dict(rv, f"{prefix}/{rk}")
                    if oid:
                        return oid, ptr
        return "", ""

    if isinstance(doc, dict):
        oid, ptr = _pick_from_dict(doc)
        if oid:
            return oid, ptr

    # 2. 回退从 Location 响应头末尾段提取（如 Location: /api/tickets/TCK-8841）
    if isinstance(headers, dict):
        loc = ""
        for hk, hv in headers.items():
            if isinstance(hk, str) and hk.lower() == "location" and isinstance(hv, str):
                loc = hv.strip()
                break
        if loc:
            segs = _norm_path_segments(loc)
            if segs:
                last = segs[-1]
                if _is_valid_object_id(last) and contracts.ID_SEG_RE.fullmatch(last):
                    return last, "header:Location"
    return "", ""


def _consumer_param_slot(url: str, ep: dict | None = None) -> str:
    segs = _norm_path_segments(url)
    for seg in segs:
        m = _ID_PLACEHOLDER_RE.fullmatch(seg)
        if m:
            pname = m.group(1) or m.group(2) or m.group(3) or "id"
            return f"path:{pname}"
    sp = urllib.parse.urlsplit(str(url or ""))
    if sp.query:
        for k in contracts.extract_named_query_keys(sp.query):
            kl = k.lower()
            if kl in _PATH_ID_QUERY_KEYS or kl.endswith("_id") or kl.endswith("id"):
                return f"query:{k}"
    if isinstance(ep, dict):
        rc = ep.get("request_contract") if isinstance(ep.get("request_contract"), dict) else {}
        for k in (rc.get("query_params") or ()):
            if isinstance(k, str):
                kl = k.lower()
                if kl in _PATH_ID_QUERY_KEYS or kl.endswith("_id"):
                    return f"query:{k}"
    return ""


def _empty_graph() -> dict:
    return {
        "schema": 1,
        "resources": {},
        "live_bindings": [],
        "edges": [],
        "layers": [],
    }


def _dedupe_live_bindings(bindings: list[dict]) -> list[dict]:
    out = []
    seen = set()
    per_res: dict[str, int] = {}
    for item in bindings or ():
        if not isinstance(item, dict):
            continue
        res = str(item.get("resource") or "").strip().lower()
        oid = str(item.get("object_id") or "").strip()
        owner = str(item.get("owner_identity") or "").strip()
        if not res or not _is_valid_object_id(oid):
            continue
        key = (res, oid, owner)
        if key in seen:
            continue
        if per_res.get(res, 0) >= MAX_LIVE_BINDINGS_PER_RESOURCE or len(out) >= MAX_LIVE_BINDINGS_TOTAL:
            continue
        seen.add(key)
        per_res[res] = per_res.get(res, 0) + 1
        out.append({
            "resource": res,
            "object_id": oid,
            "owner_identity": owner,
            "created_by_test": bool(item.get("created_by_test") is True),
            "source_ref": str(item.get("source_ref") or "")[:160],
            "endpoint": str(item.get("endpoint") or "")[:240],
        })
    return out


def compute_resource_layers(resources: dict) -> tuple[list[dict], list[list[str]]]:
    """根据资源族之间的 Producer -> Consumer 引用关系计算拓扑边与分层（复用 graphlib）。"""
    edges: list[dict] = []
    deps: dict[str, set[str]] = {}
    seen_edges = set()

    for res_name, info in sorted((resources or {}).items()):
        if not isinstance(info, dict):
            continue
        producers = info.get("producers") or []
        consumers = info.get("consumers") or []
        for prod in producers:
            if not isinstance(prod, dict):
                continue
            p_key = f"{prod.get('method', 'POST')} {prod.get('template', '/')}"
            deps.setdefault(p_key, set())
            for cons in consumers:
                if not isinstance(cons, dict):
                    continue
                c_key = f"{cons.get('method', 'GET')} {cons.get('template', '/')}"
                if c_key == p_key:
                    continue
                ek = (p_key, c_key, res_name)
                if ek not in seen_edges:
                    seen_edges.add(ek)
                    edges.append({
                        "producer": p_key,
                        "consumer": c_key,
                        "resource": res_name,
                        "param_slot": str(cons.get("param_slot") or "path:id"),
                    })
                deps.setdefault(c_key, set()).add(p_key)

    if not deps:
        return edges, []

    sorter = graphlib.TopologicalSorter(deps)
    layers: list[list[str]] = []
    try:
        sorter.prepare()
        while sorter.is_active():
            ready = sorted(sorter.get_ready())
            if ready:
                layers.append(ready)
            sorter.done(*ready)
    except graphlib.CycleError:
        # 环路兜底：保留节点单层输出，确保绝不死锁
        layers = [sorted(deps.keys())]
    return edges, layers


def build_resource_graph(
    endpoints,
    *,
    l0_ids=None,
    blackboard=None,
    existing_graph=None,
) -> dict:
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
                "origin": origin or str(p_res.get("origin") or ""),
                "producers": [],
                "consumers": [],
                "quota_max": int(p_res.get("quota_max") or MAX_SELF_CREATE_PER_RESOURCE),
                "created_count": int(p_res.get("created_count") or 0),
                "_prod_seen": set(),
                "_cons_seen": set(),
            }
        elif origin and not resources[rn]["origin"]:
            resources[rn]["origin"] = origin
        return resources[rn]

    for raw_ep in (endpoints or ()):
        if not isinstance(raw_ep, dict):
            continue
        url = str(raw_ep.get("url") or raw_ep.get("endpoint") or raw_ep.get("declared_path") or "").strip()
        if not url:
            continue
        method = str(raw_ep.get("method") or "GET").upper()
        origin = _norm_endpoint_origin(url)
        res_name = _resource_family_from_path(url)
        if not res_name:
            continue
        tpl = _template_path(url)
        entry = _ensure_res(res_name, origin)

        if is_safe_self_create_producer(raw_ep, method=method):
            pkey = (method, tpl)
            if pkey not in entry["_prod_seen"]:
                entry["_prod_seen"].add(pkey)
                rc = raw_ep.get("request_contract") if isinstance(raw_ep.get("request_contract"), dict) else {}
                entry["producers"].append({
                    "method": method,
                    "template": tpl,
                    "url": url.split("#", 1)[0],
                    "origin": origin,
                    "id_pointers": _candidate_id_pointers_for_resource(res_name),
                    "request_contract": copy.deepcopy(rc) if rc else {},
                    "safe_self_create": True,
                })
        else:
            slot = _consumer_param_slot(url, raw_ep)
            has_id_seg = "{id}" in tpl
            if has_id_seg or slot:
                ckey = (method, tpl, slot or "path:id")
                if ckey not in entry["_cons_seen"]:
                    entry["_cons_seen"].add(ckey)
                    entry["consumers"].append({
                        "method": method,
                        "template": tpl,
                        "url": url.split("#", 1)[0],
                        "origin": origin,
                        "param_slot": slot or "path:id",
                    })

    # 吸收既有 l0_ids（若格式为 dict bucket -> list[obs]）
    if isinstance(l0_ids, dict):
        for bucket_key, items in l0_ids.items():
            if not isinstance(bucket_key, str) or not isinstance(items, list):
                continue
            res_guess = _singular_token(bucket_key)
            # 匹配到已有资源族名
            matched_rn = ""
            for rn in resources:
                if _singular_token(rn) == res_guess or rn == bucket_key.strip().lower():
                    matched_rn = rn
                    break
            if not matched_rn:
                continue
            for it in items[:8]:
                if isinstance(it, dict):
                    val = it.get("value")
                    owner = str(it.get("owner") or it.get("owner_identity") or "").strip()
                    sref = str(it.get("source_ref") or it.get("ref") or "")
                    if _is_valid_object_id(val):
                        prev_bindings.append({
                            "resource": matched_rn,
                            "object_id": str(val).strip(),
                            "owner_identity": owner,
                            "created_by_test": False,
                            "source_ref": sref,
                            "endpoint": str(it.get("endpoint") or ""),
                        })

    # 吸收 blackboard 中的对象主键（仅记录合法 ID，不把未知采集者冒充属主）
    if isinstance(blackboard, dict):
        for rn, info in resources.items():
            if not isinstance(info, dict):
                continue
            for b_key in (f"{rn}_ids", f"{_singular_token(rn)}_ids"):
                vals = blackboard.get(b_key)
                if isinstance(vals, list):
                    for v in vals[:6]:
                        if _is_valid_object_id(v):
                            prev_bindings.append({
                                "resource": rn,
                                "object_id": str(v).strip(),
                                "owner_identity": "",
                                "created_by_test": False,
                                "source_ref": "site_blackboard.json",
                                "endpoint": "",
                            })

    clean_resources = {}
    for rn, info in resources.items():
        if not info["producers"] and not info["consumers"]:
            continue
        clean_resources[rn] = {
            "origin": info["origin"],
            "producers": info["producers"],
            "consumers": info["consumers"],
            "quota_max": info["quota_max"],
            "created_count": info["created_count"],
        }

    # 保留仍有效或有测试自建记录的绑定
    deduped = _dedupe_live_bindings(prev_bindings)
    edges, layers = compute_resource_layers(clean_resources)
    return {
        "schema": 1,
        "resources": clean_resources,
        "live_bindings": deduped,
        "edges": edges,
        "layers": layers,
    }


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
    if not isinstance(g.get("resources"), dict):
        g["resources"] = {}
    if not isinstance(g.get("live_bindings"), list):
        g["live_bindings"] = []
    if not isinstance(g.get("edges"), list):
        g["edges"] = []
    if not isinstance(g.get("layers"), list):
        g["layers"] = []
    return g


def register_live_binding(
    rundir: str,
    *,
    resource: str,
    object_id,
    owner_identity: str = "",
    created_by_test: bool = False,
    source_ref: str = "",
    endpoint: str = "",
) -> dict | None:
    """线程/进程安全地向 resource_graph.json 登记真实对象绑定与自建配额计数。"""
    rn = str(resource or "").strip().lower()
    if not rundir or not rn or not _is_valid_object_id(object_id):
        return None
    oid = str(object_id).strip()
    owner = str(owner_identity or "").strip()
    rec_out: dict = {}

    def _mutate(cur):
        g = dict(cur) if isinstance(cur, dict) else _empty_graph()
        res_map = dict(g.get("resources")) if isinstance(g.get("resources"), dict) else {}
        r_info = dict(res_map.get(rn)) if isinstance(res_map.get(rn), dict) else {
            "origin": _norm_endpoint_origin(endpoint),
            "producers": [],
            "consumers": [],
            "quota_max": MAX_SELF_CREATE_PER_RESOURCE,
            "created_count": 0,
        }
        bindings = list(g.get("live_bindings") or []) if isinstance(g.get("live_bindings"), list) else []
        exists = any(
            isinstance(b, dict)
            and str(b.get("resource") or "").lower() == rn
            and str(b.get("object_id") or "") == oid
            and str(b.get("owner_identity") or "") == owner
            for b in bindings
        )
        if not exists:
            item = {
                "resource": rn,
                "object_id": oid,
                "owner_identity": owner,
                "created_by_test": bool(created_by_test),
                "source_ref": str(source_ref or "")[:160],
                "endpoint": str(endpoint or "")[:240],
            }
            bindings.append(item)
            if created_by_test:
                r_info["created_count"] = int(r_info.get("created_count") or 0) + 1
            rec_out.update(item)
        else:
            for b in bindings:
                if (
                    isinstance(b, dict)
                    and str(b.get("resource") or "").lower() == rn
                    and str(b.get("object_id") or "") == oid
                    and str(b.get("owner_identity") or "") == owner
                ):
                    rec_out.update(b)
                    break
        res_map[rn] = r_info
        g["resources"] = res_map
        g["live_bindings"] = _dedupe_live_bindings(bindings)
        return g

    state.update(rundir, "resource_graph", _mutate, default=_empty_graph())
    return rec_out or None


def resolve_consumer_binding(
    graph: dict | None,
    consumer_url_or_ep,
    *,
    preferred_owner: str | None = None,
    exclude_owner: str | None = None,
) -> dict | None:
    """为 Consumer 端点解析最匹配的真实对象绑定。"""
    if not isinstance(graph, dict):
        return None
    url = (
        str(consumer_url_or_ep.get("endpoint") or consumer_url_or_ep.get("url") or "")
        if isinstance(consumer_url_or_ep, dict)
        else str(consumer_url_or_ep or "")
    )
    rn = _resource_family_from_path(url)
    if not rn:
        return None
    bindings = [
        b for b in (graph.get("live_bindings") or ())
        if isinstance(b, dict) and str(b.get("resource") or "").lower() == rn and _is_valid_object_id(b.get("object_id"))
    ]
    if not bindings:
        return None
    if preferred_owner:
        for b in bindings:
            if b.get("owner_identity") == preferred_owner:
                return b
    if exclude_owner:
        for b in bindings:
            if b.get("owner_identity") and b.get("owner_identity") != exclude_owner:
                return b
    # 优先返回带明确属主（或测试自建）的真实对象
    bindings.sort(key=lambda x: (
        0 if x.get("owner_identity") else 1,
        0 if x.get("created_by_test") else 1,
    ))
    return bindings[0]


def bind_url_placeholder(url: str, object_id: str) -> str:
    """将 URL 路径中的第一个占位符（{id}/<id>/:id）替换为安全对象 ID。"""
    if not _is_valid_object_id(object_id):
        return str(url or "")
    sp = urllib.parse.urlsplit(str(url or ""))
    safe_id = urllib.parse.quote(str(object_id).strip(), safe="-_.")
    new_path = _ID_PLACEHOLDER_RE.sub(safe_id, sp.path, count=1)
    if new_path == sp.path and sp.query:
        pairs = urllib.parse.parse_qsl(sp.query, keep_blank_values=True)
        replaced = False
        new_pairs = []
        for k, v in pairs:
            if not replaced and _ID_PLACEHOLDER_RE.fullmatch(v or ""):
                new_pairs.append((k, str(object_id).strip()))
                replaced = True
            else:
                new_pairs.append((k, v))
        return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, urllib.parse.urlencode(new_pairs), sp.fragment))
    return urllib.parse.urlunsplit((sp.scheme, sp.netloc, new_path, sp.query, sp.fragment))


def get_producer_for_resource(graph: dict | None, resource: str) -> dict | None:
    """返回资源族下配额未耗尽且安全的自建 Producer 定义。"""
    if not isinstance(graph, dict):
        return None
    rn = str(resource or "").strip().lower()
    res_info = (graph.get("resources") or {}).get(rn)
    if not isinstance(res_info, dict):
        return None
    quota_max = int(res_info.get("quota_max") or MAX_SELF_CREATE_PER_RESOURCE)
    created = int(res_info.get("created_count") or 0)
    if created >= quota_max:
        return None
    for prod in (res_info.get("producers") or ()):
        if isinstance(prod, dict) and prod.get("safe_self_create") is True and is_safe_self_create_producer(prod):
            return prod
    return None


def _build_safe_create_body(producer: dict, tag: str) -> tuple[dict | None, dict]:
    """根据 Producer 契约构造无害自建 JSON/Form 请求体。"""
    rc = producer.get("request_contract") if isinstance(producer.get("request_contract"), dict) else {}
    skeleton = rc.get("body_skeleton")
    if isinstance(skeleton, dict) and skeleton:
        return copy.deepcopy(skeleton), {}
    body_params = rc.get("body_params") if isinstance(rc.get("body_params"), list) else []
    defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    payload: dict = {}
    for k, v in defaults.items():
        if isinstance(k, str) and v is not None:
            payload[k] = v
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
        elif bl.startswith("is_") or bl.startswith("has_"):
            payload[bp] = False
        else:
            payload[bp] = f"probe-{tag}"
    if not payload:
        payload = {"title": f"parallax-probe-{tag}", "description": "parallax stateful probe"}
    return payload, {}


def try_self_create_for_consumer(
    rundir: str,
    consumer_ep: dict | str,
    *,
    request_fn,
    actor: dict | None = None,
    meta_cfg: dict | None = None,
    audit_fn=None,
) -> dict | None:
    """在安全配额与非严格只读前提下，为缺少真实 ID 的 Consumer 触发 1 次低权 Producer 创建并登记绑定。"""
    if not rundir or not callable(request_fn):
        return None
    if not stateful_create_enabled(meta_cfg):
        return None
    if not isinstance(actor, dict) or not actor.get("identity_id"):
        return None
    url = (
        str(consumer_ep.get("endpoint") or consumer_ep.get("url") or "")
        if isinstance(consumer_ep, dict)
        else str(consumer_ep or "")
    )
    rn = _resource_family_from_path(url)
    if not rn:
        return None
    graph = load_resource_graph(rundir)
    # 已有属于该身份（或任何已绑属主）的对象时直接复用，不重复创建
    existing = resolve_consumer_binding(graph, url, preferred_owner=str(actor.get("identity_id")))
    if existing and existing.get("owner_identity") == str(actor.get("identity_id")):
        return existing

    producer = get_producer_for_resource(graph, rn)
    if not producer:
        return None
    prod_url = str(producer.get("url") or "")
    if not prod_url:
        return None
    cons_orig = _norm_endpoint_origin(url)
    prod_orig = _norm_endpoint_origin(prod_url)
    if cons_orig and prod_orig and cons_orig != prod_orig:
        return None

    tag = re.sub(r"[^a-z0-9]", "", str(actor.get("identity_id") or "test").lower())[:8] or "test"
    payload, _ = _build_safe_create_body(producer, tag)
    rc = producer.get("request_contract") if isinstance(producer.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").lower()
    send_kw: dict = {"timeout": 10, "verify": False}
    if "application/x-www-form-urlencoded" in ct:
        send_kw["data"] = payload
    else:
        send_kw["json"] = payload

    try:
        resp = request_fn("POST", prod_url, **send_kw)
    except Exception:                                             # noqa: BLE001
        return None
    st = getattr(resp, "status_code", None)
    if not isinstance(st, int) or st not in (200, 201, 202):
        return None
    body_text = getattr(resp, "text", "") or ""
    resp_hdrs = dict(getattr(resp, "headers", None) or {})
    oid, src_ptr = extract_object_id_from_response(body_text, resp_hdrs, resource=rn)
    if not oid:
        return None
    sref = ""
    if callable(audit_fn):
        try:
            ref_res = audit_fn(
                rundir, method="POST", url=prod_url, status=st, body=body_text[:1200],
                identity=str(actor.get("identity_id")), source="stateful_self_create",
                redact_body=True, extra={"resource": rn, "object_id": oid, "pointer": src_ptr},
            )
            if isinstance(ref_res, tuple) and ref_res:
                sref = str(ref_res[0] or "")
        except Exception:                                         # noqa: BLE001
            sref = ""
    return register_live_binding(
        rundir,
        resource=rn,
        object_id=oid,
        owner_identity=str(actor.get("identity_id")),
        created_by_test=True,
        source_ref=sref,
        endpoint=prod_url,
    )


def format_test_objects_appendix(rundir: str) -> str:
    """生成 L5 报告末尾脱敏的测试自建对象台账 Markdown（供测试后清理核对，零凭据）。"""
    graph = load_resource_graph(rundir)
    created = [
        b for b in (graph.get("live_bindings") or ())
        if isinstance(b, dict) and b.get("created_by_test") is True
    ]
    if not created:
        return ""
    lines = [
        "## 【测试自建对象台账（供清理核对）】",
        "",
        "| 资源族 | 对象 ID | 属主测试身份 | 创建端点 | 证据引用 |",
        "|---|---|---|---|---|",
    ]
    for b in created:
        lines.append(
            f"| `{b.get('resource', '')}` | `{b.get('object_id', '')}` "
            f"| `{b.get('owner_identity', '') or '—'}` | `{b.get('endpoint', '') or '—'}` "
            f"| `{b.get('source_ref', '') or '—'}` |"
        )
    lines.append("")
    return "\n".join(lines)
