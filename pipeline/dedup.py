#!/usr/bin/env python3
"""pipeline/dedup.py —— L2 与 L5 协同去重规则。"""
import hashlib
import json
import re
import urllib.parse

import contracts

_URL_RE = re.compile(r"https?://\S+", re.I)
_PATH_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])/[A-Za-z0-9_./{}:?=&%+\-]+")
_COMPAT_L5_ATTACKS = frozenset({"dir_listing", "unauth_access", "config_disclosure"})
_OBJECT_ID_SEG_RE = contracts.ID_SEG_RE
_DISPATCH_QUERY_KEYS = frozenset({
    "r", "route", "action", "act", "op", "do", "cmd", "func", "method", "controller",
    "c", "m", "a", "module", "mod", "option", "plugin", "p", "sub", "component", "view", "task",
})
_OBJECT_SELECTOR_KEYS = frozenset({
    "id", "uid", "uuid", "userid", "docid", "documentid", "objectid", "resourceid", "recordid", "accountid", "ownerid",
})


def _generalize_path_segments(path, *, generalize_numeric_id=False, generalize_object_id=False):
    if not path:
        return path
    if generalize_object_id:
        return "/".join("{id}" if (s and _OBJECT_ID_SEG_RE.match(s)) else s for s in path.split("/"))
    return re.sub(r"/\d+(?=/|$)", "/{id}", path) if generalize_numeric_id else path


def normalize_dedup_endpoint(raw_url, *, generalize_numeric_id=False, generalize_object_id=False):
    """规范化用于去重分桶的端点；保留路径大小写，剥除查询与片段及尾斜杠。"""
    raw = str(raw_url or "").strip()
    if not raw:
        return ""
    parts = urllib.parse.urlsplit(raw)
    gen_kw = dict(generalize_numeric_id=generalize_numeric_id, generalize_object_id=generalize_object_id)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme.lower()}://{parts.netloc}{_generalize_path_segments(parts.path, **gen_kw)}".rstrip("/")
    base = parts.path.rstrip("/") if len(parts.path) > 1 else (parts.path or ("/" if raw.startswith("/") else ""))
    return _generalize_path_segments(base, **gen_kw)


def finding_method(finding, *, default=""):
    f = finding if isinstance(finding, dict) else {}
    req = f.get("request") if isinstance(f.get("request"), dict) else {}
    return str(req.get("method") or f.get("method") or default or "").strip().upper()


def _attack_qualifier(finding, attack):
    if attack == "sqli":
        diff = finding.get("sqli_differential")
        if isinstance(diff, dict) and diff.get("param"):
            return str(diff["param"]).strip().lower()
        req = finding.get("request") if isinstance(finding.get("request"), dict) else {}
        for cand_url in (req.get("url"), finding.get("endpoint"), finding.get("target")):
            if cand_url and (q := urllib.parse.parse_qsl(urllib.parse.urlsplit(str(cand_url)).query, keep_blank_values=True)):
                return str(q[0][0]).strip().lower()
        return ""
    if attack == "state_change":
        diff = finding.get("state_change_differential")
        inv = diff.get("invariant") if isinstance(diff, dict) else None
        if not isinstance(inv, dict):
            raw_inv = finding.get("invariant") or finding.get("invariant_spec")
            inv = raw_inv if isinstance(raw_inv, dict) else {}
        return f"{str(inv.get('kind') or '').strip().lower()}:{str(inv.get('path') or '').strip()}" if inv.get("kind") else ""
    if attack == "xss":
        src = str(finding.get("source") or "").lower()
        kind = str(finding.get("evidence_kind") or "").lower()
        title = str(finding.get("title") or "").lower()
        if "dom" in src or "dom xss" in title or "dom型" in title or "dom 型" in title:
            return "dom"
        if "stored" in src or "存储" in title or kind == "browser_multi_step":
            return "stored"
        if "reflected" in src or "反射" in title:
            return "reflected"
    return ""


def l2_dedup_key(finding):
    """生成 L2 精确折叠键 (origin_path, method, attack, qualifier)。"""
    f = finding if isinstance(finding, dict) else {}
    raw_ep = str(f.get("endpoint") or f.get("target") or "").strip()
    path, dispatch_qual = "", ""
    if raw_ep:
        sp = urllib.parse.urlsplit(raw_ep)
        path = sp.path.rstrip("/") if len(sp.path) > 1 else (sp.path or ("/" if raw_ep.startswith("/") else ""))
        if sp.scheme and sp.netloc:
            path = f"{sp.scheme.lower()}://{sp.netloc.lower()}{path}"
        if sp.query:
            dp = [
                f"{kl}={vs}"
                for qk, qv in urllib.parse.parse_qsl(sp.query, keep_blank_values=False)
                if (vs := qv.strip()) and (((kl := qk.strip().lower()) == "page" and not vs.isdigit()) or kl in _DISPATCH_QUERY_KEYS)
            ]
            if dp:
                dispatch_qual = "&".join(sorted(dp))
    attack = str(f.get("attack") or "").strip().lower()
    qual = _attack_qualifier(f, attack)
    if dispatch_qual and attack != "xss":
        qual = f"{qual}|{dispatch_qual}" if qual else dispatch_qual
    return (path, finding_method(f, default=""), attack, qual)


def strip_urls_for_title_sim(title):
    raw = str(title or "").strip()
    if not raw:
        return ""
    return re.sub(r"\s+", " ", _PATH_TOKEN_RE.sub(" ", _URL_RE.sub(" ", raw))).strip().lower() or raw.lower()


def attacks_compatible_for_l5(a1, a2):
    x1, x2 = str(a1 or "").strip().lower(), str(a2 or "").strip().lower()
    return not x1 or not x2 or x1 == x2 or (x1 in _COMPAT_L5_ATTACKS and x2 in _COMPAT_L5_ATTACKS)


def resource_key(resource, *, fallback=""):
    raw = str(resource or "").strip()
    if not raw:
        return "", "", ()
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return "", raw, ()
    origin = contracts.url_origin(raw) or parts.netloc or contracts.url_origin(fallback) or ""
    return origin, parts.path or "/", tuple(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))


def _body_selectors(node, path=()):
    if isinstance(node, dict):
        for key, value in sorted(node.items()):
            loc = (*path, key)
            if key.replace("_", "").casefold() in _OBJECT_SELECTOR_KEYS:
                yield loc, value
            else:
                yield from _body_selectors(value, loc)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _body_selectors(value, (*path, index))


def proposition_coordinates(finding):
    f = finding if isinstance(finding, dict) else {}
    prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
    req = f.get("request") if isinstance(f.get("request"), dict) else {}
    endpoint = f.get("endpoint") or f.get("target") or req.get("url") or ""
    resource = resource_key(prop.get("resource") or endpoint, fallback=contracts.url_origin(endpoint) or req.get("url"))
    action = str(prop.get("action") or finding_method(f)).strip().upper()
    principal = str(prop.get("principal") or f.get("identity_used") or "anonymous")
    body = next((req[k] for k in ("body", "json", "data") if req.get(k) is not None), None)
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            sels = tuple((k, v) for k, v in urllib.parse.parse_qsl(body, keep_blank_values=True) if k.replace("_", "").casefold() in _OBJECT_SELECTOR_KEYS)
            return resource, action, principal, sels
    return resource, action, principal, tuple(_body_selectors(body))


def proposition_key(finding):
    f = finding if isinstance(finding, dict) else {}
    if not f.get("tier"):
        return None
    attack = str(f.get("attack") or "").strip().lower()
    return (*proposition_coordinates(f), attack, _attack_qualifier(f, attack))


def finding_identity(finding):
    key = proposition_key(finding)
    if key is None:
        return None
    raw = json.dumps(key, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return "fid-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]
