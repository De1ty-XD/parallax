#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pipeline/dedup.py —— L2 与 L5 协同去重规则。"""
import hashlib
import json
import re
import urllib.parse

import contracts

_URL_RE = re.compile(r"https?://\S+", re.I)
_PATH_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])/[A-Za-z0-9_./{}:?=&%+\-]+")
_COMPAT_L5_ATTACKS = frozenset({"dir_listing", "unauth_access", "config_disclosure"})
_OBJECT_ID_SEG_RE = re.compile(
    r"\A(?!(?:[vV]\d+(?:\.\d+)*|[A-Za-z]+|utf-?8|sha-?(?:1|256|384|512)|base64|x86_64|win32|win64)\Z)(?:"
    r"[0-9]+|[0-9a-fA-F]{32}|"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
    r"(?=[A-Za-z0-9_-]*[A-Za-z])(?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+|"
    r"[A-Z]{1,6}[0-9]{2,12}|"
    r"(?=[A-Za-z0-9]*[A-Za-z])(?=(?:[A-Za-z]*[0-9]){2,})[A-Za-z0-9]{6,24}|"
    r"<[^/<>]+>|\{[^/{}]+\}|:[A-Za-z_][A-Za-z0-9_-]*"
    r")\Z"
)


def _generalize_path_segments(path, *, generalize_numeric_id=False, generalize_object_id=False):
    if not path:
        return path
    if generalize_object_id:
        segs = path.split("/")
        return "/".join("{id}" if (s and _OBJECT_ID_SEG_RE.match(s)) else s for s in segs)
    if generalize_numeric_id:
        return re.sub(r"/\d+(?=/|$)", "/{id}", path)
    return path


def normalize_dedup_endpoint(raw_url, *, generalize_numeric_id=False, generalize_object_id=False):
    """规范化用于去重分桶的端点；保留路径大小写，剥除查询与片段及尾斜杠。"""
    raw = str(raw_url or "").strip()
    if not raw:
        return ""
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme and parts.netloc:
        norm_path = _generalize_path_segments(
            parts.path,
            generalize_numeric_id=generalize_numeric_id,
            generalize_object_id=generalize_object_id,
        )
        base = f"{parts.scheme.lower()}://{parts.netloc}{norm_path}".rstrip("/")
    else:
        base = parts.path.rstrip("/") if len(parts.path) > 1 else parts.path
        if not base and raw.startswith("/"):
            base = "/"
        base = _generalize_path_segments(
            base,
            generalize_numeric_id=generalize_numeric_id,
            generalize_object_id=generalize_object_id,
        )
    return base


def finding_method(finding, *, default=""):
    """提取标准化的 HTTP 方法（优先 request.method，其次 finding.method）。"""
    f = finding if isinstance(finding, dict) else {}
    req = f.get("request") if isinstance(f.get("request"), dict) else {}
    raw = req.get("method") or f.get("method") or default or ""
    return str(raw).strip().upper()


def _sqli_param_qualifier(finding):
    diff = finding.get("sqli_differential")
    if isinstance(diff, dict) and diff.get("param"):
        return str(diff["param"]).strip().lower()
    req = finding.get("request") if isinstance(finding.get("request"), dict) else {}
    for cand_url in (req.get("url"), finding.get("endpoint"), finding.get("target")):
        if not cand_url:
            continue
        q = urllib.parse.parse_qsl(urllib.parse.urlsplit(str(cand_url)).query, keep_blank_values=True)
        if q:
            return str(q[0][0]).strip().lower()
    return ""


def _state_change_qualifier(finding):
    diff = finding.get("state_change_differential")
    inv = diff.get("invariant") if isinstance(diff, dict) else None
    if not isinstance(inv, dict):
        raw_inv = finding.get("invariant") or finding.get("invariant_spec")
        inv = raw_inv if isinstance(raw_inv, dict) else {}
    if isinstance(inv, dict) and inv.get("kind"):
        kind = str(inv.get("kind") or "").strip().lower()
        path = str(inv.get("path") or "").strip()
        return f"{kind}:{path}"
    return ""


def _xss_subtype_qualifier(finding):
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
    """生成 L2 精确折叠键 (case_path, method, attack, qualifier)。"""
    f = finding if isinstance(finding, dict) else {}
    raw_ep = str(f.get("endpoint") or f.get("target") or "").strip()
    if raw_ep:
        path = urllib.parse.urlsplit(raw_ep).path
        if len(path) > 1:
            path = path.rstrip("/")
        elif not path and raw_ep.startswith("/"):
            path = "/"
    else:
        path = ""
    method = finding_method(f, default="")
    attack = str(f.get("attack") or "").strip().lower()
    qual = ""
    if attack == "sqli":
        qual = _sqli_param_qualifier(f)
    elif attack == "state_change":
        qual = _state_change_qualifier(f)
    elif attack == "xss":
        qual = _xss_subtype_qualifier(f)
    return (path, method, attack, qual)


def strip_urls_for_title_sim(title):
    """剥掉 URL 与路径 token 后用于标题相似度比对，避免共享长 URL 推高相似度。"""
    raw = str(title or "").strip()
    if not raw:
        return ""
    stripped = _URL_RE.sub(" ", raw)
    stripped = _PATH_TOKEN_RE.sub(" ", stripped)
    stripped = re.sub(r"\s+", " ", stripped).strip().lower()
    return stripped or raw.lower()


def attacks_compatible_for_l5(a1, a2):
    """L5 同端点去重时的攻击类别兼容性判据；不同漏洞类绝不跨类合并。"""
    x1 = str(a1 or "").strip().lower()
    x2 = str(a2 or "").strip().lower()
    if not x1 or not x2:
        return True
    if x1 == x2:
        return True
    if x1 in _COMPAT_L5_ATTACKS and x2 in _COMPAT_L5_ATTACKS:
        return True
    return False


# 命题级身份（T2/T3 共用同一稳定标识）
def resource_key(resource, *, fallback=""):
    """保留源站、具体路径和查询参数顺序。相对资源可从端点取得源站。"""
    raw = str(resource or "").strip()
    if not raw:
        return "", "", ()
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return "", raw, ()
    origin = contracts.url_origin(raw)
    if not origin:
        origin = parts.netloc or contracts.url_origin(fallback) or ""
    return origin, parts.path or "/", tuple(
        urllib.parse.parse_qsl(parts.query, keep_blank_values=True))


_OBJECT_SELECTOR_KEYS = frozenset({
    "id", "uid", "uuid", "userid", "docid", "documentid", "objectid",
    "resourceid", "recordid", "accountid", "ownerid",
})


def _body_selectors(node, path=()):
    if isinstance(node, dict):
        for key, value in sorted(node.items()):
            location = (*path, key)
            if key.replace("_", "").casefold() in _OBJECT_SELECTOR_KEYS:
                yield location, value
            else:
                yield from _body_selectors(value, location)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _body_selectors(value, (*path, index))


def proposition_coordinates(finding):
    """提取命题的资源、操作、主体和请求体对象选择器。"""
    f = finding
    prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
    req = f.get("request") if isinstance(f.get("request"), dict) else {}
    endpoint = f.get("endpoint") or f.get("target") or req.get("url") or ""
    resource = resource_key(prop.get("resource") or endpoint,
                            fallback=contracts.url_origin(endpoint) or req.get("url"))
    action = str(prop.get("action") or finding_method(f)).strip().upper()
    principal = str(prop.get("principal") or f.get("identity_used") or "anonymous")
    body = next((req[k] for k in ("body", "json", "data") if req.get(k) is not None), None)
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            selectors = tuple((key, value) for key, value in
                              urllib.parse.parse_qsl(body, keep_blank_values=True)
                              if key.replace("_", "").casefold() in _OBJECT_SELECTOR_KEYS)
            return resource, action, principal, selectors
    return resource, action, principal, tuple(_body_selectors(body))


def proposition_key(finding):
    """精确命题键，包含资源、操作、主体、对象选择器和类型限定符。

    只用于带 tier 的新 finding。泛化路径可归组显示，但不能把不同对象的
    授权结论合并 —— 所以这里保留具体路径与查询参数。
    """
    f = finding if isinstance(finding, dict) else {}
    if not f.get("tier"):
        return None
    attack = str(f.get("attack") or "").strip().lower()
    qual = ""
    if attack == "sqli":
        qual = _sqli_param_qualifier(f)
    elif attack == "state_change":
        qual = _state_change_qualifier(f)
    elif attack == "xss":
        qual = _xss_subtype_qualifier(f)
    return (*proposition_coordinates(f), attack, qual)


def finding_identity(finding):
    """稳定问题标识；没有 tier 的 finding 返回 None（走默认去重分支）。"""
    key = proposition_key(finding)
    if key is None:
        return None
    raw = json.dumps(key, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return "fid-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]
