#!/usr/bin/env python3
"""轻量请求合同、参数清洗与通用路径结构原语（不依赖 l0_recon，供各层共同复用）。"""
from __future__ import annotations

import copy
import html as _html_mod
import html.parser as _html_parser
import json
import os
import re
import sys
import urllib.parse

_MVP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mvp")
if _MVP_DIR not in sys.path:
    sys.path.insert(0, _MVP_DIR)
import slot_asserts as _slot_asserts  # noqa: E402

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
ALLOWED_PARAM_TYPES = frozenset({"integer", "number", "boolean", "string", "array", "object"})
_PARAM_TYPE_ALIASES = {
    "int": "integer", "long": "integer", "float": "number", "double": "number", "decimal": "number",
    "bool": "boolean", "str": "string", "list": "array", "dict": "object", "map": "object",
}

_PARAM_NAME_SAFE_RE = re.compile(r"\A[A-Za-z0-9_.\-\[\]]{1,48}\Z")
_PLACEHOLDER_RE = re.compile(r"\{[^{}]+\}|<[^<>]+>|(?:^|[/=:#]):[A-Za-z_][\w-]*")
_QUERY_TEMPLATE_PLACEHOLDER_RE = re.compile(
    r"(?:(?<!\{)\{[A-Za-z_][A-Za-z0-9_.-]{0,48}(?::[A-Za-z_][A-Za-z0-9_.-]{0,24})?\}(?!\})"
    r"|<(?!(?:script|img|svg|iframe|body|div|span|a|p|b|i|br|hr|h[1-6]|input|form|style|link|meta|object|embed|details|video|audio|math|title|textarea|select|button)\b)[A-Za-z_][A-Za-z0-9_.-]{0,32}(?::[A-Za-z_][A-Za-z0-9_.-]{0,24})?>"
    r"|(?:^|[?&#=]):[A-Za-z_][A-Za-z0-9_-]{0,48}(?=$|[&#/]))",
    re.I,
)
ID_SEG_RE = re.compile(
    r"\A(?!(?:[vV]\d+(?:\.\d+)*)\Z)(?:"
    r"[0-9]+|[0-9a-fA-F]{16,64}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
    r"(?=[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}\Z)(?=[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]*[A-HJKMNP-TV-Za-hjkmnp-tv-z])[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}|"
    r"(?=[A-Za-z0-9]{24,27}\Z)(?=(?:[A-Za-z0-9]*[0-9]){4})(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{24,27}|"
    r"(?=[A-Za-z0-9_-]{21}\Z)(?=(?:[A-Za-z0-9_-]*[0-9]){2})(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{21}|"
    r"[A-Za-z][A-Za-z0-9]{0,7}[-_](?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{1,24}|"
    r"[A-Z]{1,4}[0-9]{2,16}|<[^/<>]+>|\{[^/{}]+\}|:[A-Za-z_][A-Za-z0-9_-]*)\Z"
)
STATIC_EXT_RE = re.compile(r"\.(?:js|css|png|svg|ico|map|json|xml|txt|woff2?|ttf|eot|jpg|jpeg|gif|webp)\Z", re.I)
_FORM_DEFAULT_SENSITIVE_RE = re.compile(
    r"(password|passwd|pwd|secret|token|csrf|xsrf|nonce|auth|jwt|session|cookie|api[_-]?key|access[_-]?key|private[_-]?key|sig(?:nature)?|hash|bearer)", re.I
)
_HEADER_NAME_SAFE_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9-]{1,47}\Z")
_BOILERPLATE_REQ_HEADERS = frozenset({
    "accept", "accept-charset", "accept-encoding", "accept-language", "cache-control", "connection",
    "content-length", "content-type", "cookie", "dnt", "expect", "host", "if-match", "if-modified-since",
    "if-none-match", "keep-alive", "origin", "pragma", "priority", "referer", "sec-ch-ua", "sec-ch-ua-mobile",
    "sec-ch-ua-platform", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
    "te", "trailer", "transfer-encoding", "upgrade", "upgrade-insecure-requests", "user-agent", "via",
})
_GRAPHQL_OP_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_ARR_IDX_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")
_BODY_SKELETON_MAX_DEPTH, _BODY_SKELETON_MAX_NODES = 6, 96
_BODY_SKELETON_MAX_KEYS, _BODY_SKELETON_MAX_LEAVES = 24, 32
_GRAPHQL_QUERY_MAX_CHARS = 2000
_GQL_QUERY_TEXT_RE = re.compile(r"\A\s*(?:query|mutation|subscription|\{)", re.I)
_GQL_TOKEN_CLEAN_RE = re.compile(r'"""(?:\\.|(?!""").)*(?:"""|\Z)|"(?:\\.|[^"\\])*(?:"|\Z)|#[^\r\n]*[\r\n]?', re.S)

has_ambiguous_url_syntax = _slot_asserts.has_ambiguous_url_syntax
url_origin = _slot_asserts.url_origin
_parse_status_value = _slot_asserts._parse_status_value
_extract_top_level_json_status = _slot_asserts._extract_top_level_json_status
extract_audit_status = _slot_asserts.extract_audit_status

JWT_POST_VERIFY_PATH_RE = re.compile(
    r"(?:^|/)(?:graphql|gql|jwt/(?:verify|check|validate|inspect)|token/(?:verify|check|validate|introspect)|auth/(?:verify|check|validate))(?:/|\Z)", re.I
)
_CANON_ID_RE = re.compile(r"^(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[<{:\[][A-Za-z_][A-Za-z0-9_]*[>}\]])$", re.I)
_VALUE_PATH_RE = re.compile(r"(?<![\w/<])(?:/(?:<[A-Za-z_][A-Za-z0-9_]*>|[A-Za-z0-9_\-.{}:%]+))+|(?<![\w/<])/(?![A-Za-z0-9_\-.{}:%<>/])")
_VALUE_URL_RE = re.compile(r"https?://[^\s\"'<>)\\]*")
_XML_NS_ATTR_RE = re.compile(r"""\b(?:xmlns(?::[A-Za-z0-9_.-]+)?|[A-Za-z0-9_.-]+:(?:schemaLocation|noNamespaceSchemaLocation))\s*=\s*(?:"[^"]*"|'[^']*')""", re.I)


def _safe_urlsplit(raw):
    try:
        return urllib.parse.urlsplit(str(raw or ""))
    except ValueError:
        return None

def canonical_path(raw) -> str:
    if not isinstance(raw, str) or not (s := raw.strip().strip("\"'`,;()[]")):
        return ""
    if "://" in s:
        try:
            s = urllib.parse.urlparse(s).path or "/"
        except Exception:                                         # noqa: BLE001
            return ""
    s = s.split("#", 1)[0].split("?", 1)[0]
    if not s.startswith("/"):
        return ""
    segs = ["<id>" if (_CANON_ID_RE.match(seg) or (seg.startswith(":") and len(seg) > 1)) else seg.lower() for seg in s.split("/") if seg]
    return "/" + "/".join(segs)

def paths_from_value(value, limit=24, *, allowed_origin=None):
    """从字段值抽出全部规范路径（剥离 XML 命名空间/Schema 声明；设置 allowed_origin 时忽略跨源 URL）。"""
    if isinstance(value, (list, tuple)):
        return [p for v in value[:limit] for p in paths_from_value(v, limit, allowed_origin=allowed_origin)]
    if isinstance(value, dict):
        return [p for v in list(value.values())[:limit] for p in paths_from_value(v, limit, allowed_origin=allowed_origin)]
    if not isinstance(value, str):
        return []
    want_origin = url_origin(str(allowed_origin)) if allowed_origin is not None else None
    text = _XML_NS_ATTR_RE.sub(" ", value[:4000])
    found = [
        c for u in _VALUE_URL_RE.findall(text)
        if (allowed_origin is None or (want_origin and url_origin(u) == want_origin)) and (c := canonical_path(u))
    ]
    found.extend(c for m in _VALUE_PATH_RE.findall(_VALUE_URL_RE.sub(" ", text)) if (c := canonical_path(m)))
    return list(dict.fromkeys(found))


def _iter_str_items(values):
    if values is None or isinstance(values, (bytes, bytearray)):
        return ()
    if isinstance(values, str):
        return (values,)
    if isinstance(values, dict):
        return tuple(k for k in values.keys() if isinstance(k, str))
    try:
        return tuple(x for x in values if isinstance(x, str))
    except TypeError:
        return ()

def sanitize_param_names(values, *, max_items=12):
    if not max_items or max_items <= 0:
        return []
    out, seen = [], set()
    for val in _iter_str_items(values):
        if _PARAM_NAME_SAFE_RE.fullmatch(val) and val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) >= max_items:
                break
    return out

def extract_named_query_keys(query):
    keys = []
    for part in str(query or "").split("&"):
        if "=" in part:
            try:
                if k := urllib.parse.unquote_plus(part.split("=", 1)[0]):
                    keys.append(k)
            except Exception:                                     # noqa: BLE001
                continue
    return keys

def _coerce_file_input_flag(value):
    return value is True or (isinstance(value, str) and value.strip().lower() in ("1", "true", "yes", "on"))

def sanitize_param_types(raw_types, *, allowed_names=None, max_items=16):
    if not isinstance(raw_types, dict) or not max_items or max_items <= 0:
        return {}
    allow = set(allowed_names) if allowed_names is not None else None
    out = {}
    for raw_k, raw_v in raw_types.items():
        if len(out) >= max_items:
            break
        ks = sanitize_param_names([raw_k], max_items=1)
        if not ks or (allow is not None and ks[0] not in allow):
            continue
        vt = str(raw_v or "").strip().lower()
        vt = _PARAM_TYPE_ALIASES.get(vt, vt)
        if vt in ALLOWED_PARAM_TYPES:
            out[ks[0]] = vt
    return out

def sanitize_header_names(raw_headers, *, max_items=8):
    if not max_items or max_items <= 0:
        return []
    out, seen = [], set()
    for raw_h in _iter_str_items(raw_headers):
        h = raw_h.strip()
        low = h.lower()
        if _HEADER_NAME_SAFE_RE.fullmatch(h) and low not in _BOILERPLATE_REQ_HEADERS and not low.startswith("sec-") and low not in seen:
            seen.add(low)
            out.append("-".join(p.capitalize() for p in h.split("-")) if h.islower() else h)
            if len(out) >= max_items:
                break
    return out


def structured_mutation_enabled() -> bool:
    return os.environ.get("FX_STRUCTURED_MUTATION", "1").strip() != "0"

def json_pointer_escape(token) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")

def json_pointer_unescape(token) -> str:
    return str(token).replace("~1", "/").replace("~0", "~")

def parse_json_pointer(pointer) -> list[str] | None:
    if not isinstance(pointer, str):
        return None
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        return None
    raw_tokens = pointer.split("/")[1:]
    if len(raw_tokens) > _BODY_SKELETON_MAX_DEPTH + 2 or any(re.search(r"~(?![01])", t) for t in raw_tokens):
        return None
    return [json_pointer_unescape(t) for t in raw_tokens]

def json_pointer_get(obj, pointer, default=None):
    tokens = parse_json_pointer(pointer)
    if tokens is None:
        return default
    cur = obj
    for tok in tokens:
        if isinstance(cur, dict) and tok in cur:
            cur = cur[tok]
        elif isinstance(cur, list) and _ARR_IDX_RE.fullmatch(tok) and int(tok) < len(cur):
            cur = cur[int(tok)]
        else:
            return default
    return cur

def json_pointer_set(obj, pointer, value):
    tokens = parse_json_pointer(pointer)
    if not tokens or not isinstance(obj, (dict, list)):
        return None
    cloned = copy.deepcopy(obj)
    cur = cloned
    for tok in tokens[:-1]:
        if isinstance(cur, dict) and tok in cur and isinstance(cur[tok], (dict, list)):
            cur = cur[tok]
        elif isinstance(cur, list) and _ARR_IDX_RE.fullmatch(tok) and int(tok) < len(cur) and isinstance(cur[int(tok)], (dict, list)):
            cur = cur[int(tok)]
        else:
            return None
    last = tokens[-1]
    if isinstance(cur, dict):
        cur[last] = value
        return cloned
    if isinstance(cur, list) and _ARR_IDX_RE.fullmatch(last):
        pos = int(last)
        if pos < len(cur):
            cur[pos] = value
            return cloned
        if pos == len(cur) and pos <= _BODY_SKELETON_MAX_KEYS:
            cur.append(value)
            return cloned
    return None

def _skeleton_scalar_placeholder(value, *, preserve_safe_scalars: bool = False):
    if isinstance(value, bool):
        return value if preserve_safe_scalars else True
    if isinstance(value, int):
        return value if (preserve_safe_scalars and abs(value) <= 1_000_000) else 1
    if isinstance(value, float):
        return value if (preserve_safe_scalars and abs(value) <= 1_000_000) else 1.0
    return "1" if isinstance(value, str) else None

def sanitize_graphql_query_text(raw_query) -> str:
    """保留 GraphQL 查询结构，剔除注释、控制字符与字符串字面量（含截断未闭合引号）。"""
    if not isinstance(raw_query, str):
        return ""
    filtered = "".join(ch for ch in raw_query[: _GRAPHQL_QUERY_MAX_CHARS * 2] if ch in "\n\r\t" or 0x20 <= ord(ch) < 0x7F)
    cleaned = _GQL_TOKEN_CLEAN_RE.sub(lambda m: " " if m.group(0).startswith("#") else '"parallax"', filtered)
    text = re.sub(r"\s+", " ", cleaned).strip()
    return text[:_GRAPHQL_QUERY_MAX_CHARS].rstrip() if len(text) > _GRAPHQL_QUERY_MAX_CHARS else text

def build_body_skeleton(raw_obj, *, preserve_graphql_query: bool = True, preserve_safe_scalars: bool = False) -> dict | list | None:
    """将任意 JSON 请求体替换为脱敏类型骨架（不保留原始敏感字符串值），限制深度/节点数。"""
    if not isinstance(raw_obj, (dict, list)):
        return None
    budget = [_BODY_SKELETON_MAX_NODES]

    def _walk(node, depth):
        if budget[0] <= 0 or depth > _BODY_SKELETON_MAX_DEPTH:
            return None
        budget[0] -= 1
        if isinstance(node, dict):
            out = {}
            for key, val in list(node.items())[:_BODY_SKELETON_MAX_KEYS]:
                if budget[0] <= 0:
                    break
                if not isinstance(key, str) or not (clean_key := "".join(ch for ch in key if 0x20 <= ord(ch) < 0x7F)[:64]):
                    continue
                if preserve_graphql_query and clean_key.lower() == "query" and isinstance(val, str) and _GQL_QUERY_TEXT_RE.match(val):
                    out[clean_key] = sanitize_graphql_query_text(val)
                elif isinstance(val, (dict, list)):
                    if (child := _walk(val, depth + 1)) is not None:
                        out[clean_key] = child
                else:
                    out[clean_key] = _skeleton_scalar_placeholder(val, preserve_safe_scalars=preserve_safe_scalars)
            return out
        if isinstance(node, list):
            if not node:
                return []
            if isinstance(node[0], (dict, list)):
                return [child] if (child := _walk(node[0], depth + 1)) is not None else []
            return [_skeleton_scalar_placeholder(node[0], preserve_safe_scalars=preserve_safe_scalars)]
        return _skeleton_scalar_placeholder(node, preserve_safe_scalars=preserve_safe_scalars)

    built = _walk(raw_obj, 0)
    return built if isinstance(built, (dict, list)) else None

def sanitize_body_skeleton(raw_skeleton, *, preserve_graphql_query: bool = True) -> dict | list | None:
    return build_body_skeleton(raw_skeleton, preserve_graphql_query=preserve_graphql_query, preserve_safe_scalars=True)

def extract_leaf_pointers(skeleton, *, max_leaves: int = _BODY_SKELETON_MAX_LEAVES) -> list[str]:
    out: list[str] = []
    limit = max(1, int(max_leaves or _BODY_SKELETON_MAX_LEAVES))

    def _walk(node, prefix):
        if len(out) >= limit:
            return
        if isinstance(node, dict) and node:
            for key, val in node.items():
                if len(out) < limit:
                    _walk(val, prefix + "/" + json_pointer_escape(key))
        elif isinstance(node, list) and node:
            for idx, val in enumerate(node):
                if len(out) < limit:
                    _walk(val, prefix + "/" + str(idx))
        else:
            out.append(prefix or "/")

    _walk(skeleton, "")
    return out

def body_leaf_param_names(body_leaf_pointers, *, max_items: int = 32) -> list[str]:
    out = []
    for ptr in body_leaf_pointers or ():
        if not (tokens := parse_json_pointer(ptr)):
            continue
        name = tokens[-2] if (_ARR_IDX_RE.fullmatch(tokens[-1]) and len(tokens) >= 2) else tokens[-1]
        if (clean := sanitize_param_names([name], max_items=1)) and clean[0] not in out:
            out.append(clean[0])
            if len(out) >= max_items:
                break
    return out

def resolve_body_skeleton_pointer(body_skeleton, param_or_pointer, *, leaf_pointers=None):
    if not isinstance(body_skeleton, (dict, list)):
        return ""
    ptrs = list(leaf_pointers or ()) or extract_leaf_pointers(body_skeleton)
    if isinstance(param_or_pointer, str) and param_or_pointer.startswith("/"):
        return param_or_pointer if (param_or_pointer in ptrs or parse_json_pointer(param_or_pointer) is not None) else ""
    if not (target := str(param_or_pointer or "").strip()):
        return ""
    for ptr in ptrs:
        if not (tokens := parse_json_pointer(ptr)):
            continue
        if tokens[-1] == target:
            return ptr
        if _ARR_IDX_RE.fullmatch(tokens[-1]) and len(tokens) >= 2 and tokens[-2] == target:
            parent_ptr = "/" + "/".join(json_pointer_escape(t) for t in tokens[:-1])
            parent_val = json_pointer_get(body_skeleton, parent_ptr)
            return parent_ptr if (isinstance(parent_val, list) and all(not isinstance(x, (dict, list)) for x in parent_val)) else ptr
    if isinstance(body_skeleton, dict) and target in body_skeleton and not isinstance(body_skeleton[target], (dict, list)):
        return "/" + json_pointer_escape(target)
    return ""

def mutate_body_skeleton(skeleton, param_or_pointer, value, *, leaf_pointers=None):
    if not (pointer := resolve_body_skeleton_pointer(skeleton, param_or_pointer, leaf_pointers=leaf_pointers)):
        return None, ""
    mutated = json_pointer_set(skeleton, pointer, value)
    return (mutated, pointer) if mutated is not None else (None, "")

def body_skeleton_is_nested(skeleton) -> bool:
    if isinstance(skeleton, list):
        return any(isinstance(x, (dict, list)) for x in skeleton)
    return isinstance(skeleton, dict) and any(
        isinstance(v, dict) or (isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v))
        for v in skeleton.values()
    )

def build_structured_write_payload(contract, param_or_pointer, value):
    if not structured_mutation_enabled() or not isinstance(contract, dict):
        return None, ""
    gql_op = contract.get("graphql_op") if isinstance(contract.get("graphql_op"), dict) else {}
    skeleton = contract.get("body_skeleton")
    if not isinstance(skeleton, (dict, list)):
        skeleton = gql_op.get("body_skeleton")
    if not isinstance(skeleton, (dict, list)):
        return None, ""
    if not (gql_op.get("kind") and gql_op.get("name")) and not body_skeleton_is_nested(skeleton):
        return None, ""
    ptrs = contract.get("body_leaf_pointers")
    if not isinstance(ptrs, list) or not ptrs:
        ptrs = gql_op.get("leaf_pointers")
    return mutate_body_skeleton(skeleton, param_or_pointer, value, leaf_pointers=ptrs)

def sanitize_graphql_op(raw_op):
    if not isinstance(raw_op, dict):
        return None
    kind, name = str(raw_op.get("kind") or "").strip().lower(), str(raw_op.get("name") or "").strip()
    if kind not in ("query", "mutation") or not _GRAPHQL_OP_NAME_RE.fullmatch(name):
        return None
    out = {"kind": kind, "name": name}
    if args_clean := sanitize_param_types(raw_op.get("args"), max_items=12):
        out["args"] = args_clean
    if query := sanitize_graphql_query_text(raw_op.get("query")):
        out["query"] = query
    raw_skeleton = raw_op.get("body_skeleton")
    skeleton = None
    if isinstance(raw_skeleton, (dict, list)):
        skeleton = sanitize_body_skeleton(raw_skeleton, preserve_graphql_query=True)
    elif query:
        raw_vars = raw_op.get("variables_skeleton", raw_op.get("variables"))
        variables = build_body_skeleton(raw_vars) if raw_vars is not None else {}
        skeleton = {"query": query, "variables": {} if variables is None else variables}
    if isinstance(skeleton, (dict, list)) and skeleton:
        out["body_skeleton"] = skeleton
        out["leaf_pointers"] = extract_leaf_pointers(skeleton)
    if isinstance(raw_vars := raw_op.get("variables_skeleton"), dict) and raw_vars:
        if isinstance(clean_vars := build_body_skeleton(raw_vars), dict) and clean_vars:
            out["variables_skeleton"] = clean_vars
    return out


def typed_default_value(param_name, *, param_types=None, form_defaults=None, as_json=False, fallback="1"):
    p = str(param_name or "").strip()
    fdefs = form_defaults if isinstance(form_defaults, dict) else {}
    ptypes = param_types if isinstance(param_types, dict) else {}
    ptype = str(ptypes.get(p) or "").strip().lower()
    raw_def = fdefs[p].strip() if (p in fdefs and isinstance(fdefs.get(p), str) and fdefs[p].strip()) else ""
    if not as_json:
        return raw_def if raw_def else ("true" if ptype == "boolean" else fallback)
    if ptype in ("integer", "number"):
        if raw_def:
            try:
                return (int if ptype == "integer" else float)(raw_def)
            except ValueError:
                pass
        return 1 if ptype == "integer" else 1.0
    if ptype == "boolean":
        return False if raw_def.lower() in ("false", "0", "no", "off") else True
    if ptype in ("array", "object"):
        return [] if ptype == "array" else {}
    return raw_def if raw_def else fallback

def _sanitize_contract_form_defaults(raw_defaults):
    if not isinstance(raw_defaults, dict):
        return {}
    out = {}
    for raw_k, raw_v in raw_defaults.items():
        if len(out) >= 12:
            break
        ks = sanitize_param_names([raw_k], max_items=1)
        if ks and not _FORM_DEFAULT_SENSITIVE_RE.search(ks[0]) and isinstance(raw_v, str):
            vs = raw_v.strip()
            if vs and len(vs) <= 64 and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in vs):
                out[ks[0]] = vs
    return out

def build_request_contract(ep, *, method=None, allow_method_mismatch=False):
    """按 (endpoint, method) 严格构建请求合同；方法不匹配时不借用其它方法字段。"""
    ep_dict = ep if isinstance(ep, dict) else {}
    ep_method = str(ep_dict.get("method") or "GET").upper()
    req_method = str(method or ep_method or "GET").upper()
    url = str(ep_dict.get("url") or ep_dict.get("endpoint") or "")
    url_query_keys = extract_named_query_keys(p.query) if (url and (p := _safe_urlsplit(url)) is not None) else []
    if not allow_method_mismatch and ep_method != req_method:
        return {
            "method": req_method, "content_type": "", "query_params": sanitize_param_names(url_query_keys),
            "body_params": [], "path_params": [], "has_file_input": False, "file_fields": [],
            "json_like": bool(ep_dict.get("json_like")),
        }

    q_clean = sanitize_param_names(ep_dict.get("query_params"))
    b_clean = sanitize_param_names(ep_dict.get("body_params"))
    p_clean = sanitize_param_names(ep_dict.get("path_params"))
    q_raw = q_clean + url_query_keys
    if req_method in ("GET", "HEAD", "OPTIONS") and not q_raw and not b_clean and ep_dict.get("params") is not None:
        q_raw = sanitize_param_names(ep_dict.get("params"))
    if req_method in WRITE_METHODS and not b_clean and ep_dict.get("params") is not None:
        url_q_set = set(url_query_keys)
        b_clean = [p for p in sanitize_param_names(ep_dict.get("params")) if p not in url_q_set]

    is_write = req_method in WRITE_METHODS
    query_params, body_params = sanitize_param_names(q_raw), (b_clean if is_write else [])
    file_fields = sanitize_param_names(ep_dict.get("file_fields"), max_items=8)
    has_file_input = is_write and (_coerce_file_input_flag(ep_dict.get("has_file_input")) or bool(file_fields))

    req_ct_raw = str(ep_dict.get("request_content_type") or "").split(";")[0].strip().lower()
    enc_raw = str(ep_dict.get("encoding") or "").strip().lower()
    if req_ct_raw and re.fullmatch(r"[a-z0-9.+_-]+/[a-z0-9.+_-]+", req_ct_raw):
        content_type = req_ct_raw
    elif enc_raw == "json":
        content_type = "application/json"
    elif enc_raw == "form" or (is_write and ep_dict.get("form_page") and not has_file_input):
        content_type = "application/x-www-form-urlencoded"
    elif is_write and has_file_input:
        content_type = "multipart/form-data"
    else:
        content_type = ""

    contract = {
        "method": req_method, "content_type": content_type, "query_params": query_params,
        "body_params": body_params, "path_params": p_clean, "has_file_input": has_file_input,
        "file_fields": file_fields if is_write else [], "json_like": bool(ep_dict.get("json_like")),
    }
    if clean_defaults := _sanitize_contract_form_defaults(ep_dict.get("form_defaults")):
        contract["form_defaults"] = clean_defaults
    if is_write and ep_dict.get("accepts_xml") is True:
        contract["accepts_xml"] = True
    allowed_type_keys = set(query_params) | set(body_params) | set(p_clean)
    if clean_ptypes := sanitize_param_types(ep_dict.get("param_types"), allowed_names=(allowed_type_keys or None)):
        contract["param_types"] = clean_ptypes
    if clean_headers := sanitize_header_names(ep_dict.get("header_params")):
        contract["header_params"] = clean_headers

    gql_op = sanitize_graphql_op(ep_dict.get("graphql_op"))
    gql_ops_clean, seen_gql = [], set()
    for raw_gop in ([ep_dict.get("graphql_op")] if ep_dict.get("graphql_op") else []) + list(ep_dict.get("graphql_ops") or ()):
        if (cg := sanitize_graphql_op(raw_gop)) is not None:
            gk = (str(cg.get("kind") or "query").lower(), str(cg.get("name") or ""))
            if gk not in seen_gql:
                seen_gql.add(gk)
                gql_ops_clean.append(cg)
                if len(gql_ops_clean) >= 12:
                    break
    if gql_op is None and gql_ops_clean:
        gql_op = gql_ops_clean[0]
    if is_write:
        if gql_op is not None:
            contract["graphql_op"] = gql_op
        if gql_ops_clean:
            contract["graphql_ops"] = gql_ops_clean
        raw_skel = ep_dict.get("body_skeleton")
        if not isinstance(raw_skel, (dict, list)) and isinstance(gql_op, dict):
            raw_skel = gql_op.get("body_skeleton")
        if isinstance(raw_skel, (dict, list)):
            if isinstance(clean_skel := sanitize_body_skeleton(raw_skel, preserve_graphql_query=True), (dict, list)) and clean_skel:
                contract["body_skeleton"] = clean_skel
                contract["body_leaf_pointers"] = extract_leaf_pointers(clean_skel)
    return contract


def url_path(url):
    return (p.path or "/") if (p := _safe_urlsplit(url)) is not None else str(url or "/")

def has_placeholders(url):
    p = _safe_urlsplit(url)
    joined = urllib.parse.unquote(f"{p.path}?{p.query}#{p.fragment}") if p is not None else str(url or "")
    return bool(_PLACEHOLDER_RE.search(joined))

def has_unexpanded_query_placeholder(url):
    if (p := _safe_urlsplit(url)) is None:
        return False
    qf = urllib.parse.unquote((p.query or "") + (f"#{p.fragment}" if p.fragment else ""))
    return bool(qf and _QUERY_TEMPLATE_PLACEHOLDER_RE.search(qf))

def method_matches_task(task_method, actual_method):
    tm, am = str(task_method or "").strip().upper(), str(actual_method or "").strip().upper()
    if not tm or not am:
        return False
    tm_norm = "GET" if tm == "VIEW" else tm
    return (am in ("GET", "HEAD", "OPTIONS", "VIEW")) if tm_norm == "GET" else (am == tm_norm)

def _nonzero_segs(path):
    return [s for s in str(path or "").split("/") if s]

def id_positions(path):
    return [i for i, seg in enumerate(_nonzero_segs(path)) if looks_like_object_id(seg)]

def trailing_id(path):
    segs = _nonzero_segs(path)
    return bool(segs and looks_like_object_id(segs[-1]))

def segment_after_id(path):
    segs = _nonzero_segs(path)
    pos = [i for i, seg in enumerate(segs) if looks_like_object_id(seg)]
    return segs[pos[-1] + 1] if (pos and pos[-1] + 1 < len(segs)) else ""

def _check_safe_segment(segment, *, allow_decoded_space: bool = False) -> bool:
    if not isinstance(segment, str) or not segment or segment != segment.strip():
        return False
    if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in segment) or segment in (".", "..") or "/" in segment or "\\" in segment:
        return False
    try:
        dec = urllib.parse.unquote(segment)
        dec2 = urllib.parse.unquote(dec)
    except Exception:                                             # noqa: BLE001
        return False
    for cand in (dec, dec2):
        if not cand or not cand.strip() or (not allow_decoded_space and cand != cand.strip()):
            return False
        if cand in (".", "..") or ".." in cand or "/" in cand or "\\" in cand:
            return False
        if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in cand):
            return False
    return True

def is_safe_path_segment(segment):
    return _check_safe_segment(segment, allow_decoded_space=False)

def _is_safe_mutated_path_param_segment(segment) -> bool:
    return _check_safe_segment(segment, allow_decoded_space=True) and not is_template_segment(segment) and not has_placeholders(segment)

def looks_like_object_id(segment):
    if not is_safe_path_segment(segment):
        return False
    seg = segment.strip()
    return not re.fullmatch(r"[vV]\d+(?:\.\d+)*", seg) and bool(ID_SEG_RE.fullmatch(seg))

def same_family_segments(segs_a, segs_b):
    if not isinstance(segs_a, (list, tuple)) or not isinstance(segs_b, (list, tuple)):
        return False
    if len(segs_a) != len(segs_b) or len(segs_a) < 2:
        return False
    if not (all(is_safe_path_segment(s) for s in segs_a) and all(is_safe_path_segment(s) for s in segs_b)):
        return False
    diff_idxs = [i for i, (sa, sb) in enumerate(zip(segs_a, segs_b)) if sa != sb]
    if not diff_idxs or len(diff_idxs) >= len(segs_a):
        return False
    return any(sa == sb and not looks_like_object_id(sa) for sa, sb in zip(segs_a, segs_b)) and all(
        looks_like_object_id(segs_a[i]) and looks_like_object_id(segs_b[i]) for i in diff_idxs
    )

def is_template_segment(segment):
    if not isinstance(segment, str):
        return False
    s = segment.strip()
    return (s.startswith("<") and s.endswith(">") and len(s) > 2) or (s.startswith("{") and s.endswith("}") and len(s) > 2) or (s.startswith(":") and len(s) > 1)

def template_param_name(token):
    if not isinstance(token, str):
        return ""
    s = token.strip()
    if s.startswith("{") and s.endswith("}"):
        return s[1:-1].strip().split(":", 1)[0].strip()
    if s.startswith("<") and s.endswith(">"):
        return s[1:-1].strip().rsplit(":", 1)[-1].strip()
    return s[1:].strip() if (s.startswith(":") and len(s) > 1) else s

def extract_template_object_constraints(task):
    """从任务及其授权声明全量提取模板占位符绑定约束（跨来源冲突一律 fail-closed）。"""
    t = task if isinstance(task, dict) else {}
    sources = [t] + ([sub] if isinstance(sub := t.get("authorization_basis"), dict) else [])
    explicit_map: dict[str, str] = {}
    flat_oids: set[str] = set()
    lone_params: set[str] = set()
    invalid_schema = False

    def _scalar_id(v):
        return str(v).strip() if isinstance(v, (str, int)) and not isinstance(v, bool) else ""

    def _bind(pname, val):
        nonlocal invalid_schema
        if not pname or not val or (pname in explicit_map and explicit_map[pname] != val):
            invalid_schema = True
        else:
            explicit_map[pname] = val

    for src in sources:
        for map_key in ("object_bindings", "template_bindings", "bound_params"):
            if map_key in src and src[map_key] is not None:
                if not isinstance(raw_m := src[map_key], dict):
                    invalid_schema = True
                    continue
                for k, v in raw_m.items():
                    _bind(template_param_name(k) if isinstance(k, str) else "", _scalar_id(v))
        if isinstance(raw_pp := src.get("path_params"), dict):
            for k, v in raw_pp.items():
                _bind(template_param_name(k) if isinstance(k, str) else "", _scalar_id(v))
        src_oid = None
        if "object_id" in src and src.get("object_id") is not None:
            src_oid = _scalar_id(src.get("object_id")) or None
            if src_oid is None:
                invalid_schema = True
        src_param = None
        for pk in ("object_param", "placeholder", "path_param", "id_param"):
            if pk in src and src.get(pk) is not None:
                raw_p = src.get(pk)
                if isinstance(raw_p, str) and raw_p.strip():
                    pn = template_param_name(raw_p)
                    if src_param is not None and src_param != pn:
                        invalid_schema = True
                    src_param = pn
                else:
                    invalid_schema = True
        if src_oid is not None and src_param is not None:
            _bind(src_param, src_oid)
        elif src_oid is not None:
            flat_oids.add(src_oid)
        elif src_param is not None:
            lone_params.add(src_param)

    if len(flat_oids) > 1 or len(lone_params) > 1:
        invalid_schema = True
    bound_obj = bound_param = None
    if len(flat_oids) == 1 and len(lone_params) == 1:
        _bind(next(iter(lone_params)), next(iter(flat_oids)))
    else:
        bound_obj = next(iter(flat_oids)) if len(flat_oids) == 1 else None
        bound_param = next(iter(lone_params)) if len(lone_params) == 1 else None
    return explicit_map, bound_obj, bound_param, invalid_schema

def related_parent_child_segments(req_segs, task_segs):
    if not isinstance(req_segs, (list, tuple)) or not isinstance(task_segs, (list, tuple)):
        return None
    if len(req_segs) < 2 or len(task_segs) < 2 or len(req_segs) == len(task_segs):
        return None
    for seq in (req_segs, task_segs):
        if not all(is_safe_path_segment(s) for s in seq) or any(is_template_segment(s) or has_placeholders(s) for s in seq):
            return None
    req_shorter = len(req_segs) < len(task_segs)
    shorter, longer = (req_segs, task_segs) if req_shorter else (task_segs, req_segs)
    if not (1 <= len(longer) - len(shorter) <= 2):
        return None
    prefix = list(longer[:len(shorter)])
    exact_prefix = prefix == list(shorter)
    if not (exact_prefix or same_family_segments(prefix, shorter)):
        return None
    has_id_in_shorter = any(looks_like_object_id(s) for s in shorter)
    next_is_id = looks_like_object_id(longer[len(shorter)])
    if not (has_id_in_shorter or next_is_id):
        return None
    if req_shorter:
        return ("parent_collection" if (not has_id_in_shorter and next_is_id) else "parent_of_target") if exact_prefix else "sibling_parent"
    return "child_of_target" if exact_prefix else "sibling_child"


def endpoint_check(request_url, task_endpoint):
    """比对实际请求 URL 与任务指定端点（match / same_family / parent_child / *_mismatch）。"""
    result = {"assigned_url": str(task_endpoint or ""), "requested_path": "", "assigned_path": "", "reason_code": "missing_input"}
    if not request_url or not task_endpoint:
        return result
    a = _safe_urlsplit(s) if (s := str(request_url)).strip() else None
    b = _safe_urlsplit(s) if (s := str(task_endpoint)).strip() else None
    if a is not None:
        result["requested_path"] = a.path
    if b is not None:
        result["assigned_path"] = b.path
    if a is None or b is None:
        return result

    if (a.netloc and not a.scheme) or (b.netloc and not b.scheme):
        result["reason_code"] = "scheme_mismatch"
        return result
    if (a.scheme and not a.netloc) or (b.scheme and not b.netloc) or (bool(a.scheme and a.netloc) != bool(b.scheme and b.netloc)):
        result["reason_code"] = "host_mismatch"
        return result
    if a.scheme and a.netloc and b.scheme and b.netloc:
        if has_ambiguous_url_syntax(str(request_url or "")) or has_ambiguous_url_syntax(str(task_endpoint or "")):
            result["reason_code"] = "host_mismatch"
            return result
        if a.scheme.lower() != b.scheme.lower():
            result["reason_code"] = "scheme_mismatch"
            return result
        au_u, au_sep, au_h = a.netloc.rpartition("@")
        bu_u, bu_sep, bu_h = b.netloc.rpartition("@")
        if (au_u + au_sep + au_h.lower()) != (bu_u + bu_sep + bu_h.lower()):
            result["reason_code"] = "host_mismatch"
            return result

    a_segs = [s for s in str(a.path or "").split("/") if s and s != "."]
    b_segs = [s for s in str(b.path or "").split("/") if s and s != "."]
    if any(is_template_segment(s) or has_placeholders(s) for s in a_segs) or has_unexpanded_query_placeholder(request_url):
        result["reason_code"] = "target_path_mismatch"
        return result
    if a_segs == b_segs:
        if any(is_template_segment(s) or has_placeholders(s) for s in b_segs):
            result["reason_code"] = "target_path_mismatch"
            return result
        if b.query:
            result["task_query"], result["request_query"] = b.query, a.query
        result.update(reason_code="match", match_kind="exact")
        return result
    if (
        len(a_segs) == len(b_segs)
        and any(is_template_segment(ts) for ts in b_segs)
        and all((is_safe_path_segment(rs) and not is_template_segment(rs) and not has_placeholders(rs)) if is_template_segment(ts) else (rs == ts) for rs, ts in zip(a_segs, b_segs))
    ):
        if b.query:
            result["task_query"], result["request_query"] = b.query, a.query
        result.update(reason_code="match", match_kind="template", template_bindings=[(ts, rs) for rs, ts in zip(a_segs, b_segs) if is_template_segment(ts)])
        return result

    if same_family_segments(a_segs, b_segs):
        result["reason_code"] = "same_family"
    elif rel := related_parent_child_segments(a_segs, b_segs):
        result.update(reason_code="parent_child", path_relation=rel)
    else:
        result["reason_code"] = "target_path_mismatch"
        if len(a_segs) == len(b_segs) and len(a_segs) >= 2:
            diff_idxs = [i for i, (sa, sb) in enumerate(zip(a_segs, b_segs)) if sa != sb]
            if (
                len(diff_idxs) == 1
                and any(sa == sb and not looks_like_object_id(sa) for sa, sb in zip(a_segs, b_segs))
                and all(is_safe_path_segment(s) for s in b_segs)
                and looks_like_object_id(b_segs[diff_idxs[0]])
                and all(is_safe_path_segment(s) for i, s in enumerate(a_segs) if i != diff_idxs[0])
                and _is_safe_mutated_path_param_segment(a_segs[diff_idxs[0]])
            ):
                result["single_id_seg_mutated"] = True
    return result

def _query_matches_fixed(expected_query, actual_query):
    e_pairs = urllib.parse.parse_qsl(str(expected_query or ""), keep_blank_values=True)
    a_pairs = urllib.parse.parse_qsl(str(actual_query or ""), keep_blank_values=True)
    e_fixed: dict[str, list[str]] = {}
    e_tpl_keys: set[str] = set()
    e_all_keys: set[str] = set()
    for ek, ev in e_pairs:
        e_all_keys.add(ek)
        if is_template_segment(ev) or has_placeholders(ev):
            e_tpl_keys.add(ek)
        else:
            e_fixed.setdefault(ek, []).append(ev)
    a_by_k: dict[str, list[str]] = {}
    for ak, av in a_pairs:
        a_by_k.setdefault(ak, []).append(av)
    if set(a_by_k.keys()) != e_all_keys:
        return False
    if any(a_by_k.get(ek) != e_vals for ek, e_vals in e_fixed.items() if ek not in e_tpl_keys):
        return False
    for tk in e_tpl_keys:
        t_vals = a_by_k.get(tk)
        if not t_vals or any((not str(v).strip()) or is_template_segment(v) or has_placeholders(v) for v in t_vals):
            return False
        if any(fv not in t_vals for fv in e_fixed.get(tk, ())):
            return False
    return True

def is_target_for_task(task, endpoint_check_result, *, method=None, check_task_method=True):
    """结合任务方法、攻击类型与任务级授权规则判断请求是否属于有效目标命中（单一真相源）。"""
    if not isinstance(endpoint_check_result, dict):
        return False
    rc = endpoint_check_result.get("reason_code")
    t = task if isinstance(task, dict) else {}
    task_m_raw = str(t.get("method") or "").strip().upper()
    m = str(t.get("method") or "GET").strip().upper() if method is None else str(method).strip().upper()
    if not m or (check_task_method and task_m_raw and method is not None and not method_matches_task(task_m_raw, m)):
        return False
    has_task_policy = bool(t.get("authorization_basis"))
    atk_l = str(t.get("attack") or "").strip().lower()

    if rc == "match":
        if endpoint_check_result.get("match_kind") == "template":
            bindings = endpoint_check_result.get("template_bindings") or []
            if not bindings:
                return False
            explicit_map, bound_obj, bound_param, invalid_schema = extract_template_object_constraints(t)
            if invalid_schema:
                return False
            by_name: dict[str, list[str]] = {}
            for tpl, val in bindings:
                by_name.setdefault(template_param_name(tpl), []).append(str(val))
            covered: set[str] = set()
            for pname, expected in explicit_map.items():
                vals = by_name.get(pname)
                if not vals or any(v != expected for v in vals):
                    return False
                covered.add(pname)
            if bound_obj is not None:
                tp = bound_param or (template_param_name(bindings[0][0]) if len(bindings) == 1 else "")
                if not tp or tp not in by_name or any(v != bound_obj for v in by_name[tp]):
                    return False
                covered.add(tp)
            if m in WRITE_METHODS or has_task_policy:
                all_names = {template_param_name(tpl) for tpl, _ in bindings}
                if not all_names or not all_names.issubset(covered):
                    return False
        if (task_q := endpoint_check_result.get("task_query")) and (
            m in WRITE_METHODS or task_m_raw in WRITE_METHODS or has_task_policy or atk_l in ("state_change", "csrf", "mass_assignment")
        ):
            if not _query_matches_fixed(task_q, str(endpoint_check_result.get("request_query") or "")):
                return False
        return True

    if structured_mutation_enabled() and not has_task_policy and atk_l in ("sqli", "ssti", "xss", "cmdi", "ssrf", "xxe", "crlf") and (
        rc == "same_family" or (rc == "target_path_mismatch" and endpoint_check_result.get("single_id_seg_mutated") is True)
    ):
        rc_decl = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
        if m in ("GET", "HEAD", "OPTIONS") or bool(sanitize_param_names(rc_decl.get("path_params") or ())):
            return True
    return rc == "same_family" and m in ("GET", "HEAD", "OPTIONS") and atk_l == "idor" and not has_task_policy

def is_authz_observation_in_scope(task, endpoint_check_result, *, method=None):
    if not isinstance(endpoint_check_result, dict) or (rc := endpoint_check_result.get("reason_code")) not in ("match", "same_family", "parent_child"):
        return False
    t = task if isinstance(task, dict) else {}
    task_m_raw = str(t.get("method") or "").strip().upper()
    m = str(method if method is not None else (task_m_raw or "GET")).strip().upper()
    if not m or (task_m_raw and not method_matches_task(task_m_raw, m)):
        return False
    return not (rc in ("same_family", "parent_child") and m in WRITE_METHODS)

def resolve_explicit_readback_urls(task, endpoint=None):
    t = task if isinstance(task, dict) else {}
    ep = str(endpoint if endpoint is not None else (t.get("endpoint") or "")).strip()
    ep_origin = url_origin(ep)

    def _resolve_list(values):
        urls = []
        for raw_u in values:
            if isinstance(raw_u, str) and raw_u.strip() and not has_placeholders(raw_u):
                try:
                    cand = urllib.parse.urljoin(ep, raw_u.strip()) if ep else raw_u.strip()
                except ValueError:
                    continue
                if url_origin(cand) == ep_origin and cand not in urls:
                    urls.append(cand)
        return urls

    if readbacks := _resolve_list(t.get(k) for k in ("readback_url", "read_url", "read_page", "state_url")):
        return readbacks, True
    support = t.get("support_endpoints")
    return _resolve_list(support if isinstance(support, (list, tuple)) else ()), False


_HTML_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>", re.I | re.S)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_FORM_LABEL_SKIP_TYPES = frozenset({"hidden", "submit", "button", "reset", "image"})

def _clamp_int(val, lo: int, default: int) -> int:
    try:
        return max(lo, int(val))
    except (TypeError, ValueError):
        return default

def _redact_and_clip(text: str, cap: int, redact_fn) -> str:
    if not text:
        return ""
    if callable(redact_fn):
        try:
            red = redact_fn(text)
            text = str(red if red is not None else "").strip()
        except Exception:                                         # noqa: BLE001
            return ""
    return ((text[: cap - 1].rstrip() + "…") if len(text) > cap else text) if text else ""

def extract_html_visible_summary(raw_html, *, max_chars=160, redact_fn=None):
    if not isinstance(raw_html, str) or not raw_html.strip():
        return ""
    stripped = _HTML_TAG_RE.sub(" ", _HTML_COMMENT_RE.sub(" ", _HTML_SCRIPT_STYLE_RE.sub(" ", raw_html)))
    return _redact_and_clip(re.sub(r"\s+", " ", _html_mod.unescape(stripped)).strip(), _clamp_int(max_chars, 16, 160), redact_fn)

class _FormLabelHTMLParser(_html_parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.labels_by_for: dict[str, str] = {}
        self.fields: list[dict] = []
        self._in_label, self._cur_label_for, self._skip_depth = False, "", 0
        self._cur_label_parts: list[str] = []
        self._cur_label_field_indices: list[int] = []

    def handle_starttag(self, tag, attrs):
        t = (tag or "").lower()
        if t in ("script", "style"):
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        amap = {ak.lower(): ("" if av is None else str(av)) for ak, av in (attrs or ()) if isinstance(ak, str)}
        if t == "label":
            self._in_label, self._cur_label_for = True, amap.get("for", "").strip()
            self._cur_label_parts, self._cur_label_field_indices = [], []
        elif t in ("input", "textarea", "select"):
            if t == "input" and amap.get("type", "").strip().lower() in _FORM_LABEL_SKIP_TYPES:
                return
            if not (names := sanitize_param_names([amap.get("name", "").strip()], max_items=1)):
                return
            if self._in_label:
                self._cur_label_field_indices.append(len(self.fields))
            self.fields.append({
                "name": names[0], "id": amap.get("id", "").strip(), "placeholder": amap.get("placeholder", "").strip(),
                "aria_label": amap.get("aria-label", "").strip(), "title": amap.get("title", "").strip(), "wrapped_label": "",
            })

    def handle_endtag(self, tag):
        t = (tag or "").lower()
        if t in ("script", "style"):
            self._skip_depth = max(0, self._skip_depth - 1)
        elif t == "label" and self._in_label:
            if txt := re.sub(r"\s+", " ", "".join(self._cur_label_parts)).strip(" :\t\r\n"):
                if self._cur_label_for and self._cur_label_for not in self.labels_by_for:
                    self.labels_by_for[self._cur_label_for] = txt
                for fidx in self._cur_label_field_indices:
                    if 0 <= fidx < len(self.fields) and not self.fields[fidx]["wrapped_label"]:
                        self.fields[fidx]["wrapped_label"] = txt
            self._in_label, self._cur_label_for = False, ""
            self._cur_label_parts, self._cur_label_field_indices = [], []

    def handle_data(self, data):
        if self._skip_depth == 0 and self._in_label and data:
            self._cur_label_parts.append(data)

def extract_html_form_labels(raw_html, *, max_fields=6, max_label_chars=48, redact_fn=None):
    if not isinstance(raw_html, str) or "<" not in raw_html:
        return {}
    f_cap, c_cap = _clamp_int(max_fields, 1, 6), _clamp_int(max_label_chars, 12, 48)
    parser = _FormLabelHTMLParser()
    try:
        parser.feed(raw_html)
        parser.close()
    except Exception:                                             # noqa: BLE001
        return {}
    out: dict[str, str] = {}
    for f in parser.fields:
        if (fname := f["name"]) in out:
            continue
        fid = f.get("id") or ""
        lbl = (parser.labels_by_for.get(fid) if fid else "") or f.get("wrapped_label") or ""
        bits: list[str] = []
        for cand in (lbl, f.get("placeholder") or "", f.get("aria_label") or "", f.get("title") or ""):
            cleaned = re.sub(r"\s+", " ", str(cand or "")).strip(" :\t\r\n")
            if cleaned and not any(cleaned.lower() in b.lower() for b in bits):
                bits.append(cleaned)
                if len(bits) >= 2:
                    break
        if bits and (clipped := _redact_and_clip(" / ".join(bits), c_cap, redact_fn)):
            out[fname] = clipped
            if len(out) >= f_cap:
                break
    return out


def path_param_targets(url, contract=None):
    if not structured_mutation_enabled() or (parts := _safe_urlsplit(url)) is None:
        return []
    raw_segs = parts.path.split("/")
    rc = contract if isinstance(contract, dict) else {}
    declared = sanitize_param_names(rc.get("path_params") or ())
    targets, seen = [], set()
    for idx, seg in enumerate(raw_segs):
        if seg and is_template_segment(seg) and (name := template_param_name(seg)) and name not in seen:
            seen.add(name)
            targets.append((name, idx))
    if declared:
        id_like = [i for i, seg in enumerate(raw_segs) if seg and (is_template_segment(seg) or looks_like_object_id(seg))]
        for pos, name in enumerate(declared):
            if name not in seen and pos < len(id_like):
                seen.add(name)
                targets.append((name, id_like[pos]))
    elif not targets:
        id_like = [i for i, seg in enumerate(raw_segs) if seg and looks_like_object_id(seg)]
        if len(id_like) == 1:
            targets.append(("id", id_like[0]))
    return targets

def mutate_url_path_param(url, contract, param_name, value):
    if not structured_mutation_enabled() or value is None or not str(value) or not (name := str(param_name or "").strip()):
        return None
    if (parts := _safe_urlsplit(url)) is None:
        return None
    idx = next((i for n, i in path_param_targets(url, contract) if n == name), None)
    segs = parts.path.split("/")
    if idx is None or idx >= len(segs) or not (encoded_seg := urllib.parse.quote(str(value), safe="")):
        return None
    segs[idx] = encoded_seg
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "/".join(segs), parts.query, parts.fragment))

def rw_schema_diff_enabled() -> bool:
    return os.environ.get("FX_RW_SCHEMA_DIFF", "1").strip() != "0"

def _collect_declared_write_keys(write_contract: dict) -> set[str]:
    declared: set[str] = set()
    if not isinstance(write_contract, dict):
        return declared
    declared.update(k.strip().lower() for k in (write_contract.get("body_params") or ()) if isinstance(k, str) and k.strip())

    def _walk(obj, depth=0):
        if depth <= 4 and isinstance(obj, dict):
            for rk, rv in obj.items():
                if isinstance(rk, str) and rk.strip():
                    declared.add(rk.strip().lower())
                _walk(rv, depth + 1)
        elif depth <= 4 and isinstance(obj, list) and obj:
            _walk(obj[0], depth + 1)

    if isinstance(skel := write_contract.get("body_skeleton"), dict):
        _walk(skel)
    return declared

def compute_read_write_privilege_diff(read_samples: list, write_contract: dict) -> list[dict]:
    """D10: 对比读响应（GET JSON）与写请求契约，提取写表单未声明但读模型暴露的特权字段候选。"""
    if not rw_schema_diff_enabled():
        return []
    import evidence_assert as _ea
    declared = _collect_declared_write_keys(write_contract)
    out, seen_norm = [], set()
    for sample in read_samples or ():
        obj = sample
        if isinstance(sample, str) and sample.lstrip().startswith("{"):
            try:
                obj = json.loads(sample)
            except (ValueError, TypeError):
                obj = None
        if not isinstance(obj, dict):
            continue
        for nk, raw_k, val, _path in _ea._collect_priv_fields_in_obj(obj, skip_echo=True):
            if not nk or nk in seen_norm or raw_k.strip().lower() in declared or nk in declared:
                continue
            if (nk in _ea._MASS_ASSIGN_BOOL_KEYS and val is True) or (isinstance(val, str) and val.strip().lower() in _ea._MASS_ASSIGN_HIGH_PRIV_ROLES):
                continue
            if nk in _ea._MASS_ASSIGN_BOOL_KEYS:
                inject_val: object = True
            elif nk in _ea._MASS_ASSIGN_NUMERIC_KEYS:
                inject_val = (int(val) + 1000) if isinstance(val, (int, float)) and not isinstance(val, bool) else 9999
            elif nk in ("roles", "permissions", "privileges", "groups"):
                inject_val = ["admin"]
            else:
                inject_val = "admin"
            seen_norm.add(nk)
            out.append({"field": raw_k, "norm_key": nk, "before_value": val, "inject_value": inject_val, "source": "rw_schema_diff"})
    return out
