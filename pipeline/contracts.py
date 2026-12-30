#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""轻量请求合同、参数清洗与通用路径结构原语。

不依赖 l0_recon，供 l1_plan / l2_execute / l2_primitives 共同复用。
"""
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

_PARAM_NAME_SAFE_RE = re.compile(r"\A[A-Za-z0-9_.\-\[\]]{1,48}\Z")
_PLACEHOLDER_RE = re.compile(r"\{[^{}]+\}|<[^<>]+>|(?:^|[/=:#]):[A-Za-z_][\w-]*")
# 严格识别查询串/锚点中的未展开参数模板占位符（如 ?id={id} / ?id=<id> / ?id=:id / #item={id}），
# 绝不误拦 SSTI 双花括号（{{7*7}}）或 XSS HTML 标签（<script> / <img ...> / <svg/...>）。
_QUERY_TEMPLATE_PLACEHOLDER_RE = re.compile(
    r"(?:(?<!\{)\{[A-Za-z_][A-Za-z0-9_.-]{0,48}(?::[A-Za-z_][A-Za-z0-9_.-]{0,24})?\}(?!\})"
    r"|<(?!(?:script|img|svg|iframe|body|div|span|a|p|b|i|br|hr|h[1-6]|input|form|style|link|meta|object|embed|details|video|audio|math|title|textarea|select|button)\b)[A-Za-z_][A-Za-z0-9_.-]{0,32}(?::[A-Za-z_][A-Za-z0-9_.-]{0,24})?>"
    r"|(?:^|[?&#=]):[A-Za-z_][A-Za-z0-9_-]{0,48}(?=$|[&#/]))",
    re.I,
)

ID_SEG_RE = re.compile(
    r"\A(?!(?:[vV]\d+(?:\.\d+)*)\Z)(?:"
    r"[0-9]+|"
    r"[0-9a-fA-F]{16,64}|"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
    # ULID：26 位 Crockford Base32，首字符按规范为 48-bit 时间戳最高位 [0-7]，且同时含字母与数字
    r"(?=[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}\Z)"
    r"(?=[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]*[A-HJKMNP-TV-Za-hjkmnp-tv-z])"
    r"[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}|"
    # CUID/KSUID：24~27 位字母数字混合且至少 4 位数字
    r"(?=[A-Za-z0-9]{24,27}\Z)(?=(?:[A-Za-z0-9]*[0-9]){4})"
    r"(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{24,27}|"
    # NanoID：21 位字母数字/下划线/连字符混合串且至少含 2 位数字与字母，排除带单尾号版本号的路由段
    r"(?=[A-Za-z0-9_-]{21}\Z)(?=(?:[A-Za-z0-9_-]*[0-9]){2})(?=[A-Za-z0-9_-]*[A-Za-z])"
    r"[A-Za-z0-9_-]{21}|"
    r"[A-Za-z][A-Za-z0-9]{0,7}[-_](?=[A-Za-z0-9_-]*[0-9])[A-Za-z0-9_-]{1,24}|"
    r"[A-Z]{1,4}[0-9]{2,16}|"
    r"<[^/<>]+>|\{[^/{}]+\}|:[A-Za-z_][A-Za-z0-9_-]*"
    r")\Z"
)
STATIC_EXT_RE = re.compile(r"\.(?:js|css|png|svg|ico|map|json|xml|txt|woff2?|ttf|eot|jpg|jpeg|gif|webp)\Z", re.I)


def sanitize_param_names(values, *, max_items=12):
    """整串白名单清洗参数名；不匹配整条丢弃，去重后最多保留 max_items 个。"""
    if max_items is None or max_items <= 0:
        return []
    if values is None or isinstance(values, (bytes, bytearray)):
        return []
    if isinstance(values, str):
        items = (values,)
    else:
        try:
            items = iter(values)
        except TypeError:
            return []
    out, seen = [], set()
    for val in items:
        if not isinstance(val, str):
            continue
        if not _PARAM_NAME_SAFE_RE.fullmatch(val):
            continue
        if val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) >= max_items:
                break
    return out


def extract_named_query_keys(query):
    """仅从含 '=' 的 query 片段提取参数名，忽略 ?TOKEN 这类无等号裸票据。"""
    keys = []
    for part in str(query or "").split("&"):
        if "=" not in part:
            continue
        raw_k = part.split("=", 1)[0]
        try:
            k = urllib.parse.unquote_plus(raw_k)
        except Exception:                                         # noqa: BLE001
            continue
        if k:
            keys.append(k)
    return keys


def _coerce_file_input_flag(value):
    """把外部/导入记录里的 has_file_input 严格转为布尔，避免字符串 "false" 被当真。"""
    if value is True:
        return True
    if isinstance(value, str) and value.strip().lower() in ("1", "true", "yes", "on"):
        return True
    return False


_FORM_DEFAULT_SENSITIVE_RE = re.compile(
    r"(password|passwd|pwd|secret|token|csrf|xsrf|nonce|auth|jwt|session|cookie|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|sig(?:nature)?|hash|bearer)",
    re.I,
)

ALLOWED_PARAM_TYPES = frozenset({"integer", "number", "boolean", "string", "array", "object"})
_HEADER_NAME_SAFE_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9-]{1,47}\Z")
_BOILERPLATE_REQ_HEADERS = frozenset({
    "accept", "accept-charset", "accept-encoding", "accept-language",
    "cache-control", "connection", "content-length", "content-type",
    "cookie", "dnt", "expect", "host", "if-match", "if-modified-since",
    "if-none-match", "keep-alive", "origin", "pragma", "priority",
    "referer", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
    "te", "trailer", "transfer-encoding", "upgrade", "upgrade-insecure-requests",
    "user-agent", "via",
})
_GRAPHQL_OP_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,63}\Z")


def sanitize_param_types(raw_types, *, allowed_names=None, max_items=16):
    """清洗参数类型映射（仅保留合法参数名与 6 类 JSON Schema 基础类型）。"""
    if not isinstance(raw_types, dict) or max_items is None or max_items <= 0:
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
        if vt in ("int", "long"):
            vt = "integer"
        elif vt in ("float", "double", "decimal"):
            vt = "number"
        elif vt == "bool":
            vt = "boolean"
        elif vt == "str":
            vt = "string"
        elif vt == "list":
            vt = "array"
        elif vt in ("dict", "map"):
            vt = "object"
        if vt in ALLOWED_PARAM_TYPES:
            out[ks[0]] = vt
    return out


def sanitize_header_names(raw_headers, *, max_items=8):
    """清洗非标准/鉴权请求头名称列表（剥离常规浏览器样板头，绝不保留任何头值）。"""
    if max_items is None or max_items <= 0 or raw_headers is None:
        return []
    if isinstance(raw_headers, dict):
        items = list(raw_headers.keys())
    elif isinstance(raw_headers, str):
        items = [raw_headers]
    else:
        try:
            items = list(raw_headers)
        except TypeError:
            return []
    out, seen = [], set()
    for raw_h in items:
        if not isinstance(raw_h, str):
            continue
        h = raw_h.strip()
        if not _HEADER_NAME_SAFE_RE.fullmatch(h):
            continue
        low = h.lower()
        if low in _BOILERPLATE_REQ_HEADERS or low.startswith("sec-"):
            continue
        if low not in seen:
            seen.add(low)
            canon = "-".join(p.capitalize() for p in h.split("-")) if h.islower() else h
            out.append(canon)
            if len(out) >= max_items:
                break
    return out


_BODY_SKELETON_MAX_DEPTH = 6
_BODY_SKELETON_MAX_NODES = 96
_BODY_SKELETON_MAX_KEYS = 24
_BODY_SKELETON_MAX_LEAVES = 32
_GRAPHQL_QUERY_MAX_CHARS = 2000
_GQL_QUERY_TEXT_RE = re.compile(r"\A\s*(?:query|mutation|subscription|\{)", re.I)
_GQL_STRING_LITERAL_RE = re.compile(r'"""(?:\\.|[^\\])*?"""|"(?:\\.|[^"\\])*"')


def structured_mutation_enabled() -> bool:
    """回滚开关：FX_STRUCTURED_MUTATION=0 时退回旧扁平参数载荷行为。"""
    return os.environ.get("FX_STRUCTURED_MUTATION", "1").strip() != "0"


def json_pointer_escape(token) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def json_pointer_unescape(token) -> str:
    return str(token).replace("~1", "/").replace("~0", "~")


def parse_json_pointer(pointer) -> list[str] | None:
    """严格解析 RFC 6901 JSON Pointer；空串表示根节点，非法输入返回 None。"""
    if not isinstance(pointer, str):
        return None
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        return None
    raw_tokens = pointer.split("/")[1:]
    if len(raw_tokens) > _BODY_SKELETON_MAX_DEPTH + 2:
        return None
    out = []
    for tok in raw_tokens:
        if re.search(r"~(?![01])", tok):
            return None
        out.append(json_pointer_unescape(tok))
    return out


def json_pointer_get(obj, pointer, default=None):
    tokens = parse_json_pointer(pointer)
    if tokens is None:
        return default
    cur = obj
    for tok in tokens:
        if isinstance(cur, dict) and tok in cur:
            cur = cur[tok]
        elif isinstance(cur, list) and re.fullmatch(r"0|[1-9][0-9]*", tok):
            idx = int(tok)
            if idx >= len(cur):
                return default
            cur = cur[idx]
        else:
            return default
    return cur


def _json_pointer_set_inplace(obj, tokens, value) -> bool:
    if not tokens:
        return False
    cur = obj
    for idx, tok in enumerate(tokens[:-1]):
        if isinstance(cur, dict):
            if tok not in cur or not isinstance(cur[tok], (dict, list)):
                return False
            cur = cur[tok]
        elif isinstance(cur, list) and re.fullmatch(r"0|[1-9][0-9]*", tok):
            pos = int(tok)
            if pos >= len(cur) or not isinstance(cur[pos], (dict, list)):
                return False
            cur = cur[pos]
        else:
            return False
    last = tokens[-1]
    if isinstance(cur, dict):
        cur[last] = value
        return True
    if isinstance(cur, list) and re.fullmatch(r"0|[1-9][0-9]*", last):
        pos = int(last)
        if pos < len(cur):
            cur[pos] = value
            return True
        if pos == len(cur) and pos <= _BODY_SKELETON_MAX_KEYS:
            cur.append(value)
            return True
    return False


def json_pointer_set(obj, pointer, value):
    """返回深拷贝后的新对象并原位替换目标叶节点；非法指针/路径返回 None。"""
    tokens = parse_json_pointer(pointer)
    if tokens is None or not isinstance(obj, (dict, list)):
        return None
    cloned = copy.deepcopy(obj)
    if not _json_pointer_set_inplace(cloned, tokens, value):
        return None
    return cloned


def _skeleton_scalar_placeholder(value, *, preserve_safe_scalars: bool = False):
    if isinstance(value, bool):
        return value if preserve_safe_scalars else True
    if isinstance(value, int):
        if preserve_safe_scalars and abs(value) <= 1_000_000:
            return value
        return 1
    if isinstance(value, float):
        if preserve_safe_scalars and abs(value) <= 1_000_000:
            return value
        return 1.0
    if isinstance(value, str):
        return "1"
    return None


def sanitize_graphql_query_text(raw_query) -> str:
    """保留 GraphQL 查询结构（操作名/变量声明/字段选择），剔除注释、控制字符与字符串字面量（含截断未闭合引号）。"""
    if not isinstance(raw_query, str):
        return ""
    bounded = raw_query[: _GRAPHQL_QUERY_MAX_CHARS * 2]
    filtered = "".join(ch for ch in bounded if ch in "\n\r\t" or 0x20 <= ord(ch) < 0x7F)
    out_parts: list[str] = []
    i = 0
    n = len(filtered)
    while i < n:
        if filtered.startswith('"""', i):
            end = filtered.find('"""', i + 3)
            while end != -1 and filtered[end - 1] == "\\":
                end = filtered.find('"""', end + 1)
            out_parts.append('"parallax"')
            i = (end + 3) if end != -1 else n
            continue
        ch = filtered[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if filtered[j] == "\\":
                    j += 2
                    continue
                if filtered[j] == '"':
                    j += 1
                    break
                j += 1
            out_parts.append('"parallax"')
            i = j
            continue
        if ch == "#":
            nl = filtered.find("\n", i + 1)
            cr = filtered.find("\r", i + 1)
            candidates = [pos for pos in (nl, cr) if pos != -1]
            i = (min(candidates) + 1) if candidates else n
            out_parts.append(" ")
            continue
        out_parts.append(ch)
        i += 1
    text = re.sub(r"\s+", " ", "".join(out_parts)).strip()
    if len(text) > _GRAPHQL_QUERY_MAX_CHARS:
        text = text[:_GRAPHQL_QUERY_MAX_CHARS].rstrip()
    return text


def build_body_skeleton(raw_obj, *, preserve_graphql_query: bool = True,
                        preserve_safe_scalars: bool = False) -> dict | list | None:
    """将任意 JSON 请求体替换为脱敏类型骨架（不保留任何原始敏感字符串值），并限制深度/键数。"""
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
                if not isinstance(key, str) or not key:
                    continue
                clean_key = "".join(ch for ch in key if 0x20 <= ord(ch) < 0x7F)[:64]
                if not clean_key:
                    continue
                if (
                    preserve_graphql_query
                    and clean_key.lower() == "query"
                    and isinstance(val, str)
                    and _GQL_QUERY_TEXT_RE.match(val)
                ):
                    out[clean_key] = sanitize_graphql_query_text(val)
                elif isinstance(val, (dict, list)):
                    child = _walk(val, depth + 1)
                    if child is not None:
                        out[clean_key] = child
                else:
                    out[clean_key] = _skeleton_scalar_placeholder(val, preserve_safe_scalars=preserve_safe_scalars)
            return out
        if isinstance(node, list):
            if not node:
                return []
            if isinstance(node[0], (dict, list)):
                child = _walk(node[0], depth + 1)
                return [child] if child is not None else []
            return [_skeleton_scalar_placeholder(node[0], preserve_safe_scalars=preserve_safe_scalars)]
        return _skeleton_scalar_placeholder(node, preserve_safe_scalars=preserve_safe_scalars)

    built = _walk(raw_obj, 0)
    if not isinstance(built, (dict, list)):
        return None
    return built


def sanitize_body_skeleton(raw_skeleton, *, preserve_graphql_query: bool = True) -> dict | list | None:
    """校验外部传入的 body_skeleton 并统一转换为脱敏类型骨架（保留安全的数值/布尔默认值，字符串一律占位化）。"""
    return build_body_skeleton(
        raw_skeleton, preserve_graphql_query=preserve_graphql_query,
        preserve_safe_scalars=True,
    )


def extract_leaf_pointers(skeleton, *, max_leaves: int = _BODY_SKELETON_MAX_LEAVES) -> list[str]:
    """按确定性顺序提取叶节点 JSON Pointer 清单（空容器或标量均作为叶节点）。"""
    out: list[str] = []
    limit = max(1, int(max_leaves or _BODY_SKELETON_MAX_LEAVES))

    def _walk(node, prefix):
        if len(out) >= limit:
            return
        if isinstance(node, dict) and node:
            for key, val in node.items():
                if len(out) >= limit:
                    return
                _walk(val, prefix + "/" + json_pointer_escape(key))
        elif isinstance(node, list) and node:
            for idx, val in enumerate(node):
                if len(out) >= limit:
                    return
                _walk(val, prefix + "/" + str(idx))
        else:
            out.append(prefix or "/")

    _walk(skeleton, "")
    return out


def body_leaf_param_names(body_leaf_pointers, *, max_items: int = 32) -> list[str]:
    """从叶节点指针清单提取末段参数名（去重保序），供参数差分候选并集复用。"""
    out = []
    for ptr in body_leaf_pointers or ():
        tokens = parse_json_pointer(ptr)
        if not tokens:
            continue
        name = tokens[-1]
        if re.fullmatch(r"0|[1-9][0-9]*", name) and len(tokens) >= 2:
            name = tokens[-2]
        clean = sanitize_param_names([name], max_items=1)
        if clean and clean[0] not in out:
            out.append(clean[0])
            if len(out) >= max_items:
                break
    return out


def resolve_body_skeleton_pointer(body_skeleton, param_or_pointer, *, leaf_pointers=None):
    """按叶节点指针或参数末段名定位要替换的 JSON Pointer；找不到返回空串。"""
    if not isinstance(body_skeleton, (dict, list)):
        return ""
    ptrs = list(leaf_pointers or ()) or extract_leaf_pointers(body_skeleton)
    if isinstance(param_or_pointer, str) and param_or_pointer.startswith("/"):
        if param_or_pointer in ptrs or parse_json_pointer(param_or_pointer) is not None:
            return param_or_pointer
        return ""
    target = str(param_or_pointer or "").strip()
    if not target:
        return ""
    matches = []
    for ptr in ptrs:
        tokens = parse_json_pointer(ptr)
        if not tokens:
            continue
        if tokens[-1] == target:
            matches.append(ptr)
        elif re.fullmatch(r"0|[1-9][0-9]*", tokens[-1]) and len(tokens) >= 2 and tokens[-2] == target:
            parent_ptr = "/" + "/".join(json_pointer_escape(t) for t in tokens[:-1])
            parent_val = json_pointer_get(body_skeleton, parent_ptr)
            if isinstance(parent_val, list) and all(not isinstance(x, (dict, list)) for x in parent_val):
                matches.append(parent_ptr)
            else:
                matches.append(ptr)
    if matches:
        return matches[0]
    if isinstance(body_skeleton, dict) and target in body_skeleton and not isinstance(body_skeleton[target], (dict, list)):
        return "/" + json_pointer_escape(target)
    return ""


def mutate_body_skeleton(skeleton, param_or_pointer, value, *, leaf_pointers=None):
    """深拷贝骨架后仅替换目标叶节点；返回 (new_skeleton, pointer) 或 (None, "")。"""
    pointer = resolve_body_skeleton_pointer(skeleton, param_or_pointer, leaf_pointers=leaf_pointers)
    if not pointer:
        return None, ""
    mutated = json_pointer_set(skeleton, pointer, value)
    if mutated is None:
        return None, ""
    return mutated, pointer


def body_skeleton_is_nested(skeleton) -> bool:
    """仅当骨架含嵌套对象/对象数组时视为需要结构保真变异；纯扁平接口保持原有扁平行为。"""
    if isinstance(skeleton, list):
        return any(isinstance(x, (dict, list)) for x in skeleton)
    if not isinstance(skeleton, dict):
        return False
    for val in skeleton.values():
        if isinstance(val, dict):
            return True
        if isinstance(val, list) and any(isinstance(x, (dict, list)) for x in val):
            return True
    return False


def build_structured_write_payload(contract, param_or_pointer, value):
    """从请求合同 body_skeleton 生成结构保真载荷；扁平接口/无骨架/无法定位返回 None。"""
    if not structured_mutation_enabled():
        return None, ""
    if not isinstance(contract, dict):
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
        ptrs = gql_op.get("leaf_pointers") if isinstance(gql_op, dict) else None
    return mutate_body_skeleton(skeleton, param_or_pointer, value, leaf_pointers=ptrs)


def sanitize_graphql_op(raw_op):
    """清洗 GraphQL 操作契约摘要，保留 query/mutation、操作名、参数类型及结构保真骨架。"""
    if not isinstance(raw_op, dict):
        return None
    kind = str(raw_op.get("kind") or "").strip().lower()
    name = str(raw_op.get("name") or "").strip()
    if kind not in ("query", "mutation") or not _GRAPHQL_OP_NAME_RE.fullmatch(name):
        return None
    args_clean = sanitize_param_types(raw_op.get("args"), max_items=12)
    out = {"kind": kind, "name": name}
    if args_clean:
        out["args"] = args_clean
    query = sanitize_graphql_query_text(raw_op.get("query"))
    if query:
        out["query"] = query
    raw_skeleton = raw_op.get("body_skeleton")
    skeleton = None
    if isinstance(raw_skeleton, (dict, list)):
        skeleton = sanitize_body_skeleton(raw_skeleton, preserve_graphql_query=True)
    elif query:
        raw_vars = raw_op.get("variables_skeleton", raw_op.get("variables"))
        variables = build_body_skeleton(raw_vars) if raw_vars is not None else {}
        if variables is None:
            variables = {}
        skeleton = {"query": query, "variables": variables}
    if isinstance(skeleton, (dict, list)) and skeleton:
        out["body_skeleton"] = skeleton
        out["leaf_pointers"] = extract_leaf_pointers(skeleton)
    raw_vars = raw_op.get("variables_skeleton")
    if isinstance(raw_vars, dict) and raw_vars:
        clean_vars = build_body_skeleton(raw_vars)
        if isinstance(clean_vars, dict) and clean_vars:
            out["variables_skeleton"] = clean_vars
    return out


def typed_default_value(param_name, *, param_types=None, form_defaults=None, as_json=False, fallback="1"):
    """按契约 param_types 与 form_defaults 生成无害类型化默认值，避免强类型 JSON 接口因字符串 '1' 返回 422。"""
    p = str(param_name or "").strip()
    fdefs = form_defaults if isinstance(form_defaults, dict) else {}
    ptypes = param_types if isinstance(param_types, dict) else {}
    ptype = str(ptypes.get(p) or "").strip().lower()
    has_def = p in fdefs and isinstance(fdefs.get(p), str) and bool(fdefs[p].strip())
    raw_def = fdefs[p].strip() if has_def else ""

    if not as_json:
        if has_def:
            return raw_def
        if ptype == "boolean":
            return "true"
        return fallback

    if ptype == "integer":
        if has_def:
            try:
                return int(raw_def)
            except ValueError:
                pass
        return 1
    if ptype == "number":
        if has_def:
            try:
                return float(raw_def)
            except ValueError:
                pass
        return 1.0
    if ptype == "boolean":
        if has_def:
            low = raw_def.lower()
            if low in ("false", "0", "no", "off"):
                return False
            if low in ("true", "1", "yes", "on"):
                return True
        return True
    if ptype == "array":
        return []
    if ptype == "object":
        return {}
    if has_def:
        return raw_def
    return fallback


def _sanitize_contract_form_defaults(raw_defaults):
    if not isinstance(raw_defaults, dict):
        return {}
    out = {}
    for raw_k, raw_v in raw_defaults.items():
        if len(out) >= 12:
            break
        ks = sanitize_param_names([raw_k], max_items=1)
        if not ks or _FORM_DEFAULT_SENSITIVE_RE.search(ks[0]):
            continue
        if not isinstance(raw_v, str):
            continue
        vs = raw_v.strip()
        if not vs or len(vs) > 64 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in vs):
            continue
        out[ks[0]] = vs
    return out


def build_request_contract(ep, *, method=None, allow_method_mismatch=False):
    """按 (endpoint, method) 严格构建请求合同；方法不匹配时不借用其它方法字段。"""
    ep_dict = ep if isinstance(ep, dict) else {}
    ep_method = str(ep_dict.get("method") or "GET").upper()
    req_method = str(method or ep_method or "GET").upper()
    url = str(ep_dict.get("url") or ep_dict.get("endpoint") or "")
    url_query_keys = []
    if url:
        try:
            q = urllib.parse.urlsplit(url).query
            url_query_keys = extract_named_query_keys(q)
        except ValueError:
            url_query_keys = []

    if not allow_method_mismatch and ep_method != req_method:
        # 方法不匹配时禁止跨方法继承 body_params/query_params；仅提取目标 URL 自带的命名查询键
        return {
            "method": req_method,
            "content_type": "",
            "query_params": sanitize_param_names(url_query_keys),
            "body_params": [],
            "path_params": [],
            "has_file_input": False,
            "file_fields": [],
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

    query_params = sanitize_param_names(q_raw)
    body_params = b_clean if req_method in WRITE_METHODS else []
    path_params = p_clean

    file_fields = sanitize_param_names(ep_dict.get("file_fields"), max_items=8)
    is_write = req_method in WRITE_METHODS
    has_file_input = is_write and (
        _coerce_file_input_flag(ep_dict.get("has_file_input"))
        or bool(file_fields)
    )

    req_ct_raw = str(ep_dict.get("request_content_type") or "").split(";")[0].strip().lower()
    enc_raw = str(ep_dict.get("encoding") or "").strip().lower()
    if req_ct_raw and re.fullmatch(r"[a-z0-9.+_-]+/[a-z0-9.+_-]+", req_ct_raw):
        content_type = req_ct_raw
    elif enc_raw == "json":
        content_type = "application/json"
    elif enc_raw == "form":
        content_type = "application/x-www-form-urlencoded"
    elif is_write and has_file_input:
        content_type = "multipart/form-data"
    elif is_write and ep_dict.get("form_page") and not has_file_input:
        content_type = "application/x-www-form-urlencoded"
    else:
        content_type = ""

    contract = {
        "method": req_method,
        "content_type": content_type,
        "query_params": query_params,
        "body_params": body_params,
        "path_params": path_params,
        "has_file_input": has_file_input,
        "file_fields": file_fields if is_write else [],
        "json_like": bool(ep_dict.get("json_like")),
    }
    clean_defaults = _sanitize_contract_form_defaults(ep_dict.get("form_defaults"))
    if clean_defaults:
        contract["form_defaults"] = clean_defaults
    if is_write and ep_dict.get("accepts_xml") is True:
        contract["accepts_xml"] = True
    allowed_type_keys = set(query_params) | set(body_params) | set(path_params)
    clean_ptypes = sanitize_param_types(
        ep_dict.get("param_types"),
        allowed_names=(allowed_type_keys if allowed_type_keys else None),
    )
    if clean_ptypes:
        contract["param_types"] = clean_ptypes
    clean_headers = sanitize_header_names(ep_dict.get("header_params"))
    if clean_headers:
        contract["header_params"] = clean_headers
    gql_op = sanitize_graphql_op(ep_dict.get("graphql_op"))
    if gql_op is not None and is_write:
        contract["graphql_op"] = gql_op
    if is_write:
        raw_skel = ep_dict.get("body_skeleton")
        if not isinstance(raw_skel, (dict, list)) and isinstance(gql_op, dict):
            raw_skel = gql_op.get("body_skeleton")
        if isinstance(raw_skel, (dict, list)):
            clean_skel = sanitize_body_skeleton(raw_skel, preserve_graphql_query=True)
            if isinstance(clean_skel, (dict, list)) and clean_skel:
                contract["body_skeleton"] = clean_skel
                contract["body_leaf_pointers"] = extract_leaf_pointers(clean_skel)
    return contract


has_ambiguous_url_syntax = _slot_asserts.has_ambiguous_url_syntax
url_origin = _slot_asserts.url_origin


def url_path(url):
    """安全提取 URL 路径。"""
    try:
        return urllib.parse.urlsplit(str(url or "")).path or "/"
    except ValueError:
        return str(url or "/")


def has_placeholders(url):
    """判断 URL（含路径、查询与锚点）是否仍包含未绑定占位符。"""
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
        joined = urllib.parse.unquote(parts.path + "?" + parts.query + "#" + parts.fragment)
    except ValueError:
        joined = str(url or "")
    return bool(_PLACEHOLDER_RE.search(joined))


def has_unexpanded_query_placeholder(url):
    """判断 URL 的 query/fragment 中是否含未展开模板占位符（保留 SSTI {{...}} 与 XSS HTML 标签）。"""
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
        qf = urllib.parse.unquote((parts.query or "") + ("#" + parts.fragment if parts.fragment else ""))
    except ValueError:
        return False
    if not qf:
        return False
    return bool(_QUERY_TEMPLATE_PLACEHOLDER_RE.search(qf))


def method_matches_task(task_method, actual_method):
    """校验实际请求方法是否符合任务声明方法（live 执行、控制项与证据重放共用）。

    - VIEW 归一化为 GET；
    - GET 任务放行只读安全方法（GET / HEAD / OPTIONS / VIEW），拒绝写方法；
    - 写方法任务（POST / PUT / PATCH / DELETE）要求严格相等。
    """
    tm = str(task_method or "").strip().upper()
    am = str(actual_method or "").strip().upper()
    if not tm or not am:
        return False
    tm_norm = "GET" if tm == "VIEW" else tm
    if tm_norm == "GET":
        return am in ("GET", "HEAD", "OPTIONS", "VIEW")
    return am == tm_norm


def id_positions(path):
    """返回路径段中疑似对象 ID 的索引位置列表（单一真相源：统一复用 looks_like_object_id）。"""
    segments = [s for s in str(path or "").split("/") if s]
    return [i for i, seg in enumerate(segments) if looks_like_object_id(seg)]


def trailing_id(path):
    """判断路径末段是否为对象 ID。"""
    segments = [s for s in str(path or "").split("/") if s]
    positions = id_positions(path)
    return bool(positions and positions[-1] == len(segments) - 1)


def segment_after_id(path):
    """返回路径中最后一个对象 ID 之后的子路径段（若存在）。"""
    segments = [s for s in str(path or "").split("/") if s]
    positions = id_positions(path)
    if positions and positions[-1] + 1 < len(segments):
        return segments[positions[-1] + 1]
    return ""


# 单一真相源：对象 ID 段词法统一复用 ID_SEG_RE（含现代 ULID/CUID/NanoID 分支）。
_STRICT_OBJECT_ID_RE = ID_SEG_RE


def is_safe_path_segment(segment):
    """拒绝含路径穿越、分隔符、控制字符或首尾空白的歧义路径段（含百分号解码后检查）。"""
    if not isinstance(segment, str) or not segment:
        return False
    # 必须先校验原始未裁剪字符串：防止前导/尾随 \t、\n、\r 等控制字符被 strip 掩盖
    if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in segment):
        return False
    if segment != segment.strip():
        return False
    seg = segment
    if seg in (".", ".."):
        return False
    if "/" in seg or "\\" in seg:
        return False
    try:
        dec = urllib.parse.unquote(seg)
        dec2 = urllib.parse.unquote(dec)
    except Exception:                                             # noqa: BLE001
        return False
    for cand in (dec, dec2):
        if not cand or cand != cand.strip() or cand in (".", "..") or ".." in cand:
            return False
        if "/" in cand or "\\" in cand:
            return False
        if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in cand):
            return False
    return True


def looks_like_object_id(segment):
    """判断单个路径段是否像明确对象标识（数字/UUID/长十六进制/带分隔符编码/大写编号/占位符）。

    排除普通小写词+数字路由名（如 report1/step2/v2）、普通资源/动作名、静态扩展名及路径穿越段。
    """
    if not is_safe_path_segment(segment):
        return False
    seg = segment.strip()
    if re.fullmatch(r"[vV]\d+(?:\.\d+)*", seg):
        return False
    if "." in seg and not _STRICT_OBJECT_ID_RE.fullmatch(seg):
        return False
    return bool(_STRICT_OBJECT_ID_RE.fullmatch(seg))


def same_family_segments(segs_a, segs_b):
    """判断两组路径段是否属于同一资源族：
    - 段数一致且 >= 2；
    - 全部路径段均安全（无穿越/分隔符歧义）；
    - 至少保留 1 个相同的非对象 ID 静态资源段（禁止 ['1','2'] vs ['1','3'] 误判同族）；
    - 所有差异段两侧均为明确对象 ID。
    """
    if not isinstance(segs_a, (list, tuple)) or not isinstance(segs_b, (list, tuple)):
        return False
    if len(segs_a) != len(segs_b) or len(segs_a) < 2:
        return False
    if not all(is_safe_path_segment(s) for s in segs_a) or not all(is_safe_path_segment(s) for s in segs_b):
        return False
    diff_indices = [idx for idx, (sa, sb) in enumerate(zip(segs_a, segs_b)) if sa != sb]
    if not diff_indices or len(diff_indices) >= len(segs_a):
        return False
    has_common_static = any(
        sa == sb and not looks_like_object_id(sa)
        for sa, sb in zip(segs_a, segs_b)
    )
    if not has_common_static:
        return False
    return all(
        looks_like_object_id(segs_a[idx]) and looks_like_object_id(segs_b[idx])
        for idx in diff_indices
    )


def is_template_segment(segment):
    """判断单个路径段是否为路径模板占位符（{id}/<id>/:id）。"""
    if not isinstance(segment, str):
        return False
    s = segment.strip()
    return (
        (s.startswith("<") and s.endswith(">") and len(s) > 2)
        or (s.startswith("{") and s.endswith("}") and len(s) > 2)
        or (s.startswith(":") and len(s) > 1)
    )


def template_param_name(token):
    """提取路径模板占位符规范名称（支持 {id}/{id:int}/<id>/<int:id>/:id）。"""
    if not isinstance(token, str):
        return ""
    s = token.strip()
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if ":" in inner:
            inner = inner.split(":", 1)[0].strip()
        return inner
    if s.startswith("<") and s.endswith(">"):
        inner = s[1:-1].strip()
        if ":" in inner:
            inner = inner.rsplit(":", 1)[-1].strip()
        return inner
    if s.startswith(":") and len(s) > 1:
        return s[1:].strip()
    return s


def extract_template_object_constraints(task):
    """从任务及其所有授权/归属声明全量提取模板占位符绑定约束（跨来源冲突一律 fail-closed）。

    返回 (explicit_map, bound_obj, bound_param, invalid_schema)：
    - explicit_map: {param_name: expected_value}；
    - bound_obj: 唯一扁平 object_id 值（若存在且未绑定参数名）；
    - bound_param: 配套占位符名（若存在）；
    - invalid_schema: 字段类型非法、或不同来源给出冲突绑定值时置 True。
    """
    t = task if isinstance(task, dict) else {}
    sources = [t]
    sub = t.get("authorization_basis")
    if isinstance(sub, dict):
        sources.append(sub)

    explicit_map = {}
    flat_oids = set()
    lone_params = set()
    invalid_schema = False

    def _bind_param(pname, val):
        nonlocal invalid_schema
        if not pname or not val:
            invalid_schema = True
            return
        if pname in explicit_map and explicit_map[pname] != val:
            invalid_schema = True
            return
        explicit_map[pname] = val

    for src in sources:
        for map_key in ("object_bindings", "template_bindings", "bound_params"):
            if map_key in src and src[map_key] is not None:
                raw_m = src[map_key]
                if not isinstance(raw_m, dict):
                    invalid_schema = True
                    continue
                for k, v in raw_m.items():
                    kn = template_param_name(str(k)) if isinstance(k, str) else ""
                    vs = str(v).strip() if isinstance(v, (str, int)) and not isinstance(v, bool) else ""
                    _bind_param(kn, vs)
        # 兼容 dict 形式的 path_params（list 形式仅列参数名，不视作具体绑定值）
        raw_pp = src.get("path_params")
        if isinstance(raw_pp, dict):
            for k, v in raw_pp.items():
                kn = template_param_name(str(k)) if isinstance(k, str) else ""
                vs = str(v).strip() if isinstance(v, (str, int)) and not isinstance(v, bool) else ""
                _bind_param(kn, vs)

        src_oid = None
        if "object_id" in src and src.get("object_id") is not None:
            raw_oid = src.get("object_id")
            if isinstance(raw_oid, (str, int)) and not isinstance(raw_oid, bool) and str(raw_oid).strip():
                src_oid = str(raw_oid).strip()
            else:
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
            _bind_param(src_param, src_oid)
        elif src_oid is not None:
            flat_oids.add(src_oid)
        elif src_param is not None:
            lone_params.add(src_param)

    if len(flat_oids) > 1 or len(lone_params) > 1:
        invalid_schema = True
    bound_obj = None
    bound_param = None
    if len(flat_oids) == 1 and len(lone_params) == 1:
        _bind_param(next(iter(lone_params)), next(iter(flat_oids)))
    else:
        if len(flat_oids) == 1:
            bound_obj = next(iter(flat_oids))
        if len(lone_params) == 1:
            bound_param = next(iter(lone_params))

    return explicit_map, bound_obj, bound_param, invalid_schema


def related_parent_child_segments(req_segs, task_segs):
    """区分「父子资源 / 跨对象子资源」与「偏离目标端点」（纯路径结构判定，零词表）。

    返回关系标签：
      - "parent_of_target"  : 如 /api/projects/P-1 对应任务 /api/projects/P-1/notes
      - "child_of_target"   : 如 /api/projects/P-1/notes 对应任务 /api/projects/P-1
      - "parent_collection" : 如 /api/projects 对应任务 /api/projects/P-1
      - "sibling_parent"    : 如 /api/projects/P-2 对应任务 /api/projects/P-1/notes
      - "sibling_child"     : 如 /api/projects/P-2/notes 对应任务 /api/projects/P-1
      - None                : 非父子相关路径
    """
    if not isinstance(req_segs, (list, tuple)) or not isinstance(task_segs, (list, tuple)):
        return None
    if len(req_segs) < 2 or len(task_segs) < 2 or len(req_segs) == len(task_segs):
        return None
    if not all(is_safe_path_segment(s) for s in req_segs) or not all(is_safe_path_segment(s) for s in task_segs):
        return None
    if any(is_template_segment(s) or has_placeholders(s) for s in req_segs):
        return None
    if any(is_template_segment(s) or has_placeholders(s) for s in task_segs):
        return None

    req_shorter = len(req_segs) < len(task_segs)
    shorter, longer = (req_segs, task_segs) if req_shorter else (task_segs, req_segs)
    depth_diff = len(longer) - len(shorter)
    if depth_diff < 1 or depth_diff > 2:
        return None

    prefix = longer[:len(shorter)]
    exact_prefix = (prefix == list(shorter))
    family_prefix = (not exact_prefix) and same_family_segments(prefix, shorter)
    if not (exact_prefix or family_prefix):
        return None

    has_id_in_shorter = any(looks_like_object_id(s) for s in shorter)
    next_is_id = looks_like_object_id(longer[len(shorter)])
    if not (has_id_in_shorter or next_is_id):
        return None

    if req_shorter:
        if exact_prefix:
            return "parent_collection" if (not has_id_in_shorter and next_is_id) else "parent_of_target"
        return "sibling_parent"
    if exact_prefix:
        return "child_of_target"
    return "sibling_child"


def endpoint_check(request_url, task_endpoint):
    """比对实际请求 URL 与任务指定端点，供 L2 执行、控制项核销与证据重放复用。

    reason_code 取值：
      match / same_family / parent_child / scheme_mismatch / host_mismatch /
      target_path_mismatch / parse_error
    """
    result = {
        "assigned_url": str(task_endpoint or ""),
        "requested_path": "",
        "assigned_path": "",
        "reason_code": "missing_input",
    }
    if not request_url or not task_endpoint:
        return result
    parsed = []
    for raw, path_key in ((request_url, "requested_path"), (task_endpoint, "assigned_path")):
        try:
            text = str(raw)
            part = urllib.parse.urlsplit(text) if text.strip() else None
            if part is not None:
                result[path_key] = part.path
            parsed.append(part)
        except Exception:                                         # noqa: BLE001
            parsed.append(None)
    a, b = parsed
    if a is None or b is None:
        return result

    # 凡带 netloc 必须带 scheme（拒绝 //evil/x），凡带 scheme 必须带 netloc（拒绝 https:/items/7）；
    # 单侧缺 authority（相对路径 vs 绝对 URL）一律 fail-closed。
    if (a.netloc and not a.scheme) or (b.netloc and not b.scheme):
        result["reason_code"] = "scheme_mismatch"
        return result
    if (a.scheme and not a.netloc) or (b.scheme and not b.netloc):
        result["reason_code"] = "host_mismatch"
        return result
    a_has_auth = bool(a.scheme and a.netloc)
    b_has_auth = bool(b.scheme and b.netloc)
    if a_has_auth != b_has_auth:
        result["reason_code"] = "host_mismatch"
        return result
    if a.scheme and a.netloc and b.scheme and b.netloc:
        if has_ambiguous_url_syntax(str(request_url or "")) or has_ambiguous_url_syntax(str(task_endpoint or "")):
            result["reason_code"] = "host_mismatch"
            return result
        if a.scheme.lower() != b.scheme.lower():
            result["reason_code"] = "scheme_mismatch"
            return result

        def _authority(part):
            userinfo, sep, host = part.netloc.rpartition("@")
            return userinfo + sep + host.lower()

        if _authority(a) != _authority(b):
            result["reason_code"] = "host_mismatch"
            return result

    def _norm_path(pth):
        segs = []
        for seg in str(pth or "").split("/"):
            if seg in ("", "."):
                continue
            segs.append(seg)
        return "/" + "/".join(segs) if segs else "/"

    a_path = _norm_path(a.path)
    b_path = _norm_path(b.path)
    a_path = a_path[:-1] if a_path[-1:] == "/" else a_path
    b_path = b_path[:-1] if b_path[-1:] == "/" else b_path
    a_segs = [x for x in a_path.split("/") if x]
    b_segs = [x for x in b_path.split("/") if x]

    # 实际请求本身仍含未展开占位符（路径占位段，或查询串/锚点参数占位符如 ?id={id}）一律不得视为目标命中
    if any(is_template_segment(s) or has_placeholders(s) for s in a_segs) or has_unexpanded_query_placeholder(request_url):
        result["reason_code"] = "target_path_mismatch"
        return result

    if a_path == b_path:
        if any(is_template_segment(s) or has_placeholders(s) for s in b_segs):
            result["reason_code"] = "target_path_mismatch"
            return result
        if b.query:
            result["task_query"] = b.query
            result["request_query"] = a.query
        result["reason_code"] = "match"
        result["match_kind"] = "exact"
        return result

    def _seg_match(req_segs, tpl_segs):
        if len(req_segs) != len(tpl_segs):
            return False
        has_tpl = False
        for rs, ts in zip(req_segs, tpl_segs):
            if is_template_segment(ts):
                has_tpl = True
                if not is_safe_path_segment(rs) or is_template_segment(rs) or has_placeholders(rs):
                    return False
                continue
            if rs != ts:
                return False
        return has_tpl

    if _seg_match(a_segs, b_segs):
        if b.query:
            result["task_query"] = b.query
            result["request_query"] = a.query
        result["reason_code"] = "match"
        result["match_kind"] = "template"
        result["template_bindings"] = [
            (ts, rs) for rs, ts in zip(a_segs, b_segs)
            if is_template_segment(ts)
        ]
        return result

    if same_family_segments(a_segs, b_segs):
        result["reason_code"] = "same_family"
    else:
        rel = related_parent_child_segments(a_segs, b_segs)
        if rel:
            result["reason_code"] = "parent_child"
            result["path_relation"] = rel
        else:
            result["reason_code"] = "target_path_mismatch"
            if len(a_segs) == len(b_segs) and len(a_segs) >= 2:
                diff_idxs = [idx for idx, (sa, sb) in enumerate(zip(a_segs, b_segs)) if sa != sb]
                has_static = any(
                    sa == sb and not looks_like_object_id(sa)
                    for sa, sb in zip(a_segs, b_segs)
                )
                if (
                    len(diff_idxs) == 1
                    and has_static
                    and all(is_safe_path_segment(s) for s in b_segs)
                    and looks_like_object_id(b_segs[diff_idxs[0]])
                    and all(
                        is_safe_path_segment(s)
                        for idx, s in enumerate(a_segs)
                        if idx != diff_idxs[0]
                    )
                    and _is_safe_mutated_path_param_segment(a_segs[diff_idxs[0]])
                ):
                    result["single_id_seg_mutated"] = True
    return result


def _query_matches_fixed(expected_query, actual_query):
    """当任务或 support 端点声明固定 query（如 id=1）时，严格校验完整 query 参数一致。
    - 实际 query 键集合必须与固定声明键集合完全一致（拒绝附加额外参数，如 id=1&view=compact 拒绝匹配 id=1）；
    - 非占位符键值列表必须精确一致（含重复键顺序与空值）；
    - 占位符键（如 id={id}）要求实际 query 中存在对应键且每个值均非空且不含未展开占位符。
    """
    e_pairs = urllib.parse.parse_qsl(str(expected_query or ""), keep_blank_values=True)
    a_pairs = urllib.parse.parse_qsl(str(actual_query or ""), keep_blank_values=True)
    e_fixed = {}
    e_tpl_keys = set()
    e_all_keys = set()
    for ek, ev in e_pairs:
        e_all_keys.add(ek)
        if is_template_segment(ev) or has_placeholders(ev):
            e_tpl_keys.add(ek)
        else:
            e_fixed.setdefault(ek, []).append(ev)
    a_by_k = {}
    for ak, av in a_pairs:
        a_by_k.setdefault(ak, []).append(av)
    if set(a_by_k.keys()) != e_all_keys:
        return False
    for ek, e_vals in e_fixed.items():
        if ek in e_tpl_keys:
            continue
        if a_by_k.get(ek) != e_vals:
            return False
    for tk in e_tpl_keys:
        t_vals = a_by_k.get(tk)
        if not t_vals or any((not str(v).strip()) or is_template_segment(v) or has_placeholders(v) for v in t_vals):
            return False
        fixed_for_tk = e_fixed.get(tk)
        if fixed_for_tk:
            for fv in fixed_for_tk:
                if fv not in t_vals:
                    return False
    return True


def is_target_for_task(task, endpoint_check_result, *, method=None, check_task_method=True):
    """结合任务方法、攻击类型与任务级授权规则判断请求是否属于有效目标命中（单一真相源）。"""
    if not isinstance(endpoint_check_result, dict):
        return False
    rc = endpoint_check_result.get("reason_code")
    t = task if isinstance(task, dict) else {}
    if method is None:
        m = str(t.get("method") or "GET").strip().upper()
    else:
        m = str(method).strip().upper()
        if not m:
            return False
    task_m_raw = str(t.get("method") or "").strip().upper()
    if check_task_method and task_m_raw and method is not None:
        if not method_matches_task(task_m_raw, m):
            return False
    has_task_policy = bool(t.get("authorization_basis"))
    if rc == "match":
        if endpoint_check_result.get("match_kind") == "template":
            bindings = endpoint_check_result.get("template_bindings") or []
            if not bindings:
                return False
            explicit_map, bound_obj, bound_param, invalid_schema = extract_template_object_constraints(t)
            if invalid_schema:
                return False
            by_name = {}
            for tpl, val in bindings:
                pname = template_param_name(tpl)
                by_name.setdefault(pname, []).append(str(val))
            covered_names = set()
            if explicit_map:
                for pname, expected in explicit_map.items():
                    vals = by_name.get(pname)
                    if not vals or any(v != expected for v in vals):
                        return False
                    covered_names.add(pname)
            if bound_obj is not None:
                if bound_param:
                    vals = by_name.get(bound_param)
                    if not vals or any(v != bound_obj for v in vals):
                        return False
                    covered_names.add(bound_param)
                elif len(bindings) == 1:
                    only_name = template_param_name(bindings[0][0])
                    if str(bindings[0][1]) != bound_obj:
                        return False
                    covered_names.add(only_name)
                else:
                    # 多占位符模板出现未指名占位符的扁平 object_id，属歧义约束，一律拒绝
                    return False
            if (m in WRITE_METHODS or has_task_policy):
                all_names = {template_param_name(tpl) for tpl, _ in bindings}
                if not all_names or not all_names.issubset(covered_names):
                    return False
        task_q = endpoint_check_result.get("task_query")
        if task_q:
            atk_l = str(t.get("attack") or "").strip().lower()
            strict_query = (
                m in WRITE_METHODS
                or task_m_raw in WRITE_METHODS
                or has_task_policy
                or atk_l in ("state_change", "csrf", "mass_assignment")
            )
            if strict_query:
                req_q = str(endpoint_check_result.get("request_query") or "")
                if not _query_matches_fixed(task_q, req_q):
                    return False
        return True
    atk_l = str(t.get("attack") or "").strip().lower()
    if (
        structured_mutation_enabled()
        and not has_task_policy
        and atk_l in ("sqli", "ssti", "xss", "cmdi", "ssrf", "xxe", "crlf")
        and (
            rc == "same_family"
            or (rc == "target_path_mismatch" and endpoint_check_result.get("single_id_seg_mutated") is True)
        )
    ):
        rc_decl = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
        if m in ("GET", "HEAD", "OPTIONS") or bool(sanitize_param_names(rc_decl.get("path_params") or ())):
            return True
    if rc != "same_family":
        return False
    if m not in ("GET", "HEAD", "OPTIONS"):
        return False
    if atk_l != "idor":
        return False
    if has_task_policy:
        return False
    return True


def is_authz_observation_in_scope(task, endpoint_check_result, *, method=None):
    """越权观察入队路径放行判据：放行同端点 / 同资源族对象枚举 / 父子资源观察，拦截偏离端点与越权写。"""
    if not isinstance(endpoint_check_result, dict):
        return False
    rc = endpoint_check_result.get("reason_code")
    if rc not in ("match", "same_family", "parent_child"):
        return False
    t = task if isinstance(task, dict) else {}
    task_m_raw = str(t.get("method") or "").strip().upper()
    m = str(method if method is not None else (task_m_raw or "GET")).strip().upper()
    if not m:
        return False
    if task_m_raw and not method_matches_task(task_m_raw, m):
        return False
    if rc in ("same_family", "parent_child") and m in WRITE_METHODS:
        return False
    return True


def resolve_explicit_readback_urls(task, endpoint=None):
    """单一真相源：解析任务显式声明的同源状态回读 URL（支持相对路径、无前导斜杠相对路径及绝对同源 URL）。
    返回 (urls, from_readback_keys)：
    - 优先取 readback_url / read_url / read_page / state_url；
    - 否则取 support_endpoints（仅接受 list/tuple 容器，非容器安全忽略不抛 TypeError）；
    - 自动过滤含未展开占位符及跨 origin（或相对端点配绝对 origin）条目，统一保留顺序去重。
    """
    t = task if isinstance(task, dict) else {}
    ep = str(endpoint if endpoint is not None else (t.get("endpoint") or "")).strip()
    ep_origin = url_origin(ep)

    def _resolve_one(raw_u):
        if not isinstance(raw_u, str) or not raw_u.strip() or has_placeholders(raw_u):
            return None
        s_u = raw_u.strip()
        try:
            cand = urllib.parse.urljoin(ep, s_u) if ep else s_u
        except ValueError:
            return None
        cand_origin = url_origin(cand)
        if cand_origin != ep_origin:
            return None
        return cand

    def resolve_all(values):
        urls = []
        for value in values:
            url = _resolve_one(value)
            if url and url not in urls:
                urls.append(url)
        return urls

    readbacks = resolve_all(t.get(k) for k in ("readback_url", "read_url", "read_page", "state_url"))
    if readbacks:
        return readbacks, True
    support = t.get("support_endpoints")
    return resolve_all(support if isinstance(support, (list, tuple)) else ()), False


_HTML_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>", re.I | re.S)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_FORM_LABEL_SKIP_TYPES = frozenset({"hidden", "submit", "button", "reset", "image"})


def extract_html_visible_summary(raw_html, *, max_chars=160, redact_fn=None):
    """单一真相源：提取 HTML 页面可见文本摘要（去 script/style/注释/标签、解码实体、可选脱敏后截断）。"""
    if not isinstance(raw_html, str) or not raw_html.strip():
        return ""
    try:
        cap = max(16, int(max_chars))
    except (TypeError, ValueError):
        cap = 160
    no_js = _HTML_SCRIPT_STYLE_RE.sub(" ", raw_html)
    no_cm = _HTML_COMMENT_RE.sub(" ", no_js)
    plain = _HTML_TAG_RE.sub(" ", no_cm)
    plain = _html_mod.unescape(plain)
    plain = re.sub(r"\s+", " ", plain).strip()
    if not plain:
        return ""
    if callable(redact_fn):
        try:
            red = redact_fn(plain)
            plain = str(red if red is not None else "").strip()
        except Exception:                                         # noqa: BLE001
            return ""
    if not plain:
        return ""
    return (plain[: cap - 1].rstrip() + "…") if len(plain) > cap else plain


class _FormLabelHTMLParser(_html_parser.HTMLParser):
    """纯 HTML5 语义解析器：提取表单字段的 <label for> / 包裹型 <label> / placeholder / aria-label。"""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.labels_by_for: dict[str, str] = {}
        self.fields: list[dict] = []
        self._in_label = False
        self._cur_label_for = ""
        self._cur_label_parts: list[str] = []
        self._cur_label_field_indices: list[int] = []
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        t = (tag or "").lower()
        if t in ("script", "style"):
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        amap = {}
        for ak, av in (attrs or ()):
            if isinstance(ak, str):
                amap[ak.lower()] = "" if av is None else str(av)
        if t == "label":
            self._in_label = True
            self._cur_label_for = amap.get("for", "").strip()
            self._cur_label_parts = []
            self._cur_label_field_indices = []
        elif t in ("input", "textarea", "select"):
            itype = amap.get("type", "").strip().lower()
            if t == "input" and itype in _FORM_LABEL_SKIP_TYPES:
                return
            raw_name = amap.get("name", "").strip()
            names = sanitize_param_names([raw_name], max_items=1)
            if not names:
                return
            idx = len(self.fields)
            self.fields.append({
                "name": names[0],
                "id": amap.get("id", "").strip(),
                "placeholder": amap.get("placeholder", "").strip(),
                "aria_label": amap.get("aria-label", "").strip(),
                "title": amap.get("title", "").strip(),
                "wrapped_label": "",
            })
            if self._in_label:
                self._cur_label_field_indices.append(idx)

    def handle_endtag(self, tag):
        t = (tag or "").lower()
        if t in ("script", "style"):
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if t == "label" and self._in_label:
            txt = re.sub(r"\s+", " ", "".join(self._cur_label_parts)).strip(" :\t\r\n")
            if txt:
                if self._cur_label_for and self._cur_label_for not in self.labels_by_for:
                    self.labels_by_for[self._cur_label_for] = txt
                for fidx in self._cur_label_field_indices:
                    if 0 <= fidx < len(self.fields) and not self.fields[fidx]["wrapped_label"]:
                        self.fields[fidx]["wrapped_label"] = txt
            self._in_label = False
            self._cur_label_for = ""
            self._cur_label_parts = []
            self._cur_label_field_indices = []

    def handle_data(self, data):
        if self._skip_depth > 0 or not self._in_label or not data:
            return
        self._cur_label_parts.append(data)


def extract_html_form_labels(raw_html, *, max_fields=6, max_label_chars=48, redact_fn=None):
    """单一真相源：从 HTML 表单提取字段名到可读标签/占位符的通用语义映射（零业务词表）。"""
    if not isinstance(raw_html, str) or "<" not in raw_html:
        return {}
    try:
        f_cap = max(1, int(max_fields))
        c_cap = max(12, int(max_label_chars))
    except (TypeError, ValueError):
        f_cap, c_cap = 6, 48
    parser = _FormLabelHTMLParser()
    try:
        parser.feed(raw_html)
        parser.close()
    except Exception:                                             # noqa: BLE001
        return {}
    out: dict[str, str] = {}
    for f in parser.fields:
        fname = f["name"]
        if fname in out:
            continue
        bits: list[str] = []
        fid = f.get("id") or ""
        lbl = (parser.labels_by_for.get(fid) if fid else "") or f.get("wrapped_label") or ""
        for cand in (lbl, f.get("placeholder") or "", f.get("aria_label") or "", f.get("title") or ""):
            cleaned = re.sub(r"\s+", " ", str(cand or "")).strip(" :\t\r\n")
            if not cleaned:
                continue
            if any(cleaned.lower() == b.lower() or cleaned.lower() in b.lower() for b in bits):
                continue
            bits.append(cleaned)
            if len(bits) >= 2:
                break
        if not bits:
            continue
        joined = " / ".join(bits)
        if callable(redact_fn):
            try:
                red = redact_fn(joined)
                joined = str(red if red is not None else "").strip()
            except Exception:                                     # noqa: BLE001
                continue
        if not joined:
            continue
        out[fname] = (joined[: c_cap - 1].rstrip() + "…") if len(joined) > c_cap else joined
        if len(out) >= f_cap:
            break
    return out


# 透传 mvp/slot_asserts.py 的严格顶层 JSON 状态提取器，保持全仓口径一致。
_parse_status_value = _slot_asserts._parse_status_value
_extract_top_level_json_status = _slot_asserts._extract_top_level_json_status
extract_audit_status = _slot_asserts.extract_audit_status


def _is_safe_mutated_path_param_segment(segment) -> bool:
    """校验单段路径参数探测值：必须为单个非空编码路径段，解码后不含分隔符、路径穿越或控制字符。"""
    if not isinstance(segment, str) or not segment or segment != segment.strip():
        return False
    if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in segment):
        return False
    if "/" in segment or "\\" in segment or segment in (".", ".."):
        return False
    if is_template_segment(segment) or has_placeholders(segment):
        return False
    try:
        dec = urllib.parse.unquote(segment)
        dec2 = urllib.parse.unquote(dec)
    except Exception:                                             # noqa: BLE001
        return False
    for cand in (dec, dec2):
        if not cand or not cand.strip() or cand in (".", "..") or ".." in cand:
            return False
        if "/" in cand or "\\" in cand:
            return False
        if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in cand):
            return False
    return True


def path_param_targets(url, contract=None):
    """返回 URL 路径参数段候选 [(param_name, segment_index)]；仅基于占位符/契约声明的 path_params 或明确对象 ID 段。"""
    if not structured_mutation_enabled():
        return []
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return []
    raw_segs = parts.path.split("/")
    rc = contract if isinstance(contract, dict) else {}
    declared = sanitize_param_names(rc.get("path_params") or ())
    targets = []
    seen = set()
    for idx, seg in enumerate(raw_segs):
        if not seg or not is_template_segment(seg):
            continue
        name = template_param_name(seg)
        if name and name not in seen:
            seen.add(name)
            targets.append((name, idx))
    if declared:
        id_like = [
            idx for idx, seg in enumerate(raw_segs)
            if seg and (is_template_segment(seg) or looks_like_object_id(seg))
        ]
        for pos, name in enumerate(declared):
            if name in seen:
                continue
            idx = None
            if len(id_like) == len(declared):
                idx = id_like[pos]
            elif len(id_like) == 1 and len(declared) == 1:
                idx = id_like[0]
            elif pos < len(id_like):
                idx = id_like[pos]
            if idx is not None:
                seen.add(name)
                targets.append((name, idx))
    elif not targets:
        id_like = [idx for idx, seg in enumerate(raw_segs) if seg and looks_like_object_id(seg)]
        if len(id_like) == 1:
            targets.append(("id", id_like[0]))
    return targets


def mutate_url_path_param(url, contract, param_name, value):
    """将 URL 中对应 param_name 的路径段替换为 URL 编码后的检测值；非路径参数或空值返回 None。"""
    if not structured_mutation_enabled():
        return None
    if value is None or not str(value):
        return None
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return None
    pairs = path_param_targets(url, contract)
    name = str(param_name or "").strip()
    if not name:
        return None
    idx = next((i for n, i in pairs if n == name), None)
    if idx is None:
        # 显式声明了 path_params 但名称不同时，按路径模板/ID 顺序匹配仅允许完全一致名称
        return None
    segs = parts.path.split("/")
    if idx >= len(segs):
        return None
    encoded_seg = urllib.parse.quote(str(value), safe="")
    if not encoded_seg:
        return None
    segs[idx] = encoded_seg
    new_path = "/".join(segs)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


def rw_schema_diff_enabled() -> bool:
    """回滚开关：FX_RW_SCHEMA_DIFF=0 关闭读写 Schema 特权字段差分分析。"""
    return os.environ.get("FX_RW_SCHEMA_DIFF", "1").strip() != "0"


def _collect_declared_write_keys(write_contract: dict) -> set[str]:
    declared: set[str] = set()
    if not isinstance(write_contract, dict):
        return declared
    for k in (write_contract.get("body_params") or ()):
        if isinstance(k, str) and k.strip():
            declared.add(k.strip().lower())
    skel = write_contract.get("body_skeleton")
    if isinstance(skel, dict):
        def _walk_keys(obj, depth=0):
            if depth > 4:
                return
            if isinstance(obj, dict):
                for rk, rv in obj.items():
                    if isinstance(rk, str) and rk.strip():
                        declared.add(rk.strip().lower())
                    _walk_keys(rv, depth + 1)
            elif isinstance(obj, list) and obj:
                _walk_keys(obj[0], depth + 1)
        _walk_keys(skel)
    return declared


def compute_read_write_privilege_diff(read_samples: list, write_contract: dict) -> list[dict]:
    """D10: 对比读响应（GET JSON）与写请求契约，提取写表单未声明但读模型暴露的特权字段候选。"""
    if not rw_schema_diff_enabled():
        return []
    import evidence_assert as _ea
    declared = _collect_declared_write_keys(write_contract)
    out: list[dict] = []
    seen_norm: set[str] = set()
    for sample in (read_samples or ()):
        obj = sample
        if isinstance(sample, str) and sample.lstrip().startswith("{"):
            try:
                obj = json.loads(sample)
            except (ValueError, TypeError):
                obj = None
        if not isinstance(obj, dict):
            continue
        entries = _ea._collect_priv_fields_in_obj(obj, skip_echo=True)
        for nk, raw_k, val, _path in entries:
            if not nk or nk in seen_norm:
                continue
            if raw_k.strip().lower() in declared or nk in declared:
                continue
            # 跳过已经是高权值的字段
            if nk in _ea._MASS_ASSIGN_BOOL_KEYS and val is True:
                continue
            if isinstance(val, str) and val.strip().lower() in _ea._MASS_ASSIGN_HIGH_PRIV_ROLES:
                continue
            if nk in _ea._MASS_ASSIGN_BOOL_KEYS:
                inject_val: object = True
            elif nk in _ea._MASS_ASSIGN_NUMERIC_KEYS:
                inject_val = (int(val) + 1000) if isinstance(val, (int, float)) and not isinstance(val, bool) else 9999
            elif nk in ("role", "account_type", "user_type", "tier", "plan", "privilege"):
                inject_val = "admin"
            elif nk in ("roles", "permissions", "privileges", "groups"):
                inject_val = ["admin"]
            else:
                inject_val = "admin"
            seen_norm.add(nk)
            out.append({
                "field": raw_k,
                "norm_key": nk,
                "before_value": val,
                "inject_value": inject_val,
                "source": "rw_schema_diff",
            })
    return out
