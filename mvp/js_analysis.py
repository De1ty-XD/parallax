#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""前端 JS 静态分析：并发抓取同源 bundle，结合 jsluice 与自有规则提取端点、凭据与存储键。"""
import concurrent.futures, json, os, re, threading, urllib.parse
import sec_tools as _sec_tools
from http_common import fetch_guarded as _fetch_guarded

BIN = _sec_tools.BIN
MAX_OUTPUT, MAX_JS, WORKERS, FETCH_TIMEOUT, JSLUICE_TIMEOUT = 1800, 8, 4, 10, 45
MAX_JS_BYTES, _MIN_JS_BYTES, _HARD_MAX_JS_BYTES, MAX_HTML_BYTES = 3 * 1024 * 1024, 64 * 1024, 16 * 1024 * 1024, 2 * 1024 * 1024
MAX_ENDPOINTS, MAX_CREDS, MAX_COMMENTS = 60, 30, 10
UA = "Mozilla/5.0 (compatible; fx-js-scan/1.0)"

_SITE_OPENAPI_WRAPPER_JS_RE = re.compile(r"(?:^|/)(?:swagger-ui-init|swagger-initializer)(?:[-._][A-Za-z0-9_.-]*)?\.m?js$", re.I)
VENDOR_JS_ASSET_RE = re.compile(
    r"(?:^|/)(?:vendor|vendors|polyfill|polyfills|chunk-vendors|jquery|react(?:-dom)?|vue(?:\.runtime)?|angular|lodash|bootstrap|"
    r"swagger-ui(?:-bundle|-standalone-preset)?|redoc(?:\.standalone)?|graphiql)(?:[-._][A-Za-z0-9_.-]*)?\.(?:m?js|js\.map|map)$"
    r"|(?:^|/)(?:swagger-ui|graphiql|redoc)/[^/]+\.(?:m?js|js\.map|map)$", re.I,
)
_VENDOR_BANNER_HEAD_RE = re.compile(r"(?:redoc\.standalone\.js\.LICENSE|swagger-ui-(?:bundle|standalone-preset)\.js\.LICENSE|@license\s+React\b|jQuery\s+JavaScript\s+Library\s+v\d)", re.I)
_OPENAPI_EMBED_MARK_RE = re.compile(r"__redoc_state\s*=|SwaggerUIBundle\s*\(")


def get_max_js_bytes() -> int:
    raw = os.environ.get("FX_JS_MAX_BYTES")
    if raw is None or not str(raw).strip():
        return MAX_JS_BYTES
    try:
        return max(_MIN_JS_BYTES, min(_HARD_MAX_JS_BYTES, int(str(raw).strip())))
    except ValueError:
        return MAX_JS_BYTES


def js_tpl_base_strip_enabled() -> bool:
    return os.environ.get("FX_JS_TPL_BASE_STRIP", "1").strip() != "0"


def is_vendor_js_asset(url_or_path: str = "", body_head: str = "") -> bool:
    raw_u, raw_b = (url_or_path if isinstance(url_or_path, str) else ""), (body_head if isinstance(body_head, str) else "")
    path = ""
    if raw_u.strip():
        try:
            path = urllib.parse.urlsplit(raw_u.strip()).path or ""
        except ValueError:
            path = raw_u.strip().split("#", 1)[0].split("?", 1)[0]
    if path and _SITE_OPENAPI_WRAPPER_JS_RE.search(path):
        return False
    if path and VENDOR_JS_ASSET_RE.search(path):
        return True
    return bool(raw_b and _VENDOR_BANNER_HEAD_RE.search(raw_b[:2048]) and not _OPENAPI_EMBED_MARK_RE.search(raw_b[-4096:]))


def _which(name):
    return _sec_tools._which(name)


def _fetch(url, check_scope_fn, limit=None):
    lim = get_max_js_bytes() if limit is None else limit
    try:
        st, ct, raw = _fetch_guarded(url, check_scope_fn, timeout=FETCH_TIMEOUT, limit=lim, headers={"User-Agent": UA, "Accept": "*/*"}, return_meta=True)
        return {"url": url, "status": st, "bytes": len(raw), "content_type": ct, "body": raw[:lim], "cut": len(raw) > lim}
    except Exception as e:
        return {"url": url, "error": "%s: %s" % (type(e).__name__, str(e)[:120])}


_SCRIPT_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>'"]+))""", re.I)
_QUOTED_PATH_RE = re.compile(r"""(["'`])(/[A-Za-z0-9_\-./{}:$#?=&]{1,150}?)\1""")
_TPL_BASE_PATH_RE = re.compile(r"""`(\$\{[A-Za-z_$][A-Za-z0-9_$.]*\}/[^`\s"'\\]{1,180})`""")
_COMMENT_PATH_RE = re.compile(r"""(?<![A-Za-z0-9_\-./])/(?:api|internal|admin|debug|v\d|rest|graphql|oauth)[A-Za-z0-9_\-./{}:]{0,120}""")
_STATIC_EXT_RE = re.compile(r"""\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|txt|xml|pdf)$""", re.I)
_API_HINT_RE = re.compile(
    r"""^/(?:api|v\d|rest|graphql|internal|admin|debug|auth|oauth|users?|documents?|reports?|files?|tenants?|audit|config|"""
    r"""routes|health|login|logout|search|feedback|partner|import|export|render|fetch|restore|ping|echo|products?|orders?|me|token|refresh|upload|download)\b""", re.I,
)
_SIMPLE_TPL_EXPR_RE = re.compile(r"^\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\s*$")
_REGEX_FLAG_PATH_RE = re.compile(r"^/(?:[gimsuy]|gi|ig|gm|mg|gs|sg|gim|gmi|igm|img|mgi|mig|gims|gu|ug|gy|yg)$")
_FORBIDDEN_ROUTE_PATH_CHARS = frozenset("()[]*^$|\\,;'\"`")
_VALID_BRACE_PH_RE, _VALID_ANGLE_PH_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_.-]*\}"), re.compile(r"<[A-Za-z_][A-Za-z0-9_-]*>")
_VALID_FIRST_SEG_RE = re.compile(r"^/(?:[A-Za-z0-9_.~-]+|\{[A-Za-z_][A-Za-z0-9_.-]*\}|:[A-Za-z_][A-Za-z0-9_-]*|<[A-Za-z_][A-Za-z0-9_-]*>)(?:/|$)")
_STATIC_FIRST_SEG_RE, _STATIC_SEG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"), re.compile(r"^[A-Za-z0-9_.-]{1,63}$")


def _valid_js_route_path_part(path_part):
    if not isinstance(path_part, str) or len(path_part) < 2 or path_part.startswith("//") or _REGEX_FLAG_PATH_RE.match(path_part):
        return False
    if any(ch in _FORBIDDEN_ROUTE_PATH_CHARS or ch.isspace() or ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in path_part):
        return False
    if ("{" in path_part or "}" in path_part) and any(c in _VALID_BRACE_PH_RE.sub("", path_part) for c in "{}"):
        return False
    if ("<" in path_part or ">" in path_part) and any(c in _VALID_ANGLE_PH_RE.sub("", path_part) for c in "<>"):
        return False
    return bool(_VALID_FIRST_SEG_RE.match(path_part))


def strip_tpl_base_prefix(raw_path, *, in_http_call=False):
    if not js_tpl_base_strip_enabled() or not isinstance(raw_path, str):
        return raw_path
    s = raw_path.strip()
    close_idx = s.find("}") if s.startswith("${") else -1
    if close_idx == -1 or not _SIMPLE_TPL_EXPR_RE.fullmatch(s[2:close_idx]):
        return raw_path
    tail = s[close_idx + 1:]
    if not tail.startswith("/") or tail.startswith("//"):
        return raw_path
    tail_path = tail.split("#", 1)[0].split("?", 1)[0]
    segs = [seg for seg in tail_path.split("/") if seg]
    if not segs or not _STATIC_FIRST_SEG_RE.fullmatch(segs[0]):
        return raw_path
    return tail if ((len(segs) >= 2 and _STATIC_SEG_RE.fullmatch(segs[1])) or _API_HINT_RE.match(tail_path) or in_http_call) else raw_path


def clean_js_candidate_path(raw_path, *, allow_full_url=False, keep_fragment=False, allow_tpl_base=True, in_http_call=False):
    if not isinstance(raw_path, str):
        return ""
    s = raw_path.strip()
    if not s or s.endswith((",", ";")) or any(ord(c) <= 0x1F or ord(c) == 0x7F or c in ('"', "'", "`") for c in s):
        return ""
    origin_prefix, rest = "", s
    if allow_tpl_base and rest.startswith("${"):
        stripped = strip_tpl_base_prefix(rest, in_http_call=in_http_call)
        if stripped == rest:
            return ""
        rest = stripped
    if allow_full_url and re.match(r"(?i)^https?://", s):
        m_full = re.match(r"(?i)^(https?://[^/?#\s\\]+)(.*)$", s)
        if not m_full:
            return ""
        origin_prefix, rest = m_full.group(1), m_full.group(2)
        try:
            sp_orig = urllib.parse.urlsplit(origin_prefix)
            _ = sp_orig.port
        except ValueError:
            return ""
        if not sp_orig.hostname or "@" in (sp_orig.netloc or "") or not rest.startswith("/") or rest.startswith("//"):
            return ""
    elif not rest.startswith("/") or rest.startswith("//"):
        return ""
    if "${" in rest:
        buf, pos, n = [], 0, len(rest)
        while pos < n:
            idx = rest.find("${", pos)
            if idx == -1:
                buf.append(rest[pos:])
                break
            end_idx = rest.find("}", idx + 2)
            if end_idx == -1 or not _SIMPLE_TPL_EXPR_RE.fullmatch(rest[idx + 2:end_idx]):
                return ""
            buf.extend((rest[pos:idx], "{id}"))
            pos = end_idx + 1
        rest = "".join(buf)
    if not keep_fragment and "#" in rest:
        rest = rest.split("#", 1)[0]
    if not rest or any(ch.isspace() for ch in rest):
        return ""
    try:
        parts = urllib.parse.urlsplit(rest)
    except ValueError:
        return ""
    path_part, query_part, frag_part = parts.path, parts.query, (parts.fragment if keep_fragment else "")
    if "$" in path_part:
        return ""
    if keep_fragment and frag_part.startswith("/"):
        frag_path = frag_part.split("?", 1)[0]
        if frag_part.startswith("//") or "$" in frag_path or (frag_path != "/" and not _valid_js_route_path_part(frag_path)):
            return ""
        if path_part == "/" and (frag_path == "/" or not re.search(r"[A-Za-z]", frag_path)):
            return ""
        if path_part != "/" and (not _valid_js_route_path_part(path_part) or not (re.search(r"[A-Za-z]", path_part) or re.search(r"[A-Za-z]", frag_path))):
            return ""
    elif not _valid_js_route_path_part(path_part) or not re.search(r"[A-Za-z]", path_part):
        return ""
    cleaned = origin_prefix + urllib.parse.urlunsplit(("", "", path_part, query_part, frag_part))
    return cleaned if len(cleaned) <= 200 else ""


def _norm_path(p):
    return clean_js_candidate_path(p, allow_full_url=True, keep_fragment=False)


def _is_endpoint(p):
    cleaned = clean_js_candidate_path(p, allow_full_url=True, keep_fragment=False)
    if not cleaned or not (2 < len(cleaned) <= 200):
        return False
    path_only = urllib.parse.urlsplit(cleaned).path
    return not (cleaned.startswith("//") or path_only.startswith(("/static/", "/assets/")) or _STATIC_EXT_RE.search(path_only)) and bool(re.search(r"[A-Za-z]", path_only))


_USER_KEY_PAT = r"""(?:["'][A-Za-z0-9_]{0,24}(?:user(?:name)?|login(?:name)?|account|service_account|client_id)["']|\b[A-Za-z0-9_]{0,24}(?:user(?:name)?|login(?:name)?|account|service_account|client_id)\b)"""
_PASS_KEY_PAT = r"""(?:["'][A-Za-z0-9_]{0,24}(?:pass(?:word|wd)?|pwd)["']|\b[A-Za-z0-9_]{0,24}(?:pass(?:word|wd)?|pwd)\b)"""
_USER_ASSIGN, _PASS_ASSIGN = _USER_KEY_PAT + r"""\s*[:=]\s*(?:"([^"\r\n]{1,80})"|'([^'\r\n]{1,80})')""", _PASS_KEY_PAT + r"""\s*[:=]\s*(?:"([^"\r\n]{1,80})"|'([^'\r\n]{1,80})')"""
_CRED_PAIR = re.compile(r"(?isx)(?:%s\s*[,;]\s*%s)|(?:%s\s*[,;]\s*%s)" % (_USER_ASSIGN, _PASS_ASSIGN, _PASS_ASSIGN, _USER_ASSIGN))
_PASS_ONE, _OBJ_LITERAL_RE = re.compile(r"(?isx)" + _PASS_ASSIGN), re.compile(r"\{[^{}]{8,600}\}", re.S)
_OBJ_ACCT_RE = re.compile(r"""(?i)(?:["']|\b)(?:account|service_account|client_id|user(?:name)?|login(?:name)?|email)["']?\s*:\s*["']([^"'\n]{2,80})["']""")
_OBJ_BARE_KEY_RE = re.compile(r"""(?i)(?:["']|\b)(?:key|api[_-]?key|secret|access[_-]?key|token)["']?\s*:\s*["']([^"'\n]{8,200})["']""")
_OBJ_SESSION_URL_RE = re.compile(r"""(?i)(?:["']|\b)(?:session|login|auth|token_url|endpoint)["']?\s*:\s*["'](/[^"'\n\s]{1,120})["']""")
_PUBLIC_OR_PLACEHOLDER_KEY_RE = re.compile(r"(?i)^(?:pk_(?:live|test)_[A-Za-z0-9_-]+|pub_[A-Za-z0-9_-]+|changeme|placeholder|example|dummy|sample|your[_-]?|xxx+|todo|replace[_-]?me|test[_-]?key)")
_KEY_NAMES = r"""(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token|api[_-]?token|bearer[_-]?token)"""
_SIMPLE_CRED_RULES = (
    ("api_key", re.compile(rf"""(?is)(?:["'][A-Za-z0-9_]{{0,24}}{_KEY_NAMES}["']|\b[A-Za-z0-9_]{{0,24}}{_KEY_NAMES}\b)\s*[:=]\s*(?:"([^"\r\n]{{6,200}})"|'([^'\r\n]{{6,200}})')"""), 120, True, True),
    ("secret", re.compile(r"""(?is)(?:["'](?:secret|token)["']|\b(?:secret|token)\b)\s*[:=]\s*(?:"([A-Za-z0-9_\-.]{12,200})"|'([A-Za-z0-9_\-.]{12,200})')"""), 120, True, False),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[0-9A-Z]{16,20}\b"), None, False, False),
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]{0,40})?PRIVATE KEY-----"), None, False, False),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), 160, False, False),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})"), 160, False, False),
    ("basic_auth", re.compile(r"(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})"), 160, False, False),
    ("connection_string", re.compile(r"(?i)\b(?:mysql|postgres(?:ql)?|mongodb|redis|amqp|mssql)://[^\s\"'`<>]{6,200}"), 160, False, False),
)
_SOURCE_MAP_RE = re.compile(r"""(?:/[#@]\s*sourceMappingURL\s*=\s*([^\s*'"]+)|/\*[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)\s*\*/)""")
_STORAGE_RE = re.compile(r"""\b(local|session)Storage\s*\.\s*(?:getItem|setItem|removeItem)\(\s*["']([^"'\n]{1,80})["']""")
_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_DEBUG_WORDS = re.compile(r"(?i)\b(?:debug|internal|todo|fixme|hack|backdoor|staging|admin|password|passwd|secret|token|waf|ops|demo|example)\b|调试|内网|未开放|上线前|测试|删除|示例|临时")
_JS_NOISE_LITERAL_VALUES = frozenset({
    "undefined", "null", "true", "false", "none", "text", "password", "email", "username", "hidden", "number", "tel", "url",
    "submit", "button", "reset", "search", "checkbox", "radio", "file", "same-origin", "cross-origin", "include", "omit",
    "cors", "no-cors", "authorization", "bearer", "basic", "digest", "utf-8", "html", "json",
})
_JS_UPPER_CONST_RE, _JS_CODE_EXPR_RE = re.compile(r"^[A-Z]{2,}(?:_[A-Z]{2,})+$"), re.compile(r"(?:createElement\s*\(|\bfunction\s*\(|=>|\.prototype\.|\{\$ref:|this\.[A-Za-z_$])")


def _is_path_like(v):
    return bool(isinstance(v, str) and (s := v.strip()) and (s.startswith(("/", "./", "../")) or re.fullmatch(r"[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-{}<>:%]+)+", s)))


def _is_js_noise_value(v):
    if not isinstance(v, str):
        return True
    s = v.strip()
    if not s or s.lower() in _JS_NOISE_LITERAL_VALUES or _is_path_like(s) or _JS_UPPER_CONST_RE.fullmatch(s) or _JS_CODE_EXPR_RE.search(s):
        return True
    return any(ch in s for ch in ("(", ")", "{", "}", ";")) and (s.count("(") != s.count(")") or s.count("{") != s.count("}") or ";" in s)


def _extract_credentials(text, file_hint=""):
    out, seen, taken = [], set(), []

    def add(item):
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(item)

    for m in _CRED_PAIR.finditer(text):
        u1, p1, p2, u2 = (m.group(1) or m.group(2)), (m.group(3) or m.group(4)), (m.group(5) or m.group(6)), (m.group(7) or m.group(8))
        u, p = (u1.strip(), p1.strip()) if (u1 and p1) else ((u2 or "").strip(), (p2 or "").strip())
        if u and p and not any(s in (u + p) for s in ("${", "{{", "EXPR")) and not _is_js_noise_value(u) and not _is_js_noise_value(p):
            add({"kind": "username_password", "username": u[:60], "password": p[:60]})
            taken.append((m.start(), m.end()))
    for m in _PASS_ONE.finditer(text):
        val = (m.group(1) or m.group(2) or "").strip()
        if not any(a <= m.start() < b for a, b in taken) and len(val) >= 2 and not any(s in val for s in ("${", "{{")) and not _is_js_noise_value(val):
            add({"kind": "password", "value": val[:60]})
    for m in _OBJ_LITERAL_RE.finditer(text):
        blob = m.group(0)
        am, km = _OBJ_ACCT_RE.search(blob), _OBJ_BARE_KEY_RE.search(blob)
        if not (am and km):
            continue
        acct, kval = am.group(1).strip(), km.group(1).strip()
        if not acct or not kval or " " in kval or any(s in (acct + kval) for s in ("${", "{{", "EXPR")):
            continue
        if _is_js_noise_value(acct) or _is_js_noise_value(kval) or _PUBLIC_OR_PLACEHOLDER_KEY_RE.search(kval):
            continue
        if any(a <= m.start() < b or a <= km.start() + m.start() < b for a, b in taken):
            continue
        sm = _OBJ_SESSION_URL_RE.search(blob)
        add({"kind": "service_key_pair", "username": acct[:60], "value": kval[:120], **({"endpoint": sm.group(1).strip()[:120]} if sm else {})})
    for kind, rx, cap, check_noise, check_pub in _SIMPLE_CRED_RULES:
        for m in rx.finditer(text):
            val = (next((g for g in m.groups() if g), "") if m.lastindex else m.group(0)).strip()
            if (check_noise and _is_js_noise_value(val)) or (check_pub and (" " in val or _PUBLIC_OR_PLACEHOLDER_KEY_RE.search(val))):
                continue
            add({"kind": kind, "value": val[:cap] if cap else val})
    if file_hint:
        for c in out:
            c["file"] = file_hint
    return out


def _extract_comments(text):
    notes, eps = [], []
    for m in _COMMENT_RE.finditer(text):
        body = re.sub(r"\s+", " ", re.sub(r"^\s*/\*+|^\s*//+|\*/\s*$", "", m.group(0)).strip())
        eps.extend(p for raw in _COMMENT_PATH_RE.findall(body) if _is_endpoint(p := _norm_path(raw)))
        if len(body) >= 6 and _DEBUG_WORDS.search(body):
            notes.append(body[:150])
    return notes, eps


def extract_source_maps(text):
    if not isinstance(text, str) or not text:
        return []
    return list(dict.fromkeys(
        ref for m in _SOURCE_MAP_RE.finditer(text)
        if (ref := (m.group(1) or m.group(2) or "").strip()) and not ref.lower().startswith("data:") and len(ref) <= 240
    ))


_JS_HTTP_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_JS_FETCH_CALL_RE = re.compile(r"""\bfetch\s*\(\s*""")
_JS_AXIOS_METHOD_CALL_RE = re.compile(r"""(?:\baxios|(?<![A-Za-z0-9_$])\$)\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*""", re.I)
_JS_AXIOS_CFG_HEAD_RE = re.compile(r"""(?:\baxios|(?<![A-Za-z0-9_$])\$\.ajax)\s*\(\s*(?=\{)""")
_JS_XHR_OPEN_CALL_RE = re.compile(r"""\.\s*open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*""", re.I)
_JS_INLINE_COMMENT_ROUTE_RE = re.compile(r"""["'`](/[^"'`\s]{1,160})["'`][^\n]{0,40}//\s*(POST|PUT|PATCH|DELETE|GET)\b([^\n]{0,160})""", re.I)
_JS_OPT_METHOD_RE, _JS_OPT_URL_KEY_RE = re.compile(r"""(?i)\b(?:method|type)\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']"""), re.compile(r"""(?i)\burl\s*:\s*""")
_JS_URL_QUOTED_RE = re.compile(r"""(["'])((?:/|https?://)[^"'\s]{1,180})\1|`((?:/|https?://|\$\{[A-Za-z_$][A-Za-z0-9_$.]*\}/)[^`\s"'\\]{1,180})`""")
_JS_URL_CONCAT_EMPTY_RE = re.compile(r"""["']["']\s*\.\s*concat\s*\(\s*[A-Za-z_$][A-Za-z0-9_$.]{0,40}\s*,\s*(["'])(/[^"'\s]{1,160})\1\s*\)?""")
_JS_URL_CONCAT_BASE_RE = re.compile(r"""[A-Za-z_$][A-Za-z0-9_$.]{0,40}\s*\.\s*concat\s*\(\s*(["'])(/[^"'\s]{1,160})\1\s*\)?""")
_JS_TRAILING_VAR_RE = re.compile(r"""(?:\s*\+\s*|\s*\.\s*concat\s*\(\s*)([A-Za-z_$][\w$.]{0,40})""")
_JS_OPT_CT_RE = re.compile(r"""(?i)["']?content-type["']?\s*:\s*["']([^"'\n;]{3,80})""")
_JS_JSON_STR_HEAD_RE, _JS_DATA_OBJ_HEAD_RE = re.compile(r"""JSON\.stringify\s*\(\s*(?=\{)"""), re.compile(r"""(?i)\b(?:body|data|params)\s*:\s*(?=\{)""")
_JS_FORM_APPEND_RE = re.compile(r"""\.\s*(?:append|set)\s*\(\s*["']([A-Za-z0-9_.\-\[\]]{1,48})["']""")
_JS_OBJ_KEY_RE = re.compile(r"""(?:^|[{,]\s*)(?:["']([A-Za-z_][A-Za-z0-9_.\-\[\]]{0,47})["']|([A-Za-z_][A-Za-z0-9_]{0,47}))\s*(?::|(?=[,}]))""")
_JS_LITERAL_SKIP = frozenset({"true", "false", "null", "undefined"})
_JS_OPT_SKIP_KEYS = frozenset({"method", "headers", "body", "credentials", "mode", "cache", "redirect", "referrer", "signal", "content-type", "authorization", "accept"}) | _JS_LITERAL_SKIP


def _iter_unquoted(text, start_idx=0, max_len=1600):
    quote, esc = None, False
    for i in range(start_idx, min(len(text), start_idx + max_len)):
        ch = text[i]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            yield i, ch, True
        elif ch in ("'", '"', "`"):
            quote = ch
            yield i, ch, True
        else:
            yield i, ch, False


def _extract_balanced(text, start_idx, open_ch, close_ch, max_len=1600):
    if start_idx < 0 or start_idx >= len(text) or text[start_idx] != open_ch:
        return ""
    depth = 0
    for i, ch, in_q in _iter_unquoted(text, start_idx, max_len):
        if not in_q and ch == open_ch:
            depth += 1
        elif not in_q and ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[start_idx:i + 1]
    return ""


def _extract_js_obj_keys(obj_src, *, skip_http_opts=False):
    if not isinstance(obj_src, str) or not obj_src.strip().startswith("{"):
        return []
    flat, depth = [], 0
    for _i, ch, in_q in _iter_unquoted(obj_src, 0, len(obj_src)):
        if not in_q and ch == "{":
            depth += 1
            if depth == 1:
                flat.append(ch)
        elif not in_q and ch == "}":
            if depth == 1:
                flat.append(ch)
            depth = max(0, depth - 1)
        elif depth == 1:
            flat.append(ch)
    skip_set = _JS_OPT_SKIP_KEYS if skip_http_opts else _JS_LITERAL_SKIP
    return list(dict.fromkeys(
        k for m in _JS_OBJ_KEY_RE.finditer("".join(flat)) if (k := (m.group(1) or m.group(2) or "").strip()) and k.lower() not in skip_set
    ))[:16]


def _extract_params_from_js_snippet(snippet, *, allow_bare_obj=False):
    if not isinstance(snippet, str) or not snippet:
        return [], ""
    params, ctm = [], _JS_OPT_CT_RE.search(snippet)
    ct = ctm.group(1).strip().lower() if ctm else ""
    if (jm := _JS_JSON_STR_HEAD_RE.search(snippet)) and (obj := _extract_balanced(snippet, jm.end(), "{", "}", max_len=1000)):
        params.extend(_extract_js_obj_keys(obj))
        ct = ct or "application/json"
    if not params and (dm := _JS_DATA_OBJ_HEAD_RE.search(snippet)) and (obj := _extract_balanced(snippet, dm.end(), "{", "}", max_len=1000)):
        params.extend(_extract_js_obj_keys(obj))
    if not params and allow_bare_obj and snippet.lstrip().startswith("{"):
        cand = _extract_balanced(snippet.lstrip(), 0, "{", "}", max_len=1000)
        if cand and not _JS_OPT_METHOD_RE.search(cand) and "headers:" not in cand.lower():
            params.extend(_extract_js_obj_keys(cand))
            ct = ct or ("application/json" if params else "")
    params.extend(fm.group(1).strip() for fm in _JS_FORM_APPEND_RE.finditer(snippet) if fm.group(1).strip())
    if "URLSearchParams" in snippet and not ct:
        ct = "application/x-www-form-urlencoded"
    elif "FormData" in snippet and not ct:
        ct = "multipart/form-data"
    if (raw_form := re.search(r"""(?i)\bbody\s*:\s*["']([A-Za-z0-9_.\-]+=[^{}"'\n]{0,120})["']""", snippet)):
        params.extend(k for part in raw_form.group(1).split("&") if "=" in part and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]{0,47}", (k := part.split("=", 1)[0].strip())))
        ct = ct or "application/x-www-form-urlencoded"
    return list(dict.fromkeys(params))[:16], ct


def _join_concat_path(raw_path, var_hint, *, in_http_call=False):
    p = clean_js_candidate_path(raw_path, allow_full_url=True, keep_fragment=False, in_http_call=in_http_call)
    if p and var_hint and p.endswith("/") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", (leaf := var_hint.rsplit(".", 1)[-1])):
        p = f"{p}{{{leaf}}}"
    return p


def _extract_js_call_url(text, start_idx):
    if (m := _JS_URL_QUOTED_RE.match(text, start_idx)):
        raw_p, end_idx = (m.group(2) if m.group(2) is not None else m.group(3)), m.end()
    elif (mc := (_JS_URL_CONCAT_EMPTY_RE.match(text, start_idx) or _JS_URL_CONCAT_BASE_RE.match(text, start_idx))):
        raw_p, end_idx = mc.group(2), mc.end()
    else:
        return None
    var_hint = None
    if (mt := _JS_TRAILING_VAR_RE.match(text, end_idx)):
        var_hint, end_idx = mt.group(1), mt.end()
        if text[end_idx:end_idx + 1] == ")" and ".concat(" in mt.group(0):
            end_idx += 1
    return raw_p, var_hint, end_idx


def _second_call_arg(text, after_first_arg_idx):
    m_comma = re.match(r"\s*,\s*", text[after_first_arg_idx:after_first_arg_idx + 1600])
    if not m_comma:
        return ""
    start, depth_p = after_first_arg_idx + m_comma.end(), 1
    for i, ch, in_q in _iter_unquoted(text, start, 1400):
        if not in_q and ch == "(":
            depth_p += 1
        elif not in_q and ch == ")":
            depth_p -= 1
            if depth_p == 0:
                return text[start:i].strip()
    return ""


def extract_js_routes(text):
    if not isinstance(text, str) or not text:
        return []
    merged = {}

    def record(path, method, body_params=(), content_type="", *, in_http_call=False):
        if not isinstance(path, str) or not (p := clean_js_candidate_path(path, allow_full_url=True, keep_fragment=False, in_http_call=in_http_call)):
            return
        m = str(method or "GET").upper()
        m = m if m in _JS_HTTP_VERBS else "GET"
        slot = merged.setdefault((m, p), {"path": p, "method": m, "body_params": [], "content_type": ""})
        for bp in body_params or ():
            if isinstance(bp, str) and bp and bp not in slot["body_params"]:
                slot["body_params"].append(bp)
        if content_type and not slot["content_type"]:
            slot["content_type"] = content_type

    for kind, rx in (("fetch", _JS_FETCH_CALL_RE), ("axios", _JS_AXIOS_METHOD_CALL_RE), ("xhr", _JS_XHR_OPEN_CALL_RE)):
        for m in rx.finditer(text):
            if not (parsed := _extract_js_call_url(text, m.end())) or not (p := _join_concat_path(parsed[0], parsed[1], in_http_call=True)):
                continue
            snippet = text[parsed[2]:parsed[2] + 400] if kind == "xhr" else _second_call_arg(text, parsed[2])
            if kind == "fetch":
                mm = _JS_OPT_METHOD_RE.search(snippet)
                bparams, ct = _extract_params_from_js_snippet(snippet)
                method = mm.group(1).upper() if mm else ("POST" if bparams else "GET")
            else:
                method = m.group(1).upper()
                bparams, ct = _extract_params_from_js_snippet(snippet, allow_bare_obj=(kind == "axios" and method in ("POST", "PUT", "PATCH")))
            record(p, method, bparams if method != "GET" else (), ct, in_http_call=True)

    for m in _JS_AXIOS_CFG_HEAD_RE.finditer(text):
        cfg = _extract_balanced(text, m.end(), "{", "}", max_len=1400)
        um = _JS_OPT_URL_KEY_RE.search(cfg) if cfg else None
        if um and (parsed := _extract_js_call_url(cfg, um.end())) and (p := _join_concat_path(parsed[0], parsed[1], in_http_call=True)):
            mm = _JS_OPT_METHOD_RE.search(cfg)
            method = mm.group(1).upper() if mm else "GET"
            bparams, ct = _extract_params_from_js_snippet(cfg)
            record(p, method, bparams if method != "GET" else (), ct, in_http_call=True)

    for m in _JS_INLINE_COMMENT_ROUTE_RE.finditer(text):
        br = re.search(r"\{([A-Za-z0-9_,\s.\-]{1,120})\}", m.group(3) or "")
        bparams = [k for tok in (br.group(1).split(",") if br else ()) if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]{0,47}", (k := tok.strip().split(":", 1)[0].strip()))]
        method = m.group(2).upper()
        record(_norm_path(m.group(1)), method, bparams if method != "GET" else (), "application/json" if bparams else "")
    return list(merged.values())


def graphql_js_extract_enabled() -> bool:
    return os.environ.get("FX_GRAPHQL_JS_EXTRACT", "1").strip() != "0"


_GQL_TAG_RE = re.compile(r"""(?:gql|graphql)\s*(?:\(\s*)?`((?:query|mutation)\b[\s\S]{1,2000}?)`""", re.I)
_GQL_JSON_QUERY_RE = re.compile(r"""["']query["']\s*:\s*["']((?:query|mutation)\s+[A-Za-z_][A-Za-z0-9_]*[\s\S]{1,1200}?)["']""", re.I)
_GQL_OP_HEAD_RE = re.compile(r"""\b(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]{0,63})(?:\s*\(([^)]{0,500})\))?\s*\{""", re.I)
_GQL_VAR_DECL_RE = re.compile(r"""\$([A-Za-z_][A-Za-z0-9_]{0,47})\s*:\s*([\[\]!A-Za-z_][\[\]!A-Za-z0-9_]{0,47})""")
_GQL_SCALAR_MAP = {"int": ("integer", 1), "float": ("number", 1.0), "boolean": ("boolean", True), "bool": ("boolean", True), "string": ("string", "1"), "id": ("string", "1")}


def extract_graphql_operations_from_js(js_text: str, *, max_ops: int = 32) -> list[dict]:
    if not graphql_js_extract_enabled() or not isinstance(js_text, str) or not js_text:
        return []
    candidates = [*(m.group(1) for m in _GQL_TAG_RE.finditer(js_text)), *(m.group(1).replace("\\n", "\n").replace('\\"', '"') for m in _GQL_JSON_QUERY_RE.finditer(js_text))]
    ops, seen = [], set()
    for raw_q in candidates:
        if len(ops) >= max_ops:
            break
        q_clean = re.sub(r"\s+", " ", raw_q).strip()
        if not q_clean or len(q_clean) > 1500 or not (hm := _GQL_OP_HEAD_RE.search(q_clean)):
            continue
        key = (hm.group(1).lower(), hm.group(2))
        if key in seen:
            continue
        seen.add(key)
        param_types, variables = {}, {}
        for vm in _GQL_VAR_DECL_RE.finditer(hm.group(3) or ""):
            t_clean = re.sub(r"[!\s]", "", str(vm.group(2) or ""))
            param_types[vm.group(1)], variables[vm.group(1)] = ("array", ["1"]) if t_clean.startswith("[") else _GQL_SCALAR_MAP.get(t_clean.lower(), ("object", {}))
        ops.append({
            "kind": key[0], "name": key[1], "query": q_clean, "args": param_types,
            "param_types": {"query": "string", "variables": "object", **param_types},
            "variables_skeleton": variables, "body_skeleton": {"query": q_clean, **({"variables": variables} if variables else {})}, "source": "js_graphql",
        })
    return ops


def _analyze_js(text, file_hint=""):
    if not isinstance(text, str) or not text:
        return {"endpoints": [], "credentials": [], "localStorage": [], "sessionStorage": [], "comments": [], "routes": [], "source_maps": []}
    routes = extract_js_routes(text)
    route_paths = {rt["path"] for rt in routes if isinstance(rt, dict) and rt.get("path")}
    endpoints = [rt["path"] for rt in routes if _is_endpoint(rt["path"])]
    for m in _QUOTED_PATH_RE.finditer(text):
        p = _norm_path(m.group(2))
        if p.endswith("/") and (mc := re.match(r"\s*\+\s*([A-Za-z_$][\w$.]{0,40})", text[m.end():m.end() + 48])) and f"{p}{{{mc.group(1).rsplit('.', 1)[-1]}}}" in route_paths:
            continue
        if _is_endpoint(p):
            endpoints.append(p)
    if js_tpl_base_strip_enabled():
        endpoints.extend(p for m in _TPL_BASE_PATH_RE.finditer(text) if (p := _norm_path(m.group(1))) and _is_endpoint(p))
    c_notes, c_eps = _extract_comments(text)
    endpoints.extend(c_eps)
    local, sess = set(), set()
    for m in _STORAGE_RE.finditer(text):
        (local if m.group(1) == "local" else sess).add(m.group(2)[:80])
    return {
        "endpoints": list(dict.fromkeys(endpoints)), "credentials": _extract_credentials(text, file_hint),
        "localStorage": sorted(local), "sessionStorage": sorted(sess), "comments": list(dict.fromkeys(c_notes)),
        "routes": routes, "source_maps": extract_source_maps(text), "graphql_ops": extract_graphql_operations_from_js(text),
    }


def _jsluice(exe, mode, raw):
    if not exe:
        return [], "jsluice 未安装"
    out, err, rc = _sec_tools._run([exe, mode, "-j", *(["-u"] if mode == "urls" else [])], timeout=JSLUICE_TIMEOUT, input_bytes=raw)
    if rc != 0 and not out:
        return [], (err or "jsluice rc=%s" % rc)[:160]
    hits = []
    for line in out.splitlines():
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if mode == "urls":
            if isinstance(d.get("url"), str) and d["url"]:
                hits.append(d["url"])
        else:
            data = d.get("data")
            val = data if isinstance(data, str) else None
            if isinstance(data, dict):
                val = next((data[k] for k in ("key", "value", "data", "token", "secret") if isinstance(data.get(k), str) and data[k]), None) or next((v for v in data.values() if isinstance(v, str) and v), None)
            if val:
                hits.append({"kind": str(d.get("kind") or "secret")[:40], "value": str(val)[:160]})
    return hits, ""


_FIT_SCHEDULE = (
    ("graphql_ops", 8, True), ("comments", 6, False), ("endpoints", 30, False), ("credentials", 10, False),
    ("js_files", 0, False), ("comments", 3, False), ("endpoints", 18, False), ("graphql_ops", 4, False),
    ("comments", None, False), ("credentials", 5, False), ("endpoints", 10, False),
)


def _fit(result):
    if len(json.dumps(result, ensure_ascii=False)) <= MAX_OUTPUT:
        return result
    result["truncated"] = True
    for key, cap, sort_gql in _FIT_SCHEDULE:
        cur = result.get(key)
        if not cur:
            continue
        if key == "js_files":
            if not any(isinstance(f, dict) and len(f) > 3 for f in cur):
                continue
            result["js_files"] = [{"url": f.get("url"), "bytes": f.get("bytes")} for f in cur]
        elif cap is None:
            result.pop(key, None)
        elif len(cur) > cap:
            result[key] = (sorted(cur, key=lambda g: 0 if (isinstance(g, dict) and g.get("args")) else 1) if sort_gql else cur)[:cap]
        else:
            continue
        if len(json.dumps(result, ensure_ascii=False)) <= MAX_OUTPUT:
            result["note"] = "输出超过 %d 字符，已按优先级截断" % MAX_OUTPUT
            return result
    return {"target": str(result.get("target") or "")[:200], "js_count": result.get("js_count", 0),
            "endpoints": (result.get("endpoints") or [])[:5], "credentials": (result.get("credentials") or [])[:3],
            "truncated": True, "note": "输出超过 %d 字符，已截断到最小骨架" % MAX_OUTPUT}


def _parse_scripts(html, page_url):
    return list(dict.fromkeys(
        u for m in _SCRIPT_RE.finditer(html)
        if (src := (m.group(1) or m.group(2) or m.group(3) or "").strip()) and not src.startswith(("data:", "javascript:", "blob:"))
        and re.match(r"(?i)^https?://", (u := urllib.parse.urljoin(page_url, src).split("#")[0]))
    ))


_DEAD_ROOT_LOCK = threading.Lock()
_DEAD_ROOT_ORIGINS: set[str] = set()


def _norm_root_origin(url: str) -> str:
    try:
        sp = urllib.parse.urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    return f"{sp.scheme.lower()}://{sp.netloc.lower()}" if (sp.scheme.lower() in ("http", "https") and sp.netloc) else ""


def set_known_dead_roots(origins) -> None:
    cleaned = {norm for o in (origins or ()) if isinstance(o, str) and (norm := _norm_root_origin(o))}
    with _DEAD_ROOT_LOCK:
        _DEAD_ROOT_ORIGINS.clear()
        _DEAD_ROOT_ORIGINS.update(cleaned)


def clear_known_dead_roots() -> None:
    with _DEAD_ROOT_LOCK:
        _DEAD_ROOT_ORIGINS.clear()


def _uniq(seq, cap):
    seen, out = set(), []
    for x in seq:
        key = json.dumps(x, sort_keys=True, ensure_ascii=False) if isinstance(x, dict) else x
        if key not in seen:
            seen.add(key)
            out.append(x)
    if out and isinstance(out[0], str):
        out.sort(key=lambda p: (0 if _API_HINT_RE.match(p) else 1, len(p), p))
    return out[:cap]


def _run_js_scan(args):
    from tools import BadArg, check_scope
    if not isinstance(args, dict):
        raise BadArg("参数必须是对象")
    page = (args.get("url") or "").strip() if isinstance(args.get("url"), str) else ""
    js_url = (args.get("js_url") or "").strip() if isinstance(args.get("js_url"), str) else ""
    if not page and not js_url:
        raise BadArg("url 或 js_url 至少给一个")
    for label, u in (("url", page), ("js_url", js_url)):
        if u and (not re.match(r"(?i)^https?://", u) or len(u) > 500):
            raise BadArg(("%s 超长（>500）" if len(u) > 500 else "%s 必须是 http(s) 地址") % label)
    exe = _which("jsluice")
    if not exe:
        return {"error": "jsluice 未安装（应在 tools/bin/jsluice）"}
    for u in (page, js_url):
        if u:
            try:
                check_scope(u)
            except Exception as e:
                return {"error": "作用域拒绝: %s" % str(e)[:140], "blocked": True}

    dead_orig = ""
    if os.environ.get("FX_SHORTCIRCUIT_ROOT_404", "1").strip() != "0" and page and not js_url:
        try:
            sp = urllib.parse.urlsplit(page)
        except ValueError:
            sp = None
        if sp and sp.scheme.lower() in ("http", "https") and sp.netloc and (sp.path or "/") == "/" and not sp.query:
            dead_orig = f"{sp.scheme.lower()}://{sp.netloc.lower()}"
            with _DEAD_ROOT_LOCK:
                is_dead = dead_orig in _DEAD_ROOT_ORIGINS
            if is_dead:
                return {"target": page, "js_count": 0, "js_files": [], "endpoint_count": 0, "endpoints": [],
                        "credential_count": 0, "credentials": [], "cached_dead_root": True,
                        "note": "L0 已确认站点根路径 / 返回 404/非 HTML 响应（纯 API 后端），跳过重复首页 JS 扫描"}

    scripts, skipped, notes = [], [], []
    if page:
        fr = _fetch(page, check_scope, limit=MAX_HTML_BYTES)
        if "error" in fr:
            if dead_orig and "http" in str(fr["error"]).lower() and re.search(r"\b(?:404|405|410)\b", str(fr["error"])):
                with _DEAD_ROOT_LOCK:
                    _DEAD_ROOT_ORIGINS.add(dead_orig)
            if not js_url:
                return {"error": "抓取页面失败: %s" % fr["error"][:140], "target": page}
            notes.append("页面抓取失败，仅分析 js_url")
        else:
            for u in _parse_scripts(fr["body"].decode("utf-8", "replace"), page):
                try:
                    check_scope(u)
                    scripts.append(u)
                except Exception:
                    skipped.append(u[:160])
    if js_url:
        try:
            check_scope(js_url)
            scripts.insert(0, js_url)
        except Exception:
            skipped.append(js_url[:160])

    ordered = list(dict.fromkeys(scripts))
    scripts = ordered[:MAX_JS]
    if len(ordered) > MAX_JS:
        notes.append("页面引用 %d 个 JS，只抓前 %d 个" % (len(ordered), MAX_JS))
    if not scripts:
        return {"target": page or js_url, "js_count": 0, "js_files": [], "endpoint_count": 0, "endpoints": [],
                "credential_count": 0, "credentials": [], "note": "页面未引用外部 JS（内联 <script> 本轮不分析）"}

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(WORKERS, len(scripts))) as pool:
        fetched = list(pool.map(lambda u: _fetch(u, check_scope), scripts))

    def analyze(item):
        if "error" in item:
            return item
        res = _analyze_js(item["body"].decode("utf-8", "replace"), re.sub(r"^https?://[^/]+", "", item.get("url") or "")[:80])
        res.update(status=item.get("status"), bytes=item.get("bytes"), cut=item.get("cut"))
        my_urls, uerr = _jsluice(exe, "urls", item["body"])
        if uerr:
            res["jsluice_errors"] = [uerr]
        js_secrets, _ = _jsluice(exe, "secrets", item["body"])
        res["endpoints"] = list(dict.fromkeys([*res["endpoints"], *(_norm_path(u) for u in my_urls if _is_endpoint(_norm_path(u)))]))
        known = {str(c.get("value") or c.get("password") or "").lower() for c in res["credentials"]}
        for s in js_secrets:
            if (v := str(s.get("value") or "")) and v.lower() not in known:
                known.add(v.lower())
                res["credentials"].append({"kind": "jsluice:" + str(s.get("kind") or "secret")[:40], "value": v})
        return res

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(WORKERS, len(fetched))) as pool:
        analyzed = list(pool.map(analyze, fetched))

    endpoints, creds, comments, graphql_ops_all, js_files, local, sess = [], [], [], [], [], set(), set()
    for res, u in zip(analyzed, scripts):
        if "error" in res:
            js_files.append({"url": u, "error": res["error"][:140]})
            continue
        endpoints.extend(res.get("endpoints") or [])
        creds.extend(res.get("credentials") or [])
        comments.extend(res.get("comments") or [])
        graphql_ops_all.extend(res.get("graphql_ops") or [])
        local.update(res.get("localStorage") or [])
        sess.update(res.get("sessionStorage") or [])
        js_files.append({"url": u, "status": res.get("status"), "bytes": res.get("bytes"), "cut": bool(res.get("cut")),
                         "endpoints": len(res.get("endpoints") or []), "credentials": len(res.get("credentials") or [])})
        notes.extend(res.get("jsluice_errors") or ())

    ep_all, cred_all = _uniq(endpoints, 10 ** 6), _uniq(creds, 10 ** 6)
    ep_out, cred_out = ep_all[:MAX_ENDPOINTS], cred_all[:MAX_CREDS]
    result = {"target": page or js_url, "js_count": len(scripts), "js_files": js_files[:MAX_JS],
              "endpoint_count": len(ep_all), "endpoints": ep_out, "credential_count": len(cred_all), "credentials": cred_out, "truncated": False}
    if len(ep_all) > len(ep_out) or len(cred_all) > len(cred_out):
        result.update(truncated=True, endpoints_dropped=len(ep_all) - len(ep_out), credentials_dropped=len(cred_all) - len(cred_out),
                      note="结果超过单次上限，已截断（count 为总数，列表为前几条）")
    if local or sess:
        result["storage"] = {"localStorage": sorted(local)[:20], "sessionStorage": sorted(sess)[:20]}
    if graphql_ops_all:
        result["graphql_ops"] = _uniq(graphql_ops_all, 16)
    if comments:
        com_all = _uniq(comments, 10 ** 6)
        result["comments"] = com_all[:MAX_COMMENTS]
        if len(com_all) > MAX_COMMENTS:
            result.update(comments_dropped=len(com_all) - MAX_COMMENTS, truncated=True)
            result.setdefault("note", "comments 共 %d 条只列前 %d 条；endpoints/credentials 完整" % (len(com_all), MAX_COMMENTS))
    if skipped:
        result["skipped_scripts"] = skipped[:6]
    if notes:
        result["note"] = ("；".join([result["note"], *notes]) if result.get("note") else "；".join(notes))[:400]
    return _fit(result)


def run_js_scan(args):
    try:
        return _run_js_scan(args)
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:160])}


SPEC = {"type": "function", "function": {
    "name": "run_js_scan",
    "description": "静态分析前端 JS（不执行 JS）：抓取 HTML <script src> 引用的 bundle 或指定 js_url，提取 API 端点/隐藏路径、硬编码凭据、调试注释、localStorage 用法与 GraphQL 操作。",
    "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "页面 URL"}, "js_url": {"type": "string", "description": "直接指定 JS 文件 URL"}}, "required": []}}}
SPECS = [SPEC]
HANDLERS = {"run_js_scan": run_js_scan}
