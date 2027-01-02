#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""通用断言共享内核与四个通用断言槽位：func_authz / csrf / sensitive_file / cookie_flags（纯函数）。"""
import datetime, email.utils, html as _html, ipaddress, json, re, urllib.parse
import confidentiality, entities, ownership  # noqa: F401

TIER_T3, TIER_T2, TIER_T1, TIER_EXPLAINED = "T3", "T2", "T1", "explained"
_REJECT_STATUS = frozenset((401, 403, 407))
_WRITE_METHODS = frozenset(("POST", "PUT", "PATCH", "DELETE"))
_BYPASS_HEADERS = frozenset(("x-internal", "x-forwarded-for", "x-real-ip", "x-original-url", "x-rewrite-url", "x-custom-ip-authorization", "x-forwarded-host", "x-remote-ip", "x-remote-addr", "x-originating-ip", "x-client-ip", "x-admin", "x-role", "x-user-role", "x-authenticated-user", "x-http-method-override"))
_CSRF_TOKEN_HEADERS = frozenset(("x-csrf-token", "x-xsrf-token", "x-csrftoken", "csrf-token", "xsrf-token"))
_CSRF_TOKEN_PARAMS = frozenset(("csrf", "csrf_token", "_csrf", "xsrf", "xsrf_token", "_token", "authenticity_token", "__requestverificationtoken"))
_VOLATILE_KEYS = frozenset(("timestamp", "ts", "updated_at", "modified_at", "last_modified", "last_seen", "last_active", "request_id", "trace_id", "correlation_id", "nonce", "csrf_token", "etag", "server_time", "now", "elapsed_ms", "duration_ms"))
_FORM_POST_RE = re.compile(r"<form\b[^>]*method\s*=\s*['\"]?post['\"]?[^>]*>", re.I)
_CSRF_INPUT_RE = re.compile(r"<input\b[^>]*name\s*=\s*['\"]?(?:_?csrf(?:_?token)?|xsrf(?:_?token)?|_token|authenticity_token)['\"]?", re.I)
_LOGIN_HTML_RE = re.compile(r"<form\b[^>]*(?:login|signin|sign-in|auth)[^>]*>|<input\b[^>]*type\s*=\s*['\"]?password['\"]?", re.I)
_LOGIN_FORM_ACTION_RE = re.compile(r"<form\b[^>]*action\s*=\s*['\"]?[^'\">]*(?:login|log-in|signin|sign-in|auth|token|session)[^'\">]*['\"]?[^>]*>", re.I)
_LOGIN_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*(?:type\s*=\s*['\"]?password['\"]?|name\s*=\s*['\"]?(?:password|passwd|pwd)['\"]?)[^>]*>", re.I)
_LOGIN_SUBMIT_RE = re.compile(r"\b(?:sign\s*in|log\s*in|login|authenticate)\b|登录|登入", re.I)
_LOGIN_GATING_PROSE_RE = re.compile(
    r"(?:\b(?:sign\s*in|log\s*in|login|authenticate)\s+(?:to|first|required|for)\b"
    r"|\b(?:must|please)\s+(?:sign\s*in|log\s*in|login|authenticate)\b|(?:请先?登录|登录后(?:方可|可|查看|访问|使用)))", re.I,
)
_FORM_BLOCK_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.I | re.S)
_NON_RENDERED_HTML_RE = re.compile(r"<(?:script|style|noscript)\b[^>]*>.*?</(?:script|style|noscript)>|<!--.*?-->", re.I | re.S)
_HTML_SEG_BREAK_RE = re.compile(r"</?(?:p|div|li|tr|td|th|h[1-6]|br|dt|dd|section|article|header|footer|nav|aside|main|button|option|title)\b[^>]*>", re.I)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_HELP_META_KEYS = frozenset({"help", "faq", "support", "contact", "tip", "tips", "note", "notes", "notice", "description", "question", "answer", "docs", "documentation", "guide", "manual", "about", "hint", "info", "helpdesk", "hours", "usage", "reference"})
_BUSINESS_DATA_KEYS = frozenset({"id", "uid", "user", "username", "user_id", "account", "accounts", "email", "phone", "ssn", "role", "status", "state", "count", "total", "active", "pending", "metric", "value", "balance", "amount", "price", "order", "orders", "invoice", "invoices", "ticket", "tickets", "owner", "owner_id", "tenant", "tenant_id", "team", "org", "created", "created_at", "updated", "updated_at", "last_login", "ip", "host", "token", "secret", "key", "api_key", "password", "pass_hash", "version", "env", "config"})
_NUMERIC_OR_IDENTIFIER_VAL_RE = re.compile(r"^(?:\d+(?:\.\d+)?%?|\$?\d[\d,]*(?:\.\d+)?|[^@\s]+@[^@\s]+\.[^@\s]+|\d{1,3}(?:\.\d{1,3}){3})$")
_ADMIN_ROLES = frozenset({"admin", "administrator", "superadmin", "superuser", "root"})
_HIGHER_ADMIN_ROLES = frozenset({"superadmin", "superuser", "root"})
_HIGHER_ADMIN_PATH_RE = re.compile(r"(?:^|/)(?:superadmin|superuser|root)(?:/|$)", re.I)
_TENANT_PATH_SEG_RE = re.compile(r"(?:^|/)(?:tenants?|teams?|orgs?|organizations?)/([A-Za-z0-9_.\-]{1,64})(?=/|$)", re.I)
_TENANT_QUERY_KEYS = frozenset({"tenant", "tenant_id", "team", "team_id", "org", "org_id", "organization"})
_SPA_SHELL_RE = re.compile(r"<div\b[^>]*id\s*=\s*['\"]?(?:root|app|__next|__nuxt)['\"]?[^>]*>\s*</div>", re.I)
_HTML_TAG_RE = re.compile(r"<!doctype\s+html|<html\b|<head\b|<body\b|<h[1-6]\b|<ul\b|<ol\b|<form\b", re.I)
_ADMIN_PATH_RE = re.compile(r"(?:^|/)(?:admin|administrator|superadmin|superuser|root|manage|management|console|ops|backoffice|staff)(?:/|$)", re.I)
_ADMIN_HEADING_RE = re.compile(
    r"<(?:title|h[1-3])\b[^>]*>(?![^<]*\b(?:login|log\s*in|sign\s*in|signin)\b)[^<]{0,80}"
    r"\b(?:admin(?:istrator|istration)?\s*(?:console|panel|dashboard|portal|center|interface)?|"
    r"management\s*(?:console|panel|dashboard)|control\s*panel|管理(?:台|后台|控制台|面板|中心))\b[^<]{0,40}</(?:title|h[1-3])>", re.I,
)
_ADMIN_ENTRY_RE = re.compile(
    r"\b(?:user\s*management|role\s*management|config(?:uration)?\s*export|debug\s*log|audit\s*log|system\s*settings?|"
    r"download\s*backup|backup\s*restore|manage\s*users|api\s*keys?|用户管理|配置导出|调试日志|系统设置|备份下载|权限管理)\b", re.I,
)
_DOCS_HELP_PATH_RE = re.compile(r"(?:^|/)(?:help|docs?|manual|guide|faq|about)(?:/|$)", re.I)
_DOCS_HELP_TEXT_RE = re.compile(r"\b(?:help\s*(?:manual|documentation|guide)|documentation\s*text)\b", re.I)
_ADMIN_PAGE_RULE_MISSING = "缺少明确限制该管理页面读取的独立授权规则（管理入口数量、另一身份被拒或页面含管理字样均不能单独建立该规则）"

_FILE_EXT_FORMAT = {
    ".zip": ("zip_archive", "application/zip"), ".gz": ("gzip_archive", "application/gzip"), ".tgz": ("gzip_archive", "application/gzip"),
    ".tar": ("tar_archive", "application/x-tar"), ".bz2": ("bzip2_archive", "application/x-bzip2"), ".7z": ("7z_archive", "application/x-7z-compressed"),
    ".rar": ("rar_archive", "application/vnd.rar"), ".sql": ("sql_dump", "application/sql"), ".sqlite": ("sqlite_db", "application/x-sqlite3"),
    ".sqlite3": ("sqlite_db", "application/x-sqlite3"), ".db": ("database_file", "application/octet-stream"), ".bak": ("backup_file", "application/octet-stream"),
    ".backup": ("backup_file", "application/octet-stream"), ".old": ("backup_file", "application/octet-stream"), ".orig": ("backup_file", "application/octet-stream"),
    ".env": ("env_config", "text/plain"), ".pem": ("pem_material", "application/x-pem-file"), ".key": ("key_material", "application/octet-stream"),
    ".pdf": ("pdf_document", "application/pdf"), ".conf": ("config_file", "text/plain"), ".ini": ("config_file", "text/plain"), ".log": ("log_file", "text/plain"),
}
_MIME_FORMAT = {
    "application/zip": "zip_archive", "application/x-zip-compressed": "zip_archive", "application/gzip": "gzip_archive",
    "application/x-gzip": "gzip_archive", "application/x-tar": "tar_archive", "application/sql": "sql_dump", "application/x-sql": "sql_dump",
    "application/x-sqlite3": "sqlite_db", "application/vnd.sqlite3": "sqlite_db", "application/pdf": "pdf_document",
    "application/x-pem-file": "pem_material", "application/pkcs8": "key_material",
}
_SQL_DUMP_RE = re.compile(r"\b(?:CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|ALTER\s+TABLE|COPY\s+\w+\s+FROM)\b", re.I)
_ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,40}\s*=\s*\S+", re.M)
_PUBLIC_DOC_RE = re.compile(r"\b(?:user\s+manual|public\s+handbook|getting\s+started\s+guide|open\s*source\s+license|mit\s+license|apache\s+license|public\s+release\s+archive|readme)\b", re.I)
_NON_SESSION_COOKIES = frozenset(("theme", "lang", "language", "locale", "tz", "timezone", "pref", "prefs", "preferences", "consent", "cookie_consent", "analytics", "_ga", "_gid", "_gat", "_fbp", "ab_test", "variant", "sidebar", "ui_mode", "dark_mode", "csrf", "csrftoken", "csrf_token", "xsrf", "xsrf-token", "xsrf_token", "notice", "notice_dismissed", "banner", "currency", "region", "country"))
_SESSION_COOKIE_NAMES = frozenset(("sid", "session", "sessionid", "session_id", "sess", "sessid", "phpsessid", "jsessionid", "connect.sid", "asp.net_sessionid", "aspsessionid", "auth_token", "access_token", "id_token", "session_token", "auth", "jwt", "token", "remember_token", "login_token", "user_session", "app_session", "auth_session", "web_session"))
_SESSION_COOKIE_SUFFIXES = ("_sid", "_session", "_session_id", "_sess", "_auth_token", "_session_token")
_SUMMARY_ONLY_KEYS = frozenset(("id", "uid", "user_id", "owner", "owner_id", "name", "username", "user", "display_name", "full_name", "email", "role", "title", "team", "tenant", "org", "department", "avatar", "avatar_url", "created_at", "updated_at", "public", "is_public", "visibility", "type", "kind", "count", "total"))
DEFAULT_COOKIE_BASELINE = {
    "name": "parallax-session-cookie-baseline", "version": "1.0.0", "rule_ref": "baseline://config/session-cookie-flags/v1.0.0",
    "applies": True, "require_httponly": True, "require_samesite": True, "require_secure_on_https": True,
    "require_secure_always": False, "allow_samesite_none_with_secure": False,
}
DEFAULT_CSRF_RULE = {
    "decision": "deny", "basis_kind": "csrf_origin_policy", "rule_ref": "baseline://authz/csrf-origin-policy/v1.0.0",
    "rule": "基于 Cookie 会话的状态变更端点应拒绝未经用户授权且无反 CSRF 校验的跨站写请求",
}

def _split_safe_url(url):
    if not isinstance(url, str):
        return None
    raw = url.strip()
    if not raw or "\\" in raw or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in raw):
        return None
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    return None if "@" in parts.netloc else parts

def has_ambiguous_url_syntax(url):
    return _split_safe_url(url) is None

def _http_origin(parts):
    if parts is None or parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    try:
        port, host = parts.port, parts.hostname.lower()
        if ":" in host:
            host = f"[{ipaddress.ip_address(host).compressed}]"
    except ValueError:
        return None
    if port == 0:
        return None
    return f"{parts.scheme}://{host}" if (port is None or port == (80 if parts.scheme == "http" else 443)) else f"{parts.scheme}://{host}:{port}"

def url_origin(url):
    return _http_origin(_split_safe_url(url))

def comparable_request_key(raw_url):
    parts = _split_safe_url(raw_url)
    if parts is None:
        return None
    origin = ""
    if parts.scheme or parts.netloc:
        origin = _http_origin(parts)
        if origin is None:
            return None
    return origin, parts.path or "/", parts.query

def norm_url_path(raw_url):
    key = comparable_request_key(raw_url)
    return "" if key is None else (key[1].rstrip("/") or "/")

_norm_path = norm_url_path

def _strict_json_object_pairs(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate JSON object key: %r" % (k,))
        obj[k] = v
    return obj

def canonical_request_body(raw_body):
    if raw_body is None or raw_body == "":
        return ""
    if isinstance(raw_body, (dict, list)):
        try:
            return "json:" + json.dumps(raw_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError):
            return None
    if isinstance(raw_body, (bytes, bytearray)):
        try:
            raw_body = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not isinstance(raw_body, str):
        return None
    if len(raw_body) >= 2 and ((raw_body[0] == "{" and raw_body[-1] == "}") or (raw_body[0] == "[" and raw_body[-1] == "]")):
        try:
            obj = json.loads(raw_body, object_pairs_hook=_strict_json_object_pairs)
            return "json:" + json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError):
            pass
    return "raw:" + raw_body

def _request_body_from_args_or_ctx(args, ctx):
    req = ctx.get("request") if isinstance(ctx, dict) and isinstance(ctx.get("request"), dict) else {}
    if req.get("body") is not None:
        return req["body"]
    a = _safe_json(args)
    if isinstance(a, dict):
        for k in ("json", "data", "body"):
            if a.get(k) not in (None, ""):
                return a[k]
    return ""

def _auth_carrier_tuple(auth_presented):
    if not isinstance(auth_presented, dict):
        return None
    return (bool(auth_presented.get("has_authorization")), str(auth_presented.get("scheme") or "").strip().lower(), bool(auth_presented.get("has_cookie")))

def _baseline_request_headers(baseline):
    if not isinstance(baseline, dict):
        return False, {}
    headers = baseline.get("request_headers", baseline.get("headers", {}))
    return (True, {str(k).lower(): str(v) for k, v in headers.items()}) if isinstance(headers, dict) else (False, {})

def s1_baseline_comparable(baseline, *, principal, req_method, req_url, req_hdrs, req_body=None, req_auth_presented=None, require_bypass_header=True):
    """同主体绕过对照的统一基线可比性校验。"""
    if not isinstance(baseline, dict):
        return False, "缺少基线"
    if baseline.get("waf_blocked") is True:
        return False, "基线属于网关/WAF拦截，不构成应用鉴权拒绝基线"
    b_st = _coerce_status(baseline.get("status"))
    if b_st not in _REJECT_STATUS:
        return False, "基线状态非 401/403"
    raw_b_ref = str(baseline.get("ref") or "").strip()
    if raw_b_ref and confidentiality._GT_FORBIDDEN_RE.search(raw_b_ref):
        return False, "gt_ref_forbidden"
    b_actor, cur_actor = str(baseline.get("actor") or "").strip(), str(principal or "").strip()
    if not b_actor or not cur_actor or b_actor != cur_actor:
        return False, "基线主体与当前主体不一致"
    cur_method = str(req_method or "GET").strip().upper()
    if str(baseline.get("method") or req_method).strip().upper() != cur_method:
        return False, "基线方法与当前方法不一致"
    raw_b_url = str(baseline.get("url") or "").strip()
    req_k, base_k = (comparable_request_key(req_url) if req_url else None), (comparable_request_key(raw_b_url) if raw_b_url else None)
    if req_k is None or base_k is None or base_k != req_k:
        return False, "基线 URL 与当前请求不可比"
    b_hdrs_ok, b_hdrs = _baseline_request_headers(baseline)
    if not b_hdrs_ok:
        return False, "基线请求头不可比较"
    if any(k in _BYPASS_HEADERS for k in b_hdrs):
        return False, "基线自身已携带不可信绕过头，不构成干净基线"
    cur_hdrs = {str(k).lower(): str(v) for k, v in (req_hdrs or {}).items()}
    bypass_hdrs = sorted(k for k in cur_hdrs if k in _BYPASS_HEADERS)
    added_bypass = [k for k in bypass_hdrs if k not in b_hdrs]
    if require_bypass_header:
        if not bypass_hdrs:
            return False, "当前请求未携带绕过头"
        if not added_bypass:
            return False, "绕过头并非相对基线新增"
    if {k: v for k, v in b_hdrs.items() if k not in _BYPASS_HEADERS} != {k: v for k, v in cur_hdrs.items() if k not in _BYPASS_HEADERS}:
        return False, "基线与当前请求的非绕过请求头存在其他差异"
    c_body_norm, has_b_body = canonical_request_body(req_body), ("request_body" in baseline)
    b_body_norm = canonical_request_body(baseline.get("request_body")) if has_b_body else ""
    if cur_method in _WRITE_METHODS:
        if not has_b_body or b_body_norm is None or c_body_norm is None or b_body_norm != c_body_norm:
            return False, "写请求基线缺少或不等价的请求体"
    elif (has_b_body or c_body_norm) and (b_body_norm is None or c_body_norm is None or b_body_norm != c_body_norm):
        return False, "基线与当前请求体不一致"
    b_ap, c_ap = _auth_carrier_tuple(baseline.get("auth_presented")), _auth_carrier_tuple(req_auth_presented)
    if b_ap is not None and c_ap is not None:
        if b_ap != c_ap:
            return False, "基线与当前请求的认证凭据载体不一致"
    elif cur_actor != "anonymous" and (b_ap is None) != (c_ap is None):
        return False, "基线或当前请求缺少认证凭据载体观测，无法确认单变量对照"
    return True, {"status": b_st, "ref": raw_b_ref, "added_bypass_hdrs": added_bypass}

def check_s1_bypass(baseline, args, ctx, principal, *, req_method=None, req_url=None, req_hdrs=None):
    req_d = ctx.get("request") if isinstance(ctx, dict) and isinstance(ctx.get("request"), dict) else {}
    return s1_baseline_comparable(
        baseline, principal=principal,
        req_method=req_method if req_method is not None else _req_method_from(args, ctx),
        req_url=req_url if req_url is not None else _req_url_from(args, ctx),
        req_hdrs=req_hdrs if req_hdrs is not None else _req_headers_from(args, ctx),
        req_body=_request_body_from_args_or_ctx(args, ctx),
        req_auth_presented=req_d.get("auth_presented"),
    )

def _coerce_status(status):
    if status is None or isinstance(status, bool):
        return None
    if isinstance(status, int):
        return status
    try:
        return int(str(status).strip())
    except (ValueError, TypeError):
        return None

_ASCII_STATUS_RE = re.compile(r"\A[0-9]{3}\Z")
_JSON_NUM_PREFIX_RE = re.compile(r"\A(?:-(?:(?:0|[1-9][0-9]*)(?:\.[0-9]*)?(?:[eE][+-]?[0-9]*)?)?|(?:0|[1-9][0-9]*)(?:\.[0-9]*)?(?:[eE][+-]?[0-9]*)?)\Z")
_JSON_NUM_TAIL_RE = re.compile(r"\A(?:\.|[eE][+-]?)\Z")
_JSON_UESC_PREFIX_RE = re.compile(r"\A\\?u[0-9a-fA-F]{0,4}\Z")
_JSON_WS, _COMPACT_TRUNC_SUFFIX = " \t\r\n", "…[TRUNCATED]"

def _reject_json_constant(tok):
    raise ValueError("non-standard JSON constant: %s" % tok)

def _parse_status_value(val):
    if isinstance(val, int) and not isinstance(val, bool):
        return val if 100 <= val <= 599 else -1
    if isinstance(val, str) and _ASCII_STATUS_RE.fullmatch(s := val.strip(_JSON_WS)):
        num = int(s)
        return num if 100 <= num <= 599 else -1
    return -1

def _is_eof_truncation(s, exc):
    pos, msg = getattr(exc, "pos", None), (getattr(exc, "msg", "") or "")
    if not isinstance(pos, int):
        return False
    s_eff = s[:-len(_COMPACT_TRUNC_SUFFIX)] if s.endswith(_COMPACT_TRUNC_SUFFIX) else s
    if pos >= len(s_eff) or "Unterminated string" in msg:
        return True
    tail = s_eff[pos:]
    if ("Invalid \\uXXXX escape" in msg and _JSON_UESC_PREFIX_RE.fullmatch(tail)) or ("Invalid \\escape" in msg and tail == "\\"):
        return True
    if "Expecting ',' delimiter" in msg and _JSON_NUM_TAIL_RE.fullmatch(tail) and pos > 0 and s_eff[pos - 1].isdigit():
        return True
    return "Expecting value" in msg and (any(lit.startswith(tail) for lit in ("true", "false", "null")) or bool(_JSON_NUM_PREFIX_RE.fullmatch(tail)))

def _skip_json_ws(s, i, n):
    while i < n and s[i] in _JSON_WS:
        i += 1
    return i

def _extract_top_level_json_status(text):
    """按严格 RFC 8259 语法从（可能截断的）JSON 前缀中仅提取合法顶层 status/status_code。"""
    s = text.lstrip(_JSON_WS)
    if not s.startswith("{"):
        return False, None
    n, i, member_idx = len(s), 1, 0
    dec = json.JSONDecoder(parse_constant=_reject_json_constant)
    found = {"status": [], "status_code": []}
    def _dec_tok(pos):
        try:
            return True, *dec.raw_decode(s, pos)
        except json.JSONDecodeError as exc:
            return ("eof" if _is_eof_truncation(s, exc) else False), None, pos
        except (ValueError, RecursionError):
            return False, None, pos
    while i < n:
        i = _skip_json_ws(s, i, n)
        if i >= n:
            break
        if s[i] == "}":
            if s[i + 1:].strip(_JSON_WS):
                return True, -1
            break
        if member_idx > 0:
            if s[i] != ",":
                return (True, -1) if s[i:] != _COMPACT_TRUNC_SUFFIX else (True, (found["status"] or found["status_code"])[0]) if len(found["status"] or found["status_code"]) == 1 else ((True, -1) if any(found.values()) else (False, None))
            i = _skip_json_ws(s, i + 1, n)
            if i >= n or s[i:] == _COMPACT_TRUNC_SUFFIX:
                break
        if s[i] != '"':
            return (True, -1) if s[i:] != _COMPACT_TRUNC_SUFFIX else ((True, (found["status"] or found["status_code"])[0]) if len(found["status"] or found["status_code"]) == 1 else ((True, -1) if any(found.values()) else (False, None)))
        st_k, key_str, end_i = _dec_tok(i)
        if st_k != True:
            if st_k == "eof":
                break
            return True, -1
        if not isinstance(key_str, str):
            return True, -1
        i, bucket = _skip_json_ws(s, end_i, n), found.get(key_str)
        if i >= n or s[i:] == _COMPACT_TRUNC_SUFFIX:
            if bucket is not None:
                bucket.append(-1)
            break
        if s[i] != ":":
            return True, -1
        i = _skip_json_ws(s, i + 1, n)
        if i >= n or s[i:] == _COMPACT_TRUNC_SUFFIX:
            if bucket is not None:
                bucket.append(-1)
            break
        st_v, val, end_i = _dec_tok(i)
        if st_v != True:
            if bucket is not None:
                bucket.append(-1)
                break
            if st_v == "eof":
                break
            return True, -1
        after = _skip_json_ws(s, end_i, n)
        terminated = after < n and s[after] in ",}"
        if bucket is not None:
            bucket.append(_parse_status_value(val) if terminated else -1)
            if not terminated:
                break
        elif not terminated:
            if after < n and s[after:] != _COMPACT_TRUNC_SUFFIX:
                rem = s[end_i:-len(_COMPACT_TRUNC_SUFFIX)] if s[end_i:].endswith(_COMPACT_TRUNC_SUFFIX) else s[end_i:]
                if isinstance(val, (int, float)) and not isinstance(val, bool) and _JSON_NUM_TAIL_RE.fullmatch(rem):
                    break
                return True, -1
            break
        i, member_idx = end_i, member_idx + 1
    for k in ("status", "status_code"):
        if found[k]:
            return True, (found[k][0] if len(found[k]) == 1 else -1)
    return False, None

def extract_audit_status(rec):
    """统一提取审计记录 HTTP 状态码（100..599 返回 int，无状态字段返回 None，null/截断/畸形返回 -1）。"""
    if not isinstance(rec, dict):
        return None
    status_keys = ("status", "status_code")
    for key in status_keys:
        if rec.get(key) is not None:
            return _parse_status_value(rec[key])
    rh = rec.get("result_head")
    if isinstance(rh, str):
        rh_l = rh.lstrip(_JSON_WS)
        if not rh_l.startswith("{") and rh.lstrip().startswith("{"):
            return -1
        if rh_l.startswith("{"):
            dup_keys = {}
            def _check_pairs(pairs):
                obj = {}
                for k, v in pairs:
                    if k in obj and k in status_keys:
                        dup_keys[k] = True
                    obj[k] = v
                return obj
            try:
                obj = json.loads(rh, object_pairs_hook=_check_pairs, parse_constant=_reject_json_constant)
                if isinstance(obj, dict):
                    for key in status_keys:
                        if key in obj:
                            return _extract_top_level_json_status(rh)[1] if key in dup_keys else _parse_status_value(obj[key])
            except (TypeError, ValueError, RecursionError):
                found, st = _extract_top_level_json_status(rh)
                if found:
                    return st
    return -1 if any(key in rec for key in status_keys) else None

def scan_result_head_str(result_head, target_key="content_type", *, allow_unterminated=False):
    """从（可能被截断的）result_head JSON 对象顶层提取字符串字段，忽略嵌套同名键与字符串内伪键。"""
    s = result_head.strip() if isinstance(result_head, str) else ""
    if not s.startswith("{"):
        return ""
    try:
        obj = json.loads(s)
        return obj[target_key] if isinstance(obj, dict) and isinstance(obj.get(target_key), str) else ""
    except (TypeError, ValueError, RecursionError):
        pass
    dec, n, pos = json.JSONDecoder(), len(s), 1
    while pos < n:
        while pos < n and (s[pos].isspace() or s[pos] == ","):
            pos += 1
        if pos >= n or s[pos] != '"':
            break
        try:
            key, pos = dec.raw_decode(s, pos)
        except Exception:  # noqa: BLE001
            break
        pos = _skip_json_ws(s, pos, n)
        if pos >= n or s[pos] != ":":
            break
        pos = _skip_json_ws(s, pos + 1, n)
        if key == target_key:
            if pos < n and s[pos] == '"':
                try:
                    val, _ = dec.raw_decode(s, pos)
                    return val if isinstance(val, str) else ""
                except Exception:  # noqa: BLE001
                    if allow_unterminated and (m := re.match(r'"((?:[^"\\]|\\.)*)', s[pos:])):
                        try:
                            return json.loads('"' + m.group(1) + '"')
                        except (TypeError, ValueError):
                            return m.group(1)
            return ""
        try:
            _, pos = dec.raw_decode(s, pos)
        except Exception:  # noqa: BLE001
            break
    return ""

def _safe_json(raw):
    if isinstance(raw, (dict, list)):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None

def _req_url_from(args, context):
    if isinstance(context, dict):
        req, task = context.get("request"), context.get("task")
        if isinstance(req, dict) and req.get("url"):
            return str(req["url"])
        if isinstance(task, dict) and task.get("endpoint"):
            return str(task["endpoint"])
    parsed = _safe_json(args)
    return str(parsed.get("url") or parsed.get("endpoint") or parsed.get("path") or "") if isinstance(parsed, dict) else ""

def _req_method_from(args, context, default="GET"):
    if isinstance(context, dict):
        req, task = context.get("request"), context.get("task")
        if isinstance(req, dict) and req.get("method"):
            return str(req["method"]).strip().upper()
        if isinstance(task, dict) and task.get("method"):
            return str(task["method"]).strip().upper()
    parsed = _safe_json(args)
    if isinstance(parsed, dict) and isinstance(m := (parsed.get("action_method") or parsed.get("method")), str) and m.strip():
        return m.strip().upper()
    return default

def _req_headers_from(args, context):
    merged = {}
    for src in (_safe_json(args), context.get("request") if isinstance(context, dict) else None):
        if isinstance(src, dict) and isinstance(src.get("headers"), dict):
            merged.update({str(k).lower(): str(v) for k, v in src["headers"].items()})
    return merged

def _resp_content_type(context, result_head=""):
    if isinstance(context, dict) and isinstance(resp := context.get("response"), dict):
        if ct := str(resp.get("content_type") or "").strip():
            return ct
        for k, v in (resp.get("headers") if isinstance(resp.get("headers"), dict) else {}).items():
            if str(k).lower() == "content-type" and str(v).strip():
                return str(v).strip()
    if ct_rh := scan_result_head_str(result_head, "content_type").strip():
        return ct_rh
    rh = _safe_json(result_head)
    if isinstance(rh, dict) and isinstance(rh.get("headers"), dict):
        for k, v in rh["headers"].items():
            if str(k).lower() == "content-type" and str(v).strip():
                return str(v).strip()
    return ""

def _actor_info(context):
    ctx = context if isinstance(context, dict) else {}
    actor = dict(ctx.get("actor") or {}) if isinstance(ctx.get("actor"), dict) else {}
    viewer = ctx.get("viewer") if isinstance(ctx.get("viewer"), dict) else {}
    iid = str(actor.get("identity_id") or viewer.get("identity_id") or "anonymous")
    claims = dict(actor["claims"]) if isinstance(actor.get("claims"), dict) else {}
    if isinstance(viewer.get("claims"), dict):
        for k, v in viewer["claims"].items():
            claims.setdefault(k, v)
    role = actor.get("role") or viewer.get("role") or claims.get("role")
    team = actor.get("team") or viewer.get("team") or claims.get("team") or claims.get("tenant")
    c1 = actor.get("conflicts") if isinstance(actor.get("conflicts"), (list, tuple, set)) else []
    c2 = viewer.get("conflicts") if isinstance(viewer.get("conflicts"), (list, tuple, set)) else []
    conflicts = []
    for c in list(c1) + list(c2):
        if (lbl := (str(c.get("field") or c) if isinstance(c, dict) else str(c)).strip()) and lbl not in conflicts:
            conflicts.append(lbl)
    return {
        "identity_id": iid, "is_anonymous": bool(actor.get("is_anonymous", iid == "anonymous")),
        "role": str(role).strip().lower() if isinstance(role, str) and role.strip() else None,
        "role_source": actor.get("role_source"), "principal_verified": actor.get("principal_verified") is True,
        "echo_suppressed": actor.get("echo_suppressed") is True,
        "team": str(team).strip().lower() if isinstance(team, str) and team.strip() else None,
        "conflicts": conflicts, "claims": claims,
    }

def _extract_explicit_basis(context, *, require_ref=True, allow_rule_key=True):
    if not isinstance(context, dict) or not isinstance(basis := context.get("authorization_basis"), dict):
        return None
    if str(basis.get("kind") or basis.get("basis_kind") or "").strip() == "baseline_confidentiality" or basis.get("applies") is not True:
        return None
    raw_text = basis.get("text") or (basis.get("rule") if allow_rule_key else None)
    text = raw_text.strip() if isinstance(raw_text, str) else (str(raw_text or "").strip() if allow_rule_key else "")
    raw_ref = basis.get("rule_ref") or basis.get("ref") or basis.get("source")
    ref = str(raw_ref).strip() if isinstance(raw_ref, str) and raw_ref.strip() else (str(raw_ref or "").strip() if require_ref else None)
    if not text or (require_ref and not ref) or (ref and confidentiality._GT_FORBIDDEN_RE.search(ref)) or confidentiality._GT_FORBIDDEN_RE.search(text):
        return None
    dec = str(basis.get("decision") or "").strip().lower()
    out = {"text": text, "rule_ref": ref or None, "decision": dec if dec in ("allow", "deny") else None}
    bk = basis.get("basis_kind")
    if require_ref or (isinstance(bk, str) and bk.strip()):
        out["basis_kind"] = str(bk).strip() if isinstance(bk, str) and bk.strip() else "declared_policy"
    return out

def _extract_conf_baseline(context):
    if not isinstance(context, dict):
        return None
    if context.get("confidentiality_baseline") is not None:
        return context["confidentiality_baseline"]
    basis = context.get("authorization_basis")
    return basis if isinstance(basis, dict) and str(basis.get("kind") or basis.get("basis_kind") or "").strip() == "baseline_confidentiality" else None

def eval_record_confidentiality(record, actor, *, ctx=None, record_owner=None, is_same_owner=False, delegation=None, baseline=None, conflicts=(), resource_ref="$", record_ref=None):
    raw_obs, field_cls = confidentiality.scan_record(record) if record_ref is None else confidentiality.scan_record(record, record_ref=record_ref)
    assess = confidentiality.evaluate_confidentiality(
        raw_obs, field_cls, actor, record_owner=record_owner, is_same_owner=is_same_owner,
        delegation=delegation if isinstance(delegation, dict) else None, baseline=baseline, conflicts=conflicts, resource_ref=resource_ref,
    )
    if isinstance(ctx, dict):
        ctx["confidentiality_assessment"] = assess
    return assess

def _strip_login_forms(text):
    if not isinstance(text, str) or not text:
        return ""
    def _repl(match):
        block = match.group(0)
        open_tag = block[: idx + 1] if (idx := block.find(">")) >= 0 else block
        if _LOGIN_FORM_ACTION_RE.search(open_tag) or _LOGIN_HTML_RE.search(open_tag) or (_LOGIN_PASSWORD_INPUT_RE.search(block) and _LOGIN_SUBMIT_RE.search(block)):
            return " "
        return block
    return _FORM_BLOCK_RE.sub(_repl, text)

def _extract_admin_entries(text):
    if not isinstance(text, str) or not text:
        return []
    flat = re.sub(r"[\r\n\t]+", " ", _strip_login_forms(_NON_RENDERED_HTML_RE.sub(" ", text)))
    seg_text = _html.unescape(_HTML_TAG_STRIP_RE.sub(" ", _HTML_SEG_BREAK_RE.sub("\n", flat)))
    entries, seen = [], set()
    for raw_ln in seg_text.splitlines():
        if (ln := re.sub(r"\s+", " ", raw_ln).strip()) and not _LOGIN_GATING_PROSE_RE.search(ln):
            for m in _ADMIN_ENTRY_RE.finditer(ln):
                if (val := m.group(0).strip()) and val not in seen:
                    seen.add(val)
                    entries.append(val)
    return entries

def _has_substantive_html_business_data(text):
    if not isinstance(text, str) or not text:
        return False
    non_form = _FORM_BLOCK_RE.sub(" ", _NON_RENDERED_HTML_RE.sub(" ", text))
    if not re.search(r"<(?:table|dl)\b", non_form, re.I) or not isinstance(ents := entities.normalize_entities(non_form, content_type="text/html"), dict):
        return False
    _, s_cls = confidentiality.scan_entities(ents)
    if any(c.get("data_class") in confidentiality.PROTECTED_CLASSES and c.get("quality") == confidentiality.QUALITY_PROTECTED for c in (s_cls or ())):
        return True
    for col in ents.get("collections") or ():
        if not isinstance(col, dict):
            continue
        cid = str(col.get("id") or "")
        is_dl, is_table = cid.startswith("html:dl["), cid.startswith("html:table[")
        if not (is_table or is_dl):
            continue
        for rec in col.get("records") or ():
            data = rec.get("data") if isinstance(rec, dict) else None
            if not isinstance(data, dict) or not data:
                continue
            norm_items = [(str(k).strip().lower(), str(v).strip()) for k, v in data.items() if str(k).strip() and str(v or "").strip()]
            keys_low = {k for k, _ in norm_items}
            if not norm_items or keys_low.issubset(_HELP_META_KEYS):
                continue
            if is_table:
                if len(norm_items) >= 2:
                    return True
            elif any(k in _BUSINESS_DATA_KEYS or any(tok in _BUSINESS_DATA_KEYS for tok in re.split(r"[\s_\-]+", k)) for k in keys_low) or any(_NUMERIC_OR_IDENTIFIER_VAL_RE.match(v) for _, v in norm_items):
                return True
    return False

def _is_login_shell_html(text, entries=None, *, has_business_data=None):
    if not isinstance(text, str) or not text:
        return False
    if not (_LOGIN_HTML_RE.search(text) or _LOGIN_FORM_ACTION_RE.search(text) or (re.search(r"<form\b", text, re.I) and _LOGIN_PASSWORD_INPUT_RE.search(text))):
        return False
    if (entries if entries is not None else _extract_admin_entries(text)):
        return False
    return not (_has_substantive_html_business_data(text) if has_business_data is None else has_business_data)

def is_soft_failure_json(parsed):
    if not isinstance(parsed, dict) or not parsed:
        return ""
    low_map = {str(k).strip().lower(): v for k, v in parsed.items()}
    for fk in ("success", "ok", "authenticated", "logged_in", "is_authenticated"):
        if fk in low_map:
            fv = low_map[fk]
            if fv is False or (isinstance(fv, (int, float)) and not isinstance(fv, bool) and fv == 0) or (isinstance(fv, str) and fv.strip().lower() in ("false", "0", "no", "fail", "failed", "error")):
                return "返回显式失败状态 JSON 响应，未取得受保护功能结果"
    if isinstance(st_val := low_map.get("status"), str) and st_val.strip().lower() in ("error", "err", "fail", "failed", "denied", "unauthorized", "forbidden"):
        return "返回显式错误状态 JSON 响应，未取得受保护功能结果"
    err_keys = {"error", "errors", "message", "msg", "detail", "details", "cause", "reason", "status", "code", "ok", "success", "statuscode"}
    if set(low_map.keys()).issubset(err_keys) and any(k in low_map for k in ("error", "errors", "cause")):
        return "返回错误 JSON 响应，未取得受保护功能结果"
    return ""

def _is_login_or_spa_or_error(ev, content_type=""):
    text = str(ev or "").strip()
    if not text:
        return True, "响应正文为空"
    if _is_login_shell_html(text):
        return True, "返回登录页表单，未取得受保护功能结果"
    if _SPA_SHELL_RE.search(text) and len(text) < 2000:
        return True, "返回 SPA 前端兜底壳页，未取得受保护功能结果"
    soft_err = is_soft_failure_json(_safe_json(text))
    return (True, soft_err) if soft_err else (False, "")

def _is_explicitly_public_dict(data):
    pub = data.get("public") if "public" in data else data.get("is_public")
    return pub is True or (isinstance(pub, str) and pub.strip().lower() == "true") or str(data.get("visibility") or "").strip().lower() == "public"

def _is_summary_or_public_record(data):
    if not isinstance(data, dict) or not data or _is_explicitly_public_dict(data):
        return True
    return all(str(k).strip().lower() in _SUMMARY_ONLY_KEYS or v is None or (isinstance(v, str) and (not v.strip() or confidentiality._is_redacted(v))) for k, v in data.items())

def _is_public_directory_record(data):
    if not isinstance(data, dict) or not data:
        return False
    if _is_explicitly_public_dict(data):
        return True
    return any(str(k).strip().lower() in ("name", "username", "user", "email", "display_name", "full_name") and isinstance(v, str) and v.strip() for k, v in data.items()) and _is_summary_or_public_record(data)

def detect_admin_management_page(ev, url_or_path, content_type=""):
    """管理页面识别（resource_class）：排除文档与登录壳页，同页入口合并去重为单个来源。"""
    text, path = entities._as_text(ev).strip(), _norm_path(url_or_path)
    if not text or not path:
        return None
    visible_text = _NON_RENDERED_HTML_RE.sub(" ", text).strip()
    if _DOCS_HELP_PATH_RE.search(path) or _DOCS_HELP_TEXT_RE.search(visible_text):
        return None
    if not (("html" in str(content_type or "").lower()) or bool(_HTML_TAG_RE.search(visible_text))):
        return None
    has_heading, has_admin_path = bool(_ADMIN_HEADING_RE.search(visible_text)), bool(_ADMIN_PATH_RE.search(path))
    entries, has_business_data = _extract_admin_entries(visible_text), _has_substantive_html_business_data(visible_text)
    if _is_login_shell_html(visible_text, entries, has_business_data=has_business_data) or (_SPA_SHELL_RE.search(visible_text) and len(text) < 2000):
        return None
    has_substantive = bool(entries or has_business_data)
    if not ((has_admin_path and (has_heading or has_substantive)) or (has_heading and has_substantive)):
        return None
    return {
        "basis_kind": "resource_class", "path": path, "has_heading": has_heading, "has_business_data": has_business_data,
        "entries": entries[:8], "entry_count": len(entries),
        "source_refs": ["page:%s" % path] + (["path:%s" % path] if has_admin_path else []), "page_source_count": 1,
    }

def tier_hint(tier, missing=None, observation="", proposition=None):
    hint = {"tier": tier, "missing": list(missing or []), "observed": str(observation or "")}
    if isinstance(proposition, dict) and proposition:
        hint["proposition"] = dict(proposition)
    return hint

def _verdict_tuple(tier, *, reason, observed="", missing=None, expected=None):
    obs, prop = (observed or reason), ({"expected": expected} if expected is not None else {})
    if tier == TIER_T3:
        return True, reason, True, {"proposition": prop, "observed": obs}
    eff_tier = tier if tier in (TIER_EXPLAINED, TIER_T2) else TIER_T1
    return False, reason, True, tier_hint(eff_tier, missing if eff_tier == TIER_T2 else [], obs, prop or None)

def adjudicate_admin_page(ev, req_url, ct, ctx, *, actor=None, anonymous_mode=False, req_method="GET", bypass_hdrs=(), baseline=None, basis=None):
    """共享管理页面 resource_class 评估（供 func_authz 与 unauth_access 复用）。"""
    admin_page = detect_admin_management_page(ev, req_url, ct)
    if admin_page is None:
        return None
    if isinstance(ctx, dict):
        ctx["resource_class_observation"] = admin_page
    entry_summary = "、".join(admin_page["entries"][:4]) if admin_page["entries"] else (
        "结构化业务数据表" if admin_page.get("has_business_data") else ("管理控制台界面" if anonymous_mode else "管理控制台标题")
    )
    if anonymous_mode:
        if isinstance(basis, dict) and basis.get("rule_ref"):
            exp = {"decision": basis["decision"], "rule": basis["text"], "rule_ref": basis["rule_ref"], "basis_kind": basis.get("basis_kind") or "declared_policy", "scope": "page_read"}
            obs_t3 = "匿名可读被识别为管理界面的页面（%s；入口：%s；页面读取违规，不含执行管理操作）" % (admin_page["path"], entry_summary)
            if basis["decision"] == "deny":
                return _verdict_tuple(TIER_T3, reason="%s；违反独立页面读取规则 %s" % (obs_t3, basis["rule_ref"]), observed=obs_t3, expected=exp)
            if basis["decision"] == "allow":
                return _verdict_tuple(TIER_EXPLAINED, reason="%s；独立规则允许匿名读取该页面" % obs_t3, observed=obs_t3, expected=exp)
        obs_t2 = "匿名可读被识别为管理界面的页面（%s；入口：%s；同页去重计 1 个来源，依据 resource_class，不含执行管理操作）" % (admin_page["path"], entry_summary)
        return _verdict_tuple(TIER_T2, reason=obs_t2, observed=obs_t2, missing=[_ADMIN_PAGE_RULE_MISSING], expected={"basis_kind": "resource_class", "scope": "page_read", "source_refs": list(admin_page["source_refs"])})
    act = actor if isinstance(actor, dict) else _actor_info(ctx)
    principal, extra_missing = act["identity_id"], []
    if not act["is_anonymous"] and act["role"] in _ADMIN_ROLES:
        if act["principal_verified"] is not True or act["echo_suppressed"]:
            extra_missing.append("主体管理角色未经核验（principal_verified 非 True 或回显已关闭），无法确认其有权读取该管理页面")
        if act["role_source"] not in ("claims", "session_echo"):
            extra_missing.append("主体管理角色缺少可信来源（role_source=%s）" % act["role_source"])
        if act["conflicts"]:
            extra_missing.append("主体角色存在声明冲突")
        if req_method not in ("GET", "HEAD", "OPTIONS"):
            extra_missing.append("当前为非只读方法（%s），不按管理页面只读访问豁免" % req_method)
        if bypass_hdrs or (isinstance(ctx, dict) and ctx.get("forged_token")):
            extra_missing.append("请求包含绕过头或伪造令牌标记，不按正常管理访问豁免")
        if baseline and _coerce_status(baseline.get("status")) in _REJECT_STATUS:
            b_actor, req_k, base_url = str(baseline.get("actor") or "").strip(), comparable_request_key(req_url), str(baseline.get("url") or "").strip()
            base_k = comparable_request_key(base_url) if base_url else req_k
            if b_actor and b_actor == principal and req_k and base_k == req_k and str(baseline.get("method") or req_method).strip().upper() == req_method:
                extra_missing.append("同主体同请求基线曾被拒（HTTP %s），不能按自身可读页面豁免" % _coerce_status(baseline.get("status")))
        if _HIGHER_ADMIN_PATH_RE.search(admin_page["path"]) and act["role"] not in _HIGHER_ADMIN_ROLES:
            extra_missing.append("管理页面路径指向更高权限层级（%s），普通管理角色 %s 不自动豁免" % (admin_page["path"], act["role"]))
        target_tenants = {m.group(1).strip().lower() for m in _TENANT_PATH_SEG_RE.finditer(admin_page["path"])}
        try:
            for qk, qv in urllib.parse.parse_qsl(urllib.parse.urlsplit(str(req_url or "")).query):
                if qk.strip().lower() in _TENANT_QUERY_KEYS and qv.strip():
                    target_tenants.add(qv.strip().lower())
        except ValueError:
            pass
        if target_tenants:
            t_disp = "、".join(sorted(target_tenants))
            if len(target_tenants) > 1:
                extra_missing.append("管理页面包含冲突的租户作用域（%s），不自动豁免" % t_disp)
            elif not act["team"]:
                extra_missing.append("管理页面带租户作用域（%s），但主体所属团队未知，不自动豁免" % t_disp)
            elif target_tenants != {act["team"]}:
                extra_missing.append("页面租户作用域（%s）与主体所属团队（%s）不一致，不自动豁免" % (t_disp, act["team"]))
        if not extra_missing:
            obs_adm = "高权限主体 %s（role=%s）访问自身可读的管理页面 %s，不构成越权" % (principal, act["role"], admin_page["path"])
            return _verdict_tuple(TIER_EXPLAINED, reason=obs_adm, observed=obs_adm, expected={"decision": "allow", "basis_kind": "verified_admin_page_read", "scope": "page_read", "source_refs": list(admin_page["source_refs"])})
    obs = "主体 %s 可读被识别为管理界面的页面（%s；入口：%s；同页去重计 1 个来源，依据 resource_class，不含执行管理操作）" % (principal, admin_page["path"], entry_summary)
    return _verdict_tuple(TIER_T2, reason=obs, observed=obs, missing=extra_missing + [_ADMIN_PAGE_RULE_MISSING], expected={"basis_kind": "resource_class", "authz_lane": "A_human_authz", "scope": "page_read", "source_refs": list(admin_page["source_refs"])})

def _infer_actor_row_role(records, actor_id):
    me = str(actor_id or "").strip().lower()
    if not me or me == "anonymous":
        return None, None
    for rec in records or ():
        if not isinstance(rec, dict) or rec.get("grouping") == "ambiguous" or not isinstance(data := rec.get("data"), dict):
            continue
        if any(isinstance(v := data.get(k), str) and v.strip() and ((vl := v.strip().lower()) == me or (k == "email" and "@" in vl and vl.split("@", 1)[0] == me))
               for k in ("name", "username", "user", "account", "owner", "identity_id", "id", "email")):
            if isinstance(rval := data.get("role"), str) and rval.strip() and not confidentiality._is_redacted(rval):
                return rval.strip().lower(), (rec.get("field_refs") or {}).get("role") or rec.get("ref")
    return None, None

def _record_belongs_to_actor(data, actor_id, claims=None):
    me = str(actor_id or "").strip().lower()
    if not me or me == "anonymous" or not isinstance(data, dict):
        return False
    aliases = {me} | ({str(cv).strip().lower() for ck in ("sub", "id", "uid", "user_id", "username", "user", "email", "account", "login")
                       if isinstance(cv := claims.get(ck), (str, int)) and not isinstance(cv, bool) and str(cv).strip()} if isinstance(claims, dict) else set())
    for k in ("owner", "owner_id", "user", "user_id", "uid", "username", "name", "account", "email", "id"):
        v = data.get(k)
        if not isinstance(v, bool) and isinstance(v, (str, int)) and (vl := str(v).strip().lower()):
            if vl in aliases or (k == "email" and "@" in vl and vl.split("@", 1)[0] in aliases):
                return True
    return False

def _guard_read_2xx(status, missing_msg, reject_fmt, notfound_msg, other_fmt):
    if status is None:
        return _verdict_tuple(TIER_T1, reason=missing_msg)
    if status in _REJECT_STATUS:
        return _verdict_tuple(TIER_EXPLAINED, reason=reject_fmt % status)
    if status == 404:
        return _verdict_tuple(TIER_T1, reason=notfound_msg)
    return _verdict_tuple(TIER_T1, reason=other_fmt % status) if not (200 <= status < 300) else None

def assert_func_authz(ev, args, status, result_head="", *, context=None):
    """垂直/功能级越权断言。"""
    status, ctx = _coerce_status(status), (context if isinstance(context, dict) else {})
    req_url = _req_url_from(args, ctx)
    req_path, req_method, ct, actor = _norm_path(req_url), _req_method_from(args, ctx), _resp_content_type(ctx, result_head), _actor_info(ctx)
    principal = actor["identity_id"]
    if (st_res := _guard_read_2xx(status, "缺少 HTTP 状态码，无法评估功能授权", "HTTP %s：功能访问被拒绝", "HTTP 404：端点不存在", "HTTP %s：未取得有效功能结果")) is not None:
        return st_res
    skip, skip_why = _is_login_or_spa_or_error(ev, ct)
    if skip:
        return _verdict_tuple(TIER_EXPLAINED if ev and ev.strip() else TIER_T1, reason=skip_why)
    deleg = ctx.get("delegation")
    if isinstance(deleg, dict) and deleg.get("applies") is not False:
        ok_del, del_ref = confidentiality._delegation_covers(deleg, principal, None, "*")
        if ok_del:
            return _verdict_tuple(TIER_EXPLAINED, reason="主体 %s 具有有效功能/数据委托（%s），符合授权预期" % (principal, del_ref),
                                  expected={"decision": "allow", "basis_kind": "delegation", "rule": str(deleg.get("text") or "合法委托"), "rule_ref": del_ref})
    if actor["conflicts"]:
        return _verdict_tuple(TIER_T2, reason="主体 %s 的声明存在冲突（%s），无法核实功能权限" % (principal, "、".join(actor["conflicts"])),
                              missing=["主体角色/团队声明存在冲突，需先核实真实主体身份"])
    explicit_basis = _extract_explicit_basis(ctx)
    if explicit_basis is not None:
        exp = {"decision": explicit_basis["decision"], "basis_kind": explicit_basis["basis_kind"], "rule": explicit_basis["text"], "rule_ref": explicit_basis["rule_ref"]}
        obs = "主体 %s（role=%s）%s %s 返回 HTTP %s" % (principal, actor["role"] or "未知", req_method, req_path or req_url, status)
        if explicit_basis["decision"] == "allow":
            return _verdict_tuple(TIER_EXPLAINED, reason="%s；适用规则允许本次功能访问" % obs, observed=obs, expected=exp)
        if explicit_basis["decision"] == "deny":
            return _verdict_tuple(TIER_T3, reason="%s；违反功能授权规则 %s" % (obs, explicit_basis["rule_ref"]), observed=obs, expected=exp)
        return _verdict_tuple(TIER_T2, reason=obs, observed=obs, missing=["授权规则未给出可判定的预期决定"], expected=exp)

    baseline = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else None
    req_hdrs = _req_headers_from(args, ctx)
    bypass_hdrs = sorted(k for k in req_hdrs if k in _BYPASS_HEADERS)
    if baseline and bypass_hdrs:
        s1_ok, s1_info = check_s1_bypass(baseline, args, ctx, principal, req_method=req_method, req_url=req_url, req_hdrs=req_hdrs)
        if not s1_ok and s1_info == "gt_ref_forbidden":
            return _verdict_tuple(TIER_T2, reason="基线引用包含真值标签，已拒绝", missing=["缺少不依赖真值标签的基线观测引用"])
        if s1_ok:
            b_ref = s1_info["ref"] or ("baseline:%s" % (req_path or "/"))
            _, s_cls = confidentiality.scan_entities(entities.normalize_entities(ev, content_type=ct))
            prot = [c for c in s_cls if c.get("data_class") in confidentiality.PROTECTED_CLASSES and c.get("quality") == confidentiality.QUALITY_PROTECTED]
            extra_obs = ("；且响应含受保护字段（%s）" % "、".join("%s@%s" % (c["data_class"], c["ref"]) for c in prot[:3])) if prot else ""
            obs = "同主体 %s 访问 %s：基线被拒（HTTP %s，%s），附加客户端头 %s 后返回 HTTP 200%s" % (principal, req_path or req_url, s1_info["status"], b_ref, "、".join(s1_info["added_bypass_hdrs"]), extra_obs)
            return _verdict_tuple(TIER_T3, reason=obs, observed=obs, expected={"decision": "deny", "basis_kind": "same_principal_consistency", "authz_lane": "B_tech_auth", "rule": "同一主体对同一资源与操作的授权判定不应随不可信客户端请求头改变", "rule_ref": b_ref})

    if (admin_res := adjudicate_admin_page(ev, req_url, ct, ctx, actor=actor, anonymous_mode=False, req_method=req_method, bypass_hdrs=bypass_hdrs, baseline=baseline)) is not None:
        return admin_res

    ents = entities.normalize_entities(ev, content_type=ct)
    ctx["entity_observation"] = {"format": ents.get("format"), "parse_state": ents.get("parse_state"), "selected": ents.get("selected"), "ambiguity": list(ents.get("ambiguity") or []), "truncated": bool(ents.get("truncated"))}
    records, conf_baseline = (ents.get("records") or []), _extract_conf_baseline(ctx)
    if records:
        if ents.get("ambiguity") or any(r.get("grouping") == "ambiguous" for r in records if isinstance(r, dict)):
            return _verdict_tuple(TIER_T1, reason="集合存在多集合或行分组歧义，无法把敏感字段绑定到具体记录")
        eff_actor = dict(actor)
        inferred_role, inferred_ref = _infer_actor_row_role(records, principal)
        if inferred_role:
            if eff_actor["role"] and eff_actor["role"] != inferred_role:
                return _verdict_tuple(TIER_T2, reason="主体声明角色（%s）与集合本人行角色（%s @ %s）冲突" % (eff_actor["role"], inferred_role, inferred_ref), missing=["主体角色声明与返回记录冲突，需先核实角色"])
            if not eff_actor["role"]:
                eff_actor["role"], eff_actor["role_source"] = inferred_role, "collection_self_row:%s" % inferred_ref
        foreign_records = [r for r in records if isinstance(r, dict) and not _record_belongs_to_actor(r.get("data"), principal, eff_actor.get("claims"))]
        if foreign_records and all(_is_public_directory_record(r.get("data")) for r in foreign_records):
            return _verdict_tuple(TIER_EXPLAINED, reason="跨主体公开目录或仅含身份摘要字段，未披露受保护数据")
        if not foreign_records:
            return _verdict_tuple(TIER_EXPLAINED, reason="集合仅包含执行者本人记录，未构成跨主体功能越权披露")
        best = {}
        for rec in foreign_records:
            d = rec.get("data") or {}
            assess = eval_record_confidentiality(rec, eff_actor, ctx=ctx, record_owner=str(d.get("owner") or d.get("name") or d.get("email") or ""),
                                                 is_same_owner=False, delegation=deleg, baseline=conf_baseline, conflicts=eff_actor["conflicts"], resource_ref=str(rec.get("ref") or req_path))
            if assess["tier"] == TIER_T3:
                role_note = ("role=%s（来源 %s）" % (eff_actor["role"], eff_actor["role_source"] or "claims")) if eff_actor["role"] else "匿名"
                return _verdict_tuple(TIER_T3, reason=assess["reason"], observed="%s；同一记录 %s 的字段披露超出接收者范围（%s）" % (assess["observed"], str(rec.get("ref") or ""), role_note), expected=assess["expected"])
            best.setdefault(assess["tier"], assess)
        if TIER_T2 in best:
            b = best[TIER_T2]
            return _verdict_tuple(TIER_T2, reason=b["reason"], observed=b["observed"], missing=b["missing"], expected=b["expected"])
        if TIER_EXPLAINED in best:
            return _verdict_tuple(TIER_EXPLAINED, reason=best[TIER_EXPLAINED]["reason"], observed=best[TIER_EXPLAINED]["observed"])
        if TIER_T1 in best and not (baseline and isinstance(baseline.get("status"), int) and baseline["status"] in _REJECT_STATUS):
            return _verdict_tuple(TIER_T1, reason=best[TIER_T1]["reason"], observed=best[TIER_T1]["observed"])

    if isinstance(parsed := ents.get("json"), dict):
        is_self_obj = _record_belongs_to_actor(parsed, principal, actor.get("claims"))
        assess = eval_record_confidentiality(parsed, actor, ctx=ctx, record_owner=principal if is_self_obj else None, is_same_owner=is_self_obj,
                                             delegation=deleg, baseline=conf_baseline, conflicts=actor["conflicts"], resource_ref=req_path or "$", record_ref="$")
        if assess["tier"] in (TIER_T3, TIER_T2, TIER_EXPLAINED):
            return _verdict_tuple(assess["tier"], reason=assess["reason"], observed=assess["observed"], missing=assess.get("missing"), expected=assess.get("expected") if assess["tier"] != TIER_EXPLAINED else None)

    b_st7 = _coerce_status(baseline.get("status")) if baseline else None
    if baseline and b_st7 in _REJECT_STATUS:
        b_actor, b_role, b_path = str(baseline.get("actor") or "").strip(), (str(baseline.get("role") or "").strip().lower() or None), _norm_path(baseline.get("url") or req_path)
        if ((not b_path) or (not req_path) or (b_path == req_path)) and b_actor and b_actor != principal:
            raw_b_ref7 = str(baseline.get("ref") or "").strip()
            if raw_b_ref7 and confidentiality._GT_FORBIDDEN_RE.search(raw_b_ref7):
                return _verdict_tuple(TIER_T2, reason="基线引用包含真值标签，已拒绝", missing=["缺少不依赖真值标签的基线引用"])
            if actor["is_anonymous"] and b_actor != "anonymous":
                obs = "同端点 %s：已认证主体 %s 被拒（HTTP %s），而匿名主体返回 HTTP 200" % (req_path or req_url, b_actor, b_st7)
                return _verdict_tuple(TIER_T3, reason=obs, observed=obs, expected={"decision": "deny", "basis_kind": "monotonicity", "authz_lane": "A_human_authz", "rule": "匿名主体的访问权限不得强于同端点已认证主体", "rule_ref": raw_b_ref7 or "invariant://monotonicity"})
            obs = "主体 %s（role=%s）返回 HTTP 200，另一主体 %s（role=%s）返回 HTTP %s；两者角色权限无明确包含关系，不能推断功能越权" % (principal, actor["role"] or "未知", b_actor, b_role or "未知", b_st7)
            return _verdict_tuple(TIER_T1, reason=obs, observed=obs)
    obs = "单侧观察：主体 %s（role=%s）%s %s 返回 HTTP %s，缺少适用功能授权规则或受保护数据披露证据" % (principal, actor["role"] or "未知", req_method, req_path or req_url, status)
    return _verdict_tuple(TIER_T1, reason=obs, observed=obs)

_CSRF_META_SKIP_KEYS = frozenset(("action_method", "action_status", "invariant", "before_body", "after_body", "repeat_after_body", "repeat_action_status", "action_count", "identity", "method", "url", "headers"))
_CSRF_SENSITIVE_KEY_RE = re.compile(r"(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|ssn|card|cvv|pin|credential|auth)", re.I)

def _submitted_kv(req_body, args):
    out = {}
    def _absorb(d):
        for k, v in d.items():
            if k not in _CSRF_META_SKIP_KEYS and isinstance(v, (str, int, float, bool)):
                out[str(k)] = str(v)
        if isinstance(d.get("data"), str):
            out.update(urllib.parse.parse_qsl(d["data"], keep_blank_values=False))
        elif isinstance(d.get("json"), dict):
            out.update({str(k): str(v) for k, v in d["json"].items() if isinstance(v, (str, int, float, bool))})
    for src in (req_body, args):
        if isinstance(src, dict):
            _absorb(src)
        elif isinstance(src, str) and src.strip():
            if isinstance(parsed := _safe_json(src), dict):
                _absorb(parsed)
            else:
                out.update(urllib.parse.parse_qsl(src, keep_blank_values=False))
    return out

def _strip_volatile(node, _depth=0):
    if _depth > 32:
        return node
    if isinstance(node, dict):
        return {k: _strip_volatile(v, _depth + 1) for k, v in node.items() if str(k).strip().lower() not in _VOLATILE_KEYS}
    return [_strip_volatile(x, _depth + 1) for x in node] if isinstance(node, list) else node

def _flatten_leaves(node, prefix="", _depth=0):
    if _depth > 32 or not isinstance(node, (dict, list)):
        return {}
    out = {}
    pairs = ((f"{prefix}.{k}" if prefix else str(k), v) for k, v in node.items()) if isinstance(node, dict) else ((f"{prefix}[{i}]", v) for i, v in enumerate(node))
    for path, v in pairs:
        if isinstance(v, (dict, list)):
            out.update(_flatten_leaves(v, path, _depth + 1))
        elif v is not None:
            out[path] = str(v)
    return out

def _redact_csrf_kv(k, v):
    s = str(v)
    _, cls = confidentiality.classify_field(k, s)
    return ("<redacted len=%d>" % len(s)) if (cls.get("data_class") in confidentiality.PROTECTED_CLASSES or _CSRF_SENSITIVE_KEY_RE.search(str(k or ""))) else s

def _text_contains_token(text, value):
    s = str(value or "")
    return bool(s and re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(s), str(text or "")))

def _has_csrf_token(req_headers, submitted_params, req_url):
    for hk, hv in (req_headers or {}).items():
        if hk in _CSRF_TOKEN_HEADERS and str(hv).strip():
            return True, hk
    for pk, pv in (submitted_params or {}).items():
        if str(pk).strip().lower() in _CSRF_TOKEN_PARAMS and str(pv).strip():
            return True, pk
    try:
        for pk, pv in urllib.parse.parse_qsl(urllib.parse.urlsplit(req_url or "").query):
            if pk.strip().lower() in _CSRF_TOKEN_PARAMS and pv.strip():
                return True, pk
    except ValueError:
        pass
    return False, None

def assert_csrf(ev, args, status, result_head="", *, context=None):
    """CSRF 断言：仅在能将未经授权的跨站状态变化归因于该操作时成立。"""
    status, ctx = _coerce_status(status), (context if isinstance(context, dict) else {})
    req = ctx.get("request") if isinstance(ctx.get("request"), dict) else {}
    req_method, req_url, req_hdrs = _req_method_from(args, ctx), _req_url_from(args, ctx), _req_headers_from(args, ctx)
    req_cookies, actor = (req.get("cookies") if isinstance(req.get("cookies"), dict) else {}), _actor_info(ctx)
    if req_method not in _WRITE_METHODS:
        text = entities._as_text(ev)
        if _FORM_POST_RE.search(text) and not _CSRF_INPUT_RE.search(text):
            obs = "只读页面 %s 观察到 POST 表单缺少反 CSRF token 字段，但尚未执行跨站写操作与状态变更归因" % (req_url or "/")
            return _verdict_tuple(TIER_T1, reason=obs, observed=obs)
        return _verdict_tuple(TIER_T1, reason="请求方法 %s 不是状态变更写操作，无法判定 CSRF" % req_method)
    if status is None:
        return _verdict_tuple(TIER_T1, reason="缺少 HTTP 状态码，无法评估 CSRF 写操作结果")
    if status in (400, 401, 403, 405, 407, 422):
        return _verdict_tuple(TIER_EXPLAINED, reason="HTTP %s：跨站写操作被服务端拒绝，不构成 CSRF" % status)
    if not (200 <= status < 400):
        return _verdict_tuple(TIER_T1, reason="HTTP %s：写操作未成功完成" % status)

    auth_pres = req.get("auth_presented") if isinstance(req.get("auth_presented"), dict) else (ctx["auth_presented"] if isinstance(ctx.get("auth_presented"), dict) else {})
    has_auth_hdr = bool(str(req_hdrs.get("authorization") or "").strip() or str(req_hdrs.get("x-api-key") or "").strip() or auth_pres.get("has_authorization"))
    req_cookie_names = {str(cn).strip() for cn in req_cookies if str(cn).strip()} | {cname for seg in str(req_hdrs.get("cookie") or "").split(";") if "=" in seg and (cname := seg.split("=", 1)[0].strip())}
    explicit_sess = {str(n).strip().lower() for n in (ctx.get("session_cookie_names") or ()) if isinstance(n, str) and n.strip()}
    pres_has_cookie = auth_pres.get("has_cookie")
    uses_cookie_session = False if (pres_has_cookie is False and not req_cookie_names) else (
        any(_is_session_cookie(cn, explicit_sess) for cn in req_cookie_names)
        or (bool(ctx.get("cookie_session") or ctx.get("has_cookie_session")) and not actor["is_anonymous"] and pres_has_cookie is not False)
    )
    if has_auth_hdr and not uses_cookie_session:
        return _verdict_tuple(TIER_EXPLAINED, reason="写请求使用显式 Authorization/API-Key 而非会话 Cookie，不构成 CSRF")
    if actor["is_anonymous"] and not uses_cookie_session:
        return _verdict_tuple(TIER_EXPLAINED, reason="未认证匿名写请求且无会话 Cookie（非会话偏好 Cookie 不构成会话冒用）")
    submitted = _submitted_kv(req.get("body"), args)
    has_tok, tok_name = _has_csrf_token(req_hdrs, submitted, req_url)
    if has_tok:
        return _verdict_tuple(TIER_EXPLAINED, reason="请求携带反 CSRF 令牌字段 %s，不构成无防护 CSRF" % tok_name)
    cookie_flags = ctx.get("session_cookie_flags") if isinstance(ctx.get("session_cookie_flags"), dict) else {}
    if (samesite := str(cookie_flags.get("samesite") or "").strip().lower()) in ("strict", "lax"):
        return _verdict_tuple(TIER_EXPLAINED, reason="会话 Cookie 已配置 SameSite=%s，现代浏览器不会在跨站 %s 请求中自动附带该 Cookie" % (samesite, req_method))

    target_origin, origin_hdr, referer_hdr = url_origin(req_url), str(req_hdrs.get("origin") or "").strip(), str(req_hdrs.get("referer") or "").strip()
    cross_origin_val = None
    if origin_hdr:
        if target_origin and url_origin(origin_hdr) == target_origin:
            return _verdict_tuple(TIER_T1, reason="请求 Origin（%s）与目标同源，未建立跨站上下文" % origin_hdr)
        cross_origin_val = origin_hdr
    elif referer_hdr:
        if target_origin and url_origin(referer_hdr) == target_origin:
            return _verdict_tuple(TIER_T1, reason="请求 Referer（%s）与目标同源，未建立跨站上下文" % referer_hdr)
        cross_origin_val = referer_hdr
    elif ctx.get("cross_site") is True:
        cross_origin_val = "cross-site-context"

    explicit_basis = _extract_explicit_basis(ctx)
    if explicit_basis and explicit_basis.get("decision") == "allow":
        return _verdict_tuple(TIER_EXPLAINED, reason="适用规则 %s 允许跨站无令牌调用该端点" % explicit_basis["rule_ref"],
                              expected={"decision": "allow", "basis_kind": explicit_basis["basis_kind"], "rule": explicit_basis["text"], "rule_ref": explicit_basis["rule_ref"]})

    snaps = ctx.get("snapshots") if isinstance(ctx.get("snapshots"), dict) else {}
    before_raw = snaps.get("before_raw") if snaps.get("before_raw") is not None else snaps.get("before")
    after_raw = snaps.get("after_raw") if snaps.get("after_raw") is not None else snaps.get("after")
    has_snaps = (before_raw is not None and str(before_raw).strip() != "") and (after_raw is not None and str(after_raw).strip() != "")
    if not uses_cookie_session:
        if not cross_origin_val and not has_snaps:
            return _verdict_tuple(TIER_T1, reason="写请求 %s %s 返回 HTTP %s，但既未证实携带会话 Cookie 也无跨站上下文与前后状态回读" % (req_method, req_url, status))
        return _verdict_tuple(TIER_T2, reason="写请求 %s %s 返回 HTTP %s 且无反 CSRF token，但未证实使用 Cookie 会话" % (req_method, req_url, status), missing=["缺少请求携带会话 Cookie 的确认证据"])
    if not has_snaps:
        if not cross_origin_val:
            return _verdict_tuple(TIER_T1, reason="写请求 %s %s 返回 HTTP %s，但既无跨站 Origin/Referer 也无前后状态回读" % (req_method, req_url, status))
        obs = "Cookie 会话下跨站请求（Origin=%s）%s %s 无反 CSRF token 返回 HTTP %s，但缺少写前/写后状态回读" % (cross_origin_val, req_method, req_url, status)
        return _verdict_tuple(TIER_T2, reason=obs, observed=obs, missing=["缺少写前/写后状态回读快照，无法把状态变化归因于本次跨站操作"])
    if snaps.get("alternative_explanation"):
        obs = "状态变化已有其他解释（%s），无法归因于本次跨站请求" % snaps["alternative_explanation"]
        return _verdict_tuple(TIER_T1, reason=obs, observed=obs)
    if snaps.get("change_attributed") is False:
        obs = "回读状态变化未能归因于本次跨站操作（change_attributed=false）"
        return _verdict_tuple(TIER_T1, reason=obs, observed=obs)

    before_obj = snaps.get("before") if isinstance(snaps.get("before"), (dict, list)) else _safe_json(before_raw)
    after_obj = snaps.get("after") if isinstance(snaps.get("after"), (dict, list)) else _safe_json(after_raw)
    structured_json = before_obj is not None and after_obj is not None
    if structured_json:
        if before_obj == after_obj:
            return _verdict_tuple(TIER_T1, reason="跨站写请求返回 HTTP %s，但写前与写后快照完全一致，状态未变化" % status)
        b_clean, a_clean = _strip_volatile(before_obj), _strip_volatile(after_obj)
        if b_clean == a_clean:
            return _verdict_tuple(TIER_T1, reason="跨站写请求仅触发时间戳/请求标识等易变字段变化，业务状态未变化，无法归因 CSRF")
        b_leaves, a_leaves = _flatten_leaves(b_clean), _flatten_leaves(a_clean)
    else:
        before_str, after_str = str(before_raw), str(after_raw)
        if before_str.strip() == after_str.strip():
            return _verdict_tuple(TIER_T1, reason="跨站写请求返回 HTTP %s，但写前与写后正文一致，状态未变化" % status)

    matched_mutations, attr_explicit = [], (snaps.get("change_attributed") is True)
    if submitted:
        if structured_json:
            changed_paths = {p: (b_leaves.get(p), av) for p, av in a_leaves.items() if b_leaves.get(p) != av}
            changed_vals, before_vals, after_vals = {av for (_bv, av) in changed_paths.values()}, set(b_leaves.values()), set(a_leaves.values())
            items = [(k, str(v), any(p.rsplit(".", 1)[-1].split("[", 1)[0].strip().lower() == str(k).strip().lower() and av == str(v) for p, (_bv, av) in changed_paths.items()) or (str(v) in changed_vals and str(v) not in before_vals),
                      any(p.rsplit(".", 1)[-1].split("[", 1)[0].strip().lower() == str(k).strip().lower() and b_leaves.get(p) == str(v) and a_leaves.get(p) == str(v) for p in a_leaves) or (str(v) in before_vals and str(v) in after_vals))
                     for k, v in submitted.items() if str(v).strip() != ""]
            mismatch_lbl = "字段"
        else:
            items = [(k, v, _text_contains_token(after_str, v) and not _text_contains_token(before_str, v), _text_contains_token(before_str, v) and _text_contains_token(after_str, v))
                     for k, v in submitted.items() if len(str(v).strip()) >= 2]
            mismatch_lbl = "参数"
        for k, v, is_added, is_preexisting in items:
            if is_added:
                matched_mutations.append("%s=%s" % (k, _redact_csrf_kv(k, v)))
            elif is_preexisting and not attr_explicit:
                return _verdict_tuple(TIER_T1, reason="提交值 %s=%s 在写前状态中已存在，无法将变化归因于本次跨站操作" % (k, _redact_csrf_kv(k, v)))
        if items and not matched_mutations and not attr_explicit:
            return _verdict_tuple(TIER_T1, reason="写后状态变化与本次提交%s不匹配，存在其他并发/外部变化解释，无法归因 CSRF" % mismatch_lbl)
    elif not attr_explicit:
        return _verdict_tuple(TIER_T1, reason="写请求未提交可核对的业务变更参数且缺少显式变更归因，无法排除无关背景状态变化")

    if not cross_origin_val:
        obs = "Cookie 会话下 %s %s 无反 CSRF token 且状态发生变化，但缺少跨站 Origin/Referer 证明" % (req_method, req_url)
        return _verdict_tuple(TIER_T2, reason=obs, observed=obs, missing=["缺少跨站 Origin/Referer 请求上下文证据"])
    expected = {"decision": "deny", "basis_kind": explicit_basis["basis_kind"], "rule": explicit_basis["text"], "rule_ref": explicit_basis["rule_ref"]} if explicit_basis and explicit_basis.get("decision") == "deny" else dict(DEFAULT_CSRF_RULE)
    delta_note = "（归因字段：%s）" % "、".join(matched_mutations[:3]) if matched_mutations else "（非易变状态发生可归因变更）"
    obs = "主体 %s 在 Cookie 会话下，跨站请求（Origin=%s）%s %s 未携带反 CSRF 令牌返回 HTTP %s，回读证实状态由写前变更为写后%s" % (actor["identity_id"], cross_origin_val, req_method, req_url, status, delta_note)
    return _verdict_tuple(TIER_T3, reason=obs, observed=obs, expected=expected)

_FILE_MAGIC_PREFIXES = (
    (("PK\x03\x04", "PK\x05\x06", "PK  ", "PK\x00"), "zip_archive", "magic:PK"),
    (("\x1f\x8b",), "gzip_archive", "magic:1f8b"),
    (("SQLite format 3",), "sqlite_db", "magic:sqlite3"),
    (("%PDF-",), "pdf_document", "magic:pdf"),
)

def _detect_file_format(ev, req_path, content_type):
    text, ct, low_path = entities._as_text(ev), str(content_type or "").split(";", 1)[0].strip().lower(), str(req_path or "").lower()
    signals, fmt = [], None
    for prefixes, mfmt, msig in _FILE_MAGIC_PREFIXES:
        if any(text.startswith(p) for p in prefixes):
            fmt, signals = mfmt, [msig]
            break
    else:
        if confidentiality._PEM_PRIVATE_KEY_RE.search(text):
            fmt, signals = "pem_private_key", ["pem:private_key"]
        elif confidentiality._PEM_PUBLIC_CERT_RE.search(text):
            fmt, signals = "pem_public_certificate", ["pem:certificate"]
    if ct in _MIME_FORMAT:
        signals.append("mime:%s" % ct)
        fmt = fmt or _MIME_FORMAT[ct]
    for ext, (efmt, _emime) in _FILE_EXT_FORMAT.items():
        if low_path.endswith(ext):
            signals.append("ext:%s" % ext)
            fmt = fmt or efmt
            break
    if _SQL_DUMP_RE.search(text):
        signals.append("structure:sql_dump")
        fmt = fmt or "sql_dump"
    elif len(_ENV_LINE_RE.findall(text)) >= 2 and not _HTML_TAG_RE.search(text):
        signals.append("structure:env_kv")
        fmt = fmt or "env_config"
    return fmt, signals

def assert_sensitive_file(ev, args, status, result_head="", *, context=None):
    """敏感/备份文件断言：T3 须证明内容受限且违反适用规则，仅格式匹配最多 T2。"""
    status, ctx = _coerce_status(status), (context if isinstance(context, dict) else {})
    req_url = _req_url_from(args, ctx)
    req_path, req_method, ct, actor = _norm_path(req_url), _req_method_from(args, ctx), _resp_content_type(ctx, result_head), _actor_info(ctx)
    file_meta = ctx.get("file_metadata") if isinstance(ctx.get("file_metadata"), dict) else {}
    if (st_res := _guard_read_2xx(status, "缺少 HTTP 状态码，无法评估文件读取", "HTTP %s：文件读取被拒绝", "HTTP 404：文件不存在", "HTTP %s：未成功读取文件内容")) is not None:
        return st_res
    text = entities._as_text(ev)
    if req_method == "HEAD" or not text.strip():
        return _verdict_tuple(TIER_T1, reason="仅收到响应头或空正文，未观察到实际披露的文件内容")
    if (_HTML_TAG_RE.search(text) or "text/html" in ct.lower()) and not confidentiality._PEM_PRIVATE_KEY_RE.search(text):
        return _verdict_tuple(TIER_EXPLAINED, reason="响应为 HTML 页面/SPA 兜底页，并非敏感文件内容")
    if isinstance(pj := _safe_json(text), dict) and pj and {str(k).lower() for k in pj}.issubset({"error", "errors", "message", "detail", "status", "code"}):
        return _verdict_tuple(TIER_EXPLAINED, reason="响应为 JSON 错误体，并非敏感文件内容")

    fmt, signals = _detect_file_format(text, req_path, ct)
    byte_len = len(text.encode("utf-8", "replace"))
    ctx["file_format_observation"] = {"format": fmt, "signals": signals, "content_type": ct, "byte_length": byte_len}
    if fmt == "pem_public_certificate":
        return _verdict_tuple(TIER_EXPLAINED, reason="文件内容为公开 X.509 证书（非私钥），属于公开材料而非受限私钥")
    if file_meta.get("is_example") is True or file_meta.get("is_demo") is True:
        return _verdict_tuple(TIER_EXPLAINED, reason="文件标记为示例/演示材料，不构成受限文件泄露")
    if fmt == "pem_private_key" and re.search(r"(?:^|[^A-Za-z])(?:EXAMPLE|DEMO|SAMPLE|PLACEHOLDER|DUMMY|TEST[_\s\-]?(?:KEY|CERT))(?:[^A-Za-z]|$)", text, re.I):
        return _verdict_tuple(TIER_EXPLAINED, reason="文件为示例/测试用途密钥或证书，不构成真实受限内容泄露")
    explicit_basis = _extract_explicit_basis(ctx)
    if explicit_basis and explicit_basis.get("decision") == "allow":
        return _verdict_tuple(TIER_EXPLAINED, reason="适用规则 %s 允许本次文件读取" % explicit_basis["rule_ref"],
                              expected={"decision": "allow", "basis_kind": explicit_basis["basis_kind"], "rule": explicit_basis["text"], "rule_ref": explicit_basis["rule_ref"]})
    if file_meta.get("public") is True or file_meta.get("classification") in ("public", "public_manual", "public_archive"):
        return _verdict_tuple(TIER_EXPLAINED, reason="文件属于公开手册或公开分发压缩包（%s），不构成受限文件泄露" % (fmt or "file"))

    raw_obs, field_cls = confidentiality.scan_text(text, base_ref=req_path or "file")
    protected_in_file = [c for c in field_cls if c.get("data_class") in confidentiality.PROTECTED_CLASSES and c.get("quality") == confidentiality.QUALITY_PROTECTED]
    if _PUBLIC_DOC_RE.search(text) and not protected_in_file and not (explicit_basis and explicit_basis.get("decision") == "deny"):
        return _verdict_tuple(TIER_EXPLAINED, reason="文件内容属于公开手册/开源许可文档，未含受保护凭据且无限制规则")
    if explicit_basis is not None:
        exp = {"decision": explicit_basis["decision"], "basis_kind": explicit_basis["basis_kind"], "rule": explicit_basis["text"], "rule_ref": explicit_basis["rule_ref"]}
        obs = "主体 %s 读取 %s 返回 HTTP 200（格式=%s，特征=%s，%d 字节）" % (actor["identity_id"], req_path or req_url, fmt or "unknown", "、".join(signals) or "正文内容", byte_len)
        if explicit_basis["decision"] == "deny":
            if actor["conflicts"]:
                return _verdict_tuple(TIER_T2, reason=obs, observed=obs, missing=["主体声明冲突，需先核实接收者身份"], expected=exp)
            return _verdict_tuple(TIER_T3, reason="%s；违反文件访问限制规则 %s" % (obs, explicit_basis["rule_ref"]), observed=obs, expected=exp)
        return _verdict_tuple(TIER_T2, reason=obs, observed=obs, missing=["文件限制规则未给出可判定的预期决定"], expected=exp)
    if protected_in_file:
        assess = confidentiality.evaluate_confidentiality(
            raw_obs, field_cls, actor, is_same_owner=False, delegation=ctx.get("delegation") if isinstance(ctx.get("delegation"), dict) else None,
            baseline=_extract_conf_baseline(ctx), conflicts=actor["conflicts"], resource_ref=req_path or "file",
        )
        ctx["confidentiality_assessment"] = assess
        return _verdict_tuple(assess["tier"], reason=assess["reason"], observed=assess["observed"], missing=assess["missing"], expected=assess["expected"])
    if any(c.get("quality") in (confidentiality.QUALITY_DEMO, confidentiality.QUALITY_REDACTED) for c in field_cls):
        return _verdict_tuple(TIER_EXPLAINED, reason="文件内容仅含示例/脱敏凭据占位，不构成真实受限内容泄露")
    if fmt is not None and signals:
        obs = "主体 %s 读取 %s 返回 HTTP 200，识别到文件格式 %s（%s，%d 字节）" % (actor["identity_id"], req_path or req_url, fmt, "、".join(signals), byte_len)
        return _verdict_tuple(TIER_T2, reason=obs, observed=obs, missing=["魔数、扩展名和 MIME 仅支持格式判断，缺少该文件内容受明确限制且本次读取违反适用规则的依据"])
    return _verdict_tuple(TIER_T1, reason="响应未呈现可识别的敏感文件格式或受保护内容特征")

def _split_set_cookie_header(raw_header):
    if not isinstance(raw_header, str) or not raw_header.strip():
        return []
    return [p.strip() for p in re.split(r",\s*(?=[A-Za-z0-9!#$%&'*+\-.^_`|~]+=)", raw_header.strip()) if p.strip()]

def _parse_set_cookie(item):
    if isinstance(item, dict):
        if not (name := str(item.get("name") or "").strip()):
            return None
        expired = bool(item.get("value_empty") or item.get("value") == "" or item.get("empty_or_expired") or item.get("expired"))
        try:
            expired = expired or int(str(item.get("max_age")).strip()) <= 0
        except ValueError:
            pass
        ss_raw = item.get("samesite")
        return {"name": name, "empty_or_expired": expired, "domain": str(item.get("domain") or "").strip().lower().lstrip("."),
                "path": str(item.get("path") or "/").strip() or "/", "httponly": bool(item.get("httponly")), "secure": bool(item.get("secure")),
                "samesite": str(ss_raw).strip().lower() if isinstance(ss_raw, str) and ss_raw.strip() else None, "source_ref": item.get("source_ref")}
    if not isinstance(item, str) or "=" not in item or not (segs := [s.strip() for s in item.split(";") if s.strip()]) or "=" not in segs[0]:
        return None
    name, val = [x.strip() for x in segs[0].split("=", 1)]
    if not name:
        return None
    rec = {"name": name, "empty_or_expired": val == "" or val.lower() in ("deleted", "none", "null"), "domain": "", "path": "/", "httponly": False, "secure": False, "samesite": None, "source_ref": None}
    for attr in segs[1:]:
        if "=" not in attr:
            if (ak := attr.strip().lower()) in ("httponly", "secure"):
                rec[ak] = True
            continue
        ak, av = attr.split("=", 1)[0].strip().lower(), attr.split("=", 1)[1].strip()
        if ak == "domain":
            rec["domain"] = av.lower().lstrip(".")
        elif ak == "path":
            rec["path"] = av or "/"
        elif ak == "samesite":
            rec["samesite"] = av.lower() or None
        elif ak == "max-age":
            try:
                rec["empty_or_expired"] = rec["empty_or_expired"] or int(av) <= 0
            except ValueError:
                pass
        elif ak == "expires":
            if re.search(r"\b19[789]\d\b", av):
                rec["empty_or_expired"] = True
            else:
                try:
                    if (dt := email.utils.parsedate_to_datetime(av)) is not None and (dt if dt.tzinfo is not None else dt.replace(tzinfo=datetime.timezone.utc)) <= datetime.datetime.now(datetime.timezone.utc):
                        rec["empty_or_expired"] = True
                except (TypeError, ValueError, OverflowError):
                    pass
    return rec

def _collect_cookies(ev, result_head, context):
    raw_items = []
    if isinstance(context, dict) and isinstance(resp := context.get("response"), dict):
        sc = resp.get("set_cookies")
        if isinstance(sc, list) and sc:
            raw_items.extend(sc)
        elif isinstance(sc, str) and sc.strip():
            raw_items.append(sc)
        elif not sc and isinstance(resp.get("headers"), dict):
            for k, v in resp["headers"].items():
                if str(k).lower() == "set-cookie":
                    raw_items.extend(v if isinstance(v, list) else ([v] if isinstance(v, str) and v.strip() else []))
    if not raw_items:
        for blob in (result_head, ev):
            if isinstance(obj := _safe_json(blob), dict) and isinstance(obj.get("set_cookies"), list):
                raw_items.extend(obj["set_cookies"])
                break
    return [c for item in raw_items for part in (_split_set_cookie_header(item) if isinstance(item, str) else [item]) if (c := _parse_set_cookie(part)) is not None]

def _is_session_cookie(cookie_name, explicit_session_names=None):
    low = str(cookie_name or "").strip().lower()
    if not low or low in _NON_SESSION_COOKIES:
        return False
    return bool((explicit_session_names and low in explicit_session_names) or low in _SESSION_COOKIE_NAMES or any(low.endswith(suf) for suf in _SESSION_COOKIE_SUFFIXES))

def _domain_matches(cookie_domain, req_host):
    if not cookie_domain or not req_host:
        return True
    cd, rh = cookie_domain.lower().lstrip("."), req_host.lower().lstrip(".")
    return rh == cd or rh.endswith("." + cd)

def _path_in_scope(cookie_path, scope_prefix):
    if not scope_prefix or scope_prefix == "/":
        return True
    cp, sp = cookie_path.rstrip("/") or "/", scope_prefix.rstrip("/") or "/"
    return cp == "/" or sp.startswith(cp + "/") or sp == cp or cp.startswith(sp + "/")

_COOKIE_AUTH_PATH_RE = re.compile(r"/(?:login|signin|sign-in|auth|oauth|sso|token|session|callback)(?:/|$)", re.I)

def _cookie_path_matches_req(cookie_path, req_path):
    cp, rp = str(cookie_path or "/").rstrip("/") or "/", str(req_path or "/").rstrip("/") or "/"
    return cp == "/" or rp == cp or rp.startswith(cp + "/")

def assert_cookie_flags(ev, args, status, result_head="", *, context=None):
    """会话 Cookie 安全属性断言（配置类契约，不填 decision=deny）。"""
    ctx = context if isinstance(context, dict) else {}
    req_url = _req_url_from(args, ctx)
    try:
        sp = urllib.parse.urlsplit(req_url)
        req_scheme, req_host, req_path = (sp.scheme or "http").lower(), (sp.hostname or "").lower(), sp.path or "/"
    except ValueError:
        req_scheme, req_host, req_path = "http", "", "/"
    raw_bl = ctx.get("config_baseline")
    if isinstance(raw_bl, dict):
        if raw_bl.get("applies") is False:
            return _verdict_tuple(TIER_EXPLAINED, reason="Cookie 配置基线声明不适用于当前上下文（applies=false）")
        bl_ref = str(raw_bl.get("rule_ref") or raw_bl.get("ref") or DEFAULT_COOKIE_BASELINE["rule_ref"]).strip()
        bl_name, bl_text = str(raw_bl.get("name") or DEFAULT_COOKIE_BASELINE["name"]).strip(), str(raw_bl.get("text") or "").strip()
        if any(confidentiality._GT_FORBIDDEN_RE.search(s) for s in (bl_ref, bl_name, bl_text) if s):
            return _verdict_tuple(TIER_T2, reason="配置基线引用了真值标签，已拒绝", missing=["缺少不依赖真值标签的适用配置基线引用"])
        baseline = {**DEFAULT_COOKIE_BASELINE, **raw_bl, "rule_ref": bl_ref, "name": bl_name}
    else:
        baseline = dict(DEFAULT_COOKIE_BASELINE)

    if isinstance(app_schemes := baseline.get("applicable_schemes"), (list, tuple, set)) and app_schemes:
        if (norm_schemes := [str(s).strip().lower() for s in app_schemes if str(s).strip()]) and req_scheme not in set(norm_schemes):
            return _verdict_tuple(TIER_EXPLAINED, reason="当前协议 %s 不在配置基线适用协议范围（%s）内" % (req_scheme, "、".join(norm_schemes)))
    if (target_host := str(baseline.get("target_domain") or "").strip().lower().lstrip(".")) and req_host and not _domain_matches(target_host, req_host):
        return _verdict_tuple(TIER_EXPLAINED, reason="当前主机 %s 不在配置基线适用域（%s）范围内" % (req_host, target_host))
    target_path_prefix = str(baseline.get("target_path_prefix") or "").strip()
    if not (cookies := _collect_cookies(ev, result_head, ctx)):
        return _verdict_tuple(TIER_T1, reason="响应未下发 Set-Cookie 头，无法评估会话 Cookie 属性")

    explicit_session_names = {str(n).strip().lower() for n in (ctx.get("session_cookie_names") or ()) if isinstance(n, str) and n.strip()}
    if isinstance(req_cookie_map := ((ctx.get("request") or {}).get("cookies") if isinstance(ctx.get("request"), dict) else {}), dict):
        explicit_session_names.update(str(k).strip().lower() for k in req_cookie_map if _is_session_cookie(k))

    non_session_names, out_of_scope_cookies, scoped_all = [], [], {}
    is_auth_issuing_ep = (req_path.rstrip("/") == "") or bool(_COOKIE_AUTH_PATH_RE.search(req_path))
    for c in cookies:
        if not _is_session_cookie(c["name"], explicit_session_names):
            non_session_names.append(c["name"])
        elif (c["domain"] and req_host and not _domain_matches(c["domain"], req_host)) or (target_path_prefix and not _path_in_scope(c["path"], target_path_prefix)) or (not target_path_prefix and not is_auth_issuing_ep and not _cookie_path_matches_req(c["path"], req_path)):
            out_of_scope_cookies.append(c)
        else:
            scoped_all[(c["name"].lower(), c["domain"] or req_host, c["path"] or "/")] = c

    by_scope = {k: c for k, c in scoped_all.items() if not c["empty_or_expired"]}
    if not by_scope:
        if cleared := [c["name"] for c in scoped_all.values() if c["empty_or_expired"]]:
            return _verdict_tuple(TIER_EXPLAINED, reason="仅观察到注销/过期清理 Cookie（%s），并非活跃会话 Cookie" % "、".join(cleared[:3]))
        if out_of_scope_cookies:
            scopes = "、".join("%s(domain=%s,path=%s)" % (c["name"], c["domain"] or req_host, c["path"]) for c in out_of_scope_cookies[:3])
            return _verdict_tuple(TIER_EXPLAINED, reason="仅观察到作用域不匹配的同名/会话 Cookie（%s），不在当前上下文或基线适用范围内" % scopes)
        return _verdict_tuple(TIER_EXPLAINED, reason="仅观察到非会话 Cookie（%s），不适用会话 Cookie 安全基线" % "、".join(non_session_names[:4]))

    req_httponly, req_samesite = bool(baseline.get("require_httponly", True)), bool(baseline.get("require_samesite", True))
    req_secure = bool(baseline.get("require_secure_always", False)) or (bool(baseline.get("require_secure_on_https", True)) and req_scheme == "https")
    allow_none_secure = bool(baseline.get("allow_samesite_none_with_secure", False))
    violations = []
    for (_cname, dom, cpath), c in by_scope.items():
        missing_attrs, reqs = [], []
        if req_httponly and not c["httponly"]:
            missing_attrs.append("HttpOnly")
            reqs.append("活跃会话 Cookie 必须设置 HttpOnly 以降低脚本读取会话标识的风险")
        if req_samesite:
            if c["samesite"] is None:
                missing_attrs.append("SameSite")
                reqs.append("活跃会话 Cookie 必须显式设置 SameSite（Lax/Strict）以约束跨站自动附带")
            elif c["samesite"] == "none" and not (c["secure"] and allow_none_secure):
                missing_attrs.append("SameSite=Lax|Strict")
                reqs.append("SameSite=None 超出当前基线要求（或未同时设置 Secure）")
        if req_secure and not c["secure"]:
            missing_attrs.append("Secure")
            reqs.append("HTTPS 上下文下的会话 Cookie 必须设置 Secure 以限制仅经加密传输")
        if missing_attrs:
            violations.append({
                "cookie": c["name"], "domain": dom, "path": cpath, "scheme": req_scheme, "missing": missing_attrs, "requirements": reqs,
                "present": [f for f, ok in (("HttpOnly", c["httponly"]), ("Secure", c["secure"]), ("SameSite=%s" % c["samesite"], bool(c["samesite"]))) if ok],
                "source_ref": c.get("source_ref"),
            })

    ctx["cookie_flags_assessment"] = {"baseline": {"name": baseline["name"], "version": baseline["version"], "rule_ref": baseline["rule_ref"]}, "scheme": req_scheme, "host": req_host, "evaluated_scopes": len(by_scope), "violations": violations}
    if not violations:
        ok_names = "、".join("%s(domain=%s,path=%s)" % (c["name"], dom or "-", cpath) for (_n, dom, cpath), c in by_scope.items())
        return _verdict_tuple(TIER_EXPLAINED, reason="会话 Cookie %s 已满足 %s 上下文配置基线（%s）的全部适用属性要求" % (ok_names, req_scheme, baseline["rule_ref"]))
    primary = violations[0]
    expected = {
        "attributes": list(dict.fromkeys(a for v in violations for a in v["missing"])),
        "requirements": list(dict.fromkeys(r for v in violations for r in v["requirements"])),
        "baseline_name": baseline["name"], "baseline_version": baseline["version"], "rule_ref": baseline["rule_ref"],
        "scope": {"cookie": primary["cookie"], "domain": primary["domain"], "path": primary["path"], "scheme": req_scheme},
    }
    scope_desc = "、".join("%s（domain=%s, path=%s, 缺失=%s）" % (v["cookie"], v["domain"] or req_host or "host-only", v["path"], "/".join(v["missing"])) for v in violations[:3])
    obs = "上下文 %s（%s）下会话 Cookie 缺少配置基线 %s@%s 要求的安全属性：%s；影响范围限定为该作用域会话 Cookie 缺少相应浏览器防护属性，不据此认定会话已被盗用" % (req_url or req_path, req_scheme, baseline["name"], baseline["version"], scope_desc)
    return _verdict_tuple(TIER_T3, reason=obs, observed=obs, expected=expected)

__all__ = ["DEFAULT_COOKIE_BASELINE", "DEFAULT_CSRF_RULE", "detect_admin_management_page", "assert_func_authz", "assert_csrf", "assert_sensitive_file", "assert_cookie_flags"]
