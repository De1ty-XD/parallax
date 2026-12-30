#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""前端 JS 静态分析：并发抓取同源 bundle，结合 jsluice 与自有规则提取端点、凭据与存储键。

安全边界：顶层 URL 与每跳重定向均经 check_scope 校验，默认禁用系统代理（FX_PROXY 启用），不执行 JS。
"""
import concurrent.futures
import json
import os
import re
import subprocess
import threading
import urllib.parse
import urllib.request

from http_common import insecure_https_handler as _insecure_https, is_attachment

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _resolve_tools_bin() -> str:
    env_dir = os.environ.get("PARALLAX_TOOLS_DIR")
    if env_dir:
        return os.path.join(os.path.abspath(env_dir), "bin")
    local = os.path.join(ROOT, "tools", "bin")
    parent = os.path.join(os.path.dirname(ROOT), "tools", "bin")
    if not os.path.isdir(local) and os.path.isdir(parent):
        return parent
    return local


BIN = _resolve_tools_bin()

MAX_OUTPUT = 1800          # 单次工具结果总预算
MAX_JS = 8                 # 最多抓取的 JS 文件数
MAX_JS_BYTES = 3 * 1024 * 1024  # 单个 JS 文件默认读取上限（3MB）
_MIN_JS_BYTES = 64 * 1024
_HARD_MAX_JS_BYTES = 16 * 1024 * 1024


def get_max_js_bytes() -> int:
    """读取单个 JS 文件最大字节上限（FX_JS_MAX_BYTES 可配置）。"""
    raw = os.environ.get("FX_JS_MAX_BYTES")
    if raw is None or not str(raw).strip():
        return MAX_JS_BYTES
    try:
        val = int(str(raw).strip())
    except ValueError:
        return MAX_JS_BYTES
    return max(_MIN_JS_BYTES, min(_HARD_MAX_JS_BYTES, val))


def js_tpl_base_strip_enabled() -> bool:
    """回滚开关：FX_JS_TPL_BASE_STRIP=0 关闭模板字面量基址前缀剥离。"""
    return os.environ.get("FX_JS_TPL_BASE_STRIP", "1").strip() != "0"


_SITE_OPENAPI_WRAPPER_JS_RE = re.compile(
    r"(?:^|/)(?:swagger-ui-init|swagger-initializer)(?:[-._][A-Za-z0-9_.-]*)?\.m?js$",
    re.I,
)
VENDOR_JS_ASSET_RE = re.compile(
    r"(?:^|/)(?:vendor|vendors|polyfill|polyfills|chunk-vendors|jquery|react(?:-dom)?|"
    r"vue(?:\.runtime)?|angular|lodash|bootstrap|"
    r"swagger-ui(?:-bundle|-standalone-preset)?|redoc(?:\.standalone)?|graphiql)"
    r"(?:[-._][A-Za-z0-9_.-]*)?\.(?:m?js|js\.map|map)$"
    r"|(?:^|/)(?:swagger-ui|graphiql|redoc)/[^/]+\.(?:m?js|js\.map|map)$",
    re.I,
)
_VENDOR_BANNER_HEAD_RE = re.compile(
    r"(?:redoc\.standalone\.js\.LICENSE|swagger-ui-(?:bundle|standalone-preset)\.js\.LICENSE|"
    r"@license\s+React\b|jQuery\s+JavaScript\s+Library\s+v\d)",
    re.I,
)
_OPENAPI_EMBED_MARK_RE = re.compile(
    r"__redoc_state\s*=|SwaggerUIBundle\s*\(",
)


def is_vendor_js_asset(url_or_path: str = "", body_head: str = "") -> bool:
    """判断脚本资源是否为第三方框架或 API 文档 UI 库（排除携带站点 OpenAPI 的 init 包装脚本）。"""
    raw_u = url_or_path if isinstance(url_or_path, str) else ""
    raw_b = body_head if isinstance(body_head, str) else ""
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
    if raw_b:
        head = raw_b[:2048]
        if _VENDOR_BANNER_HEAD_RE.search(head) and not _OPENAPI_EMBED_MARK_RE.search(raw_b[-4096:]):
            return True
    return False
MAX_HTML_BYTES = 2 * 1024 * 1024
WORKERS = 4                # 抓取并发上限
FETCH_TIMEOUT = 10
JSLUICE_TIMEOUT = 45
MAX_ENDPOINTS = 60
MAX_CREDS = 30
MAX_COMMENTS = 10

UA = "Mozilla/5.0 (compatible; fx-js-scan/1.0)"


# 1. 工具函数
def _which(name):
    for d in (BIN,):
        p = os.path.join(d, name)
        if os.path.exists(p) and os.access(p, os.X_OK):
            return p
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.exists(p) and os.access(p, os.X_OK):
            return p
    return None


def _run(argv, stdin_bytes=None, timeout=JSLUICE_TIMEOUT):
    """运行子进程并返回 (stdout, stderr, rc)，不抛异常。"""
    env = dict(os.environ)
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
              "http_proxy", "https_proxy", "all_proxy"):
        env.pop(k, None)
    env["NO_PROXY"] = "*"
    try:
        p = subprocess.run(argv, input=stdin_bytes, capture_output=True,
                           timeout=timeout, env=env, cwd=ROOT)
        return (p.stdout.decode("utf-8", "replace"),
                p.stderr.decode("utf-8", "replace"), p.returncode)
    except subprocess.TimeoutExpired:
        return "", "TIMEOUT", -1
    except FileNotFoundError:
        return "", "BINARY_NOT_FOUND: %s" % argv[0], -2
    except Exception as e:
        return "", "%s: %s" % (type(e).__name__, str(e)[:120]), -3


def _make_opener():
    """构建 HTTP opener：默认忽略系统代理（FX_PROXY 显式启用），重定向经作用域校验。"""
    from tools import check_scope

    class _ScopedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl,
                             _check=check_scope):
            _check(newurl)          # 跳转出作用域时抛 OutOfScope
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    fx = (os.environ.get("FX_PROXY") or "").strip()
    proxies = {"http": fx, "https": fx} if fx else {}
    # 与 http_request 保持一致禁用证书校验
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(proxies), _ScopedRedirect(),
        _insecure_https())


def _fetch(url, opener, limit=None):
    """GET 指定资源并最多读取 limit 字节，不抛异常。"""
    if limit is None:
        limit = get_max_js_bytes()
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": UA, "Accept": "*/*"})
        with opener.open(req, timeout=FETCH_TIMEOUT) as r:
            status = getattr(r, "status", 200)
            raw = b"" if is_attachment(r.headers) else r.read(limit + 1)
            ctype = (r.headers.get("content-type") or "")[:60]
        return {"url": url, "status": status, "bytes": len(raw),
                "content_type": ctype, "body": raw[:limit],
                "cut": len(raw) > limit}
    except Exception as e:
        return {"url": url, "error": "%s: %s" % (type(e).__name__, str(e)[:120])}


# 2. 自有静态提取规则

# 端点规则
_SCRIPT_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>'"]+))""", re.I)

# 引号路径与占位符归一化为 {id}
_QUOTED_PATH_RE = re.compile(
    r"""(["'`])(/[A-Za-z0-9_\-./{}:$#?=&]{1,150}?)\1""")
# 反引号模板字面量基址前缀
_TPL_BASE_PATH_RE = re.compile(
    r"""`(\$\{[A-Za-z_$][A-Za-z0-9_$.]*\}/[^`\s"'\\]{1,180})`""")

# 注释中的 API 风格路径
_COMMENT_PATH_RE = re.compile(
    r"""(?<![A-Za-z0-9_\-./])/(?:api|internal|admin|debug|v\d|rest|graphql|oauth)"""
    r"""[A-Za-z0-9_\-./{}:]{0,120}""")

_STATIC_EXT_RE = re.compile(
    r"""\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|txt|xml|pdf)$""",
    re.I)
_API_HINT_RE = re.compile(
    r"""^/(?:api|v\d|rest|graphql|internal|admin|debug|auth|oauth|users?|documents?"""
    r"""|reports?|files?|tenants?|audit|config|routes|health|login|logout|search"""
    r"""|feedback|partner|import|export|render|fetch|restore|ping|echo|products?"""
    r"""|orders?|me|token|refresh|upload|download|me)\b""", re.I)


_SIMPLE_TPL_EXPR_RE = re.compile(
    r"^\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\s*$"
)
_REGEX_FLAG_PATH_RE = re.compile(
    r"^/(?:[gimsuy]|gi|ig|gm|mg|gs|sg|gim|gmi|igm|img|mgi|mig|gims|gu|ug|gy|yg)$"
)
_FORBIDDEN_ROUTE_PATH_CHARS = frozenset("()[]*^$|\\,;'\"`")
_VALID_BRACE_PH_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_.-]*\}")
_VALID_ANGLE_PH_RE = re.compile(r"<[A-Za-z_][A-Za-z0-9_-]*>")
_VALID_FIRST_SEG_RE = re.compile(
    r"^/(?:[A-Za-z0-9_.~-]+|\{[A-Za-z_][A-Za-z0-9_.-]*\}|:[A-Za-z_][A-Za-z0-9_-]*|<[A-Za-z_][A-Za-z0-9_-]*>)(?:/|$)"
)


def _valid_js_route_path_part(path_part):
    if not isinstance(path_part, str) or len(path_part) < 2 or path_part.startswith("//"):
        return False
    if _REGEX_FLAG_PATH_RE.match(path_part):
        return False
    if any(
        ch in _FORBIDDEN_ROUTE_PATH_CHARS or ch.isspace() or ord(ch) <= 0x1F or ord(ch) == 0x7F
        for ch in path_part
    ):
        return False
    if "{" in path_part or "}" in path_part:
        rem_b = _VALID_BRACE_PH_RE.sub("", path_part)
        if "{" in rem_b or "}" in rem_b:
            return False
    if "<" in path_part or ">" in path_part:
        rem_a = _VALID_ANGLE_PH_RE.sub("", path_part)
        if "<" in rem_a or ">" in rem_a:
            return False
    if not _VALID_FIRST_SEG_RE.match(path_part):
        return False
    return True


_STATIC_FIRST_SEG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_STATIC_SEG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,63}$")


def strip_tpl_base_prefix(raw_path, *, in_http_call=False):
    """剥离模板字面量首部简单基址变量前缀 ${BASE_EXPR}/...，防 ${a}/${b} 误报。

    要求首段为静态标识符且满足前两段静态、命中 API 提示或位于 HTTP 调用实参中。
    """
    if not js_tpl_base_strip_enabled() or not isinstance(raw_path, str):
        return raw_path
    s = raw_path.strip()
    if not s.startswith("${"):
        return raw_path
    close_idx = s.find("}")
    if close_idx == -1:
        return raw_path
    base_expr = s[2:close_idx]
    if not _SIMPLE_TPL_EXPR_RE.fullmatch(base_expr):
        return raw_path
    tail = s[close_idx + 1:]
    if not tail.startswith("/") or tail.startswith("//"):
        return raw_path
    tail_path = tail.split("#", 1)[0].split("?", 1)[0]
    segs = [seg for seg in tail_path.split("/") if seg]
    if not segs or not _STATIC_FIRST_SEG_RE.fullmatch(segs[0]):
        return raw_path
    two_static = len(segs) >= 2 and bool(_STATIC_SEG_RE.fullmatch(segs[1]))
    api_hit = bool(_API_HINT_RE.match(tail_path))
    if two_static or api_hit or in_http_call:
        return tail
    return raw_path


def clean_js_candidate_path(
    raw_path, *, allow_full_url=False, keep_fragment=False,
    allow_tpl_base=True, in_http_call=False,
):
    """前端 JS 候选路径词法清洗与简单模板插值归一化，非法返回空串。"""
    if not isinstance(raw_path, str):
        return ""

    s = raw_path.strip()
    if not s or s.endswith((",", ";")):
        return ""
    if any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch in ('"', "'", "`") for ch in s):
        return ""

    origin_prefix = ""
    rest = s
    if allow_tpl_base and rest.startswith("${"):
        stripped = strip_tpl_base_prefix(rest, in_http_call=in_http_call)
        if stripped == rest:
            return ""
        rest = stripped
    if allow_full_url and re.match(r"(?i)^https?://", s):
        m_full = re.match(r"(?i)^(https?://[^/?#\s\\]+)(.*)$", s)
        if not m_full:
            return ""
        origin_prefix = m_full.group(1)
        rest = m_full.group(2)
        try:
            sp_orig = urllib.parse.urlsplit(origin_prefix)
            _ = sp_orig.port
        except ValueError:
            return ""
        if not sp_orig.hostname or "@" in (sp_orig.netloc or ""):
            return ""
        if not rest.startswith("/") or rest.startswith("//"):
            return ""
    else:
        if not rest.startswith("/") or rest.startswith("//"):
            return ""

    if "${" in rest:
        buf = []
        pos = 0
        n = len(rest)
        while pos < n:
            idx = rest.find("${", pos)
            if idx == -1:
                buf.append(rest[pos:])
                break
            buf.append(rest[pos:idx])
            end_idx = rest.find("}", idx + 2)
            if end_idx == -1:
                return ""
            expr = rest[idx + 2:end_idx]
            if not _SIMPLE_TPL_EXPR_RE.fullmatch(expr):
                return ""
            buf.append("{id}")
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
    path_part = parts.path
    query_part = parts.query
    frag_part = parts.fragment if keep_fragment else ""

    if "$" in path_part:
        return ""

    is_hash_route = bool(keep_fragment and frag_part.startswith("/"))
    if is_hash_route:
        if frag_part.startswith("//"):
            return ""
        frag_path = frag_part.split("?", 1)[0]
        if "$" in frag_path:
            return ""
        if frag_path != "/" and not _valid_js_route_path_part(frag_path):
            return ""
        if path_part == "/":
            if frag_path == "/" or not re.search(r"[A-Za-z]", frag_path):
                return ""
        else:
            if not _valid_js_route_path_part(path_part):
                return ""
            if not (re.search(r"[A-Za-z]", path_part) or re.search(r"[A-Za-z]", frag_path)):
                return ""
    else:
        if not _valid_js_route_path_part(path_part):
            return ""
        if not re.search(r"[A-Za-z]", path_part):
            return ""

    cleaned = origin_prefix + urllib.parse.urlunsplit(("", "", path_part, query_part, frag_part))
    if len(cleaned) > 200:
        return ""
    return cleaned


def _norm_path(p):
    """将 ${id} 模板归一成 {id} 并剥离 # 片段，保留具体数字 ID。"""
    return clean_js_candidate_path(p, allow_full_url=True, keep_fragment=False)


def _is_endpoint(p):
    cleaned = clean_js_candidate_path(p, allow_full_url=True, keep_fragment=False)
    if not cleaned or not (2 < len(cleaned) <= 200):
        return False
    path_only = urllib.parse.urlsplit(cleaned).path
    if cleaned.startswith("//") or path_only.startswith(("/static/", "/assets/")):
        return False
    if _STATIC_EXT_RE.search(path_only):
        return False
    return bool(re.search(r"[A-Za-z]", path_only))


# 凭据规则（要求键名引号成对闭合，避免跨三元表达式/字符串边界误匹配压缩 JS 代码）
_USER_KEY_PAT = r"""(?:["'][A-Za-z0-9_]{0,24}(?:user(?:name)?|login(?:name)?|account|service_account|client_id)["']|\b[A-Za-z0-9_]{0,24}(?:user(?:name)?|login(?:name)?|account|service_account|client_id)\b)"""
_PASS_KEY_PAT = r"""(?:["'][A-Za-z0-9_]{0,24}(?:pass(?:word|wd)?|pwd)["']|\b[A-Za-z0-9_]{0,24}(?:pass(?:word|wd)?|pwd)\b)"""
_USER_ASSIGN = _USER_KEY_PAT + r"""\s*[:=]\s*(?:
    "([^"\r\n]{1,80})"
    |'([^'\r\n]{1,80})'
)"""
_PASS_ASSIGN = _PASS_KEY_PAT + r"""\s*[:=]\s*(?:
    "([^"\r\n]{1,80})"
    |'([^'\r\n]{1,80})'
)"""
_CRED_PAIR = re.compile(
    r"(?isx)(?:%s\s*[,;]\s*%s)|(?:%s\s*[,;]\s*%s)"
    % (_USER_ASSIGN, _PASS_ASSIGN, _PASS_ASSIGN, _USER_ASSIGN))
_PASS_ONE = re.compile(r"(?isx)" + _PASS_ASSIGN)

# 对象字面量中的 account + key 配对
_OBJ_LITERAL_RE = re.compile(r"\{[^{}]{8,600}\}", re.S)
_OBJ_ACCT_RE = re.compile(
    r"""(?i)(?:["']|\b)(?:account|service_account|client_id|user(?:name)?|login(?:name)?|email)["']?\s*:\s*["']([^"'\n]{2,80})["']""")
_OBJ_BARE_KEY_RE = re.compile(
    r"""(?i)(?:["']|\b)(?:key|api[_-]?key|secret|access[_-]?key|token)["']?\s*:\s*["']([^"'\n]{8,200})["']""")
_OBJ_SESSION_URL_RE = re.compile(
    r"""(?i)(?:["']|\b)(?:session|login|auth|token_url|endpoint)["']?\s*:\s*["'](/[^"'\n\s]{1,120})["']""")
_PUBLIC_OR_PLACEHOLDER_KEY_RE = re.compile(
    r"(?i)^(?:pk_(?:live|test)_[A-Za-z0-9_-]+|pub_[A-Za-z0-9_-]+|changeme|placeholder|example|dummy|sample|your[_-]?|xxx+|todo|replace[_-]?me|test[_-]?key)"
)

_KEY_ASSIGN = re.compile(
    r"""(?is)(?:["'][A-Za-z0-9_]{0,24}(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key"""
    r"""|client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token"""
    r"""|api[_-]?token|bearer[_-]?token)["']|\b[A-Za-z0-9_]{0,24}(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key"""
    r"""|client[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token"""
    r"""|api[_-]?token|bearer[_-]?token)\b)\s*[:=]\s*(?:"([^"\r\n]{6,200})"|'([^'\r\n]{6,200})')""")
# 过滤以 / 开头的路由值
_GENERIC_SECRET = re.compile(
    r"""(?is)(?:["'](?:secret|token)["']|\b(?:secret|token)\b)\s*[:=]\s*(?:"([A-Za-z0-9_\-.]{12,200})"|'([A-Za-z0-9_\-.]{12,200})')""")

_SOURCE_MAP_RE = re.compile(
    r"""(?:/[#@]\s*sourceMappingURL\s*=\s*([^\s*'"]+)|/\*[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)\s*\*/)""")

# 结构化前端路由抽取
_JS_HTTP_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_JS_FETCH_CALL_RE = re.compile(r"""\bfetch\s*\(\s*""")
_JS_AXIOS_METHOD_CALL_RE = re.compile(
    r"""(?:\baxios|(?<![A-Za-z0-9_$])\$)\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*""",
    re.I,
)
_JS_AXIOS_CFG_HEAD_RE = re.compile(r"""(?:\baxios|(?<![A-Za-z0-9_$])\$\.ajax)\s*\(\s*(?=\{)""")
_JS_XHR_OPEN_CALL_RE = re.compile(
    r"""\.\s*open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*""",
    re.I,
)
_JS_INLINE_COMMENT_ROUTE_RE = re.compile(
    r"""["'`](/[^"'`\s]{1,160})["'`][^\n]{0,40}//\s*(POST|PUT|PATCH|DELETE|GET)\b([^\n]{0,160})""",
    re.I,
)
_JS_OPT_METHOD_RE = re.compile(
    r"""(?i)\b(?:method|type)\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']""")
_JS_OPT_URL_KEY_RE = re.compile(r"""(?i)\burl\s*:\s*""")
_JS_URL_QUOTED_RE = re.compile(
    r"""(["'])((?:/|https?://)[^"'\s]{1,180})\1|`((?:/|https?://|\$\{[A-Za-z_$][A-Za-z0-9_$.]*\}/)[^`\s"'\\]{1,180})`"""
)
_JS_URL_CONCAT_EMPTY_RE = re.compile(
    r"""["']["']\s*\.\s*concat\s*\(\s*[A-Za-z_$][A-Za-z0-9_$.]{0,40}\s*,\s*(["'])(/[^"'\s]{1,160})\1\s*\)?"""
)
_JS_URL_CONCAT_BASE_RE = re.compile(
    r"""[A-Za-z_$][A-Za-z0-9_$.]{0,40}\s*\.\s*concat\s*\(\s*(["'])(/[^"'\s]{1,160})\1\s*\)?"""
)
_JS_TRAILING_VAR_RE = re.compile(
    r"""(?:\s*\+\s*|\s*\.\s*concat\s*\(\s*)([A-Za-z_$][\w$.]{0,40})"""
)
_JS_OPT_CT_RE = re.compile(
    r"""(?i)["']?content-type["']?\s*:\s*["']([^"'\n;]{3,80})""")
_JS_JSON_STR_HEAD_RE = re.compile(r"""JSON\.stringify\s*\(\s*(?=\{)""")
_JS_DATA_OBJ_HEAD_RE = re.compile(r"""(?i)\b(?:body|data|params)\s*:\s*(?=\{)""")
_JS_FORM_APPEND_RE = re.compile(r"""\.\s*(?:append|set)\s*\(\s*["']([A-Za-z0-9_.\-\[\]]{1,48})["']""")
_JS_OBJ_KEY_RE = re.compile(
    r"""(?:^|[{,]\s*)(?:["']([A-Za-z_][A-Za-z0-9_.\-\[\]]{0,47})["']|([A-Za-z_][A-Za-z0-9_]{0,47}))\s*(?::|(?=[,}]))""")
_JS_LITERAL_SKIP = frozenset({"true", "false", "null", "undefined"})
_JS_OPT_SKIP_KEYS = frozenset({
    "method", "headers", "body", "credentials", "mode", "cache", "redirect",
    "referrer", "signal", "content-type", "authorization", "accept",
}) | _JS_LITERAL_SKIP

_AWS_KEY = re.compile(
    r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[0-9A-Z]{16,20}\b")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{0,40})?PRIVATE KEY-----")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")
_BEARER = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{16,}={0,2})")
_BASIC = re.compile(r"(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})")
_CONN_STR = re.compile(
    r"(?i)\b(?:mysql|postgres(?:ql)?|mongodb|redis|amqp|mssql)://[^\s\"'`<>]{6,200}")

_STORAGE_RE = re.compile(
    r"""\b(local|session)Storage\s*\.\s*(?:getItem|setItem|removeItem)\(\s*"""
    r"""["']([^"'\n]{1,80})["']""")

_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_DEBUG_WORDS = re.compile(
    r"(?i)\b(?:debug|internal|todo|fixme|hack|backdoor|staging|admin|password"""
    r"""|passwd|secret|token|waf|ops|demo|example)\b"""
    r"|调试|内网|未开放|上线前|测试|删除|示例|临时")


def _is_path_like(v):
    """判断值是否为路由/文件路径而非凭据（以 / ./ ../ 开头或呈无空格/@ 的 seg/seg 形态）。"""
    if not isinstance(v, str):
        return False
    v = v.strip()
    if not v:
        return False
    if v.startswith(("/", "./", "../")):
        return True
    # 形如 api/keys/rotate 的相对路径（全为标识符字符且不含 @ : 空格）
    return bool(__import__("re").fullmatch(
        r"[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-{}<>:%]+)+", v))


_JS_NOISE_LITERAL_VALUES = frozenset({
    "undefined", "null", "true", "false", "none",
    "text", "password", "email", "username", "hidden", "number", "tel", "url",
    "submit", "button", "reset", "search", "checkbox", "radio", "file",
    "same-origin", "cross-origin", "include", "omit", "cors", "no-cors",
    "authorization", "bearer", "basic", "digest", "utf-8", "html", "json",
})
_JS_UPPER_CONST_RE = re.compile(r"^[A-Z]{2,}(?:_[A-Z]{2,})+$")
_JS_CODE_EXPR_RE = re.compile(
    r"(?:createElement\s*\(|\bfunction\s*\(|=>|\.prototype\.|\{\$ref:|this\.[A-Za-z_$])"
)


def _is_js_noise_value(v):
    if not isinstance(v, str):
        return True
    s = v.strip()
    if not s or s.lower() in _JS_NOISE_LITERAL_VALUES:
        return True
    if _is_path_like(s) or _JS_UPPER_CONST_RE.fullmatch(s) or _JS_CODE_EXPR_RE.search(s):
        return True
    if any(ch in s for ch in ("(", ")", "{", "}", ";")):
        if s.count("(") != s.count(")") or s.count("{") != s.count("}") or ";" in s:
            return True
    return False


def _extract_credentials(text, file_hint=""):
    """提取凭据规则命中（username/password 配对与密钥模式），保留原值供后续验证。"""
    out = []
    seen = set()
    taken = []          # 已配对区间避免单密码规则重复命中

    def add(item):
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(item)

    for m in _CRED_PAIR.finditer(text):
        u1 = m.group(1) or m.group(2)
        p1 = m.group(3) or m.group(4)
        p2 = m.group(5) or m.group(6)
        u2 = m.group(7) or m.group(8)
        if u1 and p1:
            u, p = u1.strip(), p1.strip()
        else:
            p, u = (p2 or "").strip(), (u2 or "").strip()
        if not u or not p:
            continue
        if any(s in (u + p) for s in ("${", "{{", "EXPR")):
            continue
        if _is_js_noise_value(u) or _is_js_noise_value(p):
            continue
        add({"kind": "username_password", "username": u[:60], "password": p[:60]})
        taken.append((m.start(), m.end()))

    for m in _PASS_ONE.finditer(text):
        if any(a <= m.start() < b for a, b in taken):
            continue
        val = (m.group(1) or m.group(2) or "").strip()
        if len(val) < 2 or any(s in val for s in ("${", "{{")):
            continue
        if _is_js_noise_value(val):
            continue
        add({"kind": "password", "value": val[:60]})

    for m in _OBJ_LITERAL_RE.finditer(text):
        blob = m.group(0)
        am = _OBJ_ACCT_RE.search(blob)
        km = _OBJ_BARE_KEY_RE.search(blob)
        if not (am and km):
            continue
        acct = am.group(1).strip()
        kval = km.group(1).strip()
        if not acct or not kval or " " in kval:
            continue
        if any(s in (acct + kval) for s in ("${", "{{", "EXPR")):
            continue
        if _is_js_noise_value(acct) or _is_js_noise_value(kval):
            continue
        if _PUBLIC_OR_PLACEHOLDER_KEY_RE.search(kval):
            continue
        if any(a <= m.start() < b or a <= km.start() + m.start() < b for a, b in taken):
            continue
        item = {"kind": "service_key_pair", "username": acct[:60], "value": kval[:120]}
        sm = _OBJ_SESSION_URL_RE.search(blob)
        if sm:
            item["endpoint"] = sm.group(1).strip()[:120]
        add(item)

    for m in _KEY_ASSIGN.finditer(text):
        val = (m.group(1) or m.group(2) or "").strip()
        if _is_js_noise_value(val) or " " in val or _PUBLIC_OR_PLACEHOLDER_KEY_RE.search(val):
            continue
        add({"kind": "api_key", "value": val[:120]})

    for m in _GENERIC_SECRET.finditer(text):
        val = (m.group(1) or m.group(2) or "").strip()
        if _is_js_noise_value(val):
            continue
        add({"kind": "secret", "value": val[:120]})

    for m in _AWS_KEY.finditer(text):
        add({"kind": "aws_access_key", "value": m.group(0)})

    for m in _PRIVATE_KEY.finditer(text):
        add({"kind": "private_key", "value": m.group(0)})

    for m in _JWT.finditer(text):
        add({"kind": "jwt", "value": m.group(0)[:160]})

    for m in _BEARER.finditer(text):
        add({"kind": "bearer_token", "value": m.group(1)[:160]})

    for m in _BASIC.finditer(text):
        add({"kind": "basic_auth", "value": m.group(1)[:160]})

    for m in _CONN_STR.finditer(text):
        add({"kind": "connection_string", "value": m.group(0)[:160]})

    if file_hint:
        for c in out:
            c["file"] = file_hint
    return out


def _extract_comments(text):
    """提取注释中的调试线索与端点，返回 (notes, endpoints)。"""
    notes, eps = [], []
    for m in _COMMENT_RE.finditer(text):
        raw = m.group(0)
        body = re.sub(r"^\s*/\*+|^\s*//+|\*/\s*$", "", raw).strip()
        body = re.sub(r"\s+", " ", body)
        for p in _COMMENT_PATH_RE.findall(body):
            p = _norm_path(p)
            if _is_endpoint(p):
                eps.append(p)
        if len(body) >= 6 and _DEBUG_WORDS.search(body):
            notes.append(body[:150])
    return notes, eps


def extract_source_maps(text):
    """提取 JS/CSS 中的 sourceMappingURL 引用（排除 data: URI）。"""
    if not isinstance(text, str) or not text:
        return []
    out, seen = [], set()
    for m in _SOURCE_MAP_RE.finditer(text):
        ref = (m.group(1) or m.group(2) or "").strip()
        if not ref or ref.lower().startswith("data:") or len(ref) > 240:
            continue
        if ref not in seen:
            seen.add(ref)
            out.append(ref)
    return out


def _extract_balanced(text, start_idx, open_ch, close_ch, max_len=1600):
    """引号感知的成对括号/花括号截取器。"""
    n = min(len(text), start_idx + max_len)
    if start_idx < 0 or start_idx >= len(text) or text[start_idx] != open_ch:
        return ""
    depth = 0
    quote = None
    esc = False
    for i in range(start_idx, n):
        ch = text[i]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[start_idx:i + 1]
    return ""


def _extract_js_obj_keys(obj_src, *, skip_http_opts=False):
    """提取 JS 对象字面量顶层键名。"""
    if not isinstance(obj_src, str) or not obj_src.strip().startswith("{"):
        return []
    # 仅扫描最外层键值对
    flat = []
    depth = 0
    quote = None
    esc = False
    for ch in obj_src:
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            if depth == 1:
                flat.append(ch)
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            if depth == 1:
                flat.append(ch)
            continue
        if ch == "{":
            depth += 1
            if depth == 1:
                flat.append(ch)
            continue
        if ch == "}":
            if depth == 1:
                flat.append(ch)
            depth = max(0, depth - 1)
            continue
        if depth == 1:
            flat.append(ch)
    skip_set = _JS_OPT_SKIP_KEYS if skip_http_opts else _JS_LITERAL_SKIP
    out, seen = [], set()
    for m in _JS_OBJ_KEY_RE.finditer("".join(flat)):
        k = (m.group(1) or m.group(2) or "").strip()
        if not k or k.lower() in skip_set:
            continue
        if k not in seen:
            seen.add(k)
            out.append(k)
            if len(out) >= 16:
                break
    return out


def _extract_params_from_js_snippet(snippet, *, allow_bare_obj=False):
    """从 fetch/axios/XHR 选项或载荷片段提取 body_params 与 content_type。"""
    if not isinstance(snippet, str) or not snippet:
        return [], ""
    params = []
    ct = ""
    ctm = _JS_OPT_CT_RE.search(snippet)
    if ctm:
        ct = ctm.group(1).strip().lower()
    jm = _JS_JSON_STR_HEAD_RE.search(snippet)
    if jm:
        obj = _extract_balanced(snippet, jm.end(), "{", "}", max_len=1000)
        if obj:
            params.extend(_extract_js_obj_keys(obj, skip_http_opts=False))
            if not ct:
                ct = "application/json"
    if not params:
        dm = _JS_DATA_OBJ_HEAD_RE.search(snippet)
        if dm:
            obj = _extract_balanced(snippet, dm.end(), "{", "}", max_len=1000)
            if obj:
                params.extend(_extract_js_obj_keys(obj, skip_http_opts=False))
    if not params and allow_bare_obj:
        stripped = snippet.lstrip()
        if stripped.startswith("{"):
            # axios.post(url, data) 第二参数直接为载荷对象
            cand = _extract_balanced(stripped, 0, "{", "}", max_len=1000)
            if cand and not _JS_OPT_METHOD_RE.search(cand) and "headers:" not in cand.lower():
                params.extend(_extract_js_obj_keys(cand, skip_http_opts=False))
                if params and not ct:
                    ct = "application/json"
    for fm in _JS_FORM_APPEND_RE.finditer(snippet):
        k = fm.group(1).strip()
        if k and k not in params:
            params.append(k)
    if "URLSearchParams" in snippet and not ct:
        ct = "application/x-www-form-urlencoded"
    elif "FormData" in snippet and not ct:
        ct = "multipart/form-data"
    # 查询串形态请求体
    raw_form = re.search(r"""(?i)\bbody\s*:\s*["']([A-Za-z0-9_.\-]+=[^{}"'\n]{0,120})["']""", snippet)
    if raw_form:
        for part in raw_form.group(1).split("&"):
            if "=" in part:
                k = part.split("=", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]{0,47}", k) and k not in params:
                    params.append(k)
        if not ct:
            ct = "application/x-www-form-urlencoded"
    return list(dict.fromkeys(params))[:16], ct


def _join_concat_path(raw_path, var_hint, *, in_http_call=False):
    """处理字符串拼接与模板基址拼串路由，补全 {id} 占位符。"""
    p = clean_js_candidate_path(
        raw_path, allow_full_url=True, keep_fragment=False, in_http_call=in_http_call,
    )
    if not p:
        return ""
    if var_hint:
        leaf = var_hint.rsplit(".", 1)[-1]
        if p.endswith("/") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", leaf):
            p = p + "{" + leaf + "}"
    return p


def _extract_js_call_url(text, start_idx):
    """在 HTTP 调用实参起始处提取 URL、模板基址路径或 concat 拼接路径；拒绝伪模板与动态调用。"""
    m = _JS_URL_QUOTED_RE.match(text, start_idx)
    if m:
        raw_p = m.group(2) if m.group(2) is not None else m.group(3)
        end_idx = m.end()
    else:
        mc = _JS_URL_CONCAT_EMPTY_RE.match(text, start_idx)
        if not mc:
            mc = _JS_URL_CONCAT_BASE_RE.match(text, start_idx)
        if not mc:
            return None
        raw_p = mc.group(2)
        end_idx = mc.end()
    var_hint = None
    mt = _JS_TRAILING_VAR_RE.match(text, end_idx)
    if mt:
        var_hint = mt.group(1)
        end_idx = mt.end()
        if text[end_idx:end_idx + 1] == ")" and ".concat(" in mt.group(0):
            end_idx += 1
    return raw_p, var_hint, end_idx


def _second_call_arg(text, after_first_arg_idx):
    """提取 fn(arg1, arg2) 逗号后的剩余实参片段。"""
    tail = text[after_first_arg_idx:after_first_arg_idx + 1600]
    m_comma = re.match(r"\s*,\s*", tail)
    if not m_comma:
        return ""
    start = after_first_arg_idx + m_comma.end()
    # 平衡括号扫描至调用闭合
    depth_p = 1
    quote = None
    esc = False
    n = min(len(text), start + 1400)
    for i in range(start, n):
        ch = text[i]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            continue
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p -= 1
            if depth_p == 0:
                return text[start:i].strip()
    return ""


def extract_js_routes(text):
    """结构化提取多行 fetch/axios/XHR/$.ajax 及注释路由与参数名。"""
    if not isinstance(text, str) or not text:
        return []
    merged = {}

    def record(path, method, body_params=(), content_type="", *, in_http_call=False):
        if not isinstance(path, str):
            return
        p = clean_js_candidate_path(
            path, allow_full_url=True, keep_fragment=False, in_http_call=in_http_call,
        )
        if not p:
            return
        m = str(method or "GET").upper()
        if m not in _JS_HTTP_VERBS:
            m = "GET"
        key = (m, p)
        slot = merged.get(key)
        if slot is None:
            slot = {"path": p, "method": m, "body_params": [], "content_type": ""}
            merged[key] = slot
        for bp in body_params or ():
            if isinstance(bp, str) and bp and bp not in slot["body_params"]:
                slot["body_params"].append(bp)
        if content_type and not slot["content_type"]:
            slot["content_type"] = content_type

    for m in _JS_FETCH_CALL_RE.finditer(text):
        parsed = _extract_js_call_url(text, m.end())
        if not parsed:
            continue
        raw_p, var_hint, end_idx = parsed
        p = _join_concat_path(raw_p, var_hint, in_http_call=True)
        if not p:
            continue
        opts = _second_call_arg(text, end_idx)
        mm = _JS_OPT_METHOD_RE.search(opts)
        method = mm.group(1).upper() if mm else "GET"
        bparams, ct = _extract_params_from_js_snippet(opts)
        if not mm and bparams:
            method = "POST"
        record(p, method, bparams if method != "GET" else (), ct, in_http_call=True)

    for m in _JS_AXIOS_METHOD_CALL_RE.finditer(text):
        method = m.group(1).upper()
        parsed = _extract_js_call_url(text, m.end())
        if not parsed:
            continue
        raw_p, var_hint, end_idx = parsed
        p = _join_concat_path(raw_p, var_hint, in_http_call=True)
        if not p:
            continue
        arg2 = _second_call_arg(text, end_idx)
        bparams, ct = _extract_params_from_js_snippet(
            arg2, allow_bare_obj=(method in ("POST", "PUT", "PATCH")),
        )
        record(p, method, bparams if method != "GET" else (), ct, in_http_call=True)

    for m in _JS_AXIOS_CFG_HEAD_RE.finditer(text):
        cfg = _extract_balanced(text, m.end(), "{", "}", max_len=1400)
        if not cfg:
            continue
        um = _JS_OPT_URL_KEY_RE.search(cfg)
        if not um:
            continue
        parsed = _extract_js_call_url(cfg, um.end())
        if not parsed:
            continue
        raw_p, var_hint, _end_idx = parsed
        p = _join_concat_path(raw_p, var_hint, in_http_call=True)
        if not p:
            continue
        mm = _JS_OPT_METHOD_RE.search(cfg)
        method = mm.group(1).upper() if mm else "GET"
        bparams, ct = _extract_params_from_js_snippet(cfg)
        record(p, method, bparams if method != "GET" else (), ct, in_http_call=True)

    for m in _JS_XHR_OPEN_CALL_RE.finditer(text):
        method = m.group(1).upper()
        parsed = _extract_js_call_url(text, m.end())
        if not parsed:
            continue
        raw_p, var_hint, end_idx = parsed
        p = _join_concat_path(raw_p, var_hint, in_http_call=True)
        if not p:
            continue
        win = text[end_idx:end_idx + 400]
        bparams, ct = _extract_params_from_js_snippet(win)
        record(p, method, bparams if method != "GET" else (), ct, in_http_call=True)

    for m in _JS_INLINE_COMMENT_ROUTE_RE.finditer(text):
        p = _norm_path(m.group(1))
        method = m.group(2).upper()
        tail = m.group(3) or ""
        bparams = []
        br = re.search(r"\{([A-Za-z0-9_,\s.\-]{1,120})\}", tail)
        if br:
            for tok in br.group(1).split(","):
                tok = tok.strip().split(":", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]{0,47}", tok):
                    bparams.append(tok)
        record(p, method, bparams if method != "GET" else (), "application/json" if bparams else "")

    return list(merged.values())


def graphql_js_extract_enabled() -> bool:
    """回滚开关：FX_GRAPHQL_JS_EXTRACT=0 关闭 JS Bundle 中的 GraphQL 操作提取。"""
    return os.environ.get("FX_GRAPHQL_JS_EXTRACT", "1").strip() != "0"


_GQL_TAG_RE = re.compile(
    r"""(?:gql|graphql)\s*(?:\(\s*)?`((?:query|mutation)\b[\s\S]{1,2000}?)`""",
    re.I,
)
_GQL_JSON_QUERY_RE = re.compile(
    r"""["']query["']\s*:\s*["']((?:query|mutation)\s+[A-Za-z_][A-Za-z0-9_]*[\s\S]{1,1200}?)["']""",
    re.I,
)
_GQL_OP_HEAD_RE = re.compile(
    r"""\b(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]{0,63})(?:\s*\(([^)]{0,500})\))?\s*\{""",
    re.I,
)
_GQL_VAR_DECL_RE = re.compile(
    r"""\$([A-Za-z_][A-Za-z0-9_]{0,47})\s*:\s*([\[\]!A-Za-z_][\[\]!A-Za-z0-9_]{0,47})"""
)


def _gql_decl_to_contract_type(raw_type: str) -> tuple[str, object]:
    t = re.sub(r"[!\s]", "", str(raw_type or ""))
    if t.startswith("["):
        return "array", ["1"]
    tl = t.lower()
    if tl in ("int",):
        return "integer", 1
    if tl in ("float",):
        return "number", 1.0
    if tl in ("boolean", "bool"):
        return "boolean", True
    if tl in ("string", "id"):
        return "string", "1"
    return "object", {}


def extract_graphql_operations_from_js(js_text: str, *, max_ops: int = 32) -> list[dict]:
    """D09: 从前端 JS 静态提取 gql / graphql 模板字面量及 JSON query 操作契约（不执行 JS）。"""
    if not graphql_js_extract_enabled() or not isinstance(js_text, str) or not js_text:
        return []
    ops: list[dict] = []
    seen: set[tuple[str, str]] = set()
    candidates: list[str] = []
    for m in _GQL_TAG_RE.finditer(js_text):
        candidates.append(m.group(1))
    for m in _GQL_JSON_QUERY_RE.finditer(js_text):
        candidates.append(m.group(1).replace("\\n", "\n").replace('\\"', '"'))

    for raw_q in candidates:
        if len(ops) >= max_ops:
            break
        q_clean = re.sub(r"\s+", " ", raw_q).strip()
        if not q_clean or len(q_clean) > 1500:
            continue
        hm = _GQL_OP_HEAD_RE.search(q_clean)
        if not hm:
            continue
        op_kind = hm.group(1).lower()
        op_name = hm.group(2)
        key = (op_kind, op_name)
        if key in seen:
            continue
        seen.add(key)
        var_block = hm.group(3) or ""
        param_types: dict[str, str] = {}
        variables: dict = {}
        for vm in _GQL_VAR_DECL_RE.finditer(var_block):
            vname, vtype = vm.group(1), vm.group(2)
            ctype, sample_val = _gql_decl_to_contract_type(vtype)
            param_types[vname] = ctype
            variables[vname] = sample_val
        body_skeleton: dict = {"query": q_clean}
        if variables:
            body_skeleton["variables"] = variables
        ops.append({
            "kind": op_kind,
            "name": op_name,
            "query": q_clean,
            "args": param_types,
            "param_types": {"query": "string", "variables": "object", **param_types},
            "variables_skeleton": variables,
            "body_skeleton": body_skeleton,
            "source": "js_graphql",
        })
    return ops


def _analyze_js(text, file_hint=""):
    """对单段 JS 文本做静态提取（纯函数，便于单测）。"""
    if not isinstance(text, str) or not text:
        return {"endpoints": [], "credentials": [], "localStorage": [],
                "sessionStorage": [], "comments": [], "routes": [],
                "source_maps": []}
    endpoints, comments = [], []
    routes = extract_js_routes(text)
    route_paths = {rt["path"] for rt in routes if isinstance(rt, dict) and rt.get("path")}
    for rt in routes:
        p = rt["path"]
        if _is_endpoint(p):
            endpoints.append(p)
    for m in _QUOTED_PATH_RE.finditer(text):
        p = _norm_path(m.group(2))
        if p.endswith("/"):
            mc = re.match(r"\s*\+\s*([A-Za-z_$][\w$.]{0,40})", text[m.end():m.end() + 48])
            if mc and (p + "{" + mc.group(1).rsplit(".", 1)[-1] + "}") in route_paths:
                continue
        if _is_endpoint(p):
            endpoints.append(p)
    if js_tpl_base_strip_enabled():
        for m in _TPL_BASE_PATH_RE.finditer(text):
            p = _norm_path(m.group(1))
            if p and _is_endpoint(p):
                endpoints.append(p)
    c_notes, c_eps = _extract_comments(text)
    endpoints.extend(c_eps)
    comments.extend(c_notes)

    local, sess = set(), set()
    for m in _STORAGE_RE.finditer(text):
        (local if m.group(1) == "local" else sess).add(m.group(2)[:80])

    creds = _extract_credentials(text, file_hint)
    source_maps = extract_source_maps(text)
    graphql_ops = extract_graphql_operations_from_js(text)

    def dedupe(seq):
        seen, out = set(), []
        for x in seq:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out

    return {"endpoints": dedupe(endpoints), "credentials": creds,
            "localStorage": sorted(local), "sessionStorage": sorted(sess),
            "comments": dedupe(comments), "routes": routes,
            "source_maps": source_maps, "graphql_ops": graphql_ops}


# 3. jsluice（-j 从 stdin 读取）
def _jsluice(exe, mode, raw):
    """调用 jsluice 提取 URL/secret，返回 (命中列表, 错误串)。"""
    if not exe:
        return [], "jsluice 未安装"
    argv = [exe, mode, "-j"]
    if mode == "urls":
        argv.append("-u")                 # 单文件内去重
    out, err, rc = _run(argv, stdin_bytes=raw)
    if rc != 0 and not out:
        return [], (err or "jsluice rc=%s" % rc)[:160]
    hits = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if mode == "urls":
            u = d.get("url")
            if isinstance(u, str) and u:
                hits.append(u)
        else:
            kind = d.get("kind") or "secret"
            data = d.get("data")
            val = None
            if isinstance(data, dict):
                for k in ("key", "value", "data", "token", "secret"):
                    if isinstance(data.get(k), str) and data[k]:
                        val = data[k]
                        break
                if val is None:
                    for v in data.values():
                        if isinstance(v, str) and v:
                            val = v
                            break
            elif isinstance(data, str):
                val = data
            if val:
                hits.append({"kind": str(kind)[:40], "value": str(val)[:160]})
    return hits, ""


# 4. 结果压缩（优先裁剪注释与端点，最后凭据）
def _dumps(obj):
    return json.dumps(obj, ensure_ascii=False)


def _fit(result):
    """按优先级压缩结果至 MAX_OUTPUT：先裁剪注释，再端点，最后凭据。"""
    if len(_dumps(result)) <= MAX_OUTPUT:
        return result
    result["truncated"] = True

    steps = []
    if result.get("graphql_ops"):
        steps.append(lambda: result.pop("graphql_ops", None))
    if result.get("comments"):
        steps.append(lambda: result.__setitem__("comments", result["comments"][:6]))
    if len(result.get("endpoints") or []) > 30:
        steps.append(lambda: result.__setitem__("endpoints", result["endpoints"][:30]))
    if len(result.get("credentials") or []) > 10:
        steps.append(lambda: result.__setitem__("credentials", result["credentials"][:10]))
    if any(isinstance(f, dict) and len(f) > 3 for f in (result.get("js_files") or [])):
        steps.append(lambda: result.__setitem__(
            "js_files", [{"url": f.get("url"), "bytes": f.get("bytes")}
                         for f in result.get("js_files") or []]))
    if result.get("comments"):
        steps.append(lambda: result.__setitem__("comments", result["comments"][:3]))
    if len(result.get("endpoints") or []) > 18:
        steps.append(lambda: result.__setitem__("endpoints", result["endpoints"][:18]))
    if result.get("comments"):
        steps.append(lambda: result.pop("comments", None))
    if len(result.get("credentials") or []) > 5:
        steps.append(lambda: result.__setitem__("credentials", result["credentials"][:5]))
    if len(result.get("endpoints") or []) > 10:
        steps.append(lambda: result.__setitem__("endpoints", result["endpoints"][:10]))

    for step in steps:
        step()
        if len(_dumps(result)) <= MAX_OUTPUT:
            result["note"] = "输出超过 %d 字符，已按优先级截断" % MAX_OUTPUT
            return result

    # 兜底保留最小合法 JSON 骨架
    mini = {
        "target": str(result.get("target") or "")[:200],
        "js_count": result.get("js_count", 0),
        "endpoints": (result.get("endpoints") or [])[:5],
        "credentials": (result.get("credentials") or [])[:3],
        "truncated": True,
        "note": "输出超过 %d 字符，已截断到最小骨架" % MAX_OUTPUT,
    }
    return mini


# 5. 工具 schema 与入口
SPEC = {"type": "function", "function": {
    "name": "run_js_scan",
    "description": (
        "静态分析目标页面的前端 JS（不执行 JS）：抓 HTML 里 <script src> 引用的 bundle "
        "与指定 JS，提取 **API 端点/隐藏路径、硬编码凭据（username/password、api_key、"
        "AKIA、Bearer、私钥）、注释里的调试线索、localStorage 用法**。"
        "**当页面是 SPA（HTML 里只有 <div id=root>）或首页看不到任何接口时，先跑它** —— "
        "真实 API 与测试账号常只写在 bundle 里。"
        "提取到凭据后：**用登录接口换身份，再重测越权（IDOR/水平越权）**。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string",
                "description": "页面 URL；自动解析并抓取它引用的 JS（也可以只给 js_url）"},
        "js_url": {"type": "string",
                   "description": "直接指定 JS 文件 URL（已知 bundle 地址时更快，如 /static/js/main.js）"},
    }, "required": []}}}


def _parse_scripts(html, page_url):
    """从 HTML 提取 <script src> 并解析为绝对 URL。"""
    urls = []
    for m in _SCRIPT_RE.finditer(html):
        src = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if not src or src.startswith(("data:", "javascript:", "blob:")):
            continue
        u = urllib.parse.urljoin(page_url, src)
        u = u.split("#")[0]
        if re.match(r"(?i)^https?://", u):
            urls.append(u)
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


_DEAD_ROOT_LOCK = threading.Lock()
_DEAD_ROOT_ORIGINS: set[str] = set()


def _norm_root_origin(url: str) -> str:
    from urllib.parse import urlsplit as _urlsplit
    try:
        sp = _urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    if sp.scheme.lower() not in ("http", "https") or not sp.netloc:
        return ""
    return f"{sp.scheme.lower()}://{sp.netloc.lower()}"


def set_known_dead_roots(origins) -> None:
    """登记 L0 已确认根路径 / 返回 404/405/410 非 HTML 的纯 API 源站，供 run_js_scan 短路。"""
    cleaned = set()
    for o in (origins or ()):
        if isinstance(o, str):
            norm = _norm_root_origin(o)
            if norm:
                cleaned.add(norm)
    with _DEAD_ROOT_LOCK:
        _DEAD_ROOT_ORIGINS.clear()
        _DEAD_ROOT_ORIGINS.update(cleaned)


def clear_known_dead_roots() -> None:
    """清空已知死根路径缓存，避免跨 run 污染。"""
    with _DEAD_ROOT_LOCK:
        _DEAD_ROOT_ORIGINS.clear()


def _run_js_scan(args):
    from tools import check_scope, BadArg

    if not isinstance(args, dict):
        raise BadArg("参数必须是对象")
    page = (args.get("url") or "").strip() if isinstance(args.get("url"), str) else ""
    js_url = (args.get("js_url") or "").strip() if isinstance(args.get("js_url"), str) else ""
    if not page and not js_url:
        raise BadArg("url 或 js_url 至少给一个")
    for label, u in (("url", page), ("js_url", js_url)):
        if u and not re.match(r"(?i)^https?://", u):
            raise BadArg("%s 必须是 http(s) 地址" % label)
        if len(u) > 500:
            raise BadArg("%s 超长（>500）" % label)

    exe = _which("jsluice")
    if not exe:
        return {"error": "jsluice 未安装（应在 tools/bin/jsluice）"}

    # 发包前先过作用域校验，越界直接返回。
    for _u in (page, js_url):
        if not _u:
            continue
        try:
            check_scope(_u)
        except Exception as e:
            return {"error": "作用域拒绝: %s" % str(e)[:140], "blocked": True}

    _dead_root_orig = ""
    if os.environ.get("FX_SHORTCIRCUIT_ROOT_404", "1").strip() != "0" and page and not js_url:
        from urllib.parse import urlsplit as _urlsplit
        try:
            _sp_p = _urlsplit(page)
        except ValueError:
            _sp_p = None
        if (
            _sp_p is not None
            and _sp_p.scheme.lower() in ("http", "https")
            and _sp_p.netloc
            and (_sp_p.path or "/") == "/"
            and not _sp_p.query
        ):
            _dead_root_orig = f"{_sp_p.scheme.lower()}://{_sp_p.netloc.lower()}"
            with _DEAD_ROOT_LOCK:
                _is_dead = _dead_root_orig in _DEAD_ROOT_ORIGINS
            if _is_dead:
                return {
                    "target": page, "js_count": 0, "js_files": [],
                    "endpoint_count": 0, "endpoints": [],
                    "credential_count": 0, "credentials": [],
                    "cached_dead_root": True,
                    "note": "L0 已确认站点根路径 / 返回 404/非 HTML 响应（纯 API 后端），跳过重复首页 JS 扫描",
                }

    opener = _make_opener()
    scripts, skipped, notes = [], [], []

    if page:
        fr = _fetch(page, opener, limit=MAX_HTML_BYTES)
        if "error" in fr:
            err_s = str(fr["error"])
            if _dead_root_orig and "http" in err_s.lower() and re.search(r"\b(?:404|405|410)\b", err_s):
                with _DEAD_ROOT_LOCK:
                    _DEAD_ROOT_ORIGINS.add(_dead_root_orig)
            if not js_url:
                return {"error": "抓取页面失败: %s" % fr["error"][:140], "target": page}
            notes.append("页面抓取失败，仅分析 js_url")
        else:
            html = fr["body"].decode("utf-8", "replace")
            for u in _parse_scripts(html, page):
                try:
                    check_scope(u)             # 跳过跨域 CDN
                except Exception:
                    skipped.append(u[:160])
                    continue
                scripts.append(u)

    if js_url:
        try:
            check_scope(js_url)
            scripts.insert(0, js_url)
        except Exception:
            skipped.append(js_url[:160])

    # 去重并限制数量（优先保留显式 js_url）
    seen, ordered = set(), []
    for u in scripts:
        if u not in seen:
            seen.add(u)
            ordered.append(u)
    scripts = ordered[:MAX_JS]
    if len(ordered) > MAX_JS:
        notes.append("页面引用 %d 个 JS，只抓前 %d 个" % (len(ordered), MAX_JS))

    if not scripts:
        return {"target": page or js_url, "js_count": 0, "js_files": [],
                "endpoint_count": 0, "endpoints": [],
                "credential_count": 0, "credentials": [],
                "note": "页面未引用外部 JS（内联 <script> 本轮不分析）"}

    # 并发抓取 JS bundle
    def grab(u):
        return _fetch(u, opener)

    with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(WORKERS, len(scripts))) as pool:
        fetched = list(pool.map(grab, scripts))

    def analyze(item):
        if "error" in item:
            return item
        text = item["body"].decode("utf-8", "replace")
        hint = re.sub(r"^https?://[^/]+", "", item.get("url") or "")[:80]
        res = _analyze_js(text, hint)
        res["status"] = item.get("status")
        res["bytes"] = item.get("bytes")
        res["cut"] = item.get("cut")
        my_urls, uerr = _jsluice(exe, "urls", item["body"])
        if uerr:
            res["jsluice_errors"] = [uerr]
        js_secrets, _ = _jsluice(exe, "secrets", item["body"])
        # 合并 jsluice URL 命中
        res["endpoints"].extend([_norm_path(u) for u in my_urls
                                 if _is_endpoint(_norm_path(u))])
        # 单文件内去重避免计数虚高
        res["endpoints"] = list(dict.fromkeys(res["endpoints"]))
        # 补充未被自有规则分类的 jsluice secret
        known = {str(c.get("value") or c.get("password") or "").lower()
                 for c in res["credentials"]}
        for s in js_secrets:
            v = str(s.get("value") or "")
            if v and v.lower() not in known:
                known.add(v.lower())
                res["credentials"].append(
                    {"kind": "jsluice:" + str(s.get("kind") or "secret")[:40],
                     "value": v})
        return res

    with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(WORKERS, len(fetched))) as pool:
        analyzed = list(pool.map(analyze, fetched))

    endpoints, creds, comments = [], [], []
    graphql_ops_all = []
    local, sess = set(), set()
    js_files = []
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
        js_files.append({"url": u, "status": res.get("status"), "bytes": res.get("bytes"),
                         "cut": bool(res.get("cut")),
                         "endpoints": len(res.get("endpoints") or []),
                         "credentials": len(res.get("credentials") or [])})
        if res.get("jsluice_errors"):
            notes.extend(res["jsluice_errors"])

    def uniq(seq, cap):
        seen, out = set(), []
        for x in seq:
            if isinstance(x, dict):
                key = json.dumps(x, sort_keys=True, ensure_ascii=False)
            else:
                key = x
            if key in seen:
                continue
            seen.add(key)
            out.append(x)
        # API 路径排前
        if out and isinstance(out[0], str):
            out.sort(key=lambda p: (0 if _API_HINT_RE.match(p) else 1, len(p), p))
        return out[:cap]

    # 列表截断时写入 *_dropped 与 truncated=true。
    ep_all = uniq(endpoints, 10 ** 6)
    cred_all = uniq(creds, 10 ** 6)
    ep_out, cred_out = ep_all[:MAX_ENDPOINTS], cred_all[:MAX_CREDS]
    result = {
        "target": page or js_url,
        "js_count": len(scripts),
        "js_files": js_files[:MAX_JS],
        "endpoint_count": len(ep_all),
        "endpoints": ep_out,
        "credential_count": len(cred_all),
        "credentials": cred_out,
        "truncated": False,
    }
    dropped = len(ep_all) - len(ep_out) + len(cred_all) - len(cred_out)
    if dropped > 0:
        result["truncated"] = True
        result["endpoints_dropped"] = len(ep_all) - len(ep_out)
        result["credentials_dropped"] = len(cred_all) - len(cred_out)
        result["note"] = "结果超过单次上限，已截断（count 为总数，列表为前几条）"
    if local or sess:
        result["storage"] = {"localStorage": sorted(local)[:20],
                             "sessionStorage": sorted(sess)[:20]}
    if graphql_ops_all:
        result["graphql_ops"] = uniq(graphql_ops_all, 16)
    if comments:
        com_all = uniq(comments, 10 ** 6)
        result["comments"] = com_all[:MAX_COMMENTS]
        if len(com_all) > MAX_COMMENTS:
            result["comments_dropped"] = len(com_all) - MAX_COMMENTS
            result["truncated"] = True
            # 仅注释被截断时显式注明其余字段完整
            result.setdefault(
                "note", "comments 共 %d 条只列前 %d 条；endpoints/credentials 完整"
                        % (len(com_all), MAX_COMMENTS))
    if skipped:
        result["skipped_scripts"] = skipped[:6]
    # 合并而非覆盖已有 note，保留截断说明。
    if notes:
        _prev = result.get("note")
        _merged = ("；".join([_prev] + notes) if _prev else "；".join(notes))
        result["note"] = _merged[:400]
    return _fit(result)


def run_js_scan(args):
    """JS 静态分析工具入口，不抛异常。"""
    try:
        return _run_js_scan(args)
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:160])}


SPECS = [SPEC]
HANDLERS = {"run_js_scan": run_js_scan}


def available():
    """返回引擎是否可用。"""
    return {"jsluice": _which("jsluice") or False}


if __name__ == "__main__":
    print("js_analysis 依赖:")
    for k, v in available().items():
        print("  %-10s %s" % (k, ("✅ " + str(v)) if v else "❌ 未安装"))
