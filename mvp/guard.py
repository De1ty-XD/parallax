#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""作用域 host:port/URL 校验与验证脚本纯 AST 静态审校。"""
import ast
import ipaddress
import re
import urllib.parse

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "obfuscation": 1}
DEFAULT_SELF_SERVICE_PORTS = (11434, 11435)

_VERIFY_BLOCKED_MODULES = frozenset({
    "os", "sys", "subprocess", "socket", "_socket", "ssl", "_ssl", "ctypes", "_ctypes", "importlib",
    "shutil", "pathlib", "glob", "tempfile", "builtins", "_builtins", "inspect", "multiprocessing",
    "_multiprocessing", "threading", "_thread", "concurrent", "pty", "fcntl", "resource", "signal",
    "requests", "httpx", "aiohttp", "urllib3", "http", "http.client", "http.server", "urllib",
    "urllib.request", "urllib.error", "urllib.robotparser", "code", "codeop", "runpy", "pkgutil",
    "pickle", "marshal", "shelve", "sqlite3", "webbrowser", "ftplib", "smtplib", "poplib", "imaplib",
    "telnetlib", "xmlrpc", "io", "_io", "posix", "nt", "_posixsubprocess", "asyncio", "selectors",
    "select", "mmap", "gc", "codecs", "linecache", "fileinput", "tarfile", "zipfile", "gzip", "bz2", "lzma",
})
_VERIFY_ALLOWED_SUBMODULES = frozenset({"urllib.parse", "http.cookies"})
_VERIFY_ALLOWED_MODULES = frozenset({
    "base64", "binascii", "collections", "copy", "datetime", "decimal", "functools", "hashlib", "hmac",
    "html", "html.entities", "html.parser", "http.cookies", "ipaddress", "itertools", "json", "math",
    "operator", "random", "re", "secrets", "string", "struct", "textwrap", "time", "urllib.parse", "uuid", "zlib",
})
_VERIFY_BLOCKED_CALLS = frozenset({
    "open", "eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr",
    "globals", "locals", "vars", "dir", "breakpoint", "input", "memoryview",
})
_VERIFY_BLOCKED_ATTR_CALLS = frozenset({
    "system", "popen", "eval", "exec", "__import__", "open", "FileIO", "fork", "fork_exec",
    "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "kill", "killpg",
})
_VERIFY_BLOCKED_ATTRS = frozenset({
    "__subclasses__", "__globals__", "__builtins__", "__code__", "__closure__", "__loader__", "__spec__",
    "__class__", "__bases__", "__mro__", "__import__", "__dict__", "__func__", "__self__", "__traceback__",
    "gi_frame", "cr_frame", "ag_frame", "tb_frame", "f_globals", "f_locals", "f_back", "f_builtins",
    "os", "_os", "sys", "_sys", "subprocess", "_posixsubprocess", "posix", "socket", "_socket",
    "io", "_io", "codecs", "builtins", "_builtins", "open", "FileIO",
})
_VERIFY_BLOCKED_REFS = _VERIFY_BLOCKED_CALLS | {"__builtins__"}


def _norm_host_token(host: str) -> str:
    if not isinstance(host, str):
        return ""
    s = host.strip()
    if not s or any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch.isspace() or ch in "/\\@" for ch in s):
        return ""
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    elif "[" in s or "]" in s:
        return ""
    s = s.lower().rstrip(".")
    if not s:
        return ""
    if ":" in s:
        try:
            return ipaddress.ip_address(s).compressed
        except ValueError:
            return ""
    return s


def _is_loopback_or_wildcard_host(norm_host: str) -> bool:
    if not norm_host:
        return False
    if norm_host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(norm_host)
        return bool(ip.is_loopback or ip.is_unspecified)
    except ValueError:
        return False


def _wildcard_host_match(host: str, patterns) -> bool:
    if not host:
        return False
    h = host.lower()
    for p in patterns or ():
        if isinstance(p, str) and p.strip().lower().startswith("*."):
            suffix = p.strip().lower()[1:]
            if h.endswith(suffix) and len(h) > len(suffix):
                return True
    return False


def _split_http_url(url: str):
    if not isinstance(url, str):
        return None
    raw = url.strip()
    if not raw or "\\" in raw or any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        return None
    try:
        sp = urllib.parse.urlsplit(raw)
        port = sp.port
    except ValueError:
        return None
    scheme = (sp.scheme or "").lower()
    if sp.username is not None or sp.password is not None or "@" in (sp.netloc or "") or scheme not in ("http", "https") or not sp.hostname:
        return None
    return scheme, sp.hostname, port


def _canonical_origin(url: str) -> str:
    """规范化 HTTP(S) origin（拒绝控制字符、反斜杠、userinfo `@`），非法返回空串。"""
    parsed = _split_http_url(url)
    if parsed is None:
        return ""
    scheme, raw_host, port = parsed
    if port is not None and not (1 <= port <= 65535):
        return ""
    host = _norm_host_token(raw_host)
    if not host:
        return ""
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = 80 if scheme == "http" else 443
    return f"{scheme}://{host_fmt}" if (port is None or port == default_port) else f"{scheme}://{host_fmt}:{port}"


def _coerce_port(val) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        pv = int(val)
        return pv if 1 <= pv <= 65535 else None
    except (TypeError, ValueError):
        return None


def check_scope_host_port(
    host: str,
    port: int | None,
    *,
    scope_hosts,
    scope_ports=None,
    wildcard: bool = False,
    oob_endpoint=None,
    self_service_ports=DEFAULT_SELF_SERVICE_PORTS,
) -> tuple[bool, str]:
    """单一真相源：校验 (host, port) 是否在授权 scope 或本轮本地 OOB 端点内。永不抛异常。"""
    try:
        norm_host = _norm_host_token(host)
        if not norm_host:
            return (False, "invalid_host_or_port")
        port_int = None
        if port is not None:
            port_int = _coerce_port(port)
            if port_int is None:
                return (False, "invalid_host_or_port")

        self_ports = {p for sp in (self_service_ports or ()) if (p := _coerce_port(sp)) is not None}
        if port_int is not None and port_int in self_ports and _is_loopback_or_wildcard_host(norm_host):
            return (False, "self_service_port_blocked")

        if isinstance(oob_endpoint, (tuple, list)) and len(oob_endpoint) == 2:
            oob_h, oob_p = _norm_host_token(str(oob_endpoint[0] or "")), _coerce_port(oob_endpoint[1])
            if oob_h and oob_p is not None and port_int == oob_p and norm_host == oob_h:
                return (True, "oob_endpoint_allowed")

        allowed_hosts, wildcard_pats = set(), []
        for h in (scope_hosts or ()):
            if isinstance(h, str) and (hs := h.strip().lower()):
                if hs.startswith("*."):
                    wildcard_pats.append(hs)
                elif (nh := _norm_host_token(hs)):
                    allowed_hosts.add(nh)

        if norm_host not in allowed_hosts and not (wildcard and _wildcard_host_match(norm_host, wildcard_pats)):
            return (False, "host_or_port_out_of_scope")

        if scope_ports is not None:
            allowed_ports = set()
            for sp in scope_ports:
                pv = _coerce_port(sp)
                if pv is None:
                    return (False, "invalid_scope_ports")
                allowed_ports.add(pv)
            if allowed_ports and (port_int is None or port_int not in allowed_ports):
                return (False, "host_or_port_out_of_scope")

        return (True, "in_scope")
    except Exception:                                             # noqa: BLE001
        return (False, "invalid_host_or_port")


def check_scope_url(url: str, **scope_kwargs) -> tuple[bool, str]:
    """解析 HTTP(S) URL（拒绝控制字符、反斜杠、userinfo `@`、非 http/https scheme），委托 check_scope_host_port。"""
    parsed = _split_http_url(url)
    if parsed is None:
        return (False, "invalid_url")
    scheme, raw_host, port = parsed
    if port is None:
        port = 80 if scheme == "http" else 443
    elif not (1 <= port <= 65535):
        return (False, "invalid_host_or_port")
    return check_scope_host_port(raw_host, port, **scope_kwargs)


def _is_blocked_module(mod_name: str) -> bool:
    m = (mod_name or "").strip()
    if not m or m in _VERIFY_ALLOWED_SUBMODULES:
        return False
    if m in _VERIFY_BLOCKED_MODULES:
        return True
    parts = m.split(".")
    for i in range(len(parts), 0, -1):
        prefix = ".".join(parts[:i])
        if prefix in _VERIFY_ALLOWED_SUBMODULES:
            return False
        if prefix in _VERIFY_BLOCKED_MODULES:
            return True
    return False


def analyze_verify_script(code: str, max_lines: int = 200) -> dict:
    """AST + 规则表双重静态审校，返回 {allowed, risk, reason, findings}。永不抛异常。"""
    def _early_reject(rule: str, detail: str, line: int = 1) -> dict:
        return {"allowed": False, "risk": "high", "reason": rule,
                "findings": [{"severity": "high", "line": line, "rule": rule, "detail": detail}]}

    if not isinstance(code, str) or not code.strip():
        return _early_reject("empty_or_invalid_code", "code must be non-empty string")
    lines = code.splitlines()
    if len(lines) > max_lines or len(code) > 16000:
        return _early_reject("script_too_long", f"lines={len(lines)} chars={len(code)}")
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return _early_reject("syntax_error", str(exc.msg), int(exc.lineno or 1))

    findings: list[dict] = []

    def _hit(node, rule: str, detail: str, sev: str = "critical") -> None:
        findings.append({"severity": sev, "line": int(getattr(node, "lineno", 1) or 1), "rule": rule, "detail": detail})

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = (alias.name or "").strip()
                if _is_blocked_module(mod):
                    _hit(node, f"blocked_import:{mod}", f"import {mod}")
                elif mod not in _VERIFY_ALLOWED_MODULES:
                    _hit(node, f"unallowed_import:{mod}", f"import {mod}")
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").strip()
            if node.level and node.level > 0:
                _hit(node, "blocked_relative_import", f"from {'.' * node.level}{mod} import ...")
            elif not node.names or any((a.name or "") == "*" for a in node.names):
                _hit(node, f"blocked_wildcard_import:{mod}", f"from {mod} import *")
            else:
                bad_syms = [
                    (sym, f"{mod}.{sym}" if mod else sym)
                    for alias in node.names
                    if (sym := (alias.name or "").strip())
                    and (sym in _VERIFY_BLOCKED_ATTRS or sym in _VERIFY_BLOCKED_CALLS
                         or _is_blocked_module(sym) or _is_blocked_module(f"{mod}.{sym}" if mod else sym))
                ]
                for sym, sub in bad_syms:
                    _hit(node, f"blocked_import:{sub}", f"from {mod} import {sym}")
                if not bad_syms and mod not in _VERIFY_ALLOWED_MODULES and not (
                    mod and all(f"{mod}.{(a.name or '').strip()}" in _VERIFY_ALLOWED_MODULES for a in node.names)
                ):
                    prefix = "blocked_import" if _is_blocked_module(mod) else "unallowed_import"
                    _hit(node, f"{prefix}:{mod}", f"from {mod} import ...")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in _VERIFY_BLOCKED_REFS:
            _hit(node, f"blocked_builtin_ref:{node.id}", f"builtin reference {node.id}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _VERIFY_BLOCKED_CALLS:
                _hit(node, f"blocked_call:{node.func.id}", f"call {node.func.id}()")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in _VERIFY_BLOCKED_ATTR_CALLS:
                _hit(node, f"blocked_call:{node.func.attr}", f"call .{node.func.attr}()")
        elif isinstance(node, ast.Attribute) and node.attr in _VERIFY_BLOCKED_ATTRS:
            _hit(node, f"blocked_attr:{node.attr}", f"attribute {node.attr}")

    if not findings:
        return {"allowed": True, "risk": "none", "reason": "ok", "findings": []}
    top_risk = min((f["severity"] for f in findings), key=lambda s: SEV_ORDER.get(s, 9))
    return {"allowed": False, "risk": top_risk, "reason": findings[0]["rule"], "findings": findings}


_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_STATIC_URL_EXT_RE = re.compile(r"\.(?:js|css|png|svg|ico|map|xml|txt|woff2?|ttf|eot|jpg|jpeg|gif|webp)\Z", re.I)
_LOGOUT_PATH_SEG_RE = re.compile(
    r"(?:^|[/_\-.])(?:logout|signout|loginout|log-out|sign-out)"
    r"(?:\.(?:php\d?|phtml|html?|jsp|jspx|asp|aspx|do|action|cgi|json))?(?:/|$)", re.I,
)
_LOGOUT_SCRIPT_EXIT_PATH_RE = re.compile(
    r"(?:^|/)(?:admin[_.\-]?)?(?:exit|quit)\.(?:php\d?|phtml|html?|jsp|jspx|asp|aspx|do|action|cgi)$", re.I,
)
_LOGOUT_QUERY_PARAM_RE = re.compile(
    r"(?:^|&)(?:action|act|do|op|dopost|a|m|r|s|func|cmd|method)=[^&#]*"
    r"(?:logout|signout|loginout|log-out|sign-out|(?:^|[/_\-.])(?:exit|quit)$)(?:&|$)", re.I,
)
_HTML_LOGOUT_TEXT_RE = re.compile(r"^(?:退出(?:登录|系统|后台)?|注销(?:登录)?|安全退出|登出|log\s*out|sign\s*out)$", re.I)
_DESTRUCTIVE_ACTION_KEY_RE = re.compile(r"^(?:action|act|do|op|dopost|a|func|cmd|task|opt)$", re.I)
_DESTRUCTIVE_EXACT_VERB_RE = re.compile(
    r"(?:delete|remove|destroy|purge|truncate|uninstall|(?:create|init|reset|drop|wipe|clear|reinit)[_-]?db|factory[_-]?reset)", re.I,
)
_DESTRUCTIVE_BOUND_VERB_RE = re.compile(r"(?:^|[_.\-])(?:del|drop|clear|reset)(?:$|[_.\-]|[0-9]|all\b)", re.I)
_NON_DELETE_DEL_STEM_RE = re.compile(r"^(?:deliver|delay|delta(?:$|[_.\-0-9])|delegat|delimit|deliberat|delight|delic|deluxe|delim)", re.I)
_DESTRUCTIVE_PATH_RE = re.compile(
    r"/(?:delete|remove|destroy|drop|purge|truncate|uninstall|(?:create|init|reset|drop|wipe|clear|reinit)[_-]?db|factory[_-]?reset)"
    r"(?:\.(?:php\d?|phtml|html?|jsp|jspx|asp|aspx|do|action|cgi))?/?$", re.I,
)


def is_logout_url(raw_url_or_href, anchor_text: str = "") -> bool:
    """全仓单一权威注销/登出链接判定：覆盖路径段、传统脚本 exit.php 及路由参数。"""
    if isinstance(anchor_text, str) and anchor_text.strip():
        clean_t = re.sub(r"\s+", " ", _HTML_TAG_STRIP_RE.sub(" ", anchor_text)).strip()
        if clean_t and _HTML_LOGOUT_TEXT_RE.fullmatch(clean_t):
            return True
    if not isinstance(raw_url_or_href, str) or not raw_url_or_href.strip():
        return False
    raw = raw_url_or_href.strip()
    if raw.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
        return False
    try:
        sp = urllib.parse.urlsplit(raw)
    except ValueError:
        return False
    path, query = sp.path or "", sp.query or ""
    if _LOGOUT_QUERY_PARAM_RE.search(query):
        return True
    if _STATIC_URL_EXT_RE.search(path):
        return False
    return bool(_LOGOUT_PATH_SEG_RE.search(path) or (not path.lower().startswith("/api/") and _LOGOUT_SCRIPT_EXIT_PATH_RE.search(path)))


def is_destructive_action_url(raw_url_or_href, *, method: str = "GET") -> bool:
    """识别通过 URL 路径或动作参数触发删除/清空/重置/建库的破坏性端点。"""
    if not isinstance(raw_url_or_href, str) or not raw_url_or_href.strip():
        return False
    try:
        sp = urllib.parse.urlsplit(raw_url_or_href.strip())
    except ValueError:
        return False
    path, query = sp.path or "", sp.query or ""
    if query:
        for qk, qv in urllib.parse.parse_qs(query, keep_blank_values=True).items():
            if not _DESTRUCTIVE_ACTION_KEY_RE.fullmatch(str(qk or "").strip()):
                continue
            for item_v in qv:
                v_low = str(item_v or "").strip().lower()
                if not v_low:
                    continue
                if _DESTRUCTIVE_EXACT_VERB_RE.search(v_low) or _DESTRUCTIVE_BOUND_VERB_RE.search(v_low):
                    return True
                if v_low.startswith("del") and not _NON_DELETE_DEL_STEM_RE.search(v_low):
                    return True
                if re.search(r"[a-z0-9]del(?:all|cls|row|item|id|s)?$", v_low) and not v_low.endswith("model"):
                    return True
    m = str(method or "GET").strip().upper()
    return bool(m in ("GET", "HEAD", "POST") and path and not _STATIC_URL_EXT_RE.search(path) and _DESTRUCTIVE_PATH_RE.search(path))
