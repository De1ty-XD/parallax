#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""作用域 host:port/URL 校验与验证脚本纯 AST 静态审校。"""
import ast
import ipaddress
import re
import urllib.parse

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "obfuscation": 1}

# 作用域 host:port/URL 校验与验证脚本 AST 静态审校
DEFAULT_SELF_SERVICE_PORTS = (11434, 11435)

_VERIFY_BLOCKED_MODULES = frozenset({
    "os", "sys", "subprocess", "socket", "_socket", "ssl", "_ssl", "ctypes",
    "_ctypes", "importlib", "shutil", "pathlib", "glob", "tempfile",
    "builtins", "_builtins", "inspect", "multiprocessing", "_multiprocessing",
    "threading", "_thread", "concurrent", "pty", "fcntl", "resource",
    "signal", "requests", "httpx", "aiohttp", "urllib3", "http",
    "http.client", "http.server", "urllib", "urllib.request", "urllib.error",
    "urllib.robotparser", "code", "codeop", "runpy", "pkgutil", "pickle",
    "marshal", "shelve", "sqlite3", "webbrowser", "ftplib", "smtplib",
    "poplib", "imaplib", "telnetlib", "xmlrpc", "io", "_io", "posix", "nt",
    "_posixsubprocess", "asyncio", "selectors", "select", "mmap", "gc",
    "codecs", "linecache", "fileinput", "tarfile", "zipfile", "gzip",
    "bz2", "lzma",
})
_VERIFY_ALLOWED_SUBMODULES = frozenset({
    "urllib.parse",
    "http.cookies",
})
_VERIFY_ALLOWED_MODULES = frozenset({
    "base64", "binascii", "collections", "copy", "datetime",
    "decimal", "functools", "hashlib", "hmac",
    "html", "html.entities", "html.parser", "http.cookies",
    "ipaddress", "itertools", "json", "math", "operator",
    "random", "re", "secrets", "string", "struct",
    "textwrap", "time", "urllib.parse", "uuid", "zlib",
})
_VERIFY_BLOCKED_CALLS = frozenset({
    "open", "eval", "exec", "compile", "__import__",
    "getattr", "setattr", "delattr",
    "globals", "locals", "vars", "dir", "breakpoint",
    "input", "memoryview",
})
_VERIFY_BLOCKED_ATTR_CALLS = frozenset({
    "system", "popen", "eval", "exec", "__import__",
    "open", "FileIO", "fork", "fork_exec",
    "execv", "execve", "execvp", "execvpe",
    "execl", "execle", "execlp", "execlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "kill", "killpg",
})
_VERIFY_BLOCKED_ATTRS = frozenset({
    "__subclasses__", "__globals__", "__builtins__", "__code__",
    "__closure__", "__loader__", "__spec__", "__class__",
    "__bases__", "__mro__", "__import__", "__dict__",
    "__func__", "__self__", "__traceback__",
    "gi_frame", "cr_frame", "ag_frame", "tb_frame",
    "f_globals", "f_locals", "f_back", "f_builtins",
    "os", "_os", "sys", "_sys", "subprocess", "_posixsubprocess",
    "posix", "socket", "_socket", "io", "_io", "codecs",
    "builtins", "_builtins", "open", "FileIO",
})


def _norm_host_token(host: str) -> str:
    if not isinstance(host, str):
        return ""
    s = host.strip()
    if not s or any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch.isspace() for ch in s):
        return ""
    if any(ch in s for ch in ("/", "\\", "@")):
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
        if not isinstance(p, str):
            continue
        pat = p.strip().lower()
        if not pat.startswith("*."):
            continue
        suffix = pat[1:]
        if h.endswith(suffix) and len(h) > len(suffix):
            return True
    return False


def _canonical_origin(url: str) -> str:
    """规范化 HTTP(S) origin（拒绝控制字符、反斜杠、userinfo `@`），非法返回空串。"""
    if not isinstance(url, str):
        return ""
    raw = url.strip()
    if not raw or "\\" in raw or any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        return ""
    try:
        sp = urllib.parse.urlsplit(raw)
    except ValueError:
        return ""
    if sp.username is not None or sp.password is not None or "@" in (sp.netloc or ""):
        return ""
    scheme = (sp.scheme or "").lower()
    if scheme not in ("http", "https") or not sp.hostname:
        return ""
    try:
        port = sp.port
    except ValueError:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    host = _norm_host_token(sp.hostname)
    if not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    default_port = 80 if scheme == "http" else 443
    if port is None or port == default_port:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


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
            if isinstance(port, bool):
                return (False, "invalid_host_or_port")
            try:
                port_int = int(port)
            except (TypeError, ValueError):
                return (False, "invalid_host_or_port")
            if not (1 <= port_int <= 65535):
                return (False, "invalid_host_or_port")

        self_ports = set()
        for sp in (self_service_ports or ()):
            if not isinstance(sp, bool):
                try:
                    self_ports.add(int(sp))
                except (TypeError, ValueError):
                    pass

        if port_int is not None and port_int in self_ports and _is_loopback_or_wildcard_host(norm_host):
            return (False, "self_service_port_blocked")

        if isinstance(oob_endpoint, (tuple, list)) and len(oob_endpoint) == 2:
            oob_h = _norm_host_token(str(oob_endpoint[0] or ""))
            oob_p_raw = oob_endpoint[1]
            if oob_h and oob_p_raw is not None and not isinstance(oob_p_raw, bool):
                try:
                    oob_p = int(oob_p_raw)
                except (TypeError, ValueError):
                    oob_p = None
                if oob_p is not None and 1 <= oob_p <= 65535:
                    if port_int is not None and norm_host == oob_h and port_int == oob_p:
                        return (True, "oob_endpoint_allowed")

        allowed_hosts = set()
        wildcard_pats = []
        for h in (scope_hosts or ()):
            if not isinstance(h, str):
                continue
            hs = h.strip().lower()
            if not hs:
                continue
            if hs.startswith("*."):
                wildcard_pats.append(hs)
            else:
                nh = _norm_host_token(hs)
                if nh:
                    allowed_hosts.add(nh)

        host_ok = norm_host in allowed_hosts
        if not host_ok and wildcard:
            host_ok = _wildcard_host_match(norm_host, wildcard_pats)
        if not host_ok:
            return (False, "host_or_port_out_of_scope")

        allowed_ports = set()
        if scope_ports is not None:
            for sp in scope_ports:
                if isinstance(sp, bool):
                    return (False, "invalid_scope_ports")
                try:
                    pv = int(sp)
                except (TypeError, ValueError):
                    return (False, "invalid_scope_ports")
                if not (1 <= pv <= 65535):
                    return (False, "invalid_scope_ports")
                allowed_ports.add(pv)
        if allowed_ports:
            if port_int is None or port_int not in allowed_ports:
                return (False, "host_or_port_out_of_scope")

        return (True, "in_scope")
    except Exception:                                             # noqa: BLE001
        return (False, "invalid_host_or_port")


def check_scope_url(url: str, **scope_kwargs) -> tuple[bool, str]:
    """解析 HTTP(S) URL（拒绝控制字符、反斜杠、userinfo `@`、非 http/https scheme），委托 check_scope_host_port。"""
    if not isinstance(url, str):
        return (False, "invalid_url")
    raw = url.strip()
    if not raw or "\\" in raw or any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        return (False, "invalid_url")
    try:
        sp = urllib.parse.urlsplit(raw)
    except ValueError:
        return (False, "invalid_url")
    if sp.username is not None or sp.password is not None or "@" in (sp.netloc or ""):
        return (False, "invalid_url")
    scheme = (sp.scheme or "").lower()
    if scheme not in ("http", "https") or not sp.hostname:
        return (False, "invalid_url")
    try:
        port = sp.port
    except ValueError:
        return (False, "invalid_url")
    if port is None:
        port = 80 if scheme == "http" else 443
    elif not (1 <= port <= 65535):
        return (False, "invalid_host_or_port")
    return check_scope_host_port(sp.hostname, port, **scope_kwargs)


def analyze_verify_script(code: str, max_lines: int = 200) -> dict:
    """AST + 规则表双重静态审校，返回 {allowed, risk, reason, findings}。永不抛异常。"""
    if not isinstance(code, str) or not code.strip():
        return {
            "allowed": False,
            "risk": "high",
            "reason": "empty_or_invalid_code",
            "findings": [{"severity": "high", "line": 1, "rule": "empty_or_invalid_code", "detail": "code must be non-empty string"}],
        }
    lines = code.splitlines()
    if len(lines) > max_lines or len(code) > 16000:
        return {
            "allowed": False,
            "risk": "high",
            "reason": "script_too_long",
            "findings": [{"severity": "high", "line": 1, "rule": "script_too_long", "detail": f"lines={len(lines)} chars={len(code)}"}],
        }
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return {
            "allowed": False,
            "risk": "high",
            "reason": "syntax_error",
            "findings": [{"severity": "high", "line": int(exc.lineno or 1), "rule": "syntax_error", "detail": str(exc.msg)}],
        }

    findings = []

    def _is_blocked_module(mod_name: str) -> bool:
        m = (mod_name or "").strip()
        if not m:
            return False
        if m in _VERIFY_ALLOWED_SUBMODULES:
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

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = (alias.name or "").strip()
                if _is_blocked_module(mod):
                    findings.append({
                        "severity": "critical",
                        "line": int(getattr(node, "lineno", 1) or 1),
                        "rule": f"blocked_import:{mod}",
                        "detail": f"import {mod}",
                    })
                elif mod not in _VERIFY_ALLOWED_MODULES:
                    findings.append({
                        "severity": "critical",
                        "line": int(getattr(node, "lineno", 1) or 1),
                        "rule": f"unallowed_import:{mod}",
                        "detail": f"import {mod}",
                    })
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").strip()
            if node.level and node.level > 0:
                findings.append({
                    "severity": "critical",
                    "line": int(getattr(node, "lineno", 1) or 1),
                    "rule": "blocked_relative_import",
                    "detail": f"from {'.' * node.level}{mod} import ...",
                })
                continue
            if not node.names or any((a.name or "") == "*" for a in node.names):
                findings.append({
                    "severity": "critical",
                    "line": int(getattr(node, "lineno", 1) or 1),
                    "rule": f"blocked_wildcard_import:{mod}",
                    "detail": f"from {mod} import *",
                })
                continue
            bad_symbol = False
            for alias in node.names:
                sym = (alias.name or "").strip()
                sub = f"{mod}.{sym}" if mod else sym
                if (
                    sym in _VERIFY_BLOCKED_ATTRS
                    or sym in _VERIFY_BLOCKED_CALLS
                    or _is_blocked_module(sym)
                    or _is_blocked_module(sub)
                ):
                    findings.append({
                        "severity": "critical",
                        "line": int(getattr(node, "lineno", 1) or 1),
                        "rule": f"blocked_import:{sub}",
                        "detail": f"from {mod} import {sym}",
                    })
                    bad_symbol = True
            if bad_symbol:
                continue
            if mod in _VERIFY_ALLOWED_MODULES:
                continue
            if mod and all(f"{mod}.{(a.name or '').strip()}" in _VERIFY_ALLOWED_MODULES for a in node.names):
                continue
            rule_prefix = "blocked_import" if _is_blocked_module(mod) else "unallowed_import"
            findings.append({
                "severity": "critical",
                "line": int(getattr(node, "lineno", 1) or 1),
                "rule": f"{rule_prefix}:{mod}",
                "detail": f"from {mod} import ...",
            })
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load) and node.id in (_VERIFY_BLOCKED_CALLS | {"__builtins__"}):
                findings.append({
                    "severity": "critical",
                    "line": int(getattr(node, "lineno", 1) or 1),
                    "rule": f"blocked_builtin_ref:{node.id}",
                    "detail": f"builtin reference {node.id}",
                })
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _VERIFY_BLOCKED_CALLS:
                findings.append({
                    "severity": "critical",
                    "line": int(getattr(node, "lineno", 1) or 1),
                    "rule": f"blocked_call:{node.func.id}",
                    "detail": f"call {node.func.id}()",
                })
            elif isinstance(node.func, ast.Attribute) and node.func.attr in _VERIFY_BLOCKED_ATTR_CALLS:
                findings.append({
                    "severity": "critical",
                    "line": int(getattr(node, "lineno", 1) or 1),
                    "rule": f"blocked_call:{node.func.attr}",
                    "detail": f"call .{node.func.attr}()",
                })
        elif isinstance(node, ast.Attribute):
            if node.attr in _VERIFY_BLOCKED_ATTRS:
                findings.append({
                    "severity": "critical",
                    "line": int(getattr(node, "lineno", 1) or 1),
                    "rule": f"blocked_attr:{node.attr}",
                    "detail": f"attribute {node.attr}",
                })

    if not findings:
        return {"allowed": True, "risk": "none", "reason": "ok", "findings": []}

    top_risk = min((f["severity"] for f in findings), key=lambda s: SEV_ORDER.get(s, 9))
    return {
        "allowed": False,
        "risk": top_risk,
        "reason": findings[0]["rule"],
        "findings": findings,
    }
