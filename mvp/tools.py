#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""工具层与安全边界。

规则：subprocess 一律传数组且 shell=False；参数按 sink 白名单校验；目标一律经作用域守卫检查。
"""
import copy
import json
import os
import re
import subprocess
import sys
import threading
import urllib.parse
from contextlib import contextmanager

import requests
import rate_breaker as _rate_breaker

import guard as _guard
import parsers

# 作用域守卫
SCOPE_HOSTS: set[str] = set()          # 由 run.py 在作业开始时注入
SCOPE_PORTS: set[int] = set()          # 空集表示不限制端口
SCOPE_WILDCARD: bool = False           # 子域通配开关（默认关闭）


def get_scope_wildcard() -> bool:
    """返回本次作业的作用域是否启用子域通配。"""
    return SCOPE_WILDCARD


def _wildcard_match(host: str, patterns) -> bool:
    """委托 _guard._wildcard_host_match 校验 *.suffix 域名边界。"""
    return bool(host) and _guard._wildcard_host_match(host.lower(), patterns or ())

# 模型推理与向量服务端口：任何作用域下禁止访问
SELF_SERVICE_PORTS: set[int] = {11434, 11435}

# 按 (线程上下文, origin, 账号) 隔离复用 requests.Session，每跳仍过作用域守卫
_SESSIONS: dict[tuple[object, str, str], "requests.Session"] = {}
_SESSION_LOCK = threading.RLock()
_IDENTITY_LOCAL = threading.local()
_VERIFY_SCRIPT_LOCAL = threading.local()
_TASK_POLICY_LOCAL = threading.local()
_PROXY_LOCK = threading.RLock()
_ACTIVE_PROXY_URL: str | None = None

_CSRF_COOKIE_NAMES = frozenset({
    "xsrf-token", "x-csrf-token", "csrftoken", "csrf_token", "_csrf",
    "csrfmiddlewaretoken", "xsrftoken", "__csrf",
})
_CSRF_HEADER_NAMES = frozenset({
    "x-csrf-token", "x-xsrf-token", "x-csrftoken", "csrf-token", "xsrf-token",
})
_CSRF_FIELD_NAMES = frozenset({
    "csrfmiddlewaretoken", "_csrf", "csrf_token", "csrf", "xsrftoken",
    "xsrf_token", "authenticity_token", "__requestverificationtoken",
})
_CSRF_META_RE = re.compile(
    r"""<meta\b[^>]*\bname\s*=\s*['"](?:csrf-token|csrf_token|_csrf|xsrf-token)['"][^>]*\bcontent\s*=\s*['"]([^'"]{8,512})['"]"""
    r"""|<meta\b[^>]*\bcontent\s*=\s*['"]([^'"]{8,512})['"][^>]*\bname\s*=\s*['"](?:csrf-token|csrf_token|_csrf|xsrf-token)['"]""",
    re.I,
)
_CSRF_INPUT_RE = re.compile(
    r"""<input\b[^>]*\bname\s*=\s*['"]((?:csrfmiddlewaretoken|_csrf|csrf_token|csrf|xsrftoken|authenticity_token|__RequestVerificationToken))['"][^>]*\bvalue\s*=\s*['"]([^'"]{8,512})['"]"""
    r"""|<input\b[^>]*\bvalue\s*=\s*['"]([^'"]{8,512})['"][^>]*\bname\s*=\s*['"]((?:csrfmiddlewaretoken|_csrf|csrf_token|csrf|xsrftoken|authenticity_token|__RequestVerificationToken))['"]""",
    re.I,
)


def set_task_attack(attack) -> str | None:
    """设置当前线程任务的 attack 类型（用于排除 attack=csrf 的自动 CSRF 跟随），返回前值。"""
    prev = getattr(_TASK_POLICY_LOCAL, "attack", None)
    _TASK_POLICY_LOCAL.attack = str(attack or "").strip().lower()
    return prev


def get_task_attack() -> str:
    return str(getattr(_TASK_POLICY_LOCAL, "attack", "") or "").strip().lower()


def auto_csrf_follow_enabled() -> bool:
    return os.environ.get("FX_AUTO_CSRF_FOLLOW", "1").strip() != "0"


def auto_auth_refresh_enabled() -> bool:
    return os.environ.get("FX_AUTH_AUTO_REFRESH", "1").strip() != "0"


def _auth_module_obj():
    return sys.modules.get("auth") or sys.modules.get("pipeline.auth")


def _csrf_value_clean(val) -> str:
    if not isinstance(val, str):
        return ""
    v = val.strip().strip("\"'")
    if not v or v == "<redacted>" or len(v) > 1024:
        return ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in v):
        return ""
    return v


def _csrf_from_cookie_jar(jar, url: str):
    if jar is None:
        return None
    try:
        parts = urllib.parse.urlsplit(url or "")
        host = (parts.hostname or "").lower()
        path = parts.path or "/"
        is_secure = (parts.scheme or "").lower() == "https"
    except ValueError:
        return None
    for cookie in jar:
        try:
            cname = str(cookie.name or "").strip()
            if cname.lower() not in _CSRF_COOKIE_NAMES:
                continue
            dom = (cookie.domain or "").lstrip(".").lower()
            if dom and host and not (host == dom or host.endswith("." + dom)):
                continue
            cpath = cookie.path or "/"
            if not path.startswith(cpath):
                continue
            if cookie.secure and not is_secure:
                continue
            val = _csrf_value_clean(cookie.value)
            if val:
                return {"value": val, "source": "cookie", "name": cname, "field": ""}
        except Exception:                                         # noqa: BLE001
            continue
    return None


def _extract_csrf_from_response(resp, url: str):
    if resp is None:
        return None
    headers = getattr(resp, "headers", None)
    if headers is not None and hasattr(headers, "items"):
        for hk, hv in headers.items():
            hl = str(hk or "").strip().lower()
            if hl in _CSRF_HEADER_NAMES:
                val = _csrf_value_clean(hv)
                if val:
                    return {"value": val, "source": "header", "name": str(hk), "field": ""}
    try:
        ctype = str((headers or {}).get("content-type") or "").lower()
    except Exception:                                             # noqa: BLE001
        ctype = ""
    if "html" not in ctype and "text" not in ctype:
        return None
    raw_cl = None
    try:
        raw_cl = headers.get("content-length") if headers is not None else None
    except Exception:                                             # noqa: BLE001
        raw_cl = None
    if raw_cl is not None:
        try:
            if int(raw_cl) > 262144:
                return None
        except (TypeError, ValueError):
            pass
    try:
        text = (getattr(resp, "text", "") or "")[:262144]
    except Exception:                                             # noqa: BLE001
        return None
    if not text:
        return None
    m = _CSRF_META_RE.search(text)
    if m:
        val = _csrf_value_clean(next((g for g in m.groups() if g), ""))
        if val:
            return {"value": val, "source": "meta", "name": "csrf-token", "field": ""}
    m = _CSRF_INPUT_RE.search(text)
    if m:
        if m.group(1) and m.group(2):
            fld, val = m.group(1), m.group(2)
        else:
            fld, val = m.group(4), m.group(3)
        val = _csrf_value_clean(val)
        if val:
            return {"value": val, "source": "form", "name": fld, "field": fld}
    return None


def _csrf_for_write(material, client, url: str):
    req_origin = _canonical_origin(normalize_url(url))
    mat_origin = (
        _canonical_origin(material.get("origin") or "")
        if isinstance(material, dict) and material.get("origin")
        else ""
    )
    if mat_origin and req_origin and mat_origin != req_origin:
        return None
    cookie_tok = _csrf_from_cookie_jar(getattr(client, "cookies", None), url)
    if cookie_tok:
        return cookie_tok
    cached = material.get("csrf_token") if isinstance(material, dict) else None
    if isinstance(cached, dict) and cached.get("value"):
        cached_origin = _canonical_origin(str(cached.get("origin") or "")) if cached.get("origin") else ""
        if req_origin and ((cached_origin and cached_origin == req_origin) or (not cached_origin and mat_origin == req_origin)):
            val = _csrf_value_clean(cached.get("value"))
            if val:
                return {
                    "value": val,
                    "source": str(cached.get("source") or "material"),
                    "name": str(cached.get("name") or "csrf"),
                    "field": str(cached.get("field") or ""),
                }
    return None


def _apply_auto_csrf(material, client, url: str, method: str, headers: dict, kwargs: dict):
    """非 csrf 写任务自动跟随同源标准反 CSRF 令牌（请求头优先，表单附带默认字段）。"""
    if not auto_csrf_follow_enabled():
        return headers, kwargs
    if str(method or "").upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return headers, kwargs
    if get_task_attack() == "csrf":
        return headers, kwargs
    if not isinstance(material, dict) or material.get("auto_csrf_follow") is False:
        return headers, kwargs
    req_origin = _canonical_origin(normalize_url(url))
    mat_origin = _canonical_origin(material.get("origin") or "") if material.get("origin") else ""
    if mat_origin and req_origin and mat_origin != req_origin:
        return headers, kwargs
    tok = _csrf_for_write(material, client, url)
    if not tok:
        return headers, kwargs
    token_val = tok["value"]
    all_hdr_low = {str(k).lower() for k in (headers or {})}
    client_hdr_low = {str(k).lower() for k in (getattr(client, "headers", None) or {})}
    if not (all_hdr_low & (_CSRF_HEADER_NAMES | {"x-csrftoken"})) and not (
        client_hdr_low & (_CSRF_HEADER_NAMES | {"x-csrftoken"})
    ):
        headers = dict(headers or {})
        headers["X-CSRF-Token"] = token_val
        if "xsrf" in str(tok.get("name") or "").lower() or "xsrf" in str(tok.get("field") or "").lower():
            headers.setdefault("X-XSRF-TOKEN", token_val)
    if kwargs.get("json") is not None:
        return headers, kwargs
    ct = ""
    for k, v in {**(getattr(client, "headers", None) or {}), **(headers or {})}.items():
        if str(k).lower() == "content-type":
            ct = str(v).lower()
    data = kwargs.get("data")
    is_urlencoded_str = (
        isinstance(data, str)
        and "=" in data
        and "multipart/form-data" not in ct
        and "json" not in ct
        and "xml" not in ct
        and not data.lstrip().startswith(("--", "{", "[", "<"))
    )
    is_form = bool(
        "x-www-form-urlencoded" in ct
        or ("multipart/form-data" in ct and not isinstance(data, (str, bytes, bytearray)))
        or isinstance(data, dict)
        or isinstance(data, (list, tuple))
        or is_urlencoded_str
    )
    if not is_form:
        return headers, kwargs
    raw_field = str(tok.get("field") or "").strip()
    field = raw_field if raw_field.lower() in _CSRF_FIELD_NAMES else "csrfmiddlewaretoken"
    kwargs = dict(kwargs)
    if isinstance(data, dict):
        if not any(str(k).lower() in _CSRF_FIELD_NAMES for k in data):
            data2 = dict(data)
            data2.setdefault(field, token_val)
            kwargs["data"] = data2
    elif isinstance(data, (list, tuple)):
        if not any(
            isinstance(it, (list, tuple)) and len(it) == 2 and str(it[0]).lower() in _CSRF_FIELD_NAMES
            for it in data
        ):
            items = list(data)
            items.append((field, token_val))
            kwargs["data"] = items
    elif is_urlencoded_str and data.strip():
        pairs = urllib.parse.parse_qsl(data, keep_blank_values=True)
        if not any(str(k).lower() in _CSRF_FIELD_NAMES for k, _ in pairs):
            pairs.append((field, token_val))
            kwargs["data"] = urllib.parse.urlencode(pairs, doseq=True)
    elif data is None and (
        "x-www-form-urlencoded" in ct
        or ("multipart/form-data" in ct and "boundary=" not in ct)
    ):
        kwargs["data"] = {field: token_val}
    return headers, kwargs


def _refresh_material_from_session(material: dict, fresh_session: dict, origin: str) -> bool:
    """将 auth.login 返回的新会话刷新到当前进程内身份材料。"""
    auth_mod = _auth_module_obj()
    if not isinstance(material, dict) or not isinstance(fresh_session, dict) or not auth_mod:
        return False
    try:
        new_headers, new_cookies = auth_mod.materialise(fresh_session)
    except Exception:                                             # noqa: BLE001
        return False
    material["headers"] = dict(new_headers or {})
    material["cookies"] = list(new_cookies or [])
    if isinstance(fresh_session.get("bearer"), str):
        material["bearer"] = fresh_session.get("bearer")
    if isinstance(fresh_session.get("login"), dict):
        material["login"] = copy.deepcopy(fresh_session["login"])
    material["origin"] = origin or material.get("origin")
    material["verified"] = True
    return True


def _caller_overrides_identity_auth(caller_hdrs, caller_kwargs, material) -> bool:
    """判断调用方是否显式传入了覆盖当前身份的凭据头、Cookie 或 auth。"""
    if isinstance(caller_kwargs, dict) and (caller_kwargs.get("cookies") or caller_kwargs.get("auth")):
        return True
    if not isinstance(caller_hdrs, dict) or not caller_hdrs:
        return False
    mat_auth = None
    if isinstance(material, dict) and isinstance(material.get("headers"), dict):
        for hk, hv in material["headers"].items():
            if isinstance(hk, str) and hk.strip().lower() == "authorization" and hv is not None:
                mat_auth = str(hv).strip()
                break
    for k, v in caller_hdrs.items():
        if not isinstance(k, str):
            continue
        kl = k.strip().lower()
        if kl in ("cookie", "proxy-authorization") and v is not None and str(v).strip():
            return True
        if kl == "authorization" and v is not None:
            vs = str(v).strip()
            if not vs:
                continue
            if not mat_auth or vs != mat_auth:
                return True
    return False


def _maybe_observe_auth_response(
    context, identity, material, url: str, response, *, anonymous, pinned, isolated,
    request_payload=None, is_credential_probe: bool = False,
):
    """调用 auth.observe_identity_response 并在续期成功时刷新当前线程会话材料。"""
    if not auto_auth_refresh_enabled() or is_credential_probe:
        return None
    if anonymous or pinned or isolated or identity in (None, "", "anonymous"):
        return None
    if not isinstance(material, dict):
        return None
    login_cfg = material.get("login") if isinstance(material.get("login"), dict) else {}
    has_login = bool(login_cfg.get("url"))
    if not has_login and not (
        material.get("rundir") and material.get("verified") is not False
    ):
        return None
    if material.get("verified") is False or material.get("auto_refresh") is False:
        return None
    auth_mod = _auth_module_obj()
    if not auth_mod or not hasattr(auth_mod, "observe_identity_response"):
        return None
    norm_req_url = normalize_url(url)
    origin = _canonical_origin(norm_req_url)
    if not origin:
        return None
    mat_origin = _canonical_origin(material.get("origin") or "") if material.get("origin") else ""
    if mat_origin and mat_origin != origin:
        return None
    try:
        res = auth_mod.observe_identity_response(
            origin, identity, getattr(response, "status_code", None),
            material=material, rundir=material.get("rundir"),
            request_url=norm_req_url, request_payload=request_payload,
        )
    except Exception:                                             # noqa: BLE001
        return None
    if not isinstance(res, dict) or not res.get("refreshed") or not isinstance(res.get("session"), dict):
        return None
    if not _refresh_material_from_session(material, res["session"], origin):
        return None
    if "csrf_token" in material:
        material.pop("csrf_token", None)
    return res


def set_active_proxy(proxy_url: str | None) -> None:
    """设置或清除运行时全局上游代理 URL（默认 None）。"""
    global _ACTIVE_PROXY_URL
    val = str(proxy_url).strip() if isinstance(proxy_url, str) and proxy_url.strip() else None
    with _PROXY_LOCK:
        _ACTIVE_PROXY_URL = val


def get_active_proxy() -> str | None:
    """读取当前激活的运行时上游代理 URL（默认 None）。"""
    with _PROXY_LOCK:
        return _ACTIVE_PROXY_URL


def _apply_active_proxy(client: "requests.Session") -> None:
    px = get_active_proxy()
    if px:
        client.proxies = {"http": px, "https": px}
        setattr(client, "_parallax_proxy_injected", True)
    elif getattr(client, "_parallax_proxy_injected", False):
        client.proxies = {}
        setattr(client, "_parallax_proxy_injected", False)


def set_verify_script_context(
    *,
    authorized: bool,
    oob_endpoint=None,
    target_origin: str = "",
    rundir=None,
    profile: str = "blackbox",
    flag_regex=None,
    audit_log_path=None,
    task_method: str | None = None,
    write_gate_error: str | None = None,
    allow_state_probe: bool | None = None,
    focus_extraction: bool = False,
    max_requests: int | None = None,
):
    """设置当前线程的受控验证脚本执行上下文。"""
    _VERIFY_SCRIPT_LOCAL.ctx = {
        "authorized": bool(authorized),
        "oob_endpoint": tuple(oob_endpoint) if isinstance(oob_endpoint, (tuple, list)) and len(oob_endpoint) == 2 else None,
        "target_origin": str(target_origin or ""),
        "rundir": str(rundir) if rundir else None,
        "profile": parsers.normalize_profile(profile),
        "flag_regex": str(flag_regex) if flag_regex else None,
        "audit_log_path": str(audit_log_path) if audit_log_path else None,
        "task_method": str(task_method).strip().upper() if task_method else None,
        "write_gate_error": str(write_gate_error).strip() if write_gate_error else None,
        "allow_state_probe": None if allow_state_probe is None else bool(allow_state_probe),
        "focus_extraction": bool(focus_extraction),
        "max_requests": (
            int(max_requests)
            if isinstance(max_requests, int) and not isinstance(max_requests, bool)
            else None
        ),
    }


def clear_verify_script_context():
    """清空当前线程的验证脚本执行上下文并递增撤销代数，阻止外层 with 退出时回填。"""
    _VERIFY_SCRIPT_LOCAL.revoked_gen = int(getattr(_VERIFY_SCRIPT_LOCAL, "revoked_gen", 0)) + 1
    if hasattr(_VERIFY_SCRIPT_LOCAL, "ctx"):
        delattr(_VERIFY_SCRIPT_LOCAL, "ctx")


@contextmanager
def verify_script_context(**kwargs):
    """线程局部验证脚本上下文管理器，退出时按撤销代数恢复或清空。"""
    prev = getattr(_VERIFY_SCRIPT_LOCAL, "ctx", None)
    set_verify_script_context(**kwargs)
    entry_revoked_gen = int(getattr(_VERIFY_SCRIPT_LOCAL, "revoked_gen", 0))
    try:
        yield
    finally:
        cur_revoked_gen = int(getattr(_VERIFY_SCRIPT_LOCAL, "revoked_gen", 0))
        if cur_revoked_gen != entry_revoked_gen or prev is None:
            if hasattr(_VERIFY_SCRIPT_LOCAL, "ctx"):
                delattr(_VERIFY_SCRIPT_LOCAL, "ctx")
        else:
            _VERIFY_SCRIPT_LOCAL.ctx = dict(prev)


class _IdentityState:
    def __init__(self):
        self.owner = object()
        self.active_identity = "anonymous"
        self.last_used = "anonymous"
        self.material = {}
        self.omit_attachment_body = False


def _identity_state():
    if not hasattr(_IDENTITY_LOCAL, "state"):
        _IDENTITY_LOCAL.state = _IdentityState()
    return _IDENTITY_LOCAL.state


def set_omit_attachment_body(enabled: bool) -> bool:
    """设置当前线程的附件明文省略开关并返回旧值。"""
    context = _identity_state()
    prev = bool(getattr(context, "omit_attachment_body", False))
    context.omit_attachment_body = bool(enabled)
    return prev


def __getattr__(name):
    # 模块内部须显式读取线程上下文，避免走全局名称查找。
    fields = {"_ACTIVE_IDENTITY": "active_identity",
              "_LAST_IDENTITY_USED": "last_used", "_IDENTITY_MATERIAL": "material"}
    if name in fields:
        return getattr(_identity_state(), fields[name])
    raise AttributeError("module %r has no attribute %r" % (__name__, name))


def identity_snapshot():
    """返回调用线程的当前账号与最后一次实际使用的账号。"""
    context = _identity_state()
    return context.active_identity, context.last_used


_canonical_origin = _guard._canonical_origin


def _session_for(url: str, identity_id="anonymous"):
    """按规范化 origin 与账号隔离 cookie jar，避免同站多账号串用。"""
    norm_u = normalize_url(url)
    origin = _canonical_origin(norm_u)
    if not origin:
        p = urllib.parse.urlparse(norm_u)
        origin = "%s://%s" % (p.scheme.lower() or "http", p.netloc.lower())
    context = _identity_state()
    key = (context.owner, origin, identity_id)
    with _SESSION_LOCK:
        s = _SESSIONS.get(key)
        if s is None:
            s = requests.Session()
            # 不做浏览器指纹伪装。
            s.headers.update({"User-Agent": "PARALLAX/1.1 (+authorized-security-test)"})
            material = context.material.get(identity_id) or {}
            if material and "origin" not in material:
                material["origin"] = origin
            mat_origin = _canonical_origin(material.get("origin") or "") if material.get("origin") else origin
            if mat_origin == origin:
                s.headers.update(material.get("headers") or {})
                for cookie in material.get("cookies") or []:
                    s.cookies.set_cookie(requests.cookies.create_cookie(**cookie))
            _apply_active_proxy(s)
            _SESSIONS[key] = s
        else:
            _apply_active_proxy(s)
        return s


def set_identity(identity_id, *, sessions=None):
    """仅为调用线程选择账号，并导入其认证材料。"""
    if not isinstance(identity_id, str) or not identity_id:
        raise ValueError("identity_id must be a non-empty string")
    context = _identity_state()
    if sessions is not None:
        with _SESSION_LOCK:
            for key, session in list(_SESSIONS.items()):
                if key[0] is context.owner and key[2] in sessions:
                    session.close()
                    del _SESSIONS[key]
        context.material.update(copy.deepcopy(sessions))
    context.active_identity = identity_id
    context.last_used = identity_id


def clear_identity():
    """仅清空调用线程的身份、认证材料与会话。"""
    reset_sessions()
    clear_verify_script_context()


def reset_sessions():
    """清空调用线程的会话，避免跨目标或跨作用域串用 Cookie。"""
    context = _identity_state()
    with _SESSION_LOCK:
        for key, session in list(_SESSIONS.items()):
            if key[0] is context.owner:
                try:
                    session.close()
                except Exception:                                 # noqa: BLE001
                    pass
                del _SESSIONS[key]
    context.material.clear()
    context.active_identity = context.last_used = "anonymous"


def session_snapshot():
    """汇总各线程会话 Cookie 并保留账号归属。"""
    out = {}
    with _SESSION_LOCK:
        for (_, origin, identity_id), sess in _SESSIONS.items():
            try:
                items = [{"name": c.name, "value": "<redacted>", "domain": c.domain,
                          "path": c.path, "secure": bool(c.secure),
                          "identity_id": identity_id}
                         for c in sess.cookies]
            except Exception:                                     # noqa: BLE001
                items = []
            if items:
                out.setdefault("%s 身份=%s" % (origin, identity_id), []).extend(items)
    return out


def _auth_fingerprint(headers, client, url):
    """记录本次请求实际携带的凭据形状（仅 bool、计数与 scheme，不记令牌值或长度）。"""
    out = {"has_authorization": False, "scheme": None,
           "has_cookie": False, "cookie_count": 0}
    try:
        look = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        for key, value in (getattr(client, "headers", None) or {}).items():
            look.setdefault(str(key).lower(), str(value))
        raw = look.get("authorization")
        if raw:
            out["has_authorization"] = True
            head = raw.split(None, 1)
            scheme = head[0] if head else ""
            if scheme.lower() == "bearer":
                out["scheme"] = "Bearer"
            elif scheme.lower() == "basic":
                out["scheme"] = "Basic"
            elif scheme:
                out["scheme"] = "other"
        # 分别统计显式 Cookie 头与 jar 中域/路径/Secure 匹配的 Cookie。
        sent = 0
        explicit_cookie = look.get("cookie")
        if explicit_cookie:
            # 仅统计分号分隔的键值对数量，不记录内容
            sent += len([x for x in explicit_cookie.split(";") if "=" in x])
        jar = getattr(client, "cookies", None)
        if jar is not None:
            parts = urllib.parse.urlsplit(url or "")
            host = (parts.hostname or "").lower()
            path = parts.path or "/"
            is_secure = parts.scheme == "https"
            for cookie in jar:
                try:
                    domain = (cookie.domain or "").lstrip(".").lower()
                    if domain and host and not (host == domain or host.endswith("." + domain)):
                        continue
                    cpath = cookie.path or "/"
                    if not path.startswith(cpath):
                        continue
                    if cookie.secure and not is_secure:
                        continue
                    sent += 1
                except Exception:                                 # noqa: BLE001
                    continue
        out["cookie_count"] = int(sent)
        out["has_cookie"] = sent > 0
    except Exception:                                             # noqa: BLE001
        pass        # 度量失败不得影响请求本身
    return out


def _request_for(method, url, *, identity=None, anonymous=False, isolated=False,
                 headers_override=None, **kwargs):
    """统一 HTTP 传输入口，每一跳重定向均检查作用域。"""
    context = _identity_state()
    identity = identity or context.active_identity
    if ((context.material.get(context.active_identity) or {}).get("pin_session")
            and identity != context.active_identity):
        raise BadArg("pin_session 禁止切换账号")
    material = context.material.get(identity) or {}
    pinned = material.get("pin_session", False)
    _caller_hdrs = kwargs.get("headers") if isinstance(kwargs.get("headers"), dict) else {}
    _explicit_auth_override = _caller_overrides_identity_auth(_caller_hdrs, kwargs, material)
    _has_explicit_auth_hdr = any(
        str(k).lower() in ("authorization", "cookie") for k in _caller_hdrs
    )
    _stateless_sess = bool(
        material.get("stateless_task_session")
        and not pinned
        and (not anonymous or _has_explicit_auth_hdr)
    )
    anonymous = (
        False if _stateless_sess else bool(
            anonymous or material.get("anonymous")
            or (context.material.get(context.active_identity) or {}).get("anonymous")
        )
    )
    context.last_used = "anonymous" if (anonymous or _stateless_sess) else identity
    headers = dict(kwargs.pop("headers", None) or {})
    follow = kwargs.pop("allow_redirects", False)
    kwargs.setdefault("timeout", 20)
    kwargs.setdefault("verify", False)
    if anonymous or pinned:
        headers = {k: v for k, v in headers.items()
                   if k.lower() not in ("authorization", "cookie", "proxy-authorization")}
        kwargs.pop("cookies", None)
        kwargs.pop("auth", None)
    if anonymous or pinned:
        # 显式覆盖的认证头在剥离会话凭据后重新贴回，支持单跳指定令牌探测。
        if headers_override:
            headers.update(headers_override)
        parts = urllib.parse.urlsplit(normalize_url(url))
        url = urllib.parse.urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1]))
    response = None
    isolated_client = requests.Session() if isolated else None
    for _ in range(5):
        check_scope(url)
        login = material.get("login") or {}
        if (pinned and urllib.parse.urlsplit(normalize_url(url))[:3] ==
                urllib.parse.urlsplit(login.get("url") or "")[:3]
                and method.upper() == login.get("method", "POST").upper()):
            raise BadArg("pin_session 禁止重新登录")
        fresh = requests.Session() if anonymous or pinned else isolated_client
        client = fresh or _session_for(url, identity)
        if anonymous or pinned:
            fresh.trust_env = False
        _apply_active_proxy(client)
        req_origin = _canonical_origin(normalize_url(url))
        mat_origin = _canonical_origin(material.get("origin") or "") if material.get("origin") else ""
        if pinned and req_origin and mat_origin == req_origin:
            client.headers.update(material.get("headers") or {})
            for cookie in material.get("cookies") or []:
                client.cookies.set_cookie(requests.cookies.create_cookie(**cookie))
        norm_u = normalize_url(url)
        _AUTH_HDR_KEYS = ("authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token")
        is_clean_anon_req = bool(
            (anonymous or identity in (None, "", "anonymous"))
            and not pinned
            and not any(str(hk).lower() in _AUTH_HDR_KEYS for hk in (headers or {}))
            and not any(str(hk).lower() in _AUTH_HDR_KEYS for hk in (client.headers or {}))
            and len(client.cookies) == 0
            and not kwargs.get("cookies")
            and not kwargs.get("auth")
        )
        pre_csrf_headers = dict(headers or {})
        pre_csrf_kwargs = dict(kwargs)
        old_mat_auth = None
        if isinstance(material, dict) and isinstance(material.get("headers"), dict):
            for _hk, _hv in material["headers"].items():
                if str(_hk).lower() == "authorization":
                    old_mat_auth = _hv
                    break
        if (
            not anonymous and not pinned and not isolated
            and identity not in (None, "", "anonymous")
        ):
            headers, kwargs = _apply_auto_csrf(
                material, client, norm_u, method, headers, kwargs,
            )
        surv_guard = _rate_breaker.current_run_guard()
        try:
            if surv_guard is not None:
                with surv_guard.acquire_slot(norm_u):
                    response = client.request(method, norm_u, headers=headers,
                                              allow_redirects=False, **kwargs)
                body_sample = (getattr(response, "text", "") or "")[:8192]
                act = surv_guard.record_response(
                    norm_u, response.status_code, response.headers, body_sample,
                )
                if is_clean_anon_req and method.upper() == "GET" and response.status_code == 200 and act is None:
                    surv_guard.register_clean_baseline(
                        norm_u, response.status_code, response.headers, body_sample,
                    )
                if (
                    act == "rate_limit"
                    and method.upper() in ("GET", "HEAD", "OPTIONS")
                    and not surv_guard.is_exhausted(norm_u)
                ):
                    _apply_active_proxy(client)
                    with surv_guard.acquire_slot(norm_u):
                        response = client.request(method, norm_u, headers=headers,
                                                  allow_redirects=False, **kwargs)
                    retry_sample = (getattr(response, "text", "") or "")[:8192]
                    act2 = surv_guard.record_response(
                        norm_u, response.status_code, response.headers, retry_sample,
                    )
                    if is_clean_anon_req and method.upper() == "GET" and response.status_code == 200 and act2 is None:
                        surv_guard.register_clean_baseline(
                            norm_u, response.status_code, response.headers, retry_sample,
                        )
            else:
                response = client.request(method, norm_u, headers=headers,
                                          allow_redirects=False, **kwargs)
        except Exception as exc:
            if surv_guard is not None:
                surv_guard.record_error(norm_u, exc)
            raise
        finally:
            if fresh:
                fresh.close()
        origin = _canonical_origin(normalize_url(url))
        _req_payload = (
            pre_csrf_kwargs.get("json")
            if pre_csrf_kwargs.get("json") is not None
            else pre_csrf_kwargs.get("data")
        )
        refresh_res = _maybe_observe_auth_response(
            context, identity, material, url, response,
            anonymous=anonymous, pinned=pinned, isolated=isolated,
            request_payload=_req_payload,
            is_credential_probe=_explicit_auth_override,
        )
        if refresh_res and refresh_res.get("refreshed"):
            with _SESSION_LOCK:
                old_sess = _SESSIONS.pop((context.owner, origin, identity), None)
                if old_sess is not None:
                    try:
                        old_sess.close()
                    except Exception:                             # noqa: BLE001
                        pass
            client = _session_for(url, identity)
            _apply_active_proxy(client)
            retry_headers = {
                k: v for k, v in pre_csrf_headers.items()
                if not (str(k).lower() == "authorization" and old_mat_auth and v == old_mat_auth)
            }
            retry_kwargs = dict(pre_csrf_kwargs)
            retry_headers, retry_kwargs = _apply_auto_csrf(
                material, client, norm_u, method, retry_headers, retry_kwargs,
            )
            try:
                if surv_guard is not None:
                    with surv_guard.acquire_slot(norm_u):
                        response = client.request(method, norm_u, headers=retry_headers,
                                                  allow_redirects=False, **retry_kwargs)
                    surv_guard.record_response(
                        norm_u, response.status_code, response.headers,
                        (getattr(response, "text", "") or "")[:8192],
                    )
                else:
                    response = client.request(method, norm_u, headers=retry_headers,
                                              allow_redirects=False, **retry_kwargs)
                response.auto_refresh_applied = True
                response.auth_refresh_single_flight = bool(refresh_res.get("single_flight"))
                response.refreshed_identity = identity
                headers = retry_headers
            except Exception as retry_exc:                        # noqa: BLE001
                if surv_guard is not None:
                    surv_guard.record_error(norm_u, retry_exc)
        # 非匿名响应同步采集反 CSRF 令牌（仅内存，不落盘）。
        if (
            not anonymous and not pinned and not isolated
            and identity not in (None, "", "anonymous")
            and isinstance(material, dict)
            and 200 <= int(getattr(response, "status_code", 0) or 0) < 300
        ):
            mat_origin = _canonical_origin(material.get("origin") or "") if material.get("origin") else origin
            if not mat_origin or mat_origin == origin:
                csrf_tok = _extract_csrf_from_response(response, url)
                if csrf_tok:
                    material["csrf_token"] = {
                        "origin": origin,
                        "value": csrf_tok.get("value"),
                        "source": csrf_tok.get("source"),
                        "name": csrf_tok.get("name"),
                        "field": csrf_tok.get("field") or "",
                    }
        eff_mat_origin = _canonical_origin(material.get("origin") or "") if material.get("origin") else origin
        context.last_used = ("anonymous" if anonymous or not origin or
                               eff_mat_origin != origin else identity)
        response.identity_used = context.last_used
        # 记录实际发送的凭据形状（仅 bool/计数/scheme）
        try:
            response.auth_presented = _auth_fingerprint(headers, client, url)
        except Exception:                                     # noqa: BLE001
            response.auth_presented = None
        auth_module = sys.modules.get("auth") or sys.modules.get("pipeline.auth")
        if auth_module:
            auth_module._remember({"cookies": [{"name": c.name, "value": c.value, "domain": c.domain}
                                               for c in client.cookies]})
        if not follow or response.status_code not in (301, 302, 303, 307, 308):
            return response
        location = response.headers.get("Location")
        if not location:
            return response
        nxt = urllib.parse.urljoin(url, location)
        if _canonical_origin(nxt) != _canonical_origin(url):
            _strip_cross_origin = (
                frozenset({"authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token"})
                | _CSRF_HEADER_NAMES
            )
            headers = {k: v for k, v in headers.items()
                       if k.lower() not in _strip_cross_origin}
        if response.status_code == 303 or (response.status_code in (301, 302) and method == "POST"):
            method = "GET"
            kwargs.pop("data", None)
            kwargs.pop("json", None)
        url = nxt
    raise requests.TooManyRedirects("redirect limit exceeded")


def set_scope(hosts, ports=None, *, wildcard=False):
    """设置允许的主机与端口作用域；条目中的 :port 会剥离，端口限制须显式传 ports=。"""
    global SCOPE_HOSTS, SCOPE_PORTS
    _clean = set()
    for h in hosts:
        if not h or not str(h).strip():
            continue
        t = str(h).strip().lower()
        # 剥掉 scheme 与 path
        if "://" in t:
            t = urllib.parse.urlparse(t).hostname or ""
        t = t.split("/")[0]
        # 剥掉端口（兼容 IPv6 方括号写法）
        if t.startswith("["):
            t = t.split("]")[0].lstrip("[")
        elif t.count(":") == 1:
            t = t.split(":")[0]
        if t:
            _clean.add(t)
    SCOPE_HOSTS = _clean
    SCOPE_PORTS = {int(p) for p in (ports or [])}
    # 通配开关仅在显式传 True 时开启
    globals()["SCOPE_WILDCARD"] = bool(wildcard)
    reset_sessions()          # 切换作用域时清空会话避免串用 Cookie


class OutOfScope(Exception):
    pass


def _host_of(target: str) -> str:
    if "://" not in target:
        target = "http://" + target
    return (urllib.parse.urlparse(target).hostname or "").lower()


def normalize_url(target: str) -> str:
    """补全 URL scheme；作用域检查与实际请求共用同一归一化结果。"""
    return target if "://" in target else "http://" + target


def _port_of(target: str):
    """获取显式端口，未写时按 scheme 推断（http→80 / https→443，其他→None）。"""
    if "://" not in target:
        target = "http://" + target
    u = urllib.parse.urlparse(target)
    if u.port:
        return u.port
    return {"http": 80, "https": 443}.get((u.scheme or "").lower())


def check_scope(target: str) -> str:
    """校验目标是否在授权作用域内（委托 guard.check_scope_host_port）。"""
    h = _host_of(target)
    if not h:
        raise OutOfScope(f"无法解析主机: {target}")
    p = _port_of(target)
    ok, reason = _guard.check_scope_host_port(
        h, p,
        scope_hosts=SCOPE_HOSTS,
        scope_ports=(SCOPE_PORTS if (SCOPE_PORTS and p is not None) else None),
        wildcard=SCOPE_WILDCARD,
        self_service_ports=SELF_SERVICE_PORTS,
    )
    if ok:
        return h
    if reason == "self_service_port_blocked":
        raise OutOfScope(
            f"目标 {h}:{p} 是模型自身服务端口，禁止作为作业目标（保留端口: {sorted(SELF_SERVICE_PORTS)}）")
    if SCOPE_PORTS and p is not None and p not in SCOPE_PORTS and (
        h in SCOPE_HOSTS or (SCOPE_WILDCARD and _wildcard_match(h, SCOPE_HOSTS))
    ):
        raise OutOfScope(f"目标端口 {p} 不在授权范围内（SCOPE_PORTS: {sorted(SCOPE_PORTS)}）")
    raise OutOfScope(
        f"目标 {h} 不在授权范围内（SCOPE: {sorted(SCOPE_HOSTS)}"
        + ("，通配已开启" if SCOPE_WILDCARD else "") + "）"
    )


# 参数校验（按 sink 区分防选项注入 / CRLF / 空字节 / RFC 7230 头名）
class BadArg(Exception):
    pass


def _common(v, name, maxlen):
    """所有参数的通用类型与长度检查。"""
    if not isinstance(v, str):
        raise BadArg(f"{name} 必须是字符串")
    if len(v) > maxlen:
        raise BadArg(f"{name} 超长（>{maxlen}）")
    return v


def _argv(v, name, maxlen=300):
    """subprocess argv 校验：数组传参配合 shell=False，额外禁止以 - 开头防选项注入。"""
    v = _common(v, name, maxlen)
    if v.startswith("-"):
        raise BadArg(f"{name} 不得以 - 开头（防 flag 注入）")
    if "\x00" in v:
        raise BadArg(f"{name} 含空字节")
    return v


def _http_target(v, name, maxlen=500):
    """HTTP 目标 URL 校验：拦截控制字符。"""
    v = _common(v, name, maxlen)
    if any(c in v for c in "\x00\r\n"):
        raise BadArg(f"{name} 含控制字符")
    return v


def _http_body(v, name, maxlen=8000):
    """HTTP 请求体校验：仅禁止空字节，保留合法表单/JSON 字符。"""
    v = _common(v, name, maxlen)
    if "\x00" in v:
        raise BadArg(f"{name} 含空字节")
    return v


def _http_header_value(v, name, maxlen=1000):
    """HTTP 头值校验：禁止 CRLF 防响应拆分与头注入。"""
    v = _common(v, name, maxlen)
    if "\r" in v or "\n" in v:
        raise BadArg(f"{name} 不得含换行（防 CRLF 头注入）")
    if "\x00" in v:
        raise BadArg(f"{name} 含空字节")
    return v


# RFC 7230 token 字符集
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,60}$")


def _http_header_name(v, name="header名"):
    """HTTP 头名校验：按 RFC 7230 token 字符集白名单。"""
    v = _common(str(v), name, 60)
    if not _HEADER_NAME_RE.match(v):
        raise BadArg(f"{name} 含非法字符")
    return v


# 工具定义（OpenAI function-calling 格式）
TOOL_SPECS = [
    {"type": "function", "function": {
        "name": "http_request",
        "description": "向授权目标发送一次 HTTP 请求，返回状态码、头部摘要和正文前 700 字符。"
                       "这是最常用的工具：探测、验证、取页面、试参数都用它。",
        "parameters": {"type": "object", "properties": {
            "method": {"type": "string", "enum": ["GET", "POST", "HEAD", "PUT", "OPTIONS", "PATCH", "DELETE"]},
            "url": {"type": "string", "description": "完整 URL"},
            "headers": {"type": "object", "description": "可选请求头"},
            "data": {"type": "string", "description": "可选请求体（表单或 JSON 字符串）"},
            "files": {"type": "object", "description": "可选 multipart 文件上传字段（POST/PUT/PATCH），格式 {\"字段名\": {\"filename\": \"a.xml\", \"content\": \"...\", \"content_type\": \"application/xml\"}}（自动生成规范 boundary，勿手拼 multipart）"},
            "identity": {"type": "string", "description": "可选账号 identity_id"},
            "anonymous": {"type": "boolean", "description": "使用全新匿名会话"},
        }, "required": ["method", "url"]}}},
    {"type": "function", "function": {
        "name": "run_httpx",
        "description": "批量探测存活 HTTP 服务与技术栈。输入一组主机/URL，返回状态码、标题、技术栈。",
        "parameters": {"type": "object", "properties": {
            "targets": {"type": "array", "items": {"type": "string"},
                        "description": "主机或 URL 列表（最多 50 个）"},
        }, "required": ["targets"]}}},
    {"type": "function", "function": {
        "name": "run_subfinder",
        "description": "被动子域枚举。输入根域名，返回发现的子域名列表。",
        "parameters": {"type": "object", "properties": {
            "domain": {"type": "string", "description": "根域名，如 example.com"},
        }, "required": ["domain"]}}},
    {"type": "function", "function": {
        "name": "run_nuclei",
        "description": "用 nuclei 模板扫描目标。只返回 medium 及以上级别的发现。"
                       "适合在已知存活资产上批量查找已知漏洞与配置问题。",
        "parameters": {"type": "object", "properties": {
            "target": {"type": "string", "description": "单个 URL 或主机"},
            "tags": {"type": "string", "description": "可选模板标签，如 cves,exposures,misconfiguration"},
        }, "required": ["target"]}}},
]

def _tool_names():
    return [t["function"]["name"] for t in TOOL_SPECS]


# 插件工具注册后会在文件末尾刷新 TOOL_NAMES。
TOOL_NAMES = _tool_names()


# 工具执行
def _run_cli(argv, timeout):
    """唯一的命令行执行入口，数组传参且永不 shell=True。"""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired:
        return "", f"TIMEOUT after {timeout}s", -1
    except FileNotFoundError:
        return "", f"命令不存在: {argv[0]}", -2


_XML_BODY_TAG_RE = re.compile(r"^<[A-Za-z_][\w:.-]*(?:\s|>|/)")


def http_auto_form_ct_enabled() -> bool:
    """是否为无 Content-Type 的字符串请求体自动推断协议头（FX_HTTP_AUTO_FORM_CT=0 关闭）。"""
    return os.environ.get("FX_HTTP_AUTO_FORM_CT", "1").strip() != "0"


def http_redirect_ephemeral_cookies_enabled() -> bool:
    """同源重定向链内是否瞬态携带 Set-Cookie（FX_HTTP_REDIRECT_EPHEMERAL_COOKIES=0 关闭）。"""
    return os.environ.get("FX_HTTP_REDIRECT_EPHEMERAL_COOKIES", "1").strip() != "0"


def _matching_ephemeral_cookie_header(jar, target_url: str) -> str:
    """从瞬态 CookieJar 提取匹配当前同源 URL（Domain/Path/Secure）的 Cookie 头。"""
    if not jar or not target_url:
        return ""
    parts = urllib.parse.urlsplit(normalize_url(target_url))
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    is_secure = parts.scheme.lower() == "https"
    pairs = []
    for cookie in jar:
        try:
            domain = (cookie.domain or "").lstrip(".").lower()
            if domain and host and not (host == domain or host.endswith("." + domain)):
                continue
            cpath = cookie.path or "/"
            if not path.startswith(cpath):
                continue
            if getattr(cookie, "secure", False) and not is_secure:
                continue
            if cookie.name:
                pairs.append(f"{cookie.name}={cookie.value or ''}")
        except Exception:                                             # noqa: BLE001
            continue
    return "; ".join(pairs[:12])


def _infer_body_content_type(body_str) -> str:
    """按请求体文本格式推断标准 Content-Type（纯函数）。"""
    if not isinstance(body_str, str):
        return ""
    s = body_str.strip()
    if not s:
        return ""
    if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
        try:
            json.loads(s)
            return "application/json"
        except (TypeError, ValueError):
            pass
    if (
        s.startswith("<?xml")
        or s.startswith("<!DOCTYPE")
        or (s.startswith("<") and s.endswith(">") and bool(_XML_BODY_TAG_RE.match(s)))
    ):
        return "application/xml"
    return "application/x-www-form-urlencoded"


def _encode_http_multipart(files_arg, data_arg=None):
    """纯标准库 multipart/form-data 编码器（防 CRLF/边界错位并限制体积）。"""
    if not isinstance(files_arg, dict) or not files_arg:
        raise BadArg("files 必须是非空字典，格式 {字段名: {filename, content, content_type}}")
    if len(files_arg) > 4:
        raise BadArg("files 最多包含 4 个文件字段")

    def _clean_disp(val):
        return str(val if val is not None else "").replace("\r", "").replace("\n", "").replace('"', '\\"')

    def _clean_hdr(val):
        s = str(val if val is not None else "")
        return re.split(r"[\r\n]", s, maxsplit=1)[0].strip()

    boundary = "parallax-" + os.urandom(12).hex()
    chunks = []
    total_bytes = 0

    data_pairs = []
    if isinstance(data_arg, dict):
        data_pairs = list(data_arg.items())[:12]
    elif isinstance(data_arg, (list, tuple)):
        data_pairs = [
            (item[0], item[1])
            for item in data_arg
            if isinstance(item, (list, tuple)) and len(item) == 2
        ][:12]
    for dk, dv in data_pairs:
        dname = _clean_disp(dk)
        if not dname:
            continue
        dval = ("" if dv is None else str(dv)).encode("utf-8")
        total_bytes += len(dval)
        if total_bytes > 16000:
            raise BadArg("multipart 总内容超过 16000 字节上限")
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{dname}"\r\n\r\n'.encode("utf-8")
            + dval + b"\r\n"
        )

    for raw_k, spec in files_arg.items():
        fname_field = _clean_disp(raw_k)
        if not fname_field or len(fname_field) > 64:
            raise BadArg(f"非法 files 字段名: {raw_k!r}")
        filename = f"{fname_field}.txt"
        ctype = ""
        if isinstance(spec, dict):
            if "content" not in spec:
                raise BadArg(f"files[{fname_field!r}] 缺少 content 字段")
            raw_content = spec.get("content")
            if not isinstance(raw_content, (str, bytes, bytearray)):
                raise BadArg(f"files[{fname_field!r}].content 必须是字符串或字节")
            if spec.get("filename") is not None:
                filename = str(spec.get("filename"))
            if spec.get("content_type") is not None:
                ctype = _clean_hdr(spec.get("content_type"))
        elif isinstance(spec, (list, tuple)) and len(spec) in (2, 3):
            filename = str(spec[0])
            raw_content = spec[1]
            if not isinstance(raw_content, (str, bytes, bytearray)):
                raise BadArg(f"files[{fname_field!r}] 内容必须是字符串或字节")
            if len(spec) == 3 and spec[2] is not None:
                ctype = _clean_hdr(spec[2])
        elif isinstance(spec, (str, bytes, bytearray)):
            raw_content = spec
        else:
            raise BadArg(f"files[{fname_field!r}] 格式无效，需为 {{filename, content, content_type}}")
        cbytes = bytes(raw_content) if isinstance(raw_content, (bytes, bytearray)) else str(raw_content).encode("utf-8")
        total_bytes += len(cbytes)
        if total_bytes > 16000:
            raise BadArg("multipart 文件总内容超过 16000 字节上限")
        hdr_lines = [
            f"--{boundary}",
            f'Content-Disposition: form-data; name="{fname_field}"; filename="{_clean_disp(filename)}"',
        ]
        if ctype:
            hdr_lines.append(f"Content-Type: {ctype}")
        chunks.append(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("utf-8") + cbytes + b"\r\n")

    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def _http_request(args):
    context = _identity_state()
    method = _common(args.get("method", "GET"), "method", 10).upper()
    if method not in ("GET", "POST", "HEAD", "PUT", "OPTIONS", "PATCH", "DELETE"):
        raise BadArg(f"不支持的 method: {method}")
    url = _http_target(args.get("url", ""), "url", 500)
    check_scope(url)
    url = normalize_url(url)          # 先归一化避免 MissingSchema
    identity = args.get("identity") or context.active_identity
    headers = args.get("headers") or {}
    if not isinstance(headers, dict) or len(headers) > 12:
        raise BadArg("headers 必须是最多 12 项的字典")
    safe_headers = {_http_header_name(k): _http_header_value(str(v), "header值", 1000)
                    for k, v in headers.items()}
    _mat_cur = context.material.get(identity) or context.material.get(context.active_identity) or {}
    _has_explicit_auth_hdr = any(
        k.lower() in ("authorization", "cookie") for k in safe_headers
    )
    _stateless_sess = bool(
        _mat_cur.get("stateless_task_session")
        and not _mat_cur.get("pin_session")
        and (not args.get("anonymous") or _has_explicit_auth_hdr)
    )
    anonymous = (
        False if _stateless_sess else bool(
            args.get("anonymous")
            or (context.material.get(context.active_identity) or {}).get("anonymous")
        )
    )
    identity_used = "anonymous" if (anonymous or _stateless_sess) else identity
    data = args.get("data")
    files_arg = args.get("files")
    if files_arg is not None:
        if method not in ("POST", "PUT", "PATCH"):
            raise BadArg(f"files 仅支持 POST/PUT/PATCH 写请求，当前 method={method}")
        mp_data_arg = None
        if isinstance(data, dict):
            mp_data_arg = data
        elif data is not None:
            data = _http_body(data, "data", 8000)
            s_data = data.strip()
            if s_data:
                if s_data.startswith("{") and s_data.endswith("}"):
                    try:
                        parsed_d = json.loads(s_data)
                    except (TypeError, ValueError):
                        parsed_d = None
                    if isinstance(parsed_d, dict):
                        mp_data_arg = parsed_d
                    else:
                        raise BadArg("与 files 同传的 data 必须是表单键值对(k=v&...)或 JSON 对象")
                elif "=" in s_data:
                    mp_data_arg = urllib.parse.parse_qsl(s_data, keep_blank_values=True)
                else:
                    raise BadArg("与 files 同传的 data 必须是表单键值对(k=v&...)或 JSON 对象")
        mp_bytes, mp_ct = _encode_http_multipart(files_arg, data_arg=mp_data_arg)
    else:
        mp_bytes, mp_ct = None, ""
        if data is not None:
            data = _http_body(data, "data", 8000)
    # 手动跟随重定向：每跳复查作用域，按 301/302/303/307/308 语义维护方法与正文，跨 origin 剥离敏感头。
    MAX_HOPS = 5
    _SENSITIVE = {"authorization", "cookie", "x-csrf-token", "x-api-key",
                  "proxy-authorization"}

    def _origin(u):
        return _canonical_origin(u)

    try:
        cur, hist = url, []
        r = None
        cur_method, cur_data, cur_headers = method, (mp_bytes if mp_bytes is not None else data), dict(safe_headers)
        _auto_ct_added = False
        if mp_bytes is not None:
            cur_headers = {k: v for k, v in cur_headers.items() if k.lower() != "content-type"}
            cur_headers["Content-Type"] = mp_ct
            _auto_ct_added = True
        elif (
            http_auto_form_ct_enabled()
            and isinstance(cur_data, str)
            and cur_data.strip()
            and not any(k.lower() == "content-type" for k in cur_headers)
        ):
            _inferred_ct = _infer_body_content_type(cur_data)
            if _inferred_ct:
                cur_headers["Content-Type"] = _inferred_ct
                _auto_ct_added = True
        _is_pinned = bool((context.material.get(identity) or {}).get("pin_session"))
        _use_ephemeral = bool(anonymous and not _is_pinned and http_redirect_ephemeral_cookies_enabled())
        ephemeral_jar = requests.cookies.RequestsCookieJar()
        for _ in range(MAX_HOPS):
            hop_override = None
            if _use_ephemeral and len(ephemeral_jar) > 0:
                _ep_ck = _matching_ephemeral_cookie_header(ephemeral_jar, cur)
                if _ep_ck:
                    hop_override = {"Cookie": _ep_ck}
            # 使用该 origin 的持久会话（自动携带匹配 Cookie）
            r = _request_for(
                cur_method, cur, headers=cur_headers, data=cur_data,
                identity=identity, anonymous=anonymous,
                headers_override=hop_override,
                timeout=20, allow_redirects=False, verify=False)
            identity_used = r.identity_used
            loc = r.headers.get("location")
            if r.status_code not in (301, 302, 303, 307, 308) or not loc:
                break
            nxt = urllib.parse.urljoin(cur, loc)
            check_scope(nxt)                     # 每跳复查，越界即抛 OutOfScope
            hist.append((r.status_code, cur, cur_method))
            if _use_ephemeral:
                if _origin(nxt) == _origin(cur):
                    rc_jar = getattr(r, "cookies", None)
                    if rc_jar:
                        ephemeral_jar.update(rc_jar)
                else:
                    ephemeral_jar.clear()
            if r.status_code in (307, 308):
                pass                                        # 保持 method + body
            elif r.status_code == 303:
                cur_method, cur_data = "GET", None          # 303 转 GET
            else:                                           # 301/302
                if cur_method == "POST":
                    cur_method, cur_data = "GET", None
                else:
                    cur_data = None
            if _auto_ct_added and cur_data is None:
                cur_headers = {k: v for k, v in cur_headers.items()
                               if k.lower() != "content-type"}
                _auto_ct_added = False
            # 跨 origin 剥离敏感凭据头
            if _origin(nxt) != _origin(cur):
                cur_headers = {k: v for k, v in cur_headers.items()
                               if k.lower() not in _SENSITIVE}
            cur = nxt
        else:
            return {"error": f"重定向超过 {MAX_HOPS} 跳，已停止",
                    "identity_used": identity_used,
                    "redirect_chain": hist[-MAX_HOPS:]}
    except requests.RequestException as e:
        return {"error": f"{type(e).__name__}: {str(e)[:120]}", "identity_used": identity_used}
    out = parsers.parse_http_response(
        r, omit_attachment_body=bool(getattr(_identity_state(), "omit_attachment_body", False)))
    if r is not None and r.headers:
        out["__evidence_headers__"] = {
            str(k).lower(): str(v)[:256] for k, v in list(r.headers.items())[:24]
        }
    out["identity_used"] = identity_used
    if hist:
        # 记录每跳实际使用的 HTTP 方法，保证审计证据与真实请求一致。
        out["redirect_chain"] = [f"{c} {u}" + ("" if m == method else f" [改用 {m}]")
                                 for c, u, m in hist]
        out["hop_count"] = len(hist)
    auth_module = sys.modules.get("auth") or sys.modules.get("pipeline.auth")
    if auth_module:
        out = auth_module.redact(out)
    return out


def _run_httpx(args):
    targets = args.get("targets") or []
    if not isinstance(targets, list) or not targets:
        raise BadArg("targets 必须是非空列表")
    if len(targets) > 50:
        raise BadArg("targets 最多 50 个")
    clean = []
    for t in targets:
        t = _argv(str(t), "target", 300)
        check_scope(t)
        clean.append(t)
    argv = ["httpx", "-json", "-silent", "-no-color", "-timeout", "8",
            "-title", "-tech-detect", "-status-code"]
    for t in clean:                      # httpx 须使用 -u 逐个指定目标，位置参数不生效
        argv += ["-u", t]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=180)
    return parsers.parse_httpx(p.stdout)


def _run_subfinder(args):
    domain = _argv(args.get("domain", ""), "domain", 200)
    if not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", domain):
        raise BadArg("domain 格式不合法")
    check_scope(domain)
    out, err, rc = _run_cli(["subfinder", "-d", domain, "-silent", "-timeout", "30"], 180)
    if rc != 0 and not out:
        return {"error": (err or "")[:200]}
    return parsers.parse_subfinder(out)


NUCLEI_TAG_OK = re.compile(r"^[a-z0-9,\-]+$")


def _run_nuclei(args):
    target = _argv(args.get("target", ""), "target", 300)
    check_scope(target)
    # 模板目录位于工作区内（knowledge/nuclei-templates）保持自包含。
    _TPL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "knowledge", "nuclei-templates")
    argv = ["nuclei", "-u", target, "-jsonl", "-silent", "-no-color",
            "-severity", "medium,high,critical", "-timeout", "8",
            "-retries", "1", "-disable-update-check",
            # 限速以降低对目标站与 WAF 的冲击
            ] + ([] if os.environ.get("FX_FAST_TOOLS") == "1"
                 else ["-rate-limit", "20", "-concurrency", "5"])
    if os.path.isdir(_TPL):
        argv += ["-t", _TPL]
    tags = args.get("tags")
    if tags:
        tags = _argv(str(tags), "tags", 100)
        if not NUCLEI_TAG_OK.match(tags):
            raise BadArg("tags 只允许小写字母、数字、逗号和连字符")
        argv += ["-tags", tags]
    out, err, rc = _run_cli(argv, 600)
    if rc != 0 and not out:
        return {"error": (err or "")[:200]}
    return parsers.parse_nuclei(out)


HANDLERS = {
    "http_request": _http_request,
    "run_httpx": _run_httpx,
    "run_subfinder": _run_subfinder,
    "run_nuclei": _run_nuclei,
}


# 证据旁路通道（thread-local 隔离）：摘走 __evidence__ 供审计断言，不随返回体进模型上下文。
_EVIDENCE_LOCAL = threading.local()


def _evidence_slot() -> dict:
    slot = getattr(_EVIDENCE_LOCAL, "last", None)
    if slot is None:
        slot = {}
        _EVIDENCE_LOCAL.last = slot
    return slot


def take_last_evidence() -> dict:
    """取走当前线程上一次工具调用产生的审计证据。"""
    slot = _evidence_slot()
    d = dict(slot)
    slot.clear()
    return d


def _execute_verify_script(args):
    import codeexec as _codeexec

    ctx = getattr(_VERIFY_SCRIPT_LOCAL, "ctx", None)
    if not isinstance(ctx, dict):
        ctx = {}
    id_ctx = _identity_state()
    active_id = str(getattr(id_ctx, "active_identity", "anonymous") or "anonymous")
    mat = (id_ctx.material.get(active_id) or {}) if isinstance(id_ctx.material, dict) else {}
    is_anon = bool(active_id == "anonymous" or mat.get("anonymous"))
    target_origin = _canonical_origin(ctx.get("target_origin") or "")
    auth_headers = {}
    auth_cookies = []
    eff_identity = "anonymous" if is_anon else active_id
    if not is_anon:
        mat_origin = _canonical_origin(mat.get("origin") or "") if mat.get("origin") else target_origin
        if target_origin and mat_origin == target_origin:
            auth_headers = dict(mat.get("headers") or {})
            cookie_map = {}
            for ck in (mat.get("cookies") or ()):
                if isinstance(ck, dict) and ck.get("name") and ck.get("value") is not None:
                    cname = str(ck["name"])
                    cdomain = str(ck.get("domain") or "").strip().lower()
                    cpath = str(ck.get("path") or "/") or "/"
                    c_origin = _canonical_origin(ck.get("origin") or "") or target_origin
                    cookie_map[(c_origin, cdomain, cpath, cname)] = {
                        "name": cname,
                        "value": str(ck["value"]),
                        "origin": c_origin,
                        "domain": cdomain,
                        "path": cpath,
                        "secure": bool(ck.get("secure")),
                    }
            with _SESSION_LOCK:
                sess = _SESSIONS.get((id_ctx.owner, target_origin, active_id))
                if sess is not None:
                    for c in sess.cookies:
                        if c.name and c.value is not None:
                            cdomain = str(getattr(c, "domain", "") or "").strip().lower()
                            cpath = str(getattr(c, "path", "/") or "/")
                            cookie_map[(target_origin, cdomain, cpath, str(c.name))] = {
                                "name": str(c.name),
                                "value": str(c.value),
                                "origin": target_origin,
                                "domain": cdomain,
                                "path": cpath,
                                "secure": bool(getattr(c, "secure", False)),
                            }
            auth_cookies = list(cookie_map.values())
    return _codeexec.run_verify_script(
        args,
        scope_hosts=SCOPE_HOSTS,
        scope_ports=SCOPE_PORTS,
        scope_wildcard=SCOPE_WILDCARD,
        oob_endpoint=ctx.get("oob_endpoint"),
        target_origin=target_origin,
        auth_headers=auth_headers,
        auth_cookies=auth_cookies,
        identity_id=eff_identity,
        audit_log_path=ctx.get("audit_log_path"),
        rundir=ctx.get("rundir"),
        explicit_allow=bool(ctx.get("authorized")),
        profile=ctx.get("profile") or "blackbox",
        flag_regex=ctx.get("flag_regex"),
        task_method=ctx.get("task_method"),
        write_gate_error=ctx.get("write_gate_error"),
        allow_state_probe=ctx.get("allow_state_probe"),
        focus_extraction=bool(ctx.get("focus_extraction")),
        max_requests=ctx.get("max_requests"),
    )


def execute(name, args_json: str):
    """统一工具调用入口：解析、校验、作用域检查与执行；异常转为错误 dict。"""
    if name != "run_verify_script" and name not in HANDLERS:
        return {"error": f"未知工具: {name}"}
    try:
        args = json.loads(args_json) if isinstance(args_json, str) else (args_json or {})
    except json.JSONDecodeError as e:
        return {"error": f"参数不是合法 JSON: {e}"}
    try:
        if name == "run_verify_script":
            _r = _execute_verify_script(args)
            slot = _evidence_slot()
            slot.clear()
            if isinstance(_r, dict) and _r.get("stdout"):
                slot[name] = str(_r["stdout"])
            return _r
        _r = HANDLERS[name](args)
        # 摘走证据旁路字段，避免进入模型上下文
        if isinstance(_r, dict) and ("__evidence__" in _r or "__evidence_headers__" in _r):
            _ev = _r.pop("__evidence__", None)
            _ev_hdrs = _r.pop("__evidence_headers__", None)
            slot = _evidence_slot()
            slot.clear()
            if _ev:
                slot[name] = _ev
            if isinstance(_ev_hdrs, dict) and _ev_hdrs:
                slot["_headers"] = _ev_hdrs
        return _r
    except OutOfScope as e:
        return {"error": f"作用域拒绝: {e}", "blocked": True}
    except BadArg as e:
        return {"error": f"参数不合法: {e}"}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:150]}"}


try:
    from kbtools import KB_TOOL_SPECS, KB_HANDLERS

    TOOL_SPECS.extend(KB_TOOL_SPECS)
    HANDLERS.update(KB_HANDLERS)
    KB_LOADED = True
except ImportError:
    KB_LOADED = False

try:
    import pathscan

    if not any(t["function"]["name"] == "run_pathscan" for t in TOOL_SPECS):
        TOOL_SPECS.append(pathscan.PATHSCAN_SPEC)
    HANDLERS["run_pathscan"] = pathscan.run_pathscan
    PATHSCAN_LOADED = True
except ImportError:
    PATHSCAN_LOADED = False

KB_SEARCH_SPEC = {"type": "function", "function": {
    "name": "kb_search",
    "description": "对本地知识库做语义检索（BM25 + 向量混合），返回最相关的知识片段。"
                   "当你**不确定对应哪个 ATT&CK 编号**、或要查具体手法 / payload / "
                   "测试步骤时用它；要确认某个 T#### 编号的定义请改用 kb_lookup。",
    "parameters": {"type": "object", "properties": {
        "query": {"type": "string",
                  "description": "自然语言查询，如 '通过文件读取窃取凭据的手法'"},
        "k": {"type": "integer",
              "description": "返回条数（默认 8，上限 20）"},
    }, "required": ["query"]}}}

def _resolve_kb_dir() -> str:
    env_dir = os.environ.get("PARALLAX_KB_DIR")
    if env_dir:
        return os.path.abspath(env_dir)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    local = os.path.join(root, "kb")
    parent = os.path.join(os.path.dirname(root), "kb")
    if (
        not os.path.exists(os.path.join(local, "cve.sqlite"))
        and not os.path.exists(os.path.join(local, "kb.sqlite"))
        and (
            os.path.exists(os.path.join(parent, "cve.sqlite"))
            or os.path.exists(os.path.join(parent, "kb.sqlite"))
        )
    ):
        return parent
    return local


_KB_DIR = _resolve_kb_dir()


def _kb_search(args):
    """kb_search 处理器：入参已解析，失败返回 {"error": ...}，不抛异常。"""
    try:
        from retriever import retrieve
    except ImportError as e:
        return {"error": f"知识库检索模块不可用: {e}"}

    query = args.get("query")
    if not isinstance(query, str) or not query.strip():
        return {"error": "query 必须是非空字符串"}
    query = query.strip()
    if len(query) > 300:
        return {"error": "query 超长（>300）"}

    k = args.get("k", 8)                        # 默认值与 retrieve() 保持一致
    if isinstance(k, bool) or not isinstance(k, int):
        return {"error": "k 必须是整数"}
    k = max(1, min(k, 20))

    try:
        hits = retrieve(query, k=k)
    except Exception as e:                      # 向量服务不可用等运行时错误
        return {"error": f"{type(e).__name__}: {str(e)[:150]}"}

    return {
        "query": query,
        "count": len(hits),
        "body_total": sum(len(h.get("body") or "") for h in hits),
        "results": [{"chunk_id": h.get("chunk_id"), "source": h.get("source"),
                     "title": h.get("title"), "body": h.get("body"),
                     "score": h.get("score"),
                     **({"truncated": True} if h.get("truncated") else {})}
                    for h in hits],
    }


if _KB_DIR not in sys.path:
    sys.path.insert(0, _KB_DIR)

# 按文件存在性探测并宽松捕获异常，避免可选知识库故障拖垮 tools.py 导入。
try:
    if os.path.exists(os.path.join(_KB_DIR, "kb.sqlite")) and \
       os.path.exists(os.path.join(_KB_DIR, "vectors.npy")) and \
       os.path.exists(os.path.join(_KB_DIR, "vector_index.json")):
        import retriever                         # noqa: F401

        if not any(t["function"]["name"] == "kb_search" for t in TOOL_SPECS):
            TOOL_SPECS.append(KB_SEARCH_SPEC)
        HANDLERS["kb_search"] = _kb_search
        KB_SEARCH_LOADED = True
    else:
        KB_SEARCH_LOADED = False
except Exception:
    KB_SEARCH_LOADED = False


# 受控代码执行工具：默认关闭，需 FX_ALLOW_EXEC=1 才注册。
try:
    import codeexec

    if codeexec.enabled():
        if not any(t["function"]["name"] == "run_python" for t in TOOL_SPECS):
            TOOL_SPECS.append(codeexec.PYTHON_SPEC)
        HANDLERS["run_python"] = codeexec.run_python
        CODEEXEC_LOADED = True
    else:
        CODEEXEC_LOADED = False
except ImportError:
    CODEEXEC_LOADED = False
except Exception:
    CODEEXEC_LOADED = False


# 离线 CVE 库查询工具（NVD/CPE，支持 product_alias 别名命中）。
CVE_SPEC = {"type": "function", "function": {
    "name": "cve_lookup",
    "description": "查本地 CVE 库（NVD 2016–2025，离线，24 万+ 条）。两种用法：\n"
                   "① 传 product + version → 该产品该版本有哪些 CVE；\n"
                   "② 传 cve_id → 该 CVE 的详情与受影响版本范围。\n"
                   "**看到任何产品的版本号，都应该查一次** —— 这是发现已知漏洞最快的路径。\n"
                   "返回字段：`kev`=CISA 确认在野已被利用（最高优先）；"
                   "`has_exploit_code`/`exploit_db_ids`=有现成利用代码；"
                   "`match`=exact/range/unknown。\n"
                   "**排序：匹配确定性 → KEV/有 PoC → CVSS**，"
                   "所以靠前的未必 CVSS 分高。\n"
                   "⚠️ `match=unknown` 是**适用性没判定出来**，不是「确定受影响」——"
                   "不要当已确认漏洞，需人工核对版本。",
    "parameters": {"type": "object", "properties": {
        "product": {"type": "string",
                    "description": "产品名，如 nginx / log4j / apache / wordpress"},
        "version": {"type": "string",
                    "description": "版本号，如 1.18.0。不传则只按产品名列出最新高危"},
        "cve_id":  {"type": "string", "description": "CVE 编号，如 CVE-2021-44228"},
        "limit":   {"type": "integer", "description": "返回条数（默认 8，上限 30）"},
    }, "required": []}}}

_CVE_DIR = _KB_DIR


def _cve_lookup(args):
    """cve_lookup 处理器：入参已解析，失败返回 {"error": ...}，不抛异常。"""
    try:
        import sys as _sys
        if _CVE_DIR not in _sys.path:
            _sys.path.insert(0, _CVE_DIR)
        from cve_lookup import lookup_product, lookup_cve
    except Exception as e:
        return {"error": "CVE 库模块不可用: %s" % str(e)[:120]}

    lim = args.get("limit", 8)
    lim = 8 if isinstance(lim, bool) or not isinstance(lim, int) else max(1, min(lim, 30))

    cid = args.get("cve_id")
    if isinstance(cid, str) and cid.strip():
        try:
            r = lookup_cve(cid.strip())
        except FileNotFoundError as e:
            return {"error": str(e)[:160]}
        except Exception as e:
            return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}
        if "error" in r:
            return r
        # 透传 kev 与 exploit_db 等利用可用性字段，并保留 exploit_count 兼容。
        _edb = r.get("exploit_db") or []
        return {"id": r["id"], "cvss": r["cvss_score"], "severity": r["severity"],
                "status": r["status"], "cwe": r["cwe_ids"],
                "description": (r["description"] or "")[:600],
                "affected_products": r["affected_products"][:12],
                "kev": bool(r.get("kev")),                    # 是否列入 CISA KEV
                "kev_date": r.get("kev_date"),
                "exploit_db_ids": [str(x.get("id")) for x in _edb[:5]],
                "has_exploit_code": bool(_edb) or bool(r["exploit_count"]),
                "public_exploits": r["exploit_count"],        # 保留兼容字段
                "refs": [x["url"] for x in r["refs"][:6]]}

    prod = args.get("product")
    if not isinstance(prod, str) or not prod.strip():
        return {"error": "必须提供 product 或 cve_id"}
    ver = args.get("version") or ""
    if not isinstance(ver, str):
        return {"error": "version 必须是字符串"}
    try:
        r = lookup_product(prod.strip(), ver.strip(), limit=lim)
    except FileNotFoundError as e:
        return {"error": str(e)[:160]}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}

    return {"query": r["query"], "matched_vendors": ["%s:%s" % c for c in r["candidates"][:4]],
            "count": r["count"],
            "note": r.get("note"),
            # 透传 kev / has_exploit_code / exploit_db_ids，并保留 has_public_exploit 兼容。
            "cves": [{"id": c["id"], "cvss": c["cvss_score"], "severity": c["severity"],
                      "kev": bool(c.get("kev")),
                      "has_exploit_code": bool(c.get("has_exploit_code")),
                      "exploit_db_ids": (c.get("exploit_db_ids") or [])[:3],
                      "exploit": c["has_public_exploit"],       # 保留兼容字段
                      "match": c["match_confidence"],
                      "desc": c["description"][:180]} for c in r["cves"]]}


try:
    if os.path.exists(os.path.join(_CVE_DIR, "cve.sqlite")):
        if not any(t["function"]["name"] == "cve_lookup" for t in TOOL_SPECS):
            TOOL_SPECS.append(CVE_SPEC)
        HANDLERS["cve_lookup"] = _cve_lookup
        CVE_LOADED = True
    else:
        CVE_LOADED = False
except Exception:
    CVE_LOADED = False


def _register_tool_plugin(mod_name: str) -> bool:
    """按 SPECS / HANDLERS 契约惰性注册插件子模块，缺失或异常时降级跳过。"""
    try:
        mod = __import__(mod_name)
        existing = {t["function"]["name"] for t in TOOL_SPECS}
        for spec in mod.SPECS:
            fname = spec["function"]["name"]
            if fname not in existing:
                TOOL_SPECS.append(spec)
                existing.add(fname)
        HANDLERS.update(mod.HANDLERS)
        return True
    except Exception:
        return False


JS_ANALYSIS_LOADED = _register_tool_plugin("js_analysis")
CLIENT_SEC_LOADED = _register_tool_plugin("client_sec")
SERVER_SEC_LOADED = _register_tool_plugin("server_sec")

try:
    if os.environ.get("FX_NO_COMPUTE") == "1":
        raise ImportError("FX_NO_COMPUTE=1")
    import compute as _compute

    if not any(t["function"]["name"] == "compute" for t in TOOL_SPECS):
        TOOL_SPECS.append(_compute.SPEC)
    HANDLERS["compute"] = _compute.compute
    COMPUTE_LOADED = True
except Exception:
    COMPUTE_LOADED = False

SEC_TOOLS_LOADED = _register_tool_plugin("sec_tools")


# 刷新 TOOL_NAMES 以包含末尾注册的插件工具
TOOL_NAMES = _tool_names()


def specs(allowlist=None):
    """返回工具定义列表；传入 allowlist 时仅保留指定工具。"""
    if allowlist is None:
        return list(TOOL_SPECS)
    allowed = set(allowlist)
    out = [t for t in TOOL_SPECS if t["function"]["name"] in allowed]
    if "run_verify_script" in allowed and not any(t["function"]["name"] == "run_verify_script" for t in out):
        try:
            import codeexec as _codeexec
            ctx = getattr(_VERIFY_SCRIPT_LOCAL, "ctx", None)
            ctx_prof = (ctx.get("profile") if isinstance(ctx, dict) else None) or parsers.get_runtime_profile()
            out.append(_codeexec.get_verify_script_spec(ctx_prof))
        except Exception:                                         # noqa: BLE001
            pass
    return out
