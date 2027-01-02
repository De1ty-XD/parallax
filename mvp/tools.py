#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""工具层与安全边界：subprocess 数组传参且 shell=False；参数按 sink 白名单校验；目标一律经作用域守卫检查。"""
import copy, json, os, re, subprocess, sys, threading, urllib.parse
from contextlib import contextmanager

import guard as _guard
import parsers
import rate_breaker as _rate_breaker
import requests

SCOPE_HOSTS: set[str] = set()
SCOPE_PORTS: set[int] = set()
SCOPE_WILDCARD: bool = False
SELF_SERVICE_PORTS: set[int] = {11434, 11435}

_SESSIONS: dict[tuple[object, str, str], "requests.Session"] = {}
_SESSION_LOCK, _PROXY_LOCK = threading.RLock(), threading.RLock()
_IDENTITY_LOCAL, _VERIFY_SCRIPT_LOCAL, _TASK_POLICY_LOCAL, _EVIDENCE_LOCAL = (threading.local() for _ in range(4))
_ACTIVE_PROXY_URL: str | None = None
_STRICT_READONLY_GLOBAL: bool = False
_canonical_origin = _guard._canonical_origin

_CSRF_COOKIE_NAMES = frozenset({"xsrf-token", "x-csrf-token", "csrftoken", "csrf_token", "_csrf", "csrfmiddlewaretoken", "xsrftoken", "__csrf"})
_CSRF_HEADER_NAMES = frozenset({"x-csrf-token", "x-xsrf-token", "x-csrftoken", "csrf-token", "xsrf-token"})
_CSRF_FIELD_NAMES = frozenset({"csrfmiddlewaretoken", "_csrf", "csrf_token", "csrf", "xsrftoken", "xsrf_token", "authenticity_token", "__requestverificationtoken"})
_AUTH_HDR_KEYS = frozenset({"authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token"})
_CROSS_ORIGIN_STRIP_HDRS = _AUTH_HDR_KEYS | frozenset({"proxy-authorization", "x-csrf-token"}) | _CSRF_HEADER_NAMES
_CSRF_META_RE = re.compile(
    r"""<meta\b[^>]*\bname\s*=\s*['"](?:csrf-token|csrf_token|_csrf|xsrf-token)['"][^>]*\bcontent\s*=\s*['"]([^'"]{8,512})['"]"""
    r"""|<meta\b[^>]*\bcontent\s*=\s*['"]([^'"]{8,512})['"][^>]*\bname\s*=\s*['"](?:csrf-token|csrf_token|_csrf|xsrf-token)['"]""", re.I,
)
_CSRF_INPUT_RE = re.compile(
    r"""<input\b[^>]*\bname\s*=\s*['"]((?:csrfmiddlewaretoken|_csrf|csrf_token|csrf|xsrftoken|authenticity_token|__RequestVerificationToken))['"][^>]*\bvalue\s*=\s*['"]([^'"]{8,512})['"]"""
    r"""|<input\b[^>]*\bvalue\s*=\s*['"]([^'"]{8,512})['"][^>]*\bname\s*=\s*['"]((?:csrfmiddlewaretoken|_csrf|csrf_token|csrf|xsrftoken|authenticity_token|__RequestVerificationToken))['"]""", re.I,
)
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,60}$")
_XML_BODY_TAG_RE = re.compile(r"^<[A-Za-z_][\w:.-]*(?:\s|>|/)")


class OutOfScope(Exception):
    pass


class BadArg(Exception):
    pass


def get_scope_wildcard() -> bool:
    return SCOPE_WILDCARD


def _wildcard_match(host: str, patterns) -> bool:
    return bool(host) and _guard._wildcard_host_match(host.lower(), patterns or ())


def set_task_attack(attack) -> str | None:
    prev = getattr(_TASK_POLICY_LOCAL, "attack", None)
    _TASK_POLICY_LOCAL.attack = str(attack or "").strip().lower()
    return prev


def get_task_attack() -> str:
    return str(getattr(_TASK_POLICY_LOCAL, "attack", "") or "").strip().lower()


def set_strict_readonly(enabled: bool) -> bool:
    global _STRICT_READONLY_GLOBAL
    prev = bool(_STRICT_READONLY_GLOBAL or getattr(_TASK_POLICY_LOCAL, "strict_readonly", False))
    _STRICT_READONLY_GLOBAL = _TASK_POLICY_LOCAL.strict_readonly = bool(enabled)
    return prev


def is_strict_readonly() -> bool:
    return bool(_STRICT_READONLY_GLOBAL or getattr(_TASK_POLICY_LOCAL, "strict_readonly", False))


def auto_csrf_follow_enabled() -> bool:
    return os.environ.get("FX_AUTO_CSRF_FOLLOW", "1").strip() != "0"


def auto_auth_refresh_enabled() -> bool:
    return os.environ.get("FX_AUTH_AUTO_REFRESH", "1").strip() != "0"


def http_auto_form_ct_enabled() -> bool:
    return os.environ.get("FX_HTTP_AUTO_FORM_CT", "1").strip() != "0"


def http_redirect_ephemeral_cookies_enabled() -> bool:
    return os.environ.get("FX_HTTP_REDIRECT_EPHEMERAL_COOKIES", "1").strip() != "0"


def _auth_module_obj():
    return sys.modules.get("auth") or sys.modules.get("pipeline.auth")


def normalize_url(target: str) -> str:
    return target if "://" in target else "http://" + target


def _host_of(target: str) -> str:
    return (urllib.parse.urlparse(normalize_url(target)).hostname or "").lower()


def _port_of(target: str):
    u = urllib.parse.urlparse(normalize_url(target))
    return u.port or {"http": 80, "https": 443}.get((u.scheme or "").lower())


def check_scope(target: str) -> str:
    h = _host_of(target)
    if not h:
        raise OutOfScope(f"无法解析主机: {target}")
    p = _port_of(target)
    ok, reason = _guard.check_scope_host_port(
        h, p, scope_hosts=SCOPE_HOSTS, scope_ports=(SCOPE_PORTS if (SCOPE_PORTS and p is not None) else None),
        wildcard=SCOPE_WILDCARD, self_service_ports=SELF_SERVICE_PORTS,
    )
    if ok:
        return h
    if reason == "self_service_port_blocked":
        raise OutOfScope(f"目标 {h}:{p} 是模型自身服务端口，禁止作为作业目标（保留端口: {sorted(SELF_SERVICE_PORTS)}）")
    if SCOPE_PORTS and p is not None and p not in SCOPE_PORTS and (h in SCOPE_HOSTS or (SCOPE_WILDCARD and _wildcard_match(h, SCOPE_HOSTS))):
        raise OutOfScope(f"目标端口 {p} 不在授权范围内（SCOPE_PORTS: {sorted(SCOPE_PORTS)}）")
    raise OutOfScope(f"目标 {h} 不在授权范围内（SCOPE: {sorted(SCOPE_HOSTS)}" + ("，通配已开启" if SCOPE_WILDCARD else "") + "）")


def _iter_matching_cookies(jar, url: str):
    if not jar or not url:
        return
    try:
        parts = urllib.parse.urlsplit(normalize_url(url))
        host, path, is_secure = (parts.hostname or "").lower(), (parts.path or "/"), (parts.scheme.lower() == "https")
    except ValueError:
        return
    for cookie in jar:
        try:
            dom = (cookie.domain or "").lstrip(".").lower()
            if (not dom or not host or host == dom or host.endswith("." + dom)) and path.startswith(cookie.path or "/") and (not getattr(cookie, "secure", False) or is_secure):
                yield cookie
        except Exception:                                         # noqa: BLE001
            continue


def _csrf_value_clean(val) -> str:
    if not isinstance(val, str):
        return ""
    v = val.strip().strip("\"'")
    return "" if (not v or v == "<redacted>" or len(v) > 1024 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in v)) else v


def _csrf_from_cookie_jar(jar, url: str):
    for cookie in _iter_matching_cookies(jar, url):
        cname = str(cookie.name or "").strip()
        if cname.lower() in _CSRF_COOKIE_NAMES and (val := _csrf_value_clean(cookie.value)):
            return {"value": val, "source": "cookie", "name": cname, "field": ""}
    return None


def _extract_csrf_from_response(resp, _url: str):
    if resp is None:
        return None
    headers = getattr(resp, "headers", None)
    if headers is not None and hasattr(headers, "items"):
        for hk, hv in headers.items():
            if str(hk or "").strip().lower() in _CSRF_HEADER_NAMES and (val := _csrf_value_clean(hv)):
                return {"value": val, "source": "header", "name": str(hk), "field": ""}
    try:
        ctype = str((headers or {}).get("content-type") or "").lower()
        raw_cl = headers.get("content-length") if headers is not None else None
        if ("html" not in ctype and "text" not in ctype) or (raw_cl is not None and int(raw_cl) > 262144):
            return None
    except Exception:                                             # noqa: BLE001
        pass
    try:
        text = (getattr(resp, "text", "") or "")[:262144]
    except Exception:                                             # noqa: BLE001
        return None
    if not text:
        return None
    if (m := _CSRF_META_RE.search(text)) and (val := _csrf_value_clean(next((g for g in m.groups() if g), ""))):
        return {"value": val, "source": "meta", "name": "csrf-token", "field": ""}
    if (m := _CSRF_INPUT_RE.search(text)):
        fld, raw_v = (m.group(1), m.group(2)) if (m.group(1) and m.group(2)) else (m.group(4), m.group(3))
        if (val := _csrf_value_clean(raw_v)):
            return {"value": val, "source": "form", "name": fld, "field": fld}
    return None


def _csrf_for_write(material, client, url: str):
    req_origin = _canonical_origin(normalize_url(url))
    mat_origin = _canonical_origin(material.get("origin") or "") if isinstance(material, dict) and material.get("origin") else ""
    if mat_origin and req_origin and mat_origin != req_origin:
        return None
    if (cookie_tok := _csrf_from_cookie_jar(getattr(client, "cookies", None), url)):
        return cookie_tok
    cached = material.get("csrf_token") if isinstance(material, dict) else None
    if isinstance(cached, dict) and cached.get("value"):
        c_orig = _canonical_origin(str(cached.get("origin") or "")) if cached.get("origin") else ""
        if req_origin and ((c_orig and c_orig == req_origin) or (not c_orig and mat_origin == req_origin)) and (val := _csrf_value_clean(cached.get("value"))):
            return {"value": val, "source": str(cached.get("source") or "material"), "name": str(cached.get("name") or "csrf"), "field": str(cached.get("field") or "")}
    return None


def _apply_auto_csrf(material, client, url: str, method: str, headers: dict, kwargs: dict):
    if not auto_csrf_follow_enabled() or str(method or "").upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return headers, kwargs
    if get_task_attack() == "csrf" or not isinstance(material, dict) or material.get("auto_csrf_follow") is False:
        return headers, kwargs
    req_origin, mat_origin = _canonical_origin(normalize_url(url)), (_canonical_origin(material.get("origin") or "") if material.get("origin") else "")
    if (mat_origin and req_origin and mat_origin != req_origin) or not (tok := _csrf_for_write(material, client, url)):
        return headers, kwargs
    token_val, hdr_keys = tok["value"], (_CSRF_HEADER_NAMES | {"x-csrftoken"})
    if not ({str(k).lower() for k in (headers or {})} & hdr_keys) and not ({str(k).lower() for k in (getattr(client, "headers", None) or {})} & hdr_keys):
        headers = {**(headers or {}), "X-CSRF-Token": token_val}
        if "xsrf" in str(tok.get("name") or "").lower() or "xsrf" in str(tok.get("field") or "").lower():
            headers.setdefault("X-XSRF-TOKEN", token_val)
    if kwargs.get("json") is not None:
        return headers, kwargs
    ct = next((str(v).lower() for k, v in {**(getattr(client, "headers", None) or {}), **(headers or {})}.items() if str(k).lower() == "content-type"), "")
    data = kwargs.get("data")
    is_urlenc = isinstance(data, str) and "=" in data and all(x not in ct for x in ("multipart/form-data", "json", "xml")) and not data.lstrip().startswith(("--", "{", "[", "<"))
    if not ("x-www-form-urlencoded" in ct or ("multipart/form-data" in ct and not isinstance(data, (str, bytes, bytearray))) or isinstance(data, (dict, list, tuple)) or is_urlenc):
        return headers, kwargs
    raw_field = str(tok.get("field") or "").strip()
    field = raw_field if raw_field.lower() in _CSRF_FIELD_NAMES else "csrfmiddlewaretoken"
    kwargs = dict(kwargs)
    if isinstance(data, dict) and not any(str(k).lower() in _CSRF_FIELD_NAMES for k in data):
        kwargs["data"] = {**data, field: token_val}
    elif isinstance(data, (list, tuple)) and not any(isinstance(it, (list, tuple)) and len(it) == 2 and str(it[0]).lower() in _CSRF_FIELD_NAMES for it in data):
        kwargs["data"] = [*data, (field, token_val)]
    elif is_urlenc and data.strip():
        pairs = urllib.parse.parse_qsl(data, keep_blank_values=True)
        if not any(str(k).lower() in _CSRF_FIELD_NAMES for k, _ in pairs):
            kwargs["data"] = urllib.parse.urlencode([*pairs, (field, token_val)], doseq=True)
    elif data is None and ("x-www-form-urlencoded" in ct or ("multipart/form-data" in ct and "boundary=" not in ct)):
        kwargs["data"] = {field: token_val}
    return headers, kwargs


def _refresh_material_from_session(material: dict, fresh_session: dict, origin: str) -> bool:
    auth_mod = _auth_module_obj()
    if not isinstance(material, dict) or not isinstance(fresh_session, dict) or not auth_mod:
        return False
    try:
        new_headers, new_cookies = auth_mod.materialise(fresh_session)
    except Exception:                                             # noqa: BLE001
        return False
    material.update(headers=dict(new_headers or {}), cookies=list(new_cookies or []), origin=origin or material.get("origin"), verified=True)
    if isinstance(fresh_session.get("bearer"), str):
        material["bearer"] = fresh_session["bearer"]
    if isinstance(fresh_session.get("login"), dict):
        material["login"] = copy.deepcopy(fresh_session["login"])
    return True


def _caller_overrides_identity_auth(caller_hdrs, caller_kwargs, material) -> bool:
    if isinstance(caller_kwargs, dict) and (caller_kwargs.get("cookies") or caller_kwargs.get("auth")):
        return True
    if not isinstance(caller_hdrs, dict) or not caller_hdrs:
        return False
    mat_auth = next(
        (str(hv).strip() for hk, hv in (material.get("headers") or {}).items() if isinstance(hk, str) and hk.strip().lower() == "authorization" and hv is not None),
        None,
    ) if isinstance(material, dict) and isinstance(material.get("headers"), dict) else None
    for k, v in caller_hdrs.items():
        if isinstance(k, str) and v is not None and (vs := str(v).strip()):
            kl = k.strip().lower()
            if kl in ("cookie", "proxy-authorization") or (kl == "authorization" and (not mat_auth or vs != mat_auth)):
                return True
    return False


def _maybe_observe_auth_response(_context, identity, material, url: str, response, *, anonymous, pinned, isolated, request_payload=None, is_credential_probe: bool = False):
    if not auto_auth_refresh_enabled() or is_credential_probe or anonymous or pinned or isolated or identity in (None, "", "anonymous") or not isinstance(material, dict):
        return None
    login_cfg = material.get("login") if isinstance(material.get("login"), dict) else {}
    if (not login_cfg.get("url") and not (material.get("rundir") and material.get("verified") is not False)) or material.get("verified") is False or material.get("auto_refresh") is False:
        return None
    auth_mod = _auth_module_obj()
    if not auth_mod or not hasattr(auth_mod, "observe_identity_response"):
        return None
    norm_req_url = normalize_url(url)
    origin, mat_origin = _canonical_origin(norm_req_url), (_canonical_origin(material.get("origin") or "") if material.get("origin") else "")
    if not origin or (mat_origin and mat_origin != origin):
        return None
    try:
        res = auth_mod.observe_identity_response(
            origin, identity, getattr(response, "status_code", None), material=material,
            rundir=material.get("rundir"), request_url=norm_req_url, request_payload=request_payload,
        )
    except Exception:                                             # noqa: BLE001
        return None
    if not isinstance(res, dict) or not res.get("refreshed") or not isinstance(res.get("session"), dict):
        return None
    if not _refresh_material_from_session(material, res["session"], origin):
        return None
    material.pop("csrf_token", None)
    return res


def set_active_proxy(proxy_url: str | None) -> None:
    global _ACTIVE_PROXY_URL
    with _PROXY_LOCK:
        _ACTIVE_PROXY_URL = str(proxy_url).strip() if isinstance(proxy_url, str) and proxy_url.strip() else None


def get_active_proxy() -> str | None:
    with _PROXY_LOCK:
        return _ACTIVE_PROXY_URL


def _apply_active_proxy(client: "requests.Session") -> None:
    if (px := get_active_proxy()):
        client.proxies = {"http": px, "https": px}
        setattr(client, "_parallax_proxy_injected", True)
    elif getattr(client, "_parallax_proxy_injected", False):
        client.proxies = {}
        setattr(client, "_parallax_proxy_injected", False)


def set_verify_script_context(
    *, authorized: bool, oob_endpoint=None, target_origin: str = "", rundir=None, profile: str = "blackbox",
    flag_regex=None, audit_log_path=None, task_method: str | None = None, write_gate_error: str | None = None,
    allow_state_probe: bool | None = None, focus_extraction: bool = False, max_requests: int | None = None,
):
    _VERIFY_SCRIPT_LOCAL.ctx = {
        "authorized": bool(authorized),
        "oob_endpoint": tuple(oob_endpoint) if isinstance(oob_endpoint, (tuple, list)) and len(oob_endpoint) == 2 else None,
        "target_origin": str(target_origin or ""), "rundir": str(rundir) if rundir else None,
        "profile": parsers.normalize_profile(profile), "flag_regex": str(flag_regex) if flag_regex else None,
        "audit_log_path": str(audit_log_path) if audit_log_path else None,
        "task_method": str(task_method).strip().upper() if task_method else None,
        "write_gate_error": str(write_gate_error).strip() if write_gate_error else None,
        "allow_state_probe": None if allow_state_probe is None else bool(allow_state_probe),
        "focus_extraction": bool(focus_extraction),
        "max_requests": int(max_requests) if isinstance(max_requests, int) and not isinstance(max_requests, bool) else None,
    }


def clear_verify_script_context():
    _VERIFY_SCRIPT_LOCAL.revoked_gen = int(getattr(_VERIFY_SCRIPT_LOCAL, "revoked_gen", 0)) + 1
    if hasattr(_VERIFY_SCRIPT_LOCAL, "ctx"):
        delattr(_VERIFY_SCRIPT_LOCAL, "ctx")


@contextmanager
def verify_script_context(**kwargs):
    prev = getattr(_VERIFY_SCRIPT_LOCAL, "ctx", None)
    set_verify_script_context(**kwargs)
    entry_gen = int(getattr(_VERIFY_SCRIPT_LOCAL, "revoked_gen", 0))
    try:
        yield
    finally:
        if int(getattr(_VERIFY_SCRIPT_LOCAL, "revoked_gen", 0)) != entry_gen or prev is None:
            if hasattr(_VERIFY_SCRIPT_LOCAL, "ctx"):
                delattr(_VERIFY_SCRIPT_LOCAL, "ctx")
        else:
            _VERIFY_SCRIPT_LOCAL.ctx = dict(prev)


class _IdentityState:
    def __init__(self):
        self.owner = object()
        self.active_identity = self.last_used = "anonymous"
        self.material = {}
        self.omit_attachment_body = False


def _identity_state():
    if not hasattr(_IDENTITY_LOCAL, "state"):
        _IDENTITY_LOCAL.state = _IdentityState()
    return _IDENTITY_LOCAL.state


def set_omit_attachment_body(enabled: bool) -> bool:
    context = _identity_state()
    prev = bool(getattr(context, "omit_attachment_body", False))
    context.omit_attachment_body = bool(enabled)
    return prev


def __getattr__(name):
    fields = {"_ACTIVE_IDENTITY": "active_identity", "_LAST_IDENTITY_USED": "last_used", "_IDENTITY_MATERIAL": "material"}
    if name in fields:
        return getattr(_identity_state(), fields[name])
    raise AttributeError("module %r has no attribute %r" % (__name__, name))


def identity_snapshot():
    context = _identity_state()
    return context.active_identity, context.last_used


def _session_for(url: str, identity_id="anonymous"):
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
            s.headers.update({"User-Agent": "PARALLAX/1.1 (+authorized-security-test)"})
            material = context.material.get(identity_id) or {}
            if material and "origin" not in material:
                material["origin"] = origin
            if (_canonical_origin(material.get("origin") or "") if material.get("origin") else origin) == origin:
                s.headers.update(material.get("headers") or {})
                for cookie in material.get("cookies") or []:
                    s.cookies.set_cookie(requests.cookies.create_cookie(**cookie))
            _SESSIONS[key] = s
        _apply_active_proxy(s)
        return s


def set_identity(identity_id, *, sessions=None):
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
    context.active_identity = context.last_used = identity_id


def clear_identity():
    reset_sessions()
    clear_verify_script_context()


def reset_sessions():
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


def _auth_fingerprint(headers, client, url):
    out = {"has_authorization": False, "scheme": None, "has_cookie": False, "cookie_count": 0}
    try:
        look = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        for k, v in (getattr(client, "headers", None) or {}).items():
            look.setdefault(str(k).lower(), str(v))
        if (raw := look.get("authorization")):
            out["has_authorization"] = True
            head = (raw.split(None, 1) or [""])[0].lower()
            out["scheme"] = "Bearer" if head == "bearer" else ("Basic" if head == "basic" else ("other" if head else None))
        explicit = look.get("cookie")
        sent = (len([x for x in explicit.split(";") if "=" in x]) if explicit else 0) + sum(1 for _ in _iter_matching_cookies(getattr(client, "cookies", None), url))
        out.update(cookie_count=int(sent), has_cookie=sent > 0)
    except Exception:                                             # noqa: BLE001
        pass
    return out


def _resolve_anonymous_flag(context, material, req_anon, hdrs) -> tuple[bool, bool]:
    has_auth_hdr = any(str(k).lower() in ("authorization", "cookie") for k in (hdrs or {}))
    stateless = bool(material.get("stateless_task_session") and not material.get("pin_session") and (not req_anon or has_auth_hdr))
    anon = False if stateless else bool(req_anon or material.get("anonymous") or (context.material.get(context.active_identity) or {}).get("anonymous"))
    return anon, stateless


def _send_with_guard(client, method, norm_u, headers, kwargs, surv_guard, *, record_clean=False):
    if surv_guard is None:
        return client.request(method, norm_u, headers=headers, allow_redirects=False, **kwargs), None
    with surv_guard.acquire_slot(norm_u):
        resp = client.request(method, norm_u, headers=headers, allow_redirects=False, **kwargs)
    sample = (getattr(resp, "text", "") or "")[:8192]
    act = surv_guard.record_response(norm_u, resp.status_code, resp.headers, sample)
    if record_clean and method.upper() == "GET" and resp.status_code == 200 and act is None:
        surv_guard.register_clean_baseline(norm_u, resp.status_code, resp.headers, sample)
    return resp, act


def _follow_redirect_chain(method, url, headers, data, *, send_hop, use_ephemeral=False, auto_ct=False, max_hops=5):
    cur, hist, cur_method, cur_data, cur_headers = url, [], method, data, dict(headers or {})
    ephemeral_jar, r = requests.cookies.RequestsCookieJar(), None
    for _ in range(max_hops):
        hop_override = None
        if use_ephemeral and len(ephemeral_jar) > 0:
            if (pairs := [f"{c.name}={c.value or ''}" for c in _iter_matching_cookies(ephemeral_jar, cur) if c.name][:12]):
                hop_override = {"Cookie": "; ".join(pairs)}
        r = send_hop(cur_method, cur, cur_headers, cur_data, hop_override)
        loc = r.headers.get("Location") or r.headers.get("location")
        if r.status_code not in (301, 302, 303, 307, 308) or not loc:
            return r, hist, False
        nxt = urllib.parse.urljoin(cur, loc)
        check_scope(nxt)
        hist.append((r.status_code, cur, cur_method))
        same_orig = _canonical_origin(nxt) == _canonical_origin(cur)
        if use_ephemeral:
            if same_orig and getattr(r, "cookies", None):
                ephemeral_jar.update(r.cookies)
            elif not same_orig:
                ephemeral_jar.clear()
        if r.status_code == 303 or (r.status_code in (301, 302) and cur_method == "POST"):
            cur_method, cur_data = "GET", None
        elif r.status_code in (301, 302):
            cur_data = None
        if auto_ct and cur_data is None:
            cur_headers = {k: v for k, v in cur_headers.items() if k.lower() != "content-type"}
            auto_ct = False
        if not same_orig:
            cur_headers = {k: v for k, v in cur_headers.items() if k.lower() not in _CROSS_ORIGIN_STRIP_HDRS}
        cur = nxt
    return r, hist, True


def _request_for(method, url, *, identity=None, anonymous=False, isolated=False, headers_override=None, **kwargs):
    context = _identity_state()
    identity = identity or context.active_identity
    if (context.material.get(context.active_identity) or {}).get("pin_session") and identity != context.active_identity:
        raise BadArg("pin_session 禁止切换账号")
    material = context.material.get(identity) or {}
    pinned = material.get("pin_session", False)
    caller_hdrs = kwargs.get("headers") if isinstance(kwargs.get("headers"), dict) else {}
    explicit_auth_override = _caller_overrides_identity_auth(caller_hdrs, kwargs, material)
    anonymous, stateless_sess = _resolve_anonymous_flag(context, material, anonymous, caller_hdrs)
    context.last_used = "anonymous" if (anonymous or stateless_sess) else identity
    headers, follow = dict(kwargs.pop("headers", None) or {}), kwargs.pop("allow_redirects", False)
    kwargs.setdefault("timeout", 20)
    kwargs.setdefault("verify", False)
    if anonymous or pinned:
        headers = {k: v for k, v in headers.items() if k.lower() not in ("authorization", "cookie", "proxy-authorization")}
        kwargs.pop("cookies", None)
        kwargs.pop("auth", None)
        if headers_override:
            headers.update(headers_override)
        parts = urllib.parse.urlsplit(normalize_url(url))
        url = urllib.parse.urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1]))
    isolated_client = requests.Session() if isolated else None

    def _single_hop(h_method, h_url, h_headers, h_data, _ov):
        check_scope(h_url)
        norm_u = normalize_url(h_url)
        login = material.get("login") or {}
        if pinned and urllib.parse.urlsplit(norm_u)[:3] == urllib.parse.urlsplit(login.get("url") or "")[:3] and h_method.upper() == login.get("method", "POST").upper():
            raise BadArg("pin_session 禁止重新登录")
        fresh = requests.Session() if (anonymous or pinned) else isolated_client
        client = fresh or _session_for(h_url, identity)
        if anonymous or pinned:
            fresh.trust_env = False
        _apply_active_proxy(client)
        req_origin, mat_origin = _canonical_origin(norm_u), (_canonical_origin(material.get("origin") or "") if material.get("origin") else "")
        if pinned and req_origin and mat_origin == req_origin:
            client.headers.update(material.get("headers") or {})
            for cookie in material.get("cookies") or []:
                client.cookies.set_cookie(requests.cookies.create_cookie(**cookie))
        hop_kw = dict(kwargs)
        if h_data is not None or "data" in hop_kw:
            hop_kw["data"] = h_data
        is_clean_anon = bool(
            (anonymous or identity in (None, "", "anonymous")) and not pinned
            and not any(str(hk).lower() in _AUTH_HDR_KEYS for hk in (h_headers or {}))
            and not any(str(hk).lower() in _AUTH_HDR_KEYS for hk in (client.headers or {}))
            and len(client.cookies) == 0 and not hop_kw.get("cookies") and not hop_kw.get("auth")
        )
        pre_hdrs, pre_kw = dict(h_headers or {}), dict(hop_kw)
        old_mat_auth = next((hv for hk, hv in (material.get("headers") or {}).items() if str(hk).lower() == "authorization"), None) if isinstance(material, dict) and isinstance(material.get("headers"), dict) else None
        eff_hdrs = dict(h_headers or {})
        if not anonymous and not pinned and not isolated and identity not in (None, "", "anonymous"):
            eff_hdrs, hop_kw = _apply_auto_csrf(material, client, norm_u, h_method, eff_hdrs, hop_kw)
        surv_guard = _rate_breaker.current_run_guard()
        try:
            response, act = _send_with_guard(client, h_method, norm_u, eff_hdrs, hop_kw, surv_guard, record_clean=is_clean_anon)
            if act == "rate_limit" and h_method.upper() in ("GET", "HEAD", "OPTIONS") and surv_guard and not surv_guard.is_exhausted(norm_u):
                _apply_active_proxy(client)
                response, _ = _send_with_guard(client, h_method, norm_u, eff_hdrs, hop_kw, surv_guard, record_clean=is_clean_anon)
        except Exception as exc:
            if surv_guard is not None:
                surv_guard.record_error(norm_u, exc)
            raise
        finally:
            if fresh and fresh is not isolated_client:
                fresh.close()

        req_payload = pre_kw.get("json") if pre_kw.get("json") is not None else pre_kw.get("data")
        refresh_res = _maybe_observe_auth_response(
            context, identity, material, h_url, response, anonymous=anonymous, pinned=pinned,
            isolated=isolated, request_payload=req_payload, is_credential_probe=explicit_auth_override,
        )
        if refresh_res and refresh_res.get("refreshed"):
            with _SESSION_LOCK:
                if (old_sess := _SESSIONS.pop((context.owner, req_origin, identity), None)) is not None:
                    try:
                        old_sess.close()
                    except Exception:                             # noqa: BLE001
                        pass
            client = _session_for(h_url, identity)
            _apply_active_proxy(client)
            retry_hdrs = {k: v for k, v in pre_hdrs.items() if not (str(k).lower() == "authorization" and old_mat_auth and v == old_mat_auth)}
            retry_hdrs, retry_kw = _apply_auto_csrf(material, client, norm_u, h_method, retry_hdrs, dict(pre_kw))
            try:
                response, _ = _send_with_guard(client, h_method, norm_u, retry_hdrs, retry_kw, surv_guard)
                response.auto_refresh_applied = True
                response.auth_refresh_single_flight = bool(refresh_res.get("single_flight"))
                response.refreshed_identity = identity
                eff_hdrs = retry_hdrs
            except Exception as retry_exc:                        # noqa: BLE001
                if surv_guard is not None:
                    surv_guard.record_error(norm_u, retry_exc)

        if not anonymous and not pinned and not isolated and identity not in (None, "", "anonymous") and isinstance(material, dict) and 200 <= int(getattr(response, "status_code", 0) or 0) < 300:
            if not (mat_origin or req_origin) or (mat_origin or req_origin) == req_origin:
                if (csrf_tok := _extract_csrf_from_response(response, h_url)):
                    material["csrf_token"] = {"origin": req_origin, "value": csrf_tok.get("value"), "source": csrf_tok.get("source"), "name": csrf_tok.get("name"), "field": csrf_tok.get("field") or ""}
        eff_mat_origin = mat_origin or req_origin
        context.last_used = "anonymous" if (anonymous or not req_origin or eff_mat_origin != req_origin) else identity
        response.identity_used = context.last_used
        try:
            response.auth_presented = _auth_fingerprint(eff_hdrs, client, h_url)
        except Exception:                                         # noqa: BLE001
            response.auth_presented = None
        if (auth_mod := _auth_module_obj()):
            auth_mod._remember({"cookies": [{"name": c.name, "value": c.value, "domain": c.domain} for c in client.cookies]})
        return response

    init_data = kwargs.pop("data", None)
    if not follow:
        return _single_hop(method, url, headers, init_data, None)
    resp, _hist, exceeded = _follow_redirect_chain(method, url, headers, init_data, send_hop=_single_hop, max_hops=5)
    if exceeded:
        raise requests.TooManyRedirects("redirect limit exceeded")
    return resp


def set_scope(hosts, ports=None, *, wildcard=False):
    global SCOPE_HOSTS, SCOPE_PORTS
    clean = set()
    for h in hosts:
        if not h or not str(h).strip():
            continue
        t = str(h).strip().lower()
        t = ((urllib.parse.urlparse(t).hostname or "") if "://" in t else t).split("/")[0]
        t = t.split("]")[0].lstrip("[") if t.startswith("[") else (t.split(":")[0] if t.count(":") == 1 else t)
        if t:
            clean.add(t)
    SCOPE_HOSTS, SCOPE_PORTS = clean, {int(p) for p in (ports or [])}
    globals()["SCOPE_WILDCARD"] = bool(wildcard)
    reset_sessions()


def _common(v, name, maxlen):
    if not isinstance(v, str) or len(v) > maxlen:
        raise BadArg(f"{name} 必须是字符串" if not isinstance(v, str) else f"{name} 超长（>{maxlen}）")
    return v


def _argv(v, name, maxlen=300):
    v = _common(v, name, maxlen)
    if v.startswith("-") or "\x00" in v:
        raise BadArg(f"{name} 不得以 - 开头（防 flag 注入）" if v.startswith("-") else f"{name} 含空字节")
    return v


def _http_target(v, name, maxlen=500):
    v = _common(v, name, maxlen)
    if any(c in v for c in "\x00\r\n"):
        raise BadArg(f"{name} 含控制字符")
    return v


def _http_body(v, name, maxlen=8000):
    v = _common(v, name, maxlen)
    if "\x00" in v:
        raise BadArg(f"{name} 含空字节")
    return v


def _http_header_value(v, name, maxlen=1000):
    v = _common(v, name, maxlen)
    if "\r" in v or "\n" in v or "\x00" in v:
        raise BadArg(f"{name} 含空字节" if "\x00" in v else f"{name} 不得含换行（防 CRLF 头注入）")
    return v


def _http_header_name(v, name="header名"):
    v = _common(str(v), name, 60)
    if not _HEADER_NAME_RE.match(v):
        raise BadArg(f"{name} 含非法字符")
    return v


def _infer_body_content_type(body_str) -> str:
    if not isinstance(body_str, str) or not (s := body_str.strip()):
        return ""
    if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
        try:
            json.loads(s)
            return "application/json"
        except (TypeError, ValueError):
            pass
    if s.startswith(("<?xml", "<!DOCTYPE")) or (s.startswith("<") and s.endswith(">") and _XML_BODY_TAG_RE.match(s)):
        return "application/xml"
    return "application/x-www-form-urlencoded"


def _encode_http_multipart(files_arg, data_arg=None):
    if not isinstance(files_arg, dict) or not files_arg or len(files_arg) > 4:
        raise BadArg("files 最多包含 4 个文件字段" if isinstance(files_arg, dict) and files_arg else "files 必须是非空字典，格式 {字段名: {filename, content, content_type}}")
    clean_disp = lambda val: str("" if val is None else val).replace("\r", "").replace("\n", "").replace('"', '\\"')
    clean_hdr = lambda val: re.split(r"[\r\n]", str("" if val is None else val), maxsplit=1)[0].strip()
    boundary, chunks, total_bytes = "parallax-" + os.urandom(12).hex(), [], 0
    data_pairs = list(data_arg.items())[:12] if isinstance(data_arg, dict) else ([(it[0], it[1]) for it in data_arg if isinstance(it, (list, tuple)) and len(it) == 2][:12] if isinstance(data_arg, (list, tuple)) else [])
    for dk, dv in data_pairs:
        if (dname := clean_disp(dk)):
            dval = ("" if dv is None else str(dv)).encode("utf-8")
            total_bytes += len(dval)
            if total_bytes > 16000:
                raise BadArg("multipart 总内容超过 16000 字节上限")
            chunks.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{dname}"\r\n\r\n'.encode("utf-8") + dval + b"\r\n")
    for raw_k, spec in files_arg.items():
        fname_field = clean_disp(raw_k)
        if not fname_field or len(fname_field) > 64:
            raise BadArg(f"非法 files 字段名: {raw_k!r}")
        filename, ctype = f"{fname_field}.txt", ""
        if isinstance(spec, dict):
            if "content" not in spec or not isinstance(spec.get("content"), (str, bytes, bytearray)):
                raise BadArg(f"files[{fname_field!r}] 缺少 content 字段" if "content" not in spec else f"files[{fname_field!r}].content 必须是字符串或字节")
            raw_content = spec["content"]
            if spec.get("filename") is not None:
                filename = str(spec["filename"])
            if spec.get("content_type") is not None:
                ctype = clean_hdr(spec["content_type"])
        elif isinstance(spec, (list, tuple)) and len(spec) in (2, 3):
            filename, raw_content = str(spec[0]), spec[1]
            if not isinstance(raw_content, (str, bytes, bytearray)):
                raise BadArg(f"files[{fname_field!r}] 内容必须是字符串或字节")
            if len(spec) == 3 and spec[2] is not None:
                ctype = clean_hdr(spec[2])
        elif isinstance(spec, (str, bytes, bytearray)):
            raw_content = spec
        else:
            raise BadArg(f"files[{fname_field!r}] 格式无效，需为 {{filename, content, content_type}}")
        cbytes = bytes(raw_content) if isinstance(raw_content, (bytes, bytearray)) else str(raw_content).encode("utf-8")
        total_bytes += len(cbytes)
        if total_bytes > 16000:
            raise BadArg("multipart 文件总内容超过 16000 字节上限")
        hdr_lines = [f"--{boundary}", f'Content-Disposition: form-data; name="{fname_field}"; filename="{clean_disp(filename)}"', *([f"Content-Type: {ctype}"] if ctype else [])]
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
    url = normalize_url(url)
    if is_strict_readonly() and method not in ("GET", "HEAD", "OPTIONS"):
        raise OutOfScope(f"strict_readonly_blocked: {method} {url}")
    if os.environ.get("FX_GUARD_DESTRUCTIVE_URL", "1").strip() != "0":
        cur_atk = get_task_attack()
        if _guard.is_logout_url(url) and cur_atk != "stale_session":
            raise OutOfScope(f"logout_url_blocked: {url}")
        if os.environ.get("FX_L1_ALLOW_DESTRUCTIVE_GET", "0").strip() != "1" and cur_atk != "state_change" and _guard.is_destructive_action_url(url, method=method):
            raise OutOfScope(f"destructive_action_blocked: {method} {url}")
    identity, headers = (args.get("identity") or context.active_identity), (args.get("headers") or {})
    if not isinstance(headers, dict) or len(headers) > 12:
        raise BadArg("headers 必须是最多 12 项的字典")
    safe_headers = {_http_header_name(k): _http_header_value(str(v), "header值", 1000) for k, v in headers.items()}
    mat_cur = context.material.get(identity) or context.material.get(context.active_identity) or {}
    anonymous, stateless_sess = _resolve_anonymous_flag(context, mat_cur, args.get("anonymous"), safe_headers)
    identity_used = "anonymous" if (anonymous or stateless_sess) else identity

    data, files_arg = args.get("data"), args.get("files")
    if files_arg is not None:
        if method not in ("POST", "PUT", "PATCH"):
            raise BadArg(f"files 仅支持 POST/PUT/PATCH 写请求，当前 method={method}")
        mp_data_arg = data if isinstance(data, dict) else None
        if data is not None and not isinstance(data, dict) and (s_data := _http_body(data, "data", 8000).strip()):
            if s_data.startswith("{") and s_data.endswith("}"):
                try:
                    parsed_d = json.loads(s_data)
                except (TypeError, ValueError):
                    parsed_d = None
                if not isinstance(parsed_d, dict):
                    raise BadArg("与 files 同传的 data 必须是表单键值对(k=v&...)或 JSON 对象")
                mp_data_arg = parsed_d
            elif "=" in s_data:
                mp_data_arg = urllib.parse.parse_qsl(s_data, keep_blank_values=True)
            else:
                raise BadArg("与 files 同传的 data 必须是表单键值对(k=v&...)或 JSON 对象")
        mp_bytes, mp_ct = _encode_http_multipart(files_arg, data_arg=mp_data_arg)
    else:
        mp_bytes, mp_ct = None, ""
        if data is not None:
            data = _http_body(data, "data", 8000)

    cur_data, cur_headers, auto_ct = (mp_bytes if mp_bytes is not None else data), dict(safe_headers), False
    if mp_bytes is not None:
        cur_headers = {**{k: v for k, v in cur_headers.items() if k.lower() != "content-type"}, "Content-Type": mp_ct}
        auto_ct = True
    elif http_auto_form_ct_enabled() and isinstance(cur_data, str) and cur_data.strip() and not any(k.lower() == "content-type" for k in cur_headers):
        if (inferred_ct := _infer_body_content_type(cur_data)):
            cur_headers["Content-Type"], auto_ct = inferred_ct, True
    use_ephem = bool(anonymous and not (context.material.get(identity) or {}).get("pin_session") and http_redirect_ephemeral_cookies_enabled())

    def _hop(m, u, h, d, ov):
        nonlocal identity_used
        resp = _request_for(m, u, headers=h, data=d, identity=identity, anonymous=anonymous, headers_override=ov, timeout=20, allow_redirects=False, verify=False)
        identity_used = resp.identity_used
        return resp

    try:
        r, hist, exceeded = _follow_redirect_chain(method, url, cur_headers, cur_data, send_hop=_hop, use_ephemeral=use_ephem, auto_ct=auto_ct, max_hops=5)
        if exceeded:
            return {"error": "重定向超过 5 跳，已停止", "identity_used": identity_used, "redirect_chain": hist[-5:]}
    except requests.RequestException as e:
        return {"error": f"{type(e).__name__}: {str(e)[:120]}", "identity_used": identity_used}

    out = parsers.parse_http_response(r, omit_attachment_body=bool(getattr(_identity_state(), "omit_attachment_body", False)))
    if r is not None and r.headers:
        out["__evidence_headers__"] = {str(k).lower(): str(v)[:256] for k, v in list(r.headers.items())[:24]}
    out["identity_used"] = identity_used
    if hist:
        out.update(redirect_chain=[f"{c} {u}" + ("" if m == method else f" [改用 {m}]") for c, u, m in hist], hop_count=len(hist))
    if (auth_mod := _auth_module_obj()):
        try:
            out = auth_mod.redact(out, remember=False)
        except TypeError:
            out = auth_mod.redact(out)
    return out


def _run_cli(argv, timeout):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired:
        return "", f"TIMEOUT after {timeout}s", -1
    except FileNotFoundError:
        return "", f"命令不存在: {argv[0]}", -2


def _run_httpx(args):
    targets = args.get("targets") or []
    if not isinstance(targets, list) or not targets or len(targets) > 50:
        raise BadArg("targets 最多 50 个" if isinstance(targets, list) and len(targets) > 50 else "targets 必须是非空列表")
    clean = []
    for t in targets:
        ts = _argv(str(t), "target", 300)
        check_scope(ts)
        clean.append(ts)
    argv = ["httpx", "-json", "-silent", "-no-color", "-timeout", "8", "-title", "-tech-detect", "-status-code", *(x for t in clean for x in ("-u", t))]
    return parsers.parse_httpx(subprocess.run(argv, capture_output=True, text=True, timeout=180).stdout)


def _run_subfinder(args):
    domain = _argv(args.get("domain", ""), "domain", 200)
    if not re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", domain):
        raise BadArg("domain 格式不合法")
    check_scope(domain)
    out, err, rc = _run_cli(["subfinder", "-d", domain, "-silent", "-timeout", "30"], 180)
    return {"error": (err or "")[:200]} if (rc != 0 and not out) else parsers.parse_subfinder(out)


TOOL_SPECS = [
    {"type": "function", "function": {
        "name": "http_request",
        "description": "向授权目标发送一次 HTTP 请求，返回状态码、头部摘要和正文前 700 字符。这是最常用的工具：探测、验证、取页面、试参数都用它。",
        "parameters": {"type": "object", "properties": {
            "method": {"type": "string", "enum": ["GET", "POST", "HEAD", "PUT", "OPTIONS", "PATCH", "DELETE"]},
            "url": {"type": "string", "description": "完整 URL"},
            "headers": {"type": "object", "description": "可选请求头"},
            "data": {"type": "string", "description": "可选请求体（表单或 JSON 字符串）"},
            "files": {"type": "object", "description": "可选 multipart 文件上传字段（POST/PUT/PATCH），格式 {\"字段名\": {\"filename\": \"a.xml\", \"content\": \"...\", \"content_type\": \"application/xml\"}}（自动生成规范 boundary，勿手拼 multipart）"},
            "identity": {"type": "string", "description": "可选账号 identity_id"},
            "anonymous": {"type": "boolean", "description": "使用全新匿名会话"},
        }, "required": ["method", "url"]}}},
    {"type": "function", "function": {"name": "run_httpx", "description": "批量探测存活 HTTP 服务与技术栈。输入一组主机/URL，返回状态码、标题、技术栈。", "parameters": {"type": "object", "properties": {"targets": {"type": "array", "items": {"type": "string"}, "description": "主机或 URL 列表（最多 50 个）"}}, "required": ["targets"]}}},
    {"type": "function", "function": {"name": "run_subfinder", "description": "被动子域枚举。输入根域名，返回发现的子域名列表。", "parameters": {"type": "object", "properties": {"domain": {"type": "string", "description": "根域名，如 example.com"}}, "required": ["domain"]}}},
]
HANDLERS = {"http_request": _http_request, "run_httpx": _run_httpx, "run_subfinder": _run_subfinder}


def _evidence_slot() -> dict:
    slot = getattr(_EVIDENCE_LOCAL, "last", None)
    if slot is None:
        slot = {}
        _EVIDENCE_LOCAL.last = slot
    return slot


def take_last_evidence() -> dict:
    slot = _evidence_slot()
    d = dict(slot)
    slot.clear()
    return d


def _execute_verify_script(args):
    import codeexec as _codeexec
    ctx = getattr(_VERIFY_SCRIPT_LOCAL, "ctx", None)
    ctx = ctx if isinstance(ctx, dict) else {}
    id_ctx = _identity_state()
    active_id = str(getattr(id_ctx, "active_identity", "anonymous") or "anonymous")
    mat = (id_ctx.material.get(active_id) or {}) if isinstance(id_ctx.material, dict) else {}
    is_anon = bool(active_id == "anonymous" or mat.get("anonymous"))
    target_origin, auth_headers, auth_cookies = _canonical_origin(ctx.get("target_origin") or ""), {}, []
    if not is_anon and target_origin and ((_canonical_origin(mat.get("origin") or "") if mat.get("origin") else target_origin) == target_origin):
        auth_headers, cookie_map = dict(mat.get("headers") or {}), {}
        for ck in (mat.get("cookies") or ()):
            if isinstance(ck, dict) and ck.get("name") and ck.get("value") is not None:
                cname, cdom, cpath = str(ck["name"]), str(ck.get("domain") or "").strip().lower(), (str(ck.get("path") or "/") or "/")
                c_orig = _canonical_origin(ck.get("origin") or "") or target_origin
                cookie_map[(c_orig, cdom, cpath, cname)] = {"name": cname, "value": str(ck["value"]), "origin": c_orig, "domain": cdom, "path": cpath, "secure": bool(ck.get("secure"))}
        with _SESSION_LOCK:
            if (sess := _SESSIONS.get((id_ctx.owner, target_origin, active_id))) is not None:
                for c in sess.cookies:
                    if c.name and c.value is not None:
                        cdom, cpath = str(getattr(c, "domain", "") or "").strip().lower(), str(getattr(c, "path", "/") or "/")
                        cookie_map[(target_origin, cdom, cpath, str(c.name))] = {"name": str(c.name), "value": str(c.value), "origin": target_origin, "domain": cdom, "path": cpath, "secure": bool(getattr(c, "secure", False))}
        auth_cookies = list(cookie_map.values())
    return _codeexec.run_verify_script(
        args, scope_hosts=SCOPE_HOSTS, scope_ports=SCOPE_PORTS, scope_wildcard=SCOPE_WILDCARD, oob_endpoint=ctx.get("oob_endpoint"),
        target_origin=target_origin, auth_headers=auth_headers, auth_cookies=auth_cookies, identity_id="anonymous" if is_anon else active_id,
        audit_log_path=ctx.get("audit_log_path"), rundir=ctx.get("rundir"), explicit_allow=bool(ctx.get("authorized")),
        profile=ctx.get("profile") or "blackbox", flag_regex=ctx.get("flag_regex"), task_method=ctx.get("task_method"),
        task_attack=get_task_attack(), strict_readonly=is_strict_readonly(), write_gate_error=ctx.get("write_gate_error"),
        allow_state_probe=ctx.get("allow_state_probe"), focus_extraction=bool(ctx.get("focus_extraction")), max_requests=ctx.get("max_requests"),
    )


def execute(name, args_json: str):
    if name != "run_verify_script" and name not in HANDLERS:
        return {"error": f"未知工具: {name}"}
    try:
        args = json.loads(args_json) if isinstance(args_json, str) else (args_json or {})
    except json.JSONDecodeError as e:
        return {"error": f"参数不是合法 JSON: {e}"}
    try:
        if name == "run_verify_script":
            res = _execute_verify_script(args)
            slot = _evidence_slot()
            slot.clear()
            if isinstance(res, dict) and res.get("stdout"):
                slot[name] = str(res["stdout"])
            return res
        res = HANDLERS[name](args)
        if isinstance(res, dict) and any(k in res for k in ("__evidence__", "__evidence_headers__", "__pre_redaction_protected__")):
            ev, ev_hdrs, pre_prot = res.pop("__evidence__", None), res.pop("__evidence_headers__", None), res.pop("__pre_redaction_protected__", None)
            slot = _evidence_slot()
            slot.clear()
            if ev:
                slot[name] = ev
            if isinstance(ev_hdrs, dict) and ev_hdrs:
                slot["_headers"] = ev_hdrs
            if isinstance(pre_prot, dict) and pre_prot.get("has_protected"):
                slot["_pre_redaction_protected"] = pre_prot
        return res
    except OutOfScope as e:
        return {"error": f"作用域拒绝: {e}", "blocked": True}
    except BadArg as e:
        return {"error": f"参数不合法: {e}"}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:150]}"}


def _register_tool_plugin(mod_name: str, *, spec_attr: str = "SPECS", handler_map=None) -> bool:
    try:
        mod = __import__(mod_name)
        existing = {t["function"]["name"] for t in TOOL_SPECS}
        raw_specs = getattr(mod, spec_attr)
        for spec in (raw_specs if isinstance(raw_specs, list) else [raw_specs]):
            if (fname := spec["function"]["name"]) not in existing:
                TOOL_SPECS.append(spec)
                existing.add(fname)
        HANDLERS.update(handler_map(mod) if handler_map else mod.HANDLERS)
        return True
    except Exception:
        return False


PATHSCAN_LOADED = _register_tool_plugin("pathscan")
JS_ANALYSIS_LOADED = _register_tool_plugin("js_analysis")
CLIENT_SEC_LOADED = _register_tool_plugin("client_sec")
SERVER_SEC_LOADED = _register_tool_plugin("server_sec")
COMPUTE_LOADED = _register_tool_plugin("compute", spec_attr="SPEC", handler_map=lambda m: {"compute": m.compute})
SEC_TOOLS_LOADED = _register_tool_plugin("sec_tools")
TOOL_NAMES = [t["function"]["name"] for t in TOOL_SPECS]


def set_known_dead_roots(origins) -> None:
    if JS_ANALYSIS_LOADED:
        try:
            __import__("js_analysis").set_known_dead_roots(origins)
        except Exception:                                         # noqa: BLE001
            pass


def clear_known_dead_roots() -> None:
    if JS_ANALYSIS_LOADED:
        try:
            __import__("js_analysis").clear_known_dead_roots()
        except Exception:                                         # noqa: BLE001
            pass


def specs(allowlist=None):
    if allowlist is None:
        return list(TOOL_SPECS)
    allowed = set(allowlist)
    out = [t for t in TOOL_SPECS if t["function"]["name"] in allowed]
    if "run_verify_script" in allowed and not any(t["function"]["name"] == "run_verify_script" for t in out):
        try:
            ctx = getattr(_VERIFY_SCRIPT_LOCAL, "ctx", None)
            ctx_prof = (ctx.get("profile") if isinstance(ctx, dict) else None) or parsers.get_runtime_profile()
            out.append(__import__("codeexec").get_verify_script_spec(ctx_prof))
        except Exception:                                         # noqa: BLE001
            pass
    return out
