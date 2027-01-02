#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""认证产品的私密持久化、URL 保真脱敏、SSR/API 会话核验、单锁续期与零种子自举。"""
from __future__ import annotations

import base64, copy, hashlib, html as _html, ipaddress, json, os, re, sys, threading, uuid
from urllib.parse import parse_qs, quote as _uquote, unquote as _uunquote, urlencode, urljoin, urlsplit

_MVP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mvp")
if _MVP not in sys.path:
    sys.path.insert(0, _MVP)

from http_common import b64url_decode_json_dict, header_value, is_attachment  # noqa: E402
import guard as _guard, parsers as _parsers  # noqa: E402

try:
    from . import contracts, state
except ImportError:
    import contracts, state  # type: ignore[no-redef]

_SECRETS: set[str] = set()

def clear_secrets() -> None:
    _SECRETS.clear()

_SECRET_DICT_KEYS = frozenset({"password", "bearer", "token", "access_token", "jwt", "id_token", "authorization", "cookie", "set-cookie", "cookie_header", "x-api-key", "x-auth-token", "api_key", "apikey", "secrets"})
_NON_SECRET_HEADER_KEYS = frozenset({
    "content-type", "accept", "user-agent", "server", "date", "content-length", "content-encoding", "content-disposition", "content-language",
    "cache-control", "pragma", "expires", "vary", "connection", "keep-alive", "transfer-encoding", "location", "host", "origin", "referer",
    "x-powered-by", "x-frame-options", "x-content-type-options", "referrer-policy", "strict-transport-security", "content-security-policy",
    "access-control-allow-origin", "access-control-allow-methods", "access-control-allow-headers", "access-control-allow-credentials",
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-prefix", "x-forwarded-server", "x-forwarded-scheme",
    "x-real-ip", "x-client-ip", "x-remote-ip", "x-remote-addr", "x-original-url", "x-rewrite-url", "x-http-method-override", "x-method-override",
    "x-requested-with", "accept-encoding", "accept-language", "if-none-match", "if-modified-since", "range", "dnt", "upgrade-insecure-requests",
})
_CREDENTIAL_HEADER_KEY_RE = re.compile(r"(?i)(?:^|[-_])(?:auth|authorization|cookie|set-cookie|token|secret|key|apikey|session|sess|sid|jwt|bearer|cred|passwd|password|sig|signature|ticket|csrf|xsrf)(?:$|[-_])")
_PURE_URL_PATH_RE = re.compile(r"^/[A-Za-z0-9_./\-{}<>:]{1,180}$")
_STRUCTURAL_PROTOCOL_TOKENS = frozenset({
    "http", "https", "ws", "wss", "localhost", "true", "false", "null", "none", "bearer", "basic", "digest", "text", "html", "json", "xml",
    "plain", "utf-8", "utf8", "charset", "application", "multipart", "form-data", "urlencoded", "javascript", "octet-stream", "same-origin",
    "cross-origin", "include", "omit", "cors", "no-cors", "authorization", "content-type", "accept", "cookie", "set-cookie", "password", "username", "email", "hidden",
})
_COLLECTION_LIST_KEYS = frozenset({"items", "members", "users", "accounts", "records", "results", "rows", "entries", "list", "directory"})
_SUBJECT_WRAPPER_KEYS = ("user", "account", "me", "profile", "identity", "principal", "session", "current_user", "actor", "data")
_SUBJECT_ID_KEYS = frozenset({"id", "username", "user", "identity", "identity_id", "account", "login", "email", "name", "sub", "uid", "user_id"})
_ECHO_ATTR_KEYS = ("team", "tenant", "tenant_id", "org", "organization", "role", "scope", "account", "username", "user", "sub", "email", "id", "uid", "user_id")
_SUBJECT_ONLY_ECHO_KEYS = frozenset({"id", "uid", "user_id"})
_EXPLICIT_ACTOR_KEYS = frozenset({"username", "user", "identity", "identity_id", "account", "login", "email", "sub"})
_DECLARED_ECHO_KEYS = frozenset({"team", "tenant", "tenant_id", "org", "organization", "role"})
_CLEARING_COOKIE_SENTINELS = frozenset({"deleted", "none", "null"})
_BENIGN_COOKIE_VALUES = frozenset({"deleted", "none", "null", "true", "false", "empty", "anonymous", "dark", "light", "auto", "default", "en", "zh", "zh-cn", "en-us"})
_CTF_FLAG_SHAPE_RE = _parsers._CTF_FLAG_SHAPE_RE

def _is_non_secret_header_key(hkl: str) -> bool:
    if not isinstance(hkl, str) or not (low := hkl.strip().lower()):
        return True
    return low in _NON_SECRET_HEADER_KEYS or low.startswith("sec-") or not bool(_CREDENTIAL_HEADER_KEY_RE.search(low))

def _is_structural_protocol_value(val: str) -> bool:
    if not isinstance(val, str):
        return False
    if not (s := val.strip()) or s.lower() in _STRUCTURAL_PROTOCOL_TOKENS or _PURE_URL_PATH_RE.fullmatch(s):
        return True
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        pass
    if re.match(r"(?i)^https?://", s) and not any(c in s for c in "@?# "):
        sp = urlsplit(s)
        return bool(sp.netloc and (not sp.path or _PURE_URL_PATH_RE.fullmatch(sp.path)))
    return False

def _origin(url):
    return (contracts.url_origin(url) or "") if isinstance(url, str) else ""

def _urllib3_origin_matches(url, expected_origin):
    want = _origin(expected_origin)
    if contracts.has_ambiguous_url_syntax(url) or not want or _origin(url) != want:
        return False
    try:
        from urllib3.util import parse_url as _u3_parse
        parsed = _u3_parse(url)
    except Exception:                                             # noqa: BLE001
        return False
    if parsed.auth is not None or not parsed.scheme or not parsed.host or (scheme := parsed.scheme.lower()) not in ("http", "https"):
        return False
    host = parsed.host.strip("[]").lower()
    if ":" in host:
        try:
            host = f"[{ipaddress.ip_address(host).compressed}]"
        except ValueError:
            return False
    port = parsed.port
    return (f"{scheme}://{host}" if (port is None or port == (80 if scheme == "http" else 443)) else f"{scheme}://{host}:{port}") == want

def _has_ctf_flag_shape(val, *, profile=None, flag_regex=None) -> bool:
    return _parsers.matches_ctf_flag_shape(val, profile=profile, flag_regex=flag_regex)

def _non_session_cookie_names():
    import slot_asserts as _sa
    return _sa._NON_SESSION_COOKIES

def _split_set_cookie_values(raw_header):
    import slot_asserts as _sa
    return _sa._split_set_cookie_header(raw_header) if isinstance(raw_header, str) and raw_header.strip() else []

def _should_remember_cookie_val(cname, cval, *, profile=None, flag_regex=None):
    if not isinstance(cval, str) or len(v := cval.strip()) < 4 or v in ("<ref>", "<redacted>"):
        return False
    if v.lower() in _BENIGN_COOKIE_VALUES or _is_structural_protocol_value(v) or _has_ctf_flag_shape(v, profile=profile, flag_regex=flag_regex):
        return False
    return str(cname or "").strip().lower() not in _non_session_cookie_names()

def sanitize_set_cookie_header(raw_header, *, profile=None, flag_regex=None, remember: bool = True):
    """脱敏 Set-Cookie 响应头（支持逗号合并的多条 Set-Cookie）：仅隐藏非注销哨兵的 Cookie 值，保留名称与属性。"""
    if not isinstance(raw_header, str) or not (text := raw_header.strip()):
        return ""
    sanitized_items = []
    for item in _split_set_cookie_values(text):
        parts = [p.strip() for p in item.split(";")]
        if "=" in parts[0]:
            cname, cval = (x.strip() for x in parts[0].split("=", 1))
            if remember and _should_remember_cookie_val(cname, cval, profile=profile, flag_regex=flag_regex):
                _SECRETS.add(cval)
            keep = not cval or cval.lower() in _CLEARING_COOKIE_SENTINELS or _has_ctf_flag_shape(cval, profile=profile, flag_regex=flag_regex)
            parts[0] = f"{cname}={cval}" if keep else f"{cname}=<redacted>"
        if clean := "; ".join(p for p in parts if p):
            sanitized_items.append(clean)
    return ", ".join(sanitized_items)

def _sanitize_cookie_header(raw_header, *, profile=None, flag_regex=None, remember: bool = True, _remember_whole: bool = False):
    """脱敏 Cookie 请求头：仅隐藏各 name=value 中的值，保留 Cookie 名称。"""
    if not isinstance(raw_header, str):
        return "<redacted>"
    if "=" not in raw_header:
        return raw_header
    out, has_secret = [], False
    for part in raw_header.split(";"):
        if not (seg := part.strip()):
            continue
        if "=" in seg:
            cname, cval = (x.strip() for x in seg.split("=", 1))
            if remember and _should_remember_cookie_val(cname, cval, profile=profile, flag_regex=flag_regex):
                _SECRETS.add(cval)
                has_secret = True
            out.append(f"{cname}={cval}" if _has_ctf_flag_shape(cval, profile=profile, flag_regex=flag_regex) else (f"{cname}=<redacted>" if cval else f"{cname}="))
        else:
            out.append(seg)
    if _remember_whole and has_secret and len(t := raw_header.strip()) >= 4:
        _SECRETS.add(t)
    return "; ".join(out)

def _raw_set_cookie_items(response) -> list[str]:
    raw_items: list[str] = []
    raw_hdrs = getattr(getattr(response, "raw", None), "headers", None)
    if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
        for it in raw_hdrs.getlist("Set-Cookie") or ():
            if isinstance(it, str):
                raw_items.extend(_split_set_cookie_values(it))
    elif hasattr(hdrs := getattr(response, "headers", None), "get"):
        if isinstance(sc_val := (hdrs.get("Set-Cookie") or hdrs.get("set-cookie")), str) and sc_val.strip():
            raw_items.extend(_split_set_cookie_values(sc_val))
    return raw_items

def _extract_sanitized_set_cookies(response) -> list[str]:
    return [s for x in _raw_set_cookie_items(response) if (s := sanitize_set_cookie_header(x))]

def _build_cookie_issuance(response, url: str, method: str = "POST") -> dict | None:
    if not (sanitized_sc := _extract_sanitized_set_cookies(response)):
        return None
    return {"url": url, "method": str(method or "POST").upper(), "scheme": (urlsplit(url).scheme or "http").lower(),
            "status": int(getattr(response, "status_code", 0) or 0), "set_cookie": sanitized_sc, "issued_at": state.now()}

def _extract_response_cookies(response, default_domain: str = "", *, jar=None) -> list[dict]:
    """统一从 CookieJar 或响应原始 Set-Cookie 头提取结构化 Cookie 列表（login 与自注册自举共用）。"""
    out, seen = [], set()
    for cur_jar in (jar, getattr(response, "cookies", None)):
        if cur_jar is not None and not out:
            try:
                for c in cur_jar:
                    cname, cval = getattr(c, "name", ""), getattr(c, "value", None)
                    if cname and cval is not None and cname not in seen:
                        seen.add(cname)
                        rest = getattr(c, "_rest", None) or {}
                        rlow = {str(k).lower(): v for k, v in rest.items()} if isinstance(rest, dict) else {}
                        out.append({"name": str(cname), "value": str(cval), "domain": str(getattr(c, "domain", "") or default_domain),
                                    "path": str(getattr(c, "path", "") or "/"), "secure": bool(getattr(c, "secure", False)),
                                    "httponly": "httponly" in rlow, "samesite": rlow.get("samesite"), "expires": getattr(c, "expires", None)})
            except TypeError:
                continue
    if not out and response is not None:
        for raw_cookie in _raw_set_cookie_items(response):
            segs = [x.strip() for x in str(raw_cookie).split(";") if x.strip()]
            if not segs or "=" not in segs[0] or not (cname := segs[0].split("=", 1)[0].strip()) or cname in seen:
                continue
            seen.add(cname)
            attrs = {a.split("=", 1)[0].strip().lower(): (a.split("=", 1)[1].strip() if "=" in a else "") for a in segs[1:]}
            out.append({"name": cname, "value": segs[0].split("=", 1)[1].strip(), "domain": default_domain,
                        "path": attrs.get("path") or "/", "secure": "secure" in attrs, "httponly": "httponly" in attrs,
                        "samesite": attrs.get("samesite") or None, "expires": None})
    return out

def _remember_scalar_secret(val, *, profile=None, flag_regex=None) -> None:
    if (
        isinstance(val, str) and val and val not in ("<ref>", "<redacted>")
        and not _has_ctf_flag_shape(val, profile=profile, flag_regex=flag_regex)
        and len(s := val.strip()) >= 4 and not s.isdigit() and not _is_structural_protocol_value(val)
    ):
        _SECRETS.add(val)

def _remember(value, *, profile=None, flag_regex=None):
    ctf_mode = _parsers.is_ctf_profile(profile)
    if isinstance(value, dict):
        for key, item in value.items():
            low = str(key).lower()
            if ctf_mode and low == "ctf_flag_value":
                continue
            if low in ("cookie", "cookie_header"):
                if isinstance(item, str) and item not in ("<ref>", "<redacted>") and "=" in item:
                    _sanitize_cookie_header(item, profile=profile, flag_regex=flag_regex, remember=True, _remember_whole=True)
            elif low == "set-cookie":
                for sc in ([item] if isinstance(item, str) else (item if isinstance(item, list) else ())):
                    if isinstance(sc, str) and sc not in ("<ref>", "<redacted>"):
                        sanitize_set_cookie_header(sc, profile=profile, flag_regex=flag_regex, remember=True)
            elif low == "value" and "name" in value:
                if isinstance(item, str) and _should_remember_cookie_val(value.get("name"), item, profile=profile, flag_regex=flag_regex):
                    _SECRETS.add(item.strip())
            elif low in _SECRET_DICT_KEYS:
                _remember_scalar_secret(item, profile=profile, flag_regex=flag_regex)
            elif low == "headers" and isinstance(item, dict):
                for hk, hv in item.items():
                    hkl = str(hk).lower()
                    if not _is_non_secret_header_key(hkl) and isinstance(hv, str) and hv not in ("<ref>", "<redacted>"):
                        if hkl == "cookie":
                            _sanitize_cookie_header(hv, profile=profile, flag_regex=flag_regex, remember=True, _remember_whole=True)
                        elif hkl == "set-cookie":
                            sanitize_set_cookie_header(hv, profile=profile, flag_regex=flag_regex, remember=True)
                        else:
                            _remember_scalar_secret(hv, profile=profile, flag_regex=flag_regex)
            else:
                _remember(item, profile=profile, flag_regex=flag_regex)
    elif isinstance(value, list):
        for item in value:
            _remember(item, profile=profile, flag_regex=flag_regex)

def resolve_secret_ref(value=None, ref=None):
    """解析字面秘密值或 env:/file: 间址引用，返回 (secret, error)。"""
    if isinstance(ref, str) and ref:
        if ref.startswith("env:"):
            return (secret, None) if (secret := os.environ.get(ref[4:])) else (None, "env secret unavailable")
        if ref.startswith("file:"):
            try:
                with open(ref[5:], encoding="utf-8") as stream:
                    secret = stream.read().rstrip("\r\n")
                return (secret, None) if secret else (None, "file secret empty")
            except OSError:
                return None, "secret file could not be read"
        return None, "unsupported secret reference"
    return (value, None) if isinstance(value, str) and value else (None, "secret unavailable")

_TRUSTED_SEED_KEYS = ("identity_id", "source", "origin", "username", "password", "password_ref", "bearer", "bearer_ref",
                      "headers", "header_refs", "cookies", "cookie_header", "cookie_ref", "login", "claims", "identity_markers", "verification_urls")

def _strip_untrusted_seed_fields(account):
    return {k: copy.deepcopy(account[k]) for k in _TRUSTED_SEED_KEYS if k in account}

def _parse_cookie_items(raw_cookies, cookie_header, default_domain):
    items = []
    for c in (raw_cookies if isinstance(raw_cookies, list) else ()):
        if isinstance(c, dict) and (name := str(c.get("name") or "").strip()):
            entry = {"name": name, "domain": str(c.get("domain") or default_domain or ""), "path": str(c.get("path") or "/"),
                     **{vk: c[vk] for vk in ("value", "value_ref") if isinstance(c.get(vk), str) and c[vk]}}
            if "secure" in c:
                entry["secure"] = bool(c["secure"])
            if c.get("expires") is not None:
                entry["expires"] = c["expires"]
            items.append(entry)
    if isinstance(cookie_header, str) and cookie_header.strip():
        for part in cookie_header.split(";"):
            if "=" in part:
                name, val = (x.strip() for x in part.split("=", 1))
                if name and val:
                    items.append({"name": name, "value": val, "domain": str(default_domain or ""), "path": "/"})
    return items

def _normalize_seed_account_entry(entry, want_origin, host, *, source_tag, allow_claim_shortcuts=False):
    if not isinstance(entry, dict):
        raise ValueError("invalid account item")
    if not (iid := str(entry.get("identity_id") or "").strip()) or iid.lower() == "anonymous":
        raise ValueError("invalid identity_id: %r" % iid)
    clean = {**_strip_untrusted_seed_fields(entry), "identity_id": iid, "source": source_tag}
    if _origin(clean.get("origin") or want_origin) != want_origin:
        raise ValueError("account origin mismatch for %s" % iid)
    clean["origin"] = want_origin
    if allow_claim_shortcuts:
        claims = dict(clean["claims"]) if isinstance(clean.get("claims"), dict) else {}
        for k_in, k_out in (("role", "role"), ("team", "team"), ("tenant", "team"), ("tenant_id", "team")):
            if isinstance(val := entry.get(k_in), (str, int)) and not isinstance(val, bool) and str(val).strip():
                claims.setdefault(k_out, str(val).strip())
        if claims:
            clean["claims"] = claims

    def _same_origin_url(raw_u, err_label):
        resolved = urljoin(want_origin + "/", str(raw_u))
        if not (_urllib3_origin_matches(resolved, want_origin) if allow_claim_shortcuts else (_origin(resolved) == want_origin)):
            raise ValueError("cross-origin %s rejected for %s" % (err_label, iid))
        return resolved

    if (login_cfg := clean.get("login")) is not None:
        if not isinstance(login_cfg, dict):
            raise ValueError("invalid login config for %s" % iid)
        clean["login"] = dict(login_cfg, url=_same_origin_url(login_cfg["url"], "login.url")) if login_cfg.get("url") else login_cfg
    vurls_raw = clean.get("verification_urls") or entry.get("verification_url")
    vurls_list = ([vurls_raw.strip()] if vurls_raw.strip() else []) if isinstance(vurls_raw, str) else ([u.strip() for u in vurls_raw if isinstance(u, str) and u.strip()] if isinstance(vurls_raw, list) else [])
    if norm_vurls := [_same_origin_url(vu, "verification_url") for vu in vurls_list]:
        clean["verification_urls"] = list(dict.fromkeys(norm_vurls))
    else:
        clean.pop("verification_urls", None)
    if "cookies" in clean or "cookie_header" in clean:
        clean["cookies"] = _parse_cookie_items(clean.get("cookies"), clean.get("cookie_header"), host)
    has_pw = bool(clean.get("password") or clean.get("password_ref") or (isinstance(clean.get("login"), dict) and clean["login"].get("password_ref")))
    has_pre = any(clean.get(k) for k in ("cookies", "cookie_ref", "bearer", "bearer_ref", "headers", "header_refs"))
    if not has_pw and not has_pre:
        raise ValueError("account %s has no credentials or session material" % iid)
    if (markers := clean.get("identity_markers")) is not None:
        if isinstance(markers, str):
            clean["identity_markers"] = [markers.strip()] if markers.strip() else []
        elif isinstance(markers, list):
            clean["identity_markers"] = [x.strip() for x in markers if isinstance(x, str) and x.strip()]
        else:
            raise ValueError("invalid identity_markers for %s" % iid)
    return iid, clean, has_pre

def _parse_account_entries(raw, want_origin: str, *, source_tag: str, label: str, allow_hot_envelope: bool = False):
    if isinstance(raw, list):
        file_origin, raw_accounts = want_origin, raw
    elif isinstance(raw, dict):
        file_origin = _origin(raw.get("origin") or want_origin)
        if isinstance(raw.get("accounts"), list):
            raw_accounts = raw["accounts"]
        elif allow_hot_envelope and isinstance(raw.get("identities"), list):
            raw_accounts = raw["identities"]
        elif allow_hot_envelope:
            raw_accounts = [raw]
        else:
            raise ValueError(f"invalid {label} schema")
    else:
        raise ValueError(f"invalid {label} schema")
    if file_origin != want_origin:
        raise ValueError(f"{label} origin mismatch: {file_origin} != {want_origin}")
    if allow_hot_envelope and not raw_accounts:
        raise ValueError("hot auth payload contains no accounts")
    host, rows, seen_ids = (urlsplit(want_origin).hostname or ""), [], set()
    for entry in raw_accounts:
        iid, clean, has_pre = _normalize_seed_account_entry(entry, want_origin, host, source_tag=source_tag, allow_claim_shortcuts=allow_hot_envelope)
        if iid in seen_ids:
            raise ValueError("duplicate identity_id: %r" % iid)
        seen_ids.add(iid)
        rows.append((iid, clean, has_pre))
    return rows

def parse_accounts_file(path, target_origin):
    if not (want_origin := _origin(target_origin)) or "://" not in want_origin:
        raise ValueError("invalid target origin")
    with open(path, encoding="utf-8") as stream:
        raw = json.load(stream)
    seed = {"version": 1, "origin": want_origin, "accounts": [clean for _, clean, _ in _parse_account_entries(raw, want_origin, source_tag="external-cli", label="accounts file")]}
    _remember(seed)
    return seed

def _write_0600_json(path: str, payload: dict) -> str:
    _remember(payload)
    state._atomic_write(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    os.chmod(path, 0o600)
    return path

def save_seed(rundir, seed):
    return _write_0600_json(os.path.join(rundir, "l0_auth_seed.json"), seed)

def load_seed(rundir):
    if not os.path.exists(path := os.path.join(rundir, "l0_auth_seed.json")):
        return None
    with open(path, encoding="utf-8") as stream:
        seed = json.load(stream)
    if not isinstance(seed, dict) or not isinstance(seed.get("accounts"), list):
        raise ValueError("invalid l0_auth_seed envelope")
    seed["accounts"] = [_strip_untrusted_seed_fields(a) for a in seed["accounts"] if isinstance(a, dict)]
    _remember(seed)
    return seed

def build_seed_session(account, origin):
    """为无登录配方的预置 Cookie/Bearer/Header 账号构造全新未核验会话对象。"""
    want_host = urlsplit(origin).hostname or ""
    bearer, err = resolve_secret_ref(account.get("bearer"), account.get("bearer_ref"))
    if (account.get("bearer") or account.get("bearer_ref")) and err:
        return None, err
    cookies = []
    if account.get("cookie_ref"):
        raw_hdr, herr = resolve_secret_ref(None, account.get("cookie_ref"))
        if herr:
            return None, herr
        cookies.extend(_parse_cookie_items([], raw_hdr, want_host))
    for c in account.get("cookies") or ():
        if isinstance(c, dict) and c.get("name"):
            cval, cerr = resolve_secret_ref(c.get("value"), c.get("value_ref"))
            if cerr:
                return None, cerr
            entry = {"name": c["name"], "value": cval, "domain": str(c.get("domain") or want_host), "path": str(c.get("path") or "/")}
            if "secure" in c:
                entry["secure"] = bool(c["secure"])
            if c.get("expires") is not None:
                entry["expires"] = c["expires"]
            cookies.append(entry)
    headers = {}
    for is_ref, hmap in ((False, account.get("headers") or {}), (True, account.get("header_refs") or {})):
        for hk, hv in (hmap.items() if isinstance(hmap, dict) else ()):
            hk_s = str(hk or "").strip()
            if not hk_s or hk_s.lower() == "host" or "\r" in hk_s or "\n" in hk_s:
                continue
            if is_ref or (isinstance(hv, str) and hv.startswith(("env:", "file:")) and "\r" not in hv and "\n" not in hv):
                resolved, rerr = resolve_secret_ref(None, hv)
                if rerr:
                    return None, rerr
                headers[hk_s] = resolved
            elif isinstance(hv, str) and hv and "\r" not in hv and "\n" not in hv:
                headers[hk_s] = hv
    if not bearer and not cookies and not headers:
        return None, "pre-authenticated session credentials missing"
    session = {"kind": "bearer" if bearer else ("cookie" if cookies else "header"), "bearer": str(bearer) if bearer else None,
               "cookies": cookies, "headers": headers, "claims_echo": {}}
    _remember(session)
    return session, None

def save(rundir, context):
    _write_0600_json(os.path.join(rundir, "l0_auth.json"), context)

def load(rundir):
    if not os.path.exists(path := os.path.join(rundir, "l0_auth.json")):
        return None
    with open(path, encoding="utf-8") as stream:
        context = json.load(stream)
    if not isinstance(context, dict) or context.get("version") != 1 or not context.get("origin") or not isinstance(context.get("identities"), list):
        raise ValueError("invalid l0_auth envelope")
    if any(not isinstance(i, dict) or not i.get("identity_id") or not i.get("origin") for i in context["identities"]):
        raise ValueError("invalid l0_auth identity")
    _remember(context)
    return context

def _apply_meta_scope(meta: dict) -> None:
    if isinstance(scope_hosts := meta.get("scope"), list) and scope_hosts:
        import tools as _tools
        cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
        _tools.set_scope(scope_hosts, ports=cfg.get("scope_ports") or None, wildcard=bool(cfg.get("scope_wildcard")))

def _client(origin, identity, session=None):
    import tools
    if _origin(identity.get("origin") or "") != _origin(origin):
        raise ValueError("identity origin mismatch")
    tools.check_scope(origin)
    client = tools.requests.Session()
    if hasattr(tools, "_apply_active_proxy"):
        tools._apply_active_proxy(client)
    else:
        client.trust_env = False
    headers, cookies = materialise(session or {})
    client.headers.update(headers)
    for cookie in cookies:
        client.cookies.set_cookie(tools.requests.cookies.create_cookie(**cookie))
    return client

def _url(origin, identity, url):
    import tools
    if not isinstance(url, str) or not (raw := url.strip()):
        raise ValueError("auth URL missing")
    if "\\" in raw or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in raw):
        raise ValueError("ambiguous auth URL rejected")
    if not (want_origin := _origin(origin)):
        raise ValueError("invalid auth origin")
    resolved = urljoin(want_origin + "/", raw)
    if not resolved or not _urllib3_origin_matches(resolved, want_origin):
        raise ValueError("auth URL origin mismatch")
    tools.check_scope(resolved)
    return resolved

def _send_auth_request(client, origin, method, url, *, timeout=8, **req_kwargs):
    import tools
    if not (want_origin := _origin(origin)):
        raise ValueError("invalid auth origin")
    prepped = client.prepare_request(tools.requests.Request(method, url, **req_kwargs))
    if not (final_url := str(getattr(prepped, "url", "") or "")) or not _urllib3_origin_matches(final_url, want_origin):
        raise ValueError("prepared auth URL origin mismatch")
    tools.check_scope(final_url)
    return client.send(prepped, timeout=timeout, verify=False, allow_redirects=False)

_PRIMARY_LOGIN_TOKEN_KEYS = ("token", "access_token", "jwt", "id_token")
_EXTENDED_TOKEN_KEYS = frozenset({"token", "access_token", "accesstoken", "jwt", "auth_token", "authtoken", "id_token", "bearer", "api_key", "apikey", "session_token"})

def _json_from_resp(response, raw_txt: str, default=None):
    try:
        return response.json()
    except (ValueError, AttributeError):
        try:
            return json.loads(raw_txt) if raw_txt else default
        except ValueError:
            return default

def _same_origin_loc(headers, req_url: str, want_origin: str) -> str:
    loc = header_value(headers, "Location")
    if not isinstance(loc, str) or not loc.strip():
        return ""
    try:
        resolved = urljoin(req_url, loc.strip())
    except ValueError:
        return ""
    return resolved if _origin(resolved) == want_origin else ""

def _extract_json_token(body_or_text, *, allow_primary_short: bool = False) -> str:
    obj = body_or_text
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except (ValueError, TypeError):
            return ""
    if not isinstance(obj, dict):
        return ""
    if allow_primary_short:
        for pk in _PRIMARY_LOGIN_TOKEN_KEYS:
            if val := obj.get(pk):
                return str(val)
    for holder in (obj, obj.get("data"), obj.get("result")):
        if isinstance(holder, dict):
            for k, v in holder.items():
                if isinstance(k, str) and k.strip().lower() in _EXTENDED_TOKEN_KEYS and isinstance(v, str) and len(tok := v.strip()) > 12 and tok.lower() not in ("null", "none", "false", "true"):
                    return tok
    return ""

def _is_explicit_fail_json(body_text: str) -> bool:
    import evidence_assert as _ea
    if not (s := str(body_text or "").strip()):
        return False
    if _ea._LOGIN_FAILURE_BODY_RE.search(s):
        return True
    try:
        obj = json.loads(s)
    except (ValueError, TypeError):
        return False
    return isinstance(obj, dict) and any(k in obj and str(obj[k]).strip().lower() == "false" for k in ("success", "ok"))

def login(origin, identity, timeout=8, *, _send_fn=None, _strict_bootstrap: bool = False):
    """重放一次已记录的登录。重定向只是线索，不构成登录或身份凭证。"""
    step = identity.get("login") or {}
    identity.pop("login_failure_reason", None)
    if not step.get("url"):
        identity["login_failure_reason"] = "no login recipe configured"
        return None
    fields = copy.deepcopy(step.get("fields") or {})
    for ek, ev in (step.get("extra_fields") or {}).items():
        fields.setdefault(ek, ev)
    password_key = step.get("password_key", "password")
    if fields.get(password_key) == "<ref>" or step.get("password_ref") or identity.get("password_ref"):
        ref = step.get("password_ref") or identity.get("password_ref") or ""
        secret, serr = resolve_secret_ref(identity.get("password"), ref if ref.startswith(("env:", "file:")) else None)
        if serr or secret is None:
            identity["login_failure_reason"] = "password reference could not be read" if str(ref).startswith("file:") else "password reference unavailable"
            return None
        fields[password_key] = secret
    _remember({"password": fields.get(password_key)})
    try:
        url, method = _url(origin, identity, step.get("url")), step.get("method", "POST")
        req_kw = {"json" if step.get("encoding") == "json" else "data": fields}
        with _client(origin, identity) as client:
            response = (_send_fn if callable(_send_fn) else _send_auth_request)(client, origin, method, url, timeout=timeout, **req_kw)
            if response is None:
                identity["login_failure_reason"] = "login budget exhausted"
                return None
            hdrs = getattr(response, "headers", None) or {}
            if is_attachment(hdrs):
                identity["login_failure_reason"] = "login returned an attachment"
                return None
            st = int(getattr(response, "status_code", 0) or 0)
            if not 200 <= st < 400:
                identity["login_failure_reason"] = f"login returned HTTP {st}"
                return None
            raw_txt = _response_text(response)
            if _strict_bootstrap:
                if _is_explicit_fail_json(raw_txt) or (st in (200, 201) and "<" in raw_txt and _is_active_html_login_gate(raw_txt, origin, url)):
                    identity["login_failure_reason"] = "login rejected by bootstrap guard"
                    return None
                if st in (301, 302, 303, 307, 308):
                    loc_res = _same_origin_loc(hdrs, url, _origin(origin))
                    if not loc_res or _is_auth_redirect_location(origin, loc_res) or _BOOT_REDIRECT_ERR_QUERY_RE.search(urlsplit(loc_res).query or ""):
                        identity["login_failure_reason"] = "login redirected to auth/error"
                        return None
                elif st not in (200, 201):
                    identity["login_failure_reason"] = f"login returned HTTP {st}"
                    return None
            body = _json_from_resp(response, raw_txt, default={})
            token = _extract_json_token(body if isinstance(body, dict) else raw_txt, allow_primary_short=not _strict_bootstrap)
            cookies = _extract_response_cookies(response, urlsplit(_origin(origin)).hostname or "", jar=client.cookies)
            if not token and not cookies:
                identity["login_failure_reason"] = f"login returned no token or cookies (HTTP {st})"
                return None
            subj_verified, subj_signal, claims_echo = _login_response_claims(body, token, cookies, identity) if 200 <= st < 300 else (False, None, {})
            session = {"kind": "bearer" if token else "cookie", "bearer": str(token) if token else None,
                       "cookies": cookies, "login_status": st, "login_subject_verified": bool(subj_verified), "claims_echo": claims_echo}
            if issuance := _build_cookie_issuance(response, url, method):
                session["set_cookie_issuance"] = issuance
            if subj_signal:
                session["login_subject_signal"] = subj_signal
            if loc_hdr := (hdrs.get("Location") if hasattr(hdrs, "get") else None):
                session["location_hint"] = urljoin(url, loc_hdr)
            elif 200 <= st < 300 and _ssr_html_verify_enabled():
                if client_loc := _extract_html_client_redirect_hint(raw_txt, header_value(hdrs, "Content-Type"), url, origin):
                    session["location_hint"] = client_loc
            _remember(session)
            return session
    except Exception as exc:                                      # noqa: BLE001
        identity["login_failure_reason"] = f"login failed ({type(exc).__name__}): {redact(str(exc))}"
        return None

def login_proof(session, identity):
    """返回本次 2xx 登录响应中已核验的主体或与声明一致的属性证明。"""
    if not isinstance(session, dict) or not isinstance(identity, dict):
        return None
    url, status = (identity.get("login") or {}).get("url"), session.get("login_status")
    if not url or not isinstance(status, int) or not 200 <= status < 300:
        return None
    if session.get("login_subject_verified") is True:
        return {"ok": True, "url": url, "status": status, "signal": session.get("login_subject_signal") or "登录响应回显已核验主体"}
    echo = session.get("claims_echo") if isinstance(session.get("claims_echo"), dict) else {}
    claims = identity.get("claims") if isinstance(identity.get("claims"), dict) else {}
    declared = {k: str(v).strip().lower() for k, v in claims.items() if k in _DECLARED_ECHO_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()}
    if not declared or not echo:
        return None
    mismatch = [k for k in declared if k in echo and str(echo.get(k, "")).strip().lower() != declared[k]]
    agree = [k for k in declared if k in echo and str(echo.get(k, "")).strip().lower() == declared[k]]
    return {"ok": True, "url": url, "status": status, "signal": "登录响应回显声明属性 %s" % sorted(agree)} if (agree and not mismatch) else None

def _identity_names(identity):
    names = {str(identity["identity_id"])} | {str(v) for k, v in (identity.get("login", {}).get("fields") or {}).items() if k.lower() in ("username", "email", "user", "login")}
    if identity.get("username"):
        names.add(str(identity["username"]))
    claims = identity.get("claims") if isinstance(identity.get("claims"), dict) else {}
    names.update(str(claims[ck]) for ck in ("username", "email", "user", "account") if claims.get(ck))
    names.update(m.strip() for m in (identity.get("identity_markers") or ()) if isinstance(m, str) and m.strip())
    return {n for n in names if n}

def _matches_identity(body, identity):
    names = _identity_names(identity)

    def matches(value):
        if isinstance(value, list):
            return any(matches(item) for item in value)
        return isinstance(value, dict) and any(
            (str(k).lower() in _SUBJECT_ID_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v) in names)
            or (isinstance(v, (dict, list)) and matches(v))
            for k, v in value.items()
        )
    return matches(body)

def _is_collection_dict(value):
    return isinstance(value, dict) and any(str(k).lower() in _COLLECTION_LIST_KEYS and isinstance(v, list) for k, v in value.items())

def _subject_markers(d):
    return {str(v) for k, v in d.items() if str(k).lower() in _SUBJECT_ID_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()}

def _extract_verified_subject(body, identity):
    """仅从代表当前会话主体的单一对象（或其直接单对象包装）提取属性，绝不把目录列表当本人。"""
    if not isinstance(body, dict) or _is_collection_dict(body):
        return None
    names = _identity_names(identity)
    wrappers = [sub for k, sub in body.items() if str(k).lower() in _SUBJECT_WRAPPER_KEYS and isinstance(sub, (dict, list))]
    if any(isinstance(sub, list) or _is_collection_dict(sub) for sub in wrappers):
        return None
    if subjects := [sub for sub in wrappers if _subject_markers(sub)]:
        return dict(subjects[0]) if len(subjects) == 1 and (_subject_markers(subjects[0]) & names) else None
    return dict(body) if (_subject_markers(body) & names) else None

def _echo_from_subject(subject, *, verified=True):
    if not isinstance(subject, dict):
        return {}
    return {key: str(val).strip() for key in _ECHO_ATTR_KEYS if (verified or key not in _SUBJECT_ONLY_ECHO_KEYS) and isinstance(val := subject.get(key), (str, int)) and not isinstance(val, bool) and str(val).strip()}

def _decode_jwt_payload(token):
    if not isinstance(token, str) or len(parts := token.strip().split(".")) != 3 or not all(parts):
        return None
    hdr, payload = b64url_decode_json_dict(parts[0]), b64url_decode_json_dict(parts[1])
    return None if (hdr is None or payload is None or str(hdr.get("alg") or "").strip().lower() == "none") else payload

def _actor_values(d):
    return {str(v).strip() for k, v in d.items() if str(k).lower() in _EXPLICIT_ACTOR_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()} if isinstance(d, dict) else set()

def _extract_jwt_subject(token, cookies, identity):
    names = _identity_names(identity)
    candidates = ([token.strip()] if isinstance(token, str) and token.strip() else []) + [
        val.strip() for c in (cookies or ()) if isinstance(c, dict) and isinstance(val := c.get("value"), str) and val.strip()
    ]
    conflict = False
    for cand in candidates:
        if (payload := _decode_jwt_payload(cand)) is not None:
            if (subj := _extract_verified_subject(payload, identity)) is not None:
                return subj, False
            if (actors := _actor_values(payload)) and not (actors & names):
                conflict = True
    return None, conflict

def _has_conflicting_actor(body, identity):
    if not isinstance(body, dict) or _is_collection_dict(body):
        return False
    names = _identity_names(identity)
    return any((actors := _actor_values(obj)) and not actors.issubset(names) for obj in [body] + [sub for k, sub in body.items() if str(k).lower() in _SUBJECT_WRAPPER_KEYS and isinstance(sub, dict)])

def _single_unwrapped_echo(body):
    if not isinstance(body, dict) or _is_collection_dict(body):
        return {}
    echo = _echo_from_subject(body, verified=False)
    wrappers = [sub for k, sub in body.items() if str(k).lower() in _SUBJECT_WRAPPER_KEYS and isinstance(sub, (dict, list))]
    if not any(isinstance(sub, list) or _is_collection_dict(sub) for sub in wrappers):
        non_empty = [sub for sub in wrappers if isinstance(sub, dict) and sub]
        if len(non_empty) == 1:
            echo.update(_echo_from_subject(non_empty[0], verified=False))
    return echo

def _login_response_claims(body, token, cookies, identity):
    """解析 2xx 登录响应中的主体证明、JWT sub 与服务端属性回显。"""
    body_subject = _extract_verified_subject(body, identity)
    jwt_subject, jwt_conflict = _extract_jwt_subject(token, cookies, identity)
    if body_subject is not None:
        echo = _echo_from_subject(body_subject)
        for k, v in (_echo_from_subject(jwt_subject).items() if jwt_subject is not None else ()):
            echo.setdefault(k, v)
        return True, "登录响应回显已核验主体", echo
    if jwt_subject is not None:
        if _has_conflicting_actor(body, identity):
            return False, None, {}
        echo = _echo_from_subject(jwt_subject)
        if isinstance(body, dict) and not _is_collection_dict(body):
            echo.update(_single_unwrapped_echo(body))
        return True, "登录响应 JWT sub 核验通过", echo
    if jwt_conflict or _has_conflicting_actor(body, identity):
        return False, None, {}
    return (False, None, _single_unwrapped_echo(body)) if isinstance(body, dict) and not _is_collection_dict(body) else (False, None, {})

_HTML_LOGIN_SHELL_RE = re.compile(r"<form\b[^>]*(?:login|signin|sign-in|auth)[^>]*>|<input\b[^>]*type\s*=\s*['\"]?password['\"]?", re.I)
_HTML_BLOCK_BREAK_RE = re.compile(r"</?(?:p|div|li|tr|td|th|h[1-6]|br|dt|dd|section|article|header|footer|title)\b[^>]*>", re.I)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_HTML_KV_LINE_RE = re.compile(r"^(role|team|tenant|tenant_id|org|organization|email|username|user|account)\s*[:：]\s*([A-Za-z0-9_.@\-]{1,64})$", re.I)
_HTML_SUBJECT_GREETING_RE = re.compile(
    r"^(?:(?:welcome(?:\s+back)?|hello|hi|signed\s+in\s+as|logged\s+in\s+as|current\s+user|account\s+user)\s*[,:：\-\s]\s*"
    r"|(?:dashboard|profile|account|settings|home)\s*[-—–:|：]\s*|(?:欢迎|当前用户|已登录|个人中心)\s*[,:：\-—–\s]\s*)([A-Za-z0-9_.@\-]{1,64})(?:[\s!！.,，。)\]]|$)",
    re.I,
)
_AUTH_REDIRECT_LOC_LEGACY_RE = re.compile(r"(?:^|/)(?:login|log-in|signin|sign-in|auth|oauth|sso|session/new|accounts/login)(?:[/?#]|$)", re.I)
_AUTH_REDIRECT_LOC_RE = re.compile(r"(?:^|/)(?:login|log-in|signin|sign-in|auth|oauth|sso|session/new|accounts/login)(?:\.(?:php\d?|phtml|html?|jsp|jspx|asp|aspx|do|action|cgi))?(?:[/?#]|$)", re.I)
_HTML_META_REFRESH_URL_RE = re.compile(r"""<meta\b[^>]*http-equiv\s*=\s*['"]?refresh['"]?[^>]*content\s*=\s*['"][^'"]*?\burl\s*=\s*([^'">\s;]+)""", re.I)
_HTML_JS_LOC_ASSIGN_RE = re.compile(r"""(?:(?:window|self|top|parent|document)\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*['"]([^'"<>\\\r\n]{1,240})['"]|location\s*\.\s*(?:replace|assign)\s*\(\s*['"]([^'"<>\\\r\n]{1,240})['"]\s*\)""", re.I)
_HTML_FORM_WITH_PASSWORD_RE = re.compile(r"""<form\b([^>]*)>([\s\S]{0,6000}?)</form>""", re.I)
_HTML_PASSWORD_INPUT_RE = re.compile(r"""<input\b[^>]*\btype\s*=\s*['"]?password['"]?[^>]*>""", re.I)
_HTML_FORM_ACTION_ATTR_RE = re.compile(r"""\baction\s*=\s*(?:['"]([^'"]*)['"]|([^\s>'"]+))""", re.I)
_HTML_PASSWORD_CHANGE_PATH_RE = re.compile(r"""(?:^|/)(?:change[-_]?pass(?:word)?|update[-_]?pass(?:word)?|mod[-_]?pass(?:word)?|passwd)(?:\.[A-Za-z0-9]{1,6})?/?$""", re.I)
_HTML_FRAME_SRC_RE = re.compile(r"""<(?:iframe|frame)\b[^>]*\bsrc\s*=\s*['"]([^'"<>]+)['"]""", re.I)
_CAPTCHA_OR_AUX_FRAME_RE = re.compile(r"""(?:captcha|vcode|verify|checkcode|seccode|authcode|validcode|validate)""", re.I)
_HTML_ANCHOR_HREF_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*['"]([^'"<>]+)['"][^>]*>([\s\S]{0,120}?)</a>""", re.I)
_HTML_UNAUTH_DENIAL_TEXT_RE = re.compile(
    r"""(?:access\s+denied|permission\s+denied|not\s+logged\s+in|login\s+required|please\s+(?:log\s*in|sign\s*in)|authentication\s+(?:failed|required)|invalid\s+(?:username|password|credentials)|session\s+expired|请先?登录|尚未登录|未登录|登录(?:已)?(?:超时|失效|失败)|密码错误|账号或密码错误|无权访问|没有权限)""",
    re.I,
)
_ADMIN_ONLY_ROLE_RE = re.compile(r"^(?:admin|administrator|superadmin|super_admin|root|owner|sysadmin)$", re.I)
_ADMIN_LOGIN_NAMESPACE_RE = re.compile(r"/(?:admin\d*|manage|manager|console|backend|sysadmin|superadmin)(?:/|\.)", re.I)

def _extract_verified_html_subject(raw_text, content_type, identity):
    """从单一主体 HTML 自述页面提取核验主体与角色属性，拒绝登录表单、多行目录表格或冲突主体。"""
    if not isinstance(raw_text, str) or not raw_text.strip() or ("html" not in str(content_type or "").lower() and not raw_text.lstrip().startswith("<")):
        return None
    if _HTML_LOGIN_SHELL_RE.search(raw_text) or len(re.findall(r"<tr\b", raw_text, re.I)) > 2 or not (names_low := {n.lower() for n in _identity_names(identity) if n}):
        return None
    plain = _html.unescape(_HTML_TAG_STRIP_RE.sub(" ", _HTML_BLOCK_BREAK_RE.sub("\n", raw_text)))
    if not (lines := [s for ln in plain.splitlines() if (s := re.sub(r"\s+", " ", ln).strip())]):
        return None
    kv_values: dict[str, set[str]] = {}
    for ln in lines[:80]:
        if m := _HTML_KV_LINE_RE.match(ln):
            kv_values.setdefault(m.group(1).lower(), set()).add(m.group(2).strip())
    if any(len(vs) > 1 for vs in kv_values.values()):
        return None
    extracted, explicit_bound = {k: next(iter(vs)) for k, vs in kv_values.items()}, False
    for ak in ("username", "user", "account", "email"):
        if (val := extracted.get(ak)) is not None:
            if val.lower() not in names_low:
                return None
            explicit_bound = True
    if greetings := [tok for ln in lines[:20] if len(ln) <= 120 and (gm := _HTML_SUBJECT_GREETING_RE.match(ln)) and (tok := gm.group(1).strip())]:
        if any(tok.lower() not in names_low for tok in greetings):
            return None
        if not explicit_bound:
            explicit_bound = True
            extracted.setdefault("username", greetings[0])
    return extracted if explicit_bound else None

def _response_text(response):
    if isinstance(raw_text := getattr(response, "text", None), str):
        return raw_text
    return bytes(rb).decode("utf-8", errors="replace") if isinstance(rb := getattr(response, "content", None), (bytes, bytearray)) else ""

def _ssr_html_verify_enabled() -> bool:
    return os.environ.get("FX_AUTH_SSR_HTML_VERIFY", "1").strip() != "0"

def destructive_probe_guard_enabled() -> bool:
    return os.environ.get("FX_GUARD_DESTRUCTIVE_URL", "1").strip() != "0"

def is_logout_url(raw_url_or_href, anchor_text: str = "") -> bool:
    return _guard.is_logout_url(raw_url_or_href, anchor_text)

def is_destructive_action_url(raw_url_or_href, *, method: str = "GET") -> bool:
    return _guard.is_destructive_action_url(raw_url_or_href, method=method)

def is_destructive_get_crawl_url(raw_url_or_href) -> bool:
    return _guard.is_destructive_action_url(raw_url_or_href, method="GET")

def _is_auth_redirect_location(origin, loc):
    if not isinstance(loc, str) or not (raw := loc.strip()):
        return False
    try:
        path = urlsplit(urljoin(_origin(origin) + "/", raw) if _origin(origin) else raw).path or ""
    except ValueError:
        return False
    return bool((_AUTH_REDIRECT_LOC_RE if _ssr_html_verify_enabled() else _AUTH_REDIRECT_LOC_LEGACY_RE).search(path))

def _iter_html_client_redirect_targets(raw_text):
    if not isinstance(raw_text, str) or not raw_text:
        return
    sample = raw_text[:32768]
    for m in _HTML_META_REFRESH_URL_RE.finditer(sample):
        if cand := (m.group(1) or "").strip().strip("'\""):
            yield cand
    for m in _HTML_JS_LOC_ASSIGN_RE.finditer(sample):
        if (cand := (m.group(1) or m.group(2) or "").strip()) and not cand.lower().startswith(("javascript:", "about:", "data:", "#")):
            yield cand

def _extract_html_client_redirect_hint(raw_text, content_type, login_url, origin):
    if not _ssr_html_verify_enabled() or not isinstance(raw_text, str) or not raw_text.strip() or len(raw_text) > 32768:
        return None
    if ("html" not in str(content_type or "").lower() and not raw_text.lstrip().startswith("<")) or _HTML_LOGIN_SHELL_RE.search(raw_text):
        return None
    if not (want_origin := _origin(origin)) or not isinstance(login_url, str) or not login_url:
        return None
    login_path = urlsplit(login_url).path if "://" in login_url or login_url.startswith("/") else ""
    for cand in _iter_html_client_redirect_targets(raw_text):
        try:
            resolved = urljoin(login_url, cand)
            res_path = urlsplit(resolved).path or ""
        except ValueError:
            continue
        if resolved and _urllib3_origin_matches(resolved, want_origin) and not _is_auth_redirect_location(origin, resolved) and not (login_path and res_path == login_path):
            return resolved
    return None

def _inspect_authenticated_html_signals(raw_text, origin, page_url) -> dict:
    signals = {"has_logout": False, "has_app_frame": False, "internal_route_count": 0}
    if not isinstance(raw_text, str) or not raw_text.strip():
        return signals
    want_origin, sample = _origin(origin), raw_text[:131072]
    for fm in _HTML_FRAME_SRC_RE.finditer(sample):
        fsrc = (fm.group(1) or "").strip()
        if fsrc and not fsrc.lower().startswith(("about:", "javascript:", "data:")):
            try:
                f_res, f_path = urljoin(page_url, fsrc), urlsplit(urljoin(page_url, fsrc)).path or ""
            except ValueError:
                continue
            if (not want_origin or _urllib3_origin_matches(f_res, want_origin)) and not _is_auth_redirect_location(origin, f_res) and not _CAPTCHA_OR_AUX_FRAME_RE.search(f_path):
                signals["has_app_frame"] = True
                break
    internal_routes: set[str] = set()
    try:
        cur_path = urlsplit(page_url).path or "/"
    except ValueError:
        cur_path = "/"
    for am in _HTML_ANCHOR_HREF_RE.finditer(sample):
        href, atext = (am.group(1) or "").strip(), (am.group(2) or "")
        if is_logout_url(href, atext):
            signals["has_logout"] = True
        elif href and not href.lower().startswith(("javascript:", "mailto:", "tel:", "#")):
            try:
                a_res = urljoin(page_url, href)
                a_sp = urlsplit(a_res)
            except ValueError:
                continue
            apath = a_sp.path or "/"
            if (not want_origin or _urllib3_origin_matches(a_res, want_origin)) and not _is_auth_redirect_location(origin, a_res) and not contracts.STATIC_EXT_RE.search(apath):
                if (route_sig := apath + (f"?{a_sp.query}" if a_sp.query else "")) != cur_path:
                    internal_routes.add(route_sig)
    signals["internal_route_count"] = len(internal_routes)
    return signals

def _has_authenticated_app_structure(raw_text, origin, page_url, identity=None) -> bool:
    sig = _inspect_authenticated_html_signals(raw_text, origin, page_url)
    return bool(sig["has_logout"] or sig["has_app_frame"] or sig["internal_route_count"] >= 5)

def _is_active_html_login_gate(raw_text, origin, page_url) -> bool:
    if not isinstance(raw_text, str) or not raw_text.strip():
        return False
    if len(raw_text) <= 16384:
        for cand in _iter_html_client_redirect_targets(raw_text):
            try:
                if _is_auth_redirect_location(origin, urljoin(page_url, cand)):
                    return True
            except ValueError:
                continue
    sample = raw_text[:131072]
    sig = _inspect_authenticated_html_signals(sample, origin, page_url)
    has_strong_chrome = bool(sig["has_logout"] or sig["has_app_frame"])
    for fm in _HTML_FORM_WITH_PASSWORD_RE.finditer(sample):
        if not (pw_inputs := _HTML_PASSWORD_INPUT_RE.findall(fm.group(2) or "")):
            continue
        act_m = _HTML_FORM_ACTION_ATTR_RE.search(fm.group(1) or "")
        raw_act = (act_m.group(1) if act_m and act_m.group(1) is not None else (act_m.group(2) if act_m else "")) or ""
        try:
            act_path = urlsplit(urljoin(page_url, raw_act)).path or ""
        except ValueError:
            act_path = ""
        if not (has_strong_chrome and _HTML_PASSWORD_CHANGE_PATH_RE.search(act_path) and len(pw_inputs) >= 2):
            return True
    return bool(_HTML_LOGIN_SHELL_RE.search(sample) and not has_strong_chrome)

def _verify_html_anon_control(origin, identity, session, url, auth_text, timeout, *, for_subject: bool, _send_fn=None):
    hdrs, cookies = materialise(session if isinstance(session, dict) else {})
    if not hdrs and not cookies:
        return False, "html_no_session_material"
    try:
        with _client(origin, identity, session={}) as anon_client:
            anon_resp = (_send_fn if callable(_send_fn) else _send_auth_request)(anon_client, origin, "GET", url, timeout=timeout)
            anon_status = getattr(anon_resp, "status_code", None)
            if not isinstance(anon_status, int) or isinstance(anon_status, bool):
                return False, "html_anon_control_inconclusive:missing_status"
            if anon_status in (401, 403):
                return True, None
            if anon_status in (301, 302, 303, 307, 308):
                loc = header_value(getattr(anon_resp, "headers", None), "Location")
                if not isinstance(loc, str) or not loc.strip():
                    return False, f"html_anon_control_inconclusive:{anon_status}_no_location"
                return (True, None) if _is_auth_redirect_location(origin, loc) else (False, f"html_anon_control_inconclusive:{anon_status}_non_auth_redirect")
            if 200 <= anon_status < 300:
                anon_text = _response_text(anon_resp)
                if for_subject and _extract_verified_html_subject(anon_text, header_value(getattr(anon_resp, "headers", None), "Content-Type"), identity) is not None:
                    return False, "html_public_without_session"
                if auth_text.strip() and anon_text.strip() == auth_text.strip():
                    return False, "html_identical_to_anonymous"
                if (_HTML_LOGIN_SHELL_RE.search(anon_text) and not _HTML_LOGIN_SHELL_RE.search(auth_text)) if for_subject else _is_active_html_login_gate(anon_text, origin, url):
                    return True, None
                return False, "html_anon_control_inconclusive:200"
            return False, f"html_anon_control_inconclusive:{anon_status}"
    except Exception as exc:                                      # noqa: BLE001
        return False, f"html_anon_control_error:{type(exc).__name__}"

def _verify_session_gated_html_access(origin, identity, session, url, auth_text, content_type, timeout, *, _send_fn=None):
    if not isinstance(auth_text, str) or not auth_text.strip() or ("html" not in str(content_type or "").lower() and not auth_text.lstrip().startswith("<")):
        return False, None
    if _is_active_html_login_gate(auth_text, origin, url):
        return False, "html_still_login_gate"
    sig = _inspect_authenticated_html_signals(auth_text, origin, url)
    if not (sig["has_logout"] or sig["has_app_frame"]):
        if _HTML_UNAUTH_DENIAL_TEXT_RE.search(_html.unescape(_HTML_TAG_STRIP_RE.sub(" ", auth_text[:32768]))):
            return False, "html_unauth_denial_page"
        if sig["internal_route_count"] < 5:
            return False, None
    return _verify_html_anon_control(origin, identity, session, url, auth_text, timeout, for_subject=False, _send_fn=_send_fn)

def verify(origin, session, identity, timeout=8, *, capture=None, require_subject=False, _send_fn=None, _bootstrap_mode: str = ""):
    """按顺序只读探测候选受控端点；首个同时满足 200 且带身份标记的端点即通过。"""
    if isinstance(capture, dict):
        capture.clear()
    result = {"ok": False, "url": None, "status": None, "signal": "no controlled identity read recorded"}
    if not isinstance(identity, dict):
        result["signal"] = "invalid identity record (%s)" % type(identity).__name__
        return result
    urls, seen_urls, tried, want_origin = [], set(), [], _origin(origin)

    def _add_candidate(raw_val, label):
        if raw_val is not None:
            if not isinstance(raw_val, str):
                tried.append(f"<invalid {label}: {type(raw_val).__name__}>")
            elif (cand := raw_val.strip()) and cand not in seen_urls:
                seen_urls.add(cand)
                urls.append(cand)

    def _fill_capture(raw_b, ct):
        if isinstance(capture, dict) and isinstance(raw_b, (bytes, bytearray)):
            try:
                capture.update(raw_body=bytes(raw_b), content_type=ct)
            except Exception:                                     # noqa: BLE001
                capture.clear()

    loc_hint = None
    if isinstance(session, dict) and (loc_hint_raw := session.get("location_hint")) is not None:
        if not isinstance(loc_hint_raw, str):
            tried.append(f"<invalid location_hint: {type(loc_hint_raw).__name__}>")
        elif (hint := loc_hint_raw.strip()) and want_origin:
            try:
                resolved = urljoin(want_origin + "/", hint)
                loc_hint = resolved if _origin(resolved) == want_origin else None
            except ValueError:
                tried.append("<invalid location_hint: ValueError>")

    if loc_hint and not any(identity.get(k) for k in ("verification_urls", "verification_url", "verify_url")):
        _add_candidate(loc_hint, "location_hint")
    for key in ("verification_urls", "verification_url", "verify_url"):
        if (value := identity.get(key)) is not None:
            if isinstance(value, str):
                _add_candidate(value, key)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    _add_candidate(item, key)
            else:
                tried.append(f"<invalid {key}: {type(value).__name__}>")
    if loc_hint:
        _add_candidate(loc_hint, "location_hint")
    if isinstance(ver_rec := identity.get("verified"), dict):
        _add_candidate(ver_rec.get("url"), "verified.url")
    if not urls:
        if tried:
            result["signal"] = "no controlled read established identity (%s)" % "; ".join(tried[:4])
        return result

    fallback_hit = None
    for raw in urls:
        try:
            url = _url(origin, identity, raw)
            with _client(origin, identity, session) as client:
                response = (_send_fn if callable(_send_fn) else _send_auth_request)(client, origin, "GET", url, timeout=timeout)
                if response is None:
                    tried.append(f"{raw} → budget_exhausted")
                    break
                headers = getattr(response, "headers", None)
                if is_attachment(headers):
                    tried.append(f"{raw} → attachment")
                    continue
                status, content_type, raw_text = int(getattr(response, "status_code", 0) or 0), header_value(headers, "Content-Type"), _response_text(response)
                if _bootstrap_mode == "cookie":
                    if status in (401, 403):
                        tried.append(f"{raw} → {status}")
                        continue
                    if status in (301, 302, 303, 307, 308):
                        loc_res = _same_origin_loc(headers, url, want_origin)
                        if not loc_res or _is_auth_redirect_location(origin, loc_res):
                            tried.append(f"{raw} → auth_redirect")
                            continue
                        return {"ok": True, "url": url, "status": status, "signal": "bootstrap cookie redirect ok"}
                    if 200 <= status < 300 and "<" in raw_text and _is_active_html_login_gate(raw_text, origin, url):
                        tried.append(f"{raw} → html_still_login_gate")
                        continue
                    return {"ok": True, "url": url, "status": status, "signal": "bootstrap cookie read ok"}
                body = _json_from_resp(response, raw_text, default=None)
                subject = _extract_verified_subject(body, identity)
                html_reject_reason, html_gated_ok, usable_200_ok = None, False, False
                if subject is None and _bootstrap_mode == "usable_200" and status == 200:
                    import evidence_assert as _ea
                    usable_200_ok = bool(_ea.auth_content_usable(raw_text, content_type)[0])
                elif subject is None and body is None and 200 <= status < 300:
                    if (html_cand := _extract_verified_html_subject(raw_text, content_type, identity)) is not None:
                        dep_ok, dep_why = _verify_html_anon_control(origin, identity, session, url, raw_text, timeout, for_subject=True, _send_fn=_send_fn)
                        if dep_ok:
                            subject = html_cand
                        else:
                            html_reject_reason = dep_why
                    elif not require_subject and _ssr_html_verify_enabled():
                        gated_ok, gated_why = _verify_session_gated_html_access(origin, identity, session, url, raw_text, content_type, timeout, _send_fn=_send_fn)
                        html_gated_ok, html_reject_reason = bool(gated_ok), (gated_why if not gated_ok and gated_why else html_reject_reason)
                matched = (subject is not None) if require_subject else (subject is not None or html_gated_ok or usable_200_ok or _matches_identity(body, identity))
                if not (200 <= status < 300 and matched):
                    tried.append(f"{raw} → {html_reject_reason or status}")
                    continue
                raw_bytes = getattr(response, "content", None)
            if subject is None and not require_subject:
                if fallback_hit is None:
                    fallback_hit = (url, status, raw_bytes, content_type, "session-gated HTML access verified" if html_gated_ok else "body contains identity flag")
                continue
            if isinstance(subject, dict) and isinstance(session, dict) and (echo := _echo_from_subject(subject)):
                session["claims_echo"] = {**(session["claims_echo"] if isinstance(session.get("claims_echo"), dict) else {}), **echo}
            _fill_capture(raw_bytes, content_type)
            return {"ok": True, "url": url, "status": status, "signal": "body contains identity flag"}
        except Exception as exc:                                  # noqa: BLE001
            tried.append(f"{raw} → {type(exc).__name__}")
    if fallback_hit is not None:
        fb_url, fb_status, fb_bytes, fb_ct, fb_sig = fallback_hit
        _fill_capture(fb_bytes, fb_ct)
        return {"ok": True, "url": fb_url, "status": fb_status, "signal": fb_sig}
    result["signal"] = "no controlled read established identity (%s)" % "; ".join(tried[:4])
    return result

def materialise(session):
    _remember(session)
    headers = {str(hk): hv for hk, hv in (session.get("headers") or {}).items() if isinstance(hv, str) and hv and hv != "<redacted>"}
    if session.get("bearer") and session["bearer"] != "<redacted>":
        headers.setdefault("Authorization", "Bearer " + session["bearer"])
    return headers, [{k: c[k] for k in ("name", "value", "domain", "path", "secure", "expires") if k in c} for c in session.get("cookies", [])]

_URL_IN_TEXT_RE = re.compile(r"""https?://[^\s"'<>()`（），。；：！？、【】\[\]{}]+""")
_URL_OR_QUOTED_REF_RE = re.compile(r"""https?://[^\s"'<>()`（），。；：！？、【】\[\]{}]+|(["'])([A-Za-z0-9_./\-~%?=&:#]{2,1024})\1""")
_STATIC_ROUTE_WORD_SEG_RE = re.compile(r"^(?:[A-Za-z][A-Za-z_\-]{0,15}|v\d{1,2})$")
_STATIC_ROUTE_SEG_V2_RE = re.compile(r"^(?:[A-Za-z][A-Za-z_\-]{0,31}|[vV]\d{1,3})$")
_STATIC_ROUTE_LOW_ALNUM_SEG_V2_RE = re.compile(r"^[a-z][a-z0-9_\-]{0,23}$")
_STATIC_ROUTE_FILE_SEG_V2_RE = re.compile(r"^(?:[A-Za-z][A-Za-z_\-]{0,31}|[a-z][a-z0-9_\-]{1,23}|[A-Za-z][A-Za-z0-9_\-]{0,23}(?:\.(?:min|bundle|chunk|prod|dev))+)\.(?:php\d?|phtml|html?|jsp|jspx|asp|aspx|do|action|cgi|js|mjs|cjs|css)$", re.I)
_LOW_ENTROPY_ROUTE_WORD_SECRET_RE = re.compile(r"^[A-Za-z]{1,15}(?:[_\-][A-Za-z]{1,10})?$")
_QUERY_PARAM_KEY_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-\[\].]{0,47}$")
_INTERNAL_REF_PREFIX_RE = re.compile(r"^(page|route|form|js|api):(/[^/\s].*)$", re.I)
_STANDALONE_REL_PATH_CHARS_RE = re.compile(r"^[A-Za-z0-9_./\-~%]+$")
_JSON_SECRET_KV_RE = re.compile(r'(?i)("(?:password|token|access_token|jwt|id_token|bearer|authorization|cookie_header|x-api-key|x-auth-token|api_key|apikey)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"')

def _url_static_path_redact_v2_enabled() -> bool:
    return os.environ.get("FX_URL_STATIC_PATH_REDACT_V2", "1").strip() != "0"

def _is_low_entropy_route_word_secret(s: str) -> bool:
    if not isinstance(s, str) or not (1 <= len(s) <= 15) or not _LOW_ENTROPY_ROUTE_WORD_SECRET_RE.fullmatch(s):
        return False
    letters = "".join(ch for ch in s if ch.isalpha())
    return bool(letters and (letters.islower() or letters.isupper() or s.istitle()))

def _contains_high_entropy_secret(s: str) -> bool:
    if not isinstance(s, str) or not s or not _SECRETS:
        return False
    if s in _SECRETS and not _is_low_entropy_route_word_secret(s):
        return True
    return any(isinstance(sec, str) and len(sec) >= 12 and not _is_low_entropy_route_word_secret(sec) and sec in s for sec in _SECRETS)

def _is_static_url_route_segment(seg: str) -> bool:
    if not isinstance(seg, str) or not seg:
        return True
    if not _url_static_path_redact_v2_enabled():
        return bool(seg.isdigit() or _STATIC_ROUTE_WORD_SEG_RE.fullmatch(seg))
    if _contains_high_entropy_secret(seg):
        return False
    if seg.isdigit():
        return True
    stem = seg.rsplit(".", 1)[0] if "." in seg else seg
    if stem in _SECRETS and not _is_low_entropy_route_word_secret(stem):
        return False
    if _STATIC_ROUTE_SEG_V2_RE.fullmatch(seg) or (_STATIC_ROUTE_LOW_ALNUM_SEG_V2_RE.fullmatch(seg) and sum(ch.isdigit() for ch in seg) <= 2):
        return True
    return bool(_STATIC_ROUTE_FILE_SEG_V2_RE.fullmatch(seg) and sum(ch.isdigit() for ch in stem) <= 2)

def _redact_plain_str_with_secrets(s: str, *, ctf_mode: bool, flag_regex=None) -> str:
    for secret in sorted(_SECRETS, key=len, reverse=True):
        if not (ctf_mode and _has_ctf_flag_shape(secret, profile="ctf", flag_regex=flag_regex)):
            s = s.replace(secret, "<redacted>")
    return s

def _redact_url_path_segment(seg: str, *, ctf_mode: bool, flag_regex=None) -> str:
    if not _url_static_path_redact_v2_enabled():
        return _redact_plain_str_with_secrets(seg, ctf_mode=ctf_mode, flag_regex=flag_regex)
    out = seg
    for secret in sorted(_SECRETS, key=len, reverse=True):
        if not isinstance(secret, str) or not secret or (ctf_mode and _has_ctf_flag_shape(secret, profile="ctf", flag_regex=flag_regex)):
            continue
        if out == secret:
            return "<redacted>"
        out = re.sub(r"(?<![A-Za-z0-9])" + re.escape(secret) + r"(?![A-Za-z0-9])", "<redacted>", out) if len(secret) < 12 and secret.isalnum() else out.replace(secret, "<redacted>")
    return out

def _looks_like_standalone_relative_url(text: str) -> bool:
    if not isinstance(text, str) or not text or len(text) > 1024 or any(ch.isspace() for ch in text) or text.startswith("//"):
        return False
    if any(isinstance(sec, str) and "/" in sec and sec in text for sec in _SECRETS):
        return False
    try:
        sp = urlsplit(text)
    except ValueError:
        return False
    if sp.scheme or sp.netloc or not sp.path or not _STANDALONE_REL_PATH_CHARS_RE.fullmatch(sp.path):
        return False
    if sp.path.startswith("/"):
        return True
    if "/" in sp.path:
        return bool((first_seg := sp.path.split("/", 1)[0]) in (".", "..") or _is_static_url_route_segment(first_seg))
    return bool(_STATIC_ROUTE_FILE_SEG_V2_RE.fullmatch(sp.path))

def _redact_url_query(raw_query: str, *, ctf_mode: bool, flag_regex=None, depth: int = 0) -> str:
    if not raw_query:
        return ""
    if not _url_static_path_redact_v2_enabled() or depth > 2:
        return _redact_plain_str_with_secrets(raw_query, ctf_mode=ctf_mode, flag_regex=flag_regex)
    out_pairs: list[str] = []
    for part in raw_query.split("&"):
        if "=" not in part:
            out_pairs.append(_redact_plain_str_with_secrets(part, ctf_mode=ctf_mode, flag_regex=flag_regex))
            continue
        raw_k, raw_v = part.split("=", 1)
        k_dec, v_dec = _uunquote(raw_k), (_uunquote(raw_v) if raw_v else "")
        safe_k = raw_k if (_QUERY_PARAM_KEY_IDENT_RE.fullmatch(k_dec) and not _contains_high_entropy_secret(k_dec)) else _redact_plain_str_with_secrets(raw_k, ctf_mode=ctf_mode, flag_regex=flag_regex)
        was_pct, is_http_v = bool("%2F" in raw_v.upper() or "%3A" in raw_v.upper()), (v_dec.lower().startswith(("http://", "https://")) and bool(_URL_IN_TEXT_RE.fullmatch(v_dec)))
        if v_dec and not any(ch.isspace() for ch in v_dec) and (is_http_v or _looks_like_standalone_relative_url(v_dec)):
            red_v = (_redact_single_http_url if is_http_v else _redact_relative_url_ref)(v_dec, ctf_mode=ctf_mode, flag_regex=flag_regex, depth=depth + 1)
            safe_v = _uquote(red_v, safe="").replace("%3Credacted%3E", "<redacted>") if was_pct else red_v
        elif was_pct and v_dec != raw_v and (red_dec := _redact_plain_str_with_secrets(v_dec, ctf_mode=ctf_mode, flag_regex=flag_regex)) != v_dec:
            safe_v = _uquote(red_dec, safe="").replace("%3Credacted%3E", "<redacted>")
        else:
            safe_v = _redact_plain_str_with_secrets(raw_v, ctf_mode=ctf_mode, flag_regex=flag_regex)
        out_pairs.append(f"{safe_k}={safe_v}")
    return "&".join(out_pairs)

def _redact_split_url_parts(raw_u: str, sp, *, prefix: str = "", ctf_mode: bool, flag_regex=None, depth: int = 0) -> str:
    safe_segs = [seg if _is_static_url_route_segment(seg) else _redact_url_path_segment(seg, ctf_mode=ctf_mode, flag_regex=flag_regex) for seg in sp.path.split("/")]
    safe_q = _redact_url_query(sp.query, ctf_mode=ctf_mode, flag_regex=flag_regex, depth=depth) if sp.query else ""
    safe_f = _redact_plain_str_with_secrets(sp.fragment, ctf_mode=ctf_mode, flag_regex=flag_regex) if sp.fragment else ""
    rebuilt = prefix + "/".join(safe_segs)
    if safe_q or "?" in raw_u.split("#", 1)[0]:
        rebuilt += f"?{safe_q}"
    return f"{rebuilt}#{safe_f}" if (safe_f or "#" in raw_u) else rebuilt

def _redact_relative_url_ref(raw_ref: str, *, ctf_mode: bool, flag_regex=None, depth: int = 0) -> str:
    return _redact_split_url_parts(raw_ref, urlsplit(raw_ref), ctf_mode=ctf_mode, flag_regex=flag_regex, depth=depth)

def _redact_single_http_url(raw_u: str, *, ctf_mode: bool, flag_regex=None, depth: int = 0) -> str:
    try:
        sp = urlsplit(raw_u)
    except ValueError:
        sp = None
    if sp is not None and sp.scheme and sp.netloc and "@" not in sp.netloc:
        return _redact_split_url_parts(raw_u, sp, prefix=f"{sp.scheme}://{sp.netloc}", ctf_mode=ctf_mode, flag_regex=flag_regex, depth=depth)
    return _redact_plain_str_with_secrets(raw_u, ctf_mode=ctf_mode, flag_regex=flag_regex)

def _redact_str_preserving_static_urls(text: str, *, ctf_mode: bool, flag_regex=None) -> str:
    if not _SECRETS:
        return text
    v2_on = _url_static_path_redact_v2_enabled()
    if v2_on:
        if (m_ref := _INTERNAL_REF_PREFIX_RE.fullmatch(text)) and _looks_like_standalone_relative_url(m_ref.group(2)):
            return f"{m_ref.group(1)}:{_redact_relative_url_ref(m_ref.group(2), ctf_mode=ctf_mode, flag_regex=flag_regex)}"
        if _looks_like_standalone_relative_url(text):
            return _redact_relative_url_ref(text, ctf_mode=ctf_mode, flag_regex=flag_regex)
    low_t = text.lower()
    has_http, has_quote = ("http://" in low_t or "https://" in low_t), (v2_on and ('"' in text or "'" in text))
    if not has_http and not has_quote:
        return _redact_plain_str_with_secrets(text, ctf_mode=ctf_mode, flag_regex=flag_regex)
    out_parts, last = [], 0
    for m in (_URL_OR_QUOTED_REF_RE if has_quote else _URL_IN_TEXT_RE).finditer(text):
        if m.start() > last:
            out_parts.append(_redact_plain_str_with_secrets(text[last:m.start()], ctf_mode=ctf_mode, flag_regex=flag_regex))
        if has_quote and m.group(1) is not None:
            q, inner = m.group(1), m.group(2)
            out_parts.append(f"{q}{_redact_relative_url_ref(inner, ctf_mode=ctf_mode, flag_regex=flag_regex)}{q}" if _looks_like_standalone_relative_url(inner) else _redact_plain_str_with_secrets(m.group(0), ctf_mode=ctf_mode, flag_regex=flag_regex))
        else:
            raw_u, trail = m.group(0), ""
            while raw_u and raw_u[-1] in ".,;:!?)]}，。；：":
                trail, raw_u = raw_u[-1] + trail, raw_u[:-1]
            out_parts.append(_redact_single_http_url(raw_u, ctf_mode=ctf_mode, flag_regex=flag_regex) + trail)
        last = m.end()
    if last < len(text):
        out_parts.append(_redact_plain_str_with_secrets(text[last:], ctf_mode=ctf_mode, flag_regex=flag_regex))
    return "".join(out_parts)

def redact_slice(text, limit: int, *, remember: bool = False, profile=None, flag_regex=None) -> str:
    if not (raw := str(text or "")) or limit <= 0:
        return ""
    red = str(redact(raw[:max(limit + 256, limit)], remember=remember, profile=profile, flag_regex=flag_regex) or "")
    if len(red) <= limit:
        return red
    cut = red[:limit]
    if (lt_idx := cut.rfind("<")) != -1 and ">" not in cut[lt_idx:] and red[lt_idx:].lower().startswith("<redacted"):
        if (end_gt := red.find(">", lt_idx)) != -1 and (end_gt - lt_idx) <= 80:
            return cut[:lt_idx] + "<redacted>"
    return cut

def redact(context, *, preserve_identity=True, profile=None, flag_regex=None, remember: bool = True):
    """复制并清理结构化秘密与已知秘密的字符串回显，保留身份、origin 与 Cookie 名称/安全属性。"""
    ctf_mode = _parsers.is_ctf_profile(profile)
    if remember:
        _remember(context, profile=profile, flag_regex=flag_regex)
    kw = {"preserve_identity": preserve_identity, "profile": profile, "flag_regex": flag_regex, "remember": remember}
    if isinstance(context, dict):
        out = {}
        for key, value in context.items():
            low = str(key).lower()
            if ctf_mode and low == "ctf_flag_value" and isinstance(value, str):
                out[key] = value
            elif low == "cookie":
                out[key] = (_sanitize_cookie_header(value, profile=profile, flag_regex=flag_regex, remember=remember) if "=" in value else redact(value, **kw)) if isinstance(value, str) else "<redacted>"
            elif low == "set-cookie":
                out[key] = sanitize_set_cookie_header(value, profile=profile, flag_regex=flag_regex, remember=remember) if isinstance(value, str) else ([sanitize_set_cookie_header(v, profile=profile, flag_regex=flag_regex, remember=remember) if isinstance(v, str) else redact(v, **kw) for v in value] if isinstance(value, list) else "<redacted>")
            elif low in _SECRET_DICT_KEYS or (low == "value" and "name" in context):
                out[key] = value if _has_ctf_flag_shape(value, profile=profile, flag_regex=flag_regex) else "<redacted>"
            elif low in ("headers", "__evidence_headers__") and isinstance(value, dict):
                out[key] = {
                    hk: (sanitize_set_cookie_header(hv, profile=profile, flag_regex=flag_regex, remember=remember) if (hkl := str(hk).lower()) == "set-cookie" and isinstance(hv, str)
                         else (_sanitize_cookie_header(hv, profile=profile, flag_regex=flag_regex, remember=remember) if hkl == "cookie" and isinstance(hv, str)
                               else (hv if (_is_non_secret_header_key(hkl) or _has_ctf_flag_shape(hv, profile=profile, flag_regex=flag_regex)) else "<redacted>")))
                    for hk, hv in value.items()
                }
            elif low == "fields" and isinstance(value, dict):
                pkey = context.get("password_key", "password")
                out[key] = {k: "<redacted>" if k == pkey else redact(v, **kw) for k, v in value.items()}
            elif preserve_identity and low in ("identity_id", "identity_used", "identity_contrast", "origin"):
                out[key] = copy.deepcopy(value)
            else:
                out[key] = redact(value, **kw)
        return out
    if isinstance(context, (list, tuple)):
        return [redact(v, **kw) for v in context]
    if isinstance(context, str):
        s = _redact_str_preserving_static_urls(context, ctf_mode=ctf_mode, flag_regex=flag_regex)
        s = _JSON_SECRET_KV_RE.sub(lambda m: m.group(0) if _has_ctf_flag_shape(m.group(2), profile=profile, flag_regex=flag_regex) else f'{m.group(1)}"<redacted>"', s)
        s = re.sub(r'(?i)("cookie"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"', lambda m: f'{m.group(1)}"{_sanitize_cookie_header(m.group(2), profile=profile, flag_regex=flag_regex, remember=remember) if "=" in m.group(2) else m.group(2)}"', s)
        s = re.sub(r'(?i)("set-cookie"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"', lambda m: f'{m.group(1)}"{sanitize_set_cookie_header(m.group(2), profile=profile, flag_regex=flag_regex, remember=remember)}"', s)
        s = re.sub(r"(?i)(shared\s+password\s*[:=]?\s*)[^\s<>]+", r"\1<redacted>", s)
        s = re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", "<redacted>", s)
        import confidentiality as _conf
        if _conf.redact_prefix_keys_enabled():
            s = _conf.VENDOR_PREFIX_TOKEN_RE.sub(
                lambda m: m.group(0) if (_has_ctf_flag_shape(m.group(0), profile=profile, flag_regex=flag_regex) or any(w in m.group(0).lower() for w in ("example", "placeholder", "xxxx", "changeme"))) else "<redacted>",
                s,
            )
        return re.sub(r"(?i)Bearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer <redacted>", s)
    return copy.deepcopy(context)

def _is_verified_record(ver):
    if not isinstance(ver, dict) or ver.get("ok") is False:
        return False
    return True if ver.get("ok") is True else (isinstance(st := ver.get("status"), int) and 200 <= st < 300)

def _usable_cookies(cookies):
    return [c for c in cookies if isinstance(c, dict) and str(c.get("name") or "").strip() and isinstance(val := c.get("value"), str) and val and val != "<redacted>"] if isinstance(cookies, list) else []

def is_dead_auto_discovered_identity(item) -> bool:
    if not isinstance(item, dict) or str(item.get("source") or "").strip() not in ("js-discovered", "page-documented") or _is_verified_record(item.get("verified")):
        return False
    sess = item.get("session") if isinstance(item.get("session"), dict) else {}
    hdrs_m, cookies_m = materialise(sess)
    return False if (hdrs_m or cookies_m) else bool(item.get("login_failure_reason") or not sess)

def _is_likely_admin_only_identity(item: dict) -> bool:
    if not isinstance(item, dict):
        return False
    sess = item.get("session") if isinstance(item.get("session"), dict) else {}
    echo = sess.get("claims_echo") if isinstance(sess.get("claims_echo"), dict) else {}
    claims = item.get("claims") if isinstance(item.get("claims"), dict) else {}
    if role_val := str(echo.get("role") or claims.get("role") or item.get("role") or "").strip():
        return bool(_ADMIN_ONLY_ROLE_RE.fullmatch(role_val))
    if _ADMIN_ONLY_ROLE_RE.fullmatch(str(item.get("identity_id") or "").strip()):
        return True
    if lg_url := str((item.get("login") if isinstance(item.get("login"), dict) else {}).get("url") or "").strip():
        try:
            return bool(_ADMIN_LOGIN_NAMESPACE_RE.search(urlsplit(lg_url).path or ""))
        except ValueError:
            pass
    return False

def auth_capability_summary(auth_ctx, origin=None):
    """汇总当前源站可用认证能力，区分多身份/单身份/可恢复身份/无会话站点。"""
    origin_filter_given = origin is not None and bool(str(origin).strip())
    want_origin = _origin(origin) if origin_filter_given else None
    if origin_filter_given and not want_origin:
        return {"mode": "stateless_or_none", "verified_identities": [], "recoverable_identities": [], "configured_identities": [],
                "has_jwt": False, "has_cookie_session": False, "unprotected_cookie_session": False, "has_non_admin_actor": False,
                "cookie_identities": [], "bearer_only_identities": [], "cookie_attrs": []}
    verified_ids, recoverable_ids, configured_ids = [], [], []
    seen_ver, seen_rec, seen_cfg = set(), set(), set()
    has_jwt = has_cookie_session = has_non_admin_actor = False
    cookie_ids, bearer_only_ids, cookie_attrs = [], [], []
    if isinstance(auth_ctx, dict):
        ctx_origin = _origin(auth_ctx["origin"]) if isinstance(auth_ctx.get("origin"), str) and auth_ctx.get("origin") else None
        for item in (auth_ctx.get("identities") if isinstance(auth_ctx.get("identities"), (list, tuple)) else ()):
            if not isinstance(item, dict) or is_dead_auto_discovered_identity(item):
                continue
            if not (iid := str(item.get("identity_id") or "").strip()) or iid.lower() == "anonymous":
                continue
            if want_origin and (_origin(item["origin"]) if item.get("origin") else ctx_origin) != want_origin:
                continue
            if iid not in seen_cfg:
                seen_cfg.add(iid)
                configured_ids.append(iid)
            sess = item.get("session") if isinstance(item.get("session"), dict) else {}
            bearer, cookies = sess.get("bearer"), _usable_cookies(sess.get("cookies"))
            hdrs = sess.get("headers") if isinstance(sess.get("headers"), dict) else {}
            has_material = bool((isinstance(bearer, str) and bearer and bearer != "<redacted>") or cookies
                                or any(isinstance(k, str) and k.strip().lower() not in _NON_SECRET_HEADER_KEYS and isinstance(v, str) and v and v != "<redacted>" for k, v in hdrs.items()))
            has_login = isinstance(item.get("login"), dict) and bool(item["login"].get("url"))
            if _is_verified_record(item.get("verified")) and has_material:
                has_non_admin_actor = has_non_admin_actor or (not _is_likely_admin_only_identity(item))
                if iid not in seen_ver:
                    seen_ver.add(iid)
                    verified_ids.append(iid)
                    if iid in seen_rec:
                        seen_rec.discard(iid)
                        recoverable_ids[:] = [x for x in recoverable_ids if x != iid]
                has_jwt = has_jwt or (isinstance(bearer, str) and bearer.count(".") == 2)
                if cookies:
                    has_cookie_session = True
                    if iid not in cookie_ids:
                        cookie_ids.append(iid)
                    cookie_attrs.extend({"name": str(c["name"]), "secure": bool(c.get("secure", False)), "httponly": bool(c.get("httponly", False)), "samesite": c.get("samesite")} for c in cookies)
                elif (bearer or hdrs) and iid not in bearer_only_ids:
                    bearer_only_ids.append(iid)
            elif (has_login or has_material) and iid not in seen_ver and iid not in seen_rec:
                has_non_admin_actor = has_non_admin_actor or (not _is_likely_admin_only_identity(item))
                seen_rec.add(iid)
                recoverable_ids.append(iid)

    mode = "verified_multi_actor" if len(verified_ids) >= 2 else ("verified_single_actor" if len(verified_ids) == 1 else ("recoverable_auth" if recoverable_ids else "stateless_or_none"))
    non_sess = _non_session_cookie_names()
    sess_cookie_attrs = [c for c in cookie_attrs if isinstance(c, dict) and str(c.get("name") or "").strip().lower() not in non_sess]
    return {"mode": mode, "verified_identities": verified_ids, "recoverable_identities": recoverable_ids, "configured_identities": configured_ids,
            "has_jwt": has_jwt, "has_cookie_session": has_cookie_session,
            "unprotected_cookie_session": bool(has_cookie_session and ((not cookie_attrs) or any(str(c.get("samesite") or "").strip().lower() not in ("strict", "lax") for c in sess_cookie_attrs))),
            "has_non_admin_actor": has_non_admin_actor, "cookie_identities": cookie_ids, "bearer_only_identities": bearer_only_ids, "cookie_attrs": cookie_attrs}

_ROLE_CLAIM_KEYS = ("role", "user_role", "account_role", "account_type", "accountType", "userType")
_ADMIN_FLAG_KEYS = ("is_admin", "is_superuser", "is_staff", "superuser", "admin")
_TEAM_CLAIM_KEYS = ("team", "tenant", "tenant_id", "org", "organization", "workspace", "department")

def _first_text_claim(claims, keys):
    return next((str(val).strip() for key in keys if not isinstance(val := claims.get(key), bool) and isinstance(val, (str, int)) and str(val).strip()), None)

def _role_claim(claims):
    if not isinstance(claims, dict):
        return None
    return "admin" if any(claims.get(f) is True for f in _ADMIN_FLAG_KEYS) else _first_text_claim(claims, _ROLE_CLAIM_KEYS)

def _team_claim(claims):
    return _first_text_claim(claims, _TEAM_CLAIM_KEYS) if isinstance(claims, dict) else None

def principal_echo_enabled():
    return os.environ.get("FX_PRINCIPAL_ECHO", "1") != "0"

def resolve_principal(identity):
    """解析一个身份的主体声明，返回 role/team 的值、来源、冲突与合并后的 claims。"""
    ident = identity if isinstance(identity, dict) else {}
    declared = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
    session = ident.get("session") if isinstance(ident.get("session"), dict) else {}
    echo = session.get("claims_echo") if isinstance(session.get("claims_echo"), dict) else {}
    echo_allowed = principal_echo_enabled()
    explicit_verify_failed = ("verified" in ident and ident.get("verified") is None) or (isinstance(ident.get("verified"), dict) and ident["verified"].get("ok") is False) or ident.get("verification_failed") is True
    echo_verified = bool(echo_allowed and echo and not explicit_verify_failed and (_is_verified_record(ident.get("verified")) or session.get("login_subject_verified") is True))
    observed = dict(echo) if echo_verified else {}
    conflicts, values, sources = [], {}, {}
    for field, getter in (("role", _role_claim), ("team", _team_claim)):
        dv, ov = getter(declared), getter(observed)
        if dv and ov and str(dv).casefold() != str(ov).casefold():
            conflicts.append({"field": field, "values": [str(dv), str(ov)], "sources": ["claims", "session_echo"]})
        values[field], sources[field] = (str(dv).casefold(), "claims") if dv else ((str(ov).casefold(), "session_echo") if ov else (None, None))
    return {"role": values["role"], "team": values["team"], "role_source": sources["role"], "team_source": sources["team"],
            "claims": {**observed, **declared}, "conflicts": conflicts, "verified": bool(declared) or echo_verified, "echo_suppressed": bool(echo) and not echo_allowed}

def select_identity_record(identity_id, *, task_auth=None, auth_context=None, origin=None):
    """按「当前任务会话优先 → 同源约束 → 绝不以全局旧记录覆盖本次核验」选择主体记录。"""
    if not (iid := identity_id.strip() if isinstance(identity_id, str) else "") or iid == "anonymous":
        return None
    want_origin = _origin(origin) if isinstance(origin, str) and origin.strip() else ""

    def _pick_from(identities, default_origin="", sessions=None):
        if not isinstance(identities, (list, tuple)):
            return False, None
        saw_iid = False
        sess_o = sessions[iid].get("origin") if isinstance(sessions, dict) and isinstance(sessions.get(iid), dict) else ""
        fb_o = sess_o if isinstance(sess_o, str) and sess_o.strip() else default_origin
        for rec in identities:
            if isinstance(rec, dict) and rec.get("identity_id") == iid:
                saw_iid = True
                ro = _origin(raw_o) if isinstance(raw_o := (rec.get("origin") or fb_o), str) and raw_o.strip() else ""
                if not want_origin or not ro or ro == want_origin:
                    return True, rec
        return saw_iid, None

    if isinstance(task_auth, dict):
        saw, rec = _pick_from(task_auth.get("identities"), default_origin=task_auth["origin"] if isinstance(task_auth.get("origin"), str) else "",
                              sessions=task_auth.get("sessions") if isinstance(task_auth.get("sessions"), dict) else None)
        if saw:
            return rec
    if isinstance(auth_context, dict):
        return _pick_from(auth_context.get("identities"), default_origin=auth_context["origin"] if isinstance(auth_context.get("origin"), str) else "")[1]
    return None

_REOPENABLE_AUTH_FAILURES = frozenset({"auth_enforced", "auth_unavailable", "session_not_attached", "auth_setup_failed", "authentication_required", "auth_context_missing", "session_expired", "forbidden"})
_AUTHZ_LOW_PRIV_ATTACKS = frozenset({"idor", "func_authz", "unauth_access", "csrf", "mass_assignment", "state_change", "stale_session"})

def _normalize_hot_accounts_payload(source, want_origin):
    if isinstance(source, (str, os.PathLike)):
        with open(source, encoding="utf-8") as stream:
            raw = json.load(stream)
    else:
        raw = copy.deepcopy(source)
    out = []
    for iid, clean, has_pre in _parse_account_entries(raw, want_origin, source_tag="human-hot-inject", label="hot auth", allow_hot_envelope=True):
        rec = {"identity_id": iid, "origin": want_origin, "source": "human-hot-inject", "hot_injected": True, "hot_injected_at": state.now(), "verified": None,
               **{k: clean[k] for k in ("username", "password", "password_ref", "login", "claims", "identity_markers", "verification_urls") if k in clean}}
        if has_pre:
            sess, serr = build_seed_session(clean, want_origin)
            if serr or sess is None:
                raise ValueError("hot auth session error for %s: %s" % (iid, serr or "unknown"))
            rec["session"] = sess
        else:
            rec["session"] = {}
        out.append(rec)
    _remember(out)
    return out

def _upsert_identities_and_reopen(
    rundir, want_origin: str, recs: list[dict], *, reopen_blocked: bool = False, reopen_flag_key: str = "reopened_by_hot_auth",
    bind_non_authz_to: str | None = None, ckpt_list_key: str = "hot_injected_identities", ckpt_ts_key: str = "last_hot_auth_at", id_result_key: str = "injected_ids",
) -> dict:
    existing = load(rundir)
    if existing is None:
        ctx = {"version": 1, "origin": want_origin, "identities": []}
    elif _origin(existing.get("origin") or "") != want_origin:
        raise ValueError("existing l0_auth.json origin mismatch")
    else:
        ctx = copy.deepcopy(existing)
    by_id = {r["identity_id"]: i for i, r in enumerate(ctx["identities"]) if isinstance(r, dict) and r.get("identity_id")}
    changed_ids = []
    for rec in recs:
        iid = rec["identity_id"]
        changed_ids.append(iid)
        if iid in by_id:
            ctx["identities"][by_id[iid]] = rec
        else:
            by_id[iid] = len(ctx["identities"])
            ctx["identities"].append(rec)
    save(rundir, ctx)

    reopened_ids = []
    if reopen_blocked and changed_ids and isinstance(state.read(rundir, "l1"), list):
        att_by_tid: dict[str, list[tuple[str, bool]]] = {}
        for a in (atts_raw if isinstance(atts_raw := state.read(rundir, "l2_attempts"), list) else ()):
            if isinstance(a, dict) and isinstance(a.get("task_id"), str):
                att_by_tid.setdefault(a["task_id"], []).append((str(a.get("primary_failure") or a.get("error") or "").strip().lower(), bool(a.get("assert_passed"))))

        def _reopen_tasks(cur):
            out_tasks = []
            for t in cur or []:
                if not isinstance(t, dict):
                    out_tasks.append(t)
                    continue
                tid, pf, att_rows = t.get("task_id"), str(t.get("primary_failure") or t.get("error") or "").strip().lower(), (att_by_tid.get(t.get("task_id")) or [])
                if t.get("status") == "exhausted" and (pf in _REOPENABLE_AUTH_FAILURES or (bool(att_rows) and all((not ap) and (pfa in _REOPENABLE_AUTH_FAILURES) for pfa, ap in att_rows))):
                    nt = {**{k: v for k, v in t.items() if k not in ("defer_reason", "primary_failure", "error", "preflight")}, "status": "pending", reopen_flag_key: True}
                    if bind_non_authz_to and (atk_l := str(nt.get("attack") or "").strip().lower()) and atk_l not in _AUTHZ_LOW_PRIV_ATTACKS:
                        nt["preferred_identity_id"] = bind_non_authz_to
                    out_tasks.append(nt)
                    if tid:
                        reopened_ids.append(tid)
                else:
                    out_tasks.append(t)
            return out_tasks

        state.update(rundir, "l1", _reopen_tasks, default=[])

    prev_ckpt = state.read(rundir, "checkpoint")
    prev_rev = int(prev_ckpt.get("auth_revision") or 0) if isinstance(prev_ckpt, dict) else 0
    prev_list = list(prev_ckpt.get(ckpt_list_key) or []) if isinstance(prev_ckpt, dict) else []
    state.update_checkpoint(rundir, auth_revision=prev_rev + 1, **{ckpt_list_key: list(dict.fromkeys(prev_list + changed_ids)), ckpt_ts_key: state.now()})
    return {"ok": True, "origin": want_origin, id_result_key: changed_ids, "total_identities": len(ctx["identities"]), "auth_revision": prev_rev + 1, "reopened_task_ids": reopened_ids}

def _resolve_rundir_origin(rundir, target_origin, err_msg: str) -> tuple[str, dict]:
    meta = m if isinstance(m := state.read(rundir, "meta"), dict) else {}
    if not (want_origin := _origin(target_origin or meta.get("target") or "")) or "://" not in want_origin:
        raise ValueError(err_msg)
    return want_origin, meta

def hot_inject_auth(rundir, source, *, target_origin=None, verify_now=False, reopen_blocked=False):
    """向已有 rundir 热注入 Cookie / Bearer / 账号凭据（同源校验、0600 落盘、幂等合并）。"""
    want_origin, meta = _resolve_rundir_origin(rundir, target_origin, "invalid or missing target origin for hot auth injection")
    injected_recs = _normalize_hot_accounts_payload(source, want_origin)
    if verify_now:
        _apply_meta_scope(meta)
        for rec in injected_recs:
            has_login = bool((rec.get("login") or {}).get("url"))
            sess = rec.get("session") if isinstance(rec.get("session"), dict) else {}
            hdrs, cks = materialise(sess)
            if (hdrs or cks) and rec.get("verification_urls"):
                if (proof := verify(want_origin, sess, rec, require_subject=not has_login)).get("ok"):
                    rec["verified"] = proof
            elif has_login and (fresh := login(want_origin, rec)) is not None:
                rec["session"] = fresh
                proof = verify(want_origin, fresh, rec, require_subject=False)
                proof = proof if proof.get("ok") else (login_proof(fresh, rec) or proof)
                if proof.get("ok"):
                    rec["verified"] = proof
    return _upsert_identities_and_reopen(rundir, want_origin, injected_recs, reopen_blocked=reopen_blocked)

def maybe_ingest_hot_auth(rundir, *, target_origin=None, reopen_blocked=False):
    if not rundir or not os.path.isfile(hot_path := os.path.join(rundir, "hot_auth.json")):
        return None
    try:
        if os.path.getsize(hot_path) == 0:
            return None
    except OSError:
        return None
    res = hot_inject_auth(rundir, hot_path, target_origin=target_origin, reopen_blocked=reopen_blocked)
    os.replace(hot_path, archived := os.path.join(rundir, "hot_auth.ingested.json"))
    try:
        os.chmod(archived, 0o600)
    except OSError:
        pass
    return res

def register_derived_identity(rundir, identity_spec, *, target_origin=None, reopen_blocked=False):
    want_origin, _ = _resolve_rundir_origin(rundir, target_origin, "invalid or missing target origin for derived identity registration")
    recs = _normalize_hot_accounts_payload(identity_spec, want_origin)
    for rec in recs:
        rec.update(source="derived-artifact", derived_at=state.now())
        rec.pop("hot_injected", None)
        rec.pop("hot_injected_at", None)
    primary_iid = recs[0]["identity_id"] if recs else None
    return _upsert_identities_and_reopen(
        rundir, want_origin, recs, reopen_blocked=bool(reopen_blocked and primary_iid), reopen_flag_key="reopened_by_derived_auth",
        bind_non_authz_to=primary_iid, ckpt_list_key="derived_identities", ckpt_ts_key="last_derived_auth_at", id_result_key="registered_ids",
    )

_AUTO_REFRESH_META_LOCK = threading.RLock()
_AUTO_REFRESH_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_AUTO_REFRESH_STATE: dict[tuple[str, str], dict] = {}
_AUTO_REFRESH_MAX_PER_IDENTITY = 2
_AUTH_CRED_PATH_SEGMENTS = frozenset({"login", "signin", "sign-in", "token", "oauth", "authenticate", "session"})
_AUTH_CRED_USER_KEYS = frozenset({"username", "user", "email", "mail", "login", "account", "client_id", "phone", "mobile", "uid", "identifier", "sub"})
_AUTH_CRED_SECRET_KEYS = frozenset({"password", "passwd", "pwd", "pass", "client_secret"})

def auto_refresh_enabled() -> bool:
    return os.environ.get("FX_AUTH_AUTO_REFRESH", "1").strip() != "0"

def reset_auto_refresh_state() -> None:
    with _AUTO_REFRESH_META_LOCK:
        _AUTO_REFRESH_STATE.clear()

def _auto_refresh_lock_for(key: tuple[str, str]) -> threading.Lock:
    with _AUTO_REFRESH_META_LOCK:
        return _AUTO_REFRESH_LOCKS.setdefault(key, threading.Lock())

def _auth_material_fingerprint(obj) -> str:
    if not isinstance(obj, dict):
        return ""
    try:
        headers, cookies = materialise(obj)
    except Exception:                                             # noqa: BLE001
        return ""
    norm_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items() if isinstance(k, str) and isinstance(v, str) and v and v != "<redacted>"}
    norm_cookies = sorted((str(c.get("name") or ""), str(c.get("value") or ""), str(c.get("domain") or ""), str(c.get("path") or "/"), bool(c.get("secure")))
                          for c in (cookies or ()) if isinstance(c, dict) and c.get("name") and c.get("value") not in (None, "", "<redacted>"))
    return hashlib.sha1(json.dumps([norm_headers, norm_cookies], sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()

def _load_identity_record_for_refresh(origin, identity_id, rundir, material):
    if not (norm_origin := _origin(origin)):
        return None, None
    mat = material if isinstance(material, dict) else {}
    if mat.get("origin") and _origin(mat["origin"]) != norm_origin:
        return None, None
    ctx = None
    if rundir:
        try:
            ctx = load(rundir)
        except Exception:                                         # noqa: BLE001
            ctx = None
        if isinstance(ctx, dict) and _origin(ctx.get("origin") or "") == norm_origin:
            for ident in ctx.get("identities") or ():
                if isinstance(ident, dict) and str(ident.get("identity_id") or "").strip() == identity_id and _origin(ident.get("origin") or norm_origin) == norm_origin:
                    if not (_is_verified_record(ident.get("verified")) or mat.get("verified") is True):
                        return None, ctx
                    rec = {**copy.deepcopy(ident), "identity_id": identity_id, "origin": norm_origin}
                    if isinstance(mat_login := mat.get("login"), dict) and mat_login.get("url"):
                        rec["login"] = {**(rec.get("login") if isinstance(rec.get("login"), dict) else {}), **mat_login}
                    for k in ("password", "password_ref", "username", "claims", "verification_urls", "refresh_token", "refresh_url"):
                        if mat.get(k) is not None and rec.get(k) is None:
                            rec[k] = copy.deepcopy(mat[k])
                    return rec, ctx
    login_cfg = mat.get("login") if isinstance(mat.get("login"), dict) else {}
    has_rt = bool(str(mat.get("refresh_token") or ((mat.get("session") or {}).get("refresh_token") if isinstance(mat.get("session"), dict) else "") or "").strip())
    if (not login_cfg.get("url") and not has_rt) or mat.get("verified") is False or (login_cfg.get("url") and "://" in (lu := str(login_cfg["url"]).strip()) and _origin(lu) != norm_origin):
        return None, ctx
    return {"identity_id": identity_id, "origin": norm_origin, "login": copy.deepcopy(login_cfg),
            **{k: copy.deepcopy(mat[k]) for k in ("password", "password_ref", "username", "claims", "verification_urls", "refresh_token", "refresh_url", "session") if mat.get(k) is not None}}, ctx

def _payload_has_credentials(payload) -> bool:
    obj = payload.decode("utf-8", errors="ignore") if isinstance(payload, (bytes, bytearray)) else payload
    if isinstance(obj, str):
        if not (raw := obj.strip()):
            return False
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
            except Exception:                                     # noqa: BLE001
                return False
        elif "=" in raw:
            try:
                keys = {str(k).strip().lower() for k in parse_qs(raw, keep_blank_values=True)}
                return bool((keys & _AUTH_CRED_USER_KEYS) and (keys & _AUTH_CRED_SECRET_KEYS))
            except Exception:                                     # noqa: BLE001
                return False
        else:
            return False
    if not isinstance(obj, dict):
        return False
    keys = {k.strip().lower() for k in obj if isinstance(k, str)} | {nk.strip().lower() for v in obj.values() if isinstance(v, dict) for nk in v if isinstance(nk, str)}
    return bool((keys & _AUTH_CRED_USER_KEYS) and (keys & _AUTH_CRED_SECRET_KEYS))

def _login_cfg_matches_target(login_cfg, base_origin: str, req_origin: str, req_path: str) -> bool:
    if not isinstance(login_cfg, dict) or not isinstance(raw_url := login_cfg.get("url"), str) or not (raw_url := raw_url.strip()):
        return False
    if "://" in raw_url:
        if contracts.has_ambiguous_url_syntax(raw_url) or (co := _origin(raw_url)) != req_origin or (base_origin and co != base_origin):
            return False
        abs_url = raw_url
    else:
        if base_origin and base_origin != req_origin:
            return False
        try:
            abs_url = urljoin((base_origin or req_origin) + "/", raw_url)
        except ValueError:
            return False
        if _origin(abs_url) != req_origin:
            return False
    return (urlsplit(abs_url).path.rstrip("/").lower() or "/") == req_path

def is_auth_credential_endpoint(url, *, material=None, auth_ctx=None, payload=None) -> bool:
    if not isinstance(url, str) or not (raw := url.strip()) or contracts.has_ambiguous_url_syntax(raw) or not (req_origin := _origin(raw)):
        return False
    req_path = urlsplit(raw).path.rstrip("/").lower() or "/"
    if isinstance(material, dict) and (not (mat_o := _origin(material["origin"]) if material.get("origin") else "") or mat_o == req_origin):
        if _login_cfg_matches_target(material.get("login"), mat_o, req_origin, req_path):
            return True
    if isinstance(auth_ctx, dict) and _origin(auth_ctx.get("origin") or "") == req_origin:
        for ident in (auth_ctx.get("identities") if isinstance(auth_ctx.get("identities"), (list, tuple)) else ()):
            if isinstance(ident, dict) and (io := _origin(ident.get("origin") or auth_ctx.get("origin") or "")) == req_origin and _login_cfg_matches_target(ident.get("login"), io, req_origin, req_path):
                return True
    segs = [s for s in req_path.split("/") if s]
    return bool(segs and any(s in _AUTH_CRED_PATH_SEGMENTS for s in segs[-2:]) and _payload_has_credentials(payload))

def _refresh_via_token_grant(origin: str, rec: dict) -> dict | None:
    if not isinstance(rec, dict) or not (norm_orig := _origin(origin)):
        return None
    sess = rec.get("session") if isinstance(rec.get("session"), dict) else {}
    if not (rtok := str(rec.get("refresh_token") or sess.get("refresh_token") or "").strip()):
        return None
    raw_url = str(rec.get("refresh_url") or sess.get("refresh_url") or "").strip()
    for cand in ([raw_url] if raw_url else ["/oauth/token", "/api/auth/refresh", "/auth/refresh"]):
        if _origin(full_url := (cand if "://" in cand else urljoin(norm_orig + "/", cand))) != norm_orig:
            continue
        try:
            with _client(norm_orig, rec) as client:
                resp = _send_auth_request(client, norm_orig, "POST", full_url, data={"grant_type": "refresh_token", "refresh_token": rtok}, timeout=10)
            st, data = getattr(resp, "status_code", None), (resp.json() if isinstance(getattr(resp, "status_code", None), int) and 200 <= resp.status_code < 300 else None)
        except Exception:                                         # noqa: BLE001
            continue
        if isinstance(st, int) and 200 <= st < 300 and isinstance(data, dict) and (new_access := str(data.get("access_token") or data.get("token") or data.get("jwt") or "").strip()):
            new_refresh = str(data.get("refresh_token") or rtok).strip()
            _remember([new_access, new_refresh])
            return {"bearer": new_access, "headers": {"Authorization": f"Bearer {new_access}"}, "refresh_token": new_refresh,
                    "refresh_url": full_url, "cookies": copy.deepcopy(sess.get("cookies") or []), "token_source": "refresh_token_grant"}
    return None

def ensure_fresh_idempotency_headers(headers: dict | None) -> dict:
    out = dict(headers) if isinstance(headers, dict) else {}
    for hk in list(out):
        if isinstance(hk, str) and hk.lower() in ("idempotency-key", "x-idempotency-key", "x-request-nonce"):
            out[hk] = str(uuid.uuid4())
    return out

def observe_identity_response(
    origin, identity_id, status_code, *, material=None, rundir=None,
    max_attempts: int = _AUTO_REFRESH_MAX_PER_IDENTITY, request_url=None,
    is_credential_probe: bool = False, request_payload=None, auth_ctx=None,
):
    """记录身份响应并按「连续 2 次 401」单飞触发一次重新登录。"""
    if not auto_refresh_enabled() or not (norm_origin := _origin(origin)) or not (iid := str(identity_id or "").strip()) or iid == "anonymous":
        return None
    mat = material if isinstance(material, dict) else {}
    if mat.get("origin") and _origin(mat["origin"]) != norm_origin:
        return None
    key = (norm_origin, iid)
    with _auto_refresh_lock_for(key):
        ref_state = _AUTO_REFRESH_STATE.setdefault(key, {"attempts": 0, "generation": 0, "consecutive_401": 0, "latest_fingerprint": "", "latest_session": None, "retired_fingerprints": [], "last_error": ""})

        def _out(attempted: bool, refreshed: bool, reason: str, sess=None, single_flight: bool = False) -> dict:
            return {"refresh_attempted": attempted, "refreshed": refreshed, "session": copy.deepcopy(sess) if isinstance(sess, dict) else None,
                    "single_flight": single_flight, "attempts": int(ref_state.get("attempts") or 0), "reason": reason}

        try:
            st_code = int(status_code)
        except (TypeError, ValueError):
            st_code = None
        if is_credential_probe:
            return None
        if request_url is not None:
            probe_ctx = auth_ctx if isinstance(auth_ctx, dict) else None
            if is_auth_credential_endpoint(request_url, material=mat, auth_ctx=probe_ctx, payload=request_payload):
                return None
            if probe_ctx is None and rundir and st_code == 401:
                try:
                    disk_ctx = load(rundir)
                except Exception:                                 # noqa: BLE001
                    disk_ctx = None
                if is_auth_credential_endpoint(request_url, material=mat, auth_ctx=disk_ctx, payload=request_payload):
                    return None
        if st_code != 401:
            ref_state["consecutive_401"] = 0
            return None
        cur_fp, latest_fp, latest_sess = _auth_material_fingerprint(mat), str(ref_state.get("latest_fingerprint") or ""), ref_state.get("latest_session")
        if not isinstance(retired_fps := ref_state.get("retired_fingerprints"), list):
            retired_fps = ref_state["retired_fingerprints"] = []
        if int(ref_state.get("generation") or 0) > 0 and latest_fp and cur_fp and cur_fp != latest_fp and (not retired_fps or cur_fp in retired_fps) and isinstance(latest_sess, dict):
            return _out(False, True, "single_flight_reused", latest_sess, single_flight=True)

        ref_state["consecutive_401"] = int(ref_state.get("consecutive_401") or 0) + 1
        if ref_state["consecutive_401"] < 2:
            return None
        if int(ref_state.get("attempts") or 0) >= max(1, int(max_attempts)):
            ref_state["consecutive_401"] = 0
            return _out(False, False, "max_refresh_attempts_reached")
        rec, ctx = _load_identity_record_for_refresh(norm_origin, iid, rundir, mat)
        if rec is None:
            ref_state["consecutive_401"] = 0
            return _out(False, False, "identity_not_refreshable")

        ref_state["attempts"] = int(ref_state.get("attempts") or 0) + 1
        refresh_reason, fresh = "relogin_ok", (login(norm_origin, rec) if isinstance(rec.get("login"), dict) and rec["login"].get("url") else None)
        if not isinstance(fresh, dict) and isinstance(fresh_rt := _refresh_via_token_grant(norm_origin, rec), dict):
            fresh, refresh_reason = fresh_rt, "refresh_token_ok"
        if not isinstance(fresh, dict):
            ref_state["last_error"], ref_state["consecutive_401"] = str(rec.get("login_failure_reason") or "login_failed"), 0
            return _out(True, False, ref_state["last_error"])
        if _is_auth_redirect_location(norm_origin, fresh.get("location_hint")):
            ref_state["last_error"], ref_state["consecutive_401"] = "login_redirected_to_auth", 0
            return _out(True, False, "login_redirected_to_auth")
        has_vurls = any(rec.get(k) for k in ("verification_urls", "verification_url", "verify_url")) or (isinstance(rec.get("verified"), dict) and bool(rec["verified"].get("url")))
        if not login_proof(fresh, rec) and has_vurls and not (isinstance(v_res := verify(norm_origin, fresh, rec), dict) and v_res.get("ok")):
            ref_state["last_error"], ref_state["consecutive_401"] = "relogin_verification_failed", 0
            return _out(True, False, "relogin_verification_failed")

        if isinstance(ctx, dict) and rundir and _origin(ctx.get("origin") or "") == norm_origin:
            for ident in ctx.get("identities") or ():
                if isinstance(ident, dict) and str(ident.get("identity_id") or "").strip() == iid and _origin(ident.get("origin") or norm_origin) == norm_origin:
                    ident.update(session=copy.deepcopy(fresh), session_refreshed_at=state.now())
                    try:
                        save(rundir, ctx)
                    except Exception:                             # noqa: BLE001
                        pass
                    break
        if cur_fp and cur_fp not in retired_fps:
            retired_fps.append(cur_fp)
            del retired_fps[:-16]
        ref_state.update(generation=int(ref_state.get("generation") or 0) + 1, latest_session=copy.deepcopy(fresh),
                         latest_fingerprint=_auth_material_fingerprint(fresh), last_error="", consecutive_401=0)
        return _out(True, True, refresh_reason, fresh)

def self_bootstrap_enabled() -> bool:
    return os.environ.get("FX_AUTH_SELF_BOOTSTRAP", "1").strip() != "0"

_BOOT_REG_PATH_RE = re.compile(r"/(?:register|signup|sign-up|users?/basic|users?/create|create[-_]?user)(?:/|$)", re.I)
_BOOT_GENERIC_REG_PATH_RE = re.compile(r"/(?:users?|accounts?|members?|customers?)/?\Z", re.I)
_BOOT_REG_EXCLUDE_RE = re.compile(r"/(?:login|signin|sign-in|logout|token|otp|verify|reset|forgot|delete|remove|admin|oidc|oauth|jwt|search)(?:/|$)", re.I)
_BOOT_LOGIN_PATH_RE = re.compile(r"/(?:login|signin|sign-in|token|sessions?)(?:/|$)", re.I)
_BOOT_LOGIN_EXCLUDE_RE = re.compile(r"/(?:logout|admin|oidc|oauth|jku|x5u|jwk|kid|weak-key|hmac|otp)(?:/|$)", re.I)
_BOOT_GLOBAL_AUTH_LOGIN_RE = re.compile(r"\A/(?:api/)?(?:v\d+/)?(?:auth/)?(?:login|signin|token|sessions?)/?\Z", re.I)
_BOOT_GLOBAL_API_PREFIX_RE = re.compile(r"\A/(?:|(?:api|rest|graphql|gql|auth|users?|accounts?|members?|customers?)(?:/(?:v\d+|auth|users?|accounts?|members?|customers?|register|signup))?|v\d+)\Z", re.I)
_BOOT_VERIFY_PATH_RE = re.compile(r"/(?:user|users|me|profile|details|account|dashboard)(?:/|$)", re.I)
_BOOT_REDIRECT_ERR_QUERY_RE = re.compile(r"(?:^|[?&])(?:error|err|fail(?:ed|ure)?|invalid|exists|taken|denied)\b", re.I)
_BOOT_NON_AUTH_HEADERS = frozenset({"content-type", "accept", "user-agent", "origin", "referer", "host", "cookie", "content-length", "cache-control", "if-none-match", "if-modified-since", "x-requested-with", "accept-encoding", "connection"})
_BOOT_PRIV_KEYS = frozenset({"admin", "is_admin", "isadmin", "role", "roles", "permissions", "superuser", "is_superuser", "staff", "is_staff"})
_BOOT_USER_KEYS = ("email", "username", "user", "login")
_BOOT_PASS_KEYS = ("password", "passwd", "pwd", "pass", "pin")

def _boot_api_prefix(path: str) -> str:
    return "/" if len(segs := [s for s in str(path or "").split("/") if s]) <= 1 else ("/" + "/".join(segs[:2]).lower())

def _boot_prefers_form(ep: dict) -> bool:
    if not isinstance(ep, dict):
        return False
    rct, enc = str(ep.get("request_content_type") or ep.get("content_type") or "").split(";", 1)[0].strip().lower(), str(ep.get("encoding") or "").strip().lower()
    return True if (enc == "form" or "form-urlencoded" in rct) else (False if (enc == "json" or "json" in rct or isinstance(ep.get("body_skeleton"), dict)) else bool(ep.get("form_page")))

def _boot_has_explicit_encoding(ep: dict) -> bool:
    if not isinstance(ep, dict):
        return False
    rct, enc = str(ep.get("request_content_type") or "").split(";", 1)[0].strip().lower(), str(ep.get("encoding") or "").strip().lower()
    return bool(enc in ("form", "json") or "form-urlencoded" in rct or "json" in rct or isinstance(ep.get("body_skeleton"), dict) or ep.get("form_page"))

def _boot_form_fields(payload: dict) -> dict[str, str]:
    return {k: ("true" if v is True else ("false" if v is False else str(v))) for k, v in (payload or {}).items() if isinstance(k, str) and k and v is not None and not isinstance(v, (list, dict))}

def _boot_build_safe_payload(ep: dict, idx: int, *, uname: str, email: str, pw: str, digits: str) -> dict:
    sk = ep.get("body_skeleton") if isinstance(ep.get("body_skeleton"), dict) else {}
    bparams = [str(p) for p in (ep.get("body_params") or ()) if isinstance(p, str) and p.strip()]
    ptypes = ep.get("param_types") if isinstance(ep.get("param_types"), dict) else {}
    fixed = {"email": email, "username": uname, "user": uname, "login": uname, "password": pw, "passwd": pw, "pwd": pw, "pass": pw, "pin": "4829",
             "mobileno": f"98765{digits}", "phone": f"98765{digits}", "mobile": f"98765{digits}", "tel": f"98765{digits}", "phonenumber": f"98765{digits}"}
    payload: dict = {}
    for k in dict.fromkeys(list(sk) + bparams):
        kl, pt = k.strip().lower(), str(ptypes.get(k) or "").strip().lower()
        if kl == "id":
            continue
        if kl in _BOOT_PRIV_KEYS:
            payload[k] = "user" if kl == "role" else ([] if kl in ("roles", "permissions") else False)
        elif kl in fixed:
            payload[k] = fixed[kl]
        elif pt == "boolean" or isinstance(sk.get(k), bool):
            payload[k] = False
        elif pt in ("integer", "number"):
            payload[k] = 1 if pt == "integer" else 1.0
        elif pt == "array" or isinstance(sk.get(k), list):
            payload[k] = []
        elif pt == "object" or isinstance(sk.get(k), dict):
            payload[k] = {}
        else:
            payload[k] = f"px_{re.sub(r'[^a-z0-9_]', '', kl)[:12] or 'val'}_{idx}"
    skip_defs = {"id"} | _BOOT_PRIV_KEYS | set(_BOOT_USER_KEYS) | set(_BOOT_PASS_KEYS)
    for dk, dv in ((ep.get("form_defaults") if isinstance(ep.get("form_defaults"), dict) else {}).items()):
        if isinstance(dk, str) and dk.strip() and dk not in payload and isinstance(dv, (str, int, float, bool)) and dk.strip().lower() not in skip_defs:
            payload[dk] = dv
    return payload

def _boot_match_login_payload(login_ep: dict, *, uname: str, email: str, pw: str, eff_handle: str | None = None) -> dict:
    sk = login_ep.get("body_skeleton") if isinstance(login_ep.get("body_skeleton"), dict) else {}
    bparams = [str(p) for p in (login_ep.get("body_params") or ()) if isinstance(p, str) and p.strip()]
    handle = eff_handle if isinstance(eff_handle, str) and eff_handle.strip() else uname
    fixed = {"email": email, "username": handle, "user": handle, "login": handle, "password": pw, "passwd": pw, "pwd": pw, "pass": pw, "pin": "4829"}
    out = {k: fixed[k.strip().lower()] for k in dict.fromkeys(list(sk) + bparams) if k.strip().lower() in fixed}
    for dk, dv in ((login_ep.get("form_defaults") if isinstance(login_ep.get("form_defaults"), dict) else {}).items()):
        if isinstance(dk, str) and dk.strip() and dk not in out and isinstance(dv, (str, int, float, bool)) and dk.strip().lower() not in (_BOOT_USER_KEYS + _BOOT_PASS_KEYS):
            out[dk] = dv
    if not any(k.lower() in _BOOT_USER_KEYS for k in out):
        out["username"] = handle
    if not any(k.lower() in _BOOT_PASS_KEYS for k in out):
        out["password"] = pw
    return out

def auto_bootstrap_self_registered_identities(
    rundir: str, target_origin: str, endpoints: list[dict] | None = None,
    *, request_fn=None, max_requests: int = 16,
) -> dict:
    """无种子黑盒模式下基于 OpenAPI/L0 契约安全自注册最多 2 个非特权测试账号并复用 login/verify 提票入池。"""
    import inspect, resource_graph as _rg

    out: dict = {"registered_ids": [], "requests_made": 0, "skipped_reason": "", "errors": []}
    meta = m if (rundir and isinstance(m := state.read(rundir, "meta"), dict)) else {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    want_origin = _origin(target_origin or meta.get("target") or "")
    skip = (
        "disabled_by_env" if not self_bootstrap_enabled()
        else ("stateful_create_disabled" if os.environ.get("FX_STATEFUL_CREATE", "1").strip() == "0"
              else ("ctf_profile" if str(meta_cfg.get("profile") or "blackbox").strip().lower() == "ctf"
                    else ("strict_readonly" if meta_cfg.get("strict_readonly") is True
                          else ("invalid_origin" if not want_origin or "://" not in want_origin else ""))))
    )
    if skip:
        out["skipped_reason"] = skip
        return out
    try:
        cur_cap = auth_capability_summary(load(rundir), want_origin)
    except Exception:                                             # noqa: BLE001
        cur_cap = {"mode": "stateless_or_none"}
    if cur_cap.get("mode") != "stateless_or_none":
        out["skipped_reason"] = f"auth_mode:{cur_cap.get('mode')}"
        return out

    eff_max_reqs = max(1, min(16, int(max_requests or 16)))
    raw_eps = list(endpoints) if isinstance(endpoints, list) and endpoints else list(state.read(rundir, "l0") or [])
    bb = b if (rundir and isinstance(b := state.get_origin_blackboard(rundir, want_origin), dict)) else {}
    for bkey in ("endpoints", "routes"):
        raw_eps.extend(bep for bep in (bb.get(bkey) if isinstance(bb.get(bkey), list) else ()) if isinstance(bep, dict))

    merged_posts, get_eps, custom_hdrs, seen_hdrs_low = {}, [], [], set()

    def _collect_hdrs(items, bucket, seen_set, *, skip_authz: bool = False):
        for h in items or ():
            if isinstance(h, str) and (hs := h.strip()) and (hl := hs.lower()) not in _BOOT_NON_AUTH_HEADERS and (not skip_authz or hl != "authorization") and hl not in seen_set:
                seen_set.add(hl)
                bucket.append(hs)

    _collect_hdrs(bb.get("auth_headers"), custom_hdrs, seen_hdrs_low)
    for ep in raw_eps:
        if not isinstance(ep, dict) or not (raw_u := str(ep.get("url") or "").strip()) or _origin(raw_u) != want_origin:
            continue
        ep_m, ep_p = str(ep.get("method") or "GET").strip().upper(), contracts.url_path(raw_u)
        _collect_hdrs(ep.get("header_params"), custom_hdrs, seen_hdrs_low, skip_authz=True)
        if ep_m == "POST":
            prev = merged_posts.get(ep_p)
            ep_bp = list(ep.get("body_params") or ()) or (list(ep.get("params") or ()) if not ep.get("query_params") else [])
            ep_norm = dict(ep, body_params=ep_bp) if (ep_bp and not ep.get("body_params")) else dict(ep)
            ep_has_b, prev_has_b = bool(ep_norm.get("body_params") or isinstance(ep_norm.get("body_skeleton"), dict)), bool(prev and (prev.get("body_params") or isinstance(prev.get("body_skeleton"), dict)))
            if prev is None or (ep_has_b and not prev_has_b):
                if prev is not None:
                    ep_norm.update({ck: prev[ck] for ck in ("request_content_type", "content_type", "form_page", "form_defaults", "encoding") if not ep_norm.get(ck) and prev.get(ck)})
                merged_posts[ep_p] = ep_norm
            elif prev is not None and ep_has_b and prev_has_b:
                prev.update({ck: ep_norm[ck] for ck in ("request_content_type", "content_type", "form_page", "form_defaults", "encoding") if not prev.get(ck) and ep_norm.get(ck)})
                if mb := list(dict.fromkeys(list(prev.get("body_params") or ()) + list(ep_norm.get("body_params") or ()))):
                    prev["body_params"] = mb
        elif ep_m == "GET":
            get_eps.append(ep)

    reg_cands, login_cands = [], []
    for ep_p, ep in merged_posts.items():
        if _BOOT_LOGIN_PATH_RE.search(ep_p) and not _BOOT_LOGIN_EXCLUDE_RE.search(ep_p):
            login_cands.append((ep_p, ep))
        if not _BOOT_REG_EXCLUDE_RE.search(ep_p):
            bkeys = {str(k).strip().lower() for k in (list(ep.get("body_params") or ()) + list(ep["body_skeleton"] if isinstance(ep.get("body_skeleton"), dict) else ())) if isinstance(k, str)}
            if any(k in _BOOT_USER_KEYS for k in bkeys) and any(k in _BOOT_PASS_KEYS for k in bkeys):
                if _BOOT_REG_PATH_RE.search(ep_p) or _BOOT_GENERIC_REG_PATH_RE.search(ep_p):
                    reg_cands.append((0 if _BOOT_REG_PATH_RE.search(ep_p) else 1, ep_p, ep))
    if not reg_cands:
        out["skipped_reason"] = "no_registration_endpoint"
        return out
    reg_cands = sorted(reg_cands, key=lambda x: (x[0], len(x[1]), x[1]))[:3]

    accepts_form_kw = True
    if request_fn is None:
        _apply_meta_scope(meta)
    else:
        try:
            sig_p = inspect.signature(request_fn).parameters
            accepts_form_kw = "form_body" in sig_p or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_p.values())
        except (TypeError, ValueError):
            accepts_form_kw = False

    reqs_used, host, anon_ident = 0, (urlsplit(want_origin).hostname or ""), {"identity_id": "boot-probe", "origin": want_origin}

    def _client_send(client, orig, method, url, *, timeout=8, **req_kw):
        nonlocal reqs_used
        if reqs_used >= eff_max_reqs or _origin(url) != want_origin:
            return None
        reqs_used += 1
        out["requests_made"] = reqs_used
        if request_fn is None:
            return _send_auth_request(client, orig, method, url, timeout=timeout, **req_kw)
        hdrs = dict(client.headers or {})
        if ck_hdr := "; ".join(f"{c.name}={c.value}" for c in client.cookies):
            hdrs.setdefault("Cookie", ck_hdr)
        hdrs.update(req_kw.get("headers") or {})
        if "data" in req_kw and req_kw["data"] is not None and accepts_form_kw:
            raw_d = req_kw["data"]
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
            return request_fn(method, url, headers=hdrs, form_body=raw_d if isinstance(raw_d, str) else urlencode(_boot_form_fields(raw_d) if isinstance(raw_d, dict) else raw_d))
        if (jb := req_kw.get("json")) is not None:
            hdrs.setdefault("Content-Type", "application/json")
        return request_fn(method, url, headers=hdrs, json_body=jb)

    def _raw_call(method: str, url: str, *, headers=None, json_body=None, form_body=None):
        try:
            with _client(want_origin, anon_ident) as cl:
                kw = {"headers": dict(headers or {})}
                if form_body is not None:
                    kw["headers"].setdefault("Content-Type", "application/x-www-form-urlencoded")
                    kw["data"] = form_body
                elif json_body is not None:
                    kw["json"] = json_body
                return _client_send(cl, want_origin, method, url, **kw)
        except Exception as exc:                                  # noqa: BLE001
            out["errors"].append(f"{method}:{type(exc).__name__}")
            return None

    for _rank, reg_p, reg_ep in reg_cands:
        if len(out["registered_ids"]) >= 2 or reqs_used >= eff_max_reqs:
            break
        reg_url, reg_prefix = str(reg_ep.get("url") or "").strip(), _boot_api_prefix(reg_p)
        is_global_reg, reg_wants_form = bool(_BOOT_GLOBAL_API_PREFIX_RE.fullmatch(reg_prefix)), _boot_prefers_form(reg_ep)
        login_sort = lambda x: (0 if _boot_prefers_form(x[1]) == reg_wants_form else 1, len(x[0]), x[0])
        ordered_logins = sorted([x for x in login_cands if _boot_api_prefix(x[0]) == reg_prefix], key=login_sort)[:2] or sorted([x for x in login_cands if _BOOT_GLOBAL_AUTH_LOGIN_RE.fullmatch(x[0])], key=login_sort)[:2]
        vurls_meta, tpl_vurls_meta, local_hdrs, seen_local_h, seen_v, seen_tv = [], [], [], set(), set(), set()
        for gep in get_eps:
            gu, gp = str(gep.get("url") or "").strip(), contracts.url_path(str(gep.get("url") or ""))
            if contracts.STATIC_EXT_RE.search(gp) or ((gp_pref := _boot_api_prefix(gp)) != reg_prefix and not (is_global_reg and _BOOT_GLOBAL_API_PREFIX_RE.fullmatch(gp_pref))):
                continue
            _collect_hdrs(gep.get("header_params"), local_hdrs, seen_local_h, skip_authz=True)
            if (gep.get("status") in (401, 403) or _BOOT_VERIFY_PATH_RE.search(gp)) and not re.search(r"/(?:admin|superuser|internal|manage)(?:/|\Z)", gp, re.I):
                target_list, target_seen = (tpl_vurls_meta, seen_tv) if ("{" in gu or "}" in gu) else (vurls_meta, seen_v)
                if gu not in target_seen:
                    target_seen.add(gu)
                    target_list.append((0 if gep.get("status") in (401, 403) else 1, gu))
        static_vurls = [u for _, u in sorted(vurls_meta, key=lambda x: (x[0], len(x[1]), x[1]))[:3]]
        tpl_vurls = [u for _, u in sorted(tpl_vurls_meta, key=lambda x: (x[0], len(x[1]), x[1]))[:3]]
        eff_custom_hdrs, anon_status_cache = list(dict.fromkeys(local_hdrs + custom_hdrs)), {}

        for idx in (1, 2):
            if reqs_used >= eff_max_reqs:
                break
            rand_hex = uuid.uuid4().hex[:6]
            uname, email, pw = f"pxu{idx}_{rand_hex}", f"pxu{idx}_{rand_hex}@example.com", f"PxBoot#{rand_hex}9a"
            reg_payload = _boot_build_safe_payload(reg_ep, idx, uname=uname, email=email, pw=pw, digits=str(int(rand_hex, 16) % 90000 + 10000))
            reg_keys_low = {k.strip().lower() for k in reg_payload if isinstance(k, str)}
            eff_handle = email if ("email" in reg_keys_low and not (reg_keys_low & {"username", "user", "login"})) else uname

            prim_enc = "form" if (_boot_prefers_form(reg_ep) and accepts_form_kw) else "json"
            r_reg = _raw_call("POST", reg_url, **({"form_body": urlencode(_boot_form_fields(reg_payload))} if prim_enc == "form" else {"json_body": reg_payload}))
            if r_reg is not None and getattr(r_reg, "status_code", 0) in (400, 415) and accepts_form_kw and not _boot_has_explicit_encoding(reg_ep) and reqs_used < eff_max_reqs:
                r_reg = _raw_call("POST", reg_url, **({"form_body": urlencode(_boot_form_fields(reg_payload))} if prim_enc == "json" else {"json_body": reg_payload})) or r_reg
            if r_reg is None:
                break
            r_st, r_txt, reg_cookies = int(getattr(r_reg, "status_code", 0) or 0), _response_text(r_reg), _extract_response_cookies(r_reg, host)
            if r_st in (200, 201, 202):
                if _is_explicit_fail_json(r_txt) or ("<" in r_txt and _HTML_UNAUTH_DENIAL_TEXT_RE.search(_html.unescape(_HTML_TAG_STRIP_RE.sub(" ", r_txt[:16384])))):
                    break
            elif r_st in (301, 302, 303, 307, 308):
                reg_loc = _same_origin_loc(getattr(r_reg, "headers", None), reg_url, want_origin)
                if not reg_loc or _is_explicit_fail_json(r_txt) or _BOOT_REDIRECT_ERR_QUERY_RE.search(urlsplit(reg_loc).query or "") or ((urlsplit(reg_loc).path or "/").rstrip("/") == reg_p.rstrip("/") and not reg_cookies):
                    break
            else:
                break

            oid, _ = _rg.extract_object_id_from_response(r_txt, headers=getattr(r_reg, "headers", None), resource=_rg._resource_family_from_path(reg_p))
            if oid:
                try:
                    _rg.register_live_binding(rundir, resource=_rg._resource_family_from_path(reg_p), object_id=oid, owner_identity=f"derived-selfreg-{idx}", created_by_test=True, source_ref=f"self_bootstrap:{reg_p}", endpoint=reg_url)
                except Exception:                                 # noqa: BLE001
                    pass
            vurls_eff = list(static_vurls)
            for tpl_u in tpl_vurls:
                if len(vurls_eff) < 3 and (bv := (email if "email" in tpl_u.lower() else oid)) and (bound := _rg.bind_url_placeholder(tpl_u, bv)) and "{" not in bound and "}" not in bound and bound not in vurls_eff:
                    vurls_eff.append(bound)

            cookies, token = reg_cookies, _extract_json_token(r_txt)
            cookie_issuance = _build_cookie_issuance(r_reg, reg_url, "POST") if cookies else None
            reg_loc_u = _same_origin_loc(getattr(r_reg, "headers", None), reg_url, want_origin)
            loc_hint = reg_loc_u if (cookies and reg_loc_u and not _is_auth_redirect_location(want_origin, reg_loc_u)) else ""
            from_login_ok, login_url_used, login_st_used, login_payload_used, login_enc_used = False, "", r_st, {}, "json"

            if not cookies and not token:
                for _lp, lep in ordered_logins:
                    if reqs_used >= eff_max_reqs:
                        break
                    lu, l_payload = str(lep.get("url") or "").strip(), _boot_match_login_payload(lep, uname=uname, email=email, pw=pw, eff_handle=eff_handle)
                    enc_seq = [("form" if (_boot_prefers_form(lep) and accepts_form_kw) else "json")]
                    if accepts_form_kw and not _boot_has_explicit_encoding(lep):
                        enc_seq.append("form" if enc_seq[0] == "json" else "json")
                    for l_enc in enc_seq:
                        if reqs_used >= eff_max_reqs:
                            break
                        tmp_ident = {"identity_id": f"derived-selfreg-{idx}", "origin": want_origin, "username": eff_handle,
                                     "login": {"url": lu, "method": "POST", "encoding": l_enc, "fields": _boot_form_fields(l_payload) if l_enc == "form" else l_payload}}
                        if isinstance(l_sess := login(want_origin, tmp_ident, _send_fn=_client_send, _strict_bootstrap=True), dict):
                            cookies, token, cookie_issuance = list(l_sess.get("cookies") or ()), str(l_sess.get("bearer") or ""), l_sess.get("set_cookie_issuance")
                            cand_lh = str(l_sess.get("location_hint") or "")
                            loc_hint = cand_lh if (_origin(cand_lh) == want_origin and not _is_auth_redirect_location(want_origin, cand_lh)) else ""
                            from_login_ok, login_url_used, login_st_used, login_payload_used, login_enc_used = True, lu, int(l_sess.get("login_status") or 200), dict(l_payload), l_enc
                            break
                        if not any(c in str(tmp_ident.get("login_failure_reason") or "") for c in ("HTTP 400", "HTTP 415")):
                            break
                    if from_login_ok:
                        break

            spec: dict = {"identity_id": f"derived-selfreg-{idx}", "role": "user", "team": f"selfreg_{idx}"}
            verified_proof = None
            if cookies:
                chk_vurl = loc_hint or (vurls_eff[0] if vurls_eff else "")
                if not chk_vurl or reqs_used >= eff_max_reqs or verify(want_origin, {"cookies": cookies}, {"identity_id": spec["identity_id"], "origin": want_origin, "verification_urls": [chk_vurl]}, _send_fn=_client_send, _bootstrap_mode="cookie").get("ok"):
                    spec["cookies"] = cookies
                    if chk_vurl:
                        spec["verification_urls"] = [chk_vurl]
                    verified_proof = {"ok": True, "url": chk_vurl or login_url_used or reg_url, "status": int(login_st_used), "method": "POST", "via": "self_bootstrap_cookie"}
            elif token:
                if vurls_eff and reqs_used < eff_max_reqs:
                    p_ident = {"identity_id": spec["identity_id"], "origin": want_origin, "username": eff_handle, "verification_urls": [vurls_eff[0]]}
                    for cand_s in [{"bearer": token}] + ([{"headers": {eff_custom_hdrs[0]: token}}] if eff_custom_hdrs else []):
                        if reqs_used < eff_max_reqs and verify(want_origin, cand_s, p_ident, _send_fn=_client_send, _bootstrap_mode="usable_200").get("ok"):
                            spec.update(cand_s, verification_urls=[vurls_eff[0]])
                            verified_proof = {"ok": True, "url": vurls_eff[0], "status": 200, "method": "GET"}
                            break
                if "bearer" not in spec and "headers" not in spec and from_login_ok and len(token) > 12:
                    spec["bearer"] = token
                    verified_proof = {"ok": True, "url": login_url_used or reg_url, "status": 200, "method": "POST", "via": "self_bootstrap_login_token"}
            elif vurls_eff and reqs_used < eff_max_reqs:
                anon_st = anon_status_cache.get(vurls_eff[0])
                if anon_st is None:
                    r_an = _raw_call("GET", vurls_eff[0])
                    anon_st = anon_status_cache[vurls_eff[0]] = int(getattr(r_an, "status_code", 0) or 0) if r_an is not None else 0
                if anon_st in (401, 403) and reqs_used < eff_max_reqs:
                    basic_hdr = {"Authorization": "Basic " + base64.b64encode(f"{eff_handle}:{pw}".encode("utf-8")).decode("ascii")}
                    if verify(want_origin, {"headers": basic_hdr}, {"identity_id": spec["identity_id"], "origin": want_origin, "username": eff_handle, "verification_urls": [vurls_eff[0]]}, _send_fn=_client_send, _bootstrap_mode="usable_200").get("ok"):
                        spec.update(headers=basic_hdr, verification_urls=[vurls_eff[0]])
                        verified_proof = {"ok": True, "url": vurls_eff[0], "status": 200, "method": "GET"}

            if not verified_proof or not any(k in spec for k in ("cookies", "bearer", "headers")):
                continue
            try:
                rids = list((register_derived_identity(rundir, spec, target_origin=want_origin, reopen_blocked=True) or {}).get("registered_ids") or ())
                if rids and isinstance(ctx_after := load(rundir), dict):
                    changed = False
                    for ident in ctx_after.get("identities") or ():
                        if isinstance(ident, dict) and ident.get("identity_id") in rids:
                            ident.update(verified=verified_proof, username=eff_handle, password=pw)
                            _remember({"password": pw})
                            if from_login_ok and login_url_used and login_payload_used:
                                pkey_u = next((k for k in login_payload_used if k.strip().lower() in _BOOT_PASS_KEYS), "password")
                                ident["login"] = {"url": login_url_used, "method": "POST", "encoding": login_enc_used,
                                                  "fields": {k: ("<ref>" if k == pkey_u else v) for k, v in login_payload_used.items()},
                                                  "password_key": pkey_u, "password_ref": f"identities/{ident['identity_id']}/password"}
                            if isinstance(sess_obj := ident.get("session"), dict):
                                if cookie_issuance:
                                    sess_obj["set_cookie_issuance"] = cookie_issuance
                                if loc_hint:
                                    sess_obj["location_hint"] = loc_hint
                            if not is_global_reg:
                                ident["scope_prefix"] = reg_prefix
                            changed = True
                    if changed:
                        save(rundir, ctx_after)
                    out["registered_ids"].extend(rid for rid in rids if rid not in out["registered_ids"])
            except Exception as exc:                              # noqa: BLE001
                out["errors"].append(f"register:{type(exc).__name__}")
    if not out["registered_ids"] and not out["skipped_reason"]:
        out["skipped_reason"] = "no_verified_session_obtained"
    return out
