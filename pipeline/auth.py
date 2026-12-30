#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""认证产品的私密持久化与受控重放；恢复次数由 L2 的作业入口决定。"""
import base64
import copy
import hashlib
import html as _html
import json
import os
import re
import sys
import threading
from urllib.parse import parse_qs, urljoin, urlsplit

_MVP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mvp")
if _MVP not in sys.path:
    sys.path.insert(0, _MVP)

from http_common import header_value, is_attachment
import parsers as _parsers

try:
    from . import contracts, state
except ImportError:
    import contracts
    import state

_SECRETS = set()
_SECRET_DICT_KEYS = frozenset({
    "password", "bearer", "token", "access_token", "jwt", "id_token",
    "authorization", "cookie", "set-cookie", "cookie_header",
    "x-api-key", "x-auth-token", "api_key", "apikey", "secrets",
})
_NON_SECRET_HEADER_KEYS = frozenset({
    "content-type", "accept", "user-agent", "server", "date", "content-length",
    "content-encoding", "content-disposition", "content-language", "cache-control",
    "pragma", "expires", "vary", "connection", "keep-alive", "transfer-encoding",
    "location", "host", "origin", "referer", "x-powered-by", "x-frame-options",
    "x-content-type-options", "referrer-policy", "strict-transport-security",
    "content-security-policy", "access-control-allow-origin",
    "access-control-allow-methods", "access-control-allow-headers",
    "access-control-allow-credentials",
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-forwarded-prefix", "x-forwarded-server", "x-forwarded-scheme",
    "x-real-ip", "x-client-ip", "x-remote-ip", "x-remote-addr",
    "x-original-url", "x-rewrite-url", "x-http-method-override", "x-method-override",
    "x-requested-with", "accept-encoding", "accept-language", "if-none-match",
    "if-modified-since", "range", "dnt", "upgrade-insecure-requests",
})
_CREDENTIAL_HEADER_KEY_RE = re.compile(
    r"(?i)(?:^|[-_])(?:auth|authorization|cookie|set-cookie|token|secret|key|apikey|"
    r"session|sess|sid|jwt|bearer|cred|passwd|password|sig|signature|ticket|csrf|xsrf)(?:$|[-_])"
)
_PURE_URL_PATH_RE = re.compile(r"^/[A-Za-z0-9_./\-{}<>:]{1,180}$")
_STRUCTURAL_PROTOCOL_TOKENS = frozenset({
    "http", "https", "ws", "wss", "localhost", "true", "false",
    "null", "none", "bearer", "basic", "digest",
    "text", "html", "json", "xml", "plain", "utf-8", "utf8", "charset",
    "application", "multipart", "form-data", "urlencoded", "javascript",
    "octet-stream", "same-origin", "cross-origin", "include", "omit",
    "cors", "no-cors", "authorization", "content-type", "accept",
    "cookie", "set-cookie", "password", "username", "email", "hidden",
})


def _is_non_secret_header_key(hkl: str) -> bool:
    """判定 HTTP 头名是否属于非凭据协议/代理/路由控制头（不写入全局 _SECRETS，落盘不抹掉控制头值）。"""
    if not isinstance(hkl, str) or not hkl:
        return True
    low = hkl.strip().lower()
    if low in _NON_SECRET_HEADER_KEYS or low.startswith("sec-"):
        return True
    return not bool(_CREDENTIAL_HEADER_KEY_RE.search(low))


def _is_structural_protocol_value(val: str) -> bool:
    """判定字符串是否为协议名、IP 字面量或不含查询/凭据的纯路由路径/URL（严禁加入全局子串替换 _SECRETS）。"""
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not s:
        return True
    if s.lower() in _STRUCTURAL_PROTOCOL_TOKENS:
        return True
    if _PURE_URL_PATH_RE.fullmatch(s):
        return True
    try:
        import ipaddress
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        pass
    if re.match(r"(?i)^https?://", s) and "@" not in s and "?" not in s and "#" not in s and " " not in s:
        sp = urlsplit(s)
        if sp.netloc and (not sp.path or _PURE_URL_PATH_RE.fullmatch(sp.path)):
            return True
    return False
_COLLECTION_LIST_KEYS = frozenset({
    "items", "members", "users", "accounts", "records", "results", "rows", "entries", "list", "directory",
})
_SUBJECT_WRAPPER_KEYS = (
    "user", "account", "me", "profile", "identity", "principal",
    "session", "current_user", "actor", "data",
)
_SUBJECT_ID_KEYS = frozenset({
    "id", "username", "user", "identity", "identity_id", "account",
    "login", "email", "name", "sub", "uid", "user_id",
})
_ECHO_ATTR_KEYS = (
    "team", "tenant", "tenant_id", "org", "organization",
    "role", "scope", "account", "username", "user", "sub", "email",
    "id", "uid", "user_id",
)
_SUBJECT_ONLY_ECHO_KEYS = frozenset({"id", "uid", "user_id"})


def _origin(url):
    if not isinstance(url, str):
        return ""
    norm = contracts.url_origin(url)
    return norm if norm is not None else ""


def _urllib3_origin_matches(url, expected_origin):
    """使用 Requests 底层 urllib3 核验解析结果，防止 stdlib urlsplit 与 urllib3 出现主机解析分歧。"""
    if contracts.has_ambiguous_url_syntax(url):
        return False
    want = _origin(expected_origin)
    if not want or _origin(url) != want:
        return False
    try:
        from urllib3.util import parse_url as _u3_parse
        parsed = _u3_parse(url)
    except Exception:                                             # noqa: BLE001
        return False
    if parsed.auth is not None or not parsed.scheme or not parsed.host:
        return False
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return False
    host = parsed.host.strip("[]").lower()
    if ":" in host:
        try:
            import ipaddress
            host = f"[{ipaddress.ip_address(host).compressed}]"
        except ValueError:
            return False
    port = parsed.port
    default_port = 80 if scheme == "http" else 443
    u3_origin = f"{scheme}://{host}" if (port is None or port == default_port) else f"{scheme}://{host}:{port}"
    return u3_origin == want


_EXPLICIT_ACTOR_KEYS = frozenset({
    "username", "user", "identity", "identity_id", "account", "login", "email", "sub",
})
_DECLARED_ECHO_KEYS = frozenset({
    "team", "tenant", "tenant_id", "org", "organization", "role",
})


_CLEARING_COOKIE_SENTINELS = frozenset({"deleted", "none", "null"})
_BENIGN_COOKIE_VALUES = frozenset({
    "deleted", "none", "null", "true", "false", "empty", "anonymous",
    "dark", "light", "auto", "default", "en", "zh", "zh-cn", "en-us",
})
_CTF_FLAG_SHAPE_RE = _parsers._CTF_FLAG_SHAPE_RE


def _has_ctf_flag_shape(val, *, profile=None, flag_regex=None) -> bool:
    return _parsers.matches_ctf_flag_shape(val, profile=profile, flag_regex=flag_regex)


def _non_session_cookie_names():
    import slot_asserts as _sa
    return _sa._NON_SESSION_COOKIES


def _split_set_cookie_values(raw_header):
    import slot_asserts as _sa
    if not isinstance(raw_header, str) or not raw_header.strip():
        return []
    return _sa._split_set_cookie_header(raw_header)


def _should_remember_cookie_val(cname, cval, *, profile=None, flag_regex=None):
    if not isinstance(cval, str):
        return False
    v = cval.strip()
    if len(v) < 4 or v in ("<ref>", "<redacted>"):
        return False
    if v.lower() in _BENIGN_COOKIE_VALUES or _is_structural_protocol_value(v) or _has_ctf_flag_shape(v, profile=profile, flag_regex=flag_regex):
        return False
    if str(cname or "").strip().lower() in _non_session_cookie_names():
        return False
    return True


def _remember_cookie_header(raw_header, *, profile=None, flag_regex=None):
    if not isinstance(raw_header, str) or not raw_header.strip():
        return
    text = raw_header.strip()
    if "=" not in text:
        return
    has_secret_val = False
    for part in text.split(";"):
        if "=" in part:
            cname, val = part.split("=", 1)
            val = val.strip()
            if _should_remember_cookie_val(cname, val, profile=profile, flag_regex=flag_regex):
                _SECRETS.add(val)
                has_secret_val = True
    if has_secret_val and len(text) >= 4:
        _SECRETS.add(text)


def sanitize_set_cookie_header(raw_header, *, profile=None, flag_regex=None):
    """脱敏 Set-Cookie 响应头（支持逗号合并的多条 Set-Cookie）：仅隐藏非注销哨兵的 Cookie 值，保留名称与属性。"""
    if not isinstance(raw_header, str):
        return ""
    text = raw_header.strip()
    if not text:
        return ""
    sanitized_items = []
    for item in _split_set_cookie_values(text):
        parts = [p.strip() for p in item.split(";")]
        first = parts[0]
        if "=" in first:
            cname, cval = first.split("=", 1)
            cname = cname.strip()
            cval_s = cval.strip()
            if _should_remember_cookie_val(cname, cval_s, profile=profile, flag_regex=flag_regex):
                _SECRETS.add(cval_s)
            if (
                not cval_s
                or cval_s.lower() in _CLEARING_COOKIE_SENTINELS
                or _has_ctf_flag_shape(cval_s, profile=profile, flag_regex=flag_regex)
            ):
                parts[0] = "%s=%s" % (cname, cval_s)
            else:
                parts[0] = "%s=<redacted>" % cname
        clean = "; ".join(p for p in parts if p)
        if clean:
            sanitized_items.append(clean)
    return ", ".join(sanitized_items)


def _sanitize_cookie_header(raw_header, *, profile=None, flag_regex=None):
    """脱敏 Cookie 请求头：仅隐藏各 name=value 中的值，保留 Cookie 名称。"""
    if not isinstance(raw_header, str):
        return "<redacted>"
    if "=" not in raw_header:
        return raw_header
    out = []
    for part in raw_header.split(";"):
        seg = part.strip()
        if not seg:
            continue
        if "=" in seg:
            cname, cval = seg.split("=", 1)
            cname = cname.strip()
            cval_s = cval.strip()
            if _should_remember_cookie_val(cname, cval_s, profile=profile, flag_regex=flag_regex):
                _SECRETS.add(cval_s)
            if _has_ctf_flag_shape(cval_s, profile=profile, flag_regex=flag_regex):
                out.append("%s=%s" % (cname, cval_s))
            else:
                out.append(("%s=<redacted>" % cname) if cval_s else ("%s=" % cname))
        else:
            out.append(seg)
    return "; ".join(out)


def _remember_set_cookie_value(raw_header, *, profile=None, flag_regex=None):
    if not isinstance(raw_header, str) or "=" not in raw_header:
        return
    for item in _split_set_cookie_values(raw_header):
        first = item.split(";", 1)[0]
        if "=" not in first:
            continue
        cname, val = first.split("=", 1)
        val = val.strip()
        if _should_remember_cookie_val(cname, val, profile=profile, flag_regex=flag_regex):
            _SECRETS.add(val)


def _remember(value, *, profile=None, flag_regex=None):
    ctf_mode = _parsers.is_ctf_profile(profile)
    if isinstance(value, dict):
        for key, item in value.items():
            low = str(key).lower()
            if ctf_mode and low == "ctf_flag_value":
                continue
            elif low == "cookie":
                if isinstance(item, str) and item and item not in ("<ref>", "<redacted>") and "=" in item:
                    _remember_cookie_header(item, profile=profile, flag_regex=flag_regex)
            elif low == "set-cookie":
                if isinstance(item, str) and item not in ("<ref>", "<redacted>"):
                    _remember_set_cookie_value(item, profile=profile, flag_regex=flag_regex)
                elif isinstance(item, list):
                    for sc in item:
                        if isinstance(sc, str) and sc not in ("<ref>", "<redacted>"):
                            _remember_set_cookie_value(sc, profile=profile, flag_regex=flag_regex)
            elif low == "value" and "name" in value:
                if isinstance(item, str) and _should_remember_cookie_val(value.get("name"), item, profile=profile, flag_regex=flag_regex):
                    _SECRETS.add(item.strip())
            elif low in _SECRET_DICT_KEYS:
                if isinstance(item, str) and item not in ("<ref>", "<redacted>"):
                    if item and not _has_ctf_flag_shape(item, profile=profile, flag_regex=flag_regex):
                        if low == "cookie_header":
                            _remember_cookie_header(item, profile=profile, flag_regex=flag_regex)
                        elif (
                            len(item.strip()) >= 4
                            and not item.strip().isdigit()
                            and not _is_structural_protocol_value(item)
                        ):
                            _SECRETS.add(item)
            elif low == "headers" and isinstance(item, dict):
                for hk, hv in item.items():
                    hkl = str(hk).lower()
                    if (not _is_non_secret_header_key(hkl)
                            and isinstance(hv, str) and hv
                            and hv not in ("<ref>", "<redacted>")
                            and not _has_ctf_flag_shape(hv, profile=profile, flag_regex=flag_regex)):
                        if hkl == "cookie":
                            _remember_cookie_header(hv, profile=profile, flag_regex=flag_regex)
                        elif hkl == "set-cookie":
                            _remember_set_cookie_value(hv, profile=profile, flag_regex=flag_regex)
                        elif (
                            len(hv.strip()) >= 4
                            and not hv.strip().isdigit()
                            and not _is_structural_protocol_value(hv)
                        ):
                            _SECRETS.add(hv)
            else:
                _remember(item, profile=profile, flag_regex=flag_regex)
    elif isinstance(value, list):
        for item in value:
            _remember(item, profile=profile, flag_regex=flag_regex)


def resolve_secret_ref(value=None, ref=None):
    """解析字面秘密值或 env:/file: 间址引用，返回 (secret, error)。"""
    if isinstance(ref, str) and ref:
        if ref.startswith("env:"):
            secret = os.environ.get(ref[4:])
            return (secret, None) if secret else (None, "env secret unavailable")
        if ref.startswith("file:"):
            try:
                with open(ref[5:], encoding="utf-8") as stream:
                    secret = stream.read().rstrip("\r\n")
                return (secret, None) if secret else (None, "file secret empty")
            except OSError:
                return None, "secret file could not be read"
        return None, "unsupported secret reference"
    if isinstance(value, str) and value:
        return value, None
    return None, "secret unavailable"


def _strip_untrusted_seed_fields(account):
    """显式丢弃外部导入文件中的自称已验证字段与自报 claims_echo，绝不采信。"""
    cleaned = {}
    for k in ("identity_id", "source", "origin", "username", "password", "password_ref",
              "bearer", "bearer_ref", "headers", "header_refs", "cookies",
              "cookie_header", "cookie_ref", "login", "claims", "identity_markers",
              "verification_urls"):
        if k in account:
            cleaned[k] = copy.deepcopy(account[k])
    return cleaned


def _parse_cookie_items(raw_cookies, cookie_header, default_domain):
    items = []
    if isinstance(raw_cookies, list):
        for c in raw_cookies:
            if not isinstance(c, dict):
                continue
            name = str(c.get("name") or "").strip()
            if not name:
                continue
            entry = {
                "name": name,
                "domain": str(c.get("domain") or default_domain or ""),
                "path": str(c.get("path") or "/"),
            }
            if isinstance(c.get("value"), str) and c["value"]:
                entry["value"] = c["value"]
            if isinstance(c.get("value_ref"), str) and c["value_ref"]:
                entry["value_ref"] = c["value_ref"]
            if "secure" in c:
                entry["secure"] = bool(c["secure"])
            if c.get("expires") is not None:
                entry["expires"] = c["expires"]
            items.append(entry)
    if isinstance(cookie_header, str) and cookie_header.strip():
        for part in cookie_header.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            name, val = part.split("=", 1)
            name, val = name.strip(), val.strip()
            if name and val:
                items.append({
                    "name": name, "value": val,
                    "domain": str(default_domain or ""), "path": "/",
                })
    return items


def _normalize_seed_account_entry(entry, want_origin, host, *, source_tag, allow_claim_shortcuts=False):
    if not isinstance(entry, dict):
        raise ValueError("invalid account item")
    iid = str(entry.get("identity_id") or "").strip()
    if not iid or iid.lower() == "anonymous":
        raise ValueError("invalid identity_id: %r" % iid)
    clean = _strip_untrusted_seed_fields(entry)
    clean["identity_id"] = iid
    clean["source"] = source_tag
    if _origin(clean.get("origin") or want_origin) != want_origin:
        raise ValueError("account origin mismatch for %s" % iid)
    clean["origin"] = want_origin

    if allow_claim_shortcuts:
        claims = dict(clean.get("claims")) if isinstance(clean.get("claims"), dict) else {}
        for k_in, k_out in (("role", "role"), ("team", "team"), ("tenant", "team"), ("tenant_id", "team")):
            val = entry.get(k_in)
            if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                claims.setdefault(k_out, str(val).strip())
        if claims:
            clean["claims"] = claims

    def _same_origin_url(raw_u, err_label):
        resolved = urljoin(want_origin + "/", str(raw_u))
        ok = _urllib3_origin_matches(resolved, want_origin) if allow_claim_shortcuts else (_origin(resolved) == want_origin)
        if not ok:
            raise ValueError("cross-origin %s rejected for %s" % (err_label, iid))
        return resolved

    login_cfg = clean.get("login")
    if login_cfg is not None:
        if not isinstance(login_cfg, dict):
            raise ValueError("invalid login config for %s" % iid)
        if login_cfg.get("url"):
            login_cfg = dict(login_cfg, url=_same_origin_url(login_cfg["url"], "login.url"))
        clean["login"] = login_cfg

    vurls_raw = clean.get("verification_urls") or entry.get("verification_url")
    vurls_list = (
        ([vurls_raw.strip()] if vurls_raw.strip() else []) if isinstance(vurls_raw, str)
        else ([str(u).strip() for u in vurls_raw if isinstance(u, str) and u.strip()] if isinstance(vurls_raw, list) else [])
    )
    norm_vurls = [_same_origin_url(vu, "verification_url") for vu in vurls_list]
    if norm_vurls:
        clean["verification_urls"] = list(dict.fromkeys(norm_vurls))
    else:
        clean.pop("verification_urls", None)

    if "cookies" in clean or "cookie_header" in clean:
        clean["cookies"] = _parse_cookie_items(clean.get("cookies"), clean.get("cookie_header"), host)
    has_pw = bool(clean.get("password") or clean.get("password_ref")
                  or (isinstance(clean.get("login"), dict) and clean["login"].get("password_ref")))
    has_pre = bool(clean.get("cookies") or clean.get("cookie_ref")
                   or clean.get("bearer") or clean.get("bearer_ref")
                   or clean.get("headers") or clean.get("header_refs"))
    if not has_pw and not has_pre:
        raise ValueError("account %s has no credentials or session material" % iid)

    markers = clean.get("identity_markers")
    if markers is not None:
        if isinstance(markers, str):
            clean["identity_markers"] = [markers.strip()] if markers.strip() else []
        elif isinstance(markers, list):
            clean["identity_markers"] = [str(x).strip() for x in markers if isinstance(x, str) and x.strip()]
        else:
            raise ValueError("invalid identity_markers for %s" % iid)
    return iid, clean, has_pre


def parse_accounts_file(path, target_origin):
    """解析并校验外部 --auth 账号 JSON 文件；强制校验同源且剥除任何自报 verified/claims_echo。"""
    want_origin = _origin(target_origin)
    if not want_origin or "://" not in want_origin:
        raise ValueError("invalid target origin")
    with open(path, encoding="utf-8") as stream:
        raw = json.load(stream)
    if isinstance(raw, list):
        file_origin, raw_accounts = want_origin, raw
    elif isinstance(raw, dict) and isinstance(raw.get("accounts"), list):
        file_origin, raw_accounts = _origin(raw.get("origin") or want_origin), raw["accounts"]
    else:
        raise ValueError("invalid accounts file schema")
    if file_origin != want_origin:
        raise ValueError("accounts file origin mismatch: %s != %s" % (file_origin, want_origin))

    host = urlsplit(want_origin).hostname or ""
    accounts, seen_ids = [], set()
    for entry in raw_accounts:
        iid, clean, _ = _normalize_seed_account_entry(entry, want_origin, host, source_tag="external-cli")
        if iid in seen_ids:
            raise ValueError("duplicate identity_id: %r" % iid)
        seen_ids.add(iid)
        accounts.append(clean)

    seed = {"version": 1, "origin": want_origin, "accounts": accounts}
    _remember(seed)
    return seed


def save_seed(rundir, seed):
    """以 0600 权限原子保存外部认证种子，避免污染公开 meta.json。"""
    _remember(seed)
    path = os.path.join(rundir, "l0_auth_seed.json")
    state._atomic_write(path, json.dumps(seed, ensure_ascii=False, indent=2) + "\n")
    os.chmod(path, 0o600)
    return path


def load_seed(rundir):
    """读取 l0_auth_seed.json；缺失返回 None，读取时再次剥除自报 verified/claims_echo。"""
    path = os.path.join(rundir, "l0_auth_seed.json")
    if not os.path.exists(path):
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
    if account.get("bearer") or account.get("bearer_ref"):
        if err:
            return None, err

    cookies = []
    if account.get("cookie_ref"):
        raw_hdr, herr = resolve_secret_ref(None, account.get("cookie_ref"))
        if herr:
            return None, herr
        cookies.extend(_parse_cookie_items([], raw_hdr, want_host))
    for c in account.get("cookies") or ():
        if not isinstance(c, dict) or not c.get("name"):
            continue
        cval, cerr = resolve_secret_ref(c.get("value"), c.get("value_ref"))
        if cerr:
            return None, cerr
        entry = {
            "name": c["name"],
            "value": cval,
            "domain": str(c.get("domain") or want_host),
            "path": str(c.get("path") or "/"),
        }
        if "secure" in c:
            entry["secure"] = bool(c["secure"])
        if c.get("expires") is not None:
            entry["expires"] = c["expires"]
        cookies.append(entry)

    headers = {}
    for hk, hv in (account.get("headers") or {}).items():
        hk_s = str(hk or "").strip()
        if not hk_s or hk_s.lower() == "host" or "\r" in hk_s or "\n" in hk_s:
            continue
        if isinstance(hv, str) and hv and "\r" not in hv and "\n" not in hv:
            if hv.startswith(("env:", "file:")):
                resolved, rerr = resolve_secret_ref(None, hv)
                if rerr:
                    return None, rerr
                headers[hk_s] = resolved
            else:
                headers[hk_s] = hv
    for hk, href in (account.get("header_refs") or {}).items():
        hk_s = str(hk or "").strip()
        if not hk_s or hk_s.lower() == "host" or "\r" in hk_s or "\n" in hk_s:
            continue
        resolved, rerr = resolve_secret_ref(None, href)
        if rerr:
            return None, rerr
        headers[hk_s] = resolved

    if not bearer and not cookies and not headers:
        return None, "pre-authenticated session credentials missing"

    kind = "bearer" if bearer else ("cookie" if cookies else "header")
    session = {
        "kind": kind,
        "bearer": str(bearer) if bearer else None,
        "cookies": cookies,
        "headers": headers,
        "claims_echo": {},
    }
    _remember(session)
    return session, None


def save(rundir, context):
    """原子保存唯一允许包含口令和会话秘密的产品，权限为 0600。"""
    _remember(context)
    path = os.path.join(rundir, "l0_auth.json")
    state._atomic_write(path, json.dumps(context, ensure_ascii=False, indent=2) + "\n")
    os.chmod(path, 0o600)


def load(rundir):
    """缺失返回 None；损坏的产品显式报错，供调用方记录认证准备失败。"""
    path = os.path.join(rundir, "l0_auth.json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as stream:
        context = json.load(stream)
    if (not isinstance(context, dict) or context.get("version") != 1 or not context.get("origin")
            or not isinstance(context.get("identities"), list)):
        raise ValueError("invalid l0_auth envelope")
    if any(not isinstance(i, dict) or not i.get("identity_id") or not i.get("origin")
           for i in context["identities"]):
        raise ValueError("invalid l0_auth identity")
    _remember(context)
    return context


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
    if not isinstance(url, str) or not url.strip():
        raise ValueError("auth URL missing")
    raw = url.strip()
    if "\\" in raw or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in raw):
        raise ValueError("ambiguous auth URL rejected")
    want_origin = _origin(origin)
    if not want_origin:
        raise ValueError("invalid auth origin")
    resolved = urljoin(want_origin + "/", raw)
    if not resolved or not _urllib3_origin_matches(resolved, want_origin):
        raise ValueError("auth URL origin mismatch")
    tools.check_scope(resolved)
    return resolved


def _send_auth_request(client, origin, method, url, *, timeout=8, **req_kwargs):
    """发送认证请求前对 PreparedRequest.url 再次核对 origin、urllib3 解析与 scope，阻断首跳越界。"""
    import tools
    want_origin = _origin(origin)
    if not want_origin:
        raise ValueError("invalid auth origin")
    req = tools.requests.Request(method, url, **req_kwargs)
    prepped = client.prepare_request(req)
    final_url = str(getattr(prepped, "url", "") or "")
    if not final_url or not _urllib3_origin_matches(final_url, want_origin):
        raise ValueError("prepared auth URL origin mismatch")
    tools.check_scope(final_url)
    return client.send(prepped, timeout=timeout, verify=False, allow_redirects=False)


def login(origin, identity, timeout=8):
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
            identity["login_failure_reason"] = (
                "password reference could not be read" if str(ref).startswith("file:")
                else "password reference unavailable")
            return None
        fields[password_key] = secret
    _remember({"password": fields.get(password_key)})
    try:
        url = _url(origin, identity, step.get("url"))
        with _client(origin, identity) as client:
            response = _send_auth_request(
                client, origin, step.get("method", "POST"), url,
                timeout=timeout,
                **{"json" if step.get("encoding") == "json" else "data": fields},
            )
            if is_attachment(response.headers):
                identity["login_failure_reason"] = "login returned an attachment"
                return None
            if not 200 <= response.status_code < 400:
                identity["login_failure_reason"] = "login returned HTTP %s" % response.status_code
                return None
            try:
                body = response.json()
            except ValueError:
                body = {}
            token = next((body.get(key) for key in
                          ("token", "access_token", "jwt", "id_token")
                          if isinstance(body, dict) and body.get(key)), None)
            cookies = []
            for c in client.cookies:
                rest = getattr(c, "_rest", None) or {}
                rest_low = {str(k).lower(): v for k, v in rest.items()} if isinstance(rest, dict) else {}
                cookies.append({
                    "name": c.name,
                    "value": c.value,
                    "domain": c.domain,
                    "path": c.path,
                    "secure": bool(c.secure),
                    "httponly": "httponly" in rest_low,
                    "samesite": rest_low.get("samesite"),
                    "expires": c.expires,
                })
            if not token and not cookies:
                identity["login_failure_reason"] = "login returned no token or cookies (HTTP %s)" % response.status_code
                return None
            if 200 <= response.status_code < 300:
                subj_verified, subj_signal, claims_echo = _login_response_claims(
                    body, token, cookies, identity)
            else:
                subj_verified, subj_signal, claims_echo = False, None, {}
            raw_sc_headers = []
            raw_obj = getattr(response, "raw", None)
            raw_hdrs = getattr(raw_obj, "headers", None) if raw_obj is not None else None
            if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
                for item in (raw_hdrs.getlist("Set-Cookie") or ()):
                    raw_sc_headers.extend(_split_set_cookie_values(item))
            elif getattr(response, "headers", None) and response.headers.get("Set-Cookie"):
                raw_sc_headers.extend(_split_set_cookie_values(response.headers.get("Set-Cookie")))
            sanitized_sc = [s for s in (sanitize_set_cookie_header(x) for x in raw_sc_headers) if s]
            session = {"kind": "bearer" if token else "cookie",
                       "bearer": str(token) if token else None, "cookies": cookies,
                       "login_status": response.status_code,
                       "login_subject_verified": bool(subj_verified),
                       "claims_echo": claims_echo}
            if sanitized_sc:
                session["set_cookie_issuance"] = {
                    "url": url,
                    "method": str(step.get("method", "POST")).upper(),
                    "scheme": (urlsplit(url).scheme or "http").lower(),
                    "status": int(response.status_code),
                    "set_cookie": sanitized_sc,
                    "issued_at": state.now(),
                }
            if subj_signal:
                session["login_subject_signal"] = subj_signal
            if response.headers.get("Location"):
                session["location_hint"] = urljoin(url, response.headers["Location"])
            _remember(session)
            return session
    except Exception as exc:
        identity["login_failure_reason"] = "login failed (%s): %s" % (
            type(exc).__name__, redact(str(exc)))
        return None


def login_proof(session, identity):
    """返回本次 2xx 登录响应中已核验的主体或与声明一致的属性证明。"""
    if not isinstance(session, dict) or not isinstance(identity, dict):
        return None
    url = (identity.get("login") or {}).get("url")
    status = session.get("login_status")
    if not url or not isinstance(status, int) or not 200 <= status < 300:
        return None
    if session.get("login_subject_verified") is True:
        return {
            "ok": True,
            "url": url,
            "status": status,
            "signal": session.get("login_subject_signal") or "登录响应回显已核验主体",
        }
    echo = session.get("claims_echo") if isinstance(session.get("claims_echo"), dict) else {}
    claims = identity.get("claims") if isinstance(identity.get("claims"), dict) else {}
    declared = {
        k: str(v).strip().lower()
        for k, v in claims.items()
        if k in _DECLARED_ECHO_KEYS
        and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()
    }
    if not declared or not echo:
        return None
    mismatch = [
        k for k in declared
        if k in echo and str(echo.get(k, "")).strip().lower() != declared[k]
    ]
    agree = [
        k for k in declared
        if k in echo and str(echo.get(k, "")).strip().lower() == declared[k]
    ]
    if agree and not mismatch:
        return {
            "ok": True,
            "url": url,
            "status": status,
            "signal": "登录响应回显声明属性 %s" % sorted(agree),
        }
    return None


def _identity_names(identity):
    names = {str(identity["identity_id"])}
    names.update(str(v) for k, v in (identity.get("login", {}).get("fields") or {}).items()
                 if k.lower() in ("username", "email", "user", "login"))
    if identity.get("username"):
        names.add(str(identity["username"]))
    claims = identity.get("claims") if isinstance(identity.get("claims"), dict) else {}
    for ck in ("username", "email", "user", "account"):
        if claims.get(ck):
            names.add(str(claims[ck]))
    for marker in identity.get("identity_markers") or ():
        if isinstance(marker, str) and marker.strip():
            names.add(marker.strip())
    return {n for n in names if n}


def _matches_identity(body, identity):
    """身份标记必须绑定账号值，不能只凭成功状态或 cookie 名称。"""
    names = _identity_names(identity)

    def matches(value):
        if isinstance(value, list):
            return any(matches(item) for item in value)
        if not isinstance(value, dict):
            return False
        return any((str(k).lower() in _SUBJECT_ID_KEYS
                    and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v) in names)
                   or (isinstance(v, (dict, list)) and matches(v))
                   for k, v in value.items())
    return matches(body)


def _is_collection_dict(value):
    return isinstance(value, dict) and any(
        str(k).lower() in _COLLECTION_LIST_KEYS and isinstance(v, list)
        for k, v in value.items())


def _subject_markers(d):
    return {str(v) for k, v in d.items() if str(k).lower() in _SUBJECT_ID_KEYS
            and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()}


def _extract_verified_subject(body, identity):
    """仅从代表当前会话主体的单一对象（或其直接单对象包装）提取属性，绝不把目录列表当本人。"""
    if not isinstance(body, dict) or _is_collection_dict(body):
        return None
    names = _identity_names(identity)
    wrappers = [sub for k, sub in body.items()
                if str(k).lower() in _SUBJECT_WRAPPER_KEYS and isinstance(sub, (dict, list))]
    if any(isinstance(sub, list) or _is_collection_dict(sub) for sub in wrappers):
        return None
    subjects = [sub for sub in wrappers if _subject_markers(sub)]
    if subjects:
        return dict(subjects[0]) if len(subjects) == 1 and _subject_markers(subjects[0]) & names else None
    return dict(body) if _subject_markers(body) & names else None


def _echo_from_subject(subject, *, verified=True):
    if not isinstance(subject, dict):
        return {}
    echo = {}
    for key in _ECHO_ATTR_KEYS:
        if not verified and key in _SUBJECT_ONLY_ECHO_KEYS:
            continue
        value = subject.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip():
            echo[key] = str(value).strip()
    return echo


def _decode_jwt_payload(token):
    """解码三段式签名 JWT 的 payload（拒绝 alg=none 或格式非法，失败返回 None）。"""
    if not isinstance(token, str):
        return None
    parts = token.strip().split(".")
    if len(parts) != 3 or not all(parts):
        return None
    try:
        def _dec_part(seg):
            padded = seg + ("=" * (-len(seg) % 4))
            obj = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            return obj if isinstance(obj, dict) else None
        header = _dec_part(parts[0])
        payload = _dec_part(parts[1])
    except Exception:                                             # noqa: BLE001
        return None
    if header is None or payload is None:
        return None
    if str(header.get("alg") or "").strip().lower() == "none":
        return None
    return payload


def _actor_values(d):
    if not isinstance(d, dict):
        return set()
    return {
        str(v).strip()
        for k, v in d.items()
        if str(k).lower() in _EXPLICIT_ACTOR_KEYS
        and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()
    }


def _extract_jwt_subject(token, cookies, identity):
    names = _identity_names(identity)
    candidates = []
    if isinstance(token, str) and token.strip():
        candidates.append(token.strip())
    for cookie in cookies or ():
        if isinstance(cookie, dict):
            val = cookie.get("value")
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip())
    conflict = False
    for cand in candidates:
        payload = _decode_jwt_payload(cand)
        if payload is None:
            continue
        subj = _extract_verified_subject(payload, identity)
        if subj is not None:
            return subj, False
        actors = _actor_values(payload)
        if actors and not (actors & names):
            conflict = True
    return None, conflict


def _has_conflicting_actor(body, identity):
    if not isinstance(body, dict) or _is_collection_dict(body):
        return False
    names = _identity_names(identity)
    objs = [body] + [
        sub for k, sub in body.items()
        if str(k).lower() in _SUBJECT_WRAPPER_KEYS and isinstance(sub, dict)
    ]
    for obj in objs:
        actors = _actor_values(obj)
        if actors and not actors.issubset(names):
            return True
    return False


def _single_unwrapped_echo(body):
    if not isinstance(body, dict) or _is_collection_dict(body):
        return {}
    echo = _echo_from_subject(body, verified=False)
    wrappers = [
        sub for k, sub in body.items()
        if str(k).lower() in _SUBJECT_WRAPPER_KEYS and isinstance(sub, (dict, list))
    ]
    if any(isinstance(sub, list) or _is_collection_dict(sub) for sub in wrappers):
        return echo
    non_empty_dicts = [sub for sub in wrappers if isinstance(sub, dict) and sub]
    if len(non_empty_dicts) == 1:
        echo.update(_echo_from_subject(non_empty_dicts[0], verified=False))
    return echo


def _login_response_claims(body, token, cookies, identity):
    """解析 2xx 登录响应中的主体证明、JWT sub 与服务端属性回显。"""
    body_subject = _extract_verified_subject(body, identity)
    jwt_subject, jwt_conflict = _extract_jwt_subject(token, cookies, identity)
    if body_subject is not None:
        echo = _echo_from_subject(body_subject)
        if jwt_subject is not None:
            for k, v in _echo_from_subject(jwt_subject).items():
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
    if isinstance(body, dict) and not _is_collection_dict(body):
        return False, None, _single_unwrapped_echo(body)
    return False, None, {}


_HTML_LOGIN_SHELL_RE = re.compile(
    r"<form\b[^>]*(?:login|signin|sign-in|auth)[^>]*>|<input\b[^>]*type\s*=\s*['\"]?password['\"]?",
    re.I,
)
_HTML_BLOCK_BREAK_RE = re.compile(
    r"</?(?:p|div|li|tr|td|th|h[1-6]|br|dt|dd|section|article|header|footer|title)\b[^>]*>",
    re.I,
)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_HTML_KV_LINE_RE = re.compile(
    r"^(role|team|tenant|tenant_id|org|organization|email|username|user|account)\s*[:：]\s*([A-Za-z0-9_.@\-]{1,64})$",
    re.I,
)
_HTML_SUBJECT_GREETING_RE = re.compile(
    r"^(?:"
    r"(?:welcome(?:\s+back)?|hello|hi|signed\s+in\s+as|logged\s+in\s+as|current\s+user|account\s+user)\s*[,:：\-\s]\s*"
    r"|(?:dashboard|profile|account|settings|home)\s*[-—–:|：]\s*"
    r"|(?:欢迎|当前用户|已登录|个人中心)\s*[,:：\-—–\s]\s*"
    r")([A-Za-z0-9_.@\-]{1,64})(?:[\s!！.,，。)\]]|$)",
    re.I,
)


def _extract_verified_html_subject(raw_text, content_type, identity):
    """从单一主体 HTML 自述页面（如登录后重定向的 dashboard/profile）提取核验主体与角色属性。

    严格守卫：
      - 拒绝登录页表单、多行表格/多用户页面、同名键存在多个不同值的集合页面；
      - 必须显式绑定当前 identity 的账号标识（显式 KV 或用户自述问候/个人页标题），
        拒绝仅靠通用标题（如 Admin Console）或正文偶现词（如 Contact admin）建立绑定；
      - 检测到冲突的显式主体或问候主体时直接拒绝；
      - 仅提取单值 KV 属性（如 Role: admin / Team: ops），不靠身份名猜测角色。
    """
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None
    ct = str(content_type or "").lower()
    if "html" not in ct and not raw_text.lstrip().startswith("<"):
        return None
    if _HTML_LOGIN_SHELL_RE.search(raw_text):
        return None
    if len(re.findall(r"<tr\b", raw_text, re.I)) > 2:
        return None

    names = _identity_names(identity)
    names_low = {n.lower() for n in names if n}
    if not names_low:
        return None

    plain = _HTML_BLOCK_BREAK_RE.sub("\n", raw_text)
    plain = _HTML_TAG_STRIP_RE.sub(" ", plain)
    plain = _html.unescape(plain)
    lines = [re.sub(r"\s+", " ", ln).strip() for ln in plain.splitlines()]
    lines = [ln for ln in lines if ln]
    if not lines:
        return None

    kv_values = {}
    for ln in lines[:80]:
        m = _HTML_KV_LINE_RE.match(ln)
        if not m:
            continue
        k = m.group(1).lower()
        v = m.group(2).strip()
        kv_values.setdefault(k, set()).add(v)

    # 任何主体属性键出现多个不同值 → 多用户/集合页面，拒绝提取
    if any(len(vs) > 1 for vs in kv_values.values()):
        return None

    extracted = {k: next(iter(vs)) for k, vs in kv_values.items()}

    # 检查是否存在与当前 identity 冲突的显式主体字段
    explicit_bound = False
    for ak in ("username", "user", "account", "email"):
        val = extracted.get(ak)
        if val is not None:
            if val.lower() in names_low:
                explicit_bound = True
            else:
                return None

    # 检查自述问候 / 个人页标题（如 "Dashboard — admin" / "Welcome, alice" / "Logged in as bob"），
    # 绝不把通用标题（"Admin Console"）或说明文字（"Contact admin"）当成主体绑定。
    greeting_subjects = []
    for ln in lines[:20]:
        if len(ln) > 120:
            continue
        gm = _HTML_SUBJECT_GREETING_RE.match(ln)
        if gm:
            tok = gm.group(1).strip()
            if tok:
                greeting_subjects.append(tok)
    if greeting_subjects:
        if any(tok.lower() not in names_low for tok in greeting_subjects):
            return None
        if not explicit_bound:
            explicit_bound = True
            extracted.setdefault("username", greeting_subjects[0])

    if not explicit_bound:
        return None
    return extracted


def _response_text(response):
    raw_text = getattr(response, "text", None)
    if isinstance(raw_text, str):
        return raw_text
    raw_bytes = getattr(response, "content", None)
    if isinstance(raw_bytes, (bytes, bytearray)):
        return bytes(raw_bytes).decode("utf-8", errors="replace")
    return ""


_AUTH_REDIRECT_LOC_RE = re.compile(
    r"(?:^|/)(?:login|log-in|signin|sign-in|auth|oauth|sso|session/new|accounts/login)(?:[/?#]|$)",
    re.I,
)


def _is_auth_redirect_location(origin, loc):
    """仅当重定向目标路径指向显式认证/登录入口时才视为未认证拦截重定向。"""
    if not isinstance(loc, str) or not loc.strip():
        return False
    raw = loc.strip()
    try:
        sp = urlsplit(urljoin(_origin(origin) + "/", raw) if _origin(origin) else raw)
        path = sp.path or ""
    except ValueError:
        return False
    return bool(_AUTH_REDIRECT_LOC_RE.search(path))


def _html_subject_depends_on_session(origin, identity, session, url, auth_text, timeout):
    """确认 HTML 主体页依赖当前会话：匿名访问同一 URL 必须返回明确访问限制证据，缺状态/5xx/普通跳转/普通公开 200 一律拒绝。"""
    hdrs, cookies = materialise(session if isinstance(session, dict) else {})
    if not hdrs and not cookies:
        return False, "html_no_session_material"
    try:
        with _client(origin, identity, session={}) as anon_client:
            anon_resp = _send_auth_request(anon_client, origin, "GET", url, timeout=timeout)
            anon_status = getattr(anon_resp, "status_code", None)
            if not isinstance(anon_status, int) or isinstance(anon_status, bool):
                return False, "html_anon_control_inconclusive:missing_status"
            if anon_status in (401, 403):
                return True, None
            if anon_status in (301, 302, 303, 307, 308):
                loc = header_value(getattr(anon_resp, "headers", None), "Location")
                if not isinstance(loc, str) or not loc.strip():
                    return False, "html_anon_control_inconclusive:%s_no_location" % anon_status
                if _is_auth_redirect_location(origin, loc):
                    return True, None
                return False, "html_anon_control_inconclusive:%s_non_auth_redirect" % anon_status
            if 200 <= anon_status < 300:
                anon_ct = header_value(getattr(anon_resp, "headers", None), "Content-Type")
                anon_text = _response_text(anon_resp)
                if _extract_verified_html_subject(anon_text, anon_ct, identity) is not None:
                    return False, "html_public_without_session"
                if auth_text.strip() and anon_text.strip() == auth_text.strip():
                    return False, "html_identical_to_anonymous"
                # 仅在匿名 200 返回真实登录表单壳页（而认证页非登录壳页）时才视为访问受限证据；
                # 含普通“Sign in”导航链接的公开 200 一律拒绝。
                if _HTML_LOGIN_SHELL_RE.search(anon_text) and not _HTML_LOGIN_SHELL_RE.search(auth_text):
                    return True, None
                return False, "html_anon_control_inconclusive:200"
            return False, "html_anon_control_inconclusive:%s" % anon_status
    except Exception as exc:                                      # noqa: BLE001
        return False, "html_anon_control_error:%s" % type(exc).__name__


def verify(origin, session, identity, timeout=8, *, capture=None, require_subject=False):
    """按顺序只读探测候选受控端点；首个同时满足 200 且带身份标记的端点即通过，
    全部失败时才记录原因。
    """
    if isinstance(capture, dict):
        capture.clear()
    result = {"ok": False, "url": None, "status": None,
              "signal": "no controlled identity read recorded"}
    if not isinstance(identity, dict):
        result["signal"] = "invalid identity record (%s)" % type(identity).__name__
        return result

    urls = []
    seen_urls = set()
    tried = []
    want_origin = _origin(origin)

    def _add_candidate(raw_val, label):
        if raw_val is None:
            return
        if not isinstance(raw_val, str):
            tried.append("<invalid %s: %s>" % (label, type(raw_val).__name__))
            return
        cand = raw_val.strip()
        if not cand or cand in seen_urls:
            return
        seen_urls.add(cand)
        urls.append(cand)

    def _resolve_same_origin_hint(raw_hint):
        if raw_hint is None:
            return None
        if not isinstance(raw_hint, str):
            tried.append("<invalid location_hint: %s>" % type(raw_hint).__name__)
            return None
        hint = raw_hint.strip()
        if not hint or not want_origin:
            return None
        try:
            resolved = urljoin(want_origin + "/", hint)
            if _origin(resolved) != want_origin:
                return None
            return resolved
        except ValueError:
            tried.append("<invalid location_hint: ValueError>")
            return None

    # 登录 302 指向的自有页面（同源 location_hint）优先于集合端点，便于直接采集单主体 claims_echo。
    loc_hint_raw = session.get("location_hint") if isinstance(session, dict) else None
    loc_hint = _resolve_same_origin_hint(loc_hint_raw)
    has_explicit_vurls = any(
        identity.get(k) for k in ("verification_urls", "verification_url", "verify_url")
    )
    if loc_hint and not has_explicit_vurls:
        _add_candidate(loc_hint, "location_hint")
    for key in ("verification_urls", "verification_url", "verify_url"):
        value = identity.get(key)
        if value is None:
            continue
        if isinstance(value, str):
            _add_candidate(value, key)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _add_candidate(item, key)
        else:
            tried.append("<invalid %s: %s>" % (key, type(value).__name__))
    if loc_hint:
        _add_candidate(loc_hint, "location_hint")
    ver_rec = identity.get("verified")
    if isinstance(ver_rec, dict):
        _add_candidate(ver_rec.get("url"), "verified.url")

    if not urls:
        if tried:
            result["signal"] = ("no controlled read established identity (%s)"
                                % "; ".join(tried[:4]))
        return result

    fallback_hit = None
    for raw in urls:
        try:
            url = _url(origin, identity, raw)
            with _client(origin, identity, session) as client:
                response = _send_auth_request(client, origin, "GET", url, timeout=timeout)
                if is_attachment(getattr(response, "headers", None)):
                    tried.append("%s → attachment" % raw)
                    continue
                try:
                    body = response.json()
                except ValueError:
                    body = None
                status = response.status_code
                headers = getattr(response, "headers", None)
                content_type = header_value(headers, "Content-Type")
                subject = _extract_verified_subject(body, identity)
                html_reject_reason = None
                if subject is None and body is None and 200 <= status < 300:
                    raw_text = _response_text(response)
                    html_cand = _extract_verified_html_subject(raw_text, content_type, identity)
                    if html_cand is not None:
                        dep_ok, dep_why = _html_subject_depends_on_session(
                            origin, identity, session, url, raw_text, timeout,
                        )
                        if dep_ok:
                            subject = html_cand
                        else:
                            html_reject_reason = dep_why
                matched = (subject is not None) if require_subject else (
                    subject is not None or _matches_identity(body, identity)
                )
                if not (200 <= status < 300 and matched):
                    if html_reject_reason:
                        tried.append("%s → %s" % (raw, html_reject_reason))
                    else:
                        tried.append("%s → %s" % (raw, status))
                    continue
                raw_bytes = getattr(response, "content", None)
            # 若仅命中集合匹配（subject=None），先记作兜底并继续尝试后续候选，以期拿到单主体 claims_echo。
            if subject is None and not require_subject:
                if fallback_hit is None:
                    fallback_hit = (url, status, raw_bytes, content_type)
                continue
            # 客户端成功退出后才交付该次读取；仅在主体对象确认时回填服务端属性。
            if isinstance(subject, dict) and isinstance(session, dict):
                echo = _echo_from_subject(subject)
                if echo:
                    previous = session.get("claims_echo")
                    merged = previous.copy() if isinstance(previous, dict) else {}
                    merged.update(echo)
                    session["claims_echo"] = merged
            if isinstance(capture, dict):
                try:
                    if isinstance(raw_bytes, (bytes, bytearray)):
                        capture.update(raw_body=bytes(raw_bytes), content_type=content_type)
                except Exception:
                    capture.clear()
            return {"ok": True, "url": url, "status": status,
                    "signal": "body contains identity flag"}
        except Exception as exc:                                  # noqa: BLE001
            tried.append("%s → %s" % (raw, type(exc).__name__))
    if fallback_hit is not None:
        fb_url, fb_status, fb_bytes, fb_ct = fallback_hit
        if isinstance(capture, dict):
            try:
                if isinstance(fb_bytes, (bytes, bytearray)):
                    capture.update(raw_body=bytes(fb_bytes), content_type=fb_ct)
            except Exception:
                capture.clear()
        return {"ok": True, "url": fb_url, "status": fb_status,
                "signal": "body contains identity flag"}
    result["signal"] = ("no controlled read established identity (%s)"
                        % "; ".join(tried[:4]))
    return result


def materialise(session):
    """生成工具层所需的请求头与完整 cookie 属性，不在此处发请求。"""
    _remember(session)
    headers = {}
    for hk, hv in (session.get("headers") or {}).items():
        if isinstance(hv, str) and hv and hv != "<redacted>":
            headers[str(hk)] = hv
    if session.get("bearer") and session["bearer"] != "<redacted>":
        headers.setdefault("Authorization", "Bearer " + session["bearer"])
    cookies = [{key: cookie[key] for key in
                ("name", "value", "domain", "path", "secure", "expires") if key in cookie}
               for cookie in session.get("cookies", [])]
    return headers, cookies


_URL_IN_TEXT_RE = re.compile(r"""https?://[^\s"'<>()`]+""")
_STATIC_ROUTE_WORD_SEG_RE = re.compile(r"^(?:[A-Za-z][A-Za-z_\-]{0,15}|v\d{1,2})$")


def _redact_plain_str_with_secrets(s: str, *, ctf_mode: bool, flag_regex=None) -> str:
    for secret in sorted(_SECRETS, key=len, reverse=True):
        if ctf_mode and _has_ctf_flag_shape(secret, profile="ctf", flag_regex=flag_regex):
            continue
        s = s.replace(secret, "<redacted>")
    return s


def _redact_str_preserving_static_urls(text: str, *, ctf_mode: bool, flag_regex=None) -> str:
    """对文本执行 _SECRETS 替换，同时保护无凭据 URL 的 scheme://host[:port] 与纯词法路由段（防 'admin' 等猜测词破坏 /api/v2/admin/...）。"""
    if not _SECRETS or "http" not in text.lower():
        return _redact_plain_str_with_secrets(text, ctf_mode=ctf_mode, flag_regex=flag_regex)
    out_parts: list[str] = []
    last = 0
    for m in _URL_IN_TEXT_RE.finditer(text):
        if m.start() > last:
            out_parts.append(_redact_plain_str_with_secrets(text[last:m.start()], ctf_mode=ctf_mode, flag_regex=flag_regex))
        raw_u = m.group(0)
        trail = ""
        while raw_u and raw_u[-1] in ".,;:!?)]}，。；：":
            trail = raw_u[-1] + trail
            raw_u = raw_u[:-1]
        try:
            sp = urlsplit(raw_u)
        except ValueError:
            sp = None
        if sp is not None and sp.scheme and sp.netloc and "@" not in sp.netloc:
            segs = sp.path.split("/")
            safe_segs = []
            for seg in segs:
                if not seg or _STATIC_ROUTE_WORD_SEG_RE.fullmatch(seg) or seg.isdigit():
                    safe_segs.append(seg)
                else:
                    safe_segs.append(_redact_plain_str_with_secrets(seg, ctf_mode=ctf_mode, flag_regex=flag_regex))
            safe_q = _redact_plain_str_with_secrets(sp.query, ctf_mode=ctf_mode, flag_regex=flag_regex) if sp.query else ""
            safe_f = _redact_plain_str_with_secrets(sp.fragment, ctf_mode=ctf_mode, flag_regex=flag_regex) if sp.fragment else ""
            rebuilt = f"{sp.scheme}://{sp.netloc}{'/'.join(safe_segs)}"
            if safe_q or "?" in raw_u:
                rebuilt += f"?{safe_q}"
            if safe_f or "#" in raw_u:
                rebuilt += f"#{safe_f}"
            out_parts.append(rebuilt + trail)
        else:
            out_parts.append(_redact_plain_str_with_secrets(m.group(0), ctf_mode=ctf_mode, flag_regex=flag_regex))
        last = m.end()
    if last < len(text):
        out_parts.append(_redact_plain_str_with_secrets(text[last:], ctf_mode=ctf_mode, flag_regex=flag_regex))
    return "".join(out_parts)


def redact(context, *, preserve_identity=True, profile=None, flag_regex=None):
    """复制并清理结构化秘密与已知秘密的字符串回显，保留身份、origin 与 Cookie 名称/安全属性。"""
    ctf_mode = _parsers.is_ctf_profile(profile)
    _remember(context, profile=profile, flag_regex=flag_regex)
    if isinstance(context, dict):
        out = {}
        for key, value in context.items():
            low = str(key).lower()
            if ctf_mode and low == "ctf_flag_value" and isinstance(value, str):
                out[key] = value
            elif low == "cookie":
                if isinstance(value, str):
                    out[key] = (
                        _sanitize_cookie_header(value, profile=profile, flag_regex=flag_regex)
                        if "=" in value
                        else redact(value, preserve_identity=preserve_identity, profile=profile, flag_regex=flag_regex)
                    )
                else:
                    out[key] = "<redacted>"
            elif low == "set-cookie":
                if isinstance(value, str):
                    out[key] = sanitize_set_cookie_header(value, profile=profile, flag_regex=flag_regex)
                elif isinstance(value, list):
                    out[key] = [
                        sanitize_set_cookie_header(v, profile=profile, flag_regex=flag_regex) if isinstance(v, str)
                        else redact(v, preserve_identity=preserve_identity, profile=profile, flag_regex=flag_regex)
                        for v in value
                    ]
                else:
                    out[key] = "<redacted>"
            elif low in _SECRET_DICT_KEYS:
                out[key] = value if _has_ctf_flag_shape(value, profile=profile, flag_regex=flag_regex) else "<redacted>"
            elif low == "value" and "name" in context:
                out[key] = value if _has_ctf_flag_shape(value, profile=profile, flag_regex=flag_regex) else "<redacted>"
            elif low in ("headers", "__evidence_headers__") and isinstance(value, dict):
                out[key] = {
                    hk: (
                        sanitize_set_cookie_header(hv, profile=profile, flag_regex=flag_regex)
                        if str(hk).lower() == "set-cookie" and isinstance(hv, str)
                        else (
                            _sanitize_cookie_header(hv, profile=profile, flag_regex=flag_regex)
                            if str(hk).lower() == "cookie" and isinstance(hv, str)
                            else (
                                hv
                                if (_is_non_secret_header_key(str(hk).lower()) or _has_ctf_flag_shape(hv, profile=profile, flag_regex=flag_regex))
                                else "<redacted>"
                            )
                        )
                    )
                    for hk, hv in value.items()
                }
            elif low == "fields" and isinstance(value, dict):
                password_key = context.get("password_key", "password")
                out[key] = {k: "<redacted>" if k == password_key else redact(v, preserve_identity=preserve_identity, profile=profile, flag_regex=flag_regex)
                            for k, v in value.items()}
            elif preserve_identity and low in ("identity_id", "identity_used", "identity_contrast", "origin"):
                out[key] = copy.deepcopy(value)
            else:
                out[key] = redact(value, preserve_identity=preserve_identity, profile=profile, flag_regex=flag_regex)
        return out
    if isinstance(context, (list, tuple)):
        return [redact(value, preserve_identity=preserve_identity, profile=profile, flag_regex=flag_regex) for value in context]
    if isinstance(context, str):
        context = _redact_str_preserving_static_urls(context, ctf_mode=ctf_mode, flag_regex=flag_regex)
        context = re.sub(
            r'(?i)("(?:password|token|access_token|jwt|id_token|bearer|authorization|cookie_header|x-api-key|x-auth-token|api_key|apikey)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"',
            lambda m: m.group(0) if _has_ctf_flag_shape(m.group(2), profile=profile, flag_regex=flag_regex) else (m.group(1) + '"<redacted>"'),
            context,
        )
        context = re.sub(
            r'(?i)("cookie"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"',
            lambda m: m.group(1) + '"' + (_sanitize_cookie_header(m.group(2), profile=profile, flag_regex=flag_regex) if "=" in m.group(2) else m.group(2)) + '"',
            context,
        )
        context = re.sub(
            r'(?i)("set-cookie"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"',
            lambda m: m.group(1) + '"' + sanitize_set_cookie_header(m.group(2), profile=profile, flag_regex=flag_regex) + '"',
            context,
        )
        context = re.sub(r"(?i)(shared\s+password\s*[:=]?\s*)[^\s<>]+", r"\1<redacted>", context)
        context = re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", "<redacted>", context)
        if os.environ.get("FX_REDACT_PREFIX_KEYS", "1").strip() != "0":
            import evidence_assert as _ea
            context = _ea.VENDOR_PREFIX_TOKEN_RE.sub(
                lambda m: (
                    m.group(0)
                    if (
                        _has_ctf_flag_shape(m.group(0), profile=profile, flag_regex=flag_regex)
                        or any(w in m.group(0).lower() for w in ("example", "placeholder", "xxxx", "changeme"))
                    )
                    else "<redacted>"
                ),
                context,
            )
        return re.sub(r"(?i)Bearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer <redacted>", context)
    return copy.deepcopy(context)


def _is_verified_record(ver):
    """判断认证核验记录是否成功：仅接受 dict，兼容 verified={'ok': True, ...} 与 2xx status 形态。"""
    if not isinstance(ver, dict):
        return False
    if ver.get("ok") is True:
        return True
    if ver.get("ok") is False:
        return False
    st = ver.get("status")
    return isinstance(st, int) and 200 <= st < 300


def _usable_cookies(cookies):
    """筛选可实际发送的有效 cookie（必须有非空 name 与非脱敏 value）。"""
    if not isinstance(cookies, list):
        return []
    out = []
    for c in cookies:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        val = c.get("value")
        if name and isinstance(val, str) and val and val != "<redacted>":
            out.append(c)
    return out


def is_dead_auto_discovered_identity(item) -> bool:
    """判定是否为 L0 自动从 JS/页面提取但登录探活已证实无任何会话产物的无效身份。
    用户显式传入的 seed / human-hot-inject / derived-artifact 身份绝不在此列。
    """
    if not isinstance(item, dict):
        return False
    if str(item.get("source") or "").strip() not in ("js-discovered", "page-documented"):
        return False
    if _is_verified_record(item.get("verified")):
        return False
    sess = item.get("session") if isinstance(item.get("session"), dict) else {}
    hdrs_m, cookies_m = materialise(sess)
    if hdrs_m or cookies_m:
        return False
    return bool(item.get("login_failure_reason") or not sess)


def auth_capability_summary(auth_ctx, origin=None):
    """汇总当前源站可用认证能力，区分多身份/单身份/可恢复身份/无会话站点（避免 stateless 靶场误判）。"""
    origin_filter_given = origin is not None and bool(str(origin).strip())
    want_origin = _origin(origin) if origin_filter_given else None
    if origin_filter_given and not want_origin:
        return {
            "mode": "stateless_or_none",
            "verified_identities": [],
            "recoverable_identities": [],
            "configured_identities": [],
            "has_jwt": False,
            "has_cookie_session": False,
            "unprotected_cookie_session": False,
            "cookie_identities": [],
            "bearer_only_identities": [],
            "cookie_attrs": [],
        }
    verified_identities = []
    recoverable_identities = []
    configured_identities = []
    seen_verified, seen_recoverable, seen_configured = set(), set(), set()
    has_jwt = False
    has_cookie_session = False
    cookie_identities = []
    bearer_only_identities = []
    cookie_attrs = []

    if isinstance(auth_ctx, dict):
        ctx_origin = _origin(auth_ctx.get("origin")) if isinstance(auth_ctx.get("origin"), str) and auth_ctx.get("origin") else None
        raw_idents = auth_ctx.get("identities")
        ident_iter = raw_idents if isinstance(raw_idents, (list, tuple)) else ()
        for item in ident_iter:
            if not isinstance(item, dict):
                continue
            if is_dead_auto_discovered_identity(item):
                continue
            iid = str(item.get("identity_id") or "").strip()
            if not iid or iid.lower() == "anonymous":
                continue
            item_origin = _origin(item.get("origin")) if item.get("origin") else ctx_origin
            if want_origin and (not item_origin or item_origin != want_origin):
                continue
            if iid not in seen_configured:
                seen_configured.add(iid)
                configured_identities.append(iid)
            sess = item.get("session") if isinstance(item.get("session"), dict) else {}
            bearer = sess.get("bearer")
            cookies = _usable_cookies(sess.get("cookies"))
            hdrs = sess.get("headers") if isinstance(sess.get("headers"), dict) else {}
            has_material = bool(
                (isinstance(bearer, str) and bearer and bearer != "<redacted>")
                or cookies
                or any(
                    isinstance(k, str)
                    and k.strip().lower() not in _NON_SECRET_HEADER_KEYS
                    and isinstance(v, str) and v and v != "<redacted>"
                    for k, v in hdrs.items()
                )
            )
            has_login = isinstance(item.get("login"), dict) and bool(item["login"].get("url"))
            is_verified = _is_verified_record(item.get("verified"))
            if is_verified and has_material:
                if iid not in seen_verified:
                    seen_verified.add(iid)
                    verified_identities.append(iid)
                    if iid in seen_recoverable:
                        seen_recoverable.discard(iid)
                        recoverable_identities[:] = [x for x in recoverable_identities if x != iid]
                if isinstance(bearer, str) and bearer.count(".") == 2:
                    has_jwt = True
                if cookies:
                    has_cookie_session = True
                    if iid not in cookie_identities:
                        cookie_identities.append(iid)
                    for c in cookies:
                        cookie_attrs.append({
                            "name": str(c["name"]),
                            "secure": bool(c.get("secure", False)),
                            "httponly": bool(c.get("httponly", False)),
                            "samesite": c.get("samesite"),
                        })
                elif bearer or hdrs:
                    if iid not in bearer_only_identities:
                        bearer_only_identities.append(iid)
            elif (has_login or has_material) and iid not in seen_verified and iid not in seen_recoverable:
                seen_recoverable.add(iid)
                recoverable_identities.append(iid)

    if len(verified_identities) >= 2:
        mode = "verified_multi_actor"
    elif len(verified_identities) == 1:
        mode = "verified_single_actor"
    elif recoverable_identities:
        mode = "recoverable_auth"
    else:
        mode = "stateless_or_none"

    non_sess = _non_session_cookie_names()
    session_cookie_attrs = [
        c for c in cookie_attrs
        if isinstance(c, dict) and str(c.get("name") or "").strip().lower() not in non_sess
    ]
    unprotected_cookie_session = bool(
        has_cookie_session
        and (
            (not cookie_attrs)
            or any(
                str(c.get("samesite") or "").strip().lower() not in ("strict", "lax")
                for c in session_cookie_attrs
            )
        )
    )
    return {
        "mode": mode,
        "verified_identities": verified_identities,
        "recoverable_identities": recoverable_identities,
        "configured_identities": configured_identities,
        "has_jwt": has_jwt,
        "has_cookie_session": has_cookie_session,
        "unprotected_cookie_session": unprotected_cookie_session,
        "cookie_identities": cookie_identities,
        "bearer_only_identities": bearer_only_identities,
        "cookie_attrs": cookie_attrs,
    }


# 主体声明解析（identity.claims 优先，其次已核验绑定主体的 session.claims_echo）
# 两来源对同一字段给出不同非空值时保留冲突，不择一。
_ROLE_CLAIM_KEYS = ("role", "user_role", "account_role", "account_type", "accountType", "userType")
_ADMIN_FLAG_KEYS = ("is_admin", "is_superuser", "is_staff", "superuser", "admin")
_TEAM_CLAIM_KEYS = ("team", "tenant", "tenant_id", "org", "organization", "workspace", "department")


def _first_text_claim(claims, keys):
    for key in keys:
        val = claims.get(key)
        if isinstance(val, bool):
            continue
        if isinstance(val, (str, int)) and str(val).strip():
            return str(val).strip()
    return None


def _role_claim(claims):
    if not isinstance(claims, dict):
        return None
    for flag in _ADMIN_FLAG_KEYS:
        if claims.get(flag) is True:
            return "admin"
    return _first_text_claim(claims, _ROLE_CLAIM_KEYS)


def _team_claim(claims):
    if not isinstance(claims, dict):
        return None
    return _first_text_claim(claims, _TEAM_CLAIM_KEYS)


def principal_echo_enabled():
    """主体声明回退开关：默认采纳已核验的 session.claims_echo。

    FX_PRINCIPAL_ECHO=0 时仅采纳 identity.claims，不采纳会话回显。
    """
    return os.environ.get("FX_PRINCIPAL_ECHO", "1") != "0"


def resolve_principal(identity):
    """解析一个身份的主体声明，返回 role/team 的值、来源、冲突与合并后的 claims。

    返回::
        {"role", "team",               # 小写归一；取不到为 None
         "role_source", "team_source", # "claims" | "session_echo" | None
         "claims",                     # 合并后的声明（声明值覆盖观测值）
         "conflicts",                  # [{"field","values","sources"}]
         "verified",                   # 是否有可采信的来源
         "echo_suppressed"}            # 是否存在被开关关闭的会话回显
    """
    ident = identity if isinstance(identity, dict) else {}
    declared = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
    session = ident.get("session") if isinstance(ident.get("session"), dict) else {}
    echo = session.get("claims_echo") if isinstance(session.get("claims_echo"), dict) else {}
    echo_allowed = principal_echo_enabled()
    explicit_verify_failed = (
        ("verified" in ident and ident.get("verified") is None)
        or (isinstance(ident.get("verified"), dict) and ident["verified"].get("ok") is False)
        or ident.get("verification_failed") is True
    )
    echo_verified = (
        echo_allowed
        and bool(echo)
        and not explicit_verify_failed
        and (
            _is_verified_record(ident.get("verified"))
            or session.get("login_subject_verified") is True
        )
    )
    observed = dict(echo) if echo_verified else {}

    merged = {}
    merged.update(observed)
    merged.update(declared)

    conflicts = []
    values = {}
    sources = {}
    for field, getter in (("role", _role_claim), ("team", _team_claim)):
        declared_value = getter(declared)
        observed_value = getter(observed)
        if (declared_value and observed_value
                and str(declared_value).casefold() != str(observed_value).casefold()):
            conflicts.append({
                "field": field,
                "values": [str(declared_value), str(observed_value)],
                "sources": ["claims", "session_echo"],
            })
        if declared_value:
            values[field], sources[field] = str(declared_value).casefold(), "claims"
        elif observed_value:
            values[field], sources[field] = str(observed_value).casefold(), "session_echo"
        else:
            values[field], sources[field] = None, None

    return {
        "role": values["role"],
        "team": values["team"],
        "role_source": sources["role"],
        "team_source": sources["team"],
        "claims": merged,
        "conflicts": conflicts,
        "verified": bool(declared) or echo_verified,
        "echo_suppressed": bool(echo) and not echo_allowed,
    }


def select_identity_record(identity_id, *, task_auth=None, auth_context=None, origin=None):
    """按「当前任务会话优先 → 同源约束 → 绝不以全局旧记录覆盖本次核验」选择主体记录。

    供 l2_execute._evaluate_http_assertion 与 l2_primitives._actor_dict 共用单一真相源：
      - 若 task_auth.identities 中已记录该 identity_id（含本次核验失败 verified=None），
        仅采信本次任务记录，绝不回退读取 auth_context 中的陈旧高权角色；
      - 指定 origin 时，跨 origin 的主体记录一律不采信。
    """
    iid = str(identity_id or "").strip() if isinstance(identity_id, str) else ""
    if not iid or iid == "anonymous":
        return None
    want_origin = _origin(origin) if isinstance(origin, str) and origin.strip() else ""

    def _rec_origin(rec, default_origin=""):
        raw_o = rec.get("origin") or default_origin
        return _origin(raw_o) if isinstance(raw_o, str) and raw_o.strip() else ""

    def _pick_from(identities, default_origin="", sessions=None):
        if not isinstance(identities, (list, tuple)):
            return False, None
        saw_iid = False
        sess_origin = ""
        if isinstance(sessions, dict) and isinstance(sessions.get(iid), dict):
            so = sessions[iid].get("origin")
            if isinstance(so, str) and so.strip():
                sess_origin = so
        for rec in identities:
            if not isinstance(rec, dict) or rec.get("identity_id") != iid:
                continue
            saw_iid = True
            ro = _rec_origin(rec, sess_origin or default_origin)
            if not want_origin or not ro or ro == want_origin:
                return True, rec
        return saw_iid, None

    if isinstance(task_auth, dict):
        ta_origin = task_auth.get("origin") if isinstance(task_auth.get("origin"), str) else ""
        ta_sessions = task_auth.get("sessions") if isinstance(task_auth.get("sessions"), dict) else None
        saw_in_task, task_rec = _pick_from(
            task_auth.get("identities"), default_origin=ta_origin, sessions=ta_sessions,
        )
        if saw_in_task:
            return task_rec

    if isinstance(auth_context, dict):
        ac_origin = auth_context.get("origin") if isinstance(auth_context.get("origin"), str) else ""
        _saw_ac, ac_rec = _pick_from(auth_context.get("identities"), default_origin=ac_origin)
        return ac_rec

    return None


# 运行中 / 续跑热补凭据（同源校验 + 0600 落盘 + 剥离未核验自报字段）

_REOPENABLE_AUTH_FAILURES = frozenset({
    "auth_enforced",
    "auth_unavailable",
    "session_not_attached",
    "auth_setup_failed",
    "authentication_required",
    "auth_context_missing",
    "session_expired",
    "forbidden",
})

_AUTHZ_LOW_PRIV_ATTACKS = frozenset({
    "idor", "func_authz", "unauth_access", "csrf",
    "mass_assignment", "state_change", "stale_session",
})


def _normalize_hot_accounts_payload(source, want_origin):
    """解析热补凭据来源（文件路径 / dict / list），强制同源并剥离自报 verified/claims_echo。"""
    if isinstance(source, (str, os.PathLike)):
        with open(source, encoding="utf-8") as stream:
            raw = json.load(stream)
    else:
        raw = copy.deepcopy(source)

    if isinstance(raw, list):
        file_origin, raw_accounts = want_origin, raw
    elif isinstance(raw, dict):
        file_origin = _origin(raw.get("origin") or want_origin)
        if isinstance(raw.get("accounts"), list):
            raw_accounts = raw["accounts"]
        elif isinstance(raw.get("identities"), list):
            raw_accounts = raw["identities"]
        else:
            raw_accounts = [raw]
    else:
        raise ValueError("invalid hot auth payload schema")

    if file_origin != want_origin:
        raise ValueError("hot auth origin mismatch: %s != %s" % (file_origin, want_origin))
    if not raw_accounts:
        raise ValueError("hot auth payload contains no accounts")

    host = urlsplit(want_origin).hostname or ""
    out, seen_ids = [], set()
    for entry in raw_accounts:
        iid, clean, has_pre = _normalize_seed_account_entry(
            entry, want_origin, host, source_tag="human-hot-inject", allow_claim_shortcuts=True,
        )
        if iid in seen_ids:
            raise ValueError("duplicate identity_id: %r" % iid)
        seen_ids.add(iid)
        rec = {
            "identity_id": iid,
            "origin": want_origin,
            "source": "human-hot-inject",
            "hot_injected": True,
            "hot_injected_at": state.now(),
            "verified": None,
        }
        for copy_k in ("username", "password", "password_ref", "login", "claims",
                       "identity_markers", "verification_urls"):
            if copy_k in clean:
                rec[copy_k] = clean[copy_k]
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
    rundir,
    want_origin: str,
    recs: list[dict],
    *,
    reopen_blocked: bool = False,
    reopen_flag_key: str = "reopened_by_hot_auth",
    bind_non_authz_to: str | None = None,
    ckpt_list_key: str = "hot_injected_identities",
    ckpt_ts_key: str = "last_hot_auth_at",
    id_result_key: str = "injected_ids",
) -> dict:
    """单一真相源：同源合并身份至 0600 l0_auth.json，可选重开鉴权受阻任务并递增 checkpoint 修订号。"""
    existing = load(rundir)
    if existing is None:
        ctx = {"version": 1, "origin": want_origin, "identities": []}
    else:
        if _origin(existing.get("origin") or "") != want_origin:
            raise ValueError("existing l0_auth.json origin mismatch")
        ctx = copy.deepcopy(existing)

    by_id = {
        rec["identity_id"]: idx
        for idx, rec in enumerate(ctx["identities"])
        if isinstance(rec, dict) and rec.get("identity_id")
    }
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
    if reopen_blocked and changed_ids:
        l1_raw = state.read(rundir, "l1")
        if isinstance(l1_raw, list):
            atts_raw = state.read(rundir, "l2_attempts")
            att_failures_by_tid = {}
            for a in (atts_raw if isinstance(atts_raw, list) else []):
                if not isinstance(a, dict) or not isinstance(a.get("task_id"), str):
                    continue
                pf_a = str(a.get("primary_failure") or a.get("error") or "").strip().lower()
                att_failures_by_tid.setdefault(a["task_id"], []).append((pf_a, bool(a.get("assert_passed"))))

            def _reopen_tasks(cur):
                out_tasks = []
                for t in cur or []:
                    if not isinstance(t, dict):
                        out_tasks.append(t)
                        continue
                    tid = t.get("task_id")
                    pf = str(t.get("primary_failure") or t.get("error") or "").strip().lower()
                    att_rows = att_failures_by_tid.get(tid) or []
                    atts_auth_blocked = bool(att_rows) and all(
                        (not ap) and (pfa in _REOPENABLE_AUTH_FAILURES)
                        for pfa, ap in att_rows
                    )
                    if t.get("status") == "exhausted" and (pf in _REOPENABLE_AUTH_FAILURES or atts_auth_blocked):
                        nt = dict(t, status="pending", **{reopen_flag_key: True})
                        for k_drop in ("defer_reason", "primary_failure", "error", "preflight"):
                            nt.pop(k_drop, None)
                        if bind_non_authz_to:
                            atk_l = str(nt.get("attack") or "").strip().lower()
                            if atk_l and atk_l not in _AUTHZ_LOW_PRIV_ATTACKS:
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
    state.update_checkpoint(
        rundir,
        auth_revision=prev_rev + 1,
        **{
            ckpt_list_key: list(dict.fromkeys(prev_list + changed_ids)),
            ckpt_ts_key: state.now(),
        },
    )
    return {
        "ok": True,
        "origin": want_origin,
        id_result_key: changed_ids,
        "total_identities": len(ctx["identities"]),
        "auth_revision": prev_rev + 1,
        "reopened_task_ids": reopened_ids,
    }


def hot_inject_auth(rundir, source, *, target_origin=None, verify_now=False,
                    reopen_blocked=False):
    """向已有 rundir 热注入 Cookie / Bearer / 账号凭据（同源校验、0600 落盘、幂等合并）。"""
    meta = state.read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    want_origin = _origin(target_origin or meta.get("target") or "")
    if not want_origin or "://" not in want_origin:
        raise ValueError("invalid or missing target origin for hot auth injection")

    injected_recs = _normalize_hot_accounts_payload(source, want_origin)

    if verify_now:
        import tools as _tools
        scope_hosts = meta.get("scope") if isinstance(meta.get("scope"), list) else []
        meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
        if scope_hosts:
            _tools.set_scope(
                scope_hosts,
                ports=meta_cfg.get("scope_ports") or None,
                wildcard=bool(meta_cfg.get("scope_wildcard")),
            )
        for rec in injected_recs:
            has_login = bool((rec.get("login") or {}).get("url"))
            sess = rec.get("session") if isinstance(rec.get("session"), dict) else {}
            hdrs, cks = materialise(sess)
            if (hdrs or cks) and rec.get("verification_urls"):
                proof = verify(want_origin, sess, rec, require_subject=not has_login)
                if proof.get("ok"):
                    rec["verified"] = proof
            elif has_login:
                fresh = login(want_origin, rec)
                if fresh is not None:
                    rec["session"] = fresh
                    proof = verify(want_origin, fresh, rec, require_subject=False)
                    if not proof.get("ok"):
                        proof = login_proof(fresh, rec) or proof
                    if proof.get("ok"):
                        rec["verified"] = proof

    return _upsert_identities_and_reopen(
        rundir,
        want_origin,
        injected_recs,
        reopen_blocked=reopen_blocked,
        reopen_flag_key="reopened_by_hot_auth",
        ckpt_list_key="hot_injected_identities",
        ckpt_ts_key="last_hot_auth_at",
        id_result_key="injected_ids",
    )


def maybe_ingest_hot_auth(rundir, *, target_origin=None, reopen_blocked=False):
    """若 <rundir>/hot_auth.json 存在，则自动合并入 l0_auth.json 并归档为 0600 文件。"""
    if not rundir:
        return None
    hot_path = os.path.join(rundir, "hot_auth.json")
    if not os.path.isfile(hot_path):
        return None
    try:
        if os.path.getsize(hot_path) == 0:
            return None
    except OSError:
        return None
    res = hot_inject_auth(
        rundir, hot_path, target_origin=target_origin, reopen_blocked=reopen_blocked,
    )
    archived = os.path.join(rundir, "hot_auth.ingested.json")
    os.replace(hot_path, archived)
    try:
        os.chmod(archived, 0o600)
    except OSError:
        pass
    return res


def register_derived_identity(rundir, identity_spec, *, target_origin=None, reopen_blocked=False):
    """将跨阶段捕获并经同源校验的新会话/凭据写回 l0_auth.json（0600），可选重开 401/403 受阻任务。"""
    meta = state.read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    want_origin = _origin(target_origin or meta.get("target") or "")
    if not want_origin or "://" not in want_origin:
        raise ValueError("invalid or missing target origin for derived identity registration")

    recs = _normalize_hot_accounts_payload(identity_spec, want_origin)
    for rec in recs:
        rec["source"] = "derived-artifact"
        rec["derived_at"] = state.now()
        rec.pop("hot_injected", None)
        rec.pop("hot_injected_at", None)

    primary_iid = recs[0]["identity_id"] if recs else None
    return _upsert_identities_and_reopen(
        rundir,
        want_origin,
        recs,
        reopen_blocked=bool(reopen_blocked and primary_iid),
        reopen_flag_key="reopened_by_derived_auth",
        bind_non_authz_to=primary_iid,
        ckpt_list_key="derived_identities",
        ckpt_ts_key="last_derived_auth_at",
        id_result_key="registered_ids",
    )

# L2 会话过期 401 单锁自动续期（每身份每轮最多 2 次，默认开启）
_AUTO_REFRESH_META_LOCK = threading.RLock()
_AUTO_REFRESH_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_AUTO_REFRESH_STATE: dict[tuple[str, str], dict] = {}
_AUTO_REFRESH_MAX_PER_IDENTITY = 2


def auto_refresh_enabled() -> bool:
    """回滚开关：FX_AUTH_AUTO_REFRESH=0 时关闭 401 会话单锁自动续期。"""
    return os.environ.get("FX_AUTH_AUTO_REFRESH", "1").strip() != "0"


def reset_auto_refresh_state() -> None:
    """每轮 L2 开始时复位每身份连续 401 计数与续期次数上限。"""
    with _AUTO_REFRESH_META_LOCK:
        _AUTO_REFRESH_STATE.clear()


def _auto_refresh_lock_for(key: tuple[str, str]) -> threading.Lock:
    with _AUTO_REFRESH_META_LOCK:
        lock = _AUTO_REFRESH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _AUTO_REFRESH_LOCKS[key] = lock
        return lock


def _auth_material_fingerprint(obj) -> str:
    """仅基于归一化认证头/Cookie 计算会话指纹（不用于任何落盘或日志）。"""
    if not isinstance(obj, dict):
        return ""
    try:
        headers, cookies = materialise(obj)
    except Exception:                                             # noqa: BLE001
        return ""
    norm_headers = {
        str(k).lower(): str(v)
        for k, v in (headers or {}).items()
        if isinstance(k, str) and isinstance(v, str) and v and v != "<redacted>"
    }
    norm_cookies = sorted(
        (
            str(c.get("name") or ""), str(c.get("value") or ""),
            str(c.get("domain") or ""), str(c.get("path") or "/"),
            bool(c.get("secure")),
        )
        for c in (cookies or ())
        if isinstance(c, dict) and c.get("name") and c.get("value") not in (None, "", "<redacted>")
    )
    raw = json.dumps([norm_headers, norm_cookies], sort_keys=True, ensure_ascii=False)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _load_identity_record_for_refresh(origin, identity_id, rundir, material):
    """返回 (identity_record, auth_context) 或 (None, None)；严格同源，仅接受已核验记录或显式 verified 材料。"""
    norm_origin = _origin(origin)
    if not norm_origin:
        return None, None
    mat = material if isinstance(material, dict) else {}
    mat_origin = _origin(mat.get("origin") or "") if mat.get("origin") else ""
    if mat_origin and mat_origin != norm_origin:
        return None, None
    ctx = None
    if rundir:
        try:
            ctx = load(rundir)
        except Exception:                                         # noqa: BLE001
            ctx = None
        if isinstance(ctx, dict) and _origin(ctx.get("origin") or "") == norm_origin:
            for ident in ctx.get("identities") or ():
                if not isinstance(ident, dict):
                    continue
                if str(ident.get("identity_id") or "").strip() != identity_id:
                    continue
                if _origin(ident.get("origin") or norm_origin) != norm_origin:
                    continue
                if not (_is_verified_record(ident.get("verified")) or mat.get("verified") is True):
                    return None, ctx
                rec = copy.deepcopy(ident)
                rec["identity_id"] = identity_id
                rec["origin"] = norm_origin
                mat_login = mat.get("login") if isinstance(mat.get("login"), dict) else {}
                rec_login = rec.get("login") if isinstance(rec.get("login"), dict) else {}
                if mat_login.get("url"):
                    merged_login = dict(rec_login)
                    merged_login.update(mat_login)
                    rec["login"] = merged_login
                for k in ("password", "password_ref", "username", "claims", "verification_urls", "refresh_token", "refresh_url"):
                    if mat.get(k) is not None and rec.get(k) is None:
                        rec[k] = copy.deepcopy(mat.get(k))
                return rec, ctx
    login_cfg = mat.get("login") if isinstance(mat.get("login"), dict) else {}
    has_refresh_tok = bool(
        str(mat.get("refresh_token") or ((mat.get("session") or {}).get("refresh_token") if isinstance(mat.get("session"), dict) else "") or "").strip()
    )
    if not login_cfg.get("url") and not has_refresh_tok:
        return None, ctx
    if login_cfg.get("url"):
        login_url_raw = str(login_cfg.get("url") or "").strip()
        if "://" in login_url_raw and _origin(login_url_raw) != norm_origin:
            return None, ctx
    if mat.get("verified") is False:
        return None, ctx
    rec = {"identity_id": identity_id, "origin": norm_origin, "login": copy.deepcopy(login_cfg)}
    for k in ("password", "password_ref", "username", "claims", "verification_urls", "refresh_token", "refresh_url", "session"):
        if mat.get(k) is not None:
            rec[k] = copy.deepcopy(mat.get(k))
    return rec, ctx


_AUTH_CRED_PATH_SEGMENTS = frozenset({
    "login", "signin", "sign-in", "token", "oauth", "authenticate", "session",
})
_AUTH_CRED_USER_KEYS = frozenset({
    "username", "user", "email", "mail", "login", "account",
    "client_id", "phone", "mobile", "uid", "identifier", "sub",
})
_AUTH_CRED_SECRET_KEYS = frozenset({
    "password", "passwd", "pwd", "pass", "client_secret",
})


def _payload_has_credentials(payload) -> bool:
    """判断请求体是否同时携带账号标识键与口令/密钥键（仅看键名，不记录或外泄值）。"""
    if payload is None:
        return False
    obj = payload
    if isinstance(obj, (bytes, bytearray)):
        try:
            obj = obj.decode("utf-8", errors="ignore")
        except Exception:                                         # noqa: BLE001
            return False
    if isinstance(obj, str):
        raw = obj.strip()
        if not raw:
            return False
        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
            except Exception:                                     # noqa: BLE001
                return False
            obj = parsed
        elif "=" in raw:
            try:
                qs = parse_qs(raw, keep_blank_values=True)
            except Exception:                                     # noqa: BLE001
                return False
            keys = {str(k).strip().lower() for k in qs.keys()}
            return bool((keys & _AUTH_CRED_USER_KEYS) and (keys & _AUTH_CRED_SECRET_KEYS))
        else:
            return False
    if not isinstance(obj, dict):
        return False
    keys = set()
    for k, v in obj.items():
        if isinstance(k, str):
            keys.add(k.strip().lower())
        if isinstance(v, dict):
            for nk in v.keys():
                if isinstance(nk, str):
                    keys.add(nk.strip().lower())
    return bool((keys & _AUTH_CRED_USER_KEYS) and (keys & _AUTH_CRED_SECRET_KEYS))


def _login_cfg_matches_target(login_cfg, base_origin: str, req_origin: str, req_path: str) -> bool:
    if not isinstance(login_cfg, dict):
        return False
    raw_url = login_cfg.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False
    raw_url = raw_url.strip()
    if "://" in raw_url:
        if contracts.has_ambiguous_url_syntax(raw_url):
            return False
        cand_origin = _origin(raw_url)
        if not cand_origin or cand_origin != req_origin or (base_origin and cand_origin != base_origin):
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
    cand_path = urlsplit(abs_url).path.rstrip("/").lower() or "/"
    return cand_path == req_path


def is_auth_credential_endpoint(url, *, material=None, auth_ctx=None, payload=None) -> bool:
    """判定请求是否为同源登录/发证端点或携带账密探测认证路由的请求。"""
    if not isinstance(url, str) or not url.strip():
        return False
    raw = url.strip()
    if contracts.has_ambiguous_url_syntax(raw):
        return False
    req_origin = _origin(raw)
    if not req_origin:
        return False
    req_path = urlsplit(raw).path.rstrip("/").lower() or "/"
    if isinstance(material, dict):
        mat_origin = _origin(material.get("origin") or "") if material.get("origin") else ""
        if (not mat_origin or mat_origin == req_origin) and _login_cfg_matches_target(
            material.get("login"), mat_origin, req_origin, req_path
        ):
            return True
    if isinstance(auth_ctx, dict) and _origin(auth_ctx.get("origin") or "") == req_origin:
        identities = auth_ctx.get("identities")
        if isinstance(identities, (list, tuple)):
            for ident in identities:
                if not isinstance(ident, dict):
                    continue
                io = _origin(ident.get("origin") or auth_ctx.get("origin") or "")
                if io == req_origin and _login_cfg_matches_target(
                    ident.get("login"), io, req_origin, req_path
                ):
                    return True
    segs = [s for s in req_path.split("/") if s]
    if segs and any(s in _AUTH_CRED_PATH_SEGMENTS for s in segs[-2:]):
        if _payload_has_credentials(payload):
            return True
    return False


def _refresh_via_token_grant(origin: str, rec: dict) -> dict | None:
    """在仅持有 refresh_token（无明文密码）时，向同源 token 端点执行 grant_type=refresh_token 换票。"""
    if not isinstance(rec, dict):
        return None
    sess = rec.get("session") if isinstance(rec.get("session"), dict) else {}
    rtok = str(
        rec.get("refresh_token")
        or sess.get("refresh_token")
        or ""
    ).strip()
    if not rtok:
        return None
    raw_url = str(rec.get("refresh_url") or sess.get("refresh_url") or "").strip()
    candidates = [raw_url] if raw_url else ["/oauth/token", "/api/auth/refresh", "/auth/refresh"]
    norm_orig = _origin(origin)
    if not norm_orig:
        return None
    for cand in candidates:
        full_url = cand if "://" in cand else urljoin(norm_orig + "/", cand)
        if _origin(full_url) != norm_orig:
            continue
        client = _client(norm_orig, rec)
        try:
            resp = _send_auth_request(
                client,
                norm_orig,
                "POST",
                full_url,
                data={"grant_type": "refresh_token", "refresh_token": rtok},
                timeout=10,
            )
        except Exception:                                         # noqa: BLE001
            continue
        finally:
            try:
                client.close()
            except Exception:                                     # noqa: BLE001
                pass
        st = getattr(resp, "status_code", None)
        if not isinstance(st, int) or not (200 <= st < 300):
            continue
        try:
            data = resp.json()
        except (ValueError, TypeError):
            continue
        if not isinstance(data, dict):
            continue
        new_access = str(data.get("access_token") or data.get("token") or data.get("jwt") or "").strip()
        if not new_access:
            continue
        new_refresh = str(data.get("refresh_token") or rtok).strip()
        _remember(new_access)
        _remember(new_refresh)
        return {
            "bearer": new_access,
            "headers": {"Authorization": f"Bearer {new_access}"},
            "refresh_token": new_refresh,
            "refresh_url": full_url,
            "cookies": copy.deepcopy(sess.get("cookies") or []),
            "token_source": "refresh_token_grant",
        }
    return None


def ensure_fresh_idempotency_headers(headers: dict | None) -> dict:
    """为包含单次幂等/Nonce 头的写重放生成新鲜 UUIDv4，避免 409 重复键冲突。"""
    import uuid
    out = dict(headers) if isinstance(headers, dict) else {}
    for hk in list(out.keys()):
        if isinstance(hk, str) and hk.lower() in ("idempotency-key", "x-idempotency-key", "x-request-nonce"):
            out[hk] = str(uuid.uuid4())
    return out


def observe_identity_response(
    origin,
    identity_id,
    status_code,
    *,
    material=None,
    rundir=None,
    max_attempts: int = _AUTO_REFRESH_MAX_PER_IDENTITY,
    request_url=None,
    is_credential_probe: bool = False,
    request_payload=None,
    auth_ctx=None,
):
    """记录身份响应并按「连续 2 次 401」单飞触发一次重新登录。

    返回 None（未触发/非 401/登录端点豁免）或 dict：
      {"refresh_attempted": bool, "refreshed": bool, "session": dict|None,
       "single_flight": bool, "attempts": int, "reason": str}
    非 401 仅复位连续计数；命中登录/发证端点或显式凭据探测时既不递增也不清零计数。
    并发 401 由同一身份锁串行化，仅首个线程执行登录，其余线程直接复用刚刷新出的会话。
    """
    if not auto_refresh_enabled():
        return None
    norm_origin = _origin(origin)
    iid = str(identity_id or "").strip()
    if not norm_origin or not iid or iid == "anonymous":
        return None
    mat = material if isinstance(material, dict) else {}
    mat_origin = _origin(mat.get("origin") or "") if mat.get("origin") else ""
    if mat_origin and mat_origin != norm_origin:
        return None
    key = (norm_origin, iid)
    key_lock = _auto_refresh_lock_for(key)
    with key_lock:
        ref_state = _AUTO_REFRESH_STATE.setdefault(key, {
            "attempts": 0,
            "generation": 0,
            "consecutive_401": 0,
            "latest_fingerprint": "",
            "latest_session": None,
            "retired_fingerprints": [],
            "last_error": "",
        })
        try:
            st_code = int(status_code)
        except (TypeError, ValueError):
            st_code = None
        if is_credential_probe:
            return None
        if request_url is not None:
            _probe_ctx = auth_ctx if isinstance(auth_ctx, dict) else None
            if is_auth_credential_endpoint(
                request_url, material=mat, auth_ctx=_probe_ctx, payload=request_payload
            ):
                return None
            if _probe_ctx is None and rundir and st_code == 401:
                try:
                    _disk_ctx = load(rundir)
                except Exception:                                 # noqa: BLE001
                    _disk_ctx = None
                if is_auth_credential_endpoint(
                    request_url, material=mat, auth_ctx=_disk_ctx, payload=request_payload
                ):
                    return None
        if st_code != 401:
            ref_state["consecutive_401"] = 0
            return None
        cur_fp_early = _auth_material_fingerprint(mat)
        latest_fp_early = str(ref_state.get("latest_fingerprint") or "")
        latest_sess_early = ref_state.get("latest_session")
        retired_fps = ref_state.get("retired_fingerprints")
        if not isinstance(retired_fps, list):
            retired_fps = []
            ref_state["retired_fingerprints"] = retired_fps
        if (
            int(ref_state.get("generation") or 0) > 0
            and latest_fp_early
            and cur_fp_early
            and cur_fp_early != latest_fp_early
            and (not retired_fps or cur_fp_early in retired_fps)
            and isinstance(latest_sess_early, dict)
        ):
            return {
                "refresh_attempted": False,
                "refreshed": True,
                "session": copy.deepcopy(latest_sess_early),
                "single_flight": True,
                "attempts": int(ref_state.get("attempts") or 0),
                "reason": "single_flight_reused",
            }
        ref_state["consecutive_401"] = int(ref_state.get("consecutive_401") or 0) + 1
        if ref_state["consecutive_401"] < 2:
            return None
        if int(ref_state.get("attempts") or 0) >= max(1, int(max_attempts)):
            ref_state["consecutive_401"] = 0
            return {
                "refresh_attempted": False,
                "refreshed": False,
                "session": None,
                "single_flight": False,
                "attempts": int(ref_state.get("attempts") or 0),
                "reason": "max_refresh_attempts_reached",
            }
        rec, ctx = _load_identity_record_for_refresh(norm_origin, iid, rundir, mat)
        if rec is None:
            ref_state["consecutive_401"] = 0
            return {
                "refresh_attempted": False,
                "refreshed": False,
                "session": None,
                "single_flight": False,
                "attempts": int(ref_state.get("attempts") or 0),
                "reason": "identity_not_refreshable",
            }
        ref_state["attempts"] = int(ref_state.get("attempts") or 0) + 1
        refresh_reason = "relogin_ok"
        fresh = None
        if isinstance(rec.get("login"), dict) and rec["login"].get("url"):
            fresh = login(norm_origin, rec)
        if not isinstance(fresh, dict):
            fresh_rt = _refresh_via_token_grant(norm_origin, rec)
            if isinstance(fresh_rt, dict):
                fresh = fresh_rt
                refresh_reason = "refresh_token_ok"
        if not isinstance(fresh, dict):
            ref_state["last_error"] = str(rec.get("login_failure_reason") or "login_failed")
            ref_state["consecutive_401"] = 0
            return {
                "refresh_attempted": True,
                "refreshed": False,
                "session": None,
                "single_flight": False,
                "attempts": int(ref_state.get("attempts") or 0),
                "reason": ref_state["last_error"],
            }
        if _is_auth_redirect_location(norm_origin, fresh.get("location_hint")):
            ref_state["last_error"] = "login_redirected_to_auth"
            ref_state["consecutive_401"] = 0
            return {
                "refresh_attempted": True,
                "refreshed": False,
                "session": None,
                "single_flight": False,
                "attempts": int(ref_state.get("attempts") or 0),
                "reason": ref_state["last_error"],
            }
        has_vurls = any(rec.get(k) for k in ("verification_urls", "verification_url", "verify_url")) or (
            isinstance(rec.get("verified"), dict) and bool(rec["verified"].get("url"))
        )
        if not login_proof(fresh, rec) and has_vurls:
            v_res = verify(norm_origin, fresh, rec)
            if not (isinstance(v_res, dict) and v_res.get("ok")):
                ref_state["last_error"] = "relogin_verification_failed"
                ref_state["consecutive_401"] = 0
                return {
                    "refresh_attempted": True,
                    "refreshed": False,
                    "session": None,
                    "single_flight": False,
                    "attempts": int(ref_state.get("attempts") or 0),
                    "reason": ref_state["last_error"],
                }
        if isinstance(ctx, dict) and rundir and _origin(ctx.get("origin") or "") == norm_origin:
            updated = False
            for ident in ctx.get("identities") or ():
                if (
                    isinstance(ident, dict)
                    and str(ident.get("identity_id") or "").strip() == iid
                    and _origin(ident.get("origin") or norm_origin) == norm_origin
                ):
                    ident["session"] = copy.deepcopy(fresh)
                    ident["session_refreshed_at"] = state.now()
                    updated = True
                    break
            if updated:
                try:
                    save(rundir, ctx)
                except Exception:                                 # noqa: BLE001
                    pass
        if cur_fp_early and cur_fp_early not in retired_fps:
            retired_fps.append(cur_fp_early)
            if len(retired_fps) > 16:
                del retired_fps[:-16]
        ref_state["generation"] = int(ref_state.get("generation") or 0) + 1
        ref_state["latest_session"] = copy.deepcopy(fresh)
        ref_state["latest_fingerprint"] = _auth_material_fingerprint(fresh)
        ref_state["last_error"] = ""
        ref_state["consecutive_401"] = 0
        return {
            "refresh_attempted": True,
            "refreshed": True,
            "session": copy.deepcopy(fresh),
            "single_flight": False,
            "attempts": int(ref_state.get("attempts") or 0),
            "reason": refresh_reason,
        }


# 零种子黑盒安全双账号自注册与登录会话自举（FX_AUTH_SELF_BOOTSTRAP=0 关闭）

def self_bootstrap_enabled() -> bool:
    """回滚开关：FX_AUTH_SELF_BOOTSTRAP=0 时关闭无种子黑盒双账号自注册会话自举。"""
    return os.environ.get("FX_AUTH_SELF_BOOTSTRAP", "1").strip() != "0"


_BOOT_REG_PATH_RE = re.compile(
    r"/(?:register|signup|sign-up|users?/basic|users?/create|create[-_]?user)(?:/|$)",
    re.I,
)
_BOOT_GENERIC_REG_PATH_RE = re.compile(
    r"/(?:users?|accounts?|members?|customers?)/?\Z",
    re.I,
)
_BOOT_REG_EXCLUDE_RE = re.compile(
    r"/(?:login|signin|sign-in|logout|token|otp|verify|reset|forgot|delete|remove|admin|oidc|oauth|jwt|search)(?:/|$)",
    re.I,
)
_BOOT_LOGIN_PATH_RE = re.compile(
    r"/(?:login|signin|sign-in|token|sessions?)(?:/|$)",
    re.I,
)
_BOOT_LOGIN_EXCLUDE_RE = re.compile(
    r"/(?:logout|admin|oidc|oauth|jku|x5u|jwk|kid|weak-key|hmac|otp)(?:/|$)",
    re.I,
)
_BOOT_GLOBAL_AUTH_LOGIN_RE = re.compile(
    r"\A/(?:api/)?(?:v\d+/)?(?:auth/)?(?:login|signin|token|sessions?)/?\Z",
    re.I,
)
_BOOT_VERIFY_PATH_RE = re.compile(
    r"/(?:user|users|me|profile|details|account)(?:/|$)",
    re.I,
)
_BOOT_NON_AUTH_HEADERS = frozenset({
    "content-type", "accept", "user-agent", "origin", "referer", "host",
    "cookie", "content-length", "cache-control", "if-none-match",
    "if-modified-since", "x-requested-with", "accept-encoding", "connection",
})
_BOOT_PRIV_KEYS = frozenset({
    "admin", "is_admin", "isadmin", "role", "roles", "permissions",
    "superuser", "is_superuser", "staff", "is_staff",
})
_BOOT_USER_KEYS = ("email", "username", "user", "login")
_BOOT_PASS_KEYS = ("password", "passwd", "pwd", "pass", "pin")
_BOOT_TOKEN_KEYS = (
    "token", "access_token", "accesstoken", "jwt", "auth_token", "authtoken",
    "id_token", "bearer", "api_key", "apikey", "session_token",
)


def _boot_api_prefix(path: str) -> str:
    segs = [s for s in str(path or "").split("/") if s]
    return "/" + "/".join(segs[:2]).lower() if len(segs) >= 2 else ("/" + segs[0].lower() if segs else "/")


def _boot_extract_json_token(body_text: str) -> str:
    try:
        obj = json.loads(body_text or "")
    except (ValueError, TypeError):
        return ""
    if not isinstance(obj, dict):
        return ""
    for holder in (obj, obj.get("data"), obj.get("result")):
        if not isinstance(holder, dict):
            continue
        for k, v in holder.items():
            if isinstance(k, str) and k.strip().lower() in _BOOT_TOKEN_KEYS and isinstance(v, str):
                tok = v.strip()
                if len(tok) > 12 and tok.lower() not in ("null", "none", "false", "true"):
                    return tok
    return ""


def _boot_is_explicit_fail_json(body_text: str) -> bool:
    import evidence_assert as _ea
    s = str(body_text or "").strip()
    if not s:
        return False
    if _ea._LOGIN_FAILURE_BODY_RE.search(s):
        return True
    try:
        obj = json.loads(s)
    except (ValueError, TypeError):
        return False
    if isinstance(obj, dict):
        for flag_k in ("success", "ok"):
            if flag_k in obj and str(obj[flag_k]).strip().lower() == "false":
                return True
    return False


def _boot_extract_cookies(resp, host: str) -> list[dict]:
    out: list[dict] = []
    seen: set[str] = set()
    jar = getattr(resp, "cookies", None)
    if jar is not None:
        try:
            for c in jar:
                cname = getattr(c, "name", "")
                cval = getattr(c, "value", "")
                if cname and cval is not None and cname not in seen:
                    seen.add(cname)
                    out.append({
                        "name": str(cname),
                        "value": str(cval),
                        "domain": str(getattr(c, "domain", "") or host),
                        "path": str(getattr(c, "path", "") or "/"),
                    })
        except TypeError:
            pass
    if not out:
        hdrs = getattr(resp, "headers", None) or {}
        raw_sc = ""
        if hasattr(hdrs, "get"):
            raw_sc = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
        if isinstance(raw_sc, str) and raw_sc.strip():
            parts = raw_sc.split(";", 1)[0].strip()
            if "=" in parts:
                cname, cval = parts.split("=", 1)
                cname = cname.strip()
                if cname and cname not in seen:
                    out.append({"name": cname, "value": cval.strip(), "domain": host, "path": "/"})
    return out


def _boot_build_safe_payload(ep: dict, idx: int, rand_tag: str, *, uname: str, email: str, pw: str, digits: str) -> dict:
    sk = ep.get("body_skeleton") if isinstance(ep.get("body_skeleton"), dict) else {}
    bparams = [str(p) for p in (ep.get("body_params") or ()) if isinstance(p, str) and p.strip()]
    ptypes = ep.get("param_types") if isinstance(ep.get("param_types"), dict) else {}
    keys = list(dict.fromkeys(list(sk.keys()) + bparams))
    payload: dict = {}
    for k in keys:
        kl = k.strip().lower()
        if kl == "id":
            continue
        pt = str(ptypes.get(k) or "").strip().lower()
        if kl in _BOOT_PRIV_KEYS:
            if kl == "role":
                payload[k] = "user"
            elif kl in ("roles", "permissions"):
                payload[k] = []
            else:
                payload[k] = False
        elif kl == "email":
            payload[k] = email
        elif kl in ("username", "user", "login"):
            payload[k] = uname
        elif kl in ("password", "passwd", "pwd", "pass"):
            payload[k] = pw
        elif kl == "pin":
            payload[k] = "4829"
        elif kl in ("mobileno", "phone", "mobile", "tel", "phonenumber"):
            payload[k] = f"98765{digits}"
        elif pt == "boolean" or isinstance(sk.get(k), bool):
            payload[k] = False
        elif pt == "integer":
            payload[k] = 1
        elif pt == "number":
            payload[k] = 1.0
        elif pt == "array" or isinstance(sk.get(k), list):
            payload[k] = []
        elif pt == "object" or isinstance(sk.get(k), dict):
            payload[k] = {}
        else:
            payload[k] = f"px_{re.sub(r'[^a-z0-9_]', '', kl)[:12] or 'val'}_{idx}"
    return payload


def _boot_match_login_payload(login_ep: dict, *, uname: str, email: str, pw: str, eff_handle: str | None = None) -> dict:
    bparams = [str(p) for p in (login_ep.get("body_params") or ()) if isinstance(p, str) and p.strip()]
    sk = login_ep.get("body_skeleton") if isinstance(login_ep.get("body_skeleton"), dict) else {}
    fdefs = login_ep.get("form_defaults") if isinstance(login_ep.get("form_defaults"), dict) else {}
    keys = list(dict.fromkeys(list(sk.keys()) + bparams))
    handle = eff_handle if (isinstance(eff_handle, str) and eff_handle.strip()) else uname
    out: dict = {}
    for k in keys:
        kl = k.strip().lower()
        if kl == "email":
            out[k] = email
        elif kl in ("username", "user", "login"):
            out[k] = handle
        elif kl in ("password", "passwd", "pwd", "pass"):
            out[k] = pw
        elif kl == "pin":
            out[k] = "4829"
    for dk, dv in fdefs.items():
        if not isinstance(dk, str) or not dk.strip() or dk in out:
            continue
        if dk.strip().lower() in (_BOOT_USER_KEYS + _BOOT_PASS_KEYS):
            continue
        if isinstance(dv, (str, int, float, bool)):
            out[dk] = dv
    if not any(k.lower() in _BOOT_USER_KEYS for k in out):
        out["username"] = handle
    if not any(k.lower() in _BOOT_PASS_KEYS for k in out):
        out["password"] = pw
    return out


def auto_bootstrap_self_registered_identities(
    rundir: str,
    target_origin: str,
    endpoints: list[dict] | None = None,
    *,
    request_fn=None,
    max_requests: int = 16,
) -> dict:
    """无种子黑盒模式下基于 OpenAPI/L0 契约安全自注册最多 2 个非特权测试账号并尝试登录提票注入身份池。"""
    import uuid
    import contracts as _contracts
    import evidence_assert as _ea
    import resource_graph as _rg

    out = {"registered_ids": [], "requests_made": 0, "skipped_reason": "", "errors": []}
    if not self_bootstrap_enabled():
        out["skipped_reason"] = "disabled_by_env"
        return out
    if os.environ.get("FX_STATEFUL_CREATE", "1").strip() == "0":
        out["skipped_reason"] = "stateful_create_disabled"
        return out
    meta = state.read(rundir, "meta") if rundir else None
    meta = meta if isinstance(meta, dict) else {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    if str(meta_cfg.get("profile") or "blackbox").strip().lower() == "ctf":
        out["skipped_reason"] = "ctf_profile"
        return out
    if meta_cfg.get("strict_readonly") is True:
        out["skipped_reason"] = "strict_readonly"
        return out
    want_origin = _origin(target_origin or meta.get("target") or "")
    if not want_origin or "://" not in want_origin:
        out["skipped_reason"] = "invalid_origin"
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
    bb = state.get_origin_blackboard(rundir, want_origin) if rundir else {}
    bb = bb if isinstance(bb, dict) else {}
    for bkey in ("endpoints", "routes"):
        bval = bb.get(bkey)
        if isinstance(bval, list):
            for bep in bval:
                if isinstance(bep, dict):
                    raw_eps.append(bep)

    merged_posts: dict[str, dict] = {}
    get_eps: list[dict] = []
    custom_hdrs: list[str] = []
    seen_hdrs_low: set[str] = set()

    for h in (bb.get("auth_headers") or ()):
        if isinstance(h, str) and h.strip():
            hl = h.strip().lower()
            if hl not in _BOOT_NON_AUTH_HEADERS and hl not in seen_hdrs_low:
                seen_hdrs_low.add(hl)
                custom_hdrs.append(h.strip())

    for ep in raw_eps:
        if not isinstance(ep, dict):
            continue
        raw_u = str(ep.get("url") or "").strip()
        if not raw_u:
            continue
        if _origin(raw_u) != want_origin:
            continue
        ep_m = str(ep.get("method") or "GET").strip().upper()
        ep_p = _contracts.url_path(raw_u)
        for h in (ep.get("header_params") or ()):
            if isinstance(h, str) and h.strip():
                hl = h.strip().lower()
                if hl not in _BOOT_NON_AUTH_HEADERS and hl not in seen_hdrs_low and hl != "authorization":
                    seen_hdrs_low.add(hl)
                    custom_hdrs.append(h.strip())
        if ep_m == "POST":
            prev = merged_posts.get(ep_p)
            ep_has_b = bool(ep.get("body_params") or isinstance(ep.get("body_skeleton"), dict))
            prev_has_b = bool(prev and (prev.get("body_params") or isinstance(prev.get("body_skeleton"), dict)))
            if prev is None or (ep_has_b and not prev_has_b):
                merged_posts[ep_p] = ep
        elif ep_m == "GET":
            get_eps.append(ep)

    reg_cands: list[tuple[int, str, dict]] = []
    login_cands: list[tuple[str, dict]] = []
    for ep_p, ep in merged_posts.items():
        if _BOOT_LOGIN_PATH_RE.search(ep_p) and not _BOOT_LOGIN_EXCLUDE_RE.search(ep_p):
            login_cands.append((ep_p, ep))
        if _BOOT_REG_EXCLUDE_RE.search(ep_p):
            continue
        bkeys = {
            str(k).strip().lower()
            for k in (list(ep.get("body_params") or ()) + list((ep.get("body_skeleton") or {}).keys() if isinstance(ep.get("body_skeleton"), dict) else ()))
            if isinstance(k, str)
        }
        has_user_f = any(k in _BOOT_USER_KEYS for k in bkeys)
        has_pass_f = any(k in _BOOT_PASS_KEYS for k in bkeys)
        if not (has_user_f and has_pass_f):
            continue
        if _BOOT_REG_PATH_RE.search(ep_p):
            reg_cands.append((0, ep_p, ep))
        elif _BOOT_GENERIC_REG_PATH_RE.search(ep_p):
            reg_cands.append((1, ep_p, ep))

    if not reg_cands:
        out["skipped_reason"] = "no_registration_endpoint"
        return out
    reg_cands.sort(key=lambda x: (x[0], len(x[1]), x[1]))
    reg_cands = reg_cands[:3]

    if request_fn is None:
        import tools as _tools
        scope_hosts = meta.get("scope") if isinstance(meta.get("scope"), list) else []
        if scope_hosts:
            _tools.set_scope(
                scope_hosts,
                ports=meta_cfg.get("scope_ports") or None,
                wildcard=bool(meta_cfg.get("scope_wildcard")),
            )

        def _default_req(method, url, *, headers=None, json_body=None):
            return _tools._request_for(
                method, url, anonymous=True,
                headers=headers or {},
                data=(json.dumps(json_body).encode("utf-8") if json_body is not None else None),
                timeout=8, allow_redirects=False,
            )
        req_fn = _default_req

    reqs_used = 0
    host = urlsplit(want_origin).hostname or ""

    def _safe_call(method: str, url: str, *, headers=None, json_body=None):
        nonlocal reqs_used
        if reqs_used >= eff_max_reqs:
            return None
        if _origin(url) != want_origin:
            return None
        reqs_used += 1
        out["requests_made"] = reqs_used
        try:
            hdrs = dict(headers or {})
            if json_body is not None:
                hdrs.setdefault("Content-Type", "application/json")
            return req_fn(method, url, headers=hdrs, json_body=json_body)
        except Exception as exc:                                  # noqa: BLE001
            out["errors"].append(f"{method}:{type(exc).__name__}")
            return None

    for _rank, reg_p, reg_ep in reg_cands:
        if len(out["registered_ids"]) >= 2 or reqs_used >= eff_max_reqs:
            break
        reg_url = str(reg_ep.get("url") or "").strip()
        reg_prefix = _boot_api_prefix(reg_p)
        same_prefix_logins = sorted(
            [x for x in login_cands if _boot_api_prefix(x[0]) == reg_prefix],
            key=lambda x: (len(x[0]), x[0]),
        )[:2]
        if same_prefix_logins:
            ordered_logins = same_prefix_logins
        else:
            ordered_logins = sorted(
                [x for x in login_cands if _BOOT_GLOBAL_AUTH_LOGIN_RE.fullmatch(x[0])],
                key=lambda x: (len(x[0]), x[0]),
            )[:1]
        vurls_meta: list[tuple[int, str]] = []
        tpl_vurls_meta: list[tuple[int, str]] = []
        local_hdrs: list[str] = []
        seen_local_hdrs: set[str] = set()
        seen_vurls: set[str] = set()
        seen_tpl_vurls: set[str] = set()
        for gep in get_eps:
            gu = str(gep.get("url") or "").strip()
            gp = _contracts.url_path(gu)
            if _contracts.STATIC_EXT_RE.search(gp) or _boot_api_prefix(gp) != reg_prefix:
                continue
            for gh in (gep.get("header_params") or ()):
                if isinstance(gh, str) and gh.strip():
                    ghl = gh.strip().lower()
                    if ghl not in _BOOT_NON_AUTH_HEADERS and ghl != "authorization" and ghl not in seen_local_hdrs:
                        seen_local_hdrs.add(ghl)
                        local_hdrs.append(gh.strip())
            if not (gep.get("status") in (401, 403) or _BOOT_VERIFY_PATH_RE.search(gp)):
                continue
            prio = 0 if gep.get("status") in (401, 403) else 1
            if "{" in gu or "}" in gu:
                if gu not in seen_tpl_vurls:
                    seen_tpl_vurls.add(gu)
                    tpl_vurls_meta.append((prio, gu))
            elif gu not in seen_vurls:
                seen_vurls.add(gu)
                vurls_meta.append((prio, gu))
        vurls_meta.sort(key=lambda x: (x[0], len(x[1]), x[1]))
        tpl_vurls_meta.sort(key=lambda x: (x[0], len(x[1]), x[1]))
        static_vurls = [u for _p, u in vurls_meta[:3]]
        tpl_vurls = [u for _p, u in tpl_vurls_meta[:3]]
        eff_custom_hdrs = list(dict.fromkeys(local_hdrs + custom_hdrs))
        anon_status_cache: dict[str, int] = {}

        prefix_reg_ok = 0
        for idx in (1, 2):
            if reqs_used >= eff_max_reqs:
                break
            rand_hex = uuid.uuid4().hex[:6]
            digits = str(int(rand_hex, 16) % 90000 + 10000)
            uname = f"pxu{idx}_{rand_hex}"
            email = f"pxu{idx}_{rand_hex}@example.com"
            pw = f"PxBoot#{rand_hex}9a"
            reg_payload = _boot_build_safe_payload(
                reg_ep, idx, rand_hex, uname=uname, email=email, pw=pw, digits=digits,
            )
            reg_keys_low = {k.strip().lower() for k in reg_payload if isinstance(k, str)}
            if "email" in reg_keys_low and not (reg_keys_low & {"username", "user", "login"}):
                eff_handle = email
            else:
                eff_handle = uname
            r_reg = _safe_call("POST", reg_url, json_body=reg_payload)
            if r_reg is None:
                break
            r_st = getattr(r_reg, "status_code", 0)
            r_txt = str(getattr(r_reg, "text", "") or "")
            if r_st not in (200, 201, 202) or _boot_is_explicit_fail_json(r_txt):
                break
            prefix_reg_ok += 1
            oid, _oid_ptr = _rg.extract_object_id_from_response(
                r_txt, headers=getattr(r_reg, "headers", None), resource=_rg._resource_family_from_path(reg_p),
            )
            if oid:
                try:
                    _rg.register_live_binding(
                        rundir,
                        resource=_rg._resource_family_from_path(reg_p),
                        object_id=oid,
                        owner_identity=f"derived-selfreg-{idx}",
                        created_by_test=True,
                        source_ref=f"self_bootstrap:{reg_p}",
                        endpoint=reg_url,
                    )
                except Exception:                                 # noqa: BLE001
                    pass

            vurls_eff = list(static_vurls)
            for tpl_u in tpl_vurls:
                if len(vurls_eff) >= 3:
                    break
                bind_val = email if "email" in tpl_u.lower() else oid
                if not bind_val:
                    continue
                bound = _rg.bind_url_placeholder(tpl_u, bind_val)
                if bound and "{" not in bound and "}" not in bound and bound not in vurls_eff:
                    vurls_eff.append(bound)

            cookies = _boot_extract_cookies(r_reg, host)
            token = _boot_extract_json_token(r_txt)
            from_login_ok = False
            login_url_used = ""
            if not cookies and not token:
                for lp, lep in ordered_logins:
                    if reqs_used >= eff_max_reqs:
                        break
                    lu = str(lep.get("url") or "").strip()
                    l_payload = _boot_match_login_payload(
                        lep, uname=uname, email=email, pw=pw, eff_handle=eff_handle,
                    )
                    r_log = _safe_call("POST", lu, json_body=l_payload)
                    if r_log is None:
                        continue
                    l_st = getattr(r_log, "status_code", 0)
                    l_txt = str(getattr(r_log, "text", "") or "")
                    if l_st in (200, 201) and not _boot_is_explicit_fail_json(l_txt):
                        cookies = _boot_extract_cookies(r_log, host)
                        token = _boot_extract_json_token(l_txt)
                        if cookies or token:
                            from_login_ok = True
                            login_url_used = lu
                            break

            spec: dict = {
                "identity_id": f"derived-selfreg-{idx}",
                "role": "user",
                "team": f"selfreg_{idx}",
            }
            verified_proof = None
            if cookies:
                spec["cookies"] = cookies
                verified_proof = {"ok": True, "url": login_url_used or reg_url, "status": r_st, "method": "POST", "via": "self_bootstrap_cookie"}
            elif token:
                if vurls_eff and reqs_used < eff_max_reqs:
                    r_vb = _safe_call("GET", vurls_eff[0], headers={"Authorization": f"Bearer {token}"})
                    if r_vb is not None and getattr(r_vb, "status_code", 0) == 200:
                        vb_ct = str((getattr(r_vb, "headers", None) or {}).get("Content-Type") or "")
                        if _ea.auth_content_usable(str(getattr(r_vb, "text", "") or ""), vb_ct)[0]:
                            verified_proof = {"ok": True, "url": vurls_eff[0], "status": 200, "method": "GET"}
                            spec["bearer"] = token
                            spec["verification_urls"] = [vurls_eff[0]]
                    if verified_proof is None and eff_custom_hdrs and reqs_used < eff_max_reqs:
                        ch = eff_custom_hdrs[0]
                        r_vc = _safe_call("GET", vurls_eff[0], headers={ch: token})
                        if r_vc is not None and getattr(r_vc, "status_code", 0) == 200:
                            vc_ct = str((getattr(r_vc, "headers", None) or {}).get("Content-Type") or "")
                            if _ea.auth_content_usable(str(getattr(r_vc, "text", "") or ""), vc_ct)[0]:
                                verified_proof = {"ok": True, "url": vurls_eff[0], "status": 200, "method": "GET"}
                                spec["headers"] = {ch: token}
                                spec["verification_urls"] = [vurls_eff[0]]
                if "bearer" not in spec and "headers" not in spec:
                    if from_login_ok and len(token) > 12:
                        spec["bearer"] = token
                        verified_proof = {"ok": True, "url": login_url_used or reg_url, "status": 200, "method": "POST", "via": "self_bootstrap_login_token"}
            elif eff_custom_hdrs and vurls_eff and reqs_used < eff_max_reqs:
                anon_st = anon_status_cache.get(vurls_eff[0])
                if anon_st is None and reqs_used < eff_max_reqs:
                    r_an = _safe_call("GET", vurls_eff[0])
                    anon_st = int(getattr(r_an, "status_code", 0) or 0) if r_an is not None else 0
                    anon_status_cache[vurls_eff[0]] = anon_st
                if anon_st in (401, 403):
                    b64_tok = base64.b64encode(f"{eff_handle}:{pw}".encode("utf-8")).decode("ascii")
                    for ch in eff_custom_hdrs[:2]:
                        if reqs_used >= eff_max_reqs:
                            break
                        r_vc = _safe_call("GET", vurls_eff[0], headers={ch: b64_tok})
                        if r_vc is not None and getattr(r_vc, "status_code", 0) == 200:
                            vc_ct = str((getattr(r_vc, "headers", None) or {}).get("Content-Type") or "")
                            if _ea.auth_content_usable(str(getattr(r_vc, "text", "") or ""), vc_ct)[0]:
                                spec["headers"] = {ch: b64_tok}
                                spec["verification_urls"] = [vurls_eff[0]]
                                verified_proof = {"ok": True, "url": vurls_eff[0], "status": 200, "method": "GET"}
                                break

            if not verified_proof or not any(k in spec for k in ("cookies", "bearer", "headers")):
                continue
            try:
                reg_res = register_derived_identity(
                    rundir, spec, target_origin=want_origin, reopen_blocked=True,
                )
                rids = list((reg_res or {}).get("registered_ids") or ())
                if rids:
                    ctx_after = load(rundir)
                    if isinstance(ctx_after, dict):
                        changed = False
                        for ident in ctx_after.get("identities") or ():
                            if isinstance(ident, dict) and ident.get("identity_id") in rids:
                                ident["verified"] = verified_proof
                                changed = True
                        if changed:
                            save(rundir, ctx_after)
                    for rid in rids:
                        if rid not in out["registered_ids"]:
                            out["registered_ids"].append(rid)
            except Exception as exc:                              # noqa: BLE001
                out["errors"].append(f"register:{type(exc).__name__}")
        if prefix_reg_ok == 0:
            continue
    if not out["registered_ids"] and not out["skipped_reason"]:
        out["skipped_reason"] = "no_verified_session_obtained"
    return out
