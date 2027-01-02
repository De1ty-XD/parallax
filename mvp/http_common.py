#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""安全工具共用的 HTTP 底座：norm_url、scope_guard、NoRedirect、insecure_ssl_context 与 fetch_guarded。"""
import base64, json, os, ssl, urllib.error, urllib.parse, urllib.request


def header_value(headers, name):
    return ", ".join(str(v or "") for k, v in (headers or {}).items() if k.lower() == name.lower())

def is_attachment_disposition(value, *, require_unique=False):
    if not isinstance(value, str):
        return False
    parts = urllib.request.parse_http_list(value)
    return (not require_unique or len(parts) == 1) and any(p.partition(";")[0].strip().lower() == "attachment" for p in parts)

def is_attachment(headers):
    return is_attachment_disposition(header_value(headers, "Content-Disposition"))

def norm_url(url, max_len=800):
    if not isinstance(url, str) or not url.strip():
        return None, {"error": "url 必填（完整 http(s) URL，如 http://127.0.0.1:8093/）"}
    url = url.strip()
    if len(url) > max_len:
        return None, {"error": "url 超长（>%d）" % max_len}
    u = urllib.parse.urlparse(url)
    if u.scheme.lower() not in ("http", "https"):
        return None, {"error": "只支持 http/https URL，收到: %r" % (u.scheme or "(空)")}
    return (url, None) if u.hostname else (None, {"error": "URL 缺少主机名: %s" % url})

def scope_guard(url):
    try:
        __import__("tools").check_scope(url)
        return None
    except Exception as e:                      # noqa: BLE001
        return {"error": "作用域拒绝: %s" % str(e)[:300], "blocked": True}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def insecure_ssl_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def insecure_https_handler():
    return urllib.request.HTTPSHandler(context=insecure_ssl_context())

def no_redirect_opener():
    px = (os.environ.get("FX_PROXY") or "").strip()
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": px, "https": px} if px else {}), NoRedirect(), insecure_https_handler())

def fetch_guarded(url, check_scope_fn, timeout=10, max_hops=5, *, limit=None, headers=None, return_meta=False):
    opener, cur, req_hdrs = no_redirect_opener(), url, (headers or {"User-Agent": "curl/8"})
    for _ in range(max_hops):
        try:
            resp = opener.open(urllib.request.Request(cur, headers=req_hdrs), timeout=timeout)
        except urllib.error.HTTPError as e:
            if e.code not in (301, 302, 303, 307, 308) and return_meta:
                raise
            resp = e
        code = getattr(resp, "status", None) or getattr(resp, "code", None)
        if code in (301, 302, 303, 307, 308):
            loc = (resp.headers.get("Location") or "").strip()
            if not loc:
                return (code, "", b"") if return_meta else b""
            nxt = urllib.parse.urljoin(cur, loc)
            check_scope_fn(nxt)
            cur = nxt
            continue
        ctype = (resp.headers.get("content-type") or "")[:60]
        if is_attachment(resp.headers):
            resp.close()
            raw = b""
        else:
            raw = resp.read(limit + 1) if limit else resp.read()
        return (code or 200, ctype, raw) if return_meta else raw
    raise RuntimeError("重定向超过 %d 跳" % max_hops)

def b64url_decode_bytes(seg) -> bytes | None:
    if not isinstance(seg, str) or not seg:
        return None
    try:
        return base64.urlsafe_b64decode((seg + "=" * (-len(seg) % 4)).encode("ascii"))
    except Exception:                                             # noqa: BLE001
        return None

def b64url_decode_json_dict(seg) -> dict | None:
    raw = b64url_decode_bytes(seg)
    try:
        obj = json.loads(raw.decode("utf-8")) if raw is not None else None
        return obj if isinstance(obj, dict) else None
    except Exception:                                             # noqa: BLE001
        return None
