#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""安全工具共用的 HTTP 底座：norm_url、scope_guard、NoRedirect、insecure_ssl_context 与 fetch_guarded。

负责统一 urllib 系的重定向作用域校验与证书选项（requests 系主入口保留在 tools.py）。
"""
import base64
import json
import urllib.error
import urllib.parse
import ssl
import urllib.request


def header_value(headers, name):
    """Read an HTTP header from a response or a test double, ignoring case."""
    return ", ".join(str(value or "") for key, value in (headers or {}).items()
                     if key.lower() == name.lower())


def is_attachment_disposition(value, *, require_unique=False):
    if not isinstance(value, str):
        return False
    # requests 合并重复头，引号与逗号可能属于同一参数值。
    parts = urllib.request.parse_http_list(value)
    if require_unique and len(parts) != 1:
        return False
    return any(part.partition(";")[0].strip().lower() == "attachment" for part in parts)


def is_attachment(headers):
    return is_attachment_disposition(header_value(headers, "Content-Disposition"))


def norm_url(url, max_len=800):
    """校验并归一化 URL，返回 (url, error_dict)。"""
    if not isinstance(url, str) or not url.strip():
        return None, {"error": "url 必填（完整 http(s) URL，如 http://127.0.0.1:8093/）"}
    url = url.strip()
    if len(url) > max_len:
        return None, {"error": "url 超长（>%d）" % max_len}
    u = urllib.parse.urlparse(url)
    if u.scheme.lower() not in ("http", "https"):
        return None, {"error": "只支持 http/https URL，收到: %r" % (u.scheme or "(空)")}
    if not u.hostname:
        return None, {"error": "URL 缺少主机名: %s" % url}
    return url, None


def scope_guard(url):
    """作用域守卫：放行返回 None，越界返回含 blocked=True 的 error dict。"""
    try:
        import tools as _t                      # 延迟导入避免循环依赖
        _t.check_scope(url)
        return None
    except Exception as e:                      # noqa: BLE001
        return {"error": "作用域拒绝: %s" % str(e)[:300], "blocked": True}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁用 urllib 自动重定向，交由调用方审首跳或逐跳校验作用域。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def insecure_ssl_context():
    """返回不验证证书的 SSLContext（仅供内容抓取类工具，tls 审计另行处理）。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def insecure_https_handler():
    """构造不校验证书的 urllib HTTPSHandler。"""
    return urllib.request.HTTPSHandler(context=insecure_ssl_context())


def fetch_guarded(url, check_scope_fn, timeout=10, max_hops=5):
    """抓取 URL 并对每一跳重定向调用 check_scope_fn 校验作用域。"""
    opener = urllib.request.build_opener(NoRedirect, insecure_https_handler())
    cur = url
    for _ in range(max_hops):
        req = urllib.request.Request(cur, headers={"User-Agent": "curl/8"})
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            resp = e
        code = getattr(resp, "status", None) or getattr(resp, "code", None)
        if code in (301, 302, 303, 307, 308):
            loc = (resp.headers.get("Location") or "").strip()
            if not loc:
                return b""
            nxt = urllib.parse.urljoin(cur, loc)
            check_scope_fn(nxt)                 # 每跳复查作用域，越界抛 OutOfScope
            cur = nxt
            continue
        if is_attachment(resp.headers):
            resp.close()
            return b""
        return resp.read()
    raise RuntimeError("重定向超过 %d 跳" % max_hops)


def b64url_decode_bytes(seg) -> bytes | None:
    """单一真相源 Base64URL 解码（自动补齐 `=` padding），非法输入安全返回 None。"""
    if not isinstance(seg, str) or not seg:
        return None
    try:
        pad = "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode((seg + pad).encode("ascii"))
    except Exception:                                             # noqa: BLE001
        return None


def b64url_decode_json_dict(seg) -> dict | None:
    """解码 JWT 段等 Base64URL JSON 对象，非 dict 或损坏时安全返回 None。"""
    raw = b64url_decode_bytes(seg)
    if raw is None:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:                                             # noqa: BLE001
        return None


if __name__ == "__main__":
    import sys
    cases = [
        ("", None),
        ("   ", None),
        ("ftp://x/", None),
        ("http://", None),
        ("http://127.0.0.1:8093/", "ok"),
        ("http://a/" + "x" * 900, None),
    ]
    fails = []
    for raw, want in cases:
        got, err = norm_url(raw)
        ok = (want == "ok" and err is None) or (want is None and err is not None)
        print("  %s %-28r → %s" % ("✅" if ok else "❌", raw[:26],
                                   "ok" if err is None else err["error"][:40]))
        if not ok:
            fails.append(raw)
    print("\n全部通过" if not fails else "\n%d 项失败" % len(fails))
    sys.exit(1 if fails else 0)
