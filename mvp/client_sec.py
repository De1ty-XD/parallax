#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""客户端安全配置只读审计工具（check_headers / check_cors / check_cookies / check_clickjacking）。"""
import html, re, socket, time, urllib.error, urllib.request
import slot_asserts
from http_common import NoRedirect as _NoRedirect, no_redirect_opener as _no_redirect_opener, norm_url as _norm_url, scope_guard as _scope_ok

TIMEOUT, MAX_BODY = 10, 131072
UA = "Mozilla/5.0 (compatible; fx-client-sec/1.0; +local-audit)"
DEFAULT_EVIL_ORIGIN, SECOND_EVIL_ORIGIN = "https://evil.example", "https://evil2.example"
_SESSION_NAME_RE = re.compile(r"(?i)(sess|sid|token|auth|jwt|login|csrf|remember)")


def _http_request(method, url, headers=None, data=None):
    url, err = _norm_url(url)
    if err or (err := _scope_ok(url)):
        return err
    hdrs = {"User-Agent": UA, "Accept": "*/*", **{k: v for k, v in (headers or {}).items() if isinstance(k, str) and isinstance(v, str)}}
    body_bytes = None
    if data is not None:
        if not isinstance(data, str) or len(data) > 4000:
            return {"error": "data 必须是字符串" if not isinstance(data, str) else "data 超长（>4000）"}
        body_bytes = data.encode("utf-8")
        hdrs["Content-Type"] = "application/json" if data.lstrip().startswith(("{", "[")) else "application/x-www-form-urlencoded"
    t0 = time.time()
    try:
        with _no_redirect_opener().open(urllib.request.Request(url, headers=hdrs, data=body_bytes, method=method.upper()), timeout=TIMEOUT) as r:
            status, raw_headers, body = r.status, r.headers, r.read(MAX_BODY)
    except urllib.error.HTTPError as e:
        status, raw_headers, body = e.code, e.headers, e.read(MAX_BODY)
    except (socket.timeout, TimeoutError) as e:
        return {"error": "请求超时（>%ds）: %s" % (TIMEOUT, str(e)[:100])}
    except urllib.error.URLError as e:
        return {"error": ("请求超时（>%ds）" % TIMEOUT) if isinstance(e.reason, (socket.timeout, TimeoutError)) else ("连接失败: %s" % str(e.reason)[:200])}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}
    header_list = [(str(k), str(v)) for k, v in raw_headers.items()] if raw_headers is not None else []
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
    return {
        "ok": True, "url": url, "status": status, "headers_lower": {k.lower(): v for k, v in header_list},
        "header_list": header_list, "set_cookies": [str(x) for x in (raw_headers.get_all("Set-Cookie") or [])] if raw_headers is not None else [],
        "body": text, "title": html.unescape(m.group(1)).strip()[:120] if m else "", "elapsed_ms": int((time.time() - t0) * 1000),
    }


def _http_get(url, headers=None):
    return _http_request("GET", url, headers=headers)


def _base(url, resp):
    return {"url": url, "status": resp.get("status"), "title": resp.get("title") or "", "elapsed_ms": resp.get("elapsed_ms")}


def _get_header(resp, name):
    return (resp.get("headers_lower") or {}).get(name.lower())


def check_headers(args):
    try:
        url, err = _norm_url((args or {}).get("url") if isinstance(args, dict) else None)
        if err:
            return err
        resp = _http_get(url)
        if "error" in resp:
            return {**_base(url, resp), **resp}
        missing, weak, notes, present = [], [], [], {}
        hsts = _get_header(resp, "strict-transport-security")
        if not url.lower().startswith("https://"):
            notes.append("目标为 HTTP 明文：HSTS 不适用（HSTS 只在 HTTPS 响应上有意义）")
            if hsts:
                weak.append({"header": "strict-transport-security", "issue": "HTTP 响应上出现 HSTS，浏览器会忽略"})
        elif not hsts:
            missing.append("strict-transport-security")
        else:
            present["strict-transport-security"] = hsts
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < 15552000:
                weak.append({"header": "strict-transport-security", "issue": "缺少 max-age" if not m else "max-age=%s 偏短（建议 ≥ 31536000）" % m.group(1)})
            if "includesubdomains" not in hsts.lower():
                notes.append("HSTS 未含 includeSubDomains（非漏洞，视资产结构评估）")

        csp = _get_header(resp, "content-security-policy")
        if not csp:
            missing.append("content-security-policy")
        else:
            present["content-security-policy"], low = csp[:400], csp.lower()
            for tok, msg in (("unsafe-inline", "含 'unsafe-inline'：内联脚本不受限"), ("unsafe-eval", "含 'unsafe-eval'：动态代码执行不受限")):
                if tok in low:
                    weak.append({"header": "content-security-policy", "issue": msg})
            if (sc := re.search(r"script-src([^;]*)", low)) and re.search(r"\*|data:|http:", sc.group(1)):
                weak.append({"header": "content-security-policy", "issue": "script-src 含通配/data:/http: 源"})
            if "frame-ancestors" not in low:
                notes.append("CSP 未含 frame-ancestors（点击劫持需靠 XFO 兜底）")

        for hname, cap, bad_fn in (
            ("x-frame-options", None, lambda v: "ALLOW-FROM 已被现代浏览器废弃，等同无防护" if v.strip().lower().startswith("allow-from") else ("取值 %r 非 DENY/SAMEORIGIN" % v[:60] if v.strip().lower() not in ("deny", "sameorigin") else None)),
            ("x-content-type-options", None, lambda v: "取值应为 nosniff，实际 %r" % v[:60] if v.strip().lower() != "nosniff" else None),
            ("referrer-policy", None, lambda v: "取值 %r 会泄漏完整 URL" % v.strip() if v.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade") else None),
            ("permissions-policy", 300, lambda _v: None),
        ):
            hv = _get_header(resp, hname)
            if not hv:
                missing.append(hname)
            else:
                present[hname] = hv[:cap] if cap else hv
                if (issue := bad_fn(hv)):
                    weak.append({"header": hname, "issue": issue})

        xfo_missing, csp_ok = ("x-frame-options" in missing), (bool(csp) and "frame-ancestors" in csp.lower())
        risk = ("high" if not csp else "medium") if (xfo_missing and not csp_ok) else ("medium" if (xfo_missing or not csp) else ("low" if (weak or missing) else "none"))
        verdict = "headers_ok" if (not missing and not weak) else ("headers_missing" if not weak else ("headers_weak" if not missing else "headers_missing_and_weak"))
        if xfo_missing and csp_ok:
            notes.append("缺 X-Frame-Options，但 CSP 有 frame-ancestors 兜底 → 点击劫持防护仍有效")
        concl = "未发现缺失或弱配置的安全响应头" if verdict == "headers_ok" else ("疑似安全响应头问题：缺失 %d 项、弱配置 %d 项" % (len(missing), len(weak)))
        return {**_base(url, resp), "missing": missing, "weak": weak, "present": present, "notes": notes, "risk": risk, "verdict": verdict, "conclusion": concl}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}


def check_cors(args):
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        o1 = ((a.get("origin") if isinstance(a.get("origin"), str) else "") or DEFAULT_EVIL_ORIGIN).strip()
        o2 = SECOND_EVIL_ORIGIN if o1 != SECOND_EVIL_ORIGIN else "https://evil3.example"
        r1 = _http_get(url, {"Origin": o1})
        if "error" in r1:
            return {**_base(url, r1), **r1}
        acao1, acac, vary = (_get_header(r1, "access-control-allow-origin") or "").strip(), (_get_header(r1, "access-control-allow-credentials") or "").strip(), (_get_header(r1, "vary") or "")
        credentials = acac.lower() == "true"
        r2 = _http_get(url, {"Origin": o2})
        acao2 = ((_get_header(r2, "access-control-allow-origin") or "").strip() or None) if "error" not in r2 else None
        ref1, ref2, notes = (bool(acao1) and acao1 != "*" and acao1 == o1), (bool(acao2) and acao2 != "*" and acao2 == o2), []
        if not acao1 and not acao2:
            verdict, risk, concl = "cors_not_enabled", "none", "未观察到 CORS 响应头（该端点未开放跨域读取）"
        elif acao1 == "*" or acao2 == "*":
            verdict, risk, concl = ("cors_wildcard_with_credentials", "medium", "ACAO 为通配 * 且 Allow-Credentials: true") if credentials else ("cors_wildcard", "info", "ACAO 为通配 * 但未允许凭据")
        elif ref1 and ref2:
            verdict, risk, concl = ("cors_reflected_with_credentials", "high", "疑似高危 CORS 配置：任意 Origin 被原样回显且允许凭据") if credentials else ("cors_reflected_without_credentials", "medium", "ACAO 反射任意 Origin 但未允许凭据")
            if "origin" not in vary.lower():
                notes.append("ACAO 动态回显但无 Vary: Origin")
        elif ref1 or ref2:
            verdict, risk, concl = "cors_single_origin_reflected", "medium", "仅一个测试 Origin 被回显（疑似白名单包含该源）"
            notes.append("单源回显：请换一个明显不在白名单的 Origin 复测")
        elif acao1 and (o1 in acao1 or (acao2 and o2 in acao2)):
            verdict, risk, concl = "cors_origin_prefix_match", "medium", "ACAO 包含请求 Origin 但不完全相等（疑似前缀/后缀匹配绕过）"
        else:
            verdict, risk, concl = "cors_fixed_allowlist", "none", "ACAO 为固定白名单值（未回显测试 Origin）"
        return {
            **_base(url, r1), "origin_tests": [{"origin": o1, "acao": acao1 or None, "status": r1.get("status")}, {"origin": o2, "acao": acao2, "status": r2.get("status")}],
            "acao": acao1 or None, "access_control_allow_credentials": acac or None, "credentials_allowed": credentials,
            "vary": vary or None, "notes": notes, "risk": risk, "verdict": verdict, "conclusion": concl,
        }
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}


def _parse_set_cookie(raw, *, expose_anon_state: bool = False):
    parsed = slot_asserts._parse_set_cookie(raw) or {}
    parts = [p.strip() for p in str(raw or "").split(";") if p.strip()]
    raw_name, eq, raw_val = (parts[0] if parts else "").partition("=")
    name, raw_val = (parsed.get("name") or raw_name.strip()), (raw_val.strip() if eq else "")
    attrs = {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in parts[1:])}
    same_site = attrs.get("samesite")
    missing = [f for f, ok in (("Secure", parsed.get("secure")), ("HttpOnly", parsed.get("httponly")), ("SameSite", bool(same_site))) if not ok]
    weak = []
    if same_site:
        ss = (parsed.get("samesite") or same_site).strip().lower()
        if ss not in ("strict", "lax", "none"):
            weak.append({"attribute": "SameSite", "issue": "非法取值 %r" % same_site[:30]})
        elif ss == "none" and not parsed.get("secure"):
            weak.append({"attribute": "SameSite", "issue": "SameSite=None 但缺 Secure"})
    session_like = bool(_SESSION_NAME_RE.search(name))
    entry = {"name": name, "attributes": attrs, "missing": missing, "weak": weak, "same_site": same_site, "session_like": session_like}
    if expose_anon_state and not session_like and raw_val and len(raw_val) <= 256 and not raw_val.startswith("eyJ"):
        entry["anonymous_value"] = raw_val
    return entry


def check_cookies(args):
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        m_raw = a.get("method") if isinstance(a.get("method"), str) else "GET"
        method = m_raw.upper() if m_raw.upper() in ("GET", "POST") else "GET"
        data = a.get("data") if (method == "POST" and isinstance(a.get("data"), str)) else None
        resp = _http_request(method, url, data=data)
        if "error" in resp:
            return {**_base(url, resp), **resp}
        cookies = [_parse_set_cookie(x, expose_anon_state=(method == "GET" and data is None)) for x in (resp.get("set_cookies") or [])]
        if not cookies:
            return {**_base(url, resp), "cookie_count": 0, "cookies": [], "missing": [], "notes": ["该响应没有 Set-Cookie"],
                    "risk": "none", "verdict": "no_set_cookie", "conclusion": "未观察到 Set-Cookie"}
        missing_flat = ["%s:%s" % (c["name"], attr) for c in cookies for attr in c["missing"]]
        notes = [
            *(f"Cookie {c['name']!r} 疑似会话凭据但缺 HttpOnly" for c in cookies if c["session_like"] and "HttpOnly" in c["missing"]),
            *(f"Cookie {c['name']!r} 未设 SameSite" for c in cookies if "SameSite" in c["missing"]),
        ]
        risk = "high" if any(c["session_like"] and ("HttpOnly" in c["missing"] or "Secure" in c["missing"]) for c in cookies) else ("medium" if missing_flat else ("low" if any(c["weak"] for c in cookies) else "none"))
        verdict = "cookie_flags_ok" if not missing_flat else "cookie_flags_missing"
        concl = "所有 Cookie 的安全属性齐全" if verdict == "cookie_flags_ok" else ("疑似 Cookie 属性缺失/弱配置：%d 项" % len(missing_flat))
        return {**_base(url, resp), "cookie_count": len(cookies), "cookies": cookies, "missing": missing_flat, "notes": notes, "risk": risk, "verdict": verdict, "conclusion": concl}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}


def _frame_ancestors(csp):
    m = re.search(r"(?i)(?:^|;)\s*frame-ancestors([^;]*)", csp or "")
    return [x.strip().lower() for x in m.group(1).split() if x.strip()] if m else None


def check_clickjacking(args):
    try:
        url, err = _norm_url((args or {}).get("url") if isinstance(args, dict) else None)
        if err:
            return err
        resp = _http_get(url)
        if "error" in resp:
            return {**_base(url, resp), **resp}
        xfo, csp = _get_header(resp, "x-frame-options"), _get_header(resp, "content-security-policy")
        fa, missing, weak, notes = _frame_ancestors(csp), [], [], []
        xfo_v = (xfo or "").strip().lower()
        xfo_ok = xfo_v in ("deny", "sameorigin")
        if not xfo:
            missing.append("x-frame-options")
        elif not xfo_ok:
            weak.append({"control": "X-Frame-Options", "issue": "ALLOW-FROM 已被现代浏览器废弃" if xfo_v.startswith("allow-from") else ("取值 %r 非 DENY/SAMEORIGIN" % xfo[:60])})
        csp_ok = False
        if fa is None and csp:
            notes.append("已配置 CSP，但无 frame-ancestors 指令")
        elif fa is not None:
            if any(x in ("'none'", "none") for x in fa):
                csp_ok = True
            elif any(x in ("*", "http:", "https:", "http://*", "https://*") for x in fa):
                weak.append({"control": "Content-Security-Policy", "issue": "frame-ancestors 含通配/协议源"})
            elif fa:
                csp_ok = True
                notes.append("CSP frame-ancestors 为固定白名单：%s" % " ".join(fa[:6]))
        if not (xfo_ok or csp_ok):
            verdict, risk = "likely_clickjacking", ("high" if xfo_v.startswith("allow-from") else "medium")
        else:
            if csp_ok and not xfo_ok:
                notes.append("缺 X-Frame-Options，但 CSP frame-ancestors 有效兜底")
            verdict, risk = ("protected_by_csp" if (csp_ok and not xfo_ok) else "protected"), ("low" if weak else "none")
        concl = {"protected": "页面有有效的 XFO 防护", "protected_by_csp": "缺 X-Frame-Options，但 CSP frame-ancestors 有效兜底",
                 "likely_clickjacking": "疑似可被 iframe 嵌套（缺有效的 X-Frame-Options 与 CSP frame-ancestors 防护）"}[verdict]
        return {**_base(url, resp), "x_frame_options": xfo or None, "csp_frame_ancestors": " ".join(fa) if fa else None,
                "missing": missing, "weak": weak, "notes": notes, "risk": risk, "verdict": verdict, "conclusion": concl}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}


HEADERS_SPEC = {"type": "function", "function": {"name": "check_headers", "description": "审计页面安全响应头（HSTS/CSP/X-Frame-Options/X-Content-Type-Options/Referrer-Policy/Permissions-Policy），返回 missing 与 weak。", "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "要审计的页面/接口 URL"}}, "required": ["url"]}}}
CORS_SPEC = {"type": "function", "function": {"name": "check_cors", "description": "双 evil Origin 连发检测 CORS 配置，区分反射型（配 Allow-Credentials 高危）、通配 * 与固定白名单。", "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "要测试的接口/页面 URL"}, "origin": {"type": "string", "description": "可选：自定义测试 Origin，默认 https://evil.example"}}, "required": ["url"]}}}
COOKIES_SPEC = {"type": "function", "function": {"name": "check_cookies", "description": "审计响应 Set-Cookie 的 Secure / HttpOnly / SameSite 属性；POST 登录接口可配合 method=POST + data 触发下发。", "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "会下发 Set-Cookie 的 URL"}, "method": {"type": "string", "enum": ["GET", "POST"], "description": "请求方法，默认 GET"}, "data": {"type": "string", "description": "可选请求体（POST 登录用）"}}, "required": ["url"]}}}
CLICKJACKING_SPEC = {"type": "function", "function": {"name": "check_clickjacking", "description": "综合 X-Frame-Options 与 CSP frame-ancestors 判断页面能否被 iframe 嵌套。", "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "要检查的页面 URL"}}, "required": ["url"]}}}
SPECS = [HEADERS_SPEC, CORS_SPEC, COOKIES_SPEC, CLICKJACKING_SPEC]
HANDLERS = {"check_headers": check_headers, "check_cors": check_cors, "check_cookies": check_cookies, "check_clickjacking": check_clickjacking}
