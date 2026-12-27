#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""客户端安全配置只读审计工具（check_headers / check_cors / check_cookies / check_clickjacking）。

所有入口先经 tools.check_scope 校验，默认禁用系统代理（FX_PROXY 覆盖），不跟随重定向，不抛异常。
"""
import html
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request


from http_common import (NoRedirect as _NoRedirect,        # noqa: E402
                         norm_url as _norm_url,
                         scope_guard as _scope_ok,
                         insecure_https_handler as _insecure_https)
TIMEOUT = 10                 # 单次请求超时（秒）
MAX_BODY = 131072            # 响应读取上限（128 KB）
UA = "Mozilla/5.0 (compatible; fx-client-sec/1.0; +local-audit)"
DEFAULT_EVIL_ORIGIN = "https://evil.example"
SECOND_EVIL_ORIGIN = "https://evil2.example"

# 安全响应头说明映射
HEADER_RULES = {
    "strict-transport-security": "强制 HTTPS（仅 HTTPS 站点适用）",
    "content-security-policy": "内容安全策略（XSS/点击劫持兜底）",
    "x-frame-options": "禁止/限制 iframe 嵌套",
    "x-content-type-options": "禁止 MIME 嗅探（应为 nosniff）",
    "referrer-policy": "限制 Referer 外泄",
    "permissions-policy": "限制浏览器特性（摄像头/定位等）",
}


# HTTP 底座（禁代理、不跟随重定向）
def _opener():
    """每次构建 opener：FX_PROXY 覆盖，否则显式禁用系统代理。"""
    px = (os.environ.get("FX_PROXY") or "").strip()
    # 与 http_request 一致禁用证书校验
    handlers = [_NoRedirect(), _insecure_https()]
    if px:
        handlers.append(urllib.request.ProxyHandler({"http": px, "https": px}))
    else:
        # 空 dict 显式忽略系统代理环境变量
        handlers.append(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


def _http_get(url, headers=None):
    """发起单次只读 GET 请求。"""
    return _http_request("GET", url, headers=headers)


def _http_request(method, url, headers=None, data=None):
    """发起 HTTP 请求并返回结构化 dict，不抛异常（不跟随重定向）。

    data 以 { 开头按 JSON 发送，否则按表单编码。
    """
    url, err = _norm_url(url)
    if err:
        return err
    err = _scope_ok(url)                    # 发包前先过作用域校验
    if err:
        return err

    hdrs = {"User-Agent": UA, "Accept": "*/*"}
    for k, v in (headers or {}).items():
        if isinstance(k, str) and isinstance(v, str):
            hdrs[k] = v
    body_bytes = None
    if data is not None:
        if not isinstance(data, str):
            return {"error": "data 必须是字符串"}
        if len(data) > 4000:
            return {"error": "data 超长（>4000）"}
        body_bytes = data.encode("utf-8")
        hdrs["Content-Type"] = ("application/json" if data.lstrip().startswith(("{", "["))
                                else "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, headers=hdrs, data=body_bytes,
                                 method=method.upper())
    t0 = time.time()
    status, raw_headers, body = None, None, b""
    try:
        with _opener().open(req, timeout=TIMEOUT) as r:
            status, raw_headers, body = r.status, r.headers, r.read(MAX_BODY)
    except urllib.error.HTTPError as e:     # 3xx/4xx/5xx 均作为有效审计响应
        status, raw_headers, body = e.code, e.headers, e.read(MAX_BODY)
    except (socket.timeout, TimeoutError) as e:
        return {"error": "请求超时（>%ds）: %s" % (TIMEOUT, str(e)[:100])}
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return {"error": "请求超时（>%ds）" % TIMEOUT}
        return {"error": "连接失败: %s" % str(reason)[:200]}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}

    header_list = []
    try:
        header_list = [(str(k), str(v)) for k, v in raw_headers.items()]
    except Exception:
        header_list = []
    lower = {}
    for k, v in header_list:
        lower[k.lower()] = v
    set_cookies = []
    if raw_headers is not None:
        try:
            set_cookies = [str(x) for x in (raw_headers.get_all("Set-Cookie") or [])]
        except Exception:
            set_cookies = []

    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
    title = html.unescape(m.group(1)).strip()[:120] if m else ""
    return {"ok": True, "url": url, "status": status,
            "headers_lower": lower, "header_list": header_list,
            "set_cookies": set_cookies, "body": text, "title": title,
            "elapsed_ms": int((time.time() - t0) * 1000)}


def _base(url, resp):
    """返回各工具结果共用的基础字段。"""
    return {"url": url, "status": resp.get("status"), "title": resp.get("title") or "",
            "elapsed_ms": resp.get("elapsed_ms")}


def _get_header(resp, name):
    return (resp.get("headers_lower") or {}).get(name.lower())


# 1. check_headers
HEADERS_SPEC = {"type": "function", "function": {
    "name": "check_headers",
    "description": (
        "审计一个页面的安全响应头：HSTS、CSP、X-Frame-Options、"
        "X-Content-Type-Options、Referrer-Policy、Permissions-Policy。"
        "**每拿到一个 HTML 响应都该顺手扫一次，成本极低**。"
        "返回 missing（缺失的头）与 weak（存在但配置弱，如 "
        "X-Frame-Options: ALLOW-FROM、CSP 含 unsafe-inline）。"
        "缺失只是事实，是否可利用需结合页面功能判断。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "要审计的页面/接口 URL"},
    }, "required": ["url"]}}}


def check_headers(args):
    """安全响应头审计，返回 {missing, weak, present, verdict, risk, conclusion}。"""
    try:
        url, err = _norm_url((args or {}).get("url") if isinstance(args, dict) else None)
        if err:
            return err
        resp = _http_get(url)
        if "error" in resp:
            return {**_base(url, resp), **resp}
        h = resp["headers_lower"]
        missing, weak, notes, present = [], [], [], {}

        # HTTP 明文站点不适用 HSTS
        hsts = _get_header(resp, "strict-transport-security")
        if not url.lower().startswith("https://"):
            notes.append("目标为 HTTP 明文：HSTS 不适用（HSTS 只在 HTTPS 响应上有意义）")
            if hsts:
                weak.append({"header": "strict-transport-security",
                             "issue": "HTTP 响应上出现 HSTS，浏览器会忽略"})
        elif not hsts:
            missing.append("strict-transport-security")
        else:
            present["strict-transport-security"] = hsts
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            if not m:
                weak.append({"header": "strict-transport-security",
                             "issue": "缺少 max-age"})
            elif int(m.group(1)) < 15552000:            # 小于 180 天
                weak.append({"header": "strict-transport-security",
                             "issue": "max-age=%s 偏短（建议 ≥ 31536000）" % m.group(1)})
            if "includesubdomains" not in hsts.lower():
                notes.append("HSTS 未含 includeSubDomains（非漏洞，视资产结构评估）")

        csp = _get_header(resp, "content-security-policy")
        if not csp:
            missing.append("content-security-policy")
        else:
            present["content-security-policy"] = csp[:400]
            low = csp.lower()
            if "unsafe-inline" in low:
                weak.append({"header": "content-security-policy",
                             "issue": "含 'unsafe-inline'：内联脚本不受限，XSS 防护显著削弱"})
            if "unsafe-eval" in low:
                weak.append({"header": "content-security-policy",
                             "issue": "含 'unsafe-eval'：动态代码执行不受限"})
            script = re.search(r"script-src([^;]*)", low)
            if script and re.search(r"\*|data:|http:", script.group(1)):
                weak.append({"header": "content-security-policy",
                             "issue": "script-src 含通配/data:/http: 源"})
            if "frame-ancestors" not in low:
                notes.append("CSP 未含 frame-ancestors（点击劫持需靠 XFO 兜底）")

        xfo = _get_header(resp, "x-frame-options")
        if not xfo:
            missing.append("x-frame-options")
        else:
            present["x-frame-options"] = xfo
            v = xfo.strip().lower()
            if v.startswith("allow-from"):
                weak.append({"header": "x-frame-options",
                             "issue": "ALLOW-FROM 已被现代浏览器废弃，等同无防护"})
            elif v not in ("deny", "sameorigin"):
                weak.append({"header": "x-frame-options",
                             "issue": "取值 %r 非 DENY/SAMEORIGIN" % xfo[:60]})

        xcto = _get_header(resp, "x-content-type-options")
        if not xcto:
            missing.append("x-content-type-options")
        else:
            present["x-content-type-options"] = xcto
            if xcto.strip().lower() != "nosniff":
                weak.append({"header": "x-content-type-options",
                             "issue": "取值应为 nosniff，实际 %r" % xcto[:60]})

        rp = _get_header(resp, "referrer-policy")
        if not rp:
            missing.append("referrer-policy")
        else:
            present["referrer-policy"] = rp
            if rp.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
                weak.append({"header": "referrer-policy",
                             "issue": "取值 %r 会泄漏完整 URL" % rp.strip()})

        pp = _get_header(resp, "permissions-policy")
        if not pp:
            missing.append("permissions-policy")
        else:
            present["permissions-policy"] = pp[:300]

        xfo_missing = "x-frame-options" in missing
        csp_ok = bool(csp) and "frame-ancestors" in csp.lower()
        if xfo_missing and not csp_ok:
            risk = "high" if not csp else "medium"
        elif xfo_missing or not csp:
            risk = "medium"
        elif weak:
            risk = "low"
        elif missing:
            risk = "low"
        else:
            risk = "none"
        verdict = ("headers_ok" if not missing and not weak else
                   ("headers_missing" if missing and not weak else
                    ("headers_weak" if weak and not missing else "headers_missing_and_weak")))
        if xfo_missing and csp_ok:
            notes.append("缺 X-Frame-Options，但 CSP 有 frame-ancestors 兜底 → 点击劫持防护仍有效")
        conclusion = ("未发现缺失或弱配置的安全响应头" if verdict == "headers_ok" else
                      "疑似安全响应头问题：缺失 %d 项、弱配置 %d 项。"
                      "缺失只是事实，是否可被利用需结合页面功能人工确认"
                      % (len(missing), len(weak)))
        return {**_base(url, resp), "missing": missing, "weak": weak,
                "present": present, "notes": notes,
                "risk": risk, "verdict": verdict, "conclusion": conclusion}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}


# 2. check_cors
CORS_SPEC = {"type": "function", "function": {
    "name": "check_cors",
    "description": (
        "检测 CORS 配置：发带 Origin: https://evil.example 的请求，看响应是否"
        "回显该 Origin 或返回通配。**必须分清三种形态**："
        "① ACAO 回显我们的 Origin（反射型，若同时 Allow-Credentials: true 则高危，"
        "可跨站读取登录用户数据）；② ACAO: *（通配，仅当同时允许凭据时才算问题）；"
        "③ ACAO 为固定白名单（正常，不报漏洞）。"
        "工具会连发两个不同的 evil Origin 以确认是否为真反射。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "要测试的接口/页面 URL"},
        "origin": {"type": "string",
                   "description": "可选：自定义测试 Origin，默认 https://evil.example"},
    }, "required": ["url"]}}}


def check_cors(args):
    """CORS 配置审计，返回 {origin_tests, acao, credentials_allowed, verdict, risk}。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        o1 = a.get("origin") if isinstance(a.get("origin"), str) else ""
        o1 = (o1 or DEFAULT_EVIL_ORIGIN).strip()
        o2 = SECOND_EVIL_ORIGIN if o1 != SECOND_EVIL_ORIGIN else "https://evil3.example"
        notes = []

        r1 = _http_get(url, {"Origin": o1})
        if "error" in r1:
            return {**_base(url, r1), **r1}
        acao1 = (_get_header(r1, "access-control-allow-origin") or "").strip()
        acac = (_get_header(r1, "access-control-allow-credentials") or "").strip()
        credentials = acac.lower() == "true"
        vary = (_get_header(r1, "vary") or "")

        # 第二个不同 Origin：两者均回显才判定反射
        r2 = _http_get(url, {"Origin": o2})
        acao2 = None
        if "error" not in r2:
            acao2 = (_get_header(r2, "access-control-allow-origin") or "").strip() or None

        reflected1 = bool(acao1) and acao1 != "*" and acao1 == o1
        reflected2 = bool(acao2) and acao2 != "*" and acao2 == o2
        origin_tests = [{"origin": o1, "acao": acao1 or None, "status": r1.get("status")},
                        {"origin": o2, "acao": acao2, "status": r2.get("status")}]

        if not acao1 and not acao2:
            verdict, risk = "cors_not_enabled", "none"
            conclusion = "未观察到 CORS 响应头（该端点未开放跨域读取）"
        elif acao1 == "*" or acao2 == "*":
            if credentials:
                verdict, risk = "cors_wildcard_with_credentials", "medium"
                conclusion = ("ACAO 为通配 * 且 Allow-Credentials: true（自相矛盾的配置，"
                              "浏览器会拒绝带凭据的通配响应，但仍属危险配置，需人工复核）")
            else:
                verdict, risk = "cors_wildcard", "info"
                conclusion = "ACAO 为通配 * 但未允许凭据：只能读公开数据，通常不构成漏洞"
        elif reflected1 and reflected2:
            # 仅当两个不同测试源都被回显时才判定为反射型 CORS。
            if credentials:
                verdict, risk = "cors_reflected_with_credentials", "high"
                conclusion = ("疑似高危 CORS 配置：任意 Origin 被原样回显且允许凭据，"
                              "浏览器允许任意站点携带受害者 Cookie 读取该端点响应；"
                              "需人工确认该端点是否返回敏感数据")
            else:
                verdict, risk = "cors_reflected_without_credentials", "medium"
                conclusion = ("ACAO 反射任意 Origin 但未允许凭据：可跨站读取公开数据，"
                              "风险取决于数据敏感性")
            if "origin" not in vary.lower():
                notes.append("ACAO 动态回显但无 Vary: Origin（可能被共享缓存错误缓存）")
        elif reflected1 or reflected2:
            # 仅单源回显按疑似白名单处理，保守定为中危。
            verdict, risk = "cors_single_origin_reflected", "medium"
            conclusion = ("仅一个测试 Origin 被回显（另一个没有）：更可能是白名单恰好"
                          "包含该源，而非任意源反射。需人工确认白名单范围后再定级")
            notes.append("单源回显：请换一个明显不在白名单的 Origin 复测")
        elif acao1 and (o1 in acao1 or (acao2 and o2 in acao2)):
            verdict, risk = "cors_origin_prefix_match", "medium"
            conclusion = ("ACAO 与请求 Origin 不完全相等但包含它（疑似前缀/后缀匹配的"
                          "白名单实现），可能被 evil.example.attacker.tld 这类域名绕过")
        else:
            verdict, risk = "cors_fixed_allowlist", "none"
            conclusion = ("ACAO 为固定白名单值（未回显测试 Origin）：属正常 CORS 配置，"
                          "不判为漏洞")
        return {**_base(url, r1), "origin_tests": origin_tests, "acao": acao1 or None,
                "access_control_allow_credentials": acac or None,
                "credentials_allowed": credentials, "vary": vary or None,
                "notes": notes, "risk": risk, "verdict": verdict,
                "conclusion": conclusion}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}


# 3. check_cookies
COOKIES_SPEC = {"type": "function", "function": {
    "name": "check_cookies",
    "description": (
        "审计响应里的 Set-Cookie：逐个 Cookie 检查 Secure / HttpOnly / SameSite "
        "是否缺失或配置不当。会话类 Cookie（名字含 sess/sid/token/auth/jwt 等）"
        "缺 HttpOnly 风险更高。**登录/认证相关响应后应扫一次**；"
        "登录接口是 POST 时用 method=POST + data 传凭据，Cookie 才会下发。"
        "缺属性只是事实，是否可被利用需判断该 Cookie 是否承载会话/敏感信息。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "会下发 Set-Cookie 的 URL（如登录接口）"},
        "method": {"type": "string", "enum": ["GET", "POST"],
                   "description": "请求方法，默认 GET"},
        "data": {"type": "string",
                 "description": "可选请求体（POST 登录用）。以 { 开头按 JSON 发送，否则按表单编码"},
    }, "required": ["url"]}}}


_SESSION_NAME_RE = re.compile(r"(?i)(sess|sid|token|auth|jwt|login|csrf|remember)")


def _parse_set_cookie(raw, *, expose_anon_state: bool = False):
    """解析单条 Set-Cookie，返回 {name, attributes, missing, weak, same_site}。"""
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    first_kv = parts[0] if parts else ""
    name, eq, raw_val = first_kv.partition("=")
    name = name.strip()
    raw_val = raw_val.strip() if eq else ""
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    low_names = set(attrs)
    missing, weak = [], []
    if "secure" not in low_names:
        missing.append("Secure")
    if "httponly" not in low_names:
        missing.append("HttpOnly")
    same_site = attrs.get("samesite")
    if not same_site:
        missing.append("SameSite")
    else:
        ss = same_site.strip().lower()
        if ss not in ("strict", "lax", "none"):
            weak.append({"attribute": "SameSite", "issue": "非法取值 %r" % same_site[:30]})
        elif ss == "none" and "secure" not in low_names:
            weak.append({"attribute": "SameSite",
                         "issue": "SameSite=None 但缺 Secure（浏览器会拒绝该 Cookie）"})
    session_like = bool(_SESSION_NAME_RE.search(name))
    entry = {"name": name, "attributes": attrs, "missing": missing, "weak": weak,
             "same_site": same_site, "session_like": session_like}
    if (
        expose_anon_state
        and not session_like
        and raw_val
        and len(raw_val) <= 256
        and not raw_val.startswith("eyJ")
    ):
        entry["anonymous_value"] = raw_val
    return entry


def check_cookies(args):
    """Cookie 属性审计，返回 {cookie_count, cookies, missing, verdict, risk}。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        method = a.get("method") if isinstance(a.get("method"), str) else "GET"
        method = method.upper() if method.upper() in ("GET", "POST") else "GET"
        data = a.get("data") if isinstance(a.get("data"), str) else None
        if method == "GET":
            data = None
        resp = _http_request(method, url, data=data)
        if "error" in resp:
            return {**_base(url, resp), **resp}
        is_pure_anon_get = (method == "GET" and data is None)
        cookies = [
            _parse_set_cookie(x, expose_anon_state=is_pure_anon_get)
            for x in (resp.get("set_cookies") or [])
        ]

        if not cookies:
            return {**_base(url, resp), "cookie_count": 0, "cookies": [], "missing": [],
                    "notes": ["该响应没有 Set-Cookie（换登录/认证等会下发 Cookie 的端点再试）"],
                    "risk": "none", "verdict": "no_set_cookie",
                    "conclusion": "未观察到 Set-Cookie，无法从该响应判断 Cookie 属性"}

        missing_flat, notes = [], []
        for c in cookies:
            for attr in c["missing"]:
                missing_flat.append("%s:%s" % (c["name"], attr))
            if c["session_like"] and "HttpOnly" in c["missing"]:
                notes.append("Cookie %r 疑似会话凭据但缺 HttpOnly：XSS 可直接读取" % c["name"])
            if "SameSite" in c["missing"]:
                notes.append("Cookie %r 未设 SameSite：跨站请求会携带（CSRF 风险面）" % c["name"])
        if any("session_like" in c and c["session_like"] and
               ("HttpOnly" in c["missing"] or "Secure" in c["missing"]) for c in cookies):
            risk = "high"
        elif any(c["missing"] for c in cookies):
            risk = "medium"
        elif any(c["weak"] for c in cookies):
            risk = "low"
        else:
            risk = "none"
        verdict = "cookie_flags_ok" if not missing_flat else "cookie_flags_missing"
        conclusion = ("所有 Cookie 的安全属性齐全" if verdict == "cookie_flags_ok" else
                      "疑似 Cookie 属性缺失/弱配置：%d 项。缺属性本身不等于可利用，"
                      "需判断该 Cookie 是否承载会话或敏感信息" % len(missing_flat))
        return {**_base(url, resp), "cookie_count": len(cookies), "cookies": cookies,
                "missing": missing_flat, "notes": notes, "risk": risk,
                "verdict": verdict, "conclusion": conclusion}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}


# 4. check_clickjacking
CLICKJACKING_SPEC = {"type": "function", "function": {
    "name": "check_clickjacking",
    "description": (
        "综合 X-Frame-Options 与 CSP frame-ancestors 判断页面能否被 iframe 嵌套。"
        "**缺 X-Frame-Options 不等于可点击劫持——要先看 CSP frame-ancestors 有没有兜底**。"
        "返回有效防护与否、缺哪个头、是否弱配置（ALLOW-FROM / frame-ancestors *）。"
        "判定为疑似，最终需在浏览器中人工确认页面可被嵌套。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "要检查的页面 URL（如管理台/含按钮操作的页面）"},
    }, "required": ["url"]}}}


def _frame_ancestors(csp):
    """从 CSP 提取 frame-ancestors 源列表，缺失返回 None。"""
    if not csp:
        return None
    m = re.search(r"(?i)(?:^|;)\s*frame-ancestors([^;]*)", csp)
    if not m:
        return None
    return [x.strip().lower() for x in m.group(1).split() if x.strip()]


def check_clickjacking(args):
    """点击劫持防护审计，返回 {x_frame_options, csp_frame_ancestors, verdict, risk}。"""
    try:
        url, err = _norm_url((args or {}).get("url") if isinstance(args, dict) else None)
        if err:
            return err
        resp = _http_get(url)
        if "error" in resp:
            return {**_base(url, resp), **resp}
        xfo = _get_header(resp, "x-frame-options")
        csp = _get_header(resp, "content-security-policy")
        fa = _frame_ancestors(csp)
        missing, weak, notes = [], [], []

        xfo_v = (xfo or "").strip().lower()
        xfo_ok = xfo_v in ("deny", "sameorigin")
        if not xfo:
            missing.append("x-frame-options")
        elif xfo_v.startswith("allow-from"):
            weak.append({"control": "X-Frame-Options",
                         "issue": "ALLOW-FROM 已被现代浏览器废弃，等同无防护"})
        elif not xfo_ok:
            weak.append({"control": "X-Frame-Options",
                         "issue": "取值 %r 非 DENY/SAMEORIGIN" % xfo[:60]})

        # 'none'/白名单有效；*/http:/https: 无效
        csp_ok = False
        if fa is None:
            if csp:
                notes.append("已配置 CSP，但无 frame-ancestors 指令（不提供嵌套防护）")
        else:
            if any(x in ("'none'", "none") for x in fa):
                csp_ok = True
            elif any(x in ("*", "http:", "https:", "http://*", "https://*") for x in fa):
                weak.append({"control": "Content-Security-Policy",
                             "issue": "frame-ancestors 含通配/协议源，等同于允许任意站点嵌套"})
            elif fa:
                csp_ok = True
                notes.append("CSP frame-ancestors 为固定白名单：%s" % " ".join(fa[:6]))

        effective = xfo_ok or csp_ok
        if effective and not xfo_ok and csp_ok:
            notes.append("缺 X-Frame-Options，但 CSP frame-ancestors 有效兜底 → 不算点击劫持漏洞")
        if not effective and (xfo or fa is not None):
            verdict = "likely_clickjacking"
            risk = "high" if xfo_v.startswith("allow-from") else "medium"
        elif not effective:
            verdict = "likely_clickjacking"
            risk = "medium"
        else:
            verdict = "protected_by_csp" if (csp_ok and not xfo_ok) else "protected"
            risk = "low" if weak else "none"

        conclusion = {
            "protected": "页面同时有有效的 XFO 防护，未发现点击劫持配置缺陷",
            "protected_by_csp": "缺 X-Frame-Options，但 CSP frame-ancestors 有效兜底：不判为漏洞",
            "likely_clickjacking": ("疑似可被 iframe 嵌套（缺有效的 X-Frame-Options 与 CSP "
                                    "frame-ancestors 双重防护）。是否真能劫持需在浏览器中人工确认，"
                                    "且需页面存在可被诱导点击的高价值操作"),
        }[verdict]
        return {**_base(url, resp), "x_frame_options": xfo or None,
                "csp_frame_ancestors": " ".join(fa) if fa else None,
                "missing": missing, "weak": weak, "notes": notes,
                "risk": risk, "verdict": verdict, "conclusion": conclusion}
    except Exception as e:
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:200])}


# 注册表（SPECS + HANDLERS）
SPECS = [HEADERS_SPEC, CORS_SPEC, COOKIES_SPEC, CLICKJACKING_SPEC]
HANDLERS = {
    "check_headers": check_headers,
    "check_cors": check_cors,
    "check_cookies": check_cookies,
    "check_clickjacking": check_clickjacking,
}


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8093/"
    for _name, _fn in HANDLERS.items():
        print("─" * 66)
        print(_name, target)
        print(json.dumps(_fn({"url": target}), ensure_ascii=False, indent=2))
