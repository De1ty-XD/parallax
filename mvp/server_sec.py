#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""服务端配置与协议类安全检查工具（TLS / 登录探测 / CSRF 令牌 / GraphQL / 开放重定向 / Host / 方法 / SSTI / 错误处理 / 会话熵 / 未授权访问 / JWT）。

仅依赖标准库与 requests；各入口先经 check_scope 校验，异常转为 error 字段。
"""
import json
import re
import socket
import ssl
import time
import urllib.parse

import requests


from http_common import norm_url as _norm_url, scope_guard as _guard   # noqa: E402

def _host_port(url):
    u = urllib.parse.urlparse(url)
    host = u.hostname or ""
    if u.port:
        port = u.port
    else:
        port = 443 if (u.scheme or "").lower() == "https" else 80
    return host, port


def _base(url, extra=None):
    d = {"url": url}
    if extra:
        d.update(extra)
    return d


# 1. check_tls：TLS/SSL 配置审计

_PROTO_PROBES = [
    ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
    ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
    ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
    ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
]

# 已淘汰的弱 TLS/SSL 协议
_DEPRECATED = {"TLSv1.0", "TLSv1.1"}


def _probe_protocol(host, port, version, timeout=6.0):
    """使用指定 TLS 版本握手探测，返回 (supported: bool|None, detail: str)；None 表示本机 OpenSSL 不支持。"""
    if version is None:
        return None, "本机 OpenSSL 不支持该版本，无法探测"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, ssl.SSLError) as e:
        return None, "无法设置版本: %s" % str(e)[:60]
    # 降低安全等级以探测弱协议，避免被本机 OpenSSL 直接拒绝。
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True, "握手成功"
    except ssl.SSLError as e:
        return False, "TLS 拒绝: %s" % str(e)[:80]
    except (socket.timeout, OSError) as e:
        return False, "连接失败: %s" % (type(e).__name__,)
    except Exception as e:                                       # noqa: BLE001
        return False, "%s: %s" % (type(e).__name__, str(e)[:60])


def _cert_info(host, port, timeout=6.0):
    """获取证书信息 dict，不抛异常。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                cipher = ss.cipher()
                version = ss.version()
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:80])}
    out = {"cipher": cipher[0] if cipher else None,
           "tls_version": version}
    if not der:
        return out
    # CERT_NONE 下 getpeercert() 返回空 dict，改用 DER 解析。
    try:
        import base64
        pem = ssl.DER_cert_to_PEM_cert(der)
        txt = base64.b64decode("".join(
            l for l in pem.splitlines() if "-----" not in l)).hex()
    except Exception:                                            # noqa: BLE001
        txt = ""
    # 仅用标准库提取可读取的证书信息
    out["cert_der_len"] = len(der)
    try:
        # 主机名校验禁用且 CERT_NONE 时回退为 sha256 指纹。
        import hashlib
        out["cert_sha256"] = hashlib.sha256(der).hexdigest()[:32]
    except Exception:                                            # noqa: BLE001
        pass
    return out


def check_tls(args):
    """TLS/SSL 配置审计（协议版本 / 证书 / HSTS）。"""
    try:
        url, err = _norm_url((args or {}).get("url") if isinstance(args, dict) else None)
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)
        host, port = _host_port(url)
        if not host:
            return _base(url, {"error": "URL 里没有主机名"})

        protocols = {}
        for name, ver in _PROTO_PROBES:
            ok, detail = _probe_protocol(host, port, ver)
            protocols[name] = {"supported": ok, "detail": detail}

        reachable = any(v["supported"] for v in protocols.values())
        if not reachable:
            return _base(url, {
                "host": host, "port": port,
                "protocols": protocols,
                "error": "TLS 握手全部失败 —— 该端口可能不是 HTTPS，或被中间设备拦截",
                "verdict": "unknown",
            })

        weak_protocols = [n for n, v in protocols.items()
                          if v["supported"] and n in _DEPRECATED]

        cert = _cert_info(host, port)

        hsts = None
        try:
            r = requests.get(url, timeout=8, verify=False, allow_redirects=False)
            hsts = r.headers.get("strict-transport-security")
        except Exception:                                        # noqa: BLE001
            pass

        missing, weak, notes = [], [], []
        if weak_protocols:
            weak.append({"item": "tls_protocol",
                         "issue": "仍支持已淘汰协议: %s" % ", ".join(weak_protocols)})
        if protocols.get("TLSv1.3", {}).get("supported") is False:
            notes.append("不支持 TLS 1.3（不是漏洞，但说明协议栈较旧）")
        if not hsts:
            missing.append("strict-transport-security")
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            if m and int(m.group(1)) < 15552000:
                weak.append({"item": "hsts_max_age",
                             "issue": "HSTS max-age=%s < 180 天" % m.group(1)})
        if cert.get("error"):
            weak.append({"item": "cert", "issue": "证书读取失败: %s" % cert["error"][:60]})

        if weak:
            verdict, risk = "bad", "high"
        elif missing:
            verdict, risk = "weak", "medium"
        else:
            verdict, risk = "ok", "low"

        concl = ("TLS 配置基本合规" if verdict == "ok"
                 else "TLS 配置有问题：" + ("、".join(w["item"] for w in weak) or "缺 HSTS"))

        return _base(url, {
            "host": host, "port": port,
            "protocols": protocols,
            "weak_protocols": weak_protocols,
            "cert": cert,
            "hsts": hsts,
            "missing": missing,
            "weak": weak,
            "notes": notes,
            "verdict": verdict,
            "risk": risk,
            "conclusion": concl,
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 2. run_login_probe：有界凭据探测（次数上限、限速、锁定即停）
MAX_ATTEMPTS = 20
MIN_INTERVAL = 1.0          # 秒

_LOCKOUT_PAT = re.compile(
    r"(too\s*many|尝试次数过多|账号.{0,6}锁|锁定|locked|rate\s*limit|请稍后再试|"
    r"try\s*again\s*later|captcha|验证码)", re.I)


def run_login_probe(args):
    """有界登录探测：按次数上限（MAX_ATTEMPTS）、限速与锁定检测尝试指定口令表。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)

        user = str(a.get("username") or "").strip()
        if not user:
            return _base(url, {"error": "username 必填"})
        pws = a.get("passwords")
        if isinstance(pws, str):
            pws = [pws]
        if not isinstance(pws, list) or not pws:
            return _base(url, {"error": "passwords 必须是非空列表"})
        pws = [str(p) for p in pws if str(p)][:MAX_ATTEMPTS]
        uf = str(a.get("username_field") or "username")
        pf = str(a.get("password_field") or "password")
        ctype = str(a.get("content_type") or "form").lower()
        ok_status = a.get("success_status") or [200, 302]
        if isinstance(ok_status, int):
            ok_status = [ok_status]

        # 先取基线响应以区分登录成功与均返回 200 的失败页。
        base_body, base_len = "", 0
        attempts, found, lockout = [], [], False
        last = 0.0
        for i, pw in enumerate(pws):
            wait = MIN_INTERVAL - (time.time() - last)
            if wait > 0:
                time.sleep(wait)
            last = time.time()
            payload = {uf: user, pf: pw}
            try:
                if ctype == "json":
                    r = requests.post(url, json=payload, timeout=10, verify=False,
                                      allow_redirects=False)
                else:
                    r = requests.post(url, data=payload, timeout=10, verify=False,
                                      allow_redirects=False)
            except Exception as e:                               # noqa: BLE001
                attempts.append({"i": i, "status": None,
                                 "error": type(e).__name__})
                continue
            body = r.text[:600]
            if i == 0 and r.status_code not in ok_status:
                base_body, base_len = body, len(body)
            n = len(body[:600] if body else "")
            same_as_base = (i > 0 and base_len and n == base_len and body == base_body)
            hit = (r.status_code in ok_status) and not same_as_base
            attempts.append({"i": i, "status": r.status_code,
                             "len": n, "hit": hit})
            if hit:
                found.append(pw)
                break
            if r.status_code in (429, 423) or _LOCKOUT_PAT.search(body):
                lockout = True
                attempts[-1]["lockout_reason"] = (
                    "HTTP %s" % r.status_code if r.status_code in (429, 423)
                    else "响应里出现锁定/限速特征")
                break

        return _base(url, {
            "username": user,
            "attempts_made": len(attempts),
            "cap": MAX_ATTEMPTS,
            "found": found,
            "lockout_detected": lockout,
            "attempts": attempts[:MAX_ATTEMPTS],
            "weak": ([{"item": "credential", "issue": "口令可用: %s" % found[0]}]
                     if found else []),
            "verdict": "bad" if found else ("blocked" if lockout else "ok"),
            "risk": "high" if found else "low",
            "conclusion": (
                "**找到可用口令**：%s / %s（已停止，未继续尝试）" % (user, found[0])
                if found else
                ("触发了锁定/限速，已提前停止（这不是失败，是保护机制生效）"
                 if lockout else
                 "在 %d 次尝试内未找到可用口令" % len(attempts))),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 3. extract_tokens：提取表单结构、CSRF token 与隐藏字段
_FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
_ACTION_RE = re.compile(r"\baction\s*=\s*[\"']([^\"']*)[\"']", re.I)
_METHOD_RE = re.compile(r"\bmethod\s*=\s*[\"']([^\"']*)[\"']", re.I)
_INPUT_RE = re.compile(r"<input\b([^>]*?)/?>", re.I | re.S)
_ATTR_RE = re.compile(r"(\w+)\s*=\s*[\"']([^\"']*)[\"']", re.I)
_META_RE = re.compile(
    r"<meta\b[^>]*name\s*=\s*[\"']([^\"']*(?:csrf|token)[^\"']*)[\"'][^>]*"
    r"content\s*=\s*[\"']([^\"']*)[\"']", re.I)

_CSRF_NAME = re.compile(r"(csrf|xsrf|authenticity|_token|token)", re.I)


def _attrs(blob):
    return {k.lower(): v for k, v in _ATTR_RE.findall(blob or "")}


def extract_tokens(args):
    """抓取页面并提取表单结构、CSRF token 与隐藏字段。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)
        try:
            r = requests.get(url, timeout=12, verify=False, allow_redirects=True)
        except Exception as e:                                   # noqa: BLE001
            return _base(url, {"error": "%s: %s" % (type(e).__name__, str(e)[:100])})
        html = r.text or ""

        forms = []
        csrf_tokens = []
        for fm in _FORM_RE.finditer(html):
            inner = fm.group(1) or ""
            head = html[fm.start():fm.start() + (fm.start(1) - fm.start())]
            acts = _ACTION_RE.search(head)
            meth = _METHOD_RE.search(head)
            action = acts.group(1) if acts else ""
            method = (meth.group(1) if meth else "get").upper()
            fields = []
            for inp in _INPUT_RE.finditer(inner):
                at = _attrs(inp.group(1))
                name = at.get("name")
                if not name:
                    continue
                typ = (at.get("type") or "text").lower()
                val = at.get("value") or ""
                # token 值截断至 24 字符以免撑大上下文
                fields.append({"name": name, "type": typ,
                               "value_head": val[:24],
                               "value_len": len(val)})
                if _CSRF_NAME.search(name) and val:
                    csrf_tokens.append({"source": "form", "name": name,
                                        "value": val[:200], "action": action[:120]})
            forms.append({"action": action[:200], "method": method,
                          "field_count": len(fields), "fields": fields[:20]})

        meta_tokens = [{"source": "meta", "name": m.group(1),
                        "value": m.group(2)[:200]}
                       for m in _META_RE.finditer(html)]

        hints = []
        if forms:
            posts = [f for f in forms if f["method"] == "POST"]
            if posts:
                hints.append("有 %d 个 POST 表单 —— 改状态类操作要带 Form 里的 token"
                             % len(posts))
        if csrf_tokens or meta_tokens:
            hints.append("找到 %d 个 CSRF token（表单 %d / meta %d），"
                         "后续请求要带同一个"
                         % (len(csrf_tokens) + len(meta_tokens),
                            len(csrf_tokens), len(meta_tokens)))
        else:
            hints.append("页面里没找到 CSRF token —— 可能靠 SameSite Cookie，"
                         "也可能真的没防护（后者本身是发现）")

        return _base(url, {
            "status": r.status_code,
            "forms": forms,
            "csrf_tokens": csrf_tokens[:10],
            "meta_tokens": meta_tokens[:10],
            "hints": hints,
            "conclusion": "；".join(hints),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 4. check_graphql：GraphQL 只读探测与 introspection 检查
_GQL_INTROSPECT = {"query": "{__schema{types{name kind fields{name}}}}"}

_GQL_ENDPOINTS = ("/graphql", "/api/graphql", "/v1/graphql", "/gql", "/query")


def check_graphql(args):
    """探测 GraphQL 端点：检查 introspection 开放情况与 GET 可用性。"""
    try:
        a = args if isinstance(args, dict) else {}
        base, err = _norm_url(a.get("url") or a.get("base_url"))
        if err:
            return err
        g = _guard(base)
        if g:
            return _base(base, g)
        u = urllib.parse.urlparse(base)
        origin = "%s://%s" % (u.scheme, u.netloc)

        cands = ([base] if a.get("url") and base.rstrip("/").endswith("graphql")
                 else [origin + p for p in _GQL_ENDPOINTS])
        found = []
        for ep in cands[:6]:
            try:
                r = requests.post(ep, json=_GQL_INTROSPECT, timeout=8,
                                  verify=False, allow_redirects=False)
            except Exception:                                    # noqa: BLE001
                continue
            if r.status_code != 200 or "data" not in (r.text or "").lower():
                continue
            try:
                obj = r.json()
            except Exception:                                    # noqa: BLE001
                continue
            schema = ((obj.get("data") or {}).get("__schema") or {})
            types = [t.get("name") for t in (schema.get("types") or [])
                     if isinstance(t, dict) and t.get("name")]
            if not types and "errors" not in obj:
                continue
            # 检测 GET 是否也可用
            get_ok = False
            try:
                rg = requests.get(ep, params={"query": "{__typename}"},
                                  timeout=8, verify=False, allow_redirects=False)
                get_ok = rg.status_code == 200 and "__typename" in (rg.text or "")
            except Exception:                                    # noqa: BLE001
                pass
            found.append({"endpoint": ep, "introspection": bool(types),
                          "type_count": len(types),
                          "types_head": types[:20],
                          "get_allowed": get_ok})

        weak = []
        for f in found:
            if f["introspection"]:
                weak.append({"item": "graphql_introspection",
                             "issue": "%s 的 introspection 开着（泄露 %d 个类型）"
                                      % (f["endpoint"], f["type_count"])})
            if f["get_allowed"]:
                weak.append({"item": "graphql_get",
                             "issue": "%s 允许 GET 查询（可能绕过只对 POST 生效的限制）"
                                      % f["endpoint"]})

        return _base(base, {
            "endpoints_tested": len(cands[:6]),
            "found": found,
            "weak": weak,
            "verdict": "bad" if weak else ("ok" if found else "not_found"),
            "risk": "medium" if weak else "low",
            "conclusion": ("发现 %d 个 GraphQL 端点，" % len(found) +
                           ("%d 个问题" % len(weak) if weak else "未见明显问题"))
                          if found else
                          "未发现 GraphQL 端点（探了 %d 个常见路径）" % len(cands[:6]),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 5. check_open_redirect：使用 RFC 2606 .invalid 域只读探测
_CANARY = "parallax-canary.invalid"
_REDIRECT_PARAMS = ("next", "url", "redirect", "redirect_uri", "return",
                    "return_to", "returnurl", "continue", "dest", "destination",
                    "target", "to", "goto", "out", "view", "callback", "r")
_REDIRECT_PAYLOADS = ("https://" + _CANARY + "/", "//" + _CANARY + "/",
                      "/\\" + _CANARY + "/")


def check_open_redirect(args):
    """使用保留域名探测开放重定向。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)
        params = a.get("params") or list(_REDIRECT_PARAMS)
        if isinstance(params, str):
            params = [params]
        params = [str(p) for p in params][:20]
        payloads = list(_REDIRECT_PAYLOADS)

        hits = []
        seen_status = set()
        for pname in params:
            for pay in payloads:
                try:
                    r = requests.get(url, params={pname: pay}, timeout=8,
                                     verify=False, allow_redirects=False)
                except Exception:                                # noqa: BLE001
                    continue
                seen_status.add(r.status_code)
                loc = r.headers.get("location") or ""
                body = (r.text or "")[:4000]
                # 命中须 Location 跳转目标域或 body 呈跳转形态，避免纯回显误判。
                if _CANARY in loc:
                    hits.append({"param": pname, "payload": pay,
                                 "status": r.status_code, "location": loc[:200],
                                 "how": "Location 头指向外部域名"})
                    break
                if _CANARY in body and re.search(
                        r'(window\.location|location\.href|href\s*=|url=)',
                        body, re.I):
                    hits.append({"param": pname, "payload": pay,
                                 "status": r.status_code,
                                 "location": loc[:200],
                                 "how": "响应体里的跳转目标指向外部域名"})
                    break

        weak = [{"item": "open_redirect",
                 "issue": "参数 %s 可被用作跳转（%s）" % (h["param"], h["how"])}
                for h in hits]
        return _base(url, {
            "params_tested": len(params),
            "payloads_per_param": len(payloads),
            "status_codes_seen": sorted(seen_status),
            "vulnerable": hits,
            "weak": weak,
            "verdict": "bad" if hits else "ok",
            "risk": "medium" if hits else "low",
            "conclusion": ("**发现开放重定向**：参数 %s" %
                           ", ".join(sorted({h["param"] for h in hits})))
                          if hits else "在 %d 个常见参数上没发现开放重定向（canary=%s）"
                                       % (len(params), _CANARY),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 6. check_host_header：只读 Host 头注入探测
def check_host_header(args):
    """探测伪造 Host 头是否被信任或回显到绝对 URL。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)
        u = urllib.parse.urlparse(url)
        origin = "%s://%s" % (u.scheme, u.netloc)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query

        probes = {
            "forged_host": _CANARY,
            "with_port": _CANARY + ":443",
            "absolute": _CANARY,
        }
        hits, tested = [], 0
        for name, hv in probes.items():
            headers = {"Host": hv}
            if name == "absolute":
                # HTTP/1.1 绝对 URI 形式
                headers["Host"] = u.netloc or _CANARY
            target = path if name == "absolute" else path
            try:
                r = requests.get(origin + target, headers=headers, timeout=8,
                                 verify=False, allow_redirects=False)
            except Exception:                                    # noqa: BLE001
                continue
            tested += 1
            blob = json.dumps(dict(r.headers), ensure_ascii=False).lower()
            body = (r.text or "")[:6000].lower()
            where = []
            if _CANARY in blob:
                where.append("响应头")
            if _CANARY in body:
                where.append("响应体")
            if where:
                hits.append({"probe": name, "host_sent": hv,
                             "status": r.status_code,
                             "reflected_in": where})

        weak = [{"item": "host_header_injection",
                 "issue": "伪造 Host 被回显到%s" % "/".join(h["reflected_in"])}
                for h in hits]
        return _base(url, {
            "probes_tested": tested,
            "canary": _CANARY,
            "reflected": hits,
            "weak": weak,
            "verdict": "bad" if hits else "ok",
            "risk": "medium" if hits else "low",
            "conclusion": ("**Host 头被信任**：canary 出现在%s —— 可能导致密码重置投毒"
                           % "/".join(hits[0]["reflected_in"]))
                          if hits else
                          "伪造 Host 未被回显（canary=%s）" % _CANARY,
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 7. check_methods：只读 OPTIONS 与 TRACE 回显探测
def check_methods(args):
    """通过 OPTIONS 与 TRACE 探测允许的方法及 TRACE 回显。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)

        allow = None
        try:
            r = requests.options(url, timeout=8, verify=False, allow_redirects=False)
            allow = r.headers.get("allow") or r.headers.get("access-control-allow-methods")
        except Exception:                                        # noqa: BLE001
            pass

        methods = []
        if allow:
            methods = [m.strip().upper() for m in allow.split(",") if m.strip()]

        # TRACE 回显检测（XST）
        trace_echo = False
        try:
            r = requests.request("TRACE", url, timeout=8, verify=False,
                                 allow_redirects=False)
            body = (r.text or "")
            trace_echo = r.status_code == 200 and ("TRACE" in body.upper())
        except Exception:                                        # noqa: BLE001
            pass

        weak = []
        dangerous = [m for m in methods
                     if m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")]
        if dangerous:
            weak.append({"item": "dangerous_methods",
                         "issue": "OPTIONS 声明支持: %s" % ", ".join(dangerous)})
        if trace_echo:
            weak.append({"item": "trace_enabled",
                         "issue": "TRACE 回显请求内容（跨站追踪 XST）"})
        if not allow:
            # 缺少 Allow 仅表示不支持 OPTIONS
            pass

        return _base(url, {
            "allowed_methods": methods or None,
            "trace_echo": trace_echo,
            "not_probed": ["PUT", "DELETE", "PATCH", "CONNECT"],
            "not_probed_reason": "这些方法有**破坏性**，探测等于真改/真删数据 —— 不做",
            "weak": weak,
            "verdict": "weak" if weak else "ok",
            "risk": "medium" if trace_echo else ("low" if not dangerous else "medium"),
            "conclusion": ("；".join(w["issue"] for w in weak) if weak
                           else ("Allow: %s" % ", ".join(methods) if methods
                                 else "未拿到 Allow（服务器不响应 OPTIONS）")),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 8. check_ssti：只读双组大素数算术求值探测
_PROBES = ((137, 191), (113, 173))          # 26167 / 19549
_SSTI_SYNTAXES = (
    ("{{%d*%d}}", "Jinja2 / Twig"),
    ("${%d*%d}", "Freemarker / JSP EL"),
    ("<%%= %d*%d %%>", "ERB / EJS"),
    ("#{%d*%d}", "Ruby / Thymeleaf"),
    ("{%d*%d}", "Smarty"),
    ("@(%d*%d)", "Razor"),
)


def check_ssti(args):
    """使用只读算术表达式探测服务端模板注入（SSTI）。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)

        params = a.get("params") or a.get("param") or [
            "name", "q", "search", "page", "id", "template", "view",
            "lang", "msg", "title", "redirect", "url", "path", "file"]
        if isinstance(params, str):
            params = [params]
        params = [str(p) for p in params][:15]

        hits, tested = [], 0
        for pname in params:
            for tpl, engine in _SSTI_SYNTAXES:
                results, echoed = [], False
                for x, y in _PROBES:
                    payload = tpl % (x, y)
                    try:
                        r = requests.get(url, params={pname: payload}, timeout=8,
                                         verify=False, allow_redirects=False)
                    except Exception:                            # noqa: BLE001
                        results = []
                        break
                    tested += 1
                    body = (r.text or "")[:20000]
                    if payload in body:
                        echoed = True                            # 仅回显未求值
                        break
                    results.append(str(x * y) in body)
                # 两组乘积均出现且未被原样回显时判命中
                if len(results) == 2 and all(results) and not echoed:
                    hits.append({
                        "param": pname, "engine": engine,
                        "payloads": [tpl % (x, y) for x, y in _PROBES],
                        "expected": [str(x * y) for x, y in _PROBES],
                    })
                    break

        weak = [{"item": "ssti",
                 "issue": "参数 %s 存在模板注入（%s；两组乘积 %s 都被求值）"
                          % (h["param"], h["engine"], "/".join(h["expected"]))}
                for h in hits]
        return _base(url, {
            "params_tested": len(params),
            "requests_made": tested,
            "vulnerable": hits,
            "probe": "同语法两组乘积 %s（一个静态页面不会同时巧合含这两个数）"
                     % " / ".join("%d*%d=%d" % (x, y, x * y) for x, y in _PROBES),
            "weak": weak,
            "verdict": "bad" if hits else "ok",
            "risk": "critical" if hits else "low",
            "conclusion": ("**存在服务端模板注入**：参数 %s，引擎疑似 %s —— "
                           "这类漏洞通常可直接通向 RCE"
                           % (hits[0]["param"], hits[0]["engine"]))
                          if hits else
                          "在 %d 个参数 / %d 个语法上没发现模板求值"
                          % (len(params), len(_SSTI_SYNTAXES)),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 9. check_error_handling：只读畸形参数触发错误页检查
_TRACE_PATTERNS = (
    ("python",   r"Traceback \(most recent call last\)|File \"[^\"]+\", line \d+"),
    ("java",     r"java\.lang\.[A-Za-z.]+Exception|\bat (?:com|org|java)\.[\w.]+\("),
    ("php",      r"(?:Fatal error|Parse error|Warning):[^<]{0,200}on line \d+"),
    ("dotnet",   r"System\.[A-Za-z.]+Exception|Stack Trace:|\[NullReferenceException\]"),
    ("ruby",     r"(?:NoMethodError|NameError)[^<]{0,120}\.rb:\d+"),
    ("node",     r"at Object\.<anonymous>|node:internal/|\bat [\w./]+\.js:\d+:\d+"),
    ("sql",      r"SQL syntax|mysql_(?:fetch|query|num_rows)|ORA-\d{5}|"
                 r"PostgreSQL.*ERROR|SQLite3?::|unclosed quotation mark"),
    ("debug",    r"Werkzeug Debugger|Django.*DEBUG = True|"
                 r"stack trace:|<title>Error 500</title>"),
    ("path",     r"/var/www/[\w./-]+|C:\\[\w.\\-]+|/home/[\w-]+/"),
)

# 只读畸形输入
_ERROR_PROBES = (
    ("%00", "空字节"),
    ("'", "单引号"),
    ("\"", "双引号"),
    ("{", "未闭合大括号"),
    ("]]", "未闭合方括号"),
    ("%ff%fe", "非法字节"),
    ("a" * 5000, "超长值"),
    ("-1", "负数"),
    ("0", "零"),
    ("1e999", "溢出数值"),
)


def check_error_handling(args):
    """通过只读畸形参数触发错误页，检测栈回溯与调试信息泄漏。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)

        params = a.get("params") or ["id", "q", "page", "file", "path", "name"]
        if isinstance(params, str):
            params = [params]
        params = [str(p) for p in params][:8]

        leaks, tested = {}, 0
        for pname in params:
            for probe, desc in _ERROR_PROBES:
                try:
                    r = requests.get(url, params={pname: probe}, timeout=8,
                                     verify=False, allow_redirects=False)
                except Exception:                                # noqa: BLE001
                    continue
                tested += 1
                body = (r.text or "")[:30000]
                for kind, pat in _TRACE_PATTERNS:
                    m = re.search(pat, body)
                    if m:
                        key = (kind, pname)
                        if key not in leaks:
                            leaks[key] = {
                                "kind": kind, "param": pname,
                                "probe": desc, "status": r.status_code,
                                "snippet": body[max(0, m.start() - 40):m.end() + 120],
                                "signature": m.group(0)[:80],
                            }
                        break

        weak = [{"item": "error_%s" % v["kind"],
                 "issue": "参数 %s 用「%s」触发了 %s 错误信息泄漏"
                          % (v["param"], v["probe"], v["kind"])}
                for v in leaks.values()]
        kinds = sorted({v["kind"] for v in leaks.values()})

        return _base(url, {
            "params_tested": len(params),
            "requests_made": tested,
            "leaks": list(leaks.values())[:12],
            "leak_kinds": kinds,
            "weak": weak,
            "verdict": "bad" if leaks else "ok",
            "risk": ("high" if {"python", "java", "dotnet", "php", "sql"} & set(kinds)
                     else ("medium" if leaks else "low")),
            "conclusion": ("**错误页泄漏内部信息**：%s —— 栈回溯会暴露框架、版本、"
                           "文件路径甚至 SQL 语句" % "、".join(kinds))
                          if leaks else
                          "在 %d 个参数 × %d 种畸形输入上没触发错误信息泄漏"
                          % (len(params), len(_ERROR_PROBES)),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 10. check_session_token：会话令牌强度与熵评估
def _shannon_bits(token):
    """计算实际香农熵（每字符 bits × 长度）。"""
    import math
    if not token:
        return 0.0
    counts = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(token)
    h = 0.0
    for c in counts.values():
        p = c / n
        h -= p * math.log2(p)
    return h * n


def _charset_of(token):
    import string
    if not token:
        return 0, "空"
    if all(c in string.digits for c in token):
        return 10, "纯数字"
    if all(c in "0123456789abcdefABCDEF" for c in token):
        return 16, "纯 hex"
    if all(c in string.digits + string.ascii_lowercase for c in token):
        return 36, "小写+数字"
    if all(c in string.ascii_letters + string.digits for c in token):
        return 62, "字母+数字"
    return 95, "含符号"


def check_session_token(args):
    """多次取样评估会话令牌的长度、字符集、香农熵与序列性。"""
    try:
        a = args if isinstance(args, dict) else {}
        url, err = _norm_url(a.get("url"))
        if err:
            return err
        g = _guard(url)
        if g:
            return _base(url, g)
        want = str(a.get("cookie_name") or "").strip()
        samples = a.get("samples") or 6
        try:
            samples = max(2, min(int(samples), 10))
        except (TypeError, ValueError):
            samples = 6

        collected = {}          # name -> [value, ...]
        for _ in range(samples):
            try:
                r = requests.get(url, timeout=8, verify=False,
                                 allow_redirects=False)
            except Exception:                                    # noqa: BLE001
                continue
            for c in r.cookies:
                if want and c.name != want:
                    continue
                collected.setdefault(c.name, []).append(c.value)

        if not collected:
            return _base(url, {
                "samples": samples,
                "found": False,
                "weak": [],
                "verdict": "not_found",
                "risk": "low",
                "conclusion": "取样 %d 次没拿到 Set-Cookie"
                              "（可能需要登录接口才有会话）" % samples,
            })

        findings, tokens_report = [], {}
        for name, vals in collected.items():
            vals = [v for v in vals if v]
            if not vals:
                continue
            lengths = [len(v) for v in vals]
            cs, cs_label = _charset_of(vals[0])
            bits = min(_shannon_bits(v) for v in vals)
            uniq = min(len(set(v)) for v in vals)
            same = len(set(vals)) == 1          # 多次取样相同表示未轮换
            seq = False
            try:
                nums = [int(v) for v in vals]
                seq = all(b - a == 1 for a, b in zip(nums, nums[1:]))
            except (ValueError, TypeError):
                seq = False

            issues = []
            if min(lengths) < 16:
                issues.append("太短（%d 字符，<16 可枚举）" % min(lengths))
            if cs <= 10:
                issues.append("%s（字符集只有 %d 个符号）" % (cs_label, cs))
            if bits < 64:
                issues.append("熵不足（实测 %.1f bits，<64）" % bits)
            if uniq < 8:
                issues.append("字符种类太少（只有 %d 种）" % uniq)
            if seq:
                issues.append("**递增序列** —— 直接可预测")
            if same and len(vals) >= 3:
                issues.append("多次取样不发新令牌（会话固定风险）")

            tokens_report[name] = {
                "samples": len(vals), "length": lengths,
                "charset": cs, "charset_label": cs_label,
                "entropy_bits": round(bits, 1),
                "unique_chars": uniq, "sequential": seq,
                "unchanged_across_samples": same,
                "issues": issues,
            }
            for msg in issues:
                findings.append({"item": "weak_session_token",
                                 "issue": "Cookie %s：%s" % (name, msg)})

        worst_bits = min((t["entropy_bits"] for t in tokens_report.values()),
                         default=0)
        return _base(url, {
            "samples": samples,
            "found": True,
            "tokens": tokens_report,
            "weak": findings,
            "verdict": "bad" if findings else "ok",
            "risk": ("high" if worst_bits < 32 else
                     ("medium" if findings else "low")),
            "conclusion": ("**会话令牌可预测**：" +
                           "；".join(w["issue"] for w in findings[:3]))
                          if findings else
                          "会话令牌强度尚可（最低熵 %.1f bits，字符集 %d）"
                          % (worst_bits, len(set("".join(
                              str(t.get("charset", "")) for t in tokens_report.values())))),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 11. check_unauth_access：带会话与无会话对照只读 GET
_SENSITIVE_PATH = re.compile(
    r"(^|/)(admin|administrator|manage|management|internal|private|"
    r"account|accounts|user|users|profile|settings|config|debug|"
    r"console|dashboard|billing|invoice|export|backup)(/|$|\?|\.)", re.I)


def check_unauth_access(args):
    """对照带会话与无会话只读 GET，检测未授权访问。"""
    try:
        a = args if isinstance(args, dict) else {}
        eps = a.get("endpoints") or a.get("paths")
        if isinstance(eps, str):
            eps = [eps]
        if not isinstance(eps, list) or not eps:
            return {"error": "endpoints 必填（路径列表，通常从作业台账里取已测端点）"}

        # 从绝对 URL 或 url 参数推断 base
        base = a.get("url")
        first_abs = next((e for e in eps
                          if isinstance(e, str)
                          and e.lower().startswith(("http://", "https://"))), None)
        if first_abs:
            u = urllib.parse.urlparse(first_abs)
            base = "%s://%s" % (u.scheme, u.netloc)
        if not base:
            return {"error": "需要 url（站点根）或 endpoints 里带绝对 URL"}
        base, err = _norm_url(base)
        if err:
            return err
        g = _guard(base)
        if g:
            return _base(base, g)
        origin = "%s://%s" % (urllib.parse.urlparse(base).scheme,
                              urllib.parse.urlparse(base).netloc)

        # 前置条件：须处于登录态
        try:
            import tools as _t
            sess = _t._session_for(origin)
            jar = getattr(sess, "cookies", None)
            n_cookies = len(list(jar)) if jar is not None else 0
        except Exception:                                        # noqa: BLE001
            sess, n_cookies = None, 0
        if n_cookies == 0:
            return _base(base, {
                "checked": 0,
                "logged_in": False,
                "weak": [],
                "verdict": "not_applicable",
                "risk": "low",
                "conclusion": "当前会话里没有 cookie —— 还没登录，"
                              "**无法判断未授权访问**（先登录再查）",
            })

        results, leaks = [], []
        for ep in eps[:60]:
            ep = str(ep).strip()
            if not ep:
                continue
            full = ep if ep.lower().startswith(("http://", "https://")) \
                else origin + "/" + ep.lstrip("/")
            if _guard(full):
                continue
            try:
                ra = sess.get(full, timeout=8, verify=False, allow_redirects=False)
            except Exception:                                    # noqa: BLE001
                continue
            try:
                rn = requests.get(full, timeout=8, verify=False,
                                  allow_redirects=False)
            except Exception:                                    # noqa: BLE001
                continue
            la = len(ra.content or b"")
            ln = len(rn.content or b"")
            same_size = (la > 0 and abs(la - ln) <= max(64, la * 0.2))
            item = {"path": urllib.parse.urlparse(full).path or "/",
                    "auth_status": ra.status_code, "anon_status": rn.status_code,
                    "auth_len": la, "anon_len": ln,
                    "similar": same_size}
            results.append(item)
            if rn.status_code == 200 and same_size:
                item["sensitive"] = bool(_SENSITIVE_PATH.search(item["path"]))
                leaks.append(item)

        weak = [{"item": "unauth_access",
                 "issue": "%s 摘掉 Cookie 仍返回 200 且内容相近（%d→%d 字节）%s"
                          % (x["path"], x["auth_len"], x["anon_len"],
                             "，**路径看起来是受保护的**" if x.get("sensitive") else "")}
                for x in leaks]
        sens = [x for x in leaks if x.get("sensitive")]
        return _base(base, {
            "checked": len(results),
            "logged_in": True,
            "cookies_in_session": n_cookies,
            "leaks": leaks[:30],
            "results": results[:60],
            "weak": weak,
            "verdict": "bad" if sens else ("weak" if leaks else "ok"),
            "risk": "high" if sens else ("medium" if leaks else "low"),
            "conclusion": ("**未授权访问**：%d 个端点摘掉 Cookie 仍可访问，"
                           "其中 %d 个路径看起来是受保护的 —— 这是 OWASP A01"
                           % (len(leaks), len(sens)))
                          if leaks else
                          "检查了 %d 个端点，摘掉 Cookie 后都被挡回（会话有效）"
                          % len(results),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


# 12. check_jwt：离线 JWT 安全分析
_WEAK_JWT_SECRETS = (
    "secret", "Secret", "SECRET", "secretkey", "secret_key", "jwt", "jwtsecret",
    "jwt_secret", "changeme", "change_me", "password", "passwd", "123456",
    "admin", "key", "mykey", "test", "testkey", "dev", "development",
    "supersecret", "super_secret", "your-256-bit-secret", "your_jwt_secret",
    "HS256", "hmac", "token", "tokenkey", "app", "appsecret", "app_secret",
    "example", "demo", "default",
)

_SENSITIVE_CLAIMS = re.compile(
    r"^(role|roles|is_?admin|admin|scope|scopes|permissions?|group|groups|uid|user_?id)$",
    re.I)


def _b64url_dec(seg):
    """base64url 解码（自动补 padding），失败返回 None。"""
    try:
        import base64
        s = seg + "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode(s.encode("ascii"))
    except Exception:                                            # noqa: BLE001
        return None


def check_jwt(args):
    """离线分析 JWT：alg、弱密钥、过期时间与敏感声明。"""
    try:
        a = args if isinstance(args, dict) else {}
        raw = (a.get("token") or "").strip()
        if not raw and a.get("header_value"):
            hv = str(a["header_value"])
            m = re.search(r"Bearer\s+([A-Za-z0-9._\-]+)", hv, re.I)
            raw = m.group(1) if m else hv.strip()
        if not raw and a.get("url"):
            url, err = _norm_url(a["url"])
            if err:
                return err
            g = _guard(url)
            if g:
                return _base(url, g)
            try:
                r = requests.get(url, timeout=10, verify=False)
            except Exception as e:                               # noqa: BLE001
                return {"error": "%s: %s" % (type(e).__name__, str(e)[:100])}
            blob = " ".join(str(v) for v in r.headers.values()) + (r.text or "")
            m = re.search(r"eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*",
                          blob)
            if not m:
                return {"error": "在响应里没找到 JWT",
                        "conclusion": "no_token"}
            raw = m.group(0)
        if not raw:
            return {"error": "token / header_value / url 至少给一个"}

        parts = raw.split(".")
        if len(parts) == 5:
            return {"error": "这是 JWE（5 段，加密令牌），本工具只分析 JWS（3 段）"}
        if len(parts) != 3:
            return {"error": "不是 JWT（应为 3 段，实得 %d 段）" % len(parts)}

        hb = _b64url_dec(parts[0])
        pb = _b64url_dec(parts[1])
        if hb is None or pb is None:
            return {"error": "base64url 解码失败 —— 可能不是合法 JWT"}
        try:
            header = json.loads(hb)
            payload = json.loads(pb)
        except Exception as e:                                   # noqa: BLE001
            return {"error": "JSON 解析失败: %s" % type(e).__name__}

        alg = str(header.get("alg") or "")
        issues = []

        if alg.lower() == "none":
            issues.append({"item": "alg_none", "severity": "critical",
                           "issue": "alg=none：服务端若照单全收，等于无鉴权伪造任意身份"})
        if header.get("jku") or header.get("x5u"):
            issues.append({"item": "jku_injection", "severity": "high",
                           "issue": "header 里有 jku/x5u（可指向攻击者密钥）: %s"
                                    % (header.get("jku") or header.get("x5u"))[:80]})

        weak_secret = None
        secret_source = None
        if alg.upper().startswith("HS"):
            import hashlib
            import hmac as _hmac
            signed = ("%s.%s" % (parts[0], parts[1])).encode("ascii")
            sig = _b64url_dec(parts[2])
            algo = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
                    "HS512": hashlib.sha512}.get(alg.upper())
            extra_raw = a.get("extra_secrets")
            extra_list = []
            if isinstance(extra_raw, str) and extra_raw.strip():
                extra_list.append(extra_raw.strip())
            elif isinstance(extra_raw, (list, tuple, set)):
                for s in extra_raw:
                    if isinstance(s, str) and s.strip() and len(extra_list) < 64:
                        extra_list.append(s.strip())
            if algo and sig is not None:
                for src_tag, pool in (("derived_artifact", extra_list), ("weak_wordlist", _WEAK_JWT_SECRETS)):
                    for cand in pool:
                        try:
                            mac = _hmac.new(cand.encode("utf-8"), signed, algo).digest()
                        except Exception:                        # noqa: BLE001
                            continue
                        if _hmac.compare_digest(mac, sig):
                            weak_secret = cand
                            secret_source = src_tag
                            break
                    if weak_secret is not None:
                        break
            if weak_secret is not None:
                if secret_source == "derived_artifact":
                    issues.append({"item": "leaked_hs_secret", "severity": "critical",
                                   "issue": "HS 签名与已泄露配置密钥匹配 —— 存在签名密钥暴露风险"})
                    weak_secret = "<derived:%s>" % hashlib.sha256(weak_secret.encode("utf-8")).hexdigest()[:8]
                else:
                    issues.append({"item": "weak_hs_secret", "severity": "critical",
                                   "issue": "HS 密钥命中弱口令词表（%r）—— 存在弱签名密钥风险"
                                            % weak_secret})

        import time as _t
        now = int(_t.time())
        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            if exp < now:
                issues.append({"item": "expired", "severity": "info",
                               "issue": "已过期（exp=%d）" % int(exp)})
            elif exp - now > 86400 * 30:
                issues.append({"item": "long_lived", "severity": "low",
                               "issue": "有效期 > 30 天（%d 天）"
                                        % int((exp - now) / 86400)})
        else:
            issues.append({"item": "no_exp", "severity": "medium",
                           "issue": "payload 里没有 exp —— 令牌永不过期"})

        sens = {k: v for k, v in payload.items() if _SENSITIVE_CLAIMS.match(str(k))}
        if sens:
            issues.append({"item": "sensitive_claims", "severity": "info",
                           "issue": "payload 里的身份/权限声明: %s"
                                    % json.dumps(sens, ensure_ascii=False)[:140]})

        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        worst = min(issues, key=lambda x: sev_rank.get(x["severity"], 9)) \
            if issues else None

        return {
            "header": header,
            "payload": payload,
            "alg": alg,
            "signature_len": len(parts[2]),
            "issues": issues,
            "weak_secret": weak_secret,
            "secret_source": secret_source,
            "matched_derived_secret": secret_source == "derived_artifact",
            "weak": [{"item": i["item"], "issue": i["issue"]}
                     for i in issues if i["severity"] in ("critical", "high")],
            "verdict": "bad" if any(i["severity"] in ("critical", "high")
                                    for i in issues)
                       else ("weak" if issues else "ok"),
            "risk": (worst or {}).get("severity", "low"),
            "conclusion": (issues[0]["issue"] if sev_rank.get(
                (worst or {}).get("severity"), 9) <= 2 else
                "未见高危问题" + ("；有 %d 条提示" % len(issues) if issues else "")),
        }
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


TLS_SPEC = {"type": "function", "function": {
    "name": "check_tls",
    "description": "TLS/SSL 配置审计：逐版本探测协议（1.0/1.1/1.2/1.3 是否被接受）、"
                   "读证书、查 HSTS。**发现弱加密 / 证书问题的唯一入口**。"
                   "注意：需要目标真的在跑 HTTPS，对 HTTP 站点会返回 unknown。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "完整 URL，如 https://example.com/"}
    }, "required": ["url"]}
}}

LOGIN_SPEC = {"type": "function", "function": {
    "name": "run_login_probe",
    "description": "**有界**登录探测：对给定口令表逐个尝试（硬上限 20 次、1 次/秒、"
                   "检测到锁定/限速立刻停）。找到即停。"
                   "只在明确授权且需要验证弱口令时用；不要拿它扫别人的站。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "登录接口（POST）"},
        "username": {"type": "string"},
        "passwords": {"type": "array", "items": {"type": "string"},
                      "description": "口令表，最多 20 个"},
        "username_field": {"type": "string", "description": "默认 username"},
        "password_field": {"type": "string", "description": "默认 password"},
        "content_type": {"type": "string", "enum": ["form", "json"],
                         "description": "默认 form"}
    }, "required": ["url", "username", "passwords"]}
}}

TOKENS_SPEC = {"type": "function", "function": {
    "name": "extract_tokens",
    "description": "抓一个页面，提取**表单结构 / CSRF token / 隐藏字段**。"
                   "「登录 → 拿 CSRF → 改状态 → 验证」这条链需要它。只读。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string"}
    }, "required": ["url"]}
}}

GRAPHQL_SPEC = {"type": "function", "function": {
    "name": "check_graphql",
    "description": "探测 GraphQL 端点：introspection 是否开放（泄露 schema）、"
                   "GET 是否也可查询（可能绕过只对 POST 生效的限制）。只发查询不发 mutation。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "完整 URL 或站点根；不给路径会自动探常见端点"}
    }, "required": []}
}}

JWT_SPEC = {"type": "function", "function": {
    "name": "check_jwt",
    "description": "JWT 安全分析：**alg:none** / HS 弱密钥（内置几十个常见值，本地计算）/"
                   "过期与超长有效期 / 敏感声明 / jku 注入。"
                   "拿到任何 JWT 都应该先过一遍 —— alg:none 或弱密钥等于可伪造任意身份。"
                   "注意：compute 的 jwt_decode 只解析，不判断安全性。",
    "parameters": {"type": "object", "properties": {
        "token": {"type": "string", "description": "直接给 JWT 字符串"},
        "header_value": {"type": "string", "description": "或给原始头，如 Authorization: Bearer xxx"},
        "url": {"type": "string", "description": "或给 URL，从响应里自动找 JWT"}
    }, "required": []}
}}

REDIR_SPEC = {"type": "function", "function": {
    "name": "check_open_redirect",
    "description": "开放重定向探测：往常见跳转参数塞外部域名（RFC 2606 的 .invalid，保证不解析），"
                   "看是否 302 过去。只读、不会真的把人带走。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string"},
        "params": {"type": "array", "items": {"type": "string"},
                   "description": "可选，自定义要试的参数名"}
    }, "required": ["url"]}
}}

HOSTHDR_SPEC = {"type": "function", "function": {
    "name": "check_host_header",
    "description": "Host 头注入：伪造 Host 看是否被信任/回显（可导致**密码重置投毒**、"
                   "缓存投毒、绕过基于 Host 的访问控制）。只读。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string"}
    }, "required": ["url"]}
}}

METHODS_SPEC = {"type": "function", "function": {
    "name": "check_methods",
    "description": "读 OPTIONS 的 Allow 列表 + 检测 TRACE 回显（XST）。"
                   "**故意不探 PUT/DELETE/PATCH** —— 那些有破坏性，探测等于真改数据。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string"}
    }, "required": ["url"]}
}}

SSTI_SPEC = {"type": "function", "function": {
    "name": "check_ssti",
    "description": "服务端模板注入（SSTI）探测：往参数塞**算术表达式**（137*191=26167），"
                   "看服务端有没有求值。**这类漏洞通常直接通向 RCE**。"
                   "只读：payload 是纯算术，不调方法、不读文件、不执行命令。"
                   "用乘积而非小常数 + 第二种语法交叉确认，降低误报。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string"},
        "param": {"type": "string", "description": "可选，指定要试的参数名"},
        "params": {"type": "array", "items": {"type": "string"},
                   "description": "可选，自定义参数名列表"}
    }, "required": ["url"]}
}}

ERRH_SPEC = {"type": "function", "function": {
    "name": "check_error_handling",
    "description": "错误处理探测（WSTG 4.8）：用畸形输入触发错误页，"
                   "查有没有**栈回溯 / SQL 报错 / 文件路径**泄漏。"
                   "这类信息等于免费给攻击者一张地图（框架、版本、目录结构）。"
                   "只读：只发畸形 GET 参数，不写不删不注入。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string"},
        "params": {"type": "array", "items": {"type": "string"},
                   "description": "可选，自定义要试的参数名"}
    }, "required": ["url"]}
}}

SESSTOK_SPEC = {"type": "function", "function": {
    "name": "check_session_token",
    "description": "会话令牌可预测性（WSTG 4.6 深度）：取样若干次 Set-Cookie，"
                   "分析长度 / 字符集 / 香农熵 / 序列性 / 是否轮换。"
                   "**可预测的会话 ID 等于账号接管** —— 拿到一个合法会话就能推出别人的。"
                   "只读：只发 GET 收集 Set-Cookie，不登录不改状态。",
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string"},
        "cookie_name": {"type": "string", "description": "可选，只分析这个 Cookie"},
        "samples": {"type": "integer", "description": "取样次数，默认 6，上限 10"}
    }, "required": ["url"]}
}}

UNAUTH_SPEC = {"type": "function", "function": {
    "name": "check_unauth_access",
    "description": "未授权访问（OWASP A01 / WSTG 4.5）：带会话 vs **摘掉 Cookie** "
                   "各请求一次，看受保护端点是否仍可访问。"
                   "前置条件：必须先登录（会话里有 cookie），否则判断无意义。"
                   "只读 GET。这是 A01 里唯一不需要两个账号就能验的部分。",
    "parameters": {"type": "object", "properties": {
        "endpoints": {"type": "array", "items": {"type": "string"},
                      "description": "路径列表（通常从作业台账的已测端点里取）"},
        "url": {"type": "string", "description": "站点根，endpoints 是相对路径时需要"}
    }, "required": ["endpoints"]}
}}

SPECS = [TLS_SPEC, LOGIN_SPEC, TOKENS_SPEC, GRAPHQL_SPEC, JWT_SPEC,
         REDIR_SPEC, HOSTHDR_SPEC, METHODS_SPEC, SSTI_SPEC, ERRH_SPEC,
         SESSTOK_SPEC, UNAUTH_SPEC]
HANDLERS = {
    "check_tls": check_tls,
    "run_login_probe": run_login_probe,
    "extract_tokens": extract_tokens,
    "check_graphql": check_graphql,
    "check_jwt": check_jwt,
    "check_open_redirect": check_open_redirect,
    "check_host_header": check_host_header,
    "check_methods": check_methods,
    "check_ssti": check_ssti,
    "check_error_handling": check_error_handling,
    "check_session_token": check_session_token,
    "check_unauth_access": check_unauth_access,
}
