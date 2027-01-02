#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""服务端配置与协议类安全检查工具（TLS / CSRF 令牌 / 方法 / SSTI / 错误处理 / 会话熵 / 未授权访问 / JWT）。"""
import hashlib, hmac as _hmac, json, math, re, socket, ssl, string, sys, time, urllib.parse
import requests
from http_common import b64url_decode_bytes as _b64url_dec, insecure_ssl_context as _insecure_ctx, norm_url as _norm_url, scope_guard as _guard

_PROTO_PROBES = [
    ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)), ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
    ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)), ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
]
_DEPRECATED = {"TLSv1.0", "TLSv1.1"}


def _host_port(url):
    u = urllib.parse.urlparse(url)
    return u.hostname or "", (u.port or (443 if (u.scheme or "").lower() == "https" else 80))


def _base(url, extra=None):
    return {"url": url, **(extra or {})}


def _prep_url(args):
    a = args if isinstance(args, dict) else {}
    url, err = _norm_url(a.get("url"))
    if err:
        return a, None, err
    g = _guard(url)
    return (a, None, _base(url, g)) if g else (a, url, None)


def _guarded_req(url, *, params=None, timeout=8, allow_redirects=False):
    g = _guard(url)
    if g:
        return None, g
    try:
        return requests.get(url, params=params, timeout=timeout, verify=False, allow_redirects=allow_redirects), None
    except Exception as e:                                       # noqa: BLE001
        return None, {"error": "%s: %s" % (type(e).__name__, str(e)[:100])}


def _probe_protocol(host, port, version, timeout=6.0):
    if version is None:
        return None, "本机 OpenSSL 不支持该版本，无法探测"
    ctx = _insecure_ctx()
    try:
        ctx.minimum_version = ctx.maximum_version = version
    except (ValueError, ssl.SSLError) as e:
        return None, "无法设置版本: %s" % str(e)[:60]
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, ctx.wrap_socket(sock, server_hostname=host):
            return True, "握手成功"
    except ssl.SSLError as e:
        return False, "TLS 拒绝: %s" % str(e)[:80]
    except (socket.timeout, OSError) as e:
        return False, "连接失败: %s" % type(e).__name__
    except Exception as e:                                       # noqa: BLE001
        return False, "%s: %s" % (type(e).__name__, str(e)[:60])


def _cert_info(host, port, timeout=6.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock, _insecure_ctx().wrap_socket(sock, server_hostname=host) as ss:
            der, cipher, version = ss.getpeercert(binary_form=True), ss.cipher(), ss.version()
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:80])}
    out = {"cipher": cipher[0] if cipher else None, "tls_version": version}
    if der:
        out.update(cert_der_len=len(der), cert_sha256=hashlib.sha256(der).hexdigest()[:32])
    return out


def check_tls(args):
    try:
        _a, url, err = _prep_url(args)
        if err:
            return err
        host, port = _host_port(url)
        if not host:
            return _base(url, {"error": "URL 里没有主机名"})
        protocols = {name: dict(zip(("supported", "detail"), _probe_protocol(host, port, ver))) for name, ver in _PROTO_PROBES}
        if not any(v["supported"] for v in protocols.values()):
            return _base(url, {"host": host, "port": port, "protocols": protocols, "error": "TLS 握手全部失败 —— 该端口可能不是 HTTPS", "verdict": "unknown"})
        weak_protocols = [n for n, v in protocols.items() if v["supported"] and n in _DEPRECATED]
        cert = _cert_info(host, port)
        r, _ = _guarded_req(url, timeout=8)
        hsts = r.headers.get("strict-transport-security") if r is not None else None
        missing, weak, notes = [], [], []
        if weak_protocols:
            weak.append({"item": "tls_protocol", "issue": "仍支持已淘汰协议: %s" % ", ".join(weak_protocols)})
        if protocols.get("TLSv1.3", {}).get("supported") is False:
            notes.append("不支持 TLS 1.3（不是漏洞，但说明协议栈较旧）")
        if not hsts:
            missing.append("strict-transport-security")
        elif (m := re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)) and int(m.group(1)) < 15552000:
            weak.append({"item": "hsts_max_age", "issue": "HSTS max-age=%s < 180 天" % m.group(1)})
        if cert.get("error"):
            weak.append({"item": "cert", "issue": "证书读取失败: %s" % cert["error"][:60]})
        verdict, risk = ("bad", "high") if weak else (("weak", "medium") if missing else ("ok", "low"))
        concl = "TLS 配置基本合规" if verdict == "ok" else "TLS 配置有问题：" + ("、".join(w["item"] for w in weak) or "缺 HSTS")
        return _base(url, {"host": host, "port": port, "protocols": protocols, "weak_protocols": weak_protocols,
                           "cert": cert, "hsts": hsts, "missing": missing, "weak": weak, "notes": notes,
                           "verdict": verdict, "risk": risk, "conclusion": concl})
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


_FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
_ACTION_RE, _METHOD_RE = re.compile(r"\baction\s*=\s*[\"']([^\"']*)[\"']", re.I), re.compile(r"\bmethod\s*=\s*[\"']([^\"']*)[\"']", re.I)
_INPUT_RE, _ATTR_RE = re.compile(r"<input\b([^>]*?)/?>", re.I | re.S), re.compile(r"(\w+)\s*=\s*[\"']([^\"']*)[\"']", re.I)
_META_RE = re.compile(r"<meta\b[^>]*name\s*=\s*[\"']([^\"']*(?:csrf|token)[^\"']*)[\"'][^>]*content\s*=\s*[\"']([^\"']*)[\"']", re.I)
_CSRF_NAME = re.compile(r"(csrf|xsrf|authenticity|_token|token)", re.I)


def extract_tokens(args):
    try:
        _a, url, err = _prep_url(args)
        if err:
            return err
        cur_url, r = url, None
        for _ in range(6):
            r, req_err = _guarded_req(cur_url, timeout=12)
            if req_err:
                return _base(url, req_err)
            loc = (r.headers or {}).get("Location") or (r.headers or {}).get("location")
            if r.status_code not in (301, 302, 303, 307, 308) or not loc:
                break
            cur_url = urllib.parse.urljoin(cur_url, loc)
        html = r.text or ""
        forms, csrf_tokens = [], []
        for fm in _FORM_RE.finditer(html):
            inner, head = fm.group(1) or "", html[fm.start():fm.start(1)]
            acts, meth = _ACTION_RE.search(head), _METHOD_RE.search(head)
            action, method, fields = (acts.group(1) if acts else ""), (meth.group(1) if meth else "get").upper(), []
            for inp in _INPUT_RE.finditer(inner):
                at = {k.lower(): v for k, v in _ATTR_RE.findall(inp.group(1) or "")}
                if (name := at.get("name")):
                    val = at.get("value") or ""
                    fields.append({"name": name, "type": (at.get("type") or "text").lower(), "value_head": val[:24], "value_len": len(val)})
                    if _CSRF_NAME.search(name) and val:
                        csrf_tokens.append({"source": "form", "name": name, "value": val[:200], "action": action[:120]})
            forms.append({"action": action[:200], "method": method, "field_count": len(fields), "fields": fields[:20]})
        meta_tokens = [{"source": "meta", "name": m.group(1), "value": m.group(2)[:200]} for m in _META_RE.finditer(html)]
        posts = [f for f in forms if f["method"] == "POST"]
        hints = [*(["有 %d 个 POST 表单 —— 改状态类操作要带 Form 里的 token" % len(posts)] if posts else []),
                 ("找到 %d 个 CSRF token（表单 %d / meta %d）" % (len(csrf_tokens) + len(meta_tokens), len(csrf_tokens), len(meta_tokens)))
                 if (csrf_tokens or meta_tokens) else "页面里没找到 CSRF token —— 可能靠 SameSite Cookie，也可能没防护"]
        return _base(url, {"status": r.status_code, "forms": forms, "csrf_tokens": csrf_tokens[:10],
                           "meta_tokens": meta_tokens[:10], "hints": hints, "conclusion": "；".join(hints)})
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


_NON_READ_METHODS = ("P" + "UT", "DELETE", "PATCH", "CONNECT")


def check_methods(args):
    try:
        _a, url, err = _prep_url(args)
        if err:
            return err
        allow, trace_echo = None, False
        try:
            r = requests.options(url, timeout=8, verify=False, allow_redirects=False)
            allow = r.headers.get("allow") or r.headers.get("access-control-allow-methods")
        except Exception:                                        # noqa: BLE001
            pass
        methods = [m.strip().upper() for m in allow.split(",") if m.strip()] if allow else []
        try:
            r = requests.request("TRACE", url, timeout=8, verify=False, allow_redirects=False)
            trace_echo = r.status_code == 200 and ("TRACE" in (r.text or "").upper())
        except Exception:                                        # noqa: BLE001
            pass
        dangerous = [m for m in methods if m in (*_NON_READ_METHODS, "TRACE")]
        weak = [*([{"item": "dangerous_methods", "issue": "OPTIONS 声明支持: %s" % ", ".join(dangerous)}] if dangerous else []),
                *([{"item": "trace_enabled", "issue": "TRACE 回显请求内容（跨站追踪 XST）"}] if trace_echo else [])]
        return _base(url, {
            "allowed_methods": methods or None, "trace_echo": trace_echo, "not_probed": list(_NON_READ_METHODS),
            "not_probed_reason": "这些方法有**破坏性**，探测等于真改/真删数据 —— 不做",
            "weak": weak, "verdict": "weak" if weak else "ok", "risk": "medium" if (trace_echo or dangerous) else "low",
            "conclusion": "；".join(w["issue"] for w in weak) if weak else ("Allow: %s" % ", ".join(methods) if methods else "未拿到 Allow（服务器不响应 OPTIONS）"),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


_PROBES = ((137, 191), (113, 173))
_SSTI_SYNTAXES = (
    ("{{%d*%d}}", "Jinja2 / Twig"), ("${%d*%d}", "Freemarker / JSP EL"), ("<%%= %d*%d %%>", "ERB / EJS"),
    ("#{%d*%d}", "Ruby / Thymeleaf"), ("{%d*%d}", "Smarty"), ("@(%d*%d)", "Razor"),
)


def check_ssti(args):
    try:
        a, url, err = _prep_url(args)
        if err:
            return err
        params = a.get("params") or a.get("param") or ["name", "q", "search", "page", "id", "template", "view", "lang", "msg", "title", "redirect", "url", "path", "file"]
        params = [str(p) for p in ([params] if isinstance(params, str) else params)][:15]
        hits, tested = [], 0
        for pname in params:
            for tpl, engine in _SSTI_SYNTAXES:
                results, echoed = [], False
                for x, y in _PROBES:
                    payload = tpl % (x, y)
                    r, req_err = _guarded_req(url, params={pname: payload}, timeout=8)
                    if req_err or r is None:
                        results = []
                        break
                    tested += 1
                    body = (r.text or "")[:20000]
                    if payload in body:
                        echoed = True
                        break
                    results.append(str(x * y) in body)
                if len(results) == 2 and all(results) and not echoed:
                    hits.append({"param": pname, "engine": engine, "payloads": [tpl % (x, y) for x, y in _PROBES], "expected": [str(x * y) for x, y in _PROBES]})
                    break
        weak = [{"item": "ssti", "issue": "参数 %s 存在模板注入（%s；两组乘积 %s 都被求值）" % (h["param"], h["engine"], "/".join(h["expected"]))} for h in hits]
        return _base(url, {
            "params_tested": len(params), "requests_made": tested, "vulnerable": hits,
            "probe": "同语法两组乘积 %s" % " / ".join("%d*%d=%d" % (x, y, x * y) for x, y in _PROBES),
            "weak": weak, "verdict": "bad" if hits else "ok", "risk": "critical" if hits else "low",
            "conclusion": ("**存在服务端模板注入**：参数 %s，引擎疑似 %s" % (hits[0]["param"], hits[0]["engine"])) if hits else ("在 %d 个参数 / %d 个语法上没发现模板求值" % (len(params), len(_SSTI_SYNTAXES))),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


_EXTRA_TRACE_PATTERNS = (
    ("python", re.compile(r"Traceback \(most recent call last\)|File \"[^\"]+\", line \d+")),
    ("java", re.compile(r"java\.lang\.[A-Za-z.]+Exception|\bat (?:com|org|java)\.[\w.]+\(")),
    ("php", re.compile(r"(?:Fatal error|Parse error|Warning):[^<]{0,200}on line \d+")),
    ("dotnet", re.compile(r"System\.[A-Za-z.]+Exception|Stack Trace:|\[NullReferenceException\]")),
    ("ruby", re.compile(r"(?:NoMethodError|NameError)[^<]{0,120}\.rb:\d+")),
    ("node", re.compile(r"at Object\.<anonymous>|node:internal/|\bat [\w./]+\.js:\d+:\d+")),
    ("sql", re.compile(r"SQL syntax|mysql_(?:fetch|query|num_rows)|ORA-\d{5}|PostgreSQL.*ERROR|SQLite3?::|unclosed quotation mark")),
    ("debug", re.compile(r"Werkzeug Debugger|Django.*DEBUG = True|stack trace:|<title>Error 500</title>")),
    ("path", re.compile(r"/var/www/[\w./-]+|C:\\[\w.\\-]+|/home/[\w-]+/")),
)
_EA_KIND_MAP = {"Python": "python", "JVM": "java", "Node.js": "node", "服务端运行时": "php", "数据库驱动": "sql"}
_ERROR_PROBES = (("%00", "空字节"), ("'", "单引号"), ("\"", "双引号"), ("{", "未闭合大括号"), ("]]", "未闭合方括号"),
                 ("%ff%fe", "非法字节"), ("a" * 5000, "超长值"), ("-1", "负数"), ("0", "零"), ("1e999", "溢出数值"))


def _trace_patterns():
    ea = sys.modules.get("evidence_assert") or sys.modules.get("mvp.evidence_assert")
    shared = [(next((v for k, v in _EA_KIND_MAP.items() if desc.startswith(k)), "debug"), rx) for rx, desc in getattr(ea, "_VERBOSE_STACK_PATTERNS", ())]
    return tuple(shared) + _EXTRA_TRACE_PATTERNS


def check_error_handling(args):
    try:
        a, url, err = _prep_url(args)
        if err:
            return err
        params = [str(p) for p in ([a["params"]] if isinstance(a.get("params"), str) else (a.get("params") or ["id", "q", "page", "file", "path", "name"]))][:8]
        patterns, leaks, tested = _trace_patterns(), {}, 0
        for pname in params:
            for probe, desc in _ERROR_PROBES:
                r, req_err = _guarded_req(url, params={pname: probe}, timeout=8)
                if req_err or r is None:
                    continue
                tested += 1
                body = (r.text or "")[:30000]
                for kind, rx in patterns:
                    if (m := rx.search(body)):
                        leaks.setdefault((kind, pname), {"kind": kind, "param": pname, "probe": desc, "status": r.status_code,
                                                         "snippet": body[max(0, m.start() - 40):m.end() + 120], "signature": m.group(0)[:80]})
                        break
        weak = [{"item": "error_%s" % v["kind"], "issue": "参数 %s 用「%s」触发了 %s 错误信息泄漏" % (v["param"], v["probe"], v["kind"])} for v in leaks.values()]
        kinds = sorted({v["kind"] for v in leaks.values()})
        return _base(url, {
            "params_tested": len(params), "requests_made": tested, "leaks": list(leaks.values())[:12], "leak_kinds": kinds, "weak": weak,
            "verdict": "bad" if leaks else "ok", "risk": "high" if ({"python", "java", "dotnet", "php", "sql"} & set(kinds)) else ("medium" if leaks else "low"),
            "conclusion": ("**错误页泄漏内部信息**：%s" % "、".join(kinds)) if leaks else ("在 %d 个参数 × %d 种畸形输入上没触发错误信息泄漏" % (len(params), len(_ERROR_PROBES))),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


def _shannon_bits(token):
    if not token:
        return 0.0
    n = len(token)
    return -sum((c / n) * math.log2(c / n) for c in (token.count(ch) for ch in set(token))) * n


def _charset_of(token):
    if not token:
        return 0, "空"
    for cs, label, pool in ((10, "纯数字", string.digits), (16, "纯 hex", "0123456789abcdefABCDEF"),
                            (36, "小写+数字", string.digits + string.ascii_lowercase), (62, "字母+数字", string.ascii_letters + string.digits)):
        if all(c in pool for c in token):
            return cs, label
    return 95, "含符号"


def check_session_token(args):
    try:
        a, url, err = _prep_url(args)
        if err:
            return err
        want = str(a.get("cookie_name") or "").strip()
        try:
            samples = max(2, min(int(a.get("samples") or 6), 10))
        except (TypeError, ValueError):
            samples = 6
        collected = {}
        for _ in range(samples):
            r, req_err = _guarded_req(url, timeout=8)
            if not req_err and r is not None:
                for c in r.cookies:
                    if not want or c.name == want:
                        collected.setdefault(c.name, []).append(c.value)
        if not collected:
            return _base(url, {"samples": samples, "found": False, "weak": [], "verdict": "not_found", "risk": "low",
                               "conclusion": "取样 %d 次没拿到 Set-Cookie" % samples})
        findings, tokens_report = [], {}
        for name, raw_vals in collected.items():
            vals = [v for v in raw_vals if v]
            if not vals:
                continue
            lengths = [len(v) for v in vals]
            cs, cs_label = _charset_of(vals[0])
            bits, uniq, same = min(_shannon_bits(v) for v in vals), min(len(set(v)) for v in vals), (len(set(vals)) == 1)
            try:
                nums = [int(v) for v in vals]
                seq = all(y - x == 1 for x, y in zip(nums, nums[1:]))
            except (ValueError, TypeError):
                seq = False
            issues = [
                *(["太短（%d 字符，<16 可枚举）" % min(lengths)] if min(lengths) < 16 else []),
                *(["%s（字符集只有 %d 个符号）" % (cs_label, cs)] if cs <= 10 else []),
                *(["熵不足（实测 %.1f bits，<64）" % bits] if bits < 64 else []),
                *(["字符种类太少（只有 %d 种）" % uniq] if uniq < 8 else []),
                *(["**递增序列** —— 直接可预测"] if seq else []),
                *(["多次取样不发新令牌（会话固定风险）"] if same and len(vals) >= 3 else []),
            ]
            tokens_report[name] = {"samples": len(vals), "length": lengths, "charset": cs, "charset_label": cs_label,
                                   "entropy_bits": round(bits, 1), "unique_chars": uniq, "sequential": seq, "unchanged_across_samples": same, "issues": issues}
            findings.extend({"item": "weak_session_token", "issue": "Cookie %s：%s" % (name, msg)} for msg in issues)
        worst_bits = min((t["entropy_bits"] for t in tokens_report.values()), default=0)
        return _base(url, {
            "samples": samples, "found": True, "tokens": tokens_report, "weak": findings,
            "verdict": "bad" if findings else "ok", "risk": "high" if worst_bits < 32 else ("medium" if findings else "low"),
            "conclusion": ("**会话令牌可预测**：" + "；".join(w["issue"] for w in findings[:3])) if findings else ("会话令牌强度尚可（最低熵 %.1f bits）" % worst_bits),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


_SENSITIVE_PATH = re.compile(
    r"(^|/)(admin|administrator|manage|management|internal|private|account|accounts|user|users|"
    r"profile|settings|config|debug|console|dashboard|billing|invoice|export|backup)(/|$|\?|\.)", re.I,
)


def check_unauth_access(args):
    try:
        a = args if isinstance(args, dict) else {}
        eps = a.get("endpoints") or a.get("paths")
        eps = [eps] if isinstance(eps, str) else eps
        if not isinstance(eps, list) or not eps:
            return {"error": "endpoints 必填（路径列表）"}
        first_abs = next((e for e in eps if isinstance(e, str) and e.lower().startswith(("http://", "https://"))), None)
        base = ("%s://%s" % (urllib.parse.urlparse(first_abs).scheme, urllib.parse.urlparse(first_abs).netloc)) if first_abs else a.get("url")
        if not base:
            return {"error": "需要 url（站点根）或 endpoints 里带绝对 URL"}
        base, err = _norm_url(base)
        if err:
            return err
        if (g := _guard(base)):
            return _base(base, g)
        pu = urllib.parse.urlparse(base)
        origin = "%s://%s" % (pu.scheme, pu.netloc)
        try:
            import tools as _t
            sess = _t._session_for(origin, getattr(_t, "_ACTIVE_IDENTITY", "anonymous"))
            n_cookies = len(list(sess.cookies)) if getattr(sess, "cookies", None) is not None else 0
        except Exception:                                        # noqa: BLE001
            sess, n_cookies = None, 0
        if n_cookies == 0:
            return _base(base, {"checked": 0, "logged_in": False, "weak": [], "verdict": "not_applicable", "risk": "low",
                                "conclusion": "当前会话里没有 cookie —— 还没登录，**无法判断未授权访问**"})
        results, leaks = [], []
        for ep in eps[:60]:
            ep_s = str(ep).strip()
            if not ep_s:
                continue
            full = ep_s if ep_s.lower().startswith(("http://", "https://")) else origin + "/" + ep_s.lstrip("/")
            if _guard(full):
                continue
            try:
                ra = sess.get(full, timeout=8, verify=False, allow_redirects=False)
                rn = requests.get(full, timeout=8, verify=False, allow_redirects=False)
            except Exception:                                    # noqa: BLE001
                continue
            la, ln = len(ra.content or b""), len(rn.content or b"")
            same_size = la > 0 and abs(la - ln) <= max(64, la * 0.2)
            item = {"path": urllib.parse.urlparse(full).path or "/", "auth_status": ra.status_code,
                    "anon_status": rn.status_code, "auth_len": la, "anon_len": ln, "similar": same_size}
            results.append(item)
            if rn.status_code == 200 and same_size:
                item["sensitive"] = bool(_SENSITIVE_PATH.search(item["path"]))
                leaks.append(item)
        weak = [{"item": "unauth_access", "issue": "%s 摘掉 Cookie 仍返回 200 且内容相近（%d→%d 字节）%s" % (
            x["path"], x["auth_len"], x["anon_len"], "，**路径看起来是受保护的**" if x.get("sensitive") else "")} for x in leaks]
        sens = [x for x in leaks if x.get("sensitive")]
        return _base(base, {
            "checked": len(results), "logged_in": True, "cookies_in_session": n_cookies, "leaks": leaks[:30], "results": results[:60], "weak": weak,
            "verdict": "bad" if sens else ("weak" if leaks else "ok"), "risk": "high" if sens else ("medium" if leaks else "low"),
            "conclusion": ("**未授权访问**：%d 个端点摘掉 Cookie 仍可访问，其中 %d 个路径受保护 —— OWASP A01" % (len(leaks), len(sens))) if leaks else ("检查了 %d 个端点，摘掉 Cookie 后都被挡回" % len(results)),
        })
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


_WEAK_JWT_SECRETS = (
    "secret", "Secret", "SECRET", "secretkey", "secret_key", "jwt", "jwtsecret", "jwt_secret", "changeme", "change_me",
    "password", "passwd", "123456", "admin", "key", "mykey", "test", "testkey", "dev", "development", "supersecret",
    "super_secret", "your-256-bit-secret", "your_jwt_secret", "HS256", "hmac", "token", "tokenkey", "app", "appsecret",
    "app_secret", "example", "demo", "default",
)
_SENSITIVE_CLAIMS = re.compile(r"^(role|roles|is_?admin|admin|scope|scopes|permissions?|group|groups|uid|user_?id)$", re.I)


def check_jwt(args):
    try:
        a = args if isinstance(args, dict) else {}
        raw = (a.get("token") or "").strip()
        if not raw and a.get("header_value"):
            hv = str(a["header_value"])
            raw = m.group(1) if (m := re.search(r"Bearer\s+([A-Za-z0-9._\-]+)", hv, re.I)) else hv.strip()
        if not raw and a.get("url"):
            url, err = _norm_url(a["url"])
            if err:
                return err
            if (g := _guard(url)):
                return _base(url, g)
            try:
                r = requests.get(url, timeout=10, verify=False)
            except Exception as e:                               # noqa: BLE001
                return {"error": "%s: %s" % (type(e).__name__, str(e)[:100])}
            m = re.search(r"eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*", " ".join(str(v) for v in r.headers.values()) + (r.text or ""))
            if not m:
                return {"error": "在响应里没找到 JWT", "conclusion": "no_token"}
            raw = m.group(0)
        if not raw:
            return {"error": "token / header_value / url 至少给一个"}
        parts = raw.split(".")
        if len(parts) != 3:
            return {"error": "这是 JWE（5 段，加密令牌），本工具只分析 JWS（3 段）" if len(parts) == 5 else ("不是 JWT（应为 3 段，实得 %d 段）" % len(parts))}
        hb, pb = _b64url_dec(parts[0]), _b64url_dec(parts[1])
        if hb is None or pb is None:
            return {"error": "base64url 解码失败 —— 可能不是合法 JWT"}
        try:
            header, payload = json.loads(hb), json.loads(pb)
        except Exception as e:                                   # noqa: BLE001
            return {"error": "JSON 解析失败: %s" % type(e).__name__}
        alg, issues = str(header.get("alg") or ""), []
        if alg.lower() == "none":
            issues.append({"item": "alg_none", "severity": "critical", "issue": "alg=none：服务端若照单全收，等于无鉴权伪造任意身份"})
        if header.get("jku") or header.get("x5u"):
            issues.append({"item": "jku_injection", "severity": "high", "issue": "header 里有 jku/x5u: %s" % str(header.get("jku") or header.get("x5u"))[:80]})
        if isinstance(header.get("jwk"), dict) and header["jwk"]:
            issues.append({"item": "embedded_jwk", "severity": "high", "issue": "header 里内嵌 jwk 公钥"})
        if isinstance(header.get("kid"), str) and re.search(r"(\.\./|/dev/null|'|\"|\bunion\b|\bselect\b|;|--)", header["kid"], re.I):
            issues.append({"item": "suspicious_kid", "severity": "high", "issue": "header kid 含路径穿越或 SQL 注入特征: %s" % header["kid"][:80]})

        weak_secret, secret_source = None, None
        if alg.upper().startswith("HS"):
            signed, sig = ("%s.%s" % (parts[0], parts[1])).encode("ascii"), _b64url_dec(parts[2])
            algo = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg.upper())
            ex = a.get("extra_secrets")
            extra_list = [ex.strip()] if (isinstance(ex, str) and ex.strip()) else [s.strip() for s in (ex if isinstance(ex, (list, tuple, set)) else ()) if isinstance(s, str) and s.strip()][:64]
            if algo and sig is not None:
                for src_tag, pool in (("derived_artifact", extra_list), ("weak_wordlist", _WEAK_JWT_SECRETS)):
                    for cand in pool:
                        try:
                            if _hmac.compare_digest(_hmac.new(cand.encode("utf-8"), signed, algo).digest(), sig):
                                weak_secret, secret_source = cand, src_tag
                                break
                        except Exception:                        # noqa: BLE001
                            continue
                    if weak_secret is not None:
                        break
            if weak_secret is not None:
                if secret_source == "derived_artifact":
                    issues.append({"item": "leaked_hs_secret", "severity": "critical", "issue": "HS 签名与已泄露配置密钥匹配"})
                    weak_secret = "<derived:%s>" % hashlib.sha256(weak_secret.encode("utf-8")).hexdigest()[:8]
                else:
                    issues.append({"item": "weak_hs_secret", "severity": "critical", "issue": "HS 密钥命中弱口令词表（%r）" % weak_secret})

        now, exp = int(time.time()), payload.get("exp")
        if isinstance(exp, (int, float)):
            if exp < now:
                issues.append({"item": "expired", "severity": "info", "issue": "已过期（exp=%d）" % int(exp)})
            elif exp - now > 86400 * 30:
                issues.append({"item": "long_lived", "severity": "low", "issue": "有效期 > 30 天（%d 天）" % int((exp - now) / 86400)})
        else:
            issues.append({"item": "no_exp", "severity": "medium", "issue": "payload 里没有 exp —— 令牌永不过期"})
        if (sens := {k: v for k, v in payload.items() if _SENSITIVE_CLAIMS.match(str(k))}):
            issues.append({"item": "sensitive_claims", "severity": "info", "issue": "payload 里的身份/权限声明: %s" % json.dumps(sens, ensure_ascii=False)[:140]})

        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        worst = min(issues, key=lambda x: sev_rank.get(x["severity"], 9)) if issues else None
        return {
            "header": header, "payload": payload, "alg": alg, "signature_len": len(parts[2]), "issues": issues,
            "weak_secret": weak_secret, "secret_source": secret_source, "matched_derived_secret": secret_source == "derived_artifact",
            "weak": [{"item": i["item"], "issue": i["issue"]} for i in issues if i["severity"] in ("critical", "high")],
            "verdict": "bad" if any(i["severity"] in ("critical", "high") for i in issues) else ("weak" if issues else "ok"),
            "risk": (worst or {}).get("severity", "low"),
            "conclusion": issues[0]["issue"] if sev_rank.get((worst or {}).get("severity"), 9) <= 2 else ("未见高危问题" + ("；有 %d 条提示" % len(issues) if issues else "")),
        }
    except Exception as e:                                       # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:150])}


TLS_SPEC = {"type": "function", "function": {"name": "check_tls", "description": "TLS/SSL 配置审计：逐版本探测 TLS 1.0–1.3、读证书与 HSTS（仅适用 HTTPS，HTTP 返回 unknown）。", "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "完整 URL，如 https://example.com/"}}, "required": ["url"]}}}
TOKENS_SPEC = {"type": "function", "function": {"name": "extract_tokens", "description": "只读抓取页面并提取表单结构、CSRF token 与隐藏字段。", "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}}
JWT_SPEC = {"type": "function", "function": {"name": "check_jwt", "description": "离线 JWT 安全分析：alg:none、HS 弱密钥、过期与有效期、敏感声明与 jku/jwk/kid 风险。", "parameters": {"type": "object", "properties": {"token": {"type": "string", "description": "直接给 JWT 字符串"}, "header_value": {"type": "string", "description": "或给原始头，如 Authorization: Bearer xxx"}, "url": {"type": "string", "description": "或给 URL，从响应里自动找 JWT"}}, "required": []}}}
METHODS_SPEC = {"type": "function", "function": {"name": "check_methods", "description": "只读 OPTIONS Allow 列表与 TRACE 回显（XST）检测，不发送破坏性写/删方法。", "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}}
SSTI_SPEC = {"type": "function", "function": {"name": "check_ssti", "description": "服务端模板注入（SSTI）只读双组大素数算术求值探测。", "parameters": {"type": "object", "properties": {"url": {"type": "string"}, "param": {"type": "string", "description": "可选，指定要试的参数名"}, "params": {"type": "array", "items": {"type": "string"}, "description": "可选，自定义参数名列表"}}, "required": ["url"]}}}
ERRH_SPEC = {"type": "function", "function": {"name": "check_error_handling", "description": "只读畸形 GET 参数触发错误页，检测栈回溯、SQL 报错与物理路径泄漏。", "parameters": {"type": "object", "properties": {"url": {"type": "string"}, "params": {"type": "array", "items": {"type": "string"}, "description": "可选，自定义要试的参数名"}}, "required": ["url"]}}}
SESSTOK_SPEC = {"type": "function", "function": {"name": "check_session_token", "description": "只读多次取样 Set-Cookie，评估会话令牌长度、字符集、香农熵、序列性与轮换情况。", "parameters": {"type": "object", "properties": {"url": {"type": "string"}, "cookie_name": {"type": "string", "description": "可选，只分析这个 Cookie"}, "samples": {"type": "integer", "description": "取样次数，默认 6，上限 10"}}, "required": ["url"]}}}
UNAUTH_SPEC = {"type": "function", "function": {"name": "check_unauth_access", "description": "只读对照带会话与无 Cookie GET 请求，检测受保护端点未授权访问。", "parameters": {"type": "object", "properties": {"endpoints": {"type": "array", "items": {"type": "string"}, "description": "路径列表"}, "url": {"type": "string", "description": "站点根，endpoints 是相对路径时需要"}}, "required": ["endpoints"]}}}
SPECS = [TLS_SPEC, TOKENS_SPEC, JWT_SPEC, METHODS_SPEC, SSTI_SPEC, ERRH_SPEC, SESSTOK_SPEC, UNAUTH_SPEC]
HANDLERS = {
    "check_tls": check_tls, "extract_tokens": extract_tokens, "check_jwt": check_jwt, "check_methods": check_methods,
    "check_ssti": check_ssti, "check_error_handling": check_error_handling, "check_session_token": check_session_token, "check_unauth_access": check_unauth_access,
}
