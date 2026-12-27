#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""外部安全工具封装（ffuf / sqlmap / dalfox / wafw00f / naabu / katana / jsluice / arjun / dnsx）。

每个入口先经 check_scope 校验作用域，再组装参数数组运行子进程并压缩输出。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

import audit as _audit
import rate_breaker as _rate_breaker
from http_common import fetch_guarded as _fetch_guarded        # noqa: E402
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _resolve_tools_dir() -> str:
    env_dir = os.environ.get("PARALLAX_TOOLS_DIR")
    if env_dir:
        return os.path.abspath(env_dir)
    local = os.path.join(ROOT, "tools")
    parent = os.path.join(os.path.dirname(ROOT), "tools")
    if not os.path.isdir(os.path.join(local, "bin")) and os.path.isdir(os.path.join(parent, "bin")):
        return parent
    return local


TOOLS_DIR = _resolve_tools_dir()
BIN = os.path.join(TOOLS_DIR, "bin")
SQLMAP = os.path.join(TOOLS_DIR, "sqlmap", "sqlmap.py")
PYLIB = os.path.join(TOOLS_DIR, "pylib")
WORDLIST = os.path.join(ROOT, "knowledge", "wordlists", "common-paths.txt")
FUHOME = os.path.join(TOOLS_DIR, "fuhome")
HOME_DIR = os.path.join(TOOLS_DIR, "home")

DEFAULT_TIMEOUT = 180
MAX_OUTPUT = 1800


_PROXY_DEFAULT = ""


def proxy_url():
    """每次调用动态读取代理 URL，支持运行时切换（未设置 FX_PROXY 时为空）。"""
    return (os.environ.get("FX_PROXY") or _PROXY_DEFAULT).strip()


def _run(argv, timeout=DEFAULT_TIMEOUT, env_extra=None, cwd=None, proxy=False,
         input_text=None):
    """运行子进程并返回 (stdout, stderr, rc)，不抛异常。

    proxy=False（默认）清掉代理变量并设 NO_PROXY=*；proxy=True 用于需走代理的公网查询。
    """
    env = dict(os.environ)
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    env.pop("ALL_PROXY", None)
    env["NO_PROXY"] = "*"
    if proxy:
        _px = proxy_url()
        if _px:
            env["HTTP_PROXY"] = env["HTTPS_PROXY"] = _px
        env.pop("NO_PROXY", None)
    if env_extra:
        env.update(env_extra)
    try:
        # 可选从 stdin 传入输入文本（如 dnsx 的主机列表）。
        _extra = ({"input": input_text.encode()}
                  if input_text is not None else {})
        p = subprocess.run(argv, capture_output=True, timeout=timeout,
                           env=env, cwd=cwd or ROOT, **_extra)
        return (p.stdout.decode("utf-8", "replace"),
                p.stderr.decode("utf-8", "replace"), p.returncode)
    except subprocess.TimeoutExpired:
        return "", "TIMEOUT", -1
    except FileNotFoundError:
        return "", "BINARY_NOT_FOUND: %s" % argv[0], -2
    except Exception as e:
        return "", "%s: %s" % (type(e).__name__, str(e)[:120]), -3


def _which(name, extra_paths=()):
    """在 tools/bin 与系统 PATH 中查找可执行文件。"""
    for d in (BIN,) + tuple(extra_paths):
        p = os.path.join(d, name)
        if os.path.exists(p) and os.access(p, os.X_OK):
            return p
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.exists(p) and os.access(p, os.X_OK):
            return p
    return None


def _clip(s, n=MAX_OUTPUT):
    s = s or ""
    return s if len(s) <= n else s[:n] + "…[TRUNCATED]"


# 1. ffuf：目录/路径枚举
FFUF_SPEC = {"type": "function", "function": {
    "name": "run_ffuf",
    "description": (
        "用 ffuf 对目标做**全量**路径/目录爆破。"
        "⚠️ 慢：默认扫 4,647 条，保守速率（20 req/s）下约 **4 分钟**。"
        "**想快速摸路径优先用 run_pathscan（500 条约 0.2 秒）**；"
        "只有它没扫出来、且你愿意花几分钟换全量覆盖时才用它。"
        "返回命中的路径 + 状态码 + 长度。"
    ),
    "parameters": {"type": "object", "properties": {
        "target": {"type": "string",
                   "description": "目标 URL，用 FUZZ 标记爆破位置，如 http://host/FUZZ。不给则默认在根路径爆破"},
        "wordlist": {"type": "string",
                     "description": "词表路径（默认 common-paths.txt，4647 条 —— 约 4 分钟；想快就自己指一个小词表）"},
        "match_codes": {"type": "string",
                        "description": "命中的状态码，逗号分隔（默认 200,301,302,403）"},
        "threads": {"type": "integer",
                    "description": "并发数（默认 5 —— 对生产站别开高；上限 50）"},
    }, "required": []}}}


def run_ffuf(args):
    from tools import check_scope, BadArg            # 延迟导入避免循环依赖
    target = (args.get("target") or "").strip()
    if not target:
        raise BadArg("target 必填（用 FUZZ 标记爆破位，如 http://host/FUZZ）")
    if "FUZZ" not in target:
        target = target.rstrip("/") + "/FUZZ"
    probe_target = target.replace("FUZZ", "probe")
    check_scope(probe_target)                        # 用替换后的合法 URL 过作用域守卫

    rg_st = _rate_breaker.read_origin_guard_state(
        probe_target,
        log_path=args.get("log_path") if isinstance(args.get("log_path"), str) else None,
        rundir=args.get("rundir") if isinstance(args.get("rundir"), str) else None,
    )
    if rg_st.get("exhausted"):
        return {
            "target": target,
            "status": "blocked",
            "blocked": True,
            "reason": "rate_guard_circuit_open",
            "error": "rate_guard_circuit_open",
            "hits_count": 0,
            "hits": [],
        }

    exe = _which("ffuf")
    if not exe:
        return {"error": "ffuf 未安装（应在 tools/bin/ffuf）"}

    wl = args.get("wordlist") or WORDLIST
    if not os.path.isfile(wl):
        return {"error": "词表不存在: %s" % wl}

    codes = args.get("match_codes") or "200,301,302,403"
    if not re.fullmatch(r"[\d,]{1,60}", str(codes)):
        raise BadArg("match_codes 只能是数字和逗号")

    # 默认低并发，降低触发限流或 WAF 封禁的风险。
    _fast = os.environ.get("FX_FAST_TOOLS") == "1"
    th = args.get("threads", 40 if _fast else 5)
    th = (40 if _fast else 5) if isinstance(th, bool) or not isinstance(th, int) \
        else max(1, min(th, 100 if _fast else 50))
    eff_t = str(th)
    eff_rate = str(0 if _fast else max(5, th * 2))
    rg_min_iv = float(rg_st.get("min_interval_sec") or 0.0)
    if rg_st.get("throttled_single_slot") or rg_min_iv > 0:
        if rg_st.get("throttled_single_slot"):
            eff_t = "1"
        eff_rate = str(max(1, min(10, int(1.0 / max(0.05, rg_min_iv)))))

    os.makedirs(FUHOME, exist_ok=True)
    out, err, rc = _run(
        [exe, "-u", target, "-w", wl, "-mc", str(codes), "-s", "-t", eff_t,
         "-rate", eff_rate, "-timeout", "5", "-noninteractive"],
        timeout=240, env_extra={"HOME": FUHOME})

    hits = [l.strip() for l in out.splitlines() if l.strip() and not l.startswith("[")]
    return {
        "target": target,
        "wordlist_size": sum(1 for _ in open(wl, encoding="utf-8", errors="ignore")),
        "hits_count": len(hits),
        "hits": hits[:60],
        **({"dropped": len(hits) - 60} if len(hits) > 60 else {}),
        **({"error": _clip(err, 300)} if rc != 0 and not hits else {}),
    }


# 2. sqlmap：SQL 注入检测
SQLMAP_SPEC = {"type": "function", "function": {
    "name": "run_sqlmap",
    "description": (
        "用 sqlmap 自动检测指定 URL 的 SQL 注入（含 WAF 绕过尝试）。"
        "**当某个参数看起来像数据库查询、或返回 SQL 报错时优先用它** —— "
        "比手工构造 payload 快得多。返回注入点与可注入类型。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "带参数的 URL，如 http://host/item?id=1"},
        "data": {"type": "string", "description": "POST 体（给了就用 POST）"},
        "level": {"type": "integer", "description": "测试深度 1-5（默认 1，越大越慢）"},
        "risk": {"type": "integer", "description": "风险 1-3（默认 1，不要轻易调高）"},
        "technique": {"type": "string",
                      "description": "限定技术，如 BEU（布尔/报错/联合），默认全试"},
        "headers": {"type": "object",
                    "description": "额外 HTTP 头，如 {\"Authorization\": \"Bearer xxx\"}"
                                    " —— 鉴权后的接口必填，否则 sqlmap 测的是 401 页面"},
        "cookie": {"type": "object",
                   "description": "Cookie 键值对，如 {\"session\": \"abc\"}"
                                   "（拼成 k=v; k2=v2 传给 --cookie，level≥2 时"
                                   "每个值还会被当独立注入点测试）"},
    }, "required": ["url"]}}}


# headers/cookie 仅收 dict 以防 CRLF 与伪造 Host；cookie 单独走 --cookie。
_HDR_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*$")


def _fmt_hdr_kv(d, sep, joiner, err_cls, banned=()):
    if not isinstance(d, dict):
        raise err_cls("headers/cookie 必须是对象")
    if len(d) > 20:
        raise err_cls("headers/cookie 键过多（上限 20）")
    out = []
    for k, v in d.items():
        if not isinstance(k, str) or not _HDR_NAME_RE.fullmatch(k):
            raise err_cls("非法头名: %r" % (k,))
        if k.lower() in banned:
            raise err_cls("不允许设置 %s（会绕过 check_scope 只校验过一次的 host）" % k)
        v = str(v)
        if re.search(r"[\r\n]", v):
            raise err_cls("头值 %s 含换行，拒绝（防夹带额外头）" % k)
        out.append("%s%s%s" % (k, sep, v))
    s2 = joiner.join(out)
    if len(s2) > 4000:
        raise err_cls("headers/cookie 序列化后过长")
    return s2


def run_sqlmap(args):
    from tools import check_scope, BadArg
    url = (args.get("url") or "").strip()
    if not url:
        raise BadArg("url 必填")
    check_scope(url)

    rg_st = _rate_breaker.read_origin_guard_state(
        url,
        log_path=args.get("log_path") if isinstance(args.get("log_path"), str) else None,
        rundir=args.get("rundir") if isinstance(args.get("rundir"), str) else None,
    )
    if rg_st.get("exhausted"):
        return {
            "url": url,
            "injectable": False,
            "status": "blocked",
            "blocked": True,
            "reason": "rate_guard_circuit_open",
            "error": "rate_guard_circuit_open",
            "parameters": [],
            "injection_types": [],
            "dbms": [],
            "summary": "rate_guard_circuit_open",
        }

    if not os.path.isfile(SQLMAP):
        return {"error": "sqlmap 未安装（应在 tools/sqlmap/）"}

    # 限制 level/risk 上限，避免高耗时盲注与更新/删除型载荷。
    lvl = args.get("level", 1)
    lvl = 1 if isinstance(lvl, bool) or not isinstance(lvl, int) else max(1, min(lvl, 3))
    risk = args.get("risk", 1)
    risk = 1 if isinstance(risk, bool) or not isinstance(risk, int) else max(1, min(risk, 2))

    argv = ["python3", SQLMAP, "-u", url, "--batch", "--level", str(lvl),
            "--risk", str(risk), "--timeout", "8", "--retries", "1",
            "--output-dir", os.path.join(ROOT, "tools", "sqlmap_out")]
    rg_min_iv = float(rg_st.get("min_interval_sec") or 0.0)
    if rg_st.get("throttled_single_slot") or rg_min_iv > 0:
        argv += ["--threads", "1", "--delay", f"{min(10.0, max(0.1, rg_min_iv)):.2f}"]
    data = args.get("data")
    if isinstance(data, str) and data.strip():
        argv += ["--data", data.strip()]
    tech = args.get("technique")
    if isinstance(tech, str) and re.fullmatch(r"[BEUSTQ]{1,6}", tech):
        argv += ["--technique", tech]
    headers = args.get("headers")
    if headers:
        argv += ["--headers", _fmt_hdr_kv(headers, ": ", "\n", BadArg,
                                          banned={"host"})]
    cookie = args.get("cookie")
    if cookie:
        argv += ["--cookie", _fmt_hdr_kv(cookie, "=", "; ", BadArg)]

    out, err, rc = _run(argv, timeout=300)
    blob = out + "\n" + err

    # 仅在 Parameter: 与 Type: 成对出现且无否定结论时判为 injectable=True。
    types = sorted(set(re.findall(r"Type:\s*([^\n]+)", blob)))
    params = sorted(set(re.findall(r"Parameter:\s*([^\n(]+)", blob)))
    neg = bool(re.search(
        r"does not appear to be injectable|do not appear to be injectable"
        r"|does not seem to be injectable|not injectable", blob, re.I))
    injectable = bool(types and params) and not neg
    dbs = sorted(set(re.findall(r"back-end DBMS:\s*([^\n]+)", blob)))

    return {
        "url": url,
        "injectable": injectable,
        "parameters": params[:6],
        "injection_types": [t.strip()[:70] for t in types[:6]],
        "dbms": dbs[:2],
        "summary": _clip("\n".join(
            [l for l in blob.splitlines()
             # 兜底提取 [CRITICAL] 报错行，避免鉴权失败时摘要为空。
             if re.search(r"injectable|vulnerable|Type:|Parameter:|DBMS"
                          r"|CRITICAL|not authorized|does not seem"
                          r"|do not appear", l, re.I)][:12]), 900),
        **({"error": _clip(err, 200)} if rc != 0 and not injectable else {}),
    }


# 3. dalfox：XSS 扫描
DALFOX_SPEC = {"type": "function", "function": {
    "name": "run_dalfox",
    "description": (
        "用 dalfox 扫描指定 URL 的 XSS。**当参数值会被回显到页面里时优先用它** —— "
        "它会试多种编码绕过，比手工试 payload 全。返回触发的 payload 与位置。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "带参数的 URL"},
        "method": {"type": "string", "description": "GET 或 POST（默认 GET）"},
        "data": {"type": "string", "description": "POST 体"},
    }, "required": ["url"]}}}


def run_dalfox(args):
    from tools import check_scope, BadArg
    url = (args.get("url") or "").strip()
    if not url:
        raise BadArg("url 必填")
    check_scope(url)

    exe = _which("dalfox")
    if not exe:
        return {"error": "dalfox 未安装（应在 tools/bin/dalfox）"}

    # 用 --worker 限速而非 --delay，避免 WAF 重试放大总耗时。
    argv = [exe, "url", url, "--skip-bav", "--timeout", "8", "--no-spinner",
            "--silence", "--skip-mining-dom", "--worker",
            "100" if os.environ.get("FX_FAST_TOOLS") == "1" else "3"]
    data = args.get("data")
    if isinstance(data, str) and data.strip() and (args.get("method") or "GET").upper() == "POST":
        argv += ["--data", data.strip()]

    out, err, rc = _run(argv, timeout=240)
    blob = re.sub(r"\x1b\[[0-9;]*m", "", out + "\n" + err)      # 去除 ANSI 颜色码

    poc = sorted(set(re.findall(r"\[V\]\s*(\S.*)", blob)))[:8]
    found = bool(poc) or "Triggered XSS" in blob
    return {
        "url": url,
        "vulnerable": found,
        "pocs": [p.strip()[:160] for p in poc],
        "summary": _clip("\n".join(
            [l for l in blob.splitlines() if "[V]" in l or "Triggered" in l][:8]), 800),
        **({"error": _clip(err, 200)} if rc != 0 and not found else {}),
    }


# 4. wafw00f：WAF 识别
WAF_SPEC = {"type": "function", "function": {
    "name": "run_wafw00f",
    "description": (
        "识别目标前面有没有 WAF、是哪一家的。"
        "**如果连续几个 payload 都被同一种方式拒绝（403/406），先跑这个** —— "
        "知道是哪家 WAF 才能针对性地绕。"
    ),
    "parameters": {"type": "object", "properties": {
        "target": {"type": "string", "description": "目标 URL"},
    }, "required": ["target"]}}}


def run_wafw00f(args):
    from tools import check_scope, BadArg
    target = (args.get("target") or "").strip()
    if not target:
        raise BadArg("target 必填")
    check_scope(target)

    script = (
        "import sys\n"
        "sys.argv = ['wafw00f', %r]\n"
        "from wafw00f.main import main\n"
        "main()\n" % target
    )
    out, err, rc = _run(["python3", "-c", script], timeout=180,
                        env_extra={"PYTHONPATH": PYLIB})
    blob = re.sub(r"\x1b\[[0-9;]*m", "", out + "\n" + err)

    wafs = re.findall(r"is behind\s+([^\n\[]+)", blob)
    none = bool(re.search(r"No WAF detected", blob, re.I))
    return {
        "target": target,
        "waf_detected": bool(wafs) and not none,
        "wafs": [w.strip()[:60] for w in wafs][:5],
        "summary": _clip("\n".join(blob.splitlines()[-6:]), 600),
        **({"error": _clip(err, 200)} if rc not in (0, 1) else {}),
    }


# 5. naabu：端口扫描
NAABU_SPEC = {"type": "function", "function": {
    "name": "run_portscan",
    "description": (
        "扫描目标主机开放了哪些端口（比 nmap 快，适合先摸清攻击面）。"
        "**在只看到 80/443 时值得跑一次** —— 常有 8080/8443/5000/9000 这类旁路服务。"
    ),
    "parameters": {"type": "object", "properties": {
        "host": {"type": "string", "description": "主机名或 IP（不含协议和路径）"},
        "ports": {"type": "string",
                  "description": "端口范围，如 1-1000 或 80,443,8080（默认 top-100）"},
    }, "required": ["host"]}}}


def run_portscan(args):
    from tools import check_scope, BadArg
    host = (args.get("host") or "").strip()
    if not host:
        raise BadArg("host 必填")
    host = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0]
    # 主机检查后逐个端口过 check_scope，防止绕过端口白名单与自我保护端口。
    from tools import SELF_SERVICE_PORTS as _SELF, SCOPE_PORTS as _SPORTS
    check_scope("http://%s/" % host)

    def _port_ok(p):
        """逐端口校验：排除自我保护端口并检查端口白名单。"""
        if p in _SELF:
            return False, "端口 %d 是模型自身服务，禁止扫描" % p
        if _SPORTS and p not in _SPORTS:
            return False, "端口 %d 不在授权端口白名单 %s 内" % (p, sorted(_SPORTS))
        return True, ""

    _req = args.get("ports")
    if isinstance(_req, str) and re.fullmatch(r"[\d,\-]{1,80}", _req):
        # 展开端口范围并逐项校验。
        _expand = []
        for part in _req.split(","):
            if "-" in part:
                try:
                    a, b = part.split("-", 1)
                    a, b = int(a), int(b)
                except ValueError:
                    raise BadArg("ports 格式不合法: %s" % part)
                if a > b or b - a > 65535:
                    raise BadArg("ports 范围不合法: %s" % part)
                _expand.extend(range(a, min(b, a + 65535) + 1))
            else:
                try:
                    _expand.append(int(part))
                except ValueError:
                    raise BadArg("ports 格式不合法: %s" % part)
        for p in sorted(set(_expand)):
            okp, why = _port_ok(p)
            if not okp:
                raise BadArg(why)

    exe = _which("naabu")
    if not exe:
        return {"error": "naabu 未安装（应在 tools/bin/naabu）"}

    argv = [exe, "-host", host, "-silent", "-timeout", "800", "-no-color"]
    ports = args.get("ports")
    if isinstance(ports, str) and re.fullmatch(r"[\d,\-]{1,80}", ports):
        argv += ["-p", ports]
    else:
        # 未传 ports 时：有白名单则仅扫白名单，否则排除自我保护端口。
        if _SPORTS:
            argv += ["-p", ",".join(str(p) for p in sorted(_SPORTS))]
        else:
            argv += ["-top-ports",
                     "1000" if os.environ.get("FX_FAST_TOOLS") == "1" else "100"]
            _self_ex = ",".join(str(p) for p in sorted(_SELF))
            if _self_ex:
                argv += ["-exclude-ports", _self_ex]
        argv += ["-rate", "1000" if os.environ.get("FX_FAST_TOOLS") == "1" else "100"]

    out, err, rc = _run(argv, timeout=240)
    found = sorted({l.strip() for l in out.splitlines() if l.strip()})
    return {
        "host": host,
        "open_count": len(found),
        "open": found[:40],
        **({"dropped": len(found) - 40} if len(found) > 40 else {}),
        **({"error": _clip(err, 200)} if rc != 0 and not found else {}),
    }


# 6. katana：爬虫端点发现
KATANA_SPEC = {"type": "function", "function": {
    "name": "run_katana",
    "description": (
        "用 katana 爬取目标，自动发现页面链接、表单动作、API 端点。"
        "**接手一个不熟悉的站时优先跑这个** —— 它能把站里实际存在的路径爬出来，"
        "比逐个猜路径有效得多。返回发现的 URL 列表。"
    ),
    "parameters": {"type": "object", "properties": {
        "target": {"type": "string", "description": "起始 URL"},
        "depth": {"type": "integer", "description": "爬取深度（默认 2，上限 4）"},
        "js": {"type": "boolean", "description": "是否解析 JS 里出现的路径（默认 true）"},
    }, "required": ["target"]}}}


def run_katana(args):
    from tools import check_scope, BadArg
    target = (args.get("target") or "").strip()
    if not target:
        raise BadArg("target 必填")
    check_scope(target)

    exe = _which("katana")
    if not exe:
        return {"error": "katana 未安装"}

    dep = args.get("depth", 2)
    dep = 2 if isinstance(dep, bool) or not isinstance(dep, int) else max(1, min(dep, 4))

    # 将 HOME 指向工作区，避免写入用户配置目录被沙箱拦截。
    os.makedirs(HOME_DIR, exist_ok=True)
    argv = [exe, "-u", target, "-silent", "-no-color", "-d", str(dep),
            "-c", "3", "-timeout", "5", "-rl", "20"]
    if args.get("js", True) is not False:
        argv += ["-jc"]

    out, err, rc = _run(argv, timeout=180, env_extra={"HOME": HOME_DIR})
    urls = sorted({l.strip() for l in out.splitlines() if l.strip().startswith("http")})
    return {
        "target": target,
        "url_count": len(urls),
        "urls": urls[:80],
        **({"dropped": len(urls) - 80} if len(urls) > 80 else {}),
        **({"error": _clip(err, 200)} if rc != 0 and not urls else {}),
    }


# 7. jsluice：JS 端点与密钥提取
JSLUICE_SPEC = {"type": "function", "function": {
    "name": "run_jsluice",
    "description": (
        "抓取目标页面里引用的 JS 文件，从中提取**接口路径、URL、疑似密钥**。"
        "现代前端（SPA/React/Vue）的真实 API 往往只出现在 JS 里，"
        "**HTML 看不到但 JS 里有** —— 这是找隐藏接口的关键手段。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "页面 URL（会抓它引用的 JS）"},
        "js_url": {"type": "string", "description": "直接指定某个 JS 文件 URL"},
    }, "required": []}}}


def run_jsluice(args):
    from tools import check_scope, BadArg
    exe = _which("jsluice")
    if not exe:
        return {"error": "jsluice 未安装"}

    js_url = (args.get("js_url") or "").strip()
    page = (args.get("url") or "").strip()
    if not js_url and not page:
        raise BadArg("url 或 js_url 至少给一个")
    check_scope(js_url or page)

    scripts = []
    if js_url:
        scripts = [js_url]
    else:
        try:
            html = _fetch_guarded(page, check_scope).decode("utf-8", "replace")
        except Exception as e:
            return {"error": "抓页面失败: %s" % str(e)[:100]}
        base = re.match(r"(https?://[^/]+)", page)
        base = base.group(1) if base else ""
        for m in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
            u = m if m.startswith("http") else base + ("" if m.startswith("/") else "/") + m
            check_scope(u)
            scripts.append(u)
        scripts = scripts[:8]

    if not scripts:
        return {"url": page, "js_count": 0, "urls": [], "secrets": [],
                "note": "页面没有引用 JS，或无外部脚本"}

    all_urls, all_secrets = [], []
    for js in scripts:
        try:
            raw = _fetch_guarded(js, check_scope)
        except Exception:
            continue
        for mode, bucket in (("urls", all_urls), ("secrets", all_secrets)):
            try:
                q = subprocess.run([exe, mode], input=raw, capture_output=True,
                                   timeout=60)
                for line in q.stdout.decode("utf-8", "replace").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        d = json.loads(line)
                        v = d.get("url") or d.get("value") or d.get("data")
                        if isinstance(v, str) and v:
                            bucket.append(v[:200])
                    except Exception:
                        bucket.append(line[:200])
            except Exception:
                pass

    return {
        "page": page or None,
        "js_count": len(scripts),
        "url_count": len(set(all_urls)),
        "urls": sorted(set(all_urls))[:60],
        "secret_count": len(set(all_secrets)),
        "secrets": sorted(set(all_secrets))[:20],
    }


# 8. arjun：参数发现
ARJUN_SPEC = {"type": "function", "function": {
    "name": "run_arjun",
    "description": (
        "发现某个端点**接受但没写在文档里**的查询参数。"
        "**参数发现常直接通向新漏洞**（隐藏的 debug/role/file 参数）。"
        "比手工试参数系统得多。"
        "⚠️ 慢：默认 835 条参数词表 ÷ 3 线程，实测**一次 0.5–3 分钟**。"
        "**只对真正可疑的端点用**，别对每个 URL 都跑。"
    ),
    "parameters": {"type": "object", "properties": {
        "url": {"type": "string", "description": "目标端点 URL"},
        "method": {"type": "string", "description": "GET 或 POST（默认 GET）"},
        "threads": {"type": "integer", "description": "并发（默认 3，上限 10）"},
        "wordlist": {"type": "string", "enum": ["small", "medium", "large"],
                     "description": "词表档位：small 835 条（默认，快）/ medium 10,984 / large 25,889（慢，会超时）"},
    }, "required": ["url"]}}}


def run_arjun(args):
    from tools import check_scope, BadArg
    url = (args.get("url") or "").strip()
    if not url:
        raise BadArg("url 必填")
    check_scope(url)

    if not os.path.isdir(os.path.join(PYLIB, "arjun")):
        return {"error": "arjun 未安装"}

    th = args.get("threads", 3)
    th = 3 if isinstance(th, bool) or not isinstance(th, int) else max(1, min(th, 10))
    method = (args.get("method") or "GET").upper()
    if method not in ("GET", "POST"):
        method = "GET"

    outdir = os.path.join(ROOT, "tools", "arjun_out")
    os.makedirs(outdir, exist_ok=True)
    outj = os.path.join(outdir, "a_%d.json" % int(time.time() * 1000))

    # 默认使用 small.txt 词表以控制单次扫描耗时。
    _wl = args.get("wordlist") if isinstance(args.get("wordlist"), str) else None
    _db = os.path.join(PYLIB, "arjun", "db")
    if _wl in ("small", "medium", "large"):
        _wl = os.path.join(_db, _wl + ".txt")
    if not (_wl and os.path.isfile(_wl)):
        _wl = os.path.join(_db, "small.txt")
    argv = ["python3", "-m", "arjun", "-u", url, "-m", method,
            "-t", str(th), "-d", "0.2", "-oJ", outj, "--stable", "-w", _wl]
    out, err, rc = _run(argv, timeout=300,
                        env_extra={"PYTHONPATH": PYLIB,
                                   "HOME": HOME_DIR})
    blob = re.sub(r"\x1b\[[0-9;]*m", "", out + "\n" + err)

    params = []
    try:
        d = json.load(open(outj, encoding="utf-8"))
        for _k, v in (d.items() if isinstance(d, dict) else []):
            if isinstance(v, dict):
                params.extend([p for p in (v.get("params") or []) if isinstance(p, str)])
            elif isinstance(v, list):
                params.extend([p for p in v if isinstance(p, str)])
    except Exception:
        params = [p for p in re.findall(r"Found parameter[s]?:\s*(.+)", blob)]

    params = sorted(set(params))
    return {
        "url": url,
        "param_count": len(params),
        "params": params[:40],
        "summary": _clip("\n".join(
            [l for l in blob.splitlines()
             if re.search(r"parameter|found|valid", l, re.I)][:10]), 800),
        **({"error": _clip(err, 200)} if rc != 0 and not params else {}),
    }

# dnsx：子域存活与 DNS 解析验证（输出含 ANSI 颜色码，由 parse_dnsx 解析）。
DNSX_SPEC = {"type": "function", "function": {
    "name": "run_dnsx",
    "description": "用 dnsx 验证主机是否**能解析**（子域测绘第二步）。"
                   "subfinder 只发现不验证，真实目标上一半子域是死的 —— "
                   "先过 dnsx 再拿去测，不浪费轮数。只读 DNS 查询。",
    "parameters": {"type": "object", "properties": {
        "domain": {"type": "string", "description": "单个域名"},
        "targets": {"type": "array", "items": {"type": "string"},
                    "description": "主机列表（最多 50），通常直接喂 subfinder 的结果"},
        "record_types": {"type": "string",
                         "description": "记录类型，默认 a；可给 a,aaaa,cname"}
    }, "required": []}
}}


def run_dnsx(args):
    from tools import check_scope, BadArg
    import parsers          # 延迟导入避免顶层耦合
    targets = args.get("targets")
    domain = (args.get("domain") or "").strip()
    if isinstance(targets, str):
        targets = [targets]
    if not targets and domain:
        targets = [domain]
    if not isinstance(targets, list) or not targets:
        raise BadArg("domain 或 targets 至少给一个")
    if len(targets) > 50:
        raise BadArg("targets 最多 50 个")

    clean, skipped = [], []
    for t in targets:
        t = str(t).strip().lower()
        t = re.sub(r"^https?://", "", t).split("/")[0]
        if not t:
            continue
        # 逐个校验作用域；越界主机直接跳过并计数，避免单条越界令整批失败。
        try:
            check_scope("http://%s/" % t)
        except Exception:                                        # noqa: BLE001
            skipped.append(t)
            continue
        clean.append(t)
    if not clean:
        raise BadArg("没有合法主机（%d 个越界已跳过，检查作用域或加 --scope-wildcard）"
                     % len(skipped))

    rtypes = str(args.get("record_types") or "a").lower()
    if not re.fullmatch(r"[a-z,]{1,20}", rtypes):
        raise BadArg("record_types 只允许字母和逗号")
    exe = _which("dnsx", extra_paths=(os.path.expanduser("~/go/bin"),)) or "dnsx"
    argv = [exe, "-silent", "-resp"]
    for rt in rtypes.split(","):
        rt = rt.strip()
        if rt in ("a", "aaaa", "cname", "mx", "ns", "txt"):
            argv.append("-%s" % rt)

    out, err, rc = _run(argv, timeout=90, input_text="\n".join(clean) + "\n")
    if rc != 0 and not out:
        return {"error": (err or "")[:200], "tested": len(clean)}
    res = parsers.parse_dnsx(out)
    res["tested"] = len(clean)
    res["not_resolved"] = max(0, len(clean) - res.get("count", 0))
    if skipped:
        res["skipped_out_of_scope"] = len(skipped)
        res["skipped_sample"] = skipped[:5]
    return res


SPECS = [FFUF_SPEC, SQLMAP_SPEC, DALFOX_SPEC, WAF_SPEC, NAABU_SPEC,
         KATANA_SPEC, JSLUICE_SPEC, ARJUN_SPEC, DNSX_SPEC]
HANDLERS = {
    "run_ffuf": run_ffuf,
    "run_sqlmap": run_sqlmap,
    "run_dalfox": run_dalfox,
    "run_wafw00f": run_wafw00f,
    "run_portscan": run_portscan,
    "run_katana": run_katana,
    "run_jsluice": run_jsluice,
    "run_arjun": run_arjun,
    "run_dnsx": run_dnsx,
}


def available():
    """返回各外部工具是否可用的映射。"""
    return {
        "ffuf": bool(_which("ffuf")),
        "sqlmap": os.path.isfile(SQLMAP),
        "dalfox": bool(_which("dalfox")),
        "wafw00f": os.path.isdir(os.path.join(PYLIB, "wafw00f")),
        "naabu": bool(_which("naabu")),
    }


if __name__ == "__main__":
    print("外部工具可用性:")
    for k, v in available().items():
        print("  %-10s %s" % (k, "✅" if v else "❌"))


# 单任务进程组隔离执行
import shlex
import signal
import uuid

ISOLATED_DIR_NAME = "tasks"
ISOLATED_OUTPUT_BYTES = 8 * 1024


def _isolated_result_path(task_id, log_path=None):
    """校验任务标识并派生结果路径，不创建目录。"""
    if not isinstance(task_id, str) or not task_id.strip():
        raise ValueError("task_id 必须是非空字符串")
    if task_id in (".", "..") or os.path.basename(task_id) != task_id \
            or "/" in task_id or "\\" in task_id or "\x00" in task_id:
        raise ValueError("task_id 不能包含路径分隔符或特殊路径")
    if log_path is None:
        log_dir = os.path.join(HERE, "logs")
    else:
        try:
            path = os.fspath(log_path)
        except TypeError as exc:
            raise ValueError("log_path 必须是 .jsonl 文件路径") from exc
        if not isinstance(path, str) or not path.endswith(".jsonl") \
                or os.path.basename(path) == ".jsonl":
            raise ValueError("log_path 必须是 .jsonl 文件路径")
        log_dir = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(log_dir):
        raise FileNotFoundError("审计日志目录不存在: %s" % log_dir)
    return os.path.join(log_dir, ISOLATED_DIR_NAME, task_id, "result.json")


def _isolated_clip(text):
    """按 UTF-8 字节截断，避免切坏多字节字符。"""
    raw = (text or "").encode("utf-8", "replace")
    if len(raw) <= ISOLATED_OUTPUT_BYTES:
        return text or "", False
    return raw[:ISOLATED_OUTPUT_BYTES].decode("utf-8", "ignore"), True


def _kill_isolated_group(process):
    """尽力终止会话首进程所在的进程组，忽略清理错误。"""
    try:
        # 终止整个进程组，防止子孙进程继续占用管道或后台滞留。
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            process.kill()
        except Exception:
            pass


def run_isolated(argv, *, timeout=120, task_id=None, log_path=None,
                 env_extra=None, cwd=None, proxy=False) -> dict:
    """在独立进程组中执行子进程并将结果原子落盘到 tasks/<task_id>/result.json。

    超时终止整个进程组并返回 status="timeout"；stdout/stderr 各截断至 8KB。
    """
    if isinstance(argv, str):
        argv = shlex.split(argv)
    elif isinstance(argv, (list, tuple)):
        argv = list(argv)
    else:
        raise ValueError("argv 必须是命令字符串或字符串列表")
    if not argv or not all(isinstance(arg, str) for arg in argv) \
            or not argv[0].strip() or any("\x00" in arg for arg in argv):
        raise ValueError("argv 必须是非空、无 NUL 的字符串命令")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not 0 < timeout < float("inf"):
        raise ValueError("timeout 必须是有限的正数")

    if task_id is None:
        program = re.sub(r"[^A-Za-z0-9_.-]+", "-", os.path.basename(argv[0]))
        task_id = "%s-%s-%s" % (time.strftime("%Y%m%d-%H%M%S"),
                                program.strip(".") or "task", uuid.uuid4().hex[:4])
    result_path = _isolated_result_path(task_id, log_path)
    started_at = time.strftime("%Y-%m-%dT%H:%M:%S")
    started = time.monotonic()
    stdout, stderr, rc = "", "", None
    status = "error"

    try:
        os.makedirs(os.path.dirname(result_path), exist_ok=True)
    except Exception as exc:
        # 无法创建结果文件时不启动子进程，保证可恢复性。
        stderr = "RESULT_DIR_ERROR: %s: %s" % (type(exc).__name__, str(exc)[:160])
        return {"task_id": task_id, "status": status, "rc": rc,
                "stdout": stdout, "stderr": stderr[:ISOLATED_OUTPUT_BYTES],
                "seconds": round(time.monotonic() - started, 6),
                "result_path": result_path, "truncated": False}

    # 内网默认直连，公网查询才显式走代理。
    env = dict(os.environ)
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    env.pop("ALL_PROXY", None)
    env["NO_PROXY"] = "*"
    if proxy:
        _px = proxy_url()
        if _px:
            env["HTTP_PROXY"] = env["HTTPS_PROXY"] = _px
        env.pop("NO_PROXY", None)
    if env_extra:
        try:
            env.update(env_extra)
        except (TypeError, ValueError) as exc:
            raise ValueError("env_extra 必须是可更新的环境变量映射") from exc

    process = None
    raw_out, raw_err = b"", b""
    try:
        process = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, cwd=cwd or ROOT, start_new_session=True)
        try:
            raw_out, raw_err = process.communicate(timeout=timeout)
            rc = process.returncode
            status = "ok" if rc == 0 else "error"
        except subprocess.TimeoutExpired:
            status = "timeout"
            _kill_isolated_group(process)
            # communicate 收拢输出并回收子进程，显式 wait 确保清理完成。
            raw_out, raw_err = process.communicate()
            process.wait()
            rc = process.returncode
    except FileNotFoundError:
        rc = -2
        raw_err = ("BINARY_NOT_FOUND: %s" % argv[0]).encode("utf-8")
    except Exception as exc:
        status = "error"
        rc = -3
        raw_err = ("%s: %s" % (type(exc).__name__, str(exc)[:160])).encode(
            "utf-8", "replace")
        if process is not None:
            _kill_isolated_group(process)
            try:
                process.wait(timeout=5)
            except Exception:
                pass

    stdout = raw_out.decode("utf-8", "replace") if isinstance(raw_out, bytes) else str(raw_out or "")
    stderr = raw_err.decode("utf-8", "replace") if isinstance(raw_err, bytes) else str(raw_err or "")
    if status == "timeout":
        stderr += ("\n" if stderr else "") + "TIMEOUT: %ss" % timeout
    stdout, out_cut = _isolated_clip(stdout)
    stderr, err_cut = _isolated_clip(stderr)
    truncated = out_cut or err_cut
    seconds = round(time.monotonic() - started, 6)
    disk = {"task_id": task_id, "argv": argv, "status": status, "rc": rc,
            "stdout": stdout, "stderr": stderr, "seconds": seconds,
            "started_at": started_at}
    try:
        # 临时文件 + os.replace 保证原子写入。
        tmp_path = result_path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(disk, handle, ensure_ascii=False, indent=2)
        os.replace(tmp_path, result_path)
    except Exception as exc:
        status = "error"
        stderr, more_cut = _isolated_clip(
            stderr + ("\n" if stderr else "") +
            "RESULT_WRITE_ERROR: %s: %s" % (type(exc).__name__, str(exc)[:120]))
        truncated = truncated or more_cut

    return {"task_id": task_id, "status": status, "rc": rc,
            "stdout": stdout, "stderr": stderr, "seconds": seconds,
            "result_path": result_path, "truncated": truncated}


# 受控工具薄封装与结果压缩（run_l25_tool_probe）
_L25_TOOL_BY_KIND = {
    "param_discovery": "arjun",
    "path_probe": "ffuf",
    "jwt_offline": "check_jwt",
    "sqli_verify": "sqlmap",
}
_HOT_OPS_WORDLIST = os.path.join(ROOT, "knowledge", "wordlists", "hot-ops.txt")


def _clip_strict(text: str, max_chars: int = 600) -> str:
    s = str(text or "").strip()
    if max_chars <= 0:
        return ""
    if len(s) <= max_chars:
        return s
    suffix = "…[TRUNCATED]"
    if max_chars <= len(suffix):
        return s[:max_chars]
    return s[:max_chars - len(suffix)] + suffix


def run_l25_tool_probe(
    kind: str,
    target_url: str,
    *,
    method: str = "GET",
    headers: dict | None = None,
    cookies: dict | None = None,
    token: str | None = None,
    extra_secrets: list[str] | None = None,
    log_path: str | None = None,
    timeout: int = 45,
) -> dict:
    """受控工具薄封装入口：前置作用域校验、进程组隔离执行与结果压缩。"""
    t0 = time.monotonic()
    k = str(kind or "").strip().lower()
    tool_name = _L25_TOOL_BY_KIND.get(k, k or "unknown")

    def _res(
        status: str,
        *,
        reason: str,
        summary: str = "",
        discovered_params: list[str] | None = None,
        discovered_paths: list[str] | None = None,
        jwt_result: dict | None = None,
        verified: bool = False,
    ) -> dict:
        eff_reason = str(reason or ("ok" if status == "ok" else status))
        eff_summary = _clip_strict(str(_audit.redact_value(summary or eff_reason)), 600)
        return {
            "tool": tool_name,
            "status": status,
            "reason": eff_reason,
            "summary": eff_summary,
            "discovered_params": list(discovered_params or []),
            "discovered_paths": list(discovered_paths or []),
            "jwt_result": jwt_result,
            "verified": bool(verified),
            "elapsed_sec": round(max(0.0, time.monotonic() - t0), 3),
        }

    if os.environ.get("FX_L25_EXT_TOOLS", "1").strip() == "0":
        return _res("skipped", reason="l25_ext_tools_disabled")

    if k not in _L25_TOOL_BY_KIND:
        return _res("skipped", reason=f"unknown_probe_kind:{k}")

    # 离线 JWT 验签分支（无网络发包）
    if k == "jwt_offline":
        tok = str(token or "").strip()
        if not tok:
            return _res("skipped", reason="missing_jwt_token")
        try:
            import server_sec as _server_sec
            res = _server_sec.check_jwt({
                "token": tok,
                "extra_secrets": [str(s) for s in (extra_secrets or ()) if isinstance(s, str) and s.strip()][:32],
            })
        except Exception as exc:                                  # noqa: BLE001
            return _res("error", reason=f"jwt_check_failed:{type(exc).__name__}")
        if not isinstance(res, dict):
            return _res("error", reason="jwt_invalid_result_type")
        if res.get("error"):
            return _res("error", reason=f"jwt_error:{str(res['error'])[:120]}", jwt_result=res)
        verdict = str(res.get("verdict") or "ok")
        summary = (
            f"jwt alg={res.get('alg', '?')} verdict={verdict} "
            f"secret_src={res.get('secret_source') or 'none'} "
            f"conclusion={str(res.get('conclusion') or '')[:240]}"
        )
        return _res(
            "ok",
            reason="ok",
            summary=summary,
            jwt_result=res,
            verified=(verdict == "bad" or bool(res.get("matched_derived_secret"))),
        )

    # 前置作用域校验与请求头消毒
    url = str(target_url or "").strip()
    if not url:
        return _res("blocked", reason="empty_target_url")
    try:
        from tools import BadArg, OutOfScope, check_scope
        check_scope(url.replace("FUZZ", "probe"))
    except OutOfScope as exc:
        return _res("blocked", reason=f"out_of_scope:{str(exc)[:140]}")
    except Exception as exc:                                      # noqa: BLE001
        return _res("blocked", reason=f"scope_check_failed:{type(exc).__name__}:{str(exc)[:100]}")

    hdr_str = ""
    cookie_str = ""
    hdr_pairs = []
    try:
        if headers is not None:
            hdr_str = _fmt_hdr_kv(headers, ": ", "\n", BadArg, banned={"host"})
            for hk, hv in headers.items():
                hdr_pairs.append(f"{hk}: {hv}")
        if cookies is not None:
            cookie_str = _fmt_hdr_kv(cookies, "=", "; ", BadArg)
            if cookie_str:
                hdr_pairs.append(f"Cookie: {cookie_str}")
    except BadArg as exc:
        return _res("blocked", reason=f"invalid_headers:{str(exc)[:140]}")

    if timeout is None:
        eff_timeout = 45
    elif isinstance(timeout, bool):
        return _res("blocked", reason="invalid_timeout")
    else:
        try:
            eff_timeout = max(1, min(45, int(timeout)))
        except (TypeError, ValueError, OverflowError):
            return _res("blocked", reason="invalid_timeout")
    eff_method = "POST" if str(method or "GET").strip().upper() == "POST" else "GET"

    rg_st = _rate_breaker.read_origin_guard_state(
        url.replace("FUZZ", "probe"),
        log_path=log_path,
    )
    if rg_st.get("exhausted"):
        return _res("blocked", reason="rate_guard_circuit_open")
    rg_throttled = bool(rg_st.get("throttled_single_slot"))
    rg_min_iv = float(rg_st.get("min_interval_sec") or 0.0)

    tmp_dir = None
    try:
        tmp_dir = tempfile.mkdtemp(prefix="l25probe_")
        eff_log_path = log_path
        if eff_log_path:
            os.makedirs(os.path.dirname(os.path.abspath(eff_log_path)), exist_ok=True)
        else:
            eff_log_path = os.path.join(tmp_dir, "probe.jsonl")
        # 参数发现（arjun，强制小词表与低并发）
        if k == "param_discovery":
            arjun_dir = os.path.join(PYLIB, "arjun")
            small_wl = os.path.join(arjun_dir, "db", "small.txt")
            if not os.path.isdir(arjun_dir) or not os.path.isfile(small_wl):
                return _res("missing_binary", reason=f"missing_arjun:{arjun_dir}")
            outj = os.path.join(tmp_dir, "arjun_out.json")
            arjun_t = "1" if rg_throttled else "2"
            arjun_d = f"{min(10.0, max(0.2, rg_min_iv)):.2f}" if (rg_throttled or rg_min_iv > 0) else "0.2"
            argv = [
                sys.executable, "-m", "arjun", "-u", url, "-m", eff_method,
                "-t", arjun_t, "-d", arjun_d, "-oJ", outj, "--stable", "-w", small_wl,
            ]
            if hdr_pairs:
                argv += ["--headers", "\n".join(hdr_pairs)]
            iso = run_isolated(
                argv, timeout=eff_timeout, log_path=eff_log_path,
                env_extra={"PYTHONPATH": PYLIB, "HOME": HOME_DIR},
            )
            if iso.get("status") == "timeout":
                return _res("timeout", reason=f"arjun_timeout:{eff_timeout}s")
            blob = re.sub(r"\x1b\[[0-9;]*m", "", f"{iso.get('stdout', '')}\n{iso.get('stderr', '')}")
            params = []
            if os.path.isfile(outj):
                try:
                    with open(outj, encoding="utf-8", errors="replace") as _ofh:
                        loaded = json.loads(_ofh.read(524288))
                    if isinstance(loaded, dict):
                        for v in loaded.values():
                            if isinstance(v, dict):
                                for p in (v.get("params") or ()):
                                    if isinstance(p, str) and re.fullmatch(r"[A-Za-z0-9_.\-]{1,48}", p.strip()):
                                        params.append(p.strip())
                            elif isinstance(v, list):
                                for p in v:
                                    if isinstance(p, str) and re.fullmatch(r"[A-Za-z0-9_.\-]{1,48}", p.strip()):
                                        params.append(p.strip())
                except Exception:                                 # noqa: BLE001
                    pass
            if not params:
                for m in re.findall(r"(?:Found parameter[s]?|params?)\s*:\s*([^\r\n]+)", blob, re.I):
                    for tok in re.split(r"[,\s]+", m.strip()):
                        tok = tok.strip("[]'\"")
                        if re.fullmatch(r"[A-Za-z0-9_.\-]{1,48}", tok):
                            params.append(tok)
            params = sorted(set(params))[:24]
            if iso.get("status") == "error" and not params and "BINARY_NOT_FOUND" in blob:
                return _res("missing_binary", reason="arjun_python_missing")
            summary = (
                f"arjun params={len(params)} ({', '.join(params[:10])})"
                if params else f"arjun status={iso.get('status')} raw={blob[:260]}"
            )
            return _res(
                "ok" if (iso.get("status") == "ok" or params) else "error",
                reason=("ok" if (iso.get("status") == "ok" or params) else f"arjun_rc:{iso.get('rc')}"),
                summary=summary,
                discovered_params=params,
            )

        # 轻量路径探测（ffuf，强制小词表与限速）
        if k == "path_probe":
            exe = _which("ffuf")
            if not exe:
                return _res("missing_binary", reason="missing_ffuf_binary")
            wl = _HOT_OPS_WORDLIST if os.path.isfile(_HOT_OPS_WORDLIST) else WORDLIST
            if not os.path.isfile(wl):
                return _res("missing_binary", reason=f"missing_wordlist:{wl}")
            if "FUZZ" in url:
                fuzz_url = url
            else:
                sp_u = urllib.parse.urlsplit(url)
                base_path = (sp_u.path or "/").rstrip("/") + "/FUZZ"
                fuzz_url = urllib.parse.urlunsplit((sp_u.scheme, sp_u.netloc, base_path, "", ""))
            try:
                check_scope(fuzz_url.replace("FUZZ", "probe"))
            except OutOfScope as exc:
                return _res("blocked", reason=f"out_of_scope:{str(exc)[:140]}")
            except Exception as exc:                              # noqa: BLE001
                return _res("blocked", reason=f"scope_check_failed:{type(exc).__name__}:{str(exc)[:100]}")
            ffuf_t = "3"
            ffuf_rate = "10"
            if rg_throttled or rg_min_iv > 0:
                if rg_throttled:
                    ffuf_t = "1"
                ffuf_rate = str(max(1, min(10, int(1.0 / max(0.05, rg_min_iv)))))
            argv = [
                exe, "-u", fuzz_url, "-w", wl, "-mc", "200,301,302,403",
                "-s", "-t", ffuf_t, "-rate", ffuf_rate, "-timeout", "5", "-noninteractive",
            ]
            for hp in hdr_pairs[:10]:
                argv += ["-H", hp]
            os.makedirs(FUHOME, exist_ok=True)
            iso = run_isolated(
                argv, timeout=eff_timeout, log_path=eff_log_path,
                env_extra={"HOME": FUHOME},
            )
            if iso.get("status") == "timeout":
                return _res("timeout", reason=f"ffuf_timeout:{eff_timeout}s")
            out_txt = str(iso.get("stdout") or "")
            paths = []
            for ln in out_txt.splitlines():
                s = ln.strip()
                if s and not s.startswith("["):
                    paths.append(s[:160])
            paths = list(dict.fromkeys(paths))[:24]
            if iso.get("status") == "error" and "BINARY_NOT_FOUND" in str(iso.get("stderr") or ""):
                return _res("missing_binary", reason="ffuf_binary_not_found")
            summary = (
                f"ffuf hits={len(paths)} ({', '.join(paths[:8])})"
                if paths else f"ffuf hits=0 status={iso.get('status')} {str(iso.get('stderr') or '')[:180]}"
            )
            return _res(
                "ok" if (iso.get("status") == "ok" or paths) else "error",
                reason=("ok" if (iso.get("status") == "ok" or paths) else f"ffuf_rc:{iso.get('rc')}"),
                summary=summary,
                discovered_paths=paths,
            )

        # SQLi 受限验证（sqlmap，level=1, risk=1, threads<=2）
        if not os.path.isfile(SQLMAP):
            return _res("missing_binary", reason=f"missing_sqlmap:{SQLMAP}")
        sqlmap_out_dir = os.path.join(tmp_dir, "sqlmap_out")
        os.makedirs(sqlmap_out_dir, exist_ok=True)
        sqlmap_threads = "1" if (rg_throttled or rg_min_iv > 0) else "2"
        argv = [
            sys.executable, SQLMAP, "-u", url, "--batch",
            "--level", "1", "--risk", "1", "--threads", sqlmap_threads,
            "--timeout", "6", "--retries", "1", "--output-dir", sqlmap_out_dir,
        ]
        if rg_throttled or rg_min_iv > 0:
            argv += ["--delay", f"{min(10.0, max(0.1, float(rg_min_iv))):.2f}"]
        if hdr_str:
            argv += ["--headers", hdr_str]
        if cookie_str:
            argv += ["--cookie", cookie_str]
        iso = run_isolated(argv, timeout=eff_timeout, log_path=eff_log_path)
        if iso.get("status") == "timeout":
            return _res("timeout", reason=f"sqlmap_timeout:{eff_timeout}s")
        blob = f"{iso.get('stdout', '')}\n{iso.get('stderr', '')}"
        not_inj = bool(re.search(r"all tested parameters do not appear to be injectable|does not seem to be injectable", blob, re.I))
        inj = bool(not not_inj and re.search(r"Parameter:.*is vulnerable|the following injection point", blob, re.I))
        lines = [ln.strip() for ln in blob.splitlines() if re.search(r"Parameter:|Type:|Title:|injectable|vulnerable", ln, re.I)]
        compact = " | ".join(lines[:6]) if lines else blob[:280]
        return _res(
            "ok" if iso.get("status") == "ok" or inj else "error",
            reason=("ok" if (iso.get("status") == "ok" or inj) else f"sqlmap_rc:{iso.get('rc')}"),
            summary=f"sqlmap verified={inj}: {compact}",
            verified=inj,
        )
    except Exception as exc:                                      # noqa: BLE001
        return _res("error", reason=f"probe_exception:{type(exc).__name__}:{str(exc)[:120]}")
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)


run_bounded_ext_probe = run_l25_tool_probe
