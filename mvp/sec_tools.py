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


# katana：爬虫端点发现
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
            try:
                check_scope(u)
            except Exception:                                    # noqa: BLE001
                continue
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


SPECS = [KATANA_SPEC, JSLUICE_SPEC, DNSX_SPEC]
HANDLERS = {
    "run_katana": run_katana,
    "run_jsluice": run_jsluice,
    "run_dnsx": run_dnsx,
}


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
