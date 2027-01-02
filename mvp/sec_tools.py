#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""外部安全工具封装（katana / jsluice / dnsx / 进程组隔离执行 / L2.5 受控探测）。"""
import json, os, re, shlex, shutil, signal, subprocess, sys, tempfile, time, urllib.parse, uuid
import audit as _audit
import rate_breaker as _rate_breaker
from http_common import fetch_guarded as _fetch_guarded

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

def _resolve_tools_dir() -> str:
    if (env_dir := os.environ.get("PARALLAX_TOOLS_DIR")):
        return os.path.abspath(env_dir)
    local, parent = os.path.join(ROOT, "tools"), os.path.join(os.path.dirname(ROOT), "tools")
    return parent if (not os.path.isdir(os.path.join(local, "bin")) and os.path.isdir(os.path.join(parent, "bin"))) else local

TOOLS_DIR = _resolve_tools_dir()
BIN, PYLIB, SQLMAP = os.path.join(TOOLS_DIR, "bin"), os.path.join(TOOLS_DIR, "pylib"), os.path.join(TOOLS_DIR, "sqlmap", "sqlmap.py")
WORDLIST, _HOT_OPS_WORDLIST = os.path.join(ROOT, "knowledge", "wordlists", "common-paths.txt"), os.path.join(ROOT, "knowledge", "wordlists", "hot-ops.txt")
FUHOME, HOME_DIR = os.path.join(TOOLS_DIR, "fuhome"), os.path.join(TOOLS_DIR, "home")
DEFAULT_TIMEOUT, MAX_OUTPUT, _PROXY_DEFAULT, ISOLATED_DIR_NAME, ISOLATED_OUTPUT_BYTES = 180, 1800, "", "tasks", 8 * 1024
_HDR_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*$")

def proxy_url():
    return (os.environ.get("FX_PROXY") or _PROXY_DEFAULT).strip()

def _subproc_env(*, proxy=False, env_extra=None) -> dict:
    env = {k: v for k, v in os.environ.items() if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
    env["NO_PROXY"] = "*"
    if proxy:
        if (px := proxy_url()):
            env["HTTP_PROXY"] = env["HTTPS_PROXY"] = px
        env.pop("NO_PROXY", None)
    if env_extra:
        try:
            env.update(env_extra)
        except (TypeError, ValueError) as exc:
            raise ValueError("env_extra 必须是可更新的环境变量映射") from exc
    return env

def _run(argv, timeout=DEFAULT_TIMEOUT, env_extra=None, cwd=None, proxy=False, input_text=None, input_bytes=None):
    env = _subproc_env(proxy=proxy, env_extra=env_extra)
    stdin_raw = input_bytes if input_bytes is not None else (input_text.encode() if input_text is not None else None)
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, env=env, cwd=cwd or ROOT, **({"input": stdin_raw} if stdin_raw is not None else {}))
        return p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace"), p.returncode
    except subprocess.TimeoutExpired:
        return "", "TIMEOUT", -1
    except FileNotFoundError:
        return "", "BINARY_NOT_FOUND: %s" % argv[0], -2
    except Exception as e:
        return "", "%s: %s" % (type(e).__name__, str(e)[:120]), -3

def _which(name, extra_paths=()):
    for d in (BIN, *extra_paths, *os.environ.get("PATH", "").split(os.pathsep)):
        if d and os.path.exists(p := os.path.join(d, name)) and os.access(p, os.X_OK):
            return p
    return None

def _clip(s, n=MAX_OUTPUT):
    s = s or ""
    return s if len(s) <= n else s[:n] + "…[TRUNCATED]"

def _fmt_hdr_kv(d, sep, joiner, err_cls, banned=()):
    if not isinstance(d, dict) or len(d) > 20:
        raise err_cls("headers/cookie 必须是最多 20 项的对象")
    out = []
    for k, v in d.items():
        if not isinstance(k, str) or not _HDR_NAME_RE.fullmatch(k) or k.lower() in banned:
            raise err_cls(("不允许设置 %s" % k) if (isinstance(k, str) and k.lower() in banned) else ("非法头名: %r" % (k,)))
        vs = str(v)
        if re.search(r"[\r\n]", vs):
            raise err_cls("头值 %s 含换行，拒绝" % k)
        out.append("%s%s%s" % (k, sep, vs))
    s2 = joiner.join(out)
    if len(s2) > 4000:
        raise err_cls("headers/cookie 序列化后过长")
    return s2


def run_katana(args):
    from tools import BadArg, check_scope
    target = (args.get("target") or "").strip()
    if not target:
        raise BadArg("target 必填")
    check_scope(target)
    exe = _which("katana")
    if not exe:
        return {"error": "katana 未安装"}
    dep = args.get("depth", 2)
    dep = 2 if isinstance(dep, bool) or not isinstance(dep, int) else max(1, min(dep, 4))
    os.makedirs(HOME_DIR, exist_ok=True)
    argv = [exe, "-u", target, "-silent", "-no-color", "-d", str(dep), "-c", "3", "-timeout", "5", "-rl", "20", *(["-jc"] if args.get("js", True) is not False else [])]
    out, err, rc = _run(argv, timeout=180, env_extra={"HOME": HOME_DIR})
    urls = sorted({l.strip() for l in out.splitlines() if l.strip().startswith("http")})
    return {"target": target, "url_count": len(urls), "urls": urls[:80],
            **({"dropped": len(urls) - 80} if len(urls) > 80 else {}), **({"error": _clip(err, 200)} if rc != 0 and not urls else {})}


def run_jsluice(args):
    from tools import BadArg, check_scope
    import js_analysis as _ja
    exe = _which("jsluice")
    if not exe:
        return {"error": "jsluice 未安装"}
    js_url, page = (args.get("js_url") or "").strip(), (args.get("url") or "").strip()
    if not js_url and not page:
        raise BadArg("url 或 js_url 至少给一个")
    check_scope(js_url or page)
    if js_url:
        scripts = [js_url]
    else:
        try:
            html = _fetch_guarded(page, check_scope).decode("utf-8", "replace")
        except Exception as e:
            return {"error": "抓页面失败: %s" % str(e)[:100]}
        scripts = []
        for u in _ja._parse_scripts(html, page):
            try:
                check_scope(u)
                scripts.append(u)
            except Exception:                                    # noqa: BLE001
                continue
        scripts = scripts[:8]
    if not scripts:
        return {"url": page, "js_count": 0, "urls": [], "secrets": [], "note": "页面没有引用 JS，或无外部脚本"}
    all_urls, all_secrets = [], []
    for js in scripts:
        try:
            raw = _fetch_guarded(js, check_scope)
        except Exception:
            continue
        urls, _ = _ja._jsluice(exe, "urls", raw)
        secs, _ = _ja._jsluice(exe, "secrets", raw)
        all_urls.extend(u[:200] for u in urls if isinstance(u, str) and u)
        all_secrets.extend(s["value"][:200] for s in secs if isinstance(s, dict) and s.get("value"))
    return {"page": page or None, "js_count": len(scripts), "url_count": len(set(all_urls)), "urls": sorted(set(all_urls))[:60],
            "secret_count": len(set(all_secrets)), "secrets": sorted(set(all_secrets))[:20]}


def run_dnsx(args):
    from tools import BadArg, check_scope
    import parsers
    targets, domain = args.get("targets"), (args.get("domain") or "").strip()
    targets = [targets] if isinstance(targets, str) else (targets or ([domain] if domain else None))
    if not isinstance(targets, list) or not targets or len(targets) > 50:
        raise BadArg("targets 最多 50 个" if isinstance(targets, list) and len(targets) > 50 else "domain 或 targets 至少给一个")
    clean, skipped = [], []
    for t in targets:
        if (host := re.sub(r"^https?://", "", str(t).strip().lower()).split("/")[0]):
            try:
                check_scope("http://%s/" % host)
                clean.append(host)
            except Exception:                                    # noqa: BLE001
                skipped.append(host)
    if not clean:
        raise BadArg("没有合法主机（%d 个越界已跳过，检查作用域或加 --scope-wildcard）" % len(skipped))
    rtypes = str(args.get("record_types") or "a").lower()
    if not re.fullmatch(r"[a-z,]{1,20}", rtypes):
        raise BadArg("record_types 只允许字母和逗号")
    exe = _which("dnsx", extra_paths=(os.path.expanduser("~/go/bin"),)) or "dnsx"
    argv = [exe, "-silent", "-resp", *(f"-{rt.strip()}" for rt in rtypes.split(",") if rt.strip() in ("a", "aaaa", "cname", "mx", "ns", "txt"))]
    out, err, rc = _run(argv, timeout=90, input_text="\n".join(clean) + "\n")
    if rc != 0 and not out:
        return {"error": (err or "")[:200], "tested": len(clean)}
    res = parsers.parse_dnsx(out)
    res.update(tested=len(clean), not_resolved=max(0, len(clean) - res.get("count", 0)))
    if skipped:
        res.update(skipped_out_of_scope=len(skipped), skipped_sample=skipped[:5])
    return res


KATANA_SPEC = {"type": "function", "function": {"name": "run_katana", "description": "用 katana 爬取目标，自动发现页面链接、表单动作与 API 端点，返回发现的 URL 列表。", "parameters": {"type": "object", "properties": {"target": {"type": "string", "description": "起始 URL"}, "depth": {"type": "integer", "description": "爬取深度（默认 2，上限 4）"}, "js": {"type": "boolean", "description": "是否解析 JS 里出现的路径（默认 true）"}}, "required": ["target"]}}}
JSLUICE_SPEC = {"type": "function", "function": {"name": "run_jsluice", "description": "抓取页面引用的 JS 或指定 js_url，用 jsluice 提取接口路径、URL 与疑似密钥。", "parameters": {"type": "object", "properties": {"url": {"type": "string", "description": "页面 URL"}, "js_url": {"type": "string", "description": "直接指定某个 JS 文件 URL"}}, "required": []}}}
DNSX_SPEC = {"type": "function", "function": {"name": "run_dnsx", "description": "只读 DNS 解析验证主机存活与记录（默认 a；可选 a,aaaa,cname）。", "parameters": {"type": "object", "properties": {"domain": {"type": "string", "description": "单个域名"}, "targets": {"type": "array", "items": {"type": "string"}, "description": "主机列表（最多 50）"}, "record_types": {"type": "string", "description": "记录类型，默认 a；可给 a,aaaa,cname"}}, "required": []}}}
SPECS = [KATANA_SPEC, JSLUICE_SPEC, DNSX_SPEC]
HANDLERS = {"run_katana": run_katana, "run_jsluice": run_jsluice, "run_dnsx": run_dnsx}


def _isolated_result_path(task_id, log_path=None):
    if not isinstance(task_id, str) or not task_id.strip():
        raise ValueError("task_id 必须是非空字符串")
    if task_id in (".", "..") or os.path.basename(task_id) != task_id or any(c in task_id for c in ("/", "\\", "\x00")):
        raise ValueError("task_id 不能包含路径分隔符或特殊路径")
    if log_path is None:
        log_dir = os.path.join(HERE, "logs")
    else:
        try:
            path = os.fspath(log_path)
        except TypeError as exc:
            raise ValueError("log_path 必须是 .jsonl 文件路径") from exc
        if not isinstance(path, str) or not path.endswith(".jsonl") or os.path.basename(path) == ".jsonl":
            raise ValueError("log_path 必须是 .jsonl 文件路径")
        log_dir = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(log_dir):
        raise FileNotFoundError("审计日志目录不存在: %s" % log_dir)
    return os.path.join(log_dir, ISOLATED_DIR_NAME, task_id, "result.json")


def _isolated_clip(text):
    raw = (text or "").encode("utf-8", "replace")
    return (text or "", False) if len(raw) <= ISOLATED_OUTPUT_BYTES else (raw[:ISOLATED_OUTPUT_BYTES].decode("utf-8", "ignore"), True)


def _kill_isolated_group(process):
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            process.kill()
        except Exception:
            pass


def run_isolated(argv, *, timeout=120, task_id=None, log_path=None, env_extra=None, cwd=None, proxy=False) -> dict:
    if isinstance(argv, str):
        argv = shlex.split(argv)
    elif isinstance(argv, (list, tuple)):
        argv = list(argv)
    else:
        raise ValueError("argv 必须是命令字符串或字符串列表")
    if not argv or not all(isinstance(a, str) for a in argv) or not argv[0].strip() or any("\x00" in a for a in argv):
        raise ValueError("argv 必须是非空、无 NUL 的字符串命令")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (0 < timeout < float("inf")):
        raise ValueError("timeout 必须是有限的正数")
    if task_id is None:
        prog = re.sub(r"[^A-Za-z0-9_.-]+", "-", os.path.basename(argv[0])).strip(".") or "task"
        task_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{prog}-{uuid.uuid4().hex[:4]}"
    result_path = _isolated_result_path(task_id, log_path)
    started_at, started = time.strftime("%Y-%m-%dT%H:%M:%S"), time.monotonic()
    try:
        os.makedirs(os.path.dirname(result_path), exist_ok=True)
    except Exception as exc:
        return {"task_id": task_id, "status": "error", "rc": None, "stdout": "",
                "stderr": f"RESULT_DIR_ERROR: {type(exc).__name__}: {str(exc)[:160]}"[:ISOLATED_OUTPUT_BYTES],
                "seconds": round(time.monotonic() - started, 6), "result_path": result_path, "truncated": False}
    env = _subproc_env(proxy=proxy, env_extra=env_extra)
    process, raw_out, raw_err, rc, status = None, b"", b"", None, "error"
    try:
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd or ROOT, start_new_session=True)
        try:
            raw_out, raw_err = process.communicate(timeout=timeout)
            rc, status = process.returncode, ("ok" if process.returncode == 0 else "error")
        except subprocess.TimeoutExpired:
            status = "timeout"
            _kill_isolated_group(process)
            raw_out, raw_err = process.communicate()
            process.wait()
            rc = process.returncode
    except FileNotFoundError:
        rc, raw_err = -2, f"BINARY_NOT_FOUND: {argv[0]}".encode("utf-8")
    except Exception as exc:
        rc, raw_err = -3, f"{type(exc).__name__}: {str(exc)[:160]}".encode("utf-8", "replace")
        if process is not None:
            _kill_isolated_group(process)
            try:
                process.wait(timeout=5)
            except Exception:
                pass
    stdout = raw_out.decode("utf-8", "replace") if isinstance(raw_out, bytes) else str(raw_out or "")
    stderr = raw_err.decode("utf-8", "replace") if isinstance(raw_err, bytes) else str(raw_err or "")
    if status == "timeout":
        stderr += ("\n" if stderr else "") + f"TIMEOUT: {timeout}s"
    stdout, out_cut = _isolated_clip(stdout)
    stderr, err_cut = _isolated_clip(stderr)
    truncated, seconds = (out_cut or err_cut), round(time.monotonic() - started, 6)
    try:
        tmp_path = result_path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump({"task_id": task_id, "argv": argv, "status": status, "rc": rc, "stdout": stdout, "stderr": stderr, "seconds": seconds, "started_at": started_at}, fh, ensure_ascii=False, indent=2)
        os.replace(tmp_path, result_path)
    except Exception as exc:
        status = "error"
        stderr, more_cut = _isolated_clip(stderr + ("\n" if stderr else "") + f"RESULT_WRITE_ERROR: {type(exc).__name__}: {str(exc)[:120]}")
        truncated = truncated or more_cut
    return {"task_id": task_id, "status": status, "rc": rc, "stdout": stdout, "stderr": stderr, "seconds": seconds, "result_path": result_path, "truncated": truncated}


_L25_TOOL_BY_KIND = {"param_discovery": "arjun", "path_probe": "ffuf", "jwt_offline": "check_jwt", "sqli_verify": "sqlmap"}


def _clip_strict(text: str, max_chars: int = 600) -> str:
    s = str(text or "").strip()
    if max_chars <= 0 or len(s) <= max_chars:
        return "" if max_chars <= 0 else s
    suf = "…[TRUNCATED]"
    return s[:max_chars] if max_chars <= len(suf) else s[:max_chars - len(suf)] + suf


def _prep_l25_arjun(ctx: dict):
    arjun_dir, small_wl = os.path.join(PYLIB, "arjun"), os.path.join(PYLIB, "arjun", "db", "small.txt")
    if not os.path.isdir(arjun_dir) or not os.path.isfile(small_wl):
        return None, None, None, ("missing_binary", f"missing_arjun:{arjun_dir}")
    outj = os.path.join(ctx["tmp_dir"], "arjun_out.json")
    delay = f"{min(10.0, max(0.2, ctx['min_iv'])):.2f}" if (ctx["throttled"] or ctx["min_iv"] > 0) else "0.2"
    argv = [sys.executable, "-m", "arjun", "-u", ctx["url"], "-m", ctx["method"], "-t", ("1" if ctx["throttled"] else "2"),
            "-d", delay, "-oJ", outj, "--stable", "-w", small_wl, *(["--headers", "\n".join(ctx["hdr_pairs"])] if ctx["hdr_pairs"] else [])]

    def _parse(iso):
        blob = re.sub(r"\x1b\[[0-9;]*m", "", f"{iso.get('stdout', '')}\n{iso.get('stderr', '')}")
        params = []
        if os.path.isfile(outj):
            try:
                loaded = json.loads(open(outj, encoding="utf-8", errors="replace").read(524288))
                for v in (loaded.values() if isinstance(loaded, dict) else ()):
                    seq = (v.get("params") or ()) if isinstance(v, dict) else (v if isinstance(v, list) else ())
                    params.extend(p.strip() for p in seq if isinstance(p, str) and re.fullmatch(r"[A-Za-z0-9_.\-]{1,48}", p.strip()))
            except Exception:                                     # noqa: BLE001
                pass
        if not params:
            for m in re.findall(r"(?:Found parameter[s]?|params?)\s*:\s*([^\r\n]+)", blob, re.I):
                params.extend(t for raw in re.split(r"[,\s]+", m.strip()) if re.fullmatch(r"[A-Za-z0-9_.\-]{1,48}", (t := raw.strip("[]'\""))))
        params = sorted(set(params))[:24]
        if iso.get("status") == "error" and not params and "BINARY_NOT_FOUND" in blob:
            return "missing_binary", {"reason": "arjun_python_missing"}
        ok = iso.get("status") == "ok" or bool(params)
        return ("ok" if ok else "error"), {
            "reason": "ok" if ok else f"arjun_rc:{iso.get('rc')}", "discovered_params": params,
            "summary": f"arjun params={len(params)} ({', '.join(params[:10])})" if params else f"arjun status={iso.get('status')} raw={blob[:260]}",
        }

    return argv, {"PYTHONPATH": PYLIB, "HOME": HOME_DIR}, _parse, None


def _prep_l25_ffuf(ctx: dict):
    exe = _which("ffuf")
    if not exe:
        return None, None, None, ("missing_binary", "missing_ffuf_binary")
    wl = _HOT_OPS_WORDLIST if os.path.isfile(_HOT_OPS_WORDLIST) else WORDLIST
    if not os.path.isfile(wl):
        return None, None, None, ("missing_binary", f"missing_wordlist:{wl}")
    sp = urllib.parse.urlsplit(ctx["url"])
    fuzz_url = ctx["url"] if "FUZZ" in ctx["url"] else urllib.parse.urlunsplit((sp.scheme, sp.netloc, (sp.path or "/").rstrip("/") + "/FUZZ", "", ""))
    try:
        ctx["check_scope"](fuzz_url.replace("FUZZ", "probe"))
    except ctx["OutOfScope"] as exc:
        return None, None, None, ("blocked", f"out_of_scope:{str(exc)[:140]}")
    except Exception as exc:                                      # noqa: BLE001
        return None, None, None, ("blocked", f"scope_check_failed:{type(exc).__name__}:{str(exc)[:100]}")
    ffuf_rate = str(max(1, min(10, int(1.0 / max(0.05, ctx["min_iv"]))))) if (ctx["throttled"] or ctx["min_iv"] > 0) else "10"
    argv = [exe, "-u", fuzz_url, "-w", wl, "-mc", "200,301,302,403", "-s", "-t", ("1" if ctx["throttled"] else "3"),
            "-rate", ffuf_rate, "-timeout", "5", "-noninteractive", *(x for hp in ctx["hdr_pairs"][:10] for x in ("-H", hp))]
    os.makedirs(FUHOME, exist_ok=True)

    def _parse(iso):
        paths = list(dict.fromkeys(s[:160] for ln in str(iso.get("stdout") or "").splitlines() if (s := ln.strip()) and not s.startswith("[")))[:24]
        if iso.get("status") == "error" and "BINARY_NOT_FOUND" in str(iso.get("stderr") or ""):
            return "missing_binary", {"reason": "ffuf_binary_not_found"}
        ok = iso.get("status") == "ok" or bool(paths)
        return ("ok" if ok else "error"), {
            "reason": "ok" if ok else f"ffuf_rc:{iso.get('rc')}", "discovered_paths": paths,
            "summary": f"ffuf hits={len(paths)} ({', '.join(paths[:8])})" if paths else f"ffuf hits=0 status={iso.get('status')} {str(iso.get('stderr') or '')[:180]}",
        }

    return argv, {"HOME": FUHOME}, _parse, None


def _prep_l25_sqlmap(ctx: dict):
    if not os.path.isfile(SQLMAP):
        return None, None, None, ("missing_binary", f"missing_sqlmap:{SQLMAP}")
    out_dir = os.path.join(ctx["tmp_dir"], "sqlmap_out")
    os.makedirs(out_dir, exist_ok=True)
    slow = ctx["throttled"] or ctx["min_iv"] > 0
    argv = [sys.executable, SQLMAP, "-u", ctx["url"], "--batch", "--level", "1", "--risk", "1",
            "--threads", ("1" if slow else "2"), "--timeout", "6", "--retries", "1", "--output-dir", out_dir,
            *(["--delay", f"{min(10.0, max(0.1, float(ctx['min_iv']))):.2f}"] if slow else []),
            *(["--headers", ctx["hdr_str"]] if ctx["hdr_str"] else []), *(["--cookie", ctx["cookie_str"]] if ctx["cookie_str"] else [])]

    def _parse(iso):
        blob = f"{iso.get('stdout', '')}\n{iso.get('stderr', '')}"
        not_inj = bool(re.search(r"all tested parameters do not appear to be injectable|does not seem to be injectable", blob, re.I))
        inj = bool(not not_inj and re.search(r"Parameter:.*is vulnerable|the following injection point", blob, re.I))
        lines = [ln.strip() for ln in blob.splitlines() if re.search(r"Parameter:|Type:|Title:|injectable|vulnerable", ln, re.I)]
        ok = iso.get("status") == "ok" or inj
        return ("ok" if ok else "error"), {
            "reason": "ok" if ok else f"sqlmap_rc:{iso.get('rc')}", "verified": inj,
            "summary": f"sqlmap verified={inj}: {' | '.join(lines[:6]) if lines else blob[:280]}",
        }

    return argv, None, _parse, None


_L25_SUBPROC_SPECS = {"param_discovery": ("arjun", _prep_l25_arjun), "path_probe": ("ffuf", _prep_l25_ffuf), "sqli_verify": ("sqlmap", _prep_l25_sqlmap)}


def run_l25_tool_probe(
    kind: str, target_url: str, *, method: str = "GET", headers: dict | None = None,
    cookies: dict | None = None, token: str | None = None, extra_secrets: list[str] | None = None,
    log_path: str | None = None, timeout: int = 45,
) -> dict:
    t0, k = time.monotonic(), str(kind or "").strip().lower()
    tool_name = _L25_TOOL_BY_KIND.get(k, k or "unknown")

    def _res(status: str, *, reason: str, summary: str = "", discovered_params=None, discovered_paths=None, jwt_result=None, verified: bool = False) -> dict:
        eff_reason = str(reason or ("ok" if status == "ok" else status))
        return {
            "tool": tool_name, "status": status, "reason": eff_reason,
            "summary": _clip_strict(str(_audit.redact_value(summary or eff_reason)), 600),
            "discovered_params": list(discovered_params or []), "discovered_paths": list(discovered_paths or []),
            "jwt_result": jwt_result, "verified": bool(verified), "elapsed_sec": round(max(0.0, time.monotonic() - t0), 3),
        }

    if os.environ.get("FX_L25_EXT_TOOLS", "1").strip() == "0":
        return _res("skipped", reason="l25_ext_tools_disabled")
    if k not in _L25_TOOL_BY_KIND:
        return _res("skipped", reason=f"unknown_probe_kind:{k}")
    if k == "jwt_offline":
        tok = str(token or "").strip()
        if not tok:
            return _res("skipped", reason="missing_jwt_token")
        try:
            res = __import__("server_sec").check_jwt({"token": tok, "extra_secrets": [str(s) for s in (extra_secrets or ()) if isinstance(s, str) and s.strip()][:32]})
        except Exception as exc:                                  # noqa: BLE001
            return _res("error", reason=f"jwt_check_failed:{type(exc).__name__}")
        if not isinstance(res, dict) or res.get("error"):
            return _res("error", reason="jwt_invalid_result_type" if not isinstance(res, dict) else f"jwt_error:{str(res['error'])[:120]}", jwt_result=res if isinstance(res, dict) else None)
        verdict = str(res.get("verdict") or "ok")
        return _res("ok", reason="ok", jwt_result=res, verified=(verdict == "bad" or bool(res.get("matched_derived_secret"))),
                    summary=f"jwt alg={res.get('alg', '?')} verdict={verdict} secret_src={res.get('secret_source') or 'none'} conclusion={str(res.get('conclusion') or '')[:240]}")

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

    hdr_str, cookie_str, hdr_pairs = "", "", []
    try:
        if headers is not None:
            hdr_str = _fmt_hdr_kv(headers, ": ", "\n", BadArg, banned={"host"})
            hdr_pairs.extend(f"{hk}: {hv}" for hk, hv in headers.items())
        if cookies is not None and (cookie_str := _fmt_hdr_kv(cookies, "=", "; ", BadArg)):
            hdr_pairs.append(f"Cookie: {cookie_str}")
    except BadArg as exc:
        return _res("blocked", reason=f"invalid_headers:{str(exc)[:140]}")

    if isinstance(timeout, bool):
        return _res("blocked", reason="invalid_timeout")
    try:
        eff_timeout = 45 if timeout is None else max(1, min(45, int(timeout)))
    except (TypeError, ValueError, OverflowError):
        return _res("blocked", reason="invalid_timeout")
    rg_st = _rate_breaker.read_origin_guard_state(url.replace("FUZZ", "probe"), log_path=log_path)
    if rg_st.get("exhausted"):
        return _res("blocked", reason="rate_guard_circuit_open")

    tmp_dir = None
    try:
        tmp_dir = tempfile.mkdtemp(prefix="l25probe_")
        if log_path:
            os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        tag, prep_fn = _L25_SUBPROC_SPECS[k]
        argv, env_extra, parse_fn, early_err = prep_fn({
            "url": url, "method": "POST" if str(method or "GET").strip().upper() == "POST" else "GET",
            "hdr_str": hdr_str, "cookie_str": cookie_str, "hdr_pairs": hdr_pairs, "tmp_dir": tmp_dir,
            "throttled": bool(rg_st.get("throttled_single_slot")), "min_iv": float(rg_st.get("min_interval_sec") or 0.0),
            "check_scope": check_scope, "OutOfScope": OutOfScope,
        })
        if early_err:
            return _res(early_err[0], reason=early_err[1])
        iso = run_isolated(argv, timeout=eff_timeout, log_path=log_path or os.path.join(tmp_dir, "probe.jsonl"), env_extra=env_extra)
        if iso.get("status") == "timeout":
            return _res("timeout", reason=f"{tag}_timeout:{eff_timeout}s")
        st_out, fields = parse_fn(iso)
        return _res(st_out, **fields)
    except Exception as exc:                                      # noqa: BLE001
        return _res("error", reason=f"probe_exception:{type(exc).__name__}:{str(exc)[:120]}")
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)
