#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""五层安全测试流水线统一 CLI 入口与状态机编排器（new / l0..l5 / all / resume / status / copilot）。"""
import argparse, json, os, re, shlex, sys, time, urllib.parse  # noqa: E401

HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(HERE)
for _p in (HERE, os.path.join(_ROOT, "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth, authz_queue, budget, cli_ui, copilot_ingest, copilot_worker  # noqa: E402,E401
import l0_recon, l1_plan, l2_execute, l25_escalate, l4_review, l5_report, oob_listener, state  # noqa: E402,E401
import parsers as _parsers          # noqa: E402
import rate_breaker as _rate_breaker  # noqa: E402

LAYER_ORDER = ["l0", "l1", "l2", "l25", "l4", "l5"]
_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smh]?)\s*$", re.I)
_ESC_TASK_RE = re.compile(r"^(.*)-(?:esc|piv)(\d+)\Z")
_RAW_HTTP_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/\d", re.I)
_ESC_AUTH_RESTRICTION_KEYS = (
    "anonymous", "identity_id", "pin_session", "requires_auth",
    "identity_requirement", "auth_requirement", "requirements",
)

def last_run_pointer_path() -> str:
    explicit = os.environ.get("PARALLAX_LAST_RUN_FILE")
    return os.path.abspath(explicit) if explicit else os.path.join(_ROOT, ".parallax-last-run")

def record_last_run(rundir: str) -> None:
    if not rundir:
        return
    ptr = last_run_pointer_path()
    try:
        if os.path.dirname(ptr):
            os.makedirs(os.path.dirname(ptr), exist_ok=True)
        tmp = f"{ptr}.{os.getpid()}.tmp"
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
            fh.write(os.path.abspath(rundir) + "\n")
        os.replace(tmp, ptr)
    except OSError:
        pass

def parse_duration_seconds(raw, *, source: str = "--add-time") -> float:
    if raw is None or isinstance(raw, bool) or not (m := _DURATION_RE.match(str(raw).strip())):
        raise ValueError(f"{source} 格式无效：{raw!r}（示例：600、300s、10m、1h）")
    unit = m.group(2).lower()
    secs = float(m.group(1)) * (3600.0 if unit == "h" else (60.0 if unit == "m" else 1.0))
    if secs <= 0:
        raise ValueError(f"{source} 必须大于 0：{raw!r}")
    return secs

def _print_run_summary(rundir: str, *, status: str, elapsed_sec: float, deferred: int) -> None:
    eps, tasks = state.read(rundir, "l0"), state.read(rundir, "l1")
    task_counts: dict[str, int] = {}
    for t in (tasks if isinstance(tasks, list) else ()):
        if isinstance(t, dict):
            st = str(t.get("status") or "unknown")
            task_counts[st] = task_counts.get(st, 0) + 1
    l5_meta = state.read(rundir, "l5_meta")
    auto_cnt = l5_meta.get("auto_confirmed_count") if isinstance(l5_meta, dict) else None
    if not isinstance(auto_cnt, int) or isinstance(auto_cnt, bool):
        auto_cnt = sum(1 for f in (state.read(rundir, "l2_findings") or ()) if isinstance(f, dict) and f.get("assert_tier") == "T3")
    pending_cards = sum(
        1 for c in (state.read(rundir, "authz_queue") or ())
        if isinstance(c, dict) and not (isinstance(c.get("human_decision"), dict) and c["human_decision"].get("verdict"))
        and str(c.get("queue_state") or "needs_confirm") == "needs_confirm"
    )
    cli_ui.render_run_summary(
        rundir, status=status, elapsed_sec=elapsed_sec, endpoints=len(eps) if isinstance(eps, list) else 0,
        task_counts=task_counts, auto_confirmed=int(auto_cnt or 0), review_pending=pending_cards,
        deferred=deferred, report_path=os.path.join(rundir, "report.md"),
    )

def _resume_hint(rundir, layer, *, extra_args=None):
    extra = (" " + " ".join(shlex.quote(str(a)) for a in extra_args)) if extra_args else ""
    return f"续跑：python pipeline/run.py {layer} --rundir {shlex.quote(str(rundir))}{extra}"

def _run_layer(name, fn, rundir, *, resume_extra=None, **kwargs):
    cli_ui.render_layer_start(name)
    t0 = time.time()
    meta = state.read(rundir, "meta")
    meta_cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
    layer_prof = _parsers.normalize_profile(kwargs.get("profile") or meta_cfg.get("profile") or "blackbox")
    layer_freg = kwargs.get("flag_regex") if kwargs.get("flag_regex") is not None else meta_cfg.get("flag_regex")
    try:
        with _parsers.runtime_profile(layer_prof, flag_regex=layer_freg):
            result = fn(rundir, **kwargs)
    except Exception as e:                                        # noqa: BLE001
        state.record_error(rundir, name, e)
        cli_ui.render_layer_fail(name, time.time() - t0, e, os.path.join(rundir, "errors", f"{name}.error.json"), _resume_hint(rundir, name, extra_args=resume_extra))
        return None
    if not (isinstance(result, dict) and result.get("enabled") is False):
        state.clear_error(rundir, name)
    cli_ui.render_layer_done(name, time.time() - t0, result)
    return result

def _parse_scope_ports(raw):
    if not raw:
        return None
    ports: list[int] = []
    for s in (item.strip() for item in str(raw).split(",") if item.strip()):
        try:
            p = int(s)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"非法端口：{s!r}") from exc
        if not (1 <= p <= 65535):
            raise argparse.ArgumentTypeError(f"端口超出范围 1..65535：{p}")
        if p not in ports:
            ports.append(p)
    return ports or None

def _parse_budget_arg(raw, unit: str, source: str) -> float:
    try:
        secs = budget.parse_budget_seconds(raw, unit=unit, source=source)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return 0.0 if secs is None else (secs / 60.0 if unit == "minutes" else secs)

def _parse_budget_seconds_arg(raw):
    return _parse_budget_arg(raw, "seconds", "--time-budget")

def _parse_budget_minutes_arg(raw):
    return _parse_budget_arg(raw, "minutes", "--time-budget-minutes")

def _budget_sec_from_args(args):
    secs_raw, mins_raw = getattr(args, "time_budget", None), getattr(args, "time_budget_minutes", None)
    if secs_raw is not None and mins_raw is not None:
        raise ValueError("--time-budget 与 --time-budget-minutes 不能同时传入")
    for raw_v, unit, src in ((secs_raw, "seconds", "--time-budget"), (mins_raw, "minutes", "--time-budget-minutes")):
        if raw_v is not None:
            secs = budget.parse_budget_seconds(raw_v, unit=unit, source=src)
            return 0.0 if secs is None else secs
    return None

def resolve_cli_profile(args, *, default=None):
    use_bb, use_ctf = bool(getattr(args, "blackbox", False)), bool(getattr(args, "ctf", False))
    raw_prof = getattr(args, "profile", None)
    prof = str(raw_prof).strip().lower() if raw_prof is not None else None
    if use_bb and use_ctf:
        raise ValueError("--blackbox 与 --ctf 不能同时传入")
    if use_bb and prof == "ctf":
        raise ValueError("--blackbox 与 --profile ctf 冲突")
    if use_ctf and prof == "blackbox":
        raise ValueError("--ctf 与 --profile blackbox 冲突")
    return "ctf" if use_ctf else ("blackbox" if use_bb else (prof if prof in ("blackbox", "ctf") else default))

SCAN_OPT_SPECS = (
    ("--scope-ports", "ports", "NS", "可选：授权端口白名单，逗号分隔（如 8093 或 80,443）"),
    ("--scope-wildcard", "bool", "NS", "允许 scope 里的 *.suffix 通配子域（默认关）"),
    ("--auth", "str", "N0AS", "可选：外部账号/会话 JSON 文件路径（秘密单独 0600 落盘）"),
    ("--auto", "bool", "5ARS", "非交互自动运行"),
    ("--blackbox", "bool", "N2ARS", "纯黑盒 Web 渗透模式（默认；关闭全部 CTF 旗帜提取与脱敏豁免）"),
    ("--ctf", "bool", "N2ARS", "CTF 夺旗模式（启用旗帜识别、受控提取与命旗早停）"),
    ("--profile", "profile", "N2ARS", "运行档位：blackbox 或 ctf（等价于 --blackbox / --ctf）"),
    ("--flag-regex", "str", "N2ARS", "可选：CTF 档位自定义 flag 正则"),
    ("--time-budget", "sec", "N2ARS", "可选：墙钟时间预算（秒；0 表示关闭限制）"),
    ("--time-budget-minutes", "min", "N2ARS", "可选：墙钟时间预算（分钟；0 表示关闭限制）"),
    ("--import-burp", "bool", "N0AS", "默认关闭：启用从 Burp MCP 导入代理 HTTP/WS 历史"),
    ("--burp-url", "str", "N0AS", "可选：覆盖 Burp MCP 服务地址"),
    ("--burp-file", "str", "N0AS", "可选：从离线 Burp XML / W3C HAR / JSON 文件导入流量"),
    ("--browser-recon", "bool", "N0AS", "显式强制开启 L0 只读 Playwright SPA 流量捕获"),
    ("--no-browser-recon", "bool", "N0AS", "显式禁用 L0 Playwright 动态测绘"),
    ("--interactive-hint", "bool", "N5ARS", "默认关闭：L2.5 卡点交互式接收一句方向或抓包接力"),
    ("--hint-file", "str", "5ARS", "可选：读入一句方向或原始 HTTP 抓包文件"),
    ("--escalate-model", "str", "N5ARS", "默认关闭：可选外部强模型 OpenAI 兼容端点 URL（仅发送双重脱敏摘要）"),
    ("--escalate-model-name", "str", "N5ARS", "可选：配合 --escalate-model 指定模型名称"),
    ("--include-info", "bool", "NARS", "默认关闭：将低危安全响应头配置项纳入结构化报告主块"),
    ("--allow-state-probe", "bool", "N2ARS", "默认关闭：仅针对独立隔离靶机显式允许状态变更写探针"),
    ("--strict-readonly", "bool", "NAS", "默认关闭：全局禁止有状态测试对象自建写请求（纯只读消费）"),
    ("--proxy-pool", "str", "N02ARS", "默认关闭：可选上游代理池文件路径（每行一个 http/socks5 代理）"),
    ("--oast-provider", "str", "N02ARS", "默认关闭：可选外部 OAST 轮询服务 URL（默认纯本地零外联）"),
)

def add_scan_options(parser, tag: str, *, raw_types: bool = False) -> None:
    type_map = {"ports": _parse_scope_ports, "sec": _parse_budget_seconds_arg, "min": _parse_budget_minutes_arg}
    for flag, kind, targets, help_txt in SCAN_OPT_SPECS:
        if tag not in targets:
            continue
        if kind == "bool":
            parser.add_argument(flag, action="store_true", help=help_txt)
        elif kind == "profile":
            parser.add_argument(flag, choices=["blackbox", "ctf"], default=None, help=help_txt)
        elif not raw_types and kind in type_map:
            parser.add_argument(flag, type=type_map[kind], default=None, help=help_txt)
        else:
            parser.add_argument(flag, default=None, help=help_txt)

def serialize_scan_options(ns, tag: str, *, exclude=frozenset()) -> list[str]:
    out: list[str] = []
    for flag, kind, targets, _ in SCAN_OPT_SPECS:
        dest = flag.lstrip("-").replace("-", "_")
        if tag not in targets or dest in exclude:
            continue
        val = getattr(ns, dest, None)
        if kind == "bool":
            if val:
                out.append(flag)
        elif kind == "ports":
            s = ",".join(str(x) for x in val) if isinstance(val, (list, tuple)) else str(val or "").strip()
            if s:
                out.extend([flag, s])
        elif val is not None and str(val) != "":
            out.extend([flag, str(val)])
    return out

def build_quick_scan_plan(args: list[str], *, prog: str, make_rundir_fn):
    norm = list(args)
    if norm and not norm[0].startswith("-") and "--target" not in norm and not any(a.startswith("--target=") for a in norm):
        if not str(norm[0]).strip().lower().startswith(("http://", "https://")):
            return None, f"  ✗ 无效的目标 URL：{norm[0]}（需以 http:// 或 https:// 开头）"
        norm = ["--target", norm[0]] + norm[1:]
    ap = argparse.ArgumentParser(prog=prog, description="快捷运行五层流水线（等价于 new + all）。")
    for fl, kw in (("--target", {"required": True}), ("--scope", {"default": None}), ("--rundir", {"default": None}), ("--rounds", {"type": int, "default": None})):
        ap.add_argument(fl, **kw)
    add_scan_options(ap, "S", raw_types=True)
    ns = ap.parse_args(norm)
    try:
        eff_prof = resolve_cli_profile(ns, default=None)
    except ValueError as exc:
        return None, f"  ✗ 运行模式开关冲突：{exc}"
    t_raw = str(ns.target or "").strip()
    if not t_raw or "\\" in t_raw or any(ord(c) < 32 or ord(c) == 127 for c in t_raw):
        return None, "  ✗ 非法的 --target URL（含反斜杠或控制字符）"
    try:
        sp = urllib.parse.urlsplit(t_raw)
        port = sp.port
    except ValueError:
        return None, "  ✗ 非法的 --target URL（端口或语法无效）"
    scheme, host = sp.scheme.lower(), (sp.hostname or "").strip().lower()
    if scheme not in ("http", "https") or not host or "@" in (sp.netloc or "") or (port is not None and not (1 <= port <= 65535)):
        return None, "  ✗ --target 必须为合法 http(s) URL（不含 userinfo 且端口在 1..65535）"
    scope_list = [h.strip() for h in (ns.scope or host).split(",") if h.strip()]
    if not scope_list:
        return None, "  ✗ 无法从 --target 解析主机名，请显式传入 --scope"
    ports_s = ns.scope_ports if (ns.scope_ports is not None or ns.scope) else str(port if port is not None else (443 if scheme == "https" else 80))
    rundir, need_new = (ns.rundir or make_rundir_fn(host)), True
    meta_p = os.path.join(rundir, "meta.json")
    if ns.rundir and os.path.exists(meta_p):
        try:
            with open(meta_p, encoding="utf-8") as mf:
                ex = json.load(mf)
        except Exception as exc:                                  # noqa: BLE001
            return None, f"  ✗ 复用 --rundir 失败，已有 meta.json 损坏：{exc}"
        if not isinstance(ex, dict):
            return None, "  ✗ 复用 --rundir 失败，已有 meta.json 格式非法"
        ex_t, ex_s = str(ex.get("target") or "").strip().rstrip("/"), sorted(str(x).strip().lower() for x in (ex.get("scope") or []) if str(x).strip())
        if ex_t != t_raw.rstrip("/") or ex_s != sorted(x.lower() for x in scope_list):
            return None, f"  ✗ --rundir 已有不匹配的 meta.json（已有 {ex_t}/{ex_s}，与本次 {t_raw} 冲突）"
        need_new = bool(ns.auth)
    prof_a = ["--profile", eff_prof] if eff_prof else []
    new_a = None
    if need_new:
        new_a = ["new", "--target", t_raw, "--scope", ",".join(scope_list), "--rundir", rundir, *(["--scope-ports", str(ports_s)] if ports_s else []), *prof_a, *serialize_scan_options(ns, "N", exclude={"scope_ports", "blackbox", "ctf", "profile", "time_budget", "time_budget_minutes"})]
    all_a = ["all", "--rundir", rundir, *prof_a, *serialize_scan_options(ns, "A", exclude={"auth", "blackbox", "ctf", "profile"})]
    return {"rundir": rundir, "new_args": new_a, "all_args": all_a, "rounds": ns.rounds}, None

def _apply_profile_config(rundir, *, profile=None, flag_regex=None, time_budget_sec=None):
    norm_input = _parsers.normalize_profile(profile) if profile is not None else None
    updates = {k: v for k, v in (("profile", norm_input), ("flag_regex", flag_regex), ("time_budget_sec", time_budget_sec)) if v is not None}
    if updates and state.read(rundir, "meta") is not None:
        state.update_meta_config(rundir, **updates)
    meta = state.read(rundir, "meta")
    cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
    return _parsers.normalize_profile(norm_input or cfg.get("profile") or "blackbox"), (flag_regex if flag_regex is not None else cfg.get("flag_regex"))

def _resolve_proxy_pool_arg(raw_path) -> str | None:
    if raw_path is None:
        return None
    if not (s := str(raw_path).strip()):
        raise ValueError("--proxy-pool 路径不能为空")
    norm_p = os.path.abspath(os.path.expanduser(s))
    _rate_breaker.load_proxy_pool_file(norm_p, strict=True)
    return norm_p

def _resolve_oast_provider_arg(raw_url) -> str | None:
    if raw_url is None:
        return None
    if not (s := str(raw_url).strip()):
        raise ValueError("--oast-provider 不能为空")
    if not (norm := oob_listener.normalize_oast_provider_url(s)):
        raise ValueError("--oast-provider 必须为合法 http(s) URL")
    return norm

_META_BOOL_KEYS = frozenset({"allow_state_probe", "strict_readonly", "import_burp", "browser_recon", "no_browser_recon", "interactive_hint", "include_info"})
_META_STR_KEYS = frozenset({"flag_regex", "burp_url", "burp_file", "escalate_model", "escalate_model_name"})

def _collect_meta_updates(args, keys) -> dict:
    out = {}
    for k in keys:
        if k == "proxy_pool" and (v := _resolve_proxy_pool_arg(getattr(args, "proxy_pool", None))) is not None:
            out[k] = v
        elif k == "oast_provider" and (v := _resolve_oast_provider_arg(getattr(args, "oast_provider", None))) is not None:
            out[k] = v
        elif k in _META_BOOL_KEYS and getattr(args, k, False):
            out[k] = True
        elif k in _META_STR_KEYS and getattr(args, k, None):
            out[k] = getattr(args, k)
    return out

def _ingest_hint_file(rundir: str, hint_file) -> None:
    p = str(hint_file or "").strip()
    if p and os.path.isfile(p) and (hf_raw := open(p, encoding="utf-8", errors="replace").read().strip()):
        is_raw = bool(_RAW_HTTP_RE.match(hf_raw))
        state.record_hot_hint(rundir, {"kind": "raw_http" if is_raw else "direction", "raw_http": hf_raw if is_raw else "", "text": "" if is_raw else hf_raw})

def _base_elapsed(rundir):
    ckpt = state.read(rundir, "checkpoint")
    prev = ckpt.get("elapsed_sec") if isinstance(ckpt, dict) else 0.0
    return float(prev) if isinstance(prev, (int, float)) and not isinstance(prev, bool) else 0.0

def _session_elapsed(base_elapsed, session_started):
    return round(base_elapsed + max(0.0, time.monotonic() - session_started), 3)

def cmd_new(args):
    eff_prof, scope, bsec = resolve_cli_profile(args, default="blackbox"), [h.strip() for h in args.scope.split(",") if h.strip()], _budget_sec_from_args(args)
    extra_cfg = {
        "scope_wildcard": bool(args.scope_wildcard), "import_burp": bool(getattr(args, "import_burp", False)),
        "browser_recon": bool(getattr(args, "browser_recon", False)), "profile": eff_prof,
        "include_info": bool(getattr(args, "include_info", False)),
        **_collect_meta_updates(args, ("flag_regex", "allow_state_probe", "strict_readonly", "burp_url", "burp_file", "no_browser_recon", "interactive_hint", "escalate_model", "escalate_model_name", "proxy_pool", "oast_provider")),
    }
    if bsec is not None:
        extra_cfg["time_budget_sec"] = bsec
    scope_ports = getattr(args, "scope_ports", None)
    if scope_ports:
        extra_cfg["scope_ports"] = list(scope_ports)
    auth.clear_secrets()
    seed = auth.parse_accounts_file(args.auth, args.target) if getattr(args, "auth", None) else None
    if seed is not None:
        extra_cfg.update(auth_seed=True, auth_seed_count=len(seed.get("accounts") or []))
    state.new_run(args.rundir, args.target, scope, **extra_cfg)
    if seed is not None:
        auth.save_seed(args.rundir, seed)
    record_last_run(args.rundir)
    print(f"已初始化 run 目录：{args.rundir}\n  目标：{args.target}\n  范围：{scope}\n  档位：{extra_cfg['profile']}")
    if extra_cfg.get("flag_regex"):
        print(f"  Flag 正则：{extra_cfg['flag_regex']}")
    if scope_ports:
        print(f"  范围端口：{scope_ports}")
    if seed is not None:
        print(f"  外部账号种子：{extra_cfg['auth_seed_count']} 个（已以 0600 写入 l0_auth_seed.json）")
    if args.scope_wildcard:
        print("  作用域通配：已开启（scope 里的 *.suffix 会放行子域，授权边界已放宽）")

def cmd_l0(args):
    upd = _collect_meta_updates(args, ("proxy_pool", "oast_provider"))
    if upd and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, **upd)
    if getattr(args, "auth", None):
        meta = state.read(args.rundir, "meta")
        if meta is None:
            raise state.LayerError("meta.json 不存在——请先跑 `new` 初始化 run 目录")
        auth.save_seed(args.rundir, auth.parse_accounts_file(args.auth, meta["target"]))
    kwargs = {k: getattr(args, k) for k in ("goal", "burp_url", "burp_file") if getattr(args, k, None)}
    if getattr(args, "rounds", None) is not None:
        kwargs["rounds"] = args.rounds
    if getattr(args, "import_burp", False):
        kwargs["import_burp"] = True
    if getattr(args, "no_browser_recon", False) or getattr(args, "browser_recon", False):
        kwargs["browser_recon"] = not bool(getattr(args, "no_browser_recon", False))
    sys.exit(0 if _run_layer("l0", l0_recon.run, args.rundir, **kwargs) is not None else 1)

def cmd_l1(args):
    sys.exit(0 if _run_layer("l1", l1_plan.run, args.rundir, top_n=args.top_n) is not None else 1)

def cmd_l2(args):
    bsec = _budget_sec_from_args(args)
    eff_profile, eff_flag_regex = _apply_profile_config(args.rundir, profile=resolve_cli_profile(args, default=None), flag_regex=getattr(args, "flag_regex", None), time_budget_sec=bsec)
    upd = _collect_meta_updates(args, ("include_info", "allow_state_probe", "strict_readonly", "proxy_pool", "oast_provider"))
    if upd and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, **upd)
    meta = state.read(args.rundir, "meta") or {}
    eff_budget_arg = bsec if bsec is not None else (meta.get("config") or {}).get("time_budget_sec") if isinstance(meta.get("config"), dict) else bsec
    kwargs = {"rounds": args.rounds, "max_tasks": args.max_tasks, "only": [x.strip() for x in args.only.split(",")] if args.only else None, "profile": eff_profile, "flag_regex": eff_flag_regex}
    if getattr(args, "resume_deferred", False):
        kwargs["resume_deferred"] = True
    if eff_budget_arg is not None:
        kwargs["time_budget_sec"] = eff_budget_arg
    r = _run_layer("l2", l2_execute.run, args.rundir, **kwargs)
    if isinstance(r, dict) and r.get("interrupted"):
        print(f"  ⏸️ L2 已优雅暂停，可执行：python pipeline/run.py resume --rundir {shlex.quote(str(args.rundir))}")
        sys.exit(130)
    sys.exit(0 if r is not None else 1)

def cmd_l25(args):
    kwargs = {k: getattr(args, k) for k in ("hint_file", "escalate_model", "escalate_model_name") if getattr(args, k, None)}
    kwargs.update({k: True for k in ("interactive_hint", "auto") if getattr(args, k, False)})
    sys.exit(0 if _run_layer("l25", l25_escalate.run, args.rundir, **kwargs) is not None else 1)

def cmd_inject_hint(args):
    raw_http_txt = ""
    if getattr(args, "raw_http", None):
        p = str(args.raw_http).strip()
        if not os.path.isfile(p):
            print(f"✖ 找不到原始 HTTP 报文文件：{p}", file=sys.stderr)
            sys.exit(2)
        raw_http_txt = open(p, encoding="utf-8", errors="replace").read()
    text_dir = str(getattr(args, "text", None) or "").strip()
    if not raw_http_txt and not text_dir:
        print("✖ 请传入 --text <一句方向> 或 --raw-http <抓包报文文件>", file=sys.stderr)
        sys.exit(2)
    try:
        rec = state.record_hot_hint(args.rundir, {"task_id": getattr(args, "task", None) or "", "kind": "raw_http" if raw_http_txt else "direction", "raw_http": raw_http_txt, "text": text_dir})
    except Exception as exc:                                      # noqa: BLE001
        print(f"✖ 注入接力提示失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"✔ 已写入 0600 接力提示：{rec['hint_id']}（kind={rec['kind']}，下次 l25 / resume 自动消费）")
    sys.exit(0)

def _export_fp_and_exit(rundir: str, out_path: str | None) -> None:
    payload = l4_review.export_false_positives(rundir, out_path=out_path)
    print(f"✔ 已导出 {payload['count']} 条合法/误报回归样本 → {out_path or os.path.join(rundir, state.FILES['fp_samples'])}")
    sys.exit(0)

def cmd_l4(args):
    if getattr(args, "approve_probe", None):
        res = copilot_worker.approve_write_probe(args.rundir, args.approve_probe)
        print(f"✔ 已执行单次人工授权重放：card={res['card_id']} {res['method']} {res['url']} → HTTP {res['status']}（配额已消耗）")
        sys.exit(0)
    if getattr(args, "decide", None):
        res = l4_review.record_human_decision(args.rundir, args.decide[0], args.decide[1], note=getattr(args, "note", "") or "", severity=getattr(args, "severity", None))
        print(f"✔ 已记录人工裁决：card={res['card_id']} verdict={res['verdict']} state={res['queue_state']}")
        sys.exit(0)
    if getattr(args, "export_fp", None) is not None:
        _export_fp_and_exit(args.rundir, args.export_fp or None)
    sys.exit(0 if _run_layer("l4", l4_review.run, args.rundir, interactive=not args.auto) is not None else 1)

def cmd_export_fp(args):
    _export_fp_and_exit(args.rundir, getattr(args, "out", None) or None)

def cmd_inject_auth(args):
    if getattr(args, "auth", None):
        source = args.auth
    else:
        iid = str(getattr(args, "identity", None) or "").strip()
        if not iid:
            print("✖ 请传入 --auth <json文件> 或 --identity <id> 配合 --bearer / --cookie", file=sys.stderr)
            sys.exit(2)
        source = {"identity_id": iid, **{dst: getattr(args, src) for src, dst in (("bearer", "bearer"), ("cookie", "cookie_header"), ("role", "role"), ("team", "team")) if getattr(args, src, None)}}
    try:
        res = auth.hot_inject_auth(args.rundir, source, verify_now=bool(getattr(args, "verify", False)), reopen_blocked=bool(getattr(args, "reopen_auth_blocked", False)))
    except Exception as exc:                                      # noqa: BLE001
        print(f"✖ 热补凭据失败：{type(exc).__name__}: {auth.redact(str(exc))}", file=sys.stderr)
        sys.exit(1)
    print(f"✔ 热补凭据成功：注入 {len(res['injected_ids'])} 个身份 {res['injected_ids']}（origin={res['origin']}，总身份数={res['total_identities']}，修订={res['auth_revision']}）")
    if res.get("reopened_task_ids"):
        print(f"  已重新打开因鉴权受阻的任务：{len(res['reopened_task_ids'])} 条")
    sys.exit(0)

def _persisted_ctf_flag_hit(rundir, profile, l2_result=None) -> bool:
    if str(profile or "").strip().lower() != "ctf":
        return False
    return bool((isinstance(l2_result, dict) and l2_result.get("ctf_flag_hit")) or any(isinstance(f, dict) and f.get("ctf_flag_matched") for f in (state.read(rundir, "l2_findings") or ())))

def _mark_batch_budget_deferred(rundir, batch_ids, *, reason="budget_dispatch_cutoff"):
    id_set = {str(x) for x in (batch_ids or ()) if x}
    if id_set:
        state.update(rundir, "l1", lambda cur: [
            dict(t, status="budget_deferred", defer_reason=reason)
            if (isinstance(t, dict) and t.get("task_id") in id_set and (t.get("status") or "pending") in ("pending", "wave1_paused_for_l25"))
            else t for t in (cur or [])
        ], default=[])

def _reset_paused_wave1_to_pending(rundir, paused_ids=None) -> list[str]:
    want_set = {str(x) for x in paused_ids if x} if paused_ids is not None else None
    restored: list[str] = []
    def _mutate(cur):
        restored.clear()
        out = []
        for t in (cur or []):
            if isinstance(t, dict) and t.get("status") == "wave1_paused_for_l25" and (want_set is None or str(t.get("task_id") or "") in want_set):
                nt = {k: v for k, v in dict(t, status="pending").items() if k != "defer_reason"}
                if nt.get("task_id"):
                    restored.append(str(nt["task_id"]))
                out.append(nt)
            else:
                out.append(t)
        return out
    state.update(rundir, "l1", _mutate, default=[])
    return restored

def _esc_restrictions_match_parent(child, parent):
    return not isinstance(parent, dict) or all(parent.get(k) == child.get(k) for k in _ESC_AUTH_RESTRICTION_KEYS)

def _l1_task_ids(source, statuses=None, *, pred=None) -> list[str]:
    rows = state.read(source, "l1") if isinstance(source, (str, os.PathLike)) else source
    st_set = ({statuses} if isinstance(statuses, str) else set(statuses)) if statuses is not None else None
    return [
        t["task_id"] for t in (rows or ())
        if isinstance(t, dict) and isinstance(t.get("task_id"), str) and t["task_id"]
        and (st_set is None or t.get("status") in st_set) and (pred is None or pred(t))
    ]

def _run_escalation_rounds_if_needed(
    rundir, pre_l25_ids, *, total_budget=None, l2_start=None, profile=None,
    flag_regex=None, interrupt_event=None, budget_policy=None, checkpoint_touch_fn=None,
):
    esc_cap = min(8, max(0, int(getattr(l25_escalate, "MAX_ESCALATIONS", 8))))
    disc_cap = min(12, max(0, int(getattr(l25_escalate, "MAX_DISCOVERED_ROUTE_TASKS", 12))))
    try:
        raw_piv = l25_escalate._max_cross_attack_pivots() if callable(getattr(l25_escalate, "_max_cross_attack_pivots", None)) else 2
        piv_cap = min(4, max(0, int(raw_piv)))
    except (TypeError, ValueError):
        piv_cap = 2
    focus_on = hasattr(l25_escalate, "focus_escalation_enabled") and l25_escalate.focus_escalation_enabled()
    try:
        max_esc_iters = max(1, min(3, int(os.environ.get("FX_L25_MAX_ROUNDS", "3"))))
    except (TypeError, ValueError):
        max_esc_iters = 3
    seen_ids, any_ran, last_result = set(pre_l25_ids or ()), False, None

    def _effective_esc_policy():
        if budget_policy is not None:
            return budget_policy if getattr(budget_policy, "enabled", False) else None
        if total_budget is not None and l2_start is not None:
            pol = budget.TimeBudgetPolicy(total_budget, start_time=l2_start, clock=time.monotonic)
            return pol if pol.enabled else None
        return None

    def _collect_pending_esc():
        l1_now = state.read(rundir, "l1") or []
        by_id = {t.get("task_id"): t for t in l1_now if isinstance(t, dict) and t.get("task_id")}
        picked = []
        for t in l1_now:
            if not isinstance(t, dict) or t.get("status") != "pending":
                continue
            tid = str(t.get("task_id") or "")
            m = _ESC_TASK_RE.fullmatch(tid) if (tid and tid not in seen_ids) else None
            if not m:
                continue
            rid, pid = state.root_task_id_of(t), str(t.get("parent_task_id") or "").strip()
            parent = (by_id.get(pid) if pid else None) or by_id.get(rid) or by_id.get(m.group(1))
            if not _esc_restrictions_match_parent(t, parent):
                continue
            wm = state.get_task_working_memory(rundir, rid)
            if isinstance(wm, dict):
                wm_st = wm.get("status")
                if wm_st in ("stopped_ctf_flag", "exhausted") or (wm_st == "stopped_t3" and t.get("focus_extraction") is not True):
                    continue
                if int(wm.get("rounds_used") or 0) >= int(wm.get("round_budget") or 16):
                    continue
            picked.append(t)
        return (
            [t for t in picked if t.get("source") == "cross_attack_pivot"][:piv_cap]
            + [t for t in picked if t.get("source") not in ("discovered_route", "cross_attack_pivot")][:esc_cap]
            + [t for t in picked if t.get("source") == "discovered_route"][:disc_cap]
        )

    first_batch = _collect_pending_esc()
    if not first_batch:
        return {"ran": False, "ok": True, "interrupted": False}
    raw_meta = state.read(rundir, "meta")
    meta_cfg = (raw_meta.get("config") or {}) if isinstance(raw_meta, dict) else {}
    eff_prof = str(profile or (meta_cfg.get("profile") if isinstance(meta_cfg, dict) else "") or "blackbox").strip().lower()
    eff_max_iters = max_esc_iters if ((focus_on and any(t.get("focus_escalation") is True for t in first_batch)) or (focus_on and eff_prof == "ctf")) else 1

    for esc_iter in range(1, eff_max_iters + 1):
        batch = first_batch if esc_iter == 1 else _collect_pending_esc()
        if not batch:
            break
        batch_ids = [t["task_id"] for t in batch]
        seen_ids.update(batch_ids)
        esc_kwargs = {"only": batch_ids, "max_tasks": len(batch_ids), "profile": profile, "flag_regex": flag_regex}
        if interrupt_event is not None:
            esc_kwargs["interrupt_event"] = interrupt_event
        esc_policy = _effective_esc_policy()
        if esc_policy is not None:
            if esc_policy.elapsed() >= esc_policy.dispatch_cutoff_sec:
                print(f"  ⏱️ 已达总预算派发截止线（{esc_policy.elapsed():.1f}s/{esc_policy.dispatch_cutoff_sec:.1f}s），跳过 l2-esc{esc_iter} 复跑（{len(batch_ids)} 条）")
                _mark_batch_budget_deferred(rundir, batch_ids, reason="budget_dispatch_cutoff")
                return {"ran": any_ran, "ok": True, "interrupted": False, "skipped_for_budget": True, **({"result": last_result} if last_result is not None else {})}
            esc_kwargs["budget_policy"] = esc_policy
        layer_tag = f"l2-esc{esc_iter}"
        if callable(checkpoint_touch_fn):
            checkpoint_touch_fn(layer_tag)
        re_res = _run_layer(layer_tag, l2_execute.run, rundir, **esc_kwargs)
        any_ran = True
        if re_res is None:
            return {"ran": True, "ok": False, "interrupted": False, "new_esc_ids": batch_ids, "layer": layer_tag}
        if callable(checkpoint_touch_fn):
            checkpoint_touch_fn(layer_tag)
        last_result = re_res
        if isinstance(re_res, dict) and re_res.get("interrupted"):
            return {"ran": True, "ok": True, "interrupted": True, "result": re_res, "layer": layer_tag}
        if isinstance(re_res, dict) and re_res.get("ctf_flag_hit"):
            break
        if esc_iter < eff_max_iters and focus_on:
            active_focus = any(
                t.get("focus_escalation") is True and (
                    not isinstance(wm := state.get_task_working_memory(rundir, state.root_task_id_of(t)), dict)
                    or (wm.get("status") not in ("stopped_t3", "stopped_ctf_flag", "exhausted") and int(wm.get("rounds_used") or 0) < int(wm.get("round_budget") or 16))
                )
                for t in batch
            )
            if not active_focus:
                has_pivot = hasattr(l25_escalate, "has_cross_attack_pivot_candidates") and l25_escalate.has_cross_attack_pivot_candidates(rundir, batch)
                has_ctf_ext = hasattr(l25_escalate, "has_ctf_extract_candidates") and l25_escalate.has_ctf_extract_candidates(rundir, batch, profile=eff_prof)
                if not (_collect_pending_esc() or has_pivot or has_ctf_ext):
                    break
            if interrupt_event is not None and interrupt_event.is_set():
                return {"ran": any_ran, "ok": True, "interrupted": True, "result": last_result, "layer": layer_tag}
            post_policy = _effective_esc_policy()
            if post_policy is not None and post_policy.elapsed() >= post_policy.dispatch_cutoff_sec:
                print(f"  ⏱️ 已达总预算派发截止线（{post_policy.elapsed():.1f}s/{post_policy.dispatch_cutoff_sec:.1f}s），跳过 l25-r{esc_iter + 1} 规划")
                return {"ran": any_ran, "ok": True, "interrupted": False, "skipped_for_budget": True, **({"result": last_result} if last_result is not None else {})}
            r25_tag = f"l25-r{esc_iter + 1}"
            if callable(checkpoint_touch_fn):
                checkpoint_touch_fn(r25_tag)
            if _run_layer(r25_tag, l25_escalate.run, rundir) is None:
                return {"ran": True, "ok": False, "interrupted": False, "new_esc_ids": batch_ids, "layer": r25_tag}
            if callable(checkpoint_touch_fn):
                checkpoint_touch_fn(r25_tag)
    return {"ran": any_ran, "ok": True, "interrupted": False, **({"result": last_result} if last_result is not None else {})}

def _dispatch_l2_wave(
    rundir, layer_tag: str, *, eff_profile, eff_flag_regex, eff_budget_arg,
    interrupt_event, ran_layers: list[str], touch_fn, fail_fn, pause_fn,
    only=None, policy=None, resume_deferred: bool = False, pass_time_budget: bool = False,
):
    kw = {"profile": eff_profile, "flag_regex": eff_flag_regex}
    if only is not None:
        kw["only"] = only
    if resume_deferred:
        kw["resume_deferred"] = True
    if policy is not None and policy.enabled:
        kw["budget_policy"] = policy
        if pass_time_budget and eff_budget_arg is not None:
            kw["time_budget_sec"] = eff_budget_arg
    elif eff_budget_arg is not None:
        kw["time_budget_sec"] = eff_budget_arg
    if interrupt_event is not None:
        kw["interrupt_event"] = interrupt_event
    touch_fn(layer_tag)
    res = _run_layer(layer_tag, l2_execute.run, rundir, **kw)
    if res is None:
        return None, fail_fn(layer_tag)
    ran_layers.append(layer_tag)
    touch_fn(layer_tag)
    return (res, pause_fn(layer_tag)) if (isinstance(res, dict) and res.get("interrupted")) else (res, None)

def _execute_pipeline_flow(
    rundir, *, resume_mode: bool, auto: bool = False, profile=None, flag_regex=None,
    time_budget_sec=None, inject_auth=None, reopen_auth_blocked: bool = False,
    include_info=None, allow_state_probe=None, interrupt_event=None,
):
    session_start = time.monotonic()
    base_elapsed = _base_elapsed(rundir) if resume_mode else 0.0
    meta = state.read(rundir, "meta")
    if resume_mode and meta is None:
        raise state.LayerError("meta.json 不存在——请先跑 `new` 初始化 run 目录")
    eff_profile, eff_flag_regex = _apply_profile_config(rundir, profile=profile, flag_regex=flag_regex, time_budget_sec=time_budget_sec)
    if include_info:
        state.update_meta_config(rundir, include_info=True)
    if allow_state_probe:
        state.update_meta_config(rundir, allow_state_probe=True)
    meta = state.read(rundir, "meta") or meta or {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    eff_budget_arg = time_budget_sec if time_budget_sec is not None else meta_cfg.get("time_budget_sec")
    hot_injected = (
        (auth.hot_inject_auth(rundir, inject_auth, target_origin=meta.get("target"), reopen_blocked=reopen_auth_blocked) if inject_auth else auth.maybe_ingest_hot_auth(rundir, target_origin=meta.get("target"), reopen_blocked=reopen_auth_blocked))
        if resume_mode else None
    )
    state.update_checkpoint(rundir, status="running", profile=eff_profile, interrupted=False, active_layer=None, elapsed_sec=_session_elapsed(base_elapsed, session_start))
    auto_esc_rerun = os.environ.get("FX_L25_AUTO_RERUN", "1") != "0"
    use_global_budget = budget.global_time_budget_enabled()
    l2_start, l2_result, total_budget, wave_budget_policy = None, None, None, None
    ran_layers, skipped_layers = [], []

    def _touch(layer, **extra):
        el = _session_elapsed(base_elapsed, session_start)
        state.update_checkpoint(rundir, active_layer=layer, elapsed_sec=el, **extra)
        return el

    def _fail(layer, **extra):
        _reset_paused_wave1_to_pending(rundir)
        el = _session_elapsed(base_elapsed, session_start)
        state.update_checkpoint(rundir, status="failed", active_layer=layer, elapsed_sec=el)
        return {"ok": False, "failed_layer": layer, "elapsed_sec": el, "ran_layers": ran_layers, "skipped_layers": skipped_layers, **extra}

    def _pause(layer):
        _reset_paused_wave1_to_pending(rundir)
        el = _session_elapsed(base_elapsed, session_start)
        state.update_checkpoint(rundir, status="paused", interrupted=True, active_layer=layer, elapsed_sec=el)
        return {"ok": True, "status": "paused", "interrupted": True, "active_layer": layer, "elapsed_sec": el, "ran_layers": ran_layers, "skipped_layers": skipped_layers, "hot_injected": hot_injected, "l2": l2_result}

    def _subwave_pol():
        if wave_budget_policy is not None or l2_start is None:
            return wave_budget_policy
        tb = total_budget
        if tb is None and eff_budget_arg is not None:
            try:
                tb = budget.resolve_budget_seconds(eff_budget_arg)
            except ValueError:
                tb = None
        pol = budget.TimeBudgetPolicy(tb, start_time=l2_start, clock=time.monotonic) if tb is not None else None
        return pol if (pol is not None and pol.enabled) else None

    def _wave(tag, **wkw):
        nonlocal l2_result
        res, early = _dispatch_l2_wave(
            rundir, tag, eff_profile=eff_profile, eff_flag_regex=eff_flag_regex, eff_budget_arg=eff_budget_arg,
            interrupt_event=interrupt_event, ran_layers=ran_layers, touch_fn=_touch, fail_fn=_fail, pause_fn=_pause, **wkw,
        )
        if tag == "l2" and res is not None:
            l2_result = res
        elif isinstance(res, dict) and res.get("ctf_flag_hit"):
            l2_result = dict(l2_result or {}, ctf_flag_hit=True)
        if isinstance(res, dict) and res.get("interrupted"):
            return res, _pause(tag)
        return res, early

    def _l25_phase(l25_tag: str, *, pass_auto: bool = False, run_esc: bool = True):
        nonlocal total_budget, l2_result
        pre_ids = {t.get("task_id") for t in (state.read(rundir, "l1") or []) if isinstance(t, dict) and t.get("task_id")}
        _touch(l25_tag)
        if _run_layer(l25_tag, l25_escalate.run, rundir, **({"auto": bool(auto)} if pass_auto else {})) is None:
            return _fail(l25_tag)
        ran_layers.append(l25_tag)
        _touch(l25_tag)
        if not run_esc or _persisted_ctf_flag_hit(rundir, eff_profile, l2_result=l2_result):
            return None
        if not use_global_budget and total_budget is None:
            try:
                total_budget = budget.resolve_budget_seconds(eff_budget_arg)
            except ValueError as exc:
                state.record_error(rundir, "l2-esc1", exc)
                return _fail("l2-esc1", budget_error=str(exc))
        esc_info = _run_escalation_rounds_if_needed(
            rundir, pre_ids, total_budget=total_budget, l2_start=l2_start, profile=eff_profile,
            flag_regex=eff_flag_regex, interrupt_event=interrupt_event, budget_policy=wave_budget_policy, checkpoint_touch_fn=_touch,
        )
        if not esc_info["ok"]:
            return _fail(esc_info.get("layer") or "l2-esc1", new_esc_ids=esc_info.get("new_esc_ids") or [])
        if esc_info.get("interrupted"):
            return _pause(esc_info.get("layer") or "l2-esc1")
        if isinstance(esc_info.get("result"), dict) and esc_info["result"].get("ctf_flag_hit"):
            l2_result = dict(l2_result or {}, ctf_flag_hit=True)
        return None

    global_budget = None
    if use_global_budget:
        try:
            total_budget = budget.resolve_budget_seconds(eff_budget_arg)
        except ValueError as exc:
            err_layer = "l2" if resume_mode else "l0"
            state.record_error(rundir, err_layer, exc)
            return _fail(err_layer, budget_error=str(exc))
        if total_budget is not None:
            global_budget = budget.TimeBudgetPolicy(total_budget, start_time=session_start - base_elapsed, clock=time.monotonic)

    for layer_name, layer_fn in (("l0", l0_recon.run), ("l1", l1_plan.run)):
        if resume_mode and state.read(rundir, layer_name) is not None:
            skipped_layers.append(layer_name)
            continue
        _touch(layer_name)
        layer_kw = {"budget_policy": global_budget} if global_budget is not None else ({"time_budget_sec": eff_budget_arg} if (layer_name == "l1" and eff_budget_arg is not None) else {})
        if _run_layer(layer_name, layer_fn, rundir, **layer_kw) is None:
            return _fail(layer_name)
        ran_layers.append(layer_name)
        _touch(layer_name)

    active_statuses = ("pending", "budget_deferred", "wave1_paused_for_l25") if resume_mode else ("pending",)
    should_run_l2 = True
    if resume_mode:
        _reset_paused_wave1_to_pending(rundir)
        has_rem = any(isinstance(t, dict) and t.get("status") in active_statuses for t in (state.read(rundir, "l1") or ()))
        should_run_l2 = bool(has_rem and not _persisted_ctf_flag_hit(rundir, eff_profile))

    l1_pre = state.read(rundir, "l1") or []
    focus_ids = _l1_task_ids(l1_pre, active_statuses, pred=lambda t: t.get("target_affinity") == "focus")
    sibling_id_set = set(_l1_task_ids(l1_pre, active_statuses, pred=lambda t: t.get("target_affinity") == "sibling"))
    use_focus_first = bool(l1_plan.subpath_focus_first_enabled() and should_run_l2 and focus_ids and sibling_id_set)
    focus_phase_ids = _l1_task_ids(l1_pre, active_statuses, pred=lambda t: t.get("target_affinity") != "sibling") if use_focus_first else None

    wave_budget_policy = global_budget
    if should_run_l2:
        l2_start = time.monotonic()
        if wave_budget_policy is None:
            try:
                w1_bsec = budget.resolve_budget_seconds(eff_budget_arg)
            except ValueError:
                w1_bsec = None
            if w1_bsec is not None and w1_bsec >= 600.0:
                wave_budget_policy = budget.TimeBudgetPolicy(w1_bsec, start_time=l2_start, clock=time.monotonic)
        if wave_budget_policy is not None:
            wave_budget_policy.set_wave1_active(True)
        try:
            _, early = _wave("l2", only=(focus_phase_ids if (use_focus_first and focus_phase_ids) else None), policy=wave_budget_policy, resume_deferred=resume_mode, pass_time_budget=True)
            if early is not None:
                return early
            if isinstance(l2_result, dict) and not any(l2_result.get(k) for k in ("interrupted", "budget_deferred", "wave1_paused", "ctf_flag_hit")):
                still_pending = _l1_task_ids(rundir, "pending", pred=(lambda t: t.get("task_id") not in sibling_id_set) if use_focus_first else None)
                if still_pending:
                    rpol = _subwave_pol()
                    if rpol is not None and rpol.elapsed() >= rpol.dispatch_cutoff_sec:
                        _mark_batch_budget_deferred(rundir, still_pending)
                    else:
                        _, early = _wave("l2-reopen", only=still_pending, policy=rpol, pass_time_budget=True)
                        if early is not None:
                            return early
        finally:
            if wave_budget_policy is not None:
                wave_budget_policy.set_wave1_active(False)
    else:
        skipped_layers.append("l2")

    if (early := _l25_phase("l25", pass_auto=True, run_esc=auto_esc_rerun)) is not None:
        return early

    if paused_ids := _l1_task_ids(rundir, "wave1_paused_for_l25"):
        if interrupt_event is not None and interrupt_event.is_set():
            return _pause("l2-backfill")
        bf_pol = _subwave_pol()
        if bf_pol is not None:
            bf_pol.set_wave1_active(False)
        if not _persisted_ctf_flag_hit(rundir, eff_profile, l2_result=l2_result) and (bf_pol is None or bf_pol.elapsed() < bf_pol.dispatch_cutoff_sec):
            _reset_paused_wave1_to_pending(rundir, paused_ids)
            _, early = _wave("l2-backfill", only=paused_ids, policy=bf_pol)
            if early is not None:
                return early
        if rem_p := _l1_task_ids(rundir, "wave1_paused_for_l25"):
            _mark_batch_budget_deferred(rundir, rem_p, reason="budget_dispatch_cutoff")

    if use_focus_first and not _persisted_ctf_flag_hit(rundir, eff_profile, l2_result=l2_result):
        if interrupt_event is not None and interrupt_event.is_set():
            return _pause("l2-sibling")
        if sib_rem := _l1_task_ids(rundir, active_statuses, pred=lambda t: t.get("task_id") in sibling_id_set):
            sib_pol = _subwave_pol()
            if sib_pol is not None and sib_pol.elapsed() >= sib_pol.dispatch_cutoff_sec:
                print(f"  ⏱️ 焦点阶段后已达预算派发截止线（{sib_pol.elapsed():.1f}s/{sib_pol.dispatch_cutoff_sec:.1f}s），延迟剩余兄弟分支任务（{len(sib_rem)} 条）")
                _mark_batch_budget_deferred(rundir, sib_rem, reason="budget_dispatch_cutoff")
            else:
                _, early = _wave("l2-sibling", only=sib_rem, policy=sib_pol, resume_deferred=resume_mode)
                if early is not None:
                    return early
                if auto_esc_rerun and not _persisted_ctf_flag_hit(rundir, eff_profile, l2_result=l2_result) and not (sib_pol is not None and sib_pol.elapsed() >= sib_pol.dispatch_cutoff_sec):
                    if (early := _l25_phase("l25-sibling", run_esc=True)) is not None:
                        return early

    if rem_pre_l4 := _l1_task_ids(rundir, "wave1_paused_for_l25"):
        _mark_batch_budget_deferred(rundir, rem_pre_l4, reason="budget_dispatch_cutoff")

    _touch("l4")
    if _run_layer("l4", l4_review.run, rundir, interactive=not auto) is None:
        return _fail("l4")
    ran_layers.append("l4")
    _touch("l4")

    still_deferred = sum(1 for t in (state.read(rundir, "l1") or ()) if isinstance(t, dict) and t.get("status") == "budget_deferred")
    final_status = "budget_reached" if still_deferred > 0 else "completed"
    state.update_checkpoint(
        rundir, status=(final_status if resume_mode else ("budget_reached" if still_deferred > 0 else "running")),
        interrupted=False, active_layer="l5", elapsed_sec=_session_elapsed(base_elapsed, session_start), budget_deferred=still_deferred,
    )
    if _run_layer("l5", l5_report.run, rundir, **({"include_info": True} if (not resume_mode and include_info) else {})) is None:
        return _fail("l5")
    ran_layers.append("l5")
    elapsed = _session_elapsed(base_elapsed, session_start)
    state.update_checkpoint(rundir, status=final_status, interrupted=False, active_layer=None, elapsed_sec=elapsed, budget_deferred=still_deferred)
    return {
        "ok": True, "status": final_status, "interrupted": False, "budget_deferred": still_deferred,
        "elapsed_sec": elapsed, "ran_layers": ran_layers, "skipped_layers": skipped_layers,
        "hot_injected": hot_injected, "l2": l2_result,
    }

def run_pipeline_all(rundir, *, auto=False, profile=None, flag_regex=None, time_budget_sec=None, include_info=None, allow_state_probe=None, interrupt_event=None):
    return _execute_pipeline_flow(rundir, resume_mode=False, auto=auto, profile=profile, flag_regex=flag_regex, time_budget_sec=time_budget_sec, include_info=include_info, allow_state_probe=allow_state_probe, interrupt_event=interrupt_event)

def run_pipeline_resume(rundir, *, auto=False, profile=None, flag_regex=None, time_budget_sec=None, inject_auth=None, reopen_auth_blocked=False, include_info=None, allow_state_probe=None, interrupt_event=None):
    return _execute_pipeline_flow(rundir, resume_mode=True, auto=auto, profile=profile, flag_regex=flag_regex, time_budget_sec=time_budget_sec, inject_auth=inject_auth, reopen_auth_blocked=reopen_auth_blocked, include_info=include_info, allow_state_probe=allow_state_probe, interrupt_event=interrupt_event)

def _finish_flow_cli(rundir: str, auto: bool, res: dict, *, resume_mode: bool) -> None:
    if not res.get("ok"):
        fl = res.get("failed_layer") or "l2"
        if not resume_mode and res.get("budget_error"):
            print(f"✖ {fl} 失败（0.0s）：ValueError: {res['budget_error']}\n  错误详情：{os.path.join(rundir, 'errors', f'{fl}.error.json')}")
        elif not resume_mode and fl.startswith("l2-esc") and res.get("new_esc_ids"):
            print(f"\n{fl} 这一层失败，流水线停在这——\n{_resume_hint(rundir, 'l2', extra_args=['--only', ','.join(res['new_esc_ids'])])}")
        else:
            print(f"\n{fl} 这一层失败，{'续跑' if resume_mode else '流水线'}停在这——\n{_resume_hint(rundir, fl)}")
        sys.exit(1)
    auto_sfx, q_rd = (" --auto" if auto else ""), shlex.quote(str(rundir))
    if res.get("interrupted"):
        el = res.get("elapsed_sec", 0.0)
        act = res.get("active_layer") or "l2"
        msg = f"流水线已优雅暂停（累计耗时 {el:.1f}s）。" if resume_mode else (f"收到中断信号，已完成在途任务落盘并优雅暂停（耗时 {el:.1f}s）。" if act == "l2" else f"{act} 已优雅暂停（耗时 {el:.1f}s）。")
        print(f"\n⏸️ {msg}\n继续续跑：python pipeline/run.py resume --rundir {q_rd}{auto_sfx}")
        sys.exit(130)
    deferred = res.get("budget_deferred", 0)
    record_last_run(rundir)
    if deferred > 0:
        _print_run_summary(rundir, status="budget_reached", elapsed_sec=res.get("elapsed_sec", 0.0), deferred=deferred)
        print(f"继续续跑：parallax resume {q_rd} --add-time 10m{auto_sfx}")
    else:
        _print_run_summary(rundir, status="completed", elapsed_sec=res.get("elapsed_sec", 0.0), deferred=0)
        rp = os.path.join(rundir, "report.md")
        print(f"续跑完成（跳过 {res['skipped_layers']}，执行 {res['ran_layers']}）。报告：{rp}" if resume_mode else f"\n全部五层跑完。报告：{rp}")
    if resume_mode:
        sys.exit(0)

def cmd_resume(args):
    cli_prof, add_time_raw = resolve_cli_profile(args, default=None), getattr(args, "add_time", None)
    if add_time_raw is not None and (getattr(args, "time_budget", None) is not None or getattr(args, "time_budget_minutes", None) is not None):
        print("✖ --add-time 不能与 --time-budget 或 --time-budget-minutes 同时传入", file=sys.stderr)
        sys.exit(2)
    if add_time_raw is not None:
        try:
            bsec = _base_elapsed(args.rundir) + parse_duration_seconds(add_time_raw, source="--add-time")
        except ValueError as exc:
            print(f"✖ {exc}", file=sys.stderr)
            sys.exit(2)
    else:
        bsec = _budget_sec_from_args(args)
    upd = _collect_meta_updates(args, ("interactive_hint", "escalate_model", "escalate_model_name", "proxy_pool", "oast_provider"))
    if upd and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, **upd)
    _ingest_hint_file(args.rundir, getattr(args, "hint_file", None))
    res = run_pipeline_resume(
        args.rundir, auto=bool(args.auto), profile=cli_prof, flag_regex=getattr(args, "flag_regex", None),
        time_budget_sec=bsec, inject_auth=getattr(args, "inject_auth", None),
        reopen_auth_blocked=bool(getattr(args, "reopen_auth_blocked", False)),
        include_info=(True if getattr(args, "include_info", False) else None),
        allow_state_probe=(True if getattr(args, "allow_state_probe", False) else None),
    )
    _finish_flow_cli(args.rundir, bool(args.auto), res, resume_mode=True)

def cmd_l5(args):
    sys.exit(0 if _run_layer("l5", l5_report.run, args.rundir, **({"include_info": True} if getattr(args, "include_info", False) else {})) is not None else 1)

def cmd_all(args):
    cli_prof, bsec = resolve_cli_profile(args, default=None), _budget_sec_from_args(args)
    upd = _collect_meta_updates(args, ("import_burp", "burp_url", "burp_file", "browser_recon", "no_browser_recon", "interactive_hint", "escalate_model", "escalate_model_name", "strict_readonly", "proxy_pool", "oast_provider"))
    if getattr(args, "auth", None):
        meta = state.read(args.rundir, "meta")
        if meta is None:
            raise state.LayerError("meta.json 不存在——请先跑 `new` 初始化 run 目录")
        seed = auth.parse_accounts_file(args.auth, meta["target"])
        auth.save_seed(args.rundir, seed)
        upd.update(auth_seed=True, auth_seed_count=len(seed.get("accounts") or []))
    _ingest_hint_file(args.rundir, getattr(args, "hint_file", None))
    if upd and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, **upd)
    res = run_pipeline_all(
        args.rundir, auto=bool(args.auto), profile=cli_prof, flag_regex=getattr(args, "flag_regex", None),
        time_budget_sec=bsec, include_info=(True if getattr(args, "include_info", False) else None),
        allow_state_probe=(True if getattr(args, "allow_state_probe", False) else None),
    )
    _finish_flow_cli(args.rundir, bool(args.auto), res, resume_mode=False)

def cmd_copilot(args):
    import signal as _sig
    import threading as _th
    from urllib.parse import urlsplit as _usplit
    rd, meta = args.rundir, state.read(args.rundir, "meta")
    if meta is None:
        if not getattr(args, "target", None):
            raise state.LayerError("rundir 尚未初始化，请同时传入 --target <URL>")
        sp = _usplit(args.target)
        scope_raw = getattr(args, "scope", None)
        scope = [h.strip() for h in scope_raw.split(",") if h.strip()] if scope_raw else ([sp.hostname] if sp.hostname else ["127.0.0.1"])
        scope_ports = getattr(args, "scope_ports", None) or ([sp.port] if sp.port else None)
        auth.clear_secrets()
        state.new_run(rd, args.target, scope, profile="blackbox", **({"scope_ports": list(scope_ports)} if scope_ports else {}))
        if getattr(args, "auth", None):
            auth.save_seed(rd, auth.parse_accounts_file(args.auth, args.target))
        record_last_run(rd)
        meta = state.read(rd, "meta") or {}

    target, scope_hosts = str(meta.get("target") or getattr(args, "target", "") or ""), list(meta.get("scope") or [])
    mcfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    scope_ports = mcfg.get("scope_ports") or None
    listen_raw = str(getattr(args, "listen", None) or "127.0.0.1:8088").strip()
    lh, lp = (listen_raw.rsplit(":", 1)[0], int(listen_raw.rsplit(":", 1)[1])) if ":" in listen_raw else ("127.0.0.1", int(listen_raw))
    if lh.strip("[]").lower() not in ("127.0.0.1", "localhost", "::1"):
        raise state.LayerError(f"副驾驶代理仅允许绑定本地回环地址，拒绝：{lh}")
    sink = copilot_ingest.CopilotEventSink(rd, target, scope_hosts, scope_ports=scope_ports)
    worker = copilot_worker.CopilotWorker(rd, target, scope_hosts, scope_ports=scope_ports)
    proxy = copilot_ingest.LocalCopilotProxy(sink, host=lh, port=lp, upstream_proxy=getattr(args, "upstream_proxy", None))
    burp_ing = copilot_ingest.BurpMcpIngestor(sink, url=getattr(args, "burp_url", None)) if getattr(args, "burp_mcp", False) else None
    har_ing = copilot_ingest.HarDirectoryWatcher(sink, args.watch_har) if getattr(args, "watch_har", None) else None
    stop_ev = _th.Event()
    if _th.current_thread() is _th.main_thread():
        for sig_name in ("SIGINT", "SIGTERM"):
            if (sig_v := getattr(_sig, sig_name, None)) is not None:
                try:
                    _sig.signal(sig_v, lambda _s, _f: stop_ev.set())
                except (ValueError, OSError):
                    pass
    duration = getattr(args, "duration", None)
    deadline = (time.monotonic() + float(duration)) if (duration and float(duration) > 0) else None
    ph, pp = proxy.start()
    listen_disp, totals = f"http://{ph}:{pp}", {"processed": 0, "cards_pushed": 0, "t3_found": 0}
    try:
        with _rate_breaker.open_rundir_guard(rd) as guard_obj:
            last_render = 0.0
            while not stop_ev.is_set():
                for ing in (burp_ing, har_ing):
                    if ing is not None:
                        ing.poll_once()
                res = worker.process_pending(max_events=50)
                for k in totals:
                    totals[k] += int(res.get(k) or 0)
                now_m = time.monotonic()
                if now_m - last_render >= 2.0 or res.get("processed"):
                    pending_c = sum(1 for c in (state.read(rd, "authz_queue") or ()) if isinstance(c, dict) and not (isinstance(c.get("human_decision"), dict) and c["human_decision"].get("verdict")))
                    cli_ui.render_copilot_dashboard(rd, {
                        "listen": listen_disp, "scope": scope_hosts, "actors": sink.known_actors(),
                        "captured": sink.captured_count, "processed": totals["processed"],
                        "t3_found": totals["t3_found"], "cards_pending": pending_c,
                        "human_challenge_endpoints": guard_obj.list_human_challenge_endpoints() if hasattr(guard_obj, "list_human_challenge_endpoints") else [],
                    })
                    last_render = now_m
                if deadline is not None and time.monotonic() >= deadline:
                    break
                stop_ev.wait(0.25)
            res_tail = worker.process_pending(max_events=200)
            for k in totals:
                totals[k] += int(res_tail.get(k) or 0)
            try:
                l4_review.run(rd, interactive=False)
                l5_report.run(rd)
            except Exception:                                     # noqa: BLE001
                pass
    finally:
        proxy.stop()
    print(f"✔ copilot 会话结束：listen={listen_disp} captured={sink.captured_count} processed={totals['processed']} cards={totals['cards_pushed']} t3={totals['t3_found']} skipped_oob={sink.skipped_out_of_scope}")
    sys.exit(0)

def cmd_status(args):
    ckpt, tasks, findings, authz_q = (state.read(args.rundir, k) for k in ("checkpoint", "l1", "l2_findings", "authz_queue"))
    cli_ui.render_status_dashboard(
        args.rundir, state.summarize(args.rundir),
        checkpoint=ckpt if isinstance(ckpt, dict) else None, tasks=tasks if isinstance(tasks, list) else None,
        findings=findings if isinstance(findings, list) else None, authz_queue=authz_q if isinstance(authz_q, list) else None,
    )

def main():
    ap = argparse.ArgumentParser(description="五层流水线")
    sub = ap.add_subparsers(dest="cmd", required=True)
    def _sub(name, fn, *, need_rundir=True, opts=()):
        sp = sub.add_parser(name)
        if need_rundir:
            sp.add_argument("--rundir", required=True)
        for fl, kw in opts:
            sp.add_argument(fl, **kw)
        sp.set_defaults(func=fn)
        return sp

    p = _sub("new", cmd_new, need_rundir=False, opts=(("--target", {"required": True}), ("--scope", {"required": True})))
    add_scan_options(p, "N")
    p.add_argument("--rundir", required=True)
    add_scan_options(_sub("l0", cmd_l0, opts=(("--rounds", {"type": int, "default": None}), ("--goal", {"default": None}))), "0")
    _sub("l1", cmd_l1, opts=(("--top-n", {"type": int, "default": l1_plan.DEFAULT_TOP_N}),))
    add_scan_options(_sub("l2", cmd_l2, opts=(("--rounds", {"type": int, "default": l2_execute.DEFAULT_ROUNDS}), ("--max-tasks", {"type": int, "default": None}), ("--only", {"default": None}), ("--resume-deferred", {"action": "store_true"}))), "2")
    add_scan_options(_sub("l25", cmd_l25), "5")
    _sub("inject-hint", cmd_inject_hint, opts=tuple((f, {"default": None}) for f in ("--task", "--text", "--raw-http")))
    _sub("l4", cmd_l4, opts=(("--auto", {"action": "store_true"}), ("--decide", {"nargs": 2, "metavar": ("CARD_ID", "VERDICT"), "default": None}), ("--note", {"default": ""}), ("--severity", {"default": None}), ("--export-fp", {"nargs": "?", "const": "", "default": None, "metavar": "OUT_PATH"}), ("--approve-probe", {"default": None, "metavar": "CARD_ID"})))
    _sub("l5", cmd_l5, opts=(("--include-info", {"action": "store_true"}),))
    add_scan_options(_sub("all", cmd_all), "A")
    p_res = _sub("resume", cmd_resume)
    add_scan_options(p_res, "R")
    for fl, kw in (("--add-time", {"default": None}), ("--inject-auth", {"default": None}), ("--reopen-auth-blocked", {"action": "store_true"})):
        p_res.add_argument(fl, **kw)
    _sub("inject-auth", cmd_inject_auth, opts=(*tuple((f, {"default": None}) for f in ("--auth", "--identity", "--bearer", "--cookie", "--role", "--team")), ("--verify", {"action": "store_true"}), ("--reopen-auth-blocked", {"action": "store_true"})))
    _sub("export-fp", cmd_export_fp, opts=(("--out", {"default": None}),))
    _sub("status", cmd_status)
    _sub("copilot", cmd_copilot, opts=(*tuple((f, {"default": None}) for f in ("--target", "--scope", "--upstream-proxy", "--burp-url", "--watch-har", "--auth")), ("--scope-ports", {"type": _parse_scope_ports, "default": None}), ("--listen", {"default": "127.0.0.1:8088"}), ("--burp-mcp", {"action": "store_true"}), ("--duration", {"type": float, "default": None})))

    args = ap.parse_args()
    try:
        resolve_cli_profile(args, default=None)
        _resolve_proxy_pool_arg(getattr(args, "proxy_pool", None))
        _resolve_oast_provider_arg(getattr(args, "oast_provider", None))
        if getattr(args, "add_time", None) is not None:
            if getattr(args, "time_budget", None) is not None or getattr(args, "time_budget_minutes", None) is not None:
                raise ValueError("--add-time 不能与 --time-budget 或 --time-budget-minutes 同时传入")
            parse_duration_seconds(args.add_time, source="--add-time")
    except ValueError as exc:
        ap.error(str(exc))
    args.func(args)

if __name__ == "__main__":
    main()
