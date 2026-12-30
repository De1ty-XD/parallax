#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""五层安全测试流水线统一 CLI 入口。

各层作为独立子命令运行，不共享内存状态，全部状态存于 <rundir> 下的 JSON 文件（见 state.py）。
子命令：new / l0 / l1 / l2 / l25 / l4 / l5 / all / resume / status。
"""
import argparse
import os
import re
import shlex
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(HERE)
for _p in (HERE, os.path.join(_ROOT, "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth           # noqa: E402
import authz_queue    # noqa: E402
import budget         # noqa: E402
import cli_ui         # noqa: E402
import copilot_ingest # noqa: E402
import copilot_worker # noqa: E402
import parsers as _parsers  # noqa: E402
import rate_breaker as _rate_breaker  # noqa: E402
import state          # noqa: E402
import l0_recon       # noqa: E402
import l1_plan        # noqa: E402
import l2_execute     # noqa: E402
import l25_escalate   # noqa: E402
import l4_review      # noqa: E402
import l5_report      # noqa: E402
import oob_listener   # noqa: E402

LAYER_ORDER = ["l0", "l1", "l2", "l25", "l4", "l5"]
_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smh]?)\s*$", re.I)


def last_run_pointer_path() -> str:
    explicit = os.environ.get("PARALLAX_LAST_RUN_FILE")
    if explicit:
        return os.path.abspath(explicit)
    return os.path.join(_ROOT, ".parallax-last-run")


def record_last_run(rundir: str) -> None:
    """Persist the latest run directory path with 0600 permissions."""
    if not rundir:
        return
    ptr = last_run_pointer_path()
    try:
        parent = os.path.dirname(ptr)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = ptr + f".{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(os.path.abspath(rundir) + "\n")
        os.replace(tmp, ptr)
    except OSError:
        pass


def parse_duration_seconds(raw, *, source: str = "--add-time") -> float:
    """Parse duration like '600', '300s', '10m', or '1.5h' into positive seconds."""
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"{source} 必须为正时长（如 600、300s、10m）")
    s = str(raw).strip()
    m = _DURATION_RE.match(s)
    if not m:
        raise ValueError(f"{source} 格式无效：{raw!r}（示例：600、300s、10m、1h）")
    val = float(m.group(1))
    unit = m.group(2).lower()
    mult = 3600.0 if unit == "h" else (60.0 if unit == "m" else 1.0)
    secs = val * mult
    if secs <= 0:
        raise ValueError(f"{source} 必须大于 0：{raw!r}")
    return secs


def _print_run_summary(rundir: str, *, status: str, elapsed_sec: float, deferred: int) -> None:
    eps = state.read(rundir, "l0")
    ep_count = len(eps) if isinstance(eps, list) else 0
    tasks = state.read(rundir, "l1")
    task_counts: dict[str, int] = {}
    if isinstance(tasks, list):
        for t in tasks:
            if isinstance(t, dict):
                st = str(t.get("status") or "unknown")
                task_counts[st] = task_counts.get(st, 0) + 1
    l5_meta = state.read(rundir, "l5_meta")
    l5_meta = l5_meta if isinstance(l5_meta, dict) else {}
    findings = state.read(rundir, "l2_findings")
    auto_cnt = l5_meta.get("auto_confirmed_count")
    if not isinstance(auto_cnt, int) or isinstance(auto_cnt, bool):
        auto_cnt = sum(1 for f in (findings or []) if isinstance(f, dict) and f.get("assert_tier") == "T3")
    q = state.read(rundir, "authz_queue")
    pending_cards = sum(
        1 for c in (q or [])
        if isinstance(c, dict)
        and not (isinstance(c.get("human_decision"), dict) and c["human_decision"].get("verdict"))
        and str(c.get("queue_state") or "needs_confirm") == "needs_confirm"
    )
    cli_ui.render_run_summary(
        rundir,
        status=status,
        elapsed_sec=elapsed_sec,
        endpoints=ep_count,
        task_counts=task_counts,
        auto_confirmed=int(auto_cnt or 0),
        review_pending=pending_cards,
        deferred=deferred,
        report_path=os.path.join(rundir, "report.md"),
    )


def _resume_hint(rundir, layer, *, extra_args=None):
    cmd = f"续跑：python pipeline/run.py {layer} --rundir {shlex.quote(str(rundir))}"
    if extra_args:
        cmd += " " + " ".join(shlex.quote(str(a)) for a in extra_args)
    return cmd


def _run_layer(name, fn, rundir, *, resume_extra=None, **kwargs):
    """统一的层执行外壳：计时、输出摘要、失败时写入 errors/<layer>.error.json 并返回 None。
    调用方据此决定退出码与后续流程。
    """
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
        dt = time.time() - t0
        cli_ui.render_layer_fail(
            name, dt, e,
            os.path.join(rundir, "errors", name + ".error.json"),
            _resume_hint(rundir, name, extra_args=resume_extra),
        )
        return None

    dt = time.time() - t0
    if not (isinstance(result, dict) and result.get("enabled") is False):
        state.clear_error(rundir, name)
    cli_ui.render_layer_done(name, dt, result)
    return result


def _parse_scope_ports(raw):
    if not raw:
        return None
    ports = []
    for item in str(raw).split(","):
        s = item.strip()
        if not s:
            continue
        try:
            p = int(s)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"非法端口：{s!r}") from exc
        if not (1 <= p <= 65535):
            raise argparse.ArgumentTypeError(f"端口超出范围 1..65535：{p}")
        if p not in ports:
            ports.append(p)
    return ports or None


def _parse_budget_seconds_arg(raw):
    try:
        secs = budget.parse_budget_seconds(raw, unit="seconds", source="--time-budget")
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return 0.0 if secs is None else secs


def _parse_budget_minutes_arg(raw):
    try:
        secs = budget.parse_budget_seconds(raw, unit="minutes", source="--time-budget-minutes")
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    return 0.0 if secs is None else secs / 60.0


def _budget_sec_from_args(args):
    secs_raw = getattr(args, "time_budget", None)
    mins_raw = getattr(args, "time_budget_minutes", None)
    if secs_raw is not None and mins_raw is not None:
        raise ValueError("--time-budget 与 --time-budget-minutes 不能同时传入")
    if secs_raw is not None:
        secs = budget.parse_budget_seconds(secs_raw, unit="seconds", source="--time-budget")
        return 0.0 if secs is None else secs
    if mins_raw is not None:
        secs = budget.parse_budget_seconds(mins_raw, unit="minutes", source="--time-budget-minutes")
        return 0.0 if secs is None else secs
    return None


def resolve_cli_profile(args, *, default=None):
    """解析 CLI 模式开关（--blackbox / --ctf / --profile），冲突时抛出 ValueError。"""
    use_bb = bool(getattr(args, "blackbox", False))
    use_ctf = bool(getattr(args, "ctf", False))
    raw_prof = getattr(args, "profile", None)
    prof = str(raw_prof).strip().lower() if raw_prof is not None else None
    if use_bb and use_ctf:
        raise ValueError("--blackbox 与 --ctf 不能同时传入")
    if use_bb and prof == "ctf":
        raise ValueError("--blackbox 与 --profile ctf 冲突")
    if use_ctf and prof == "blackbox":
        raise ValueError("--ctf 与 --profile blackbox 冲突")
    if use_ctf:
        return "ctf"
    if use_bb:
        return "blackbox"
    if prof in ("blackbox", "ctf"):
        return prof
    return default


def _add_profile_switch_args(parser, *, is_new: bool = False):
    parser.add_argument(
        "--blackbox",
        action="store_true",
        help="纯黑盒 Web 渗透模式（默认；严格关闭全部 CTF 旗帜提取与脱敏豁免）",
    )
    parser.add_argument(
        "--ctf",
        action="store_true",
        help="CTF 夺旗模式（启用 2B/2C 旗帜识别、受控提取、脱敏保留与命旗早停）",
    )
    parser.add_argument(
        "--profile",
        choices=["blackbox", "ctf"],
        default=None,
        help=(
            "运行档位：blackbox（默认纯黑盒渗透）或 ctf（Web CTF 夺旗）；等价于 --blackbox / --ctf"
            if is_new
            else "可选：覆盖运行档位 blackbox 或 ctf（默认继承 meta.json，等价于 --blackbox / --ctf）"
        ),
    )


def _apply_profile_config(rundir, *, profile=None, flag_regex=None, time_budget_sec=None):
    """同步 profile / flag_regex / time_budget_sec 到 meta.json，返回生效的 (profile, flag_regex)。"""
    norm_input = _parsers.normalize_profile(profile) if profile is not None else None
    updates = {}
    if norm_input is not None:
        updates["profile"] = norm_input
    if flag_regex is not None:
        updates["flag_regex"] = flag_regex
    if time_budget_sec is not None:
        updates["time_budget_sec"] = time_budget_sec
    if updates and state.read(rundir, "meta") is not None:
        state.update_meta_config(rundir, **updates)
    meta = state.read(rundir, "meta")
    cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
    eff_profile = _parsers.normalize_profile(norm_input or cfg.get("profile") or "blackbox")
    eff_flag_regex = flag_regex if flag_regex is not None else cfg.get("flag_regex")
    return eff_profile, eff_flag_regex


def _resolve_proxy_pool_arg(raw_path) -> str | None:
    """校验并规范化可选 --proxy-pool 文件路径（未传返回 None，100% 本地零外联）。"""
    if raw_path is None:
        return None
    s = str(raw_path).strip()
    if not s:
        raise ValueError("--proxy-pool 路径不能为空")
    norm_p = os.path.abspath(os.path.expanduser(s))
    _rate_breaker.load_proxy_pool_file(norm_p, strict=True)
    return norm_p


def _resolve_oast_provider_arg(raw_url) -> str | None:
    """校验可选 --oast-provider URL（未传返回 None，默认保持纯本地零外联）。"""
    if raw_url is None:
        return None
    s = str(raw_url).strip()
    if not s:
        raise ValueError("--oast-provider 不能为空")
    norm = oob_listener.normalize_oast_provider_url(s)
    if not norm:
        raise ValueError("--oast-provider 必须为合法 http(s) URL")
    return norm


def _base_elapsed(rundir):
    ckpt = state.read(rundir, "checkpoint")
    prev = ckpt.get("elapsed_sec") if isinstance(ckpt, dict) else 0.0
    return float(prev) if isinstance(prev, (int, float)) and not isinstance(prev, bool) else 0.0


def _session_elapsed(base_elapsed, session_started):
    return round(base_elapsed + max(0.0, time.monotonic() - session_started), 3)


def cmd_new(args):
    eff_prof = resolve_cli_profile(args, default="blackbox")
    scope = [h.strip() for h in args.scope.split(",") if h.strip()]
    bsec = _budget_sec_from_args(args)
    extra_cfg = {
        "scope_wildcard": bool(args.scope_wildcard),
        "import_burp": bool(getattr(args, "import_burp", False)),
        "browser_recon": bool(getattr(args, "browser_recon", False)),
        "profile": eff_prof,
        "include_info": bool(getattr(args, "include_info", False)),
    }
    if getattr(args, "flag_regex", None):
        extra_cfg["flag_regex"] = args.flag_regex
    if getattr(args, "allow_state_probe", False):
        extra_cfg["allow_state_probe"] = True
    if getattr(args, "strict_readonly", False):
        extra_cfg["strict_readonly"] = True
    if bsec is not None:
        extra_cfg["time_budget_sec"] = bsec
    scope_ports = getattr(args, "scope_ports", None)
    if scope_ports:
        extra_cfg["scope_ports"] = list(scope_ports)
    if getattr(args, "burp_url", None):
        extra_cfg["burp_url"] = args.burp_url
    if getattr(args, "burp_file", None):
        extra_cfg["burp_file"] = args.burp_file
    if getattr(args, "no_browser_recon", False):
        extra_cfg["no_browser_recon"] = True
    if getattr(args, "interactive_hint", False):
        extra_cfg["interactive_hint"] = True
    if getattr(args, "escalate_model", None):
        extra_cfg["escalate_model"] = args.escalate_model
    if getattr(args, "escalate_model_name", None):
        extra_cfg["escalate_model_name"] = args.escalate_model_name
    pp_path = _resolve_proxy_pool_arg(getattr(args, "proxy_pool", None))
    if pp_path is not None:
        extra_cfg["proxy_pool"] = pp_path
    oast_url = _resolve_oast_provider_arg(getattr(args, "oast_provider", None))
    if oast_url is not None:
        extra_cfg["oast_provider"] = oast_url
    seed = None
    if getattr(args, "auth", None):
        seed = auth.parse_accounts_file(args.auth, args.target)
        extra_cfg["auth_seed"] = True
        extra_cfg["auth_seed_count"] = len(seed.get("accounts") or [])
    state.new_run(args.rundir, args.target, scope, **extra_cfg)
    if seed is not None:
        auth.save_seed(args.rundir, seed)
    record_last_run(args.rundir)
    print(f"已初始化 run 目录：{args.rundir}")
    print(f"  目标：{args.target}")
    print(f"  范围：{scope}")
    print(f"  档位：{extra_cfg['profile']}")
    if extra_cfg.get("flag_regex"):
        print(f"  Flag 正则：{extra_cfg['flag_regex']}")
    if scope_ports:
        print(f"  范围端口：{scope_ports}")
    if seed is not None:
        print(f"  外部账号种子：{extra_cfg['auth_seed_count']} 个（已以 0600 写入 l0_auth_seed.json）")
    if args.scope_wildcard:
        print("  作用域通配：已开启（scope 里的 *.suffix 会放行子域，授权边界已放宽）")


def cmd_l0(args):
    pp_path = _resolve_proxy_pool_arg(getattr(args, "proxy_pool", None))
    if pp_path is not None and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, proxy_pool=pp_path)
    oast_url = _resolve_oast_provider_arg(getattr(args, "oast_provider", None))
    if oast_url is not None and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, oast_provider=oast_url)
    if getattr(args, "auth", None):
        meta = state.read(args.rundir, "meta")
        if meta is None:
            raise state.LayerError("meta.json 不存在——请先跑 `new` 初始化 run 目录")
        seed = auth.parse_accounts_file(args.auth, meta["target"])
        auth.save_seed(args.rundir, seed)
    kwargs = {}
    if getattr(args, "rounds", None) is not None:
        kwargs["rounds"] = args.rounds
    if args.goal:
        kwargs["goal"] = args.goal
    if getattr(args, "import_burp", False):
        kwargs["import_burp"] = True
    if getattr(args, "burp_url", None):
        kwargs["burp_url"] = args.burp_url
    if getattr(args, "burp_file", None):
        kwargs["burp_file"] = args.burp_file
    if getattr(args, "no_browser_recon", False):
        kwargs["browser_recon"] = False
    elif getattr(args, "browser_recon", False):
        kwargs["browser_recon"] = True
    r = _run_layer("l0", l0_recon.run, args.rundir, **kwargs)
    sys.exit(0 if r is not None else 1)


def cmd_l1(args):
    r = _run_layer("l1", l1_plan.run, args.rundir, top_n=args.top_n)
    sys.exit(0 if r is not None else 1)


def cmd_l2(args):
    cli_prof = resolve_cli_profile(args, default=None)
    only = [x.strip() for x in args.only.split(",")] if args.only else None
    bsec = _budget_sec_from_args(args)
    eff_profile, eff_flag_regex = _apply_profile_config(
        args.rundir,
        profile=cli_prof,
        flag_regex=getattr(args, "flag_regex", None),
        time_budget_sec=bsec,
    )
    if getattr(args, "include_info", False):
        state.update_meta_config(args.rundir, include_info=True)
    if getattr(args, "allow_state_probe", False):
        state.update_meta_config(args.rundir, allow_state_probe=True)
    if getattr(args, "strict_readonly", False):
        state.update_meta_config(args.rundir, strict_readonly=True)
    pp_path = _resolve_proxy_pool_arg(getattr(args, "proxy_pool", None))
    if pp_path is not None and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, proxy_pool=pp_path)
    oast_url = _resolve_oast_provider_arg(getattr(args, "oast_provider", None))
    if oast_url is not None and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, oast_provider=oast_url)
    meta = state.read(args.rundir, "meta") or {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    eff_budget_arg = bsec if bsec is not None else meta_cfg.get("time_budget_sec")
    kwargs = {
        "rounds": args.rounds,
        "max_tasks": args.max_tasks,
        "only": only,
        "profile": eff_profile,
        "flag_regex": eff_flag_regex,
    }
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
    kwargs = {}
    if getattr(args, "interactive_hint", False):
        kwargs["interactive_hint"] = True
    if getattr(args, "hint_file", None):
        kwargs["hint_file"] = args.hint_file
    if getattr(args, "escalate_model", None):
        kwargs["escalate_model"] = args.escalate_model
    if getattr(args, "escalate_model_name", None):
        kwargs["escalate_model_name"] = args.escalate_model_name
    if getattr(args, "auto", False):
        kwargs["auto"] = True
    r = _run_layer("l25", l25_escalate.run, args.rundir, **kwargs)
    sys.exit(0 if r is not None else 1)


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
        rec = state.record_hot_hint(args.rundir, {
            "task_id": getattr(args, "task", None) or "",
            "kind": "raw_http" if raw_http_txt else "direction",
            "raw_http": raw_http_txt,
            "text": text_dir,
        })
    except Exception as exc:                                      # noqa: BLE001
        print(f"✖ 注入接力提示失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"✔ 已写入 0600 接力提示：{rec['hint_id']}（kind={rec['kind']}，下次 l25 / resume 自动消费）")
    sys.exit(0)


def cmd_l4(args):
    if getattr(args, "approve_probe", None):
        res = copilot_worker.approve_write_probe(args.rundir, args.approve_probe)
        print(f"✔ 已执行单次人工授权重放：card={res['card_id']} {res['method']} {res['url']} → HTTP {res['status']}（配额已消耗）")
        sys.exit(0)
    if getattr(args, "decide", None):
        card_id, verdict = args.decide
        res = l4_review.record_human_decision(
            args.rundir,
            card_id,
            verdict,
            note=getattr(args, "note", "") or "",
            severity=getattr(args, "severity", None),
        )
        print(f"✔ 已记录人工裁决：card={res['card_id']} verdict={res['verdict']} state={res['queue_state']}")
        sys.exit(0)
    if getattr(args, "export_fp", None) is not None:
        out_path = args.export_fp or None
        payload = l4_review.export_false_positives(args.rundir, out_path=out_path)
        dest = out_path or os.path.join(args.rundir, state.FILES["fp_samples"])
        print(f"✔ 已导出 {payload['count']} 条合法/误报回归样本 → {dest}")
        sys.exit(0)
    r = _run_layer("l4", l4_review.run, args.rundir, interactive=not args.auto)
    sys.exit(0 if r is not None else 1)


def cmd_export_fp(args):
    out_path = getattr(args, "out", None) or None
    payload = l4_review.export_false_positives(args.rundir, out_path=out_path)
    dest = out_path or os.path.join(args.rundir, state.FILES["fp_samples"])
    print(f"✔ 已导出 {payload['count']} 条合法/误报回归样本 → {dest}")
    sys.exit(0)


def cmd_inject_auth(args):
    source = None
    if getattr(args, "auth", None):
        source = args.auth
    else:
        iid = str(getattr(args, "identity", None) or "").strip()
        if not iid:
            print("✖ 请传入 --auth <json文件> 或 --identity <id> 配合 --bearer / --cookie", file=sys.stderr)
            sys.exit(2)
        item = {"identity_id": iid}
        if getattr(args, "bearer", None):
            item["bearer"] = args.bearer
        if getattr(args, "cookie", None):
            item["cookie_header"] = args.cookie
        if getattr(args, "role", None):
            item["role"] = args.role
        if getattr(args, "team", None):
            item["team"] = args.team
        source = item
    try:
        res = auth.hot_inject_auth(
            args.rundir,
            source,
            verify_now=bool(getattr(args, "verify", False)),
            reopen_blocked=bool(getattr(args, "reopen_auth_blocked", False)),
        )
    except Exception as exc:                                      # noqa: BLE001
        print(f"✖ 热补凭据失败：{type(exc).__name__}: {auth.redact(str(exc))}", file=sys.stderr)
        sys.exit(1)
    print(
        f"✔ 热补凭据成功：注入 {len(res['injected_ids'])} 个身份 {res['injected_ids']}"
        f"（origin={res['origin']}，总身份数={res['total_identities']}，修订={res['auth_revision']}）"
    )
    if res.get("reopened_task_ids"):
        print(f"  已重新打开因鉴权受阻的任务：{len(res['reopened_task_ids'])} 条")
    sys.exit(0)


_ESC_TASK_RE = re.compile(r"^(.*)-(?:esc|piv)(\d+)\Z")


def _persisted_ctf_flag_hit(rundir, profile, l2_result=None) -> bool:
    if str(profile or "").strip().lower() != "ctf":
        return False
    if any(isinstance(f, dict) and f.get("ctf_flag_matched") for f in (state.read(rundir, "l2_findings") or ())):
        return True
    if isinstance(l2_result, dict) and l2_result.get("ctf_flag_hit"):
        return True
    return False


def _mark_batch_budget_deferred(rundir, batch_ids, *, reason="budget_dispatch_cutoff"):
    id_set = {str(x) for x in (batch_ids or ()) if x}
    if not id_set:
        return

    def _mutate(cur):
        out = []
        for t in (cur or []):
            if (
                isinstance(t, dict)
                and t.get("task_id") in id_set
                and (t.get("status") or "pending") in ("pending", "wave1_paused_for_l25")
            ):
                nt = dict(t)
                nt["status"] = "budget_deferred"
                nt["defer_reason"] = reason
                out.append(nt)
            else:
                out.append(t)
        return out

    state.update(rundir, "l1", _mutate, default=[])


def _reset_paused_wave1_to_pending(rundir, paused_ids=None) -> list[str]:
    want_set = {str(x) for x in paused_ids if x} if paused_ids is not None else None
    restored: list[str] = []

    def _mutate(cur):
        restored.clear()
        out = []
        for t in (cur or []):
            if (
                isinstance(t, dict)
                and t.get("status") == "wave1_paused_for_l25"
                and (want_set is None or str(t.get("task_id") or "") in want_set)
            ):
                nt = dict(t)
                nt["status"] = "pending"
                nt.pop("defer_reason", None)
                if nt.get("task_id"):
                    restored.append(str(nt["task_id"]))
                out.append(nt)
            else:
                out.append(t)
        return out

    state.update(rundir, "l1", _mutate, default=[])
    return restored


def _run_escalation_rounds_if_needed(rundir, pre_l25_ids, *, total_budget=None, l2_start=None,
                                     profile=None, flag_regex=None, interrupt_event=None,
                                     budget_policy=None, checkpoint_touch_fn=None):
    """有界迭代调度 L2.5 进阶与焦点深挖子作业（无强信号时严格 1 轮，深挖最多 3 轮）。"""
    esc_cap = min(8, max(0, int(getattr(l25_escalate, "MAX_ESCALATIONS", 8))))
    disc_cap = min(12, max(0, int(getattr(l25_escalate, "MAX_DISCOVERED_ROUTE_TASKS", 12))))
    try:
        _raw_piv_cap = (
            l25_escalate._max_cross_attack_pivots()
            if callable(getattr(l25_escalate, "_max_cross_attack_pivots", None))
            else 2
        )
        piv_cap = min(4, max(0, int(_raw_piv_cap)))
    except (TypeError, ValueError):
        piv_cap = 2
    focus_on = hasattr(l25_escalate, "focus_escalation_enabled") and l25_escalate.focus_escalation_enabled()
    try:
        max_esc_iters = max(1, min(3, int(os.environ.get("FX_L25_MAX_ROUNDS", "3"))))
    except (TypeError, ValueError):
        max_esc_iters = 3

    seen_ids = set(pre_l25_ids or ())
    any_ran = False
    last_result = None

    def _effective_esc_policy():
        if budget_policy is not None:
            return budget_policy if getattr(budget_policy, "enabled", False) else None
        if total_budget is not None and l2_start is not None:
            pol = budget.TimeBudgetPolicy(total_budget, start_time=l2_start, clock=time.monotonic)
            return pol if pol.enabled else None
        return None

    def _collect_pending_esc():
        l1_now = state.read(rundir, "l1") or []
        by_id = {
            t.get("task_id"): t for t in l1_now
            if isinstance(t, dict) and t.get("task_id")
        }
        picked = []
        for t in l1_now:
            if not isinstance(t, dict) or t.get("status") != "pending":
                continue
            tid = str(t.get("task_id") or "")
            if not tid or tid in seen_ids:
                continue
            m = _ESC_TASK_RE.fullmatch(tid)
            if not m:
                continue
            rid = state.root_task_id_of(t)
            pid = str(t.get("parent_task_id") or "").strip()
            parent = (by_id.get(pid) if pid else None) or by_id.get(rid) or by_id.get(m.group(1))
            if not _esc_restrictions_match_parent(t, parent):
                continue
            wm = state.get_task_working_memory(rundir, rid)
            if isinstance(wm, dict):
                wm_st = wm.get("status")
                if wm_st in ("stopped_ctf_flag", "exhausted") or (
                    wm_st == "stopped_t3" and t.get("focus_extraction") is not True
                ):
                    continue
                if int(wm.get("rounds_used") or 0) >= int(wm.get("round_budget") or 16):
                    continue
            picked.append(t)
        piv_picked = [t for t in picked if t.get("source") == "cross_attack_pivot"][:piv_cap]
        reg_picked = [
            t for t in picked
            if t.get("source") not in ("discovered_route", "cross_attack_pivot")
        ][:esc_cap]
        disc_picked = [t for t in picked if t.get("source") == "discovered_route"][:disc_cap]
        return piv_picked + reg_picked + disc_picked

    first_batch = _collect_pending_esc()
    if not first_batch:
        return {"ran": False, "ok": True, "interrupted": False}

    raw_meta_esc = state.read(rundir, "meta")
    meta_cfg_esc = (raw_meta_esc.get("config") or {}) if isinstance(raw_meta_esc, dict) else {}
    eff_prof_esc = str(
        profile or (meta_cfg_esc.get("profile") if isinstance(meta_cfg_esc, dict) else "") or "blackbox"
    ).strip().lower()
    has_focus = focus_on and any(t.get("focus_escalation") is True for t in first_batch)
    eff_max_iters = max_esc_iters if (has_focus or (focus_on and eff_prof_esc == "ctf")) else 1

    for esc_iter in range(1, eff_max_iters + 1):
        batch = first_batch if esc_iter == 1 else _collect_pending_esc()
        if not batch:
            break
        batch_ids = [t["task_id"] for t in batch]
        seen_ids.update(batch_ids)

        esc_kwargs = {
            "only": batch_ids,
            "max_tasks": len(batch_ids),
            "profile": profile,
            "flag_regex": flag_regex,
        }
        if interrupt_event is not None:
            esc_kwargs["interrupt_event"] = interrupt_event
        esc_policy = _effective_esc_policy()
        if esc_policy is not None:
            if esc_policy.elapsed() >= esc_policy.dispatch_cutoff_sec:
                print(f"  ⏱️ 已达总预算派发截止线（{esc_policy.elapsed():.1f}s/{esc_policy.dispatch_cutoff_sec:.1f}s），跳过 l2-esc{esc_iter} 复跑（{len(batch_ids)} 条）")
                _mark_batch_budget_deferred(rundir, batch_ids, reason="budget_dispatch_cutoff")
                return {
                    "ran": any_ran,
                    "ok": True,
                    "interrupted": False,
                    "skipped_for_budget": True,
                    **({"result": last_result} if last_result is not None else {}),
                }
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
            active_focus = False
            for t in batch:
                if t.get("focus_escalation") is True:
                    wm = state.get_task_working_memory(rundir, state.root_task_id_of(t))
                    if not isinstance(wm, dict) or (
                        wm.get("status") not in ("stopped_t3", "stopped_ctf_flag", "exhausted")
                        and int(wm.get("rounds_used") or 0) < int(wm.get("round_budget") or 16)
                    ):
                        active_focus = True
                        break
            if not active_focus:
                has_more_pending = bool(_collect_pending_esc())
                has_pivot = (
                    hasattr(l25_escalate, "has_cross_attack_pivot_candidates")
                    and l25_escalate.has_cross_attack_pivot_candidates(rundir, batch)
                )
                has_ctf_extract = (
                    hasattr(l25_escalate, "has_ctf_extract_candidates")
                    and l25_escalate.has_ctf_extract_candidates(rundir, batch, profile=eff_prof_esc)
                )
                if not has_more_pending and not has_pivot and not has_ctf_extract:
                    break
            if interrupt_event is not None and interrupt_event.is_set():
                return {"ran": any_ran, "ok": True, "interrupted": True, "result": last_result, "layer": layer_tag}
            post_policy = _effective_esc_policy()
            if post_policy is not None and post_policy.elapsed() >= post_policy.dispatch_cutoff_sec:
                print(f"  ⏱️ 已达总预算派发截止线（{post_policy.elapsed():.1f}s/{post_policy.dispatch_cutoff_sec:.1f}s），跳过 l25-r{esc_iter + 1} 规划")
                return {
                    "ran": any_ran,
                    "ok": True,
                    "interrupted": False,
                    "skipped_for_budget": True,
                    **({"result": last_result} if last_result is not None else {}),
                }
            r25_tag = f"l25-r{esc_iter + 1}"
            if callable(checkpoint_touch_fn):
                checkpoint_touch_fn(r25_tag)
            r25_next = _run_layer(r25_tag, l25_escalate.run, rundir)
            if r25_next is None:
                return {"ran": True, "ok": False, "interrupted": False, "new_esc_ids": batch_ids, "layer": r25_tag}
            if callable(checkpoint_touch_fn):
                checkpoint_touch_fn(r25_tag)

    return {
        "ran": any_ran,
        "ok": True,
        "interrupted": False,
        **({"result": last_result} if last_result is not None else {}),
    }


_ESC_AUTH_RESTRICTION_KEYS = (
    "anonymous", "identity_id", "pin_session", "requires_auth",
    "identity_requirement", "auth_requirement", "requirements",
)


def _esc_restrictions_match_parent(child, parent):
    if not isinstance(parent, dict):
        return True
    for k in _ESC_AUTH_RESTRICTION_KEYS:
        if parent.get(k) != child.get(k):
            return False
    return True


def _execute_pipeline_flow(
    rundir,
    *,
    resume_mode: bool,
    auto: bool = False,
    profile=None,
    flag_regex=None,
    time_budget_sec=None,
    inject_auth=None,
    reopen_auth_blocked: bool = False,
    include_info=None,
    allow_state_probe=None,
    interrupt_event=None,
):
    """单一真相源编排器：统一全量运行（all）与断点续跑（resume）的 L0–L5、升阶深挖、预算与早停状态机。"""
    session_start = time.monotonic()
    base_elapsed = _base_elapsed(rundir) if resume_mode else 0.0
    meta = state.read(rundir, "meta")
    if resume_mode and meta is None:
        raise state.LayerError("meta.json 不存在——请先跑 `new` 初始化 run 目录")
    meta = meta or {}
    eff_profile, eff_flag_regex = _apply_profile_config(
        rundir,
        profile=profile,
        flag_regex=flag_regex,
        time_budget_sec=time_budget_sec,
    )
    if include_info:
        state.update_meta_config(rundir, include_info=True)
    if allow_state_probe:
        state.update_meta_config(rundir, allow_state_probe=True)
    meta = state.read(rundir, "meta") or meta
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    eff_budget_arg = time_budget_sec if time_budget_sec is not None else meta_cfg.get("time_budget_sec")

    hot_injected = None
    if resume_mode:
        if inject_auth:
            hot_injected = auth.hot_inject_auth(
                rundir, inject_auth, target_origin=meta.get("target"), reopen_blocked=reopen_auth_blocked,
            )
        else:
            hot_injected = auth.maybe_ingest_hot_auth(
                rundir, target_origin=meta.get("target"), reopen_blocked=reopen_auth_blocked,
            )

    state.update_checkpoint(
        rundir,
        status="running",
        profile=eff_profile,
        interrupted=False,
        active_layer=None,
        elapsed_sec=_session_elapsed(base_elapsed, session_start),
    )

    auto_esc_rerun = os.environ.get("FX_L25_AUTO_RERUN", "1") != "0"
    use_global_budget = budget.global_time_budget_enabled()
    l2_start = None
    ran_layers = []
    skipped_layers = []
    l2_result = None

    def _touch_checkpoint(layer, **extra):
        elapsed = _session_elapsed(base_elapsed, session_start)
        state.update_checkpoint(rundir, active_layer=layer, elapsed_sec=elapsed, **extra)
        return elapsed

    def _fail(layer, **extra):
        _reset_paused_wave1_to_pending(rundir)
        elapsed = _session_elapsed(base_elapsed, session_start)
        state.update_checkpoint(rundir, status="failed", active_layer=layer, elapsed_sec=elapsed)
        return {
            "ok": False, "failed_layer": layer, "elapsed_sec": elapsed,
            "ran_layers": ran_layers, "skipped_layers": skipped_layers, **extra,
        }

    def _pause(layer):
        _reset_paused_wave1_to_pending(rundir)
        elapsed = _session_elapsed(base_elapsed, session_start)
        state.update_checkpoint(rundir, status="paused", interrupted=True, active_layer=layer, elapsed_sec=elapsed)
        return {
            "ok": True, "status": "paused", "interrupted": True, "active_layer": layer,
            "elapsed_sec": elapsed, "ran_layers": ran_layers, "skipped_layers": skipped_layers,
            "hot_injected": hot_injected, "l2": l2_result,
        }

    global_budget = None
    total_budget = None
    if use_global_budget:
        try:
            total_budget = budget.resolve_budget_seconds(eff_budget_arg)
        except ValueError as exc:
            err_layer = "l2" if resume_mode else "l0"
            state.record_error(rundir, err_layer, exc)
            return _fail(err_layer, budget_error=str(exc))
        if total_budget is not None:
            pipeline_clock_start = session_start - base_elapsed
            global_budget = budget.TimeBudgetPolicy(
                total_budget,
                start_time=pipeline_clock_start,
                clock=time.monotonic,
            )

    for layer_name, layer_fn in (("l0", l0_recon.run), ("l1", l1_plan.run)):
        if resume_mode and state.read(rundir, layer_name) is not None:
            skipped_layers.append(layer_name)
            continue
        _touch_checkpoint(layer_name)
        if layer_name == "l0":
            layer_kw = {"budget_policy": global_budget} if global_budget is not None else {}
        elif global_budget is not None:
            layer_kw = {"budget_policy": global_budget}
        elif eff_budget_arg is not None:
            layer_kw = {"time_budget_sec": eff_budget_arg}
        else:
            layer_kw = {}
        if _run_layer(layer_name, layer_fn, rundir, **layer_kw) is None:
            return _fail(layer_name)
        ran_layers.append(layer_name)
        _touch_checkpoint(layer_name)

    should_run_l2 = True
    if resume_mode:
        _reset_paused_wave1_to_pending(rundir)
        persisted_ctf_hit = _persisted_ctf_flag_hit(rundir, eff_profile)
        remaining = [
            t for t in (state.read(rundir, "l1") or [])
            if isinstance(t, dict) and t.get("status") in ("pending", "budget_deferred", "wave1_paused_for_l25")
        ]
        should_run_l2 = bool(remaining and not persisted_ctf_hit)

    _l1_before_l2 = state.read(rundir, "l1") or []
    _active_statuses = ("pending", "budget_deferred", "wave1_paused_for_l25") if resume_mode else ("pending",)
    _focus_ids = [
        str(t.get("task_id"))
        for t in _l1_before_l2
        if isinstance(t, dict)
        and t.get("status") in _active_statuses
        and t.get("target_affinity") == "focus"
        and isinstance(t.get("task_id"), str) and t.get("task_id")
    ]
    _sibling_ids = [
        str(t.get("task_id"))
        for t in _l1_before_l2
        if isinstance(t, dict)
        and t.get("status") in _active_statuses
        and t.get("target_affinity") == "sibling"
        and isinstance(t.get("task_id"), str) and t.get("task_id")
    ]
    _sibling_id_set = set(_sibling_ids)
    _use_focus_first = bool(
        l1_plan.subpath_focus_first_enabled()
        and should_run_l2
        and _focus_ids
        and _sibling_ids
    )
    _focus_phase_ids = (
        [
            str(t.get("task_id"))
            for t in _l1_before_l2
            if isinstance(t, dict)
            and t.get("status") in _active_statuses
            and t.get("target_affinity") != "sibling"
            and isinstance(t.get("task_id"), str) and t.get("task_id")
        ]
        if _use_focus_first else None
    )

    wave_budget_policy = global_budget
    if should_run_l2:
        _touch_checkpoint("l2")
        l2_start = time.monotonic()
        if wave_budget_policy is None:
            try:
                _w1_bsec = budget.resolve_budget_seconds(eff_budget_arg)
            except ValueError:
                _w1_bsec = None
            if _w1_bsec is not None and _w1_bsec >= 600.0:
                wave_budget_policy = budget.TimeBudgetPolicy(
                    _w1_bsec,
                    start_time=l2_start,
                    clock=time.monotonic,
                )
        l2_kwargs = {"profile": eff_profile, "flag_regex": eff_flag_regex}
        if resume_mode:
            l2_kwargs["resume_deferred"] = True
        if wave_budget_policy is not None:
            l2_kwargs["budget_policy"] = wave_budget_policy
        if eff_budget_arg is not None:
            l2_kwargs["time_budget_sec"] = eff_budget_arg
        if interrupt_event is not None:
            l2_kwargs["interrupt_event"] = interrupt_event
        if _use_focus_first and _focus_phase_ids:
            l2_kwargs["only"] = _focus_phase_ids
        if wave_budget_policy is not None:
            wave_budget_policy.set_wave1_active(True)
        try:
            l2_result = _run_layer("l2", l2_execute.run, rundir, **l2_kwargs)
            if l2_result is None:
                return _fail("l2")
            ran_layers.append("l2")
            _touch_checkpoint("l2")
            if isinstance(l2_result, dict) and l2_result.get("interrupted"):
                return _pause("l2")
            if (
                isinstance(l2_result, dict)
                and not l2_result.get("interrupted")
                and not l2_result.get("budget_deferred")
                and not l2_result.get("wave1_paused")
                and not l2_result.get("ctf_flag_hit")
            ):
                still_pending_ids = [
                    str(t.get("task_id"))
                    for t in (state.read(rundir, "l1") or [])
                    if isinstance(t, dict)
                    and t.get("status") == "pending"
                    and isinstance(t.get("task_id"), str)
                    and t.get("task_id")
                    and (not _use_focus_first or t.get("task_id") not in _sibling_id_set)
                ]
                if still_pending_ids:
                    reopen_kwargs = dict(l2_kwargs)
                    reopen_kwargs.pop("resume_deferred", None)
                    reopen_kwargs.pop("only", None)
                    reopen_budget = (
                        wave_budget_policy
                        if wave_budget_policy is not None
                        else budget.TimeBudgetPolicy(
                            budget.resolve_budget_seconds(eff_budget_arg),
                            start_time=l2_start,
                            clock=time.monotonic,
                        )
                    )
                    if reopen_budget.enabled:
                        reopen_kwargs["budget_policy"] = reopen_budget
                        if reopen_budget.elapsed() >= reopen_budget.dispatch_cutoff_sec:
                            _mark_batch_budget_deferred(rundir, still_pending_ids)
                            still_pending_ids = []
                if still_pending_ids:
                    _touch_checkpoint("l2-reopen")
                    reopen_res = _run_layer(
                        "l2-reopen", l2_execute.run, rundir,
                        only=still_pending_ids, **reopen_kwargs,
                    )
                    if reopen_res is None:
                        return _fail("l2-reopen")
                    ran_layers.append("l2-reopen")
                    _touch_checkpoint("l2-reopen")
                    if isinstance(reopen_res, dict) and reopen_res.get("interrupted"):
                        return _pause("l2-reopen")
                    if isinstance(reopen_res, dict) and reopen_res.get("ctf_flag_hit"):
                        l2_result = dict(l2_result, ctf_flag_hit=True)
        finally:
            if wave_budget_policy is not None:
                wave_budget_policy.set_wave1_active(False)
    else:
        skipped_layers.append("l2")

    _touch_checkpoint("l25")
    pre_l25_ids = {
        t.get("task_id")
        for t in (state.read(rundir, "l1") or [])
        if isinstance(t, dict) and t.get("task_id")
    }
    if _run_layer("l25", l25_escalate.run, rundir, auto=bool(auto)) is None:
        return _fail("l25")
    ran_layers.append("l25")
    _touch_checkpoint("l25")

    ctf_hit = _persisted_ctf_flag_hit(rundir, eff_profile, l2_result=l2_result)
    if auto_esc_rerun and not ctf_hit:
        if not use_global_budget:
            try:
                total_budget = budget.resolve_budget_seconds(eff_budget_arg)
            except ValueError as exc:
                state.record_error(rundir, "l2-esc1", exc)
                return _fail("l2-esc1", budget_error=str(exc))
        esc_info = _run_escalation_rounds_if_needed(
            rundir, pre_l25_ids,
            total_budget=total_budget,
            l2_start=l2_start,
            profile=eff_profile,
            flag_regex=eff_flag_regex,
            interrupt_event=interrupt_event,
            budget_policy=wave_budget_policy,
            checkpoint_touch_fn=_touch_checkpoint,
        )
        if not esc_info["ok"]:
            return _fail(esc_info.get("layer") or "l2-esc1", new_esc_ids=esc_info.get("new_esc_ids") or [])
        if esc_info.get("interrupted"):
            return _pause(esc_info.get("layer") or "l2-esc1")
        if isinstance(esc_info.get("result"), dict) and esc_info["result"].get("ctf_flag_hit"):
            l2_result = dict(l2_result or {}, ctf_flag_hit=True)

    paused_wave1_ids = [
        str(t.get("task_id"))
        for t in (state.read(rundir, "l1") or [])
        if isinstance(t, dict)
        and t.get("status") == "wave1_paused_for_l25"
        and isinstance(t.get("task_id"), str)
        and t.get("task_id")
    ]
    if paused_wave1_ids:
        if interrupt_event is not None and interrupt_event.is_set():
            return _pause("l2-backfill")
        eff_bf_pol = wave_budget_policy
        if eff_bf_pol is None and l2_start is not None:
            eff_bf_tb = total_budget
            if eff_bf_tb is None and eff_budget_arg is not None:
                try:
                    eff_bf_tb = budget.resolve_budget_seconds(eff_budget_arg)
                except ValueError:
                    eff_bf_tb = None
            if eff_bf_tb is not None:
                _bp = budget.TimeBudgetPolicy(eff_bf_tb, start_time=l2_start, clock=time.monotonic)
                if _bp.enabled:
                    eff_bf_pol = _bp
        if eff_bf_pol is not None:
            eff_bf_pol.set_wave1_active(False)
        can_backfill = (
            not _persisted_ctf_flag_hit(rundir, eff_profile, l2_result=l2_result)
            and (
                eff_bf_pol is None
                or not eff_bf_pol.enabled
                or eff_bf_pol.elapsed() < eff_bf_pol.dispatch_cutoff_sec
            )
        )
        if can_backfill:
            _reset_paused_wave1_to_pending(rundir, paused_wave1_ids)
            bf_kwargs = {
                "only": paused_wave1_ids,
                "profile": eff_profile,
                "flag_regex": eff_flag_regex,
            }
            if eff_bf_pol is not None and eff_bf_pol.enabled:
                bf_kwargs["budget_policy"] = eff_bf_pol
            elif eff_budget_arg is not None:
                bf_kwargs["time_budget_sec"] = eff_budget_arg
            if interrupt_event is not None:
                bf_kwargs["interrupt_event"] = interrupt_event
            _touch_checkpoint("l2-backfill")
            bf_res = _run_layer("l2-backfill", l2_execute.run, rundir, **bf_kwargs)
            if bf_res is None:
                return _fail("l2-backfill")
            ran_layers.append("l2-backfill")
            _touch_checkpoint("l2-backfill")
            if isinstance(bf_res, dict) and bf_res.get("interrupted"):
                return _pause("l2-backfill")
            if isinstance(bf_res, dict) and bf_res.get("ctf_flag_hit"):
                l2_result = dict(l2_result or {}, ctf_flag_hit=True)
        remaining_paused_ids = [
            str(t.get("task_id"))
            for t in (state.read(rundir, "l1") or [])
            if isinstance(t, dict)
            and t.get("status") == "wave1_paused_for_l25"
            and isinstance(t.get("task_id"), str)
            and t.get("task_id")
        ]
        if remaining_paused_ids:
            _mark_batch_budget_deferred(rundir, remaining_paused_ids, reason="budget_dispatch_cutoff")

    if _use_focus_first and not _persisted_ctf_flag_hit(rundir, eff_profile, l2_result=l2_result):
        if interrupt_event is not None and interrupt_event.is_set():
            return _pause("l2-sibling")
        sibling_rem_ids = [
            str(t.get("task_id"))
            for t in (state.read(rundir, "l1") or [])
            if isinstance(t, dict)
            and t.get("task_id") in _sibling_id_set
            and t.get("status") in _active_statuses
        ]
        if sibling_rem_ids:
            sib_policy = wave_budget_policy
            if sib_policy is None and l2_start is not None:
                eff_sib_tb = total_budget
                if eff_sib_tb is None and eff_budget_arg is not None:
                    try:
                        eff_sib_tb = budget.resolve_budget_seconds(eff_budget_arg)
                    except ValueError:
                        eff_sib_tb = None
                if eff_sib_tb is not None:
                    _sp = budget.TimeBudgetPolicy(eff_sib_tb, start_time=l2_start, clock=time.monotonic)
                    if _sp.enabled:
                        sib_policy = _sp
            if sib_policy is not None and sib_policy.enabled and sib_policy.elapsed() >= sib_policy.dispatch_cutoff_sec:
                print(
                    f"  ⏱️ 焦点阶段后已达预算派发截止线（{sib_policy.elapsed():.1f}s/{sib_policy.dispatch_cutoff_sec:.1f}s），"
                    f"延迟剩余兄弟分支任务（{len(sibling_rem_ids)} 条）"
                )
                _mark_batch_budget_deferred(rundir, sibling_rem_ids, reason="budget_dispatch_cutoff")
            else:
                sib_kwargs = {
                    "only": sibling_rem_ids,
                    "profile": eff_profile,
                    "flag_regex": eff_flag_regex,
                }
                if resume_mode:
                    sib_kwargs["resume_deferred"] = True
                if sib_policy is not None and sib_policy.enabled:
                    sib_kwargs["budget_policy"] = sib_policy
                elif eff_budget_arg is not None:
                    sib_kwargs["time_budget_sec"] = eff_budget_arg
                if interrupt_event is not None:
                    sib_kwargs["interrupt_event"] = interrupt_event
                _touch_checkpoint("l2-sibling")
                sib_res = _run_layer("l2-sibling", l2_execute.run, rundir, **sib_kwargs)
                if sib_res is None:
                    return _fail("l2-sibling")
                ran_layers.append("l2-sibling")
                _touch_checkpoint("l2-sibling")
                if isinstance(sib_res, dict) and sib_res.get("interrupted"):
                    return _pause("l2-sibling")
                if isinstance(sib_res, dict) and sib_res.get("ctf_flag_hit"):
                    l2_result = dict(l2_result or {}, ctf_flag_hit=True)
                if (
                    auto_esc_rerun
                    and not _persisted_ctf_flag_hit(rundir, eff_profile, l2_result=l2_result)
                    and not (
                        sib_policy is not None
                        and sib_policy.enabled
                        and sib_policy.elapsed() >= sib_policy.dispatch_cutoff_sec
                    )
                ):
                    pre_sib_l25_ids = {
                        t.get("task_id")
                        for t in (state.read(rundir, "l1") or [])
                        if isinstance(t, dict) and t.get("task_id")
                    }
                    _touch_checkpoint("l25-sibling")
                    if _run_layer("l25-sibling", l25_escalate.run, rundir) is None:
                        return _fail("l25-sibling")
                    ran_layers.append("l25-sibling")
                    _touch_checkpoint("l25-sibling")
                    sib_esc_info = _run_escalation_rounds_if_needed(
                        rundir, pre_sib_l25_ids,
                        total_budget=total_budget,
                        l2_start=l2_start,
                        profile=eff_profile,
                        flag_regex=eff_flag_regex,
                        interrupt_event=interrupt_event,
                        budget_policy=wave_budget_policy,
                        checkpoint_touch_fn=_touch_checkpoint,
                    )
                    if not sib_esc_info["ok"]:
                        return _fail(
                            sib_esc_info.get("layer") or "l2-esc1",
                            new_esc_ids=sib_esc_info.get("new_esc_ids") or [],
                        )
                    if sib_esc_info.get("interrupted"):
                        return _pause(sib_esc_info.get("layer") or "l2-esc1")

    remaining_paused_before_l4 = [
        str(t.get("task_id"))
        for t in (state.read(rundir, "l1") or [])
        if isinstance(t, dict)
        and t.get("status") == "wave1_paused_for_l25"
        and isinstance(t.get("task_id"), str)
        and t.get("task_id")
    ]
    if remaining_paused_before_l4:
        _mark_batch_budget_deferred(rundir, remaining_paused_before_l4, reason="budget_dispatch_cutoff")

    _touch_checkpoint("l4")
    if _run_layer("l4", l4_review.run, rundir, interactive=not auto) is None:
        return _fail("l4")
    ran_layers.append("l4")
    _touch_checkpoint("l4")

    still_deferred = sum(
        1 for t in (state.read(rundir, "l1") or [])
        if isinstance(t, dict) and t.get("status") == "budget_deferred"
    )
    final_status = "budget_reached" if still_deferred > 0 else "completed"
    elapsed = _session_elapsed(base_elapsed, session_start)
    state.update_checkpoint(
        rundir,
        status=(final_status if resume_mode else ("budget_reached" if still_deferred > 0 else "running")),
        interrupted=False,
        active_layer="l5",
        elapsed_sec=elapsed,
        budget_deferred=still_deferred,
    )
    l5_kw = {"include_info": True} if (not resume_mode and include_info) else {}
    if _run_layer("l5", l5_report.run, rundir, **l5_kw) is None:
        return _fail("l5")
    ran_layers.append("l5")
    elapsed = _session_elapsed(base_elapsed, session_start)
    state.update_checkpoint(
        rundir, status=final_status, interrupted=False,
        active_layer=None, elapsed_sec=elapsed, budget_deferred=still_deferred,
    )
    return {
        "ok": True,
        "status": final_status,
        "interrupted": False,
        "budget_deferred": still_deferred,
        "elapsed_sec": elapsed,
        "ran_layers": ran_layers,
        "skipped_layers": skipped_layers,
        "hot_injected": hot_injected,
        "l2": l2_result,
    }


def run_pipeline_all(rundir, *, auto=False, profile=None, flag_regex=None,
                     time_budget_sec=None, include_info=None,
                     allow_state_probe=None, interrupt_event=None):
    """全量执行五层流水线（L0–L5、L2.5 升阶深挖、Wave-1 预算让窗与剩余预算自动回填）。"""
    return _execute_pipeline_flow(
        rundir,
        resume_mode=False,
        auto=auto,
        profile=profile,
        flag_regex=flag_regex,
        time_budget_sec=time_budget_sec,
        include_info=include_info,
        allow_state_probe=allow_state_probe,
        interrupt_event=interrupt_event,
    )


def run_pipeline_resume(rundir, *, auto=False, profile=None, flag_regex=None,
                        time_budget_sec=None, inject_auth=None,
                        reopen_auth_blocked=False, include_info=None,
                        allow_state_probe=None, interrupt_event=None):
    """无损续跑流水线（跳过已完成的 L0/L1，绝不重跑已 proven/exhausted 的任务）。"""
    return _execute_pipeline_flow(
        rundir,
        resume_mode=True,
        auto=auto,
        profile=profile,
        flag_regex=flag_regex,
        time_budget_sec=time_budget_sec,
        inject_auth=inject_auth,
        reopen_auth_blocked=reopen_auth_blocked,
        include_info=include_info,
        allow_state_probe=allow_state_probe,
        interrupt_event=interrupt_event,
    )


def cmd_resume(args):
    cli_prof = resolve_cli_profile(args, default=None)
    add_time_raw = getattr(args, "add_time", None)
    secs_raw = getattr(args, "time_budget", None)
    mins_raw = getattr(args, "time_budget_minutes", None)
    if add_time_raw is not None and (secs_raw is not None or mins_raw is not None):
        print("✖ --add-time 不能与 --time-budget 或 --time-budget-minutes 同时传入", file=sys.stderr)
        sys.exit(2)
    if add_time_raw is not None:
        try:
            added_sec = parse_duration_seconds(add_time_raw, source="--add-time")
        except ValueError as exc:
            print(f"✖ {exc}", file=sys.stderr)
            sys.exit(2)
        base_el = _base_elapsed(args.rundir)
        bsec = base_el + added_sec
    else:
        bsec = _budget_sec_from_args(args)
    res_updates = {}
    if getattr(args, "interactive_hint", False):
        res_updates["interactive_hint"] = True
    if getattr(args, "escalate_model", None):
        res_updates["escalate_model"] = args.escalate_model
    if getattr(args, "escalate_model_name", None):
        res_updates["escalate_model_name"] = args.escalate_model_name
    pp_path = _resolve_proxy_pool_arg(getattr(args, "proxy_pool", None))
    if pp_path is not None:
        res_updates["proxy_pool"] = pp_path
    oast_url = _resolve_oast_provider_arg(getattr(args, "oast_provider", None))
    if oast_url is not None:
        res_updates["oast_provider"] = oast_url
    if res_updates and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, **res_updates)
    if getattr(args, "hint_file", None) and os.path.isfile(str(args.hint_file).strip()):
        hf_raw = open(str(args.hint_file).strip(), encoding="utf-8", errors="replace").read().strip()
        if hf_raw:
            is_raw = bool(re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/\d", hf_raw, re.I))
            state.record_hot_hint(args.rundir, {
                "kind": "raw_http" if is_raw else "direction",
                "raw_http": hf_raw if is_raw else "",
                "text": "" if is_raw else hf_raw,
            })
    res = run_pipeline_resume(
        args.rundir,
        auto=bool(args.auto),
        profile=cli_prof,
        flag_regex=getattr(args, "flag_regex", None),
        time_budget_sec=bsec,
        inject_auth=getattr(args, "inject_auth", None),
        reopen_auth_blocked=bool(getattr(args, "reopen_auth_blocked", False)),
        include_info=(True if getattr(args, "include_info", False) else None),
        allow_state_probe=(True if getattr(args, "allow_state_probe", False) else None),
    )
    if not res.get("ok"):
        fl = res.get("failed_layer") or "l2"
        print(f"\n{fl} 这一层失败，续跑停在这——")
        print(_resume_hint(args.rundir, fl))
        sys.exit(1)
    if res.get("interrupted"):
        print(f"\n⏸️ 流水线已优雅暂停（累计耗时 {res['elapsed_sec']:.1f}s）。")
        print(f"继续续跑：python pipeline/run.py resume --rundir {shlex.quote(str(args.rundir))}" + (" --auto" if args.auto else ""))
        sys.exit(130)
    if res.get("budget_deferred", 0) > 0:
        record_last_run(args.rundir)
        _print_run_summary(args.rundir, status="budget_reached", elapsed_sec=res.get("elapsed_sec", 0.0), deferred=res["budget_deferred"])
        print(f"继续续跑：parallax resume {shlex.quote(str(args.rundir))} --add-time 10m" + (" --auto" if args.auto else ""))
    else:
        record_last_run(args.rundir)
        _print_run_summary(args.rundir, status="completed", elapsed_sec=res.get("elapsed_sec", 0.0), deferred=0)
        print(f"续跑完成（跳过 {res['skipped_layers']}，执行 {res['ran_layers']}）。报告：{os.path.join(args.rundir, 'report.md')}")
    sys.exit(0)


def cmd_l5(args):
    kwargs = {"include_info": True} if getattr(args, "include_info", False) else {}
    r = _run_layer("l5", l5_report.run, args.rundir, **kwargs)
    sys.exit(0 if r is not None else 1)


def cmd_all(args):
    cli_prof = resolve_cli_profile(args, default=None)
    bsec = _budget_sec_from_args(args)
    dyn_updates = {}
    if getattr(args, "auth", None):
        meta = state.read(args.rundir, "meta")
        if meta is None:
            raise state.LayerError("meta.json 不存在——请先跑 `new` 初始化 run 目录")
        seed = auth.parse_accounts_file(args.auth, meta["target"])
        auth.save_seed(args.rundir, seed)
        dyn_updates["auth_seed"] = True
        dyn_updates["auth_seed_count"] = len(seed.get("accounts") or [])
    if getattr(args, "import_burp", False):
        dyn_updates["import_burp"] = True
    if getattr(args, "burp_url", None):
        dyn_updates["burp_url"] = args.burp_url
    if getattr(args, "burp_file", None):
        dyn_updates["burp_file"] = args.burp_file
    if getattr(args, "browser_recon", False):
        dyn_updates["browser_recon"] = True
    if getattr(args, "no_browser_recon", False):
        dyn_updates["no_browser_recon"] = True
    if getattr(args, "interactive_hint", False):
        dyn_updates["interactive_hint"] = True
    if getattr(args, "escalate_model", None):
        dyn_updates["escalate_model"] = args.escalate_model
    if getattr(args, "escalate_model_name", None):
        dyn_updates["escalate_model_name"] = args.escalate_model_name
    pp_path = _resolve_proxy_pool_arg(getattr(args, "proxy_pool", None))
    if pp_path is not None:
        dyn_updates["proxy_pool"] = pp_path
    oast_url = _resolve_oast_provider_arg(getattr(args, "oast_provider", None))
    if oast_url is not None:
        dyn_updates["oast_provider"] = oast_url
    if getattr(args, "hint_file", None) and os.path.isfile(str(args.hint_file).strip()):
        hf_raw = open(str(args.hint_file).strip(), encoding="utf-8", errors="replace").read().strip()
        if hf_raw:
            is_raw = bool(re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/\d", hf_raw, re.I))
            state.record_hot_hint(args.rundir, {
                "kind": "raw_http" if is_raw else "direction",
                "raw_http": hf_raw if is_raw else "",
                "text": "" if is_raw else hf_raw,
            })
    if dyn_updates and state.read(args.rundir, "meta") is not None:
        state.update_meta_config(args.rundir, **dyn_updates)
    res = run_pipeline_all(
        args.rundir,
        auto=bool(args.auto),
        profile=cli_prof,
        flag_regex=getattr(args, "flag_regex", None),
        time_budget_sec=bsec,
        include_info=(True if getattr(args, "include_info", False) else None),
        allow_state_probe=(True if getattr(args, "allow_state_probe", False) else None),
    )
    if not res.get("ok"):
        fl = res.get("failed_layer") or "l2"
        if res.get("budget_error"):
            print(f"✖ {fl} 失败（0.0s）：ValueError: {res['budget_error']}")
            print(f"  错误详情：{os.path.join(args.rundir, 'errors', f'{fl}.error.json')}")
        elif fl.startswith("l2-esc") and res.get("new_esc_ids"):
            print(f"\n{fl} 这一层失败，流水线停在这——")
            print(_resume_hint(args.rundir, "l2", extra_args=["--only", ",".join(res["new_esc_ids"])]))
        else:
            print(f"\n{fl} 这一层失败，流水线停在这——")
            print(_resume_hint(args.rundir, fl))
        sys.exit(1)
    if res.get("interrupted"):
        act = res.get("active_layer") or "l2"
        elapsed = res.get("elapsed_sec", 0.0)
        if act == "l2":
            print(f"\n⏸️ 收到中断信号，已完成在途任务落盘并优雅暂停（耗时 {elapsed:.1f}s）。")
        else:
            print(f"\n⏸️ {act} 已优雅暂停（耗时 {elapsed:.1f}s）。")
        print(f"继续续跑：python pipeline/run.py resume --rundir {shlex.quote(str(args.rundir))}" + (" --auto" if args.auto else ""))
        sys.exit(130)
    still_deferred = res.get("budget_deferred", 0)
    record_last_run(args.rundir)
    if still_deferred > 0:
        _print_run_summary(args.rundir, status="budget_reached", elapsed_sec=res.get("elapsed_sec", 0.0), deferred=still_deferred)
        print(f"继续续跑：parallax resume {shlex.quote(str(args.rundir))} --add-time 10m" + (" --auto" if args.auto else ""))
    else:
        _print_run_summary(args.rundir, status="completed", elapsed_sec=res.get("elapsed_sec", 0.0), deferred=0)
        print(f"\n全部五层跑完。报告：{os.path.join(args.rundir, 'report.md')}")


def cmd_copilot(args):
    """启动实时伴随式红队副驾驶（本地代理 / Burp MCP / HAR 目录监听 + 后台影子越权与 safe_proof）。"""
    import signal as _sig
    import threading as _th
    from urllib.parse import urlsplit as _usplit

    rd = args.rundir
    meta = state.read(rd, "meta")
    if meta is None:
        if not getattr(args, "target", None):
            raise state.LayerError("rundir 尚未初始化，请同时传入 --target <URL>")
        sp = _usplit(args.target)
        scope_raw = getattr(args, "scope", None)
        scope = [h.strip() for h in scope_raw.split(",") if h.strip()] if scope_raw else ([sp.hostname] if sp.hostname else ["127.0.0.1"])
        scope_ports = getattr(args, "scope_ports", None)
        if not scope_ports and sp.port:
            scope_ports = [sp.port]
        extra = {"profile": "blackbox", "scope_ports": list(scope_ports) if scope_ports else None}
        state.new_run(rd, args.target, scope, **{k: v for k, v in extra.items() if v is not None})
        if getattr(args, "auth", None):
            seed = auth.parse_accounts_file(args.auth, args.target)
            auth.save_seed(rd, seed)
        record_last_run(rd)
        meta = state.read(rd, "meta") or {}

    target = str(meta.get("target") or getattr(args, "target", "") or "")
    scope_hosts = list(meta.get("scope") or [])
    mcfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    scope_ports = mcfg.get("scope_ports") or None

    listen_raw = str(getattr(args, "listen", None) or "127.0.0.1:8088").strip()
    if ":" in listen_raw:
        lh, lp_s = listen_raw.rsplit(":", 1)
        lp = int(lp_s)
    else:
        lh, lp = "127.0.0.1", int(listen_raw)
    if lh.strip("[]").lower() not in ("127.0.0.1", "localhost", "::1"):
        raise state.LayerError(f"副驾驶代理仅允许绑定本地回环地址，拒绝：{lh}")

    sink = copilot_ingest.CopilotEventSink(rd, target, scope_hosts, scope_ports=scope_ports)
    worker = copilot_worker.CopilotWorker(rd, target, scope_hosts, scope_ports=scope_ports)
    proxy = copilot_ingest.LocalCopilotProxy(
        sink, host=lh, port=lp, upstream_proxy=getattr(args, "upstream_proxy", None),
    )
    burp_ing = copilot_ingest.BurpMcpIngestor(sink, url=getattr(args, "burp_url", None)) if getattr(args, "burp_mcp", False) else None
    har_ing = copilot_ingest.HarDirectoryWatcher(sink, args.watch_har) if getattr(args, "watch_har", None) else None

    stop_ev = _th.Event()
    if _th.current_thread() is _th.main_thread():
        def _on_sig(_s, _f):
            stop_ev.set()
        for sig_name in ("SIGINT", "SIGTERM"):
            sig_v = getattr(_sig, sig_name, None)
            if sig_v is not None:
                try:
                    _sig.signal(sig_v, _on_sig)
                except (ValueError, OSError):
                    pass

    duration = getattr(args, "duration", None)
    deadline = (time.monotonic() + float(duration)) if (duration and float(duration) > 0) else None
    ph, pp = proxy.start()
    listen_disp = f"http://{ph}:{pp}"
    totals = {"processed": 0, "cards_pushed": 0, "t3_found": 0}
    try:
        with _rate_breaker.open_rundir_guard(rd) as guard_obj:
            last_render = 0.0
            while not stop_ev.is_set():
                if burp_ing is not None:
                    burp_ing.poll_once()
                if har_ing is not None:
                    har_ing.poll_once()
                res = worker.process_pending(max_events=50)
                totals["processed"] += int(res.get("processed") or 0)
                totals["cards_pushed"] += int(res.get("cards_pushed") or 0)
                totals["t3_found"] += int(res.get("t3_found") or 0)
                now_m = time.monotonic()
                if now_m - last_render >= 2.0 or res.get("processed"):
                    q_rows = state.read(rd, "authz_queue") or []
                    pending_c = sum(1 for c in q_rows if isinstance(c, dict) and not (isinstance(c.get("human_decision"), dict) and c["human_decision"].get("verdict")))
                    cli_ui.render_copilot_dashboard(rd, {
                        "listen": listen_disp,
                        "scope": scope_hosts,
                        "actors": sink.known_actors(),
                        "captured": sink.captured_count,
                        "processed": totals["processed"],
                        "t3_found": totals["t3_found"],
                        "cards_pending": pending_c,
                        "human_challenge_endpoints": guard_obj.list_human_challenge_endpoints() if hasattr(guard_obj, "list_human_challenge_endpoints") else [],
                    })
                    last_render = now_m
                if deadline is not None and time.monotonic() >= deadline:
                    break
                stop_ev.wait(0.25)
            # 退出前排空最后一批事件
            res_tail = worker.process_pending(max_events=200)
            totals["processed"] += int(res_tail.get("processed") or 0)
            totals["cards_pushed"] += int(res_tail.get("cards_pushed") or 0)
            totals["t3_found"] += int(res_tail.get("t3_found") or 0)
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
    s = state.summarize(args.rundir)
    ckpt = state.read(args.rundir, "checkpoint")
    tasks = state.read(args.rundir, "l1")
    findings = state.read(args.rundir, "l2_findings")
    authz_q = state.read(args.rundir, "authz_queue")
    cli_ui.render_status_dashboard(
        args.rundir, s,
        checkpoint=ckpt if isinstance(ckpt, dict) else None,
        tasks=tasks if isinstance(tasks, list) else None,
        findings=findings if isinstance(findings, list) else None,
        authz_queue=authz_q if isinstance(authz_q, list) else None,
    )


def main():
    ap = argparse.ArgumentParser(description="五层流水线")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("new")
    p.add_argument("--target", required=True)
    p.add_argument("--scope", required=True, help="授权主机白名单，逗号分隔")
    p.add_argument("--scope-ports", type=_parse_scope_ports, default=None,
                   help="可选：授权端口白名单，逗号分隔（如 8093 或 80,443）")
    p.add_argument("--scope-wildcard", action="store_true",
                   help="允许 scope 里的 *.suffix 通配子域（默认关；打开等于放宽授权边界）")
    p.add_argument("--auth", default=None, help="可选：外部账号/会话 JSON 文件路径（秘密单独 0600 落盘）")
    _add_profile_switch_args(p, is_new=True)
    p.add_argument("--flag-regex", default=None,
                   help="可选：CTF 档位自定义 flag 正则（默认匹配 flag{...}/CTF{...}）")
    p.add_argument("--time-budget", type=_parse_budget_seconds_arg, default=None,
                   help="可选：总时间预算（秒；0 表示关闭限制）")
    p.add_argument("--time-budget-minutes", type=_parse_budget_minutes_arg, default=None,
                   help="可选：总时间预算（分钟；0 表示关闭限制）")
    p.add_argument("--import-burp", action="store_true", help="默认关闭：显式开启从 Burp MCP 导入代理 HTTP/WS 历史")
    p.add_argument("--burp-url", default=None, help="可选：覆盖 Burp MCP 服务地址")
    p.add_argument("--burp-file", default=None, help="可选：从离线 Burp XML / W3C HAR / JSON 文件导入流量")
    p.add_argument("--browser-recon", action="store_true", help="显式强制开启 L0 只读 Playwright SPA 流量捕获（默认 auto 检测 SPA 自动启用）")
    p.add_argument("--no-browser-recon", action="store_true", help="显式禁用 L0 Playwright 动态测绘（等价于 FX_L0_BROWSER_RECON=0）")
    p.add_argument("--interactive-hint", action="store_true", help="默认关闭：L2.5 卡点交互式接收一句测试方向或抓包接力")
    p.add_argument("--escalate-model", default=None, help="默认关闭：可选外部强模型 OpenAI 兼容端点 URL（仅发送双重脱敏摘要）")
    p.add_argument("--escalate-model-name", default=None, help="可选：配合 --escalate-model 指定模型名称")
    p.add_argument("--include-info", action="store_true", help="默认关闭：将低危安全响应头配置项纳入结构化报告主块")
    p.add_argument("--allow-state-probe", action="store_true", help="默认关闭：仅针对独立隔离靶机显式允许状态变更写探针")
    p.add_argument("--strict-readonly", action="store_true", help="默认关闭：全局禁止有状态测试对象自建写请求（纯只读消费）")
    p.add_argument("--proxy-pool", default=None, help="默认关闭：可选上游代理池文件路径（每行一个 http/socks5 代理，忽略空行与 # 注释）")
    p.add_argument("--oast-provider", default=None, help="默认关闭：可选外部 OAST 轮询服务 URL（issue_token / poll_token / poll_hits；默认纯本地零外联）")
    p.add_argument("--rundir", required=True)
    p.set_defaults(func=cmd_new)

    p = sub.add_parser("l0")
    p.add_argument("--rundir", required=True)
    p.add_argument("--rounds", type=int, default=None,
                   help=f"可选：L0 模型最大轮次（默认按预算自适应，未限时默认 {l0_recon.DEFAULT_ROUNDS}）")
    p.add_argument("--goal", default=None)
    p.add_argument("--auth", default=None, help="可选：刷新外部账号/会话种子 JSON 文件")
    p.add_argument("--import-burp", action="store_true", help="默认关闭：单次开启从 Burp MCP 导入代理 HTTP/WS 历史")
    p.add_argument("--burp-url", default=None, help="可选：覆盖 Burp MCP 服务地址")
    p.add_argument("--burp-file", default=None, help="可选：单次从离线 Burp XML / W3C HAR / JSON 文件导入流量")
    p.add_argument("--browser-recon", action="store_true", help="单次强制开启 L0 只读 Playwright SPA 流量捕获")
    p.add_argument("--no-browser-recon", action="store_true", help="单次禁用 L0 Playwright 动态测绘")
    p.add_argument("--proxy-pool", default=None, help="默认关闭：可选上游代理池文件路径（每行一个 http/socks5 代理）")
    p.add_argument("--oast-provider", default=None, help="默认关闭：可选外部 OAST 轮询服务 URL（默认纯本地零外联）")
    p.set_defaults(func=cmd_l0)

    p = sub.add_parser("l1")
    p.add_argument("--rundir", required=True)
    p.add_argument("--top-n", type=int, default=l1_plan.DEFAULT_TOP_N)
    p.set_defaults(func=cmd_l1)

    p = sub.add_parser("l2")
    p.add_argument("--rundir", required=True)
    p.add_argument("--rounds", type=int, default=l2_execute.DEFAULT_ROUNDS)
    p.add_argument("--max-tasks", type=int, default=None)
    p.add_argument("--only", default=None, help="逗号分隔的 task_id 列表")
    p.add_argument("--resume-deferred", action="store_true",
                   help="继续执行之前因时间预算延后（budget_deferred）的任务")
    _add_profile_switch_args(p)
    p.add_argument("--flag-regex", default=None)
    p.add_argument("--allow-state-probe", action="store_true", help="默认关闭：仅针对独立隔离靶机显式允许状态变更写探针")
    p.add_argument("--proxy-pool", default=None, help="默认关闭：可选上游代理池文件路径（每行一个 http/socks5 代理）")
    p.add_argument("--oast-provider", default=None, help="默认关闭：可选外部 OAST 轮询服务 URL（issue_token / poll_token / poll_hits）")
    p.add_argument("--time-budget", type=_parse_budget_seconds_arg, default=None,
                   help="可选：L2 墙钟预算（秒；0 表示关闭限制）")
    p.add_argument("--time-budget-minutes", type=_parse_budget_minutes_arg, default=None,
                   help="可选：L2 墙钟预算（分钟；0 表示关闭限制，默认不限或读 FX_L2_TIME_BUDGET_SEC）")
    p.set_defaults(func=cmd_l2)

    p = sub.add_parser("l25")
    p.add_argument("--rundir", required=True)
    p.add_argument("--auto", action="store_true", help="非交互自动运行")
    p.add_argument("--interactive-hint", action="store_true", help="卡点交互式接收一句测试方向或抓包文件路径")
    p.add_argument("--hint-file", default=None, help="可选：非交互读入一句方向或原始 HTTP 报文文件")
    p.add_argument("--escalate-model", default=None, help="默认关闭：可选强模型 OpenAI 兼容端点 URL")
    p.add_argument("--escalate-model-name", default=None, help="可选：分流模型名称")
    p.set_defaults(func=cmd_l25)

    p = sub.add_parser("inject-hint")
    p.add_argument("--rundir", required=True)
    p.add_argument("--task", default=None, help="可选：指定目标 task_id 或 root_task_id")
    p.add_argument("--text", default=None, help="一句测试方向提示文本")
    p.add_argument("--raw-http", default=None, help="同源原始 HTTP 请求抓包文件路径")
    p.set_defaults(func=cmd_inject_hint)

    p = sub.add_parser("l4")
    p.add_argument("--rundir", required=True)
    p.add_argument("--auto", action="store_true")
    p.add_argument("--decide", nargs=2, metavar=("CARD_ID", "VERDICT"), default=None,
                   help="非交互记录单张越权复核卡裁决：confirm / legitimate / insufficient")
    p.add_argument("--note", default="", help="配合 --decide 使用的人工裁决备注")
    p.add_argument("--severity", default=None, help="配合 --decide confirm 使用的严重度（critical/high/medium/low）")
    p.add_argument("--export-fp", nargs="?", const="", default=None, metavar="OUT_PATH",
                   help="一键导出人工裁决为合法/误报的反例样本（默认写入 rundir/fp_regression_samples.json）")
    p.add_argument("--approve-probe", default=None, metavar="CARD_ID",
                   help="单次人工开火权：仅对指定待授权写卡片放行 1 组受控跨身份重放")
    p.set_defaults(func=cmd_l4)

    p = sub.add_parser("l5")
    p.add_argument("--rundir", required=True)
    p.add_argument("--include-info", action="store_true", help="默认关闭：将低危安全响应头配置项纳入结构化报告主块")
    p.set_defaults(func=cmd_l5)

    p = sub.add_parser("all")
    p.add_argument("--rundir", required=True)
    p.add_argument("--auto", action="store_true")
    p.add_argument("--auth", default=None, help="可选：刷新外部账号/会话 JSON 文件（0600 落盘）")
    _add_profile_switch_args(p)
    p.add_argument("--flag-regex", default=None)
    p.add_argument("--import-burp", action="store_true", help="可选：启用从 Burp MCP 导入代理 HTTP/WS 历史")
    p.add_argument("--burp-url", default=None, help="可选：覆盖 Burp MCP 服务地址")
    p.add_argument("--burp-file", default=None, help="可选：从离线 Burp XML / W3C HAR / JSON 文件导入流量")
    p.add_argument("--browser-recon", action="store_true", help="显式强制开启 L0 Playwright SPA 动态测绘")
    p.add_argument("--no-browser-recon", action="store_true", help="显式禁用 L0 Playwright 动态测绘")
    p.add_argument("--interactive-hint", action="store_true", help="默认关闭：卡点交互式接收一句方向或抓包接力")
    p.add_argument("--hint-file", default=None, help="可选：预置一句方向或原始 HTTP 抓包文件")
    p.add_argument("--escalate-model", default=None, help="默认关闭：可选强模型 OpenAI 兼容端点 URL（仅发送双重脱敏摘要）")
    p.add_argument("--escalate-model-name", default=None, help="可选：分流模型名称")
    p.add_argument("--include-info", action="store_true", help="默认关闭：将低危安全响应头配置项纳入结构化报告主块")
    p.add_argument("--allow-state-probe", action="store_true", help="默认关闭：仅针对独立隔离靶机显式允许状态变更写探针")
    p.add_argument("--strict-readonly", action="store_true", help="默认关闭：全局禁止有状态测试对象自建写请求（纯只读消费）")
    p.add_argument("--proxy-pool", default=None, help="默认关闭：可选上游代理池文件路径（每行一个 http/socks5 代理）")
    p.add_argument("--oast-provider", default=None, help="默认关闭：可选外部 OAST 轮询服务 URL（issue_token / poll_token / poll_hits）")
    p.add_argument("--time-budget", type=_parse_budget_seconds_arg, default=None,
                   help="可选：总墙钟预算（秒；0 表示关闭限制）")
    p.add_argument("--time-budget-minutes", type=_parse_budget_minutes_arg, default=None,
                   help="可选：L2 墙钟预算（分钟；0 表示关闭限制）")
    p.set_defaults(func=cmd_all)

    p = sub.add_parser("resume")
    p.add_argument("--rundir", required=True)
    p.add_argument("--auto", action="store_true")
    _add_profile_switch_args(p)
    p.add_argument("--flag-regex", default=None)
    p.add_argument("--include-info", action="store_true", help="默认关闭：将低危安全响应头配置项纳入结构化报告主块")
    p.add_argument("--allow-state-probe", action="store_true", help="默认关闭：仅针对独立隔离靶机显式允许状态变更写探针")
    p.add_argument("--proxy-pool", default=None, help="默认关闭：可选上游代理池文件路径（每行一个 http/socks5 代理）")
    p.add_argument("--oast-provider", default=None, help="默认关闭：可选外部 OAST 轮询服务 URL（issue_token / poll_token / poll_hits）")
    p.add_argument("--time-budget", type=_parse_budget_seconds_arg, default=None,
                   help="可选：本次续跑墙钟预算（秒；0 表示关闭限制）")
    p.add_argument("--time-budget-minutes", type=_parse_budget_minutes_arg, default=None,
                   help="可选：本次续跑墙钟预算（分钟；0 表示关闭限制）")
    p.add_argument("--add-time", default=None,
                   help="可选：在已耗时间基础上增量追加预算（如 600、300s、10m；与 --time-budget* 互斥）")
    p.add_argument("--inject-auth", default=None,
                   help="可选：续跑前热注入同源凭据 JSON 文件路径（0600 合入 l0_auth.json）")
    p.add_argument("--reopen-auth-blocked", action="store_true",
                   help="配合热补凭据使用：将之前因未登录/鉴权失败而 exhausted 的任务重置为 pending")
    p.add_argument("--interactive-hint", action="store_true", help="默认关闭：卡点交互式接收一句方向或抓包接力")
    p.add_argument("--hint-file", default=None, help="可选：续跑前注入一句方向或原始 HTTP 抓包文件")
    p.add_argument("--escalate-model", default=None, help="默认关闭：可选强模型 OpenAI 兼容端点 URL")
    p.add_argument("--escalate-model-name", default=None, help="可选：分流模型名称")
    p.set_defaults(func=cmd_resume)

    p = sub.add_parser("inject-auth")
    p.add_argument("--rundir", required=True)
    p.add_argument("--auth", default=None, help="同源热补账号/会话 JSON 文件路径")
    p.add_argument("--identity", default=None, help="单账号快捷注入：身份 ID")
    p.add_argument("--bearer", default=None, help="单账号快捷注入：Bearer Token")
    p.add_argument("--cookie", default=None, help="单账号快捷注入：Cookie 请求头（name=value; ...）")
    p.add_argument("--role", default=None, help="可选：声明角色（写入 claims.role）")
    p.add_argument("--team", default=None, help="可选：声明租户/团队（写入 claims.team）")
    p.add_argument("--verify", action="store_true", help="注入后立即尝试受控验证（需配置 verification_urls 或 login）")
    p.add_argument("--reopen-auth-blocked", action="store_true",
                   help="将之前因鉴权受阻而 exhausted 的任务重新打开为 pending")
    p.set_defaults(func=cmd_inject_auth)

    p = sub.add_parser("export-fp")
    p.add_argument("--rundir", required=True)
    p.add_argument("--out", default=None, help="可选：导出目标 JSON 文件路径")
    p.set_defaults(func=cmd_export_fp)

    p = sub.add_parser("status")
    p.add_argument("--rundir", required=True)
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("copilot")
    p.add_argument("--rundir", required=True)
    p.add_argument("--target", default=None, help="首次启动时指定目标 URL")
    p.add_argument("--scope", default=None, help="授权主机白名单，逗号分隔")
    p.add_argument("--scope-ports", type=_parse_scope_ports, default=None, help="授权端口白名单")
    p.add_argument("--listen", default="127.0.0.1:8088", help="本地伴随代理监听地址（默认 127.0.0.1:8088）")
    p.add_argument("--upstream-proxy", default=None, help="可选：上游代理地址（如串联 Burp）")
    p.add_argument("--burp-mcp", action="store_true", help="同时从 Burp MCP 增量拉取代理历史")
    p.add_argument("--burp-url", default=None, help="覆盖 Burp MCP 服务地址")
    p.add_argument("--watch-har", default=None, help="增量监听目录中的 .har 文件")
    p.add_argument("--auth", default=None, help="可选：预置账号种子文件")
    p.add_argument("--duration", type=float, default=None, help="可选：运行指定秒数后优雅收尾")
    p.set_defaults(func=cmd_copilot)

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
