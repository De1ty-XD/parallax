#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Terminal UI rendering helpers using rich when available, with plain/ANSI fallback."""
from __future__ import annotations

import os
import sys

try:
    from rich import box as _rich_box
    from rich.console import Console as _RichConsole
    from rich.panel import Panel as _RichPanel
    from rich.table import Table as _RichTable
    from rich.text import Text as _RichText
    _HAS_RICH = True
except ImportError:
    _HAS_RICH = False


_WORDMARK = (
    "█▀█ ▄▀█ █▀█ ▄▀█ █   █   ▄▀█ ▀▄▀\n"
    "█▀▀ █▀█ █▀▄ █▀█ █▄▄ █▄▄ █▀█ █ █"
)


def is_tty() -> bool:
    """Return True when stdout is attached to an interactive terminal."""
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def use_color() -> bool:
    """Return True when colored terminal output is enabled."""
    return is_tty() and not os.environ.get("NO_COLOR")


def _ansi(code: str, text: str) -> str:
    if not use_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def _make_console():
    if not _HAS_RICH:
        return None
    if not use_color():
        return _RichConsole(no_color=True, highlight=False, markup=False)
    return _RichConsole(highlight=False)


def _fmt_duration(seconds) -> str:
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return "—"
    sec = max(0.0, float(seconds))
    if sec < 60:
        return f"{sec:.1f}s"
    mins, rem = divmod(int(round(sec)), 60)
    if mins < 60:
        return f"{mins}m{rem:02d}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}h{mins:02d}m"


def _status_dot_plain(label: str, online: bool) -> str:
    dot = _ansi("1;32", "●") if online else _ansi("2;31", "○")
    if not use_color():
        return f"{label}:{'ok' if online else 'off'}"
    return f"{dot} {label}"


def render_banner(version: str, stats: dict | None = None, *, dev_mode: bool = False) -> None:
    """Render the Parallax banner and live environment summary."""
    st = stats if isinstance(stats, dict) else {}
    chips = []
    if "tools" in st:
        chips.append(f"{st['tools']} tools")
    if dev_mode and "checks" in st:
        chips.append(f"{st['checks']} verify")
    svc_items = []
    if "model_up" in st:
        svc_items.append(("model:11434", bool(st["model_up"])))

    console = _make_console()
    if console is not None and use_color():
        body = _RichText()
        body.append(_WORDMARK, style="bold cyan")
        body.append(f"  {version}\n", style="bold white")
        body.append("Web Security Assessment Workbench", style="dim")
        if chips:
            body.append("\n" + "  ·  ".join(chips), style="white")
        if svc_items:
            body.append("\n")
            for idx, (label, ok) in enumerate(svc_items):
                if idx:
                    body.append("   ")
                body.append("● " if ok else "○ ", style="bold green" if ok else "dim red")
                body.append(label, style="green" if ok else "dim")
        console.print(
            _RichPanel(body, border_style="cyan", box=_rich_box.ROUNDED, padding=(0, 2))
        )
        return

    meta = "  ·  ".join(chips)
    svc = "   ".join(_status_dot_plain(lbl, ok) for lbl, ok in svc_items)
    print(_ansi("1;36", f"PARALLAX {version}") + " · Web Security Assessment Workbench")
    if meta:
        print(f"  {meta}")
    if svc:
        print(f"  {svc}")
    print()


def render_help(*, dev_mode: bool = False) -> None:
    """Render grouped CLI command help."""
    groups = [
        ("扫描执行", [
            ("parallax scan <URL> [--auth F] [--auto]", "一键黑盒扫描（自动推导 scope/端口）"),
            ("parallax copilot <URL> [--listen H:P]", "实时伴随式红队副驾（代理摄取+影子越权）"),
            ("parallax run <URL|子命令> [参数]", "快捷扫描或调用分层子命令"),
        ]),
        ("进度、复核与接力", [
            ("parallax status [RUNDIR]", "运行进度看板（默认最近一次）"),
            ("parallax review [RUNDIR] [--decide ID V]", "越权复核卡；裁决后自动刷新报告"),
            ("parallax resume [RUNDIR] [--add-time 10m]", "断点续跑，支持增量追加预算"),
            ("parallax auth [RUNDIR] [参数]", "热注入同源账号/Cookie/Bearer"),
            ("parallax hint [RUNDIR] [参数]", "注入测试方向或同源 HTTP 抓包"),
        ]),
        ("服务与诊断", [
            ("parallax serve [start|stop|status]", "启停本地模型推理服务"),
            ("parallax doctor", "环境、提示词与活跃工具自检"),
        ]),
    ]
    if dev_mode:
        groups.append(("开发验证", [
            ("parallax audit [--target URL]", "目标环境自检"),
            ("parallax verify [--full|--status]", "运行自动化验证套件"),
        ]))

    console = _make_console()
    if console is not None and use_color():
        for title, rows in groups:
            tbl = _RichTable(
                title=title, title_style="bold cyan", title_justify="left",
                show_header=False, box=None, padding=(0, 2),
            )
            tbl.add_column("cmd", style="bold white", width=42, no_wrap=True)
            tbl.add_column("desc", style="dim", overflow="fold")
            for cmd, desc in rows:
                tbl.add_row(cmd, desc)
            console.print(tbl)
            console.print()
        return

    for title, rows in groups:
        print(f"  {title}:")
        for cmd, desc in rows:
            print(f"    {cmd:<44} {desc}")
        print()


def render_layer_start(name: str) -> None:
    """Print layer start header."""
    console = _make_console()
    if console is not None and use_color():
        console.rule(f"[bold cyan]▶ {name}[/bold cyan]", style="cyan")
        return
    print("\n" + "=" * 60)
    print(f"▶ {name} 开始")


def render_layer_done(name: str, dt: float, result) -> None:
    """Print layer completion status line."""
    if isinstance(result, dict):
        detail = "，".join(f"{k}={v}" for k, v in result.items())
        msg = f"✔ {name} 完成（{dt:.1f}s）：{detail}"
    elif isinstance(result, str):
        msg = f"✔ {name} 完成（{dt:.1f}s，{len(result)} 字符）"
    else:
        n = len(result) if isinstance(result, list) else "—"
        msg = f"✔ {name} 完成（{dt:.1f}s，产出 {n} 条）"
    print(_ansi("1;32", msg) if use_color() else msg)


def render_layer_fail(name: str, dt: float, exc: Exception, error_path: str, resume_hint: str) -> None:
    """Print layer failure summary and recovery hint."""
    head = f"✖ {name} 失败（{dt:.1f}s）：{type(exc).__name__}: {exc}"
    print(_ansi("1;31", head) if use_color() else head)
    print(f"  错误详情：{error_path}")
    print(f"  {resume_hint}")


def render_run_summary(
    rundir: str,
    *,
    status: str,
    elapsed_sec: float,
    endpoints: int,
    task_counts: dict,
    auto_confirmed: int,
    review_pending: int,
    deferred: int,
    report_path: str,
) -> None:
    """Render concise end-of-run summary panel."""
    total_tasks = sum(v for v in task_counts.values() if isinstance(v, int))
    task_summary = " / ".join(
        f"{k}={v}" for k, v in sorted(task_counts.items()) if isinstance(v, int) and v > 0
    ) or "0"
    next_cmds = []
    if review_pending > 0:
        next_cmds.append(f"parallax review {rundir}")
    if deferred > 0:
        next_cmds.append(f"parallax resume {rundir} --add-time 10m --auto")
    if not next_cmds:
        next_cmds.append(f"parallax status {rundir}")

    console = _make_console()
    if console is not None and use_color():
        tbl = _RichTable(show_header=False, box=None, padding=(0, 1))
        tbl.add_column("k", style="bold cyan", no_wrap=True)
        tbl.add_column("v", style="white")
        status_style = "green" if status == "completed" else ("yellow" if status in ("budget_reached", "paused") else "red")
        tbl.add_row("状态", f"[{status_style}]{status}[/{status_style}]")
        tbl.add_row("耗时", _fmt_duration(elapsed_sec))
        tbl.add_row("端点", str(endpoints))
        tbl.add_row("任务", f"{total_tasks} ({task_summary})")
        tbl.add_row("自动确认", f"[bold green]{auto_confirmed}[/bold green]" if auto_confirmed else "0")
        tbl.add_row("待复核卡", f"[bold yellow]{review_pending}[/bold yellow]" if review_pending else "0")
        tbl.add_row("延后任务", str(deferred))
        tbl.add_row("报告", report_path)
        tbl.add_row("下一步", "  |  ".join(next_cmds))
        console.print(_RichPanel(tbl, title="[bold]Parallax 汇总[/bold]", border_style="cyan", box=_rich_box.ROUNDED))
        return

    print("\n--- Parallax 汇总 ---")
    print(f"  状态：{status}  耗时：{_fmt_duration(elapsed_sec)}")
    print(f"  端点：{endpoints}  任务：{total_tasks} ({task_summary})")
    print(f"  自动确认：{auto_confirmed}  待复核卡：{review_pending}  延后：{deferred}")
    print(f"  报告：{report_path}")
    print(f"  下一步：{'  |  '.join(next_cmds)}")


def render_status_dashboard(
    rundir: str,
    summary: dict,
    checkpoint: dict | None = None,
    tasks: list | None = None,
    findings: list | None = None,
    authz_queue: list | None = None,
) -> None:
    """Render status overview for a run directory."""
    meta = summary.get("meta") if isinstance(summary.get("meta"), dict) else {}
    cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    ckpt = checkpoint if isinstance(checkpoint, dict) else {}
    el_s = _fmt_duration(ckpt.get("elapsed_sec")) if ckpt else "—"

    rows = [
        ("L0 侦查", "l0"),
        ("L1 计划", "l1"),
        ("L2 执行·attempts", "l2_attempts"),
        ("L2 执行·findings", "l2_findings"),
        ("L2.5 进阶", "l25"),
        ("越权人工队列", "authz_queue"),
        ("L4 人审", "l4"),
    ]
    task_counts: dict[str, int] = {}
    if isinstance(tasks, list):
        for t in tasks:
            if isinstance(t, dict):
                st = str(t.get("status") or "unknown")
                task_counts[st] = task_counts.get(st, 0) + 1
    f_count = len(findings) if isinstance(findings, list) else None
    q_count = len(authz_queue) if isinstance(authz_queue, list) else None

    console = _make_console()
    if console is not None and use_color():
        hdr = _RichTable(show_header=False, box=None, padding=(0, 1))
        hdr.add_column("k", style="bold cyan", no_wrap=True)
        hdr.add_column("v", style="white")
        hdr.add_row("run 目录", str(rundir))
        hdr.add_row("目标", str(meta.get("target", "—")))
        hdr.add_row("范围", str(meta.get("scope", "—")))
        hdr.add_row("档位", str(cfg.get("profile", "blackbox")))
        if ckpt:
            hdr.add_row(
                "检查点",
                f"status={ckpt.get('status', '—')}  耗时={el_s}  auth_rev={ckpt.get('auth_revision', 0)}",
            )
        if task_counts:
            hdr.add_row("任务分布", "  ".join(f"{k}={v}" for k, v in sorted(task_counts.items())))
        if f_count is not None or q_count is not None:
            hdr.add_row("产出摘要", f"findings={f_count if f_count is not None else '—'}  authz_cards={q_count if q_count is not None else '—'}")
        console.print(_RichPanel(hdr, title="[bold]Parallax 状态[/bold]", border_style="cyan", box=_rich_box.ROUNDED))

        tbl = _RichTable(box=_rich_box.SIMPLE_HEAVY, show_header=True, header_style="bold cyan")
        tbl.add_column("阶段")
        tbl.add_column("状态")
        tbl.add_column("计数")
        tbl.add_column("备注")
        for label, key in rows:
            info = summary.get(key) or {}
            done = bool(info.get("done"))
            err = info.get("error")
            state_txt = "[green]完成[/green]" if done else "[dim]未跑[/dim]"
            cnt_txt = str(info.get("count")) if done else "—"
            note = f"[red]上次失败：{str(err.get('message', ''))[:60]}[/red]" if err else ""
            tbl.add_row(label, state_txt, cnt_txt, note)
        l5 = summary.get("l5") or {}
        l5_done = bool(l5.get("done"))
        tbl.add_row("L5 报告", "[green]完成[/green]" if l5_done else "[dim]未跑[/dim]", f"{l5.get('count')} 行" if l5_done else "—", "")
        console.print(tbl)
        return

    print(f"run 目录：{rundir}")
    print(f"  目标：{meta.get('target', '—')}")
    print(f"  范围：{meta.get('scope', '—')}")
    print(f"  档位：{cfg.get('profile', 'blackbox')}")
    if ckpt:
        print(f"  检查点：status={ckpt.get('status', '—')}  耗时={el_s}  auth_rev={ckpt.get('auth_revision', 0)}")
    if task_counts:
        print("  任务分布：" + "  ".join(f"{k}={v}" for k, v in sorted(task_counts.items())))
    print()
    for label, key in rows:
        info = summary.get(key) or {}
        text = f"完成（{info.get('count')} 条）" if info.get("done") else "未跑"
        err = info.get("error")
        if err:
            text += f"  上次失败：{str(err.get('message', ''))[:60]}"
        print(f"  {label:<16} {text}")
    l5 = summary.get("l5") or {}
    l5_text = f"完成（{l5.get('count')} 行）" if l5.get("done") else "未跑"
    print(f"  {'L5 报告':<16} {l5_text}")


def _extract_card_fields(card: dict) -> tuple[str, str, str, str, str]:
    cid = str(card.get("card_id") or card.get("id") or "—")
    atk = str(card.get("attack") or card.get("category") or "—")
    tgt = card.get("target") if isinstance(card.get("target"), dict) else {}
    method = str(tgt.get("method") or card.get("method") or "GET").upper()
    url = str(tgt.get("url") or card.get("endpoint") or card.get("url") or (card.get("target") if isinstance(card.get("target"), str) else "") or "—")
    actor = card.get("actor") if isinstance(card.get("actor"), dict) else {}
    facts = card.get("observed_facts") if isinstance(card.get("observed_facts"), dict) else {}
    tw = facts.get("three_way_diff") if isinstance(facts.get("three_way_diff"), dict) else {}
    names = []
    for k in ("actor_a", "actor_b"):
        side = tw.get(k)
        if isinstance(side, dict) and side.get("identity_id"):
            nm = str(side["identity_id"])
            if nm not in names:
                names.append(nm)
    if not names and actor.get("identity_id"):
        names.append(str(actor["identity_id"]))
    if not names:
        pair = card.get("principals") or card.get("identities") or []
        if isinstance(pair, list):
            names = [str(x) for x in pair[:2]]
    pair_s = " vs ".join(names) if names else "—"
    return cid, atk, method, url, pair_s


def render_review_queue(rundir: str, cards: list, decisions: dict | None = None) -> None:
    """Render pending and decided authorization review cards."""
    dec_map = decisions if isinstance(decisions, dict) else {}
    valid_cards = [c for c in (cards or []) if isinstance(c, dict)]
    if not valid_cards:
        print(f"当前 run 目录（{rundir}）没有待人工复核的越权卡片。")
        return

    def _card_verdict(cid: str, card: dict) -> str:
        hd = card.get("human_decision")
        if isinstance(hd, dict) and hd.get("verdict"):
            return str(hd["verdict"])
        dec = dec_map.get(cid)
        if isinstance(dec, dict):
            dv = str(dec.get("verdict") or dec.get("decision") or "").strip()
            if dv and dv != "needs_confirm":
                return dv
        return str(card.get("decision") or card.get("queue_state") or card.get("status") or "needs_confirm")

    console = _make_console()
    if console is not None and use_color():
        tbl = _RichTable(
            title=f"待审越权复核卡片 · {rundir}",
            title_style="bold cyan",
            box=_rich_box.SIMPLE_HEAVY,
            header_style="bold white",
        )
        tbl.add_column("ID", style="bold yellow", no_wrap=True)
        tbl.add_column("类型", no_wrap=True)
        tbl.add_column("方法/路径")
        tbl.add_column("对比身份")
        tbl.add_column("裁决")
        for c in valid_cards:
            cid, atk, method, target, pair_s = _extract_card_fields(c)
            v = _card_verdict(cid, c)
            v_disp = (
                f"[green]{v}[/green]"
                if v in ("confirm", "human_confirmed", "legitimate")
                else (f"[yellow]{v}[/yellow]" if v in ("pending", "needs_confirm", "insufficient") else v)
            )
            tbl.add_row(cid, atk, f"{method} {target[:70]}", pair_s, v_disp)
        console.print(tbl)
        sample_id = _extract_card_fields(valid_cards[0])[0]
        console.print(f"[dim]裁决并自动刷新报告：parallax review {rundir} --decide {sample_id} <confirm|legitimate|insufficient> --note \"...\"[/dim]")
        return

    print(f"待审越权复核卡片（{len(valid_cards)} 张）· {rundir}")
    for c in valid_cards:
        cid, atk, method, target, pair_s = _extract_card_fields(c)
        v = _card_verdict(cid, c)
        print(f"  [{cid}] {atk}  {method} {target}  ({pair_s})  状态={v}")
    sample_id = _extract_card_fields(valid_cards[0])[0]
    print(f"裁决命令：parallax review {rundir} --decide {sample_id} <confirm|legitimate|insufficient>")


def render_copilot_dashboard(rundir: str, snapshot: dict | None = None) -> None:
    """Render live Red Team Copilot dashboard (rich panel on TTY, concise event line otherwise)."""
    snap = snapshot if isinstance(snapshot, dict) else {}
    listen = str(snap.get("listen") or "—")
    scope = ", ".join(str(x) for x in (snap.get("scope") or ())) or "—"
    actors = [str(x) for x in (snap.get("actors") or ())]
    captured = int(snap.get("captured") or 0)
    processed = int(snap.get("processed") or 0)
    t3_found = int(snap.get("t3_found") or 0)
    cards_pending = int(snap.get("cards_pending") or 0)
    hc_eps = [str(x) for x in (snap.get("human_challenge_endpoints") or ())]

    console = _make_console()
    if console is not None and use_color():
        tbl = _RichTable(box=_rich_box.SIMPLE, show_header=False, padding=(0, 1))
        tbl.add_column("K", style="bold cyan", no_wrap=True)
        tbl.add_column("V")
        tbl.add_row("运行目录", rundir)
        tbl.add_row("代理监听", listen)
        tbl.add_row("授权范围", scope)
        tbl.add_row("聚类角色", ", ".join(actors) if actors else "等待浏览器登录流量...")
        tbl.add_row("流量/评估", f"捕获 {captured} · 已评估 {processed} · 自动确认 T3 {t3_found} · 待审卡 {cards_pending}")
        if hc_eps:
            tbl.add_row("人机挑战", f"[yellow]已合规暂停（请人工过盾）：{', '.join(hc_eps[:3])}[/yellow]")
        console.print(_RichPanel(tbl, title="Parallax Copilot 实时伴随工作台", border_style="cyan", box=_rich_box.ROUNDED))
        console.print(f"[dim]审阅/拍板：parallax review {rundir} [--decide CARD confirm|legitimate] [--approve-probe CARD][/dim]")
        return

    hc_s = f"  captcha_paused={len(hc_eps)}" if hc_eps else ""
    print(
        f"[copilot] listen={listen} actors={len(actors)} captured={captured} "
        f"processed={processed} t3={t3_found} cards={cards_pending}{hc_s} rd={rundir}"
    )
