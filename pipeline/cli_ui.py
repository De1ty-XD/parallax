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

_WORDMARK = "█▀█ ▄▀█ █▀█ ▄▀█ █   █   ▄▀█ ▀▄▀\n█▀▀ █▀█ █▀▄ █▀█ █▄▄ █▄▄ █▀█ █ █"

def is_tty() -> bool:
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False

def use_color() -> bool:
    return is_tty() and not os.environ.get("NO_COLOR")

def _ansi(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if use_color() else text

def _make_console():
    if not _HAS_RICH:
        return None
    return _RichConsole(highlight=False) if use_color() else _RichConsole(no_color=True, highlight=False, markup=False)

def _color_console():
    return _make_console() if use_color() else None

def _badge(text: str, tone: str) -> str:
    return f"[{tone}]{text}[/{tone}]" if tone else str(text)

def _kv_panel(console, title: str, pairs: list[tuple[str, str]], *, box_style=None) -> None:
    tbl = _RichTable(show_header=False, box=box_style, padding=(0, 1))
    tbl.add_column("k", style="bold cyan", no_wrap=True)
    tbl.add_column("v", style="white")
    for k, v in pairs:
        tbl.add_row(k, v)
    console.print(_RichPanel(tbl, title=title, border_style="cyan", box=_rich_box.ROUNDED))

def _data_table(columns: list[tuple[str, dict]], *, title: str | None = None, header_style: str = "bold cyan"):
    tbl = _RichTable(title=title, title_style="bold cyan" if title else None, box=_rich_box.SIMPLE_HEAVY, show_header=True, header_style=header_style)
    for col_name, col_kw in columns:
        tbl.add_column(col_name, **col_kw)
    return tbl

def _fmt_duration(seconds) -> str:
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return "—"
    sec = max(0.0, float(seconds))
    if sec < 60:
        return f"{sec:.1f}s"
    mins, rem = divmod(int(round(sec)), 60)
    return f"{mins}m{rem:02d}s" if mins < 60 else f"{mins // 60}h{mins % 60:02d}m"

def _status_dot_plain(label: str, online: bool) -> str:
    return f"{label}:{'ok' if online else 'off'}" if not use_color() else f"{_ansi('1;32', '●') if online else _ansi('2;31', '○')} {label}"


def render_banner(version: str, stats: dict | None = None, *, dev_mode: bool = False) -> None:
    st = stats if isinstance(stats, dict) else {}
    chips = ([f"{st['tools']} tools"] if "tools" in st else []) + ([f"{st['checks']} verify"] if (dev_mode and "checks" in st) else [])
    svc_items = [("model:11434", bool(st["model_up"]))] if "model_up" in st else []
    console = _color_console()
    if console is not None:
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
        console.print(_RichPanel(body, border_style="cyan", box=_rich_box.ROUNDED, padding=(0, 2)))
        return
    print(_ansi("1;36", f"PARALLAX {version}") + " · Web Security Assessment Workbench")
    if chips:
        print("  " + "  ·  ".join(chips))
    if svc_items:
        print("  " + "   ".join(_status_dot_plain(lbl, ok) for lbl, ok in svc_items))
    print()


def render_help(*, dev_mode: bool = False) -> None:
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
        groups.append(("开发验证", [("parallax audit [--target URL]", "目标环境自检"), ("parallax verify [--full|--status]", "运行自动化验证套件")]))
    console = _color_console()
    for title, rows in groups:
        if console is not None:
            tbl = _RichTable(title=title, title_style="bold cyan", title_justify="left", show_header=False, box=None, padding=(0, 2))
            tbl.add_column("cmd", style="bold white", width=42, no_wrap=True)
            tbl.add_column("desc", style="dim", overflow="fold")
            for cmd, desc in rows:
                tbl.add_row(cmd, desc)
            console.print(tbl)
            console.print()
        else:
            print(f"  {title}:")
            for cmd, desc in rows:
                print(f"    {cmd:<44} {desc}")
            print()


def render_layer_start(name: str) -> None:
    console = _color_console()
    if console is not None:
        console.rule(f"[bold cyan]▶ {name}[/bold cyan]", style="cyan")
    else:
        print(f"\n{'=' * 60}\n▶ {name} 开始")

def render_layer_done(name: str, dt: float, result) -> None:
    if isinstance(result, dict):
        msg = f"✔ {name} 完成（{dt:.1f}s）：" + "，".join(f"{k}={v}" for k, v in result.items())
    elif isinstance(result, str):
        msg = f"✔ {name} 完成（{dt:.1f}s，{len(result)} 字符）"
    else:
        msg = f"✔ {name} 完成（{dt:.1f}s，产出 {len(result) if isinstance(result, list) else '—'} 条）"
    print(_ansi("1;32", msg))

def render_layer_fail(name: str, dt: float, exc: Exception, error_path: str, resume_hint: str) -> None:
    print(_ansi("1;31", f"✖ {name} 失败（{dt:.1f}s）：{type(exc).__name__}: {exc}"))
    print(f"  错误详情：{error_path}\n  {resume_hint}")


def render_run_summary(
    rundir: str, *, status: str, elapsed_sec: float, endpoints: int, task_counts: dict,
    auto_confirmed: int, review_pending: int, deferred: int, report_path: str,
) -> None:
    total_tasks = sum(v for v in task_counts.values() if isinstance(v, int))
    task_summary = " / ".join(f"{k}={v}" for k, v in sorted(task_counts.items()) if isinstance(v, int) and v > 0) or "0"
    next_cmds = (([f"parallax review {rundir}"] if review_pending > 0 else []) + ([f"parallax resume {rundir} --add-time 10m --auto"] if deferred > 0 else [])) or [f"parallax status {rundir}"]
    console = _color_console()
    if console is not None:
        tone = "green" if status == "completed" else ("yellow" if status in ("budget_reached", "paused") else "red")
        _kv_panel(console, "[bold]Parallax 汇总[/bold]", [
            ("状态", _badge(status, tone)), ("耗时", _fmt_duration(elapsed_sec)), ("端点", str(endpoints)),
            ("任务", f"{total_tasks} ({task_summary})"),
            ("自动确认", _badge(str(auto_confirmed), "bold green") if auto_confirmed else "0"),
            ("待复核卡", _badge(str(review_pending), "bold yellow") if review_pending else "0"),
            ("延后任务", str(deferred)), ("报告", report_path), ("下一步", "  |  ".join(next_cmds)),
        ])
        return
    print(
        f"\n--- Parallax 汇总 ---\n  状态：{status}  耗时：{_fmt_duration(elapsed_sec)}\n"
        f"  端点：{endpoints}  任务：{total_tasks} ({task_summary})\n"
        f"  自动确认：{auto_confirmed}  待复核卡：{review_pending}  延后：{deferred}\n"
        f"  报告：{report_path}\n  下一步：{'  |  '.join(next_cmds)}"
    )


def render_status_dashboard(
    rundir: str, summary: dict, checkpoint: dict | None = None,
    tasks: list | None = None, findings: list | None = None, authz_queue: list | None = None,
) -> None:
    meta = summary.get("meta") if isinstance(summary.get("meta"), dict) else {}
    cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    ckpt = checkpoint if isinstance(checkpoint, dict) else {}
    task_counts: dict[str, int] = {}
    for t in (tasks if isinstance(tasks, list) else ()):
        if isinstance(t, dict):
            st = str(t.get("status") or "unknown")
            task_counts[st] = task_counts.get(st, 0) + 1
    pairs = [
        ("run 目录", str(rundir)), ("目标", str(meta.get("target", "—"))),
        ("范围", str(meta.get("scope", "—"))), ("档位", str(cfg.get("profile", "blackbox"))),
    ]
    if ckpt:
        pairs.append(("检查点", f"status={ckpt.get('status', '—')}  耗时={_fmt_duration(ckpt.get('elapsed_sec'))}  auth_rev={ckpt.get('auth_revision', 0)}"))
    if task_counts:
        pairs.append(("任务分布", "  ".join(f"{k}={v}" for k, v in sorted(task_counts.items()))))
    stages = [
        ("L0 侦查", "l0", "条"), ("L1 计划", "l1", "条"), ("L2 执行·attempts", "l2_attempts", "条"),
        ("L2 执行·findings", "l2_findings", "条"), ("L2.5 进阶", "l25", "条"),
        ("越权人工队列", "authz_queue", "条"), ("L4 人审", "l4", "条"), ("L5 报告", "l5", "行"),
    ]
    console = _color_console()
    if console is not None:
        if isinstance(findings, list) or isinstance(authz_queue, list):
            pairs.append(("产出摘要", f"findings={len(findings) if isinstance(findings, list) else '—'}  authz_cards={len(authz_queue) if isinstance(authz_queue, list) else '—'}"))
        _kv_panel(console, "[bold]Parallax 状态[/bold]", pairs)
        tbl = _data_table([("阶段", {}), ("状态", {}), ("计数", {}), ("备注", {})])
        for label, key, unit in stages:
            info = summary.get(key) or {}
            done, err = bool(info.get("done")), info.get("error")
            cnt_txt = (f"{info.get('count')} 行" if unit == "行" else str(info.get("count"))) if done else "—"
            tbl.add_row(label, _badge("完成", "green") if done else _badge("未跑", "dim"), cnt_txt, _badge(f"上次失败：{str(err.get('message', ''))[:60]}", "red") if isinstance(err, dict) and err else "")
        console.print(tbl)
        return
    for idx, (k, v) in enumerate(pairs):
        print(f"{k}：{v}" if idx == 0 else f"  {k}：{v}")
    print()
    for label, key, unit in stages:
        info = summary.get(key) or {}
        text = f"完成（{info.get('count')} {unit}）" if info.get("done") else "未跑"
        err = info.get("error")
        if isinstance(err, dict) and err:
            text += f"  上次失败：{str(err.get('message', ''))[:60]}"
        print(f"  {label:<16} {text}")


render_status = render_status_dashboard


def _extract_card_fields(card: dict) -> tuple[str, str, str, str, str]:
    cid, atk = str(card.get("card_id") or card.get("id") or "—"), str(card.get("attack") or card.get("category") or "—")
    tgt = card.get("target") if isinstance(card.get("target"), dict) else {}
    method = str(tgt.get("method") or card.get("method") or "GET").upper()
    url = str(tgt.get("url") or card.get("endpoint") or card.get("url") or (card.get("target") if isinstance(card.get("target"), str) else "") or "—")
    actor = card.get("actor") if isinstance(card.get("actor"), dict) else {}
    facts = card.get("observed_facts") if isinstance(card.get("observed_facts"), dict) else {}
    tw = facts.get("three_way_diff") if isinstance(facts.get("three_way_diff"), dict) else {}
    names = [str(tw[k]["identity_id"]) for k in ("actor_a", "actor_b") if isinstance(tw.get(k), dict) and tw[k].get("identity_id")]
    names = list(dict.fromkeys(names)) or ([str(actor["identity_id"])] if actor.get("identity_id") else [])
    if not names and isinstance(card.get("principals") or card.get("identities"), list):
        names = [str(x) for x in (card.get("principals") or card.get("identities"))[:2]]
    return cid, atk, method, url, (" vs ".join(names) if names else "—")


def render_review_queue(rundir: str, cards: list, decisions: dict | None = None) -> None:
    dec_map = decisions if isinstance(decisions, dict) else {}
    valid_cards = [c for c in (cards or []) if isinstance(c, dict)]
    if not valid_cards:
        print(f"当前 run 目录（{rundir}）没有待人工复核的越权卡片。")
        return
    rows = []
    for c in valid_cards:
        cid, atk, method, target, pair_s = _extract_card_fields(c)
        hd, dec = c.get("human_decision"), dec_map.get(cid)
        dv = str(dec.get("verdict") or dec.get("decision") or "").strip() if isinstance(dec, dict) else ""
        v = str(hd["verdict"]) if (isinstance(hd, dict) and hd.get("verdict")) else (dv if (dv and dv != "needs_confirm") else str(c.get("decision") or c.get("queue_state") or c.get("status") or "needs_confirm"))
        rows.append((cid, atk, method, target, pair_s, v))
    sample_id = rows[0][0]
    console = _color_console()
    if console is not None:
        tbl = _data_table([("ID", {"style": "bold yellow", "no_wrap": True}), ("类型", {"no_wrap": True}), ("方法/路径", {}), ("对比身份", {}), ("裁决", {})], title=f"待审越权复核卡片 · {rundir}", header_style="bold white")
        for cid, atk, method, target, pair_s, v in rows:
            tone = "green" if v in ("confirm", "human_confirmed", "legitimate") else ("yellow" if v in ("pending", "needs_confirm", "insufficient") else "")
            tbl.add_row(cid, atk, f"{method} {target[:70]}", pair_s, _badge(v, tone))
        console.print(tbl)
        console.print(f"[dim]裁决并自动刷新报告：parallax review {rundir} --decide {sample_id} <confirm|legitimate|insufficient> --note \"...\"[/dim]")
        return
    print(f"待审越权复核卡片（{len(rows)} 张）· {rundir}")
    for cid, atk, method, target, pair_s, v in rows:
        print(f"  [{cid}] {atk}  {method} {target}  ({pair_s})  状态={v}")
    print(f"裁决命令：parallax review {rundir} --decide {sample_id} <confirm|legitimate|insufficient>")


def render_copilot_dashboard(rundir: str, snapshot: dict | None = None) -> None:
    snap = snapshot if isinstance(snapshot, dict) else {}
    listen, scope = str(snap.get("listen") or "—"), (", ".join(str(x) for x in (snap.get("scope") or ())) or "—")
    actors, hc_eps = [str(x) for x in (snap.get("actors") or ())], [str(x) for x in (snap.get("human_challenge_endpoints") or ())]
    captured, processed, t3_found, cards_pending = int(snap.get("captured") or 0), int(snap.get("processed") or 0), int(snap.get("t3_found") or 0), int(snap.get("cards_pending") or 0)
    console = _color_console()
    if console is not None:
        pairs = [("运行目录", rundir), ("代理监听", listen), ("授权范围", scope), ("聚类角色", ", ".join(actors) if actors else "等待浏览器登录流量..."), ("流量/评估", f"捕获 {captured} · 已评估 {processed} · 自动确认 T3 {t3_found} · 待审卡 {cards_pending}")]
        if hc_eps:
            pairs.append(("人机挑战", _badge(f"已合规暂停（请人工过盾）：{', '.join(hc_eps[:3])}", "yellow")))
        _kv_panel(console, "Parallax Copilot 实时伴随工作台", pairs, box_style=_rich_box.SIMPLE)
        console.print(f"[dim]审阅/拍板：parallax review {rundir} [--decide CARD confirm|legitimate] [--approve-probe CARD][/dim]")
        return
    print(f"[copilot] listen={listen} actors={len(actors)} captured={captured} processed={processed} t3={t3_found} cards={cards_pending}{f'  captcha_paused={len(hc_eps)}' if hc_eps else ''} rd={rundir}")
