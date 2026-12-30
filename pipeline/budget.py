#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pipeline/budget.py —— 任务统一排序键与 L2 墙钟预算守卫（纯确定性、无 I/O、零领域词）。

设计原则：
1. L1 与 L2 共用 task_sort_key()，防止 L2 二次排序覆盖 L1 梯队与状态机前置拓扑序。
2. 预算控制诚实区分「派发截止保证」与「在途优雅收尾」：
   - >= 75% 预算（tier_filter_sec）：停止派发 Tier 2/3 低优任务，仅保留 Tier 0/1；
   - >= 90% 预算（dispatch_cutoff_sec）：严格停止派发任何新任务；
   - >= 95% 预算（brake_sec）：向在途作业发出软刹信号，完成后不再发起下一轮模型调用。
   任何时间点都不虚称能打断已发出的单次阻塞调用，summary() 中分列 last_dispatch_sec 与 wall_clock_sec。
"""
from __future__ import annotations

import math
import os
import time

DEFAULT_TIME_BUDGET_MINUTES = 40.0
DEFAULT_WAVE1_CUTOFF_RATIO = 0.78
DEFAULT_L1_MAX_BUDGET_SEC = 120.0
DEFAULT_L1_MAX_BUDGET_RATIO = 0.25


def global_time_budget_enabled() -> bool:
    """回滚开关：是否将总墙钟预算统一贯穿 L0–L5（FX_GLOBAL_TIME_BUDGET=0 回退仅 L2 计时）。"""
    return os.environ.get("FX_GLOBAL_TIME_BUDGET", "1").strip() != "0"


def l1_time_cap_enabled() -> bool:
    """回滚开关：是否启用 L1 大端点集模型规划耗时软上限（FX_L1_TIME_CAP=0 关闭）。"""
    return os.environ.get("FX_L1_TIME_CAP", "1").strip() != "0"


def resolve_l1_max_cap_sec() -> float | None:
    """解析 L1 模型规划绝对秒数上限（默认 120s；FX_L1_SOFT_CAP_SEC=0 表示不封顶）。"""
    raw = str(os.environ.get("FX_L1_SOFT_CAP_SEC", "") or "").strip()
    if not raw:
        return DEFAULT_L1_MAX_BUDGET_SEC
    try:
        val = float(raw)
    except ValueError:
        return DEFAULT_L1_MAX_BUDGET_SEC
    if not math.isfinite(val) or val < 0.0:
        return DEFAULT_L1_MAX_BUDGET_SEC
    if val == 0.0:
        return None
    return val


def compute_l1_soft_cap_sec(total_budget_sec=None, elapsed_sec=0.0) -> float | None:
    """计算 L1 模型规划软上限秒数：<= min(120s, 0.25 * time_budget, 0.25 * remaining)，确保 L2 留足 >=75% 实弹时间。"""
    if not l1_time_cap_enabled():
        return None
    max_cap = resolve_l1_max_cap_sec()
    if max_cap is None:
        return None
    if total_budget_sec is None:
        return round(max_cap, 4)
    total_sec = parse_budget_seconds(total_budget_sec, unit="seconds", source="total_budget_sec")
    if total_sec is None:
        return round(max_cap, 4)
    eff_elapsed = _safe_nonneg_float(elapsed_sec, default=0.0)
    remaining = max(0.0, total_sec - eff_elapsed)
    cap = min(max_cap, total_sec * DEFAULT_L1_MAX_BUDGET_RATIO, remaining * DEFAULT_L1_MAX_BUDGET_RATIO)
    return round(max(0.0, cap), 4)


def l2_esc_budget_reserve_enabled() -> bool:
    """回滚开关：是否在长预算（>=600s）下为 L2.5 进阶深挖预留 Wave-1 派发让窗（FX_L2_ESC_BUDGET_RESERVE=0 关闭）。"""
    return os.environ.get("FX_L2_ESC_BUDGET_RESERVE", "1").strip() != "0"


def l0_adaptive_budget_enabled() -> bool:
    """回滚开关：是否启用 L0 自适应阶段配额与轻量收尾（FX_L0_ADAPTIVE_BUDGET=0 回退固定轮数）。"""
    return os.environ.get("FX_L0_ADAPTIVE_BUDGET", "1").strip() != "0"


def l2_adaptive_task_rounds_enabled() -> bool:
    """回滚开关：是否按任务含金量分级分配 L2 基础专家轮次（FX_L2_ADAPTIVE_TASK_ROUNDS=0 回退统一 2 轮）。"""
    return os.environ.get("FX_L2_ADAPTIVE_TASK_ROUNDS", "1").strip() != "0"


def closure_prune_enabled() -> bool:
    """回滚开关：是否启用 L1/L2 依赖闭包保活裁剪与同族无差分退火折叠（FX_L1_CLOSURE_PRUNE=0 关闭）。"""
    return os.environ.get("FX_L1_CLOSURE_PRUNE", "1").strip() != "0"


def apply_closure_preserving_budget(tasks, resource_graph=None, *, max_tasks=None):
    """依赖闭包保活预算裁剪：高优先级任务入选时自动反向保活同资源 Producer/回读前置支持链。"""
    items = [t for t in (tasks or []) if isinstance(t, dict)]
    if not closure_prune_enabled() or not max_tasks or max_tasks <= 0 or len(items) <= max_tasks:
        return items, []
    sorted_items = sorted(items, key=task_sort_key)
    rg = resource_graph if isinstance(resource_graph, dict) else {}
    res_map = rg.get("resources") if isinstance(rg.get("resources"), dict) else {}

    def _task_res_family(t_obj: dict) -> str:
        rf = str(t_obj.get("resource_family") or "").strip().lower()
        if rf:
            return rf
        ep = str(t_obj.get("endpoint") or "")
        for rname, rinfo in res_map.items():
            if not isinstance(rinfo, dict):
                continue
            for lst_k in ("producers", "consumers"):
                for node in (rinfo.get(lst_k) or ()):
                    if isinstance(node, dict):
                        nu = str(node.get("url") or "")
                        if nu and (ep == nu or ep.startswith(nu.rstrip("/") + "/")):
                            return str(rname).lower()
        return ""

    # 建立 resource -> 支持任务（auth / Producer POST / Readback GET）索引
    support_by_res: dict[str, list[dict]] = {}
    for t in sorted_items:
        rf = _task_res_family(t)
        meth = str(t.get("method") or "GET").upper()
        atk = str(t.get("attack") or "").lower()
        if rf and (meth == "POST" or atk in ("auth_bypass", "csrf", "idor")):
            support_by_res.setdefault(rf, []).append(t)

    selected_ids: set[int] = set()
    kept: list[dict] = []
    for t in sorted_items:
        if len(kept) >= max_tasks:
            break
        if id(t) in selected_ids:
            continue
        # 若有同资源族依赖前置任务（Producer POST），在配额内先保活前置支持任务
        rf = _task_res_family(t)
        if rf and str(t.get("method") or "GET").upper() != "POST":
            prods = [
                st for st in support_by_res.get(rf, ())
                if id(st) not in selected_ids and str(st.get("method") or "GET").upper() == "POST"
            ]
            for pt in prods[:1]:
                if len(kept) + 1 < max_tasks:
                    selected_ids.add(id(pt))
                    kept.append(pt)
        selected_ids.add(id(t))
        kept.append(t)

    dropped = [t for t in sorted_items if id(t) not in selected_ids]
    kept.sort(key=task_sort_key)
    return kept, dropped


def _safe_nonneg_float(value, default=0.0):
    if value is None or isinstance(value, bool):
        return default
    try:
        val = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val) or val < 0.0:
        return default
    return val


def _safe_nonneg_int(value, default=0):
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, float) and not math.isfinite(value):
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return default


def parse_budget_seconds(raw_value, *, unit="seconds", source="budget"):
    """严格校验预算配置：拒绝 NaN/Inf/负数/非数字，显式 0 返回 None（表示关闭限制）。"""
    if raw_value is None:
        return None
    if isinstance(raw_value, bool):
        raise ValueError(f"非法预算配置 {source}={raw_value!r}（需要有限非负数，0 表示不限时）")
    try:
        val = float(raw_value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"非法预算配置 {source}={raw_value!r}（需要有限非负数，0 表示不限时）") from exc
    if not math.isfinite(val) or val < 0:
        raise ValueError(f"非法预算配置 {source}={raw_value!r}（需要有限非负数，0 表示不限时）")
    if val == 0.0:
        return None
    return val * 60.0 if unit == "minutes" else val


def task_sort_key(task):
    """L1 与 L2 共享的确定性排序键：梯队 -> 状态机相位 -> 基础优先级 -> 观察高分 -> task_id。"""
    if not isinstance(task, dict):
        return (9, 9, 9, 0.0, "")
    try:
        tier = int(task.get("tier", 2))
    except (TypeError, ValueError):
        tier = 2
    if tier <= 0 and (
        task.get("focus_extraction") is True
        or str(task.get("source") or "").strip().lower() == "cross_attack_pivot"
    ):
        tier = -1
    try:
        phase = int(task.get("order_phase", 2))
    except (TypeError, ValueError):
        phase = 2
    try:
        priority = int(task.get("priority", 9))
    except (TypeError, ValueError):
        priority = 9
    try:
        rr_wave = max(0, int(task.get("rr_wave", 0) or 0))
    except (TypeError, ValueError):
        rr_wave = 0
    try:
        obs_score = float(task.get("obs_score", 0.0))
    except (TypeError, ValueError):
        obs_score = 0.0
    return (tier, phase, priority + rr_wave * 10, -obs_score, str(task.get("task_id") or ""))


def resolve_budget_seconds(time_budget_sec=None):
    """解析有效墙钟预算秒数；未指定且无环境变量时返回 None（不限时），非法值直接报错。"""
    if time_budget_sec is not None:
        return parse_budget_seconds(time_budget_sec, unit="seconds", source="time_budget_sec")
    raw = str(os.environ.get("FX_L2_TIME_BUDGET_SEC") or "").strip()
    if not raw:
        return None
    return parse_budget_seconds(raw, unit="seconds", source="FX_L2_TIME_BUDGET_SEC")


def compute_stage_budget(total_budget_sec, elapsed_sec, *, stage="l0", small_surface=False):
    """按全局总预算与已耗墙钟计算指定阶段的可用预算秒数（不限时或开关关闭时返回 None）。"""
    total_sec = parse_budget_seconds(total_budget_sec, unit="seconds", source="total_budget_sec")
    if total_sec is None:
        return None
    eff_elapsed = _safe_nonneg_float(elapsed_sec, default=0.0)
    remaining = max(0.0, total_sec - eff_elapsed)
    stage_norm = str(stage or "l0").strip().lower()
    if stage_norm == "l0":
        if not l0_adaptive_budget_enabled():
            return None
        if total_sec >= 1800.0:
            cap = min(180.0, total_sec * 0.20)
            if small_surface:
                cap = min(cap, 90.0)
        else:
            cap = min(45.0, total_sec * 0.18)
            if small_surface:
                cap = min(cap, 30.0)
        return round(min(cap, remaining), 4)
    if stage_norm == "l1":
        return compute_l1_soft_cap_sec(total_sec, eff_elapsed)
    return round(remaining, 4)


def recommended_l0_rounds(total_budget_sec, crawl_page_count, unsolved_dirs_count, *, default_rounds=6):
    """根据总预算与预扫页面/未探明目录规模计算 L0 模型补扫轮数上限。"""
    base_rounds = max(1, _safe_nonneg_int(default_rounds, default=6) or 6)
    if not l0_adaptive_budget_enabled():
        return base_rounds
    total_sec = parse_budget_seconds(total_budget_sec, unit="seconds", source="total_budget_sec")
    if total_sec is None:
        return base_rounds
    pages = _safe_nonneg_int(crawl_page_count, default=0)
    unsolved = _safe_nonneg_int(unsolved_dirs_count, default=0)
    if total_sec <= 900.0 and pages <= 4 and unsolved == 0:
        return min(base_rounds, 2)
    if total_sec <= 600.0:
        return min(base_rounds, 4)
    return base_rounds


def recommended_l2_task_rounds(
    requested_rounds,
    *,
    is_focus=False,
    focus_rounds=None,
    budget_policy=None,
    high_value_carrier=False,
):
    """动态计算 L2 单任务模型轮数：高含金量带载体任务首轮给 4 轮连续专家上下文，次级探测保持 <=2 轮。"""
    req = max(1, _safe_nonneg_int(requested_rounds, default=2) or 2)
    bp_enabled = bool(budget_policy is not None and getattr(budget_policy, "enabled", False))
    if is_focus:
        fr_raw = _safe_nonneg_int(focus_rounds, default=0)
        eff = max(1, min(25, fr_raw if fr_raw > 0 else req))
        if bp_enabled and hasattr(budget_policy, "remaining"):
            rem = budget_policy.remaining()
            if rem is not None:
                if rem < 45.0:
                    eff = min(eff, 2)
                elif rem < 90.0:
                    eff = min(eff, 4)
        return max(1, eff)
    use_specialist_4 = bool(high_value_carrier and l2_adaptive_task_rounds_enabled())
    if bp_enabled:
        if use_specialist_4:
            rem = budget_policy.remaining() if hasattr(budget_policy, "remaining") else None
            if rem is None or rem >= 120.0:
                return 4 if req == 2 else max(1, min(req, 4))
        return max(1, min(req, 2))
    if use_specialist_4 and req == 2:
        return 4
    return req


def _resolve_wave1_cutoff_ratio(raw_ratio, dispatch_cutoff_ratio: float = 0.90) -> float:
    """解析 Wave-1 让窗比例（读取显式入参或 FX_L2_WAVE1_CUTOFF_RATIO，默认 0.78，夹紧在 (0.50, dispatch_cutoff_ratio) 内）。"""
    dc = _safe_nonneg_float(dispatch_cutoff_ratio, default=0.90) or 0.90
    upper = min(dc - 1e-4, max(0.5001, dc - 0.01)) if dc > 0.52 else max(0.01, dc * 0.95)
    lower = min(0.5001, upper)
    cand = raw_ratio
    if cand is None:
        env_raw = str(os.environ.get("FX_L2_WAVE1_CUTOFF_RATIO") or "").strip()
        cand = env_raw if env_raw else DEFAULT_WAVE1_CUTOFF_RATIO
    if isinstance(cand, bool):
        val = DEFAULT_WAVE1_CUTOFF_RATIO
    else:
        try:
            val = float(cand)
        except (TypeError, ValueError):
            val = DEFAULT_WAVE1_CUTOFF_RATIO
        if not math.isfinite(val):
            val = DEFAULT_WAVE1_CUTOFF_RATIO
    return max(lower, min(upper, val))


class TimeBudgetPolicy:
    """L2 墙钟预算状态机（支持注入伪时钟进行离线确定性测试）。"""

    def __init__(
        self,
        budget_sec=None,
        *,
        tier_filter_ratio=0.75,
        wave1_cutoff_ratio=None,
        dispatch_cutoff_ratio=0.90,
        brake_ratio=0.95,
        clock=None,
        start_time=None,
    ):
        self.budget_sec = parse_budget_seconds(budget_sec, unit="seconds", source="budget_sec")
        self.enabled = self.budget_sec is not None
        self._clock = clock if callable(clock) else time.monotonic
        self._start = float(start_time) if start_time is not None else float(self._clock())
        eff_dc_ratio = float(dispatch_cutoff_ratio)
        eff_w1_ratio = _resolve_wave1_cutoff_ratio(wave1_cutoff_ratio, eff_dc_ratio)
        self.tier_filter_sec = self.budget_sec * float(tier_filter_ratio) if self.enabled else None
        self.wave1_cutoff_sec = (
            self.budget_sec * eff_w1_ratio
            if (self.enabled and self.budget_sec >= 600.0 and l2_esc_budget_reserve_enabled())
            else None
        )
        self.wave1_active = False
        self.dispatch_cutoff_sec = self.budget_sec * eff_dc_ratio if self.enabled else None
        self.brake_sec = self.budget_sec * float(brake_ratio) if self.enabled else None
        self.last_dispatch_sec = None
        self.dispatched_count = 0
        self.deferred_count = 0
        self.deferred_by_reason = {}
        self.deferred_task_ids = []

    def set_wave1_active(self, active: bool) -> None:
        self.wave1_active = bool(active)

    def elapsed(self):
        return max(0.0, float(self._clock()) - self._start)

    def remaining(self):
        """剩余墙钟预算秒数；未启用预算时返回 None。"""
        if not self.enabled or self.budget_sec is None:
            return None
        return max(0.0, self.budget_sec - self.elapsed())

    def check_dispatch(self, task):
        """只读预检是否允许派发该任务（不更新已派发计数与时间戳）。"""
        now_elapsed = self.elapsed()
        if self.enabled:
            if now_elapsed >= self.dispatch_cutoff_sec:
                return False, "budget_dispatch_cutoff"
            try:
                tier = int((task or {}).get("tier", 2))
            except (TypeError, ValueError):
                tier = 2
            if (
                self.wave1_active
                and self.wave1_cutoff_sec is not None
                and now_elapsed >= self.wave1_cutoff_sec
                and tier >= 1
            ):
                return False, "wave1_paused_for_l25"
            if now_elapsed >= self.tier_filter_sec and tier >= 2:
                return False, "budget_tier_cutoff"
        return True, None

    def commit_dispatch(self, task):
        """在实际准备完成、准备派发执行的瞬间再次核对并落账派发状态。"""
        now_elapsed = self.elapsed()
        if self.enabled:
            if now_elapsed >= self.dispatch_cutoff_sec:
                return False, "budget_dispatch_cutoff"
            try:
                tier = int((task or {}).get("tier", 2))
            except (TypeError, ValueError):
                tier = 2
            if (
                self.wave1_active
                and self.wave1_cutoff_sec is not None
                and now_elapsed >= self.wave1_cutoff_sec
                and tier >= 1
            ):
                return False, "wave1_paused_for_l25"
            if now_elapsed >= self.tier_filter_sec and tier >= 2:
                return False, "budget_tier_cutoff"
        self.last_dispatch_sec = round(now_elapsed, 4)
        self.dispatched_count += 1
        return True, None

    def should_brake_in_flight(self):
        """在途作业是否在下一轮前软刹收尾（>= 95% 预算）。"""
        if not self.enabled or self.brake_sec is None:
            return False
        return self.elapsed() >= self.brake_sec

    def record_deferred(self, task_id, reason):
        self.deferred_count += 1
        key = str(reason or "budget_deferred")
        self.deferred_by_reason[key] = self.deferred_by_reason.get(key, 0) + 1
        if task_id:
            self.deferred_task_ids.append(str(task_id))

    def reconcile_deferred(self, actual_transitions):
        """按锁内实际由 pending -> budget_deferred 的转换条目修正统计。"""
        self.deferred_count = 0
        self.deferred_by_reason = {}
        self.deferred_task_ids = []
        for task_id, reason in actual_transitions or ():
            self.record_deferred(task_id, reason)

    def summary(self):
        return {
            "enabled": self.enabled,
            "budget_sec": round(self.budget_sec, 3) if self.budget_sec is not None else None,
            "tier_filter_sec": round(self.tier_filter_sec, 3) if self.tier_filter_sec is not None else None,
            "wave1_cutoff_sec": round(self.wave1_cutoff_sec, 4) if self.wave1_cutoff_sec is not None else None,
            "dispatch_cutoff_sec": round(self.dispatch_cutoff_sec, 3) if self.dispatch_cutoff_sec is not None else None,
            "brake_sec": round(self.brake_sec, 3) if self.brake_sec is not None else None,
            "last_dispatch_sec": self.last_dispatch_sec,
            "wall_clock_sec": round(self.elapsed(), 4),
            "dispatched_count": self.dispatched_count,
            "deferred_count": self.deferred_count,
            "wave1_paused_count": int(self.deferred_by_reason.get("wave1_paused_for_l25", 0)),
            "deferred_by_reason": dict(self.deferred_by_reason),
        }
