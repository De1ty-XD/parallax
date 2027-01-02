#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pipeline/budget.py —— 任务统一排序键、阶段配额与 L2 墙钟预算守卫（纯确定性、无 I/O、零领域词）。"""
from __future__ import annotations
import math
import os
import time

DEFAULT_TIME_BUDGET_MINUTES = 40.0
DEFAULT_WAVE1_CUTOFF_RATIO = 0.78
DEFAULT_L1_MAX_BUDGET_SEC = 120.0
DEFAULT_L1_MAX_BUDGET_RATIO = 0.25

def _env_switch(env_key: str):
    return lambda: os.environ.get(env_key, "1").strip() != "0"

(
    global_time_budget_enabled, l1_time_cap_enabled, l2_esc_budget_reserve_enabled,
    l0_adaptive_budget_enabled, l2_adaptive_task_rounds_enabled, closure_prune_enabled,
) = map(_env_switch, (
    "FX_GLOBAL_TIME_BUDGET", "FX_L1_TIME_CAP", "FX_L2_ESC_BUDGET_RESERVE",
    "FX_L0_ADAPTIVE_BUDGET", "FX_L2_ADAPTIVE_TASK_ROUNDS", "FX_L1_CLOSURE_PRUNE",
))

def _safe_nonneg_float(value, default=0.0):
    if value is None or isinstance(value, bool):
        return default
    try:
        val = float(value)
    except (TypeError, ValueError):
        return default
    return val if (math.isfinite(val) and val >= 0.0) else default

def _safe_nonneg_int(value, default=0):
    if value is None or isinstance(value, bool) or (isinstance(value, float) and not math.isfinite(value)):
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return default

def _safe_int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

def parse_budget_seconds(raw_value, *, unit="seconds", source="budget"):
    if raw_value is None:
        return None
    err = f"非法预算配置 {source}={raw_value!r}（需要有限非负数，0 表示不限时）"
    if isinstance(raw_value, bool):
        raise ValueError(err)
    try:
        val = float(raw_value)
    except (TypeError, ValueError) as exc:
        raise ValueError(err) from exc
    if not math.isfinite(val) or val < 0:
        raise ValueError(err)
    return None if val == 0.0 else (val * 60.0 if unit == "minutes" else val)

def resolve_l1_max_cap_sec() -> float | None:
    raw = str(os.environ.get("FX_L1_SOFT_CAP_SEC", "") or "").strip()
    if not raw:
        return DEFAULT_L1_MAX_BUDGET_SEC
    try:
        val = float(raw)
    except ValueError:
        return DEFAULT_L1_MAX_BUDGET_SEC
    if not math.isfinite(val) or val < 0.0:
        return DEFAULT_L1_MAX_BUDGET_SEC
    return None if val == 0.0 else val

def compute_l1_soft_cap_sec(total_budget_sec=None, elapsed_sec=0.0) -> float | None:
    if not l1_time_cap_enabled() or (max_cap := resolve_l1_max_cap_sec()) is None:
        return None
    total_sec = None if total_budget_sec is None else parse_budget_seconds(total_budget_sec, unit="seconds", source="total_budget_sec")
    if total_sec is None:
        return round(max_cap, 4)
    rem = max(0.0, total_sec - _safe_nonneg_float(elapsed_sec, default=0.0))
    return round(max(0.0, min(max_cap, total_sec * DEFAULT_L1_MAX_BUDGET_RATIO, rem * DEFAULT_L1_MAX_BUDGET_RATIO)), 4)


def apply_closure_preserving_budget(tasks, resource_graph=None, *, max_tasks=None):
    items = [t for t in (tasks or []) if isinstance(t, dict)]
    if not closure_prune_enabled() or not max_tasks or max_tasks <= 0 or len(items) <= max_tasks:
        return items, []
    sorted_items = sorted(items, key=task_sort_key)
    res_map = resource_graph.get("resources") if isinstance(resource_graph, dict) and isinstance(resource_graph.get("resources"), dict) else {}
    url_rules: list[tuple[str, str]] = []
    for rname, rinfo in res_map.items():
        if isinstance(rinfo, dict):
            for key in ("producers", "consumers"):
                for node in (rinfo.get(key) or ()):
                    nu = str(node.get("url") or "") if isinstance(node, dict) else ""
                    if nu:
                        url_rules.append((nu, str(rname).lower()))

    def _res_family(t_obj: dict) -> str:
        rf = str(t_obj.get("resource_family") or "").strip().lower()
        if rf:
            return rf
        ep = str(t_obj.get("endpoint") or "")
        return next((rn for nu, rn in url_rules if ep == nu or ep.startswith(nu.rstrip("/") + "/")), "")

    producers_by_res: dict[str, list[dict]] = {}
    for t in sorted_items:
        rf = _res_family(t)
        if rf and str(t.get("method") or "GET").upper() == "POST":
            producers_by_res.setdefault(rf, []).append(t)

    selected_ids: set[int] = set()
    kept: list[dict] = []
    for t in sorted_items:
        if len(kept) >= max_tasks:
            break
        if id(t) in selected_ids:
            continue
        rf = _res_family(t)
        if rf and str(t.get("method") or "GET").upper() != "POST" and len(kept) + 1 < max_tasks:
            for pt in producers_by_res.get(rf, ()):
                if id(pt) not in selected_ids:
                    selected_ids.add(id(pt))
                    kept.append(pt)
                    break
        selected_ids.add(id(t))
        kept.append(t)
    kept.sort(key=task_sort_key)
    return kept, [t for t in sorted_items if id(t) not in selected_ids]

def task_sort_key(task):
    if not isinstance(task, dict):
        return (9, 9, 9, 0.0, "")
    tier = _safe_int(task.get("tier", 2), 2)
    if tier <= 0 and (task.get("focus_extraction") is True or str(task.get("source") or "").strip().lower() == "cross_attack_pivot"):
        tier = -1
    phase, priority = _safe_int(task.get("order_phase", 2), 2), _safe_int(task.get("priority", 9), 9)
    rr_wave = max(0, _safe_int(task.get("rr_wave", 0) or 0, 0))
    try:
        obs_score = float(task.get("obs_score", 0.0))
    except (TypeError, ValueError):
        obs_score = 0.0
    return (tier, phase, priority + rr_wave * 10, -obs_score, str(task.get("task_id") or ""))

def resolve_budget_seconds(time_budget_sec=None):
    if time_budget_sec is not None:
        return parse_budget_seconds(time_budget_sec, unit="seconds", source="time_budget_sec")
    raw = str(os.environ.get("FX_L2_TIME_BUDGET_SEC") or "").strip()
    return parse_budget_seconds(raw, unit="seconds", source="FX_L2_TIME_BUDGET_SEC") if raw else None

def compute_stage_budget(total_budget_sec, elapsed_sec, *, stage="l0", small_surface=False):
    total_sec = parse_budget_seconds(total_budget_sec, unit="seconds", source="total_budget_sec")
    if total_sec is None:
        return None
    eff_elapsed = _safe_nonneg_float(elapsed_sec, default=0.0)
    remaining, stage_norm = max(0.0, total_sec - eff_elapsed), str(stage or "l0").strip().lower()
    if stage_norm == "l0":
        if not l0_adaptive_budget_enabled():
            return None
        cap = min(180.0, total_sec * 0.20) if total_sec >= 1800.0 else min(45.0, total_sec * 0.18)
        return round(min(min(cap, 90.0 if total_sec >= 1800.0 else 30.0) if small_surface else cap, remaining), 4)
    return compute_l1_soft_cap_sec(total_sec, eff_elapsed) if stage_norm == "l1" else round(remaining, 4)

def recommended_l0_rounds(total_budget_sec, crawl_page_count, unsolved_dirs_count, *, default_rounds=6):
    base = max(1, _safe_nonneg_int(default_rounds, default=6) or 6)
    if not l0_adaptive_budget_enabled() or (total_sec := parse_budget_seconds(total_budget_sec, unit="seconds", source="total_budget_sec")) is None:
        return base
    if total_sec <= 900.0 and _safe_nonneg_int(crawl_page_count) <= 4 and _safe_nonneg_int(unsolved_dirs_count) == 0:
        return min(base, 2)
    return min(base, 4) if total_sec <= 600.0 else base

def recommended_l2_task_rounds(requested_rounds, *, is_focus=False, focus_rounds=None, budget_policy=None, high_value_carrier=False):
    req = max(1, _safe_nonneg_int(requested_rounds, default=2) or 2)
    bp_on = bool(budget_policy is not None and getattr(budget_policy, "enabled", False))
    rem = budget_policy.remaining() if (bp_on and hasattr(budget_policy, "remaining")) else None
    if is_focus:
        fr = _safe_nonneg_int(focus_rounds, default=0)
        eff = max(1, min(25, fr if fr > 0 else req))
        return max(1, min(eff, 2 if rem < 45.0 else 4) if (rem is not None and rem < 90.0) else eff)
    spec4 = bool(high_value_carrier and l2_adaptive_task_rounds_enabled())
    if bp_on:
        return (4 if req == 2 else max(1, min(req, 4))) if (spec4 and (rem is None or rem >= 120.0)) else max(1, min(req, 2))
    return 4 if (spec4 and req == 2) else req

def _resolve_wave1_cutoff_ratio(raw_ratio, dispatch_cutoff_ratio: float = 0.90) -> float:
    dc = _safe_nonneg_float(dispatch_cutoff_ratio, default=0.90) or 0.90
    upper = min(dc - 1e-4, max(0.5001, dc - 0.01)) if dc > 0.52 else max(0.01, dc * 0.95)
    lower = min(0.5001, upper)
    cand = raw_ratio if raw_ratio is not None else (os.environ.get("FX_L2_WAVE1_CUTOFF_RATIO", "").strip() or DEFAULT_WAVE1_CUTOFF_RATIO)
    val = DEFAULT_WAVE1_CUTOFF_RATIO
    if not isinstance(cand, bool):
        try:
            parsed = float(cand)
            val = parsed if math.isfinite(parsed) else val
        except (TypeError, ValueError):
            pass
    return max(lower, min(upper, val))


class TimeBudgetPolicy:
    def __init__(self, budget_sec=None, *, tier_filter_ratio=0.75, wave1_cutoff_ratio=None,
                 dispatch_cutoff_ratio=0.90, brake_ratio=0.95, clock=None, start_time=None):
        self.budget_sec = parse_budget_seconds(budget_sec, unit="seconds", source="budget_sec")
        self.enabled = self.budget_sec is not None
        self._clock = clock if callable(clock) else time.monotonic
        self._start = float(start_time) if start_time is not None else float(self._clock())
        dc_ratio = float(dispatch_cutoff_ratio)
        w1_ratio = _resolve_wave1_cutoff_ratio(wave1_cutoff_ratio, dc_ratio)
        self.tier_filter_sec = self.budget_sec * float(tier_filter_ratio) if self.enabled else None
        self.wave1_cutoff_sec = (
            self.budget_sec * w1_ratio if (self.enabled and self.budget_sec >= 600.0 and l2_esc_budget_reserve_enabled()) else None
        )
        self.wave1_active = False
        self.dispatch_cutoff_sec = self.budget_sec * dc_ratio if self.enabled else None
        self.brake_sec = self.budget_sec * float(brake_ratio) if self.enabled else None
        self.last_dispatch_sec = None
        self.dispatched_count = 0
        self.deferred_count = 0
        self.deferred_by_reason: dict[str, int] = {}
        self.deferred_task_ids: list[str] = []

    def set_wave1_active(self, active: bool) -> None:
        self.wave1_active = bool(active)

    def elapsed(self):
        return max(0.0, float(self._clock()) - self._start)

    def remaining(self):
        return None if (not self.enabled or self.budget_sec is None) else max(0.0, self.budget_sec - self.elapsed())

    def _eval_dispatch(self, task, now_elapsed: float):
        if not self.enabled:
            return True, None
        if now_elapsed >= self.dispatch_cutoff_sec:
            return False, "budget_dispatch_cutoff"
        tier = _safe_int((task or {}).get("tier", 2) if isinstance(task, dict) else 2, 2)
        if self.wave1_active and self.wave1_cutoff_sec is not None and now_elapsed >= self.wave1_cutoff_sec and tier >= 1:
            return False, "wave1_paused_for_l25"
        if now_elapsed >= self.tier_filter_sec and tier >= 2:
            return False, "budget_tier_cutoff"
        return True, None

    def check_dispatch(self, task):
        return self._eval_dispatch(task, self.elapsed())

    def commit_dispatch(self, task):
        now_elapsed = self.elapsed()
        ok, reason = self._eval_dispatch(task, now_elapsed)
        if not ok:
            return False, reason
        self.last_dispatch_sec = round(now_elapsed, 4)
        self.dispatched_count += 1
        return True, None

    def should_brake_in_flight(self):
        return bool(self.enabled and self.brake_sec is not None and self.elapsed() >= self.brake_sec)

    def record_deferred(self, task_id, reason):
        self.deferred_count += 1
        key = str(reason or "budget_deferred")
        self.deferred_by_reason[key] = self.deferred_by_reason.get(key, 0) + 1
        if task_id:
            self.deferred_task_ids.append(str(task_id))

    def reconcile_deferred(self, actual_transitions):
        self.deferred_count = 0
        self.deferred_by_reason = {}
        self.deferred_task_ids = []
        for task_id, reason in actual_transitions or ():
            self.record_deferred(task_id, reason)

    def summary(self):
        return {
            "enabled": self.enabled,
            "budget_sec": None if self.budget_sec is None else round(self.budget_sec, 3),
            "tier_filter_sec": None if self.tier_filter_sec is None else round(self.tier_filter_sec, 3),
            "wave1_cutoff_sec": None if self.wave1_cutoff_sec is None else round(self.wave1_cutoff_sec, 4),
            "dispatch_cutoff_sec": None if self.dispatch_cutoff_sec is None else round(self.dispatch_cutoff_sec, 3),
            "brake_sec": None if self.brake_sec is None else round(self.brake_sec, 3),
            "last_dispatch_sec": self.last_dispatch_sec,
            "wall_clock_sec": round(self.elapsed(), 4),
            "dispatched_count": self.dispatched_count,
            "deferred_count": self.deferred_count,
            "wave1_paused_count": int(self.deferred_by_reason.get("wave1_paused_for_l25", 0)),
            "deferred_by_reason": dict(self.deferred_by_reason),
        }
