#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L2 执行层：按任务调用 mvp/agent.run_job()，收窄到单端点单问题。

同 run 任务支持线程池并行（身份、认证材料与审计目标按线程隔离），FX_L2_WORKERS 默认 2（范围 1～4）；
状态落盘、跨任务传值与补重放由主线程按提交顺序处理。
`assert_passed` 统一经 mvp/evidence_assert.assert_evidence() 对原始证据判定。
"""
import copy
import json
import os
import re
import signal
import sys
import time
import threading
import types
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import wraps
from urllib.parse import urlsplit

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MVP = os.path.join(_ROOT, "mvp")
if _MVP not in sys.path:
    sys.path.insert(0, _MVP)
if os.path.dirname(os.path.abspath(__file__)) not in sys.path:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import agent                    # noqa: E402
import checklist as _checklist  # noqa: E402
import confidentiality          # noqa: E402
import evidence_assert          # noqa: E402
import parsers as _parsers      # noqa: E402
import pathscan                 # noqa: E402
import rate_breaker as _rate_breaker  # noqa: E402
import validate as _validate    # noqa: E402

import checks                   # noqa: E402
import dedup                    # noqa: E402
import state                    # noqa: E402
import auth                     # noqa: E402
import authz_queue              # noqa: E402
import budget                   # noqa: E402
import l2_guards                # noqa: E402
import oob_listener             # noqa: E402
import tools                    # noqa: E402
import urllib.parse
import uuid

import outputs as _outputs      # noqa: E402
import l0_recon as _l0          # noqa: E402
import contracts                # noqa: E402
import l2_primitives            # noqa: E402
import ctf_extract              # noqa: E402
import deep_verify              # noqa: E402
import d0_fingerprint           # noqa: E402
import tactical_skills          # noqa: E402
import l1_plan                  # noqa: E402
from l1_plan import ATTACK_TO_KIND, ATTACK_LABELS, resolve_task_provenance  # noqa: E402

SYS_PROMPT = os.path.join(_ROOT, "mvp", "prompts", "system-l2.md")
CLEAN_SYS_PROMPT = SYS_PROMPT
PREFLIGHT_BLOCKERS = checks.PREFLIGHT_BLOCKERS
DEFAULT_ROUNDS = int(os.environ.get("FX_L2_ROUNDS", "2"))
L2_REPORT_MODE = "l2_minimal"


def _resolve_l2_sys_prompt() -> str:
    """返回流水线 L2 系统提示词路径（system-l2.md）。"""
    return SYS_PROMPT


def _emit_t2_enabled():
    """T2 finding 发布开关（默认开启；关闭只抑制发布，attempt 仍记录 T2）。"""
    return os.environ.get("FX_ASSERT_EMIT_T2", "1") != "0"

# L2 恒定精简工具白名单（不按 attack 增删以保持前缀缓存一致）。
L2_TOOL_ALLOWLIST = [
    "http_request",
    "run_js_scan",
    "check_headers",
    "check_methods",
    "check_cookies",
    "extract_tokens",
    "check_jwt",
    "check_cors",
    "check_ssti",
    "check_unauth_access",
    "check_error_handling",
    "check_session_token",
    "compute",
    "run_pathscan",
]

# 焦点深挖任务（focus_escalation=True 且通过授权检查）启用的扩展白名单
L2_FOCUS_TOOL_ALLOWLIST = [*L2_TOOL_ALLOWLIST, "run_verify_script"]


def _l2_tool_allowlist():
    """Return a copy of the constant L2 tool allowlist."""
    return list(L2_TOOL_ALLOWLIST)


def _l2_static_sys():
    """Return True by default to keep messages[0] static across tasks; set FX_L2_STATIC_SYS=0 to disable."""
    return os.environ.get("FX_L2_STATIC_SYS", "1") != "0"


def _warmup_l2_prefix(tool_allowlist, rundir=None):
    """Send 1 prefix-only warmup request via agent._post so it enters model_request audit."""
    if getattr(agent, "_EXTERNAL_API", False):
        return False
    prev_log = agent.audit.LOG_PATH
    if rundir:
        agent.audit.init(state.run_log_path(rundir, "l2_warmup"))
    _rtok = agent._MODEL_ROUND.set(0)
    try:
        system = agent.load_system_prompt(_resolve_l2_sys_prompt())
        tools_spec = tools.specs(allowlist=tool_allowlist)
        payload = {
            "model": agent.ALIAS,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": "Ready"},
            ],
            "tools": tools_spec,
            "max_tokens": 1,
            "temperature": 0,
            "cache_prompt": True,
            "chat_template_kwargs": {"enable_thinking": False},
        }
        resp = agent._post("/v1/chat/completions", payload, timeout=120)
        tim = (resp or {}).get("timings") or {}
        if not tim:
            u = (resp or {}).get("usage") or {}
            pd = u.get("prompt_tokens_details") or {}
            tim = {
                "cache_n": pd.get("cached_tokens") if isinstance(pd, dict) else None,
                "prompt_n": u.get("prompt_tokens"),
                "predicted_n": u.get("completion_tokens"),
            }
        agent.audit.log(
            "prefix_warmup",
            ok=True,
            cache_n=tim.get("cache_n"),
            prompt_n=tim.get("prompt_n"),
            prompt_ms=tim.get("prompt_ms"),
            predicted_n=tim.get("predicted_n"),
        )
        return True
    except Exception as exc:                                    # noqa: BLE001
        agent.audit.log("prefix_warmup", ok=False,
                        error="%s: %s" % (type(exc).__name__, exc))
        print("  ⚠️ 前缀预热失败（%s）—— 跳过，不影响后续任务" % type(exc).__name__)
        return False
    finally:
        agent._MODEL_ROUND.reset(_rtok)
        if rundir:
            agent.audit.LOG_PATH = prev_log


_REWARM_LOCK = threading.Lock()
_REWARM_MAX = 3
_REWARM_MIN_PROMPT_N = 4096
_REWARM_STATE = {"count": 0}


def _round1_cache_missed(log_path, min_prompt_n=None):
    """若任务日志首条 round=1 的 model_timings 显示 cache_n==0 且 prompt 足够长，返回 True。"""
    if min_prompt_n is None:
        min_prompt_n = 1024
    if not log_path or not os.path.isfile(log_path):
        return False
    try:
        for _ln, rec in state.read_jsonl_with_lineno(log_path):
            if rec.get("event") != "model_timings":
                continue
            if rec.get("round") != 1:
                continue
            pn = rec.get("prompt_n")
            return (
                rec.get("cache_n") == 0
                and isinstance(pn, (int, float))
                and pn >= min_prompt_n
            )
    except Exception:                                             # noqa: BLE001
        return False
    return False


def _maybe_rewarm_l2_prefix(log_path, tool_allowlist, rundir=None, max_rewarms=_REWARM_MAX):
    """静态前缀开启时，若检测到 Round 1 cache_n==0（前缀缓存疑似被驱逐），受上限保护重预热一次。"""
    if not _l2_static_sys() or getattr(agent, "_EXTERNAL_API", False):
        return False
    if not _round1_cache_missed(log_path):
        return False
    try:
        with _REWARM_LOCK:
            if _REWARM_STATE["count"] >= max_rewarms:
                return False
            _REWARM_STATE["count"] += 1
            return bool(_warmup_l2_prefix(tool_allowlist, rundir=rundir))
    except Exception:                                             # noqa: BLE001
        return False

# 原始产品在一次 run 中只加载一次；每个任务只在入口做一次有界恢复。
_AUTH_CONTEXT = None
_AUTH_LOAD_ERROR = None
# 每个任务独占认证上下文；线程复用时由入口重新赋值。
class _TaskLocal(threading.local):
    def __init__(self):
        self.auth = None
        self.rundir = None
        self.last_harness_audit = None


_TASK_LOCAL = _TaskLocal()
_STATE_LOCK = threading.RLock()
_HARNESS_AUDIT_LOCK = threading.Lock()


def pre_agent_primitive_enabled() -> bool:
    """回滚开关：是否在技术任务进入 LLM 前于 worker 内先行确定性原语快筛（FX_L2_PRE_AGENT_PRIMITIVE=0 关闭）。"""
    return os.environ.get("FX_L2_PRE_AGENT_PRIMITIVE", "1").strip() != "0"


def zero_signal_fast_close_enabled() -> bool:
    """回滚开关：前置确定性差分探针零信号时是否跳过 LLM 直接结案（FX_L2_ZERO_SIGNAL_FAST_CLOSE=0 关闭）。"""
    return os.environ.get("FX_L2_ZERO_SIGNAL_FAST_CLOSE", "1").strip() != "0"


def anon_authz_403_block_enabled() -> bool:
    """回滚开关：零认证身份下对匿名 403 的强身份越权任务是否预检挂起（FX_PREFLIGHT_ANON_AUTHZ_403_BLOCK=0 关闭）。"""
    return os.environ.get("FX_PREFLIGHT_ANON_AUTHZ_403_BLOCK", "1").strip() != "0"


_STRICT_ACTOR_REQUIRED_ATTACKS = frozenset({"idor", "func_authz", "stale_session"})


_ZERO_SIGNAL_FAST_CLOSE_ATTACKS = frozenset({
    "sqli", "ssti", "cmdi", "xxe", "path_traversal", "lfi",
    "type_confusion", "proto_pollution", "graphql", "oauth_redirect",
})
_ZERO_SIGNAL_ERR_HINT_RE = re.compile(
    r"(?i)(?:sql|syntax|exception|traceback|stack|root:x:0:0|uid=\d+)"
)


def _pre_attempts_have_followup_signal(task: dict, pre_attempts: list[dict], pre_finding, profile: str) -> bool:
    if not zero_signal_fast_close_enabled() or profile == "ctf" or isinstance(pre_finding, dict):
        return True
    atk = str((task or {}).get("attack") or "").strip().lower()
    if atk not in _ZERO_SIGNAL_FAST_CLOSE_ATTACKS:
        return True
    http_atts = [a for a in (pre_attempts or ()) if isinstance(a, dict) and isinstance(a.get("status"), int)]
    if len(http_atts) < 2:
        return True
    for a in http_atts:
        if (
            a.get("assert_passed") is True
            or a.get("assert_tier") == evidence_assert.TIER_T2
            or int(a["status"]) >= 500
        ):
            return True
    sts = {int(a["status"]) for a in http_atts}
    if sts <= {401, 403, 404, 405}:
        return False
    if len(sts) > 1:
        return True
    bodies = [str(a.get("response_short") or "") for a in http_atts]
    lens = [len(b) for b in bodies]
    if max(lens) - min(lens) > 12:
        return True
    if _ZERO_SIGNAL_ERR_HINT_RE.search(" ".join(bodies)):
        return True
    return False


_READ_SAFE_POST_TECH_ATTACKS = frozenset({
    "sqli", "auth_bypass", "ssti", "xxe", "cmdi", "lfi", "path_traversal", "ssrf", "xss",
})


def _can_pre_agent_primitive(task) -> bool:
    """判断任务是否满足 worker 内前置确定性快筛条件（仅首轮单主体非 A 档技术任务且具备显式输入合同）。"""
    if not pre_agent_primitive_enabled() or not isinstance(task, dict):
        return False
    if int(task.get("escalation_round") or 0) > 0 or task.get("focus_escalation") is True:
        return False
    if task.get("pin_session") or task.get("requires_contrast") or task.get("identity_contrast") is not None:
        return False
    atk = str(task.get("attack") or "").strip().lower()
    if atk not in deep_verify.SUPPORTED_ATTACKS or atk in authz_queue.A_TIER_ATTACKS:
        return False
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    has_params = bool(
        (isinstance(rc.get("query_params"), (list, tuple)) and rc.get("query_params"))
        or (isinstance(rc.get("body_params"), (list, tuple)) and rc.get("body_params"))
        or (isinstance(task.get("focus_params"), (list, tuple)) and task.get("focus_params"))
        or ("?" in str(task.get("endpoint") or ""))
    )
    has_xxe_surface = (
        atk == "xxe"
        and (
            "xml" in str(rc.get("content_type") or "").lower()
            or rc.get("accepts_xml") is True
        )
    )
    return has_params or has_xxe_surface


def _active_cookie_count(identity_id: str) -> int:
    """统计当前线程指定身份在 tools._SESSIONS 中持有的 Cookie 总数（用于识别任务内新登录会话）。"""
    try:
        ctx = tools._identity_state()
        owner = getattr(ctx, "owner", None)
        if owner is None:
            return 0
        total = 0
        with tools._SESSION_LOCK:
            for (k_owner, _k_orig, k_id), sess in tools._SESSIONS.items():
                if k_owner is owner and k_id == identity_id:
                    total += len(sess.cookies)
        return total
    except Exception:                                             # noqa: BLE001
        return 0


def _current_rundir():
    return getattr(_TASK_LOCAL, "rundir", None)


def _redact_obj(val):
    if isinstance(val, str):
        return auth.redact(val)
    if isinstance(val, dict):
        return {k: _redact_obj(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_redact_obj(v) for v in val]
    return val


def _audit_harness_event(
    rundir,
    *,
    method=None,
    url="",
    request_body=None,
    status=None,
    body="",
    identity=None,
    source="",
    tool="http_request",
    event="tool_call",
    ok=None,
    redact_body=False,
    extra=None,
):
    """将 harness 请求或浏览器动作/观测落盘到 <rundir>/logs/harness.jsonl 并返回规范指针。"""
    if not rundir:
        return "", None, ""
    audit_path = os.path.join(rundir, "logs", "harness.jsonl")
    safe_url = auth.redact(str(url or ""))
    safe_req_body = None
    if request_body is not None:
        safe_req_body = "" if redact_body else auth.redact(str(request_body))
    safe_body = "" if redact_body else auth.redact(str(body or ""))
    if identity is None:
        identity = (_TASK_LOCAL.auth or {}).get("identity_id") or tools.identity_snapshot()[1]
    safe_extra = _redact_obj(dict(extra)) if isinstance(extra, dict) else {}
    if source and "probe_source" not in safe_extra:
        safe_extra["probe_source"] = source
    if redact_body:
        safe_extra["contains_secret"] = True
    res = {
        "ok": (status is not None) if ok is None else bool(ok),
        "status": status,
        "body": safe_body,
        "identity_used": identity,
        "request": {
            "method": str(method).upper() if method else None,
            "url": safe_url,
            "body": safe_req_body,
        },
    }
    with _HARNESS_AUDIT_LOCK:
        line_no = checks._audit(
            res, audit_path, return_line=True, tool=tool, event=event, extra=safe_extra
        )
    if not line_no:
        return "", None, audit_path
    return state.normalize_evidence_ref(rundir, audit_path, line_no), line_no, audit_path


def _attach_attempt_audit(attempt, ev_ref="", ev_refs=None, log_path="", audit_line=None):
    """为 harness attempt 附加真实日志指针（不改变 _harness_attempt 签名）。"""
    if not isinstance(attempt, dict):
        return attempt
    clean_refs = [r for r in (ev_refs or []) if isinstance(r, str) and r]
    if ev_ref:
        attempt["evidence_ref"] = ev_ref
        if state.parse_evidence_ref(ev_ref) is not None:
            attempt["audit_ref"] = ev_ref
    if clean_refs:
        attempt["evidence_refs"] = list(dict.fromkeys(clean_refs))
        if state.parse_evidence_ref(attempt.get("evidence_ref")) is None:
            first_log = next((r for r in attempt["evidence_refs"] if state.parse_evidence_ref(r) is not None), "")
            if first_log:
                attempt["evidence_ref"] = first_log
                attempt["audit_ref"] = first_log
    if log_path:
        attempt["log_path"] = log_path
    if isinstance(audit_line, int) and audit_line > 0:
        attempt["audit_line"] = audit_line
    return attempt


_dedupe_str_list = state.dedupe_str_list


def _finding_refs(f):
    if not isinstance(f, dict):
        return []
    return _dedupe_str_list(
        list(f.get("evidence_refs") or [])
        + ([f.get("evidence_ref")] if isinstance(f.get("evidence_ref"), str) else [])
        + list(f.get("merged_evidence_refs") or [])
    )


_TIER_RANK = {
    evidence_assert.TIER_T3: 3,
    evidence_assert.TIER_T2: 2,
}


def _endpoint_identity(finding):
    """finding 的精确端点身份：源站 + 路径 + 查询；无法确认源站时返回 None。"""
    if not isinstance(finding, dict):
        return None
    req = finding.get("request") if isinstance(finding.get("request"), dict) else {}
    for raw in (finding.get("endpoint"), finding.get("target"), req.get("url")):
        raw = str(raw or "").strip()
        if not raw:
            continue
        origin, path, query = dedup.resource_key(raw)
        if origin:
            return (origin, path, query)
    return None


def _legacy_record_mergeable(kept, finding):
    """无 tier 记录与新 finding 是否描述同一命题。
    先核对端点（源站、路径、查询）一致，再比对双方记录的请求体对象选择器与 HTTP 方法。
    """
    old_key = _endpoint_identity(kept)
    new_key = _endpoint_identity(finding)
    if old_key is None or new_key is None or old_key != new_key:
        return False
    # endpoint 字段可能只是任务端点；命题资源才带实际对象。两者都核对。
    old_coords = dedup.proposition_coordinates(kept)
    new_coords = dedup.proposition_coordinates(finding)
    old_res, new_res = old_coords[0], new_coords[0]
    if (old_res and new_res and old_res[0] and new_res[0]
            and old_res != new_res):
        return False
    old_selectors = old_coords[3]
    new_selectors = new_coords[3]
    if old_selectors and new_selectors and old_selectors != new_selectors:
        return False
    old_method = dedup.finding_method(kept, default="")
    new_method = dedup.finding_method(finding, default="")
    if old_method and new_method and old_method != new_method:
        return False
    return True


_ROUTING_FIELDS = ("endpoint", "target", "attack")
_FINDING_FIELDS = (
    "title", "model_evidence", "request", "response_short", "identity_used",
    "confidence", "assert_passed", "assert_supported", "assert_terminal",
    "assert_reason", "proposition", "missing", "source", "outputs",
    "authz_lane", "ctf_flag_matched", "ctf_flag_value",
)
_MERGE_FIELDS = _ROUTING_FIELDS + _FINDING_FIELDS


def _apply_l2_finding_dedup(cur, finding, deduped_into=None):
    """按精确命题合并 finding；T2↔T3 原地升级并保留历史。"""
    cur = list(cur or [])
    tid = finding.get("task_id")
    finding_id = dedup.finding_identity(finding)
    finding["dedup_key"] = list(dedup.l2_dedup_key(finding))

    if finding_id:
        finding["finding_id"] = finding_id
        kept = None
        for x in cur:
            xid = x.get("finding_id") or dedup.finding_identity(x)
            if xid == finding_id:
                kept = x
                break
        # 无 tier 记录仅含 task_id：先核对端点与对象选择器一致，再按同题升级。
        if kept is None and tid is not None:
            kept = next((x for x in cur
                         if x.get("task_id") == tid and not x.get("tier")
                         and _legacy_record_mergeable(x, finding)), None)
        if kept is None:
            return cur + [finding]

        kept["finding_id"] = finding_id
        kept_tid = kept.get("task_id")
        kept_tier = str(kept.get("tier") or "")
        new_tier = str(finding.get("tier") or "")
        old_refs = _finding_refs(kept)
        inc_refs = _finding_refs(finding)
        merged_refs = _dedupe_str_list(old_refs + inc_refs)

        if deduped_into is not None:
            deduped_into["task_id"] = kept_tid
            deduped_into["finding_id"] = finding_id
            deduped_into["dedup_key"] = list(finding["dedup_key"])

        if tid and tid != kept_tid:
            merged_tids = list(kept.get("merged_task_ids") or [])
            if tid not in merged_tids:
                merged_tids.append(tid)
                kept["merged_task_ids"] = merged_tids

        _new_rank = _TIER_RANK.get(new_tier, 0)
        _kept_rank = _TIER_RANK.get(kept_tier, 0)
        _same_tier_stronger_proof = (
            _new_rank == _kept_rank
            and _new_rank > 0
            and (
                (bool(finding.get("ctf_flag_matched")) and not bool(kept.get("ctf_flag_matched")))
                or (
                    new_tier == evidence_assert.TIER_T3
                    and finding.get("authz_lane") == evidence_assert.AUTHZ_LANE_C
                    and kept.get("authz_lane") != evidence_assert.AUTHZ_LANE_C
                )
            )
        )
        if _new_rank > _kept_rank or _same_tier_stronger_proof:
            kept.setdefault("upgrade_history", []).append({
                "from_tier": kept_tier or None,
                "to_tier": new_tier,
                "by_task_id": tid or None,
                "evidence_refs": old_refs,
                "missing": list(kept.get("missing") or []),
                "assert_reason": str(kept.get("assert_reason") or ""),
                "at": state.now(),
            })
            for key in (*_MERGE_FIELDS, "tier"):
                if key in finding:
                    kept[key] = copy.deepcopy(finding[key])
                elif key == "missing" and new_tier == evidence_assert.TIER_T3:
                    kept["missing"] = []
            if new_tier == evidence_assert.TIER_T3 and not finding.get("authz_capped_to_t2"):
                kept.pop("authz_capped_to_t2", None)
            kept.pop("review_state", None)
            kept.pop("status", None)
            if inc_refs:
                kept["evidence_ref"] = finding.get("evidence_ref") or inc_refs[0]
                kept["evidence_refs"] = inc_refs
            if old_refs:
                kept["merged_evidence_refs"] = _dedupe_str_list(
                    list(kept.get("merged_evidence_refs") or []) + old_refs)
        else:
            # 同等级重复/已确认后收到更弱观察：只补引用，不改结论。
            # 若另一任务独立提交有效 T2/T3 佐证同一 finding，记录佐证快照供补偿回滚接替（防止失败任务回滚误降或连带拖死并发成功任务）。
            if (
                tid and tid != kept_tid
                and new_tier in (evidence_assert.TIER_T2, evidence_assert.TIER_T3)
            ):
                _corr = {
                    "task_id": tid,
                    "tier": new_tier,
                    "evidence_ref": finding.get("evidence_ref") or (inc_refs[0] if inc_refs else ""),
                    "evidence_refs": list(inc_refs),
                }
                for _ck in _MERGE_FIELDS:
                    if _ck in finding:
                        _corr[_ck] = copy.deepcopy(finding[_ck])
                kept.setdefault("tier_corroborations", []).append(_corr)
            if merged_refs:
                kept["evidence_refs"] = merged_refs
                if not state.parse_evidence_ref(kept.get("evidence_ref")):
                    log_inc = [r for r in merged_refs if state.parse_evidence_ref(r)]
                    if log_inc:
                        kept["evidence_ref"] = log_inc[0]
            if new_tier == kept_tier == evidence_assert.TIER_T2:
                kept["missing"] = _dedupe_str_list(
                    list(kept.get("missing") or [])
                    + list(finding.get("missing") or []))
            if inc_refs:
                kept["merged_evidence_refs"] = _dedupe_str_list(
                    list(kept.get("merged_evidence_refs") or []) + inc_refs)
        return cur

    # 无 tier 记录按 (path, method, attack, qualifier) 折叠
    if any(x.get("task_id") == tid for x in cur):
        return cur
    key = dedup.l2_dedup_key(finding)
    if not key[0]:
        return cur + [finding]

    kept = None
    for x in cur:
        x_key = tuple(x.get("dedup_key")) if isinstance(x.get("dedup_key"), list) else dedup.l2_dedup_key(x)
        if x_key == key:
            kept = x
            break
    if kept is None:
        return cur + [finding]

    kept_tid = kept.get("task_id")
    if isinstance(deduped_into, dict):
        deduped_into["task_id"] = kept_tid
        deduped_into["dedup_key"] = list(key)
    if tid and tid != kept_tid:
        merged_tids = list(kept.get("merged_task_ids") or [])
        if tid not in merged_tids:
            merged_tids.append(tid)
            kept["merged_task_ids"] = merged_tids
    inc_refs = _dedupe_str_list(
        list(finding.get("evidence_refs") or [])
        + ([finding.get("evidence_ref")] if isinstance(finding.get("evidence_ref"), str) else [])
    )
    if inc_refs:
        kept["merged_evidence_refs"] = _dedupe_str_list(
            list(kept.get("merged_evidence_refs") or []) + inc_refs
        )
        if not state.parse_evidence_ref(kept.get("evidence_ref")):
            log_inc = [r for r in inc_refs if state.parse_evidence_ref(r)]
            if log_inc:
                kept["evidence_ref"] = log_inc[0]
                kept["evidence_refs"] = _dedupe_str_list(
                    list(kept.get("evidence_refs") or []) + log_inc
                )
    return cur


def _read_state_audited(rundir, url):
    """读取状态并在 rundir 可用时记录 harness 审计日志行（兼容只收两个参数的测试桩）。"""
    audit_path = os.path.join(rundir, "logs", "harness.jsonl") if rundir else None
    if audit_path:
        try:
            res = checks.read_state(audit_path, url, return_line=True)
            if isinstance(res, tuple) and len(res) == 3:
                body, st, ln = res
                ref = state.normalize_evidence_ref(rundir, audit_path, ln) if ln else ""
                return body, st, ref, audit_path, ln
            body, st = res
            return body, st, "", audit_path, None
        except TypeError:
            pass
    body, st = checks.read_state(audit_path, url)
    return body, st, "", audit_path or "", None


class _BrowserJob:
    """作业内延迟启动一次；所有浏览器调用都在收集结果的主线程执行。"""
    def __init__(self):
        self.runtime = None
        self.browser = None
        self.failure = None

    def close(self):
        try:
            if self.browser is not None:
                self.browser.close()
        except Exception:
            pass
        finally:
            try:
                if self.runtime is not None:
                    self.runtime.stop()
            except Exception:
                pass
            self.browser = None
            self.runtime = None

    def observe(self, url, session, method="GET"):
        result = {"ok": False, "marker": None, "text": "", "error": None}
        context = None
        surv_guard = _rate_breaker.current_run_guard()
        try:
            if surv_guard is not None and surv_guard.is_exhausted(url):
                try:
                    with surv_guard.acquire_slot(url):
                        pass
                except _rate_breaker.RateLimitCircuitOpen:
                    result["error"] = "rate_guard_circuit_open"
                    return result
            if self.failure:
                result["error"] = self.failure
                return result
            if self.browser is None:
                try:
                    from playwright.sync_api import sync_playwright
                    self.runtime = sync_playwright().start()
                    self.browser = self.runtime.chromium.launch(headless=True)
                except Exception as exc:
                    # 异常正文可能含启动环境或认证材料，只记录阶段和异常类型。
                    self.failure = "browser launch failed (%s)" % type(exc).__name__
                    print(f"[browser_xss] {self.failure}", file=sys.stderr, flush=True)
                    self.close()
                    result["error"] = self.failure
                    return result
            context = self.browser.new_context(
                extra_http_headers=dict(session.get("headers") or {}),
                ignore_https_errors=True)
            cookies = [{k: v for k, v in cookie.items()
                        if k in ("name", "value", "domain", "path", "secure", "expires")
                        and v is not None} for cookie in session.get("cookies") or []]
            if cookies:
                context.add_cookies(cookies)
            # 页面脚本也不能借补探测发送其它写方法，且认证材料不跨源传播。
            origin = urlsplit(url)[:2]
            def route_request(route):
                request = route.request
                if (urlsplit(request.url)[:2] != origin or
                        request.method not in ("GET", "HEAD", "OPTIONS", method)):
                    route.abort()
                else:
                    route.continue_()
            context.route("**/*", route_request)
            page = context.new_page()
            page.set_default_timeout(3000)
            dialog_marks = []

            def _on_dialog(dlg):
                try:
                    msg = str(dlg.message or "").strip()
                    if msg:
                        dialog_marks.append(msg[:120])
                    dlg.dismiss()
                except Exception:
                    pass

            page.on("dialog", _on_dialog)
            if surv_guard is not None:
                try:
                    with surv_guard.acquire_slot(url):
                        response = page.goto(url, wait_until="domcontentloaded", timeout=5000)
                except _rate_breaker.RateLimitCircuitOpen:
                    result["error"] = "rate_guard_circuit_open"
                    return result
            else:
                response = page.goto(url, wait_until="domcontentloaded", timeout=5000)
            page.wait_for_timeout(500)
            body_text = page.locator("body").inner_text()
            if surv_guard is not None and response is not None:
                try:
                    html_sample = (page.content() or "")[:8192]
                except Exception:
                    html_sample = (body_text or "")[:8192]
                surv_guard.record_response(url, response.status, response.headers, html_sample)
            dom_mark = page.evaluate("document.documentElement.dataset.parallaxProof")
            if dialog_marks:
                joined_d = ",".join(dialog_marks)
                dom_mark = f"{dom_mark},{joined_d}" if dom_mark else joined_d
            result.update(marker=dom_mark,
                text=body_text[:600],
                status=response.status if response else None)
            if response and (response.status >= 400 or
                             "json" in response.headers.get("content-type", "").lower()):
                result["error"] = "browser navigation did not return a page"
            else:
                result["ok"] = True
        except Exception as exc:
            result["error"] = "browser observation failed (%s)" % type(exc).__name__
        finally:
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass
        return result


def _browser_job(function):
    @wraps(function)
    def call(*args, **kwargs):
        global _BROWSER_JOB
        previous = _BROWSER_JOB
        prev_rundir = _current_rundir()
        rundir_arg = kwargs.get("rundir") if "rundir" in kwargs else (args[0] if args else None)
        if rundir_arg is not None:
            _TASK_LOCAL.rundir = rundir_arg
        _BROWSER_JOB = _BrowserJob()
        try:
            return function(*args, **kwargs)
        finally:
            _BROWSER_JOB.close()
            _BROWSER_JOB = previous
            _TASK_LOCAL.rundir = prev_rundir
    return call


_BROWSER_JOB = None


def _auth_presented(headers=None, identity="anonymous"):
    """只保留实际出站凭据的类型和数量，绝不记录值或长度。"""
    result = {"has_authorization": False, "scheme": None,
              "has_cookie": False, "cookie_count": 0}
    if identity == "anonymous":
        return result
    headers = {str(k).lower(): v for k, v in (headers or {}).items()}
    authorization = str(headers.get("authorization") or "").strip()
    api_key = str(headers.get("x-api-key") or headers.get("x-auth-token") or "").strip()
    if not api_key:
        sess_hdrs = {}
        ta = getattr(_TASK_LOCAL, "auth", None)
        if isinstance(ta, dict) and isinstance(ta.get("sessions"), dict):
            s_entry = ta["sessions"].get(identity)
            if isinstance(s_entry, dict) and isinstance(s_entry.get("headers"), dict):
                sess_hdrs = s_entry["headers"]
        if not sess_hdrs:
            try:
                mat = tools._identity_state().material.get(identity)
                if isinstance(mat, dict) and isinstance(mat.get("headers"), dict):
                    sess_hdrs = mat["headers"]
            except Exception:                                     # noqa: BLE001
                sess_hdrs = {}
        for shk in sess_hdrs:
            shkl = str(shk).strip().lower()
            if (
                shkl
                and shkl not in auth._NON_SECRET_HEADER_KEYS
                and shkl not in ("cookie", "authorization", "accept-encoding")
                and str(headers.get(shkl) or "").strip()
            ):
                api_key = "<present>"
                break
    if authorization:
        scheme = authorization.split(None, 1)[0].lower()
        result.update(has_authorization=True,
                      scheme={"bearer": "Bearer", "basic": "Basic"}.get(scheme, "other"))
    elif api_key:
        result.update(has_authorization=True, scheme="api-key")
    cookies = str(headers.get("cookie") or "")
    result["cookie_count"] = sum(1 for part in cookies.split(";") if "=" in part)
    result["has_cookie"] = bool(cookies.strip())
    return result


def _auth_signal(body):
    """401 正文只补充认证原因，不参与断言。"""
    text = str(body or "").lower()
    if re.search(r"forbidden|insufficient[ _-]+permission|lacks?[ _-]+scope|"
                 r"insufficient[ _-]+scope|not[ _-]+allowed|"
                 r"(?:role.{0,40}(?:required|missing)|(?:missing|required).{0,40}role)", text):
        return "insufficient_scope"
    if re.search(r"(?:invalid|expired).{0,40}(?:token|signature)|"
                 r"(?:token|signature).{0,40}(?:invalid|expired)", text):
        return "token_invalid"
    if re.search(r"session[ _-]+required|not[ _-]+authenticated|"
                 r"login[ _-]+required|authorization[ _-]+missing|"
                 r"missing[ _-]+authorization", text):
        return "session_missing"
    return "unknown"


def _expects_authenticated_session(task):
    """判断任务是否要求使用已挂载的认证会话（与 _auth_attribution 口径一致）。"""
    t = task or {}
    anonymous_probe = bool(t.get("anonymous") or t.get("attack") == "unauth_access")
    expects_identity = bool(
        t.get("requires_auth") or t.get("identity_id")
        or t.get("attack") in (
            "idor", "state_change", "func_authz", "mass_assignment", "stale_session", "csrf",
        )
        or t.get("pin_session")
    )
    return bool(expects_identity and not anonymous_probe)


def _auth_attribution(task, identity, presented, status, signal):
    """认证归因与断言结果分开；两个新类别都不是预检阻塞项。"""
    contradiction = identity != "anonymous" and not (
        presented["has_authorization"] or presented["has_cookie"])
    anonymous_probe = bool(task.get("anonymous") or task.get("attack") == "unauth_access")
    stateless_degraded = bool((getattr(_TASK_LOCAL, "auth", None) or {}).get("stateless_degraded"))
    # session_not_attached 表示会话未附着；auth_enforced 表示目标拒绝了探测。
    if contradiction or (not stateless_degraded and _expects_authenticated_session(task) and identity == "anonymous"):
        return "session_not_attached", contradiction
    if status == 401:
        if (anonymous_probe and identity == "anonymous"
                or identity != "anonymous" and signal == "insufficient_scope"):
            return "auth_enforced", contradiction
        if identity != "anonymous":
            return "authentication_required", contradiction
    return None, contradiction


# 统一传输入口拿到 PreparedRequest，涵盖会话自动注入的头和 cookie。
_original_request_for = tools._request_for


@wraps(_original_request_for)
def _capture_auth_request(*args, **kwargs):
    try:
        response = _original_request_for(*args, **kwargs)
    except tools.requests.RequestException as exc:
        _TASK_LOCAL.last_auth_presented = _auth_presented(
            getattr(getattr(exc, "request", None), "headers", {}), tools.identity_snapshot()[1])
        raise
    identity = getattr(response, "identity_used", "anonymous")
    presented = _auth_presented(getattr(getattr(response, "request", None), "headers", {}), identity)
    _TASK_LOCAL.last_auth_presented = presented
    if not hasattr(_TASK_LOCAL, "auth_requests"):
        _TASK_LOCAL.auth_requests = {}
    method = str(args[0] if args else kwargs.get("method", "GET")).upper()
    url = args[1] if len(args) > 1 else kwargs.get("url", "")
    key = (method, tools.normalize_url(url), response.status_code, hash(response.text))
    _TASK_LOCAL.auth_requests[key] = (identity, dict(presented))
    _TASK_LOCAL.auth_requests[key[:3]] = (identity, dict(presented))
    return response


tools._request_for = _capture_auth_request
_original_http_handler = tools.HANDLERS["http_request"]


@wraps(_original_http_handler)
def _capture_auth_http(args):
    _TASK_LOCAL.last_auth_presented = _auth_presented()
    try:
        decl_method = str(getattr(_TASK_LOCAL, "task_method", "") or "").strip().upper()
        req_method = str((args or {}).get("method") or "GET").strip().upper() if isinstance(args, dict) else "GET"
        if decl_method in ("GET", "HEAD", "OPTIONS", "VIEW") and req_method not in ("GET", "HEAD", "OPTIONS"):
            return {
                "error": "method_not_allowed_for_readonly_task",
                "declared_method": decl_method,
                "attempted_method": req_method,
            }
        if decl_method in contracts.WRITE_METHODS and req_method in contracts.WRITE_METHODS and req_method != decl_method:
            return {
                "error": "method_not_allowed_for_write_task",
                "declared_method": decl_method,
                "attempted_method": req_method,
            }
        if req_method not in ("GET", "HEAD", "OPTIONS"):
            gate_error = getattr(_TASK_LOCAL, "task_write_gate_error", None)
            if not gate_error:
                task = getattr(_TASK_LOCAL, "write_gate_task", None)
                gate_error, _ = l2_primitives.state_change_write_gate_error(
                    task, allow_probe=getattr(_TASK_LOCAL, "allow_state_probe", None),
                )
            if gate_error:
                return {"error": str(gate_error), "attempted_method": req_method}
        return _original_http_handler(args)
    finally:
        if getattr(_TASK_LOCAL, "auth_attempts", None) is not None:
            _TASK_LOCAL.auth_attempts.append(dict(_TASK_LOCAL.last_auth_presented))


tools.HANDLERS["http_request"] = _capture_auth_http


@contextmanager
def _threaded_audit():
    """保留 audit 模块对象，只把其三个入口分派到线程自己的日志上下文。"""
    module = agent.audit
    originals = {name: getattr(module, name) for name in ("init", "log", "tail")}
    local = threading.local()

    def current():
        if not hasattr(local, "namespace"):
            namespace = dict(vars(module), LOG_PATH=None)
            for name, function in originals.items():
                namespace[name] = types.FunctionType(
                    function.__code__, namespace, name, function.__defaults__,
                    function.__closure__)
            local.namespace = namespace
        return local.namespace

    def dispatch(name):
        @wraps(originals[name])
        def call(*args, **kwargs):
            return current()[name](*args, **kwargs)
        return call

    for name in originals:
        setattr(module, name, dispatch(name))
    try:
        yield
    finally:
        for name, function in originals.items():
            setattr(module, name, function)


_CONTRAST_RE = re.compile(
    r"idor|cross[-_ ](?:account|user|tenant)|tenant[-_ ](?:isolation|boundary)|"
    r"role[-_ ]boundary|ownership|two[-_ ]identit|privilege[-_ ]escalation|"
    r"水平越权|跨(?:账号|用户|租户)|角色边界")
_ROLE_CONTRAST_RE = re.compile(
    r"role[-_ ]boundary|privilege[-_ ]escalation|角色边界|提权|垂直越权")
_TENANT_CONTRAST_RE = re.compile(
    r"idor|水平越权|tenant|team|org|organization|workspace|department|租户|团队")


def _safe_claims_dict(identity):
    """安全提取身份记录的 claims 字典，防止 claims 为 list/str/None 时抛 AttributeError。"""
    if not isinstance(identity, dict):
        return {}
    raw = identity.get("claims")
    return raw if isinstance(raw, dict) else {}


def _has_principal_conflicts(identity):
    """判断身份记录是否存在声明冲突（角色/租户冲突）。"""
    if not isinstance(identity, dict):
        return False
    try:
        return bool(auth.resolve_principal(identity).get("conflicts"))
    except Exception:                                             # noqa: BLE001
        return True


def _identity_rank(identity):
    if not isinstance(identity, dict):
        return (2, "")
    role = str(_safe_claims_dict(identity).get("role") or "").lower()
    iid = identity.get("identity_id")
    return ({"guest": 0, "viewer": 0, "reader": 0, "readonly": 0,
             "member": 1, "user": 1, "basic": 1, "standard": 1,
             "editor": 2, "manager": 3, "admin": 4, "administrator": 4,
             "owner": 5, "root": 6, "superadmin": 6}.get(role, 2),
            iid if isinstance(iid, str) else "")


def _identity_semantics(task):
    values = []
    for key in ("attack", "kind", "check", "title", "description", "requirements",
                "identity_requirement", "auth_requirement", "reason", "purpose"):
        value = task.get(key)
        if isinstance(value, dict):
            value = {k: v for k, v in value.items() if v}
        values.append(str(value or ""))
    return " ".join(values).lower()


def _maybe_identity_contrast(task, finding, identities):
    """只提供对比账号，不据此改变访问控制断言的结果。"""
    t = task if isinstance(task, dict) else {}
    # pin_session 或固定 identity_id 任务严禁切出锁定/固定主体（即便同时携带 identity_contrast 也拒绝切换）
    if t.get("pin_session"):
        return None
    req_id = t.get("identity_id")
    if isinstance(req_id, str) and req_id.strip():
        return None
    explicit = t.get("identity_contrast")
    text = _identity_semantics(t) + " " + str((finding or {}).get("title") or "").lower()
    if not explicit and not t.get("requires_contrast") and not _CONTRAST_RE.search(text):
        return None
    valid_idents = [
        i for i in (identities or ())
        if isinstance(i, dict) and isinstance(i.get("identity_id"), str) and i.get("identity_id").strip()
    ]
    ordered_all = sorted({i["identity_id"]: i for i in valid_idents}.values(), key=_identity_rank)
    if explicit is not None:
        if (isinstance(explicit, (list, tuple)) and len(explicit) == 2
                and all(isinstance(x, str) and x.strip() for x in explicit)):
            by_id = {i["identity_id"]: i for i in ordered_all}
            id0, id1 = explicit[0].strip(), explicit[1].strip()
            if (id0 in by_id and id1 in by_id and id0 != id1
                    and not _has_principal_conflicts(by_id[id0])
                    and not _has_principal_conflicts(by_id[id1])):
                return (by_id[id0], by_id[id1])
        return None
    # 自动对照选择排除声明冲突的候选，防止把存在角色/租户冲突的身份选作主执行主体
    ordered = [i for i in ordered_all if not _has_principal_conflicts(i)]
    if len(ordered) < 2:
        return None
    first = ordered[0]
    prefer_role = bool(_ROLE_CONTRAST_RE.search(text)) and not re.search(
        r"tenant|team|org|organization|workspace|department|租户|团队", text)
    prefer_tenant = (not prefer_role) and (
        str(t.get("attack") or "").lower() == "idor"
        or bool(_TENANT_CONTRAST_RE.search(text))
    )
    # 固定身份、pin_session 或写方法任务绝不因 L0 发现来源切换主身份或提升执行权限
    req_id = t.get("identity_id")
    has_fixed_id = isinstance(req_id, str) and bool(req_id.strip())
    is_write_method = str(t.get("method") or "GET").strip().upper() in contracts.WRITE_METHODS
    prov = t.get("l0_provenance") if isinstance(t.get("l0_provenance"), dict) else {}
    obs_by = str(prov.get("observed_by") or "").strip()
    obs_team = str(prov.get("source_identity_team") or "").strip().lower()
    if (
        prefer_tenant
        and (obs_by or obs_team)
        and not has_fixed_id
        and not t.get("pin_session")
        and not is_write_method
    ):
        # 仅在已核验且权限不高于默认最低权限候选的身份中优先把异租户/非属主主体置于首位，
        # 严禁因 L0 观察者而意外提权至 admin 等高权限账号。
        base_rank = _identity_rank(ordered[0])[0]

        def _team_of(ident):
            return str(evidence_assert.viewer_team(_safe_claims_dict(ident)) or "").strip().lower()

        eligible = [
            i for i in ordered
            if auth._is_verified_record(i.get("verified"))
            and _identity_rank(i)[0] <= base_rank
        ]
        cross_team = [
            i for i in eligible
            if i.get("identity_id") != obs_by and obs_team and _team_of(i) and _team_of(i) != obs_team
        ]
        other_user = [i for i in eligible if i.get("identity_id") != obs_by]
        owner_ref = [i for i in ordered if i.get("identity_id") == obs_by]
        if cross_team:
            first = cross_team[0]
            second = owner_ref[0] if owner_ref else next((i for i in ordered if i["identity_id"] != first["identity_id"]), None)
            if second is not None:
                return first, second
        elif other_user and owner_ref:
            return other_user[0], owner_ref[0]
    second = None
    if prefer_tenant:
        # 多租户 IDOR/水平越权优先选跨租户对照；无跨租户或为角色提权任务时回退跨角色对照。
        first_team = evidence_assert.viewer_team(_safe_claims_dict(first))
        if first_team:
            for cand in ordered[1:]:
                cand_team = evidence_assert.viewer_team(_safe_claims_dict(cand))
                if cand_team and cand_team != first_team:
                    second = cand
                    break
    if second is None:
        second = next((i for i in ordered[1:]
                       if _safe_claims_dict(i).get("role") !=
                       _safe_claims_dict(first).get("role")), ordered[1])
    return first, second


def _explicit_auth_requirement(task):
    """判断任务是否显式声明了认证/会话固定/跨身份对照/指定身份要求。"""
    t = task if isinstance(task, dict) else {}
    requirement = (t.get("identity_requirement") or t.get("auth_requirement")
                   or t.get("requirements") or "")
    if isinstance(requirement, dict):
        requirement = {k: v for k, v in requirement.items() if v}
    return bool(
        t.get("requires_auth")
        or t.get("pin_session")
        or t.get("requires_contrast")
        or t.get("identity_contrast")
        or t.get("identity_id")
        or re.search(r"(?<![a-z])authenticated(?![a-z])|requires_auth|已认证|登录后",
                     str(requirement).lower())
    )


def _is_anonymous_task(task):
    """结构化匿名判定单一真相源（供 _begin_task_auth 与 _prepare_task 共用）。"""
    t = task if isinstance(task, dict) else {}
    text = _identity_semantics(t)
    requirement = (t.get("identity_requirement") or t.get("auth_requirement")
                   or t.get("requirements") or "")
    if isinstance(requirement, dict):
        requirement = {k: v for k, v in requirement.items() if v}
    authenticated = bool(t.get("requires_auth") or
                         re.search(r"(?<![a-z])authenticated(?![a-z])|requires_auth|已认证|登录后",
                                   str(requirement).lower()))
    explicit_auth = _explicit_auth_requirement(t)
    expects_auth = _expects_authenticated_session(t)
    anonymous = bool(
        t.get("anonymous")
        or t.get("attack") == "unauth_access"
        or (
            not authenticated
            and not expects_auth
            and not explicit_auth
            and re.search(r"anonymous|unauthenticated|匿名", text)
        )
    )
    if t.get("pin_session") or (explicit_auth and t.get("anonymous") is not True):
        anonymous = False
    return anonymous


def _make_origin_tombstones(auth_ctx, origin, exclude_ids=()):
    """为同源全部未选中身份生成 fail-closed 未核验墓碑，彻底阻断全局旧快照回退。"""
    if not isinstance(auth_ctx, dict) or not isinstance(auth_ctx.get("identities"), list):
        return []
    excl = {x for x in (exclude_ids or ()) if isinstance(x, str)}
    out = []
    for item in auth_ctx["identities"]:
        if not isinstance(item, dict):
            continue
        if auth._origin(item.get("origin") or auth_ctx.get("origin") or "") != origin:
            continue
        raw_id = item.get("identity_id")
        if isinstance(raw_id, str) and raw_id in excl:
            continue
        cp = copy.deepcopy(item)
        sess = cp.get("session")
        rec_sess = dict(sess, login_subject_verified=False) if isinstance(sess, dict) else {}
        out.append(dict(cp, session=rec_sess, verified=None, verification_failed=True))
    return out


def _stateless_task_session_enabled() -> bool:
    """无预置账号黑盒单任务同源会话保持开关：FX_STATELESS_TASK_SESSION=0 回退每跳匿名隔离。"""
    return os.environ.get("FX_STATELESS_TASK_SESSION", "1").strip() != "0"


def _begin_task_auth(task):
    """作业入口恢复 → 验证 → 至多一次重登 → 再验证；无认证靶场显式降级为匿名。"""
    if isinstance(task, dict):
        tools.set_task_attack(task.get("attack"))
    _TASK_LOCAL.auth = None
    _TASK_LOCAL.state_before = None
    _TASK_LOCAL.auth_requests = {}
    text = _identity_semantics(task)
    if re.search(r"revok|revocat|old[-_ ]session|撤销|吊销|旧会话", text):
        task["pin_session"] = True
    origin = auth._origin(tools.normalize_url(task.get("endpoint") or ""))
    # 前置检测身份配置冲突与非法 identity_id 类型（覆盖无 _AUTH_CONTEXT 或匿名分支），
    # 零 verify/login 副作用快速失败，并对同源全部账号写入未核验墓碑防回退全局旧快照。
    raw_req_early = task.get("identity_id") if isinstance(task, dict) else None
    req_early = raw_req_early.strip() if isinstance(raw_req_early, str) and raw_req_early.strip() else None
    invalid_req_early = (raw_req_early not in (None, "") and req_early is None)
    exp_contrast_early = task.get("identity_contrast") if isinstance(task, dict) else None
    pinned_early = bool(isinstance(task, dict) and task.get("pin_session"))
    has_contrast_early = (
        exp_contrast_early is not None or (isinstance(task, dict) and bool(task.get("requires_contrast")))
    )
    anon_fixed_conflict = (
        isinstance(task, dict)
        and task.get("anonymous") is True
        and (pinned_early or (req_early is not None and req_early.lower() != "anonymous"))
    )
    if invalid_req_early or anon_fixed_conflict or ((pinned_early or req_early is not None) and has_contrast_early):
        early_errs = []
        if invalid_req_early:
            early_errs.append("invalid identity_id type")
        if anon_fixed_conflict:
            early_errs.append("anonymous task conflicts with fixed identity or pin_session")
        if (pinned_early or req_early is not None) and has_contrast_early:
            early_errs.append(
                "pin_session cannot be combined with identity_contrast"
                if pinned_early else "fixed identity_id conflicts with identity_contrast"
            )
        _TASK_LOCAL.auth = {
            "version": 1, "origin": origin, "identity_id": "anonymous",
            "sessions": {"anonymous": {"origin": origin, "headers": {}, "cookies": [], "anonymous": True}},
            "identities": _make_origin_tombstones(_AUTH_CONTEXT, origin),
            "anonymous": True, "pin_session": pinned_early,
            "auth_conflict": True, "errors": early_errs,
            "forbid_anonymous": False, "stateless_degraded": False,
        }
        tools.set_identity("anonymous", sessions=_TASK_LOCAL.auth["sessions"])
        return _TASK_LOCAL.auth
    auth_cap = auth.auth_capability_summary(_AUTH_CONTEXT, origin)
    errors = []
    explicit_auth = _explicit_auth_requirement(task)
    anonymous = _is_anonymous_task(task)
    if _AUTH_CONTEXT is None and not _AUTH_LOAD_ERROR:
        if explicit_auth and not anonymous:
            err_msg = (
                "cross-account comparison requires two distinct identities"
                if (task.get("identity_contrast") or task.get("requires_contrast"))
                else "no auth context available for authenticated task"
            )
            _TASK_LOCAL.auth = {
                "version": 1, "origin": origin, "identity_id": "anonymous",
                "sessions": {"anonymous": {"origin": origin, "headers": {}, "cookies": [], "anonymous": True}},
                "identities": [], "anonymous": True, "pin_session": bool(task.get("pin_session")),
                "errors": [err_msg], "forbid_anonymous": False, "stateless_degraded": False,
            }
        else:
            use_task_sess = bool(
                not anonymous
                and not task.get("pin_session")
                and _stateless_task_session_enabled()
            )
            _TASK_LOCAL.auth = {
                "version": 1, "origin": origin, "identity_id": "anonymous",
                "sessions": {"anonymous": {
                    "origin": origin, "headers": {}, "cookies": [],
                    "anonymous": True,
                    **({"stateless_task_session": True} if use_task_sess else {}),
                }},
                "identities": [], "anonymous": True, "pin_session": bool(task.get("pin_session")),
                "errors": [], "forbid_anonymous": False, "stateless_degraded": True,
                **({"stateless_task_session": True} if use_task_sess else {}),
            }
        tools.set_identity("anonymous", sessions=_TASK_LOCAL.auth["sessions"])
        return _TASK_LOCAL.auth
    ctx_origin = auth._origin(_AUTH_CONTEXT.get("origin") or "") if isinstance(_AUTH_CONTEXT, dict) else ""
    origin_mismatch = bool(ctx_origin and ctx_origin != origin)
    _raw_same_origin_ids = (
        [i for i in _AUTH_CONTEXT["identities"]
         if isinstance(i, dict) and auth._origin(i.get("origin") or _AUTH_CONTEXT.get("origin") or "") == origin]
        if isinstance(_AUTH_CONTEXT, dict) and isinstance(_AUTH_CONTEXT.get("identities"), list)
        else []
    )
    has_invalid_origin_identities = any(
        not (isinstance(i.get("identity_id"), str) and i["identity_id"].strip())
        for i in _raw_same_origin_ids
    )
    has_origin_identities = bool(auth_cap.get("configured_identities")) or has_invalid_origin_identities
    stateless_degraded = False
    use_task_sess = False
    if (auth_cap["mode"] == "stateless_or_none" and not has_origin_identities
            and not origin_mismatch and not _AUTH_LOAD_ERROR
            and not explicit_auth):
        use_task_sess = bool(
            not anonymous
            and not task.get("pin_session")
            and _stateless_task_session_enabled()
        )
        anonymous = True
        stateless_degraded = True
    prepared = {"version": 1, "origin": origin, "identity_id": "anonymous",
                "sessions": (
                    {"anonymous": {"origin": origin, "headers": {}, "cookies": [],
                                   "anonymous": True, "stateless_task_session": True}}
                    if use_task_sess else {}
                ),
                "identities": [],
                "anonymous": anonymous, "pin_session": bool(task.get("pin_session")),
                "errors": errors, "stateless_degraded": stateless_degraded,
                **({"stateless_task_session": True} if use_task_sess else {})}
    _TASK_LOCAL.auth = prepared
    if _AUTH_LOAD_ERROR:
        errors.append(_AUTH_LOAD_ERROR)
        prepared["identities"] = _make_origin_tombstones(_AUTH_CONTEXT, origin)
    elif ctx_origin != origin:
        errors.append("auth context origin mismatch")
        prepared["identities"] = _make_origin_tombstones(_AUTH_CONTEXT, origin)
    elif anonymous:
        if has_invalid_origin_identities:
            errors.append("invalid identity record in auth context")
    else:
        raw_origin_ids = [
            copy.deepcopy(i) for i in _AUTH_CONTEXT["identities"]
            if isinstance(i, dict) and auth._origin(i.get("origin") or "") == origin
        ]
        all_candidates = [
            i for i in raw_origin_ids
            if isinstance(i.get("identity_id"), str) and i["identity_id"].strip()
        ]
        if has_invalid_origin_identities or len(all_candidates) < len(raw_origin_ids):
            errors.append("invalid identity record in auth context")
        candidates = [
            i for i in all_candidates
            if not auth.is_dead_auto_discovered_identity(i)
        ]
        verified = [i for i in candidates if auth._is_verified_record(i.get("verified"))]
        usable = verified if len(verified) >= 2 else candidates
        raw_requested = task.get("identity_id")
        requested = raw_requested.strip() if isinstance(raw_requested, str) and raw_requested.strip() else None
        invalid_requested = (raw_requested not in (None, "") and requested is None)
        if invalid_requested:
            errors.append("invalid identity_id type")
        explicit_contrast = task.get("identity_contrast")
        pinned = bool(task.get("pin_session"))
        fixed_single = pinned or (requested is not None) or invalid_requested
        auth_conflict = bool(invalid_requested)
        if pinned and (explicit_contrast is not None or task.get("requires_contrast")):
            pair = None
            auth_conflict = True
            errors.append("pin_session cannot be combined with identity_contrast")
        elif requested is not None and (explicit_contrast is not None or task.get("requires_contrast")):
            pair = None
            auth_conflict = True
            errors.append("fixed identity_id conflicts with identity_contrast")
        elif fixed_single:
            pair = None
        else:
            pair = _maybe_identity_contrast(task, None, usable)
            if explicit_contrast is not None and not pair:
                errors.append("cross-account comparison requires two distinct identities")
            elif (task.get("requires_contrast") or _CONTRAST_RE.search(text)) and not pair:
                errors.append("cross-account comparison requires two distinct identities")

        if auth_conflict:
            prepared["auth_conflict"] = True
            selected = []
            pair = None
        elif requested is not None:
            req_matches = [i for i in all_candidates if i.get("identity_id") == requested]
            if not req_matches:
                errors.append("requested identity not found in origin auth context: %s" % requested)
                selected = []
                pair = None
            elif _has_principal_conflicts(req_matches[0]):
                errors.append("requested identity has conflicting claims: %s" % requested)
                selected = []
                pair = None
            else:
                selected = req_matches[:1]
                pair = None
        else:
            clean_pool = [i for i in (verified or candidates) if not _has_principal_conflicts(i)]
            pref_id = str(task.get("preferred_identity_id") or "").strip()
            atk_low = str(task.get("attack") or "").strip().lower()
            pref_matches = (
                [i for i in candidates if i.get("identity_id") == pref_id and not _has_principal_conflicts(i)]
                if (pref_id and not pair and atk_low not in auth._AUTHZ_LOW_PRIV_ATTACKS)
                else []
            )
            if pref_matches:
                selected = pref_matches[:1]
            else:
                selected = list(pair) if pair else sorted(clean_pool, key=_identity_rank)[:1]
            if not selected and (verified or candidates):
                errors.append("all candidate identities have conflicting claims")
        if not selected and not auth_conflict:
            errors.append("no identity available for controlled verification")
        def _has_direct_session_material(sess_obj):
            if not isinstance(sess_obj, dict):
                return False
            hdrs_m, cookies_m = auth.materialise(sess_obj)
            return bool(hdrs_m or cookies_m)

        def _is_unverifiable_hot_inject(ident_obj, sess_obj):
            if not isinstance(ident_obj, dict):
                return False
            if ident_obj.get("source") not in ("human-hot-inject", "derived-artifact"):
                return False
            has_vurls = bool(
                ident_obj.get("verification_urls")
                or ident_obj.get("verification_url")
                or ident_obj.get("verify_url")
            )
            has_login_url = bool((ident_obj.get("login") or {}).get("url"))
            return (not has_vurls) and (not has_login_url) and _has_direct_session_material(sess_obj)

        for identity in selected:
            session = identity.get("session") or {}
            has_login = bool((identity.get("login") or {}).get("url"))
            req_subject = not has_login
            hot_direct = _is_unverifiable_hot_inject(identity, session)
            if hot_direct:
                proof = {"ok": False, "signal": "human hot-injected session mounted without verification_urls"}
            else:
                try:
                    proof = auth.verify(origin, session, identity, require_subject=req_subject)
                    if not proof["ok"] and not task.get("pin_session"):
                        if not has_login:
                            errors.append("%s: pre-authenticated session failed verification (no login recipe)"
                                          % identity["identity_id"])
                        else:
                            fresh = auth.login(origin, identity)
                            if fresh is None:
                                errors.append("%s: %s" % (identity["identity_id"],
                                              identity.get("login_failure_reason", "recorded login failed")))
                            else:
                                session = fresh
                                proof = auth.verify(origin, session, identity, require_subject=False)
                                if not proof["ok"]:
                                    proof = auth.login_proof(session, identity) or proof
                except Exception as exc:
                    proof = {"ok": False, "signal": "auth recovery failed (%s): %s" %
                             (type(exc).__name__, auth.redact(str(exc)))}
                if not proof["ok"]:
                    errors.append("%s: %s (HTTP %s)" % (
                        identity["identity_id"], proof["signal"], proof.get("status")))
            headers, cookies = auth.materialise(session)
            prepared["sessions"][identity["identity_id"]] = {
                "origin": origin, "headers": headers, "cookies": cookies,
                "identity_id": identity["identity_id"],
                "pin_session": bool(task.get("pin_session")),
                "login": identity.get("login") or {},
                "password": identity.get("password"),
                "password_ref": identity.get("password_ref"),
                "verified": bool(proof["ok"]),
                "rundir": getattr(_TASK_LOCAL, "rundir", None)}
            # 本次任务核验失败时清除历史登录主体回显标记，防止陈旧 login_subject_verified 覆写本次核验结论。
            recorded_session = (
                session if (proof["ok"] or hot_direct)
                else (dict(session, login_subject_verified=False) if isinstance(session, dict) else {})
            )
            prepared["identities"].append(dict(
                identity,
                session=recorded_session,
                verified=proof if proof["ok"] else None,
                verification_failed=(False if hot_direct else (not bool(proof["ok"]))),
                **({"human_provided_session": True} if hot_direct else {}),
            ))
        _selected_ids = {y["identity_id"] for y in selected if isinstance(y.get("identity_id"), str)}
        if fixed_single or auth_conflict:
            # 固定单身份 / pin_session / 认证冲突任务（含未命中/非法类型/冲突固定身份）：
            # 对同源全部未选中账号（含省略 verified 但带旧 login_subject_verified 的账号）统一写入未核验墓碑，
            # 且零调用 auth.verify / auth.login，彻底阻断全局旧快照回退。
            _extra = [x for x in candidates if not (isinstance(x.get("identity_id"), str) and x["identity_id"] in _selected_ids)]
        else:
            _extra = [
                x for x in candidates
                if isinstance(x.get("identity_id"), str) and x["identity_id"] not in _selected_ids
                and not _has_principal_conflicts(x)
                and (auth._is_verified_record(x.get("verified"))
                     or x.get("source") in ("human-hot-inject", "derived-artifact"))
            ]

        def _append_failed_extra(who_rec, sess_rec):
            rec_sess = (
                dict(sess_rec, login_subject_verified=False)
                if isinstance(sess_rec, dict) else {}
            )
            prepared["identities"].append(dict(
                who_rec,
                session=rec_sess,
                verified=None,
                verification_failed=True,
            ))

        for _who in _extra:
            _sess = _who.get("session") or {}
            if fixed_single or auth_conflict:
                _append_failed_extra(_who, _sess)
                continue
            if _is_unverifiable_hot_inject(_who, _sess):
                _h, _c = auth.materialise(_sess)
                prepared["sessions"][_who["identity_id"]] = {
                    "origin": origin, "headers": _h, "cookies": _c,
                    "identity_id": _who["identity_id"],
                    "pin_session": prepared["pin_session"], "login": _who.get("login") or {},
                    "password": _who.get("password"), "password_ref": _who.get("password_ref"),
                    "verified": None, "rundir": getattr(_TASK_LOCAL, "rundir", None)}
                prepared["identities"].append(dict(
                    _who, session=_sess, verified=None,
                    verification_failed=False, human_provided_session=True,
                ))
                continue
            _has_login = bool((_who.get("login") or {}).get("url"))
            _req_subject = not _has_login
            try:
                _proof = auth.verify(origin, _sess, _who, require_subject=_req_subject)
                if not _proof.get("ok"):
                    if prepared["pin_session"] or not _has_login:
                        _append_failed_extra(_who, _sess)
                        continue
                    _fresh = auth.login(origin, _who)
                    if _fresh is None:
                        _append_failed_extra(_who, _sess)
                        continue
                    _sess = _fresh
                    _proof = auth.verify(origin, _sess, _who, require_subject=False)
                    if not _proof.get("ok"):
                        _proof = auth.login_proof(_sess, _who) or _proof
                    if not _proof.get("ok"):
                        _append_failed_extra(_who, _sess)
                        continue
            except Exception:                                     # noqa: BLE001
                _append_failed_extra(_who, _sess)
                continue
            _h, _c = auth.materialise(_sess)
            prepared["sessions"][_who["identity_id"]] = {
                "origin": origin, "headers": _h, "cookies": _c,
                "identity_id": _who["identity_id"],
                "pin_session": prepared["pin_session"], "login": _who.get("login") or {},
                "password": _who.get("password"), "password_ref": _who.get("password_ref"),
                "verified": bool(_proof.get("ok")),
                "rundir": getattr(_TASK_LOCAL, "rundir", None)}
            prepared["identities"].append(dict(_who, session=_sess,
                                               verified=_proof))
        if selected:
            prepared["identity_id"] = selected[0]["identity_id"]
        if pair and not fixed_single and len(selected) >= 2:
            prepared["contrast"] = [i["identity_id"] for i in selected]
    if anonymous or not prepared["sessions"]:
        prepared["anonymous"] = True
        prepared["sessions"]["anonymous"] = {"origin": origin, "headers": {},
                                                "cookies": [], "anonymous": True}
    prepared["forbid_anonymous"] = bool(
        not stateless_degraded
        and _expects_authenticated_session(task)
        and not prepared["anonymous"]
        and prepared["identity_id"] != "anonymous"
    )
    tools.set_identity(prepared["identity_id"], sessions=prepared["sessions"])
    if str(task.get("attack") or "").strip().lower() == "state_change" and not anonymous and not prepared.get("auth_conflict") and prepared["identity_id"] != "anonymous":
        _ep_raw = task.get("endpoint") or ""
        _cand_urls, _ = l2_primitives.allowed_readback_urls(task, _ep_raw)
        if not _cand_urls:
            _rb_primary = l2_primitives._infer_readback_url(task, _ep_raw)
            if _rb_primary:
                _cand_urls = [tools.normalize_url(_rb_primary)]
        if _cand_urls:
            _orig_id = prepared["identity_id"]
            _raw_req_id = task.get("identity_id")
            _has_fixed_req = isinstance(_raw_req_id, str) and bool(_raw_req_id.strip())
            if prepared.get("pin_session") or _has_fixed_req:
                _id_order = [_orig_id] if _orig_id != "anonymous" else []
            else:
                _verified_ids = [
                    i.get("identity_id") for i in prepared.get("identities", [])
                    if i.get("identity_id") and i.get("identity_id") not in ("anonymous", _orig_id)
                    and i.get("verified")
                ]
                _other_ids = [
                    iid for iid in prepared.get("sessions", {})
                    if iid not in ("anonymous", _orig_id) and iid not in _verified_ids
                ]
                _id_order = ([_orig_id] if _orig_id != "anonymous" else []) + _verified_ids + _other_ids
            _captured = None
            try:
                for _cid in _id_order:
                    prepared["identity_id"] = _cid
                    tools.set_identity(_cid)
                    for _cu in _cand_urls:
                        try:
                            _b, _st, _ref, _ap, _ln = _read_state_audited(_current_rundir(), _cu)
                        except Exception:                         # noqa: BLE001
                            continue
                        if isinstance(_st, int) and 200 <= _st < 300 and isinstance(_b, str) and _b.strip():
                            _captured = {
                                "task_id": task.get("task_id"), "url": _cu, "body": _b,
                                "status": _st, "identity": _cid, "audit_ref": _ref,
                                "audit_path": _ap, "audit_line": _ln,
                            }
                            break
                    if _captured is not None:
                        break
                _TASK_LOCAL.state_before = _captured
            finally:
                prepared["identity_id"] = _orig_id
                tools.set_identity(_orig_id)
    return prepared


def _auth_failure_attempts(task):
    if not _TASK_LOCAL.auth or not _TASK_LOCAL.auth.get("errors"):
        return []
    attempt = _harness_attempt(task, None, task.get("endpoint"), None, None, "",
                               False, "auth_setup_failed", source="auth_setup")
    attempt.update(primary_failure="auth_setup_failed", assert_state="not_evaluated",
                   counts_as_target_check=False, endpoint_is_target=False,
                   auth_setup_failed={"reason": auth.redact("; ".join(_TASK_LOCAL.auth["errors"]))})
    return [attempt]


def _request(method, url, *, credential_override=False, **kwargs):
    # 所有直接探测也使用同一个账号和 cookie jar；若调用方显式指定了已装配的会话身份（如多身份重放），
    # 尊重该身份而非强行覆写为主任务身份，避免把高权限响应错误归因给低权限主体。
    global _AUTH_CONTEXT
    if _TASK_LOCAL.auth:
        sessions = _TASK_LOCAL.auth.get("sessions") if isinstance(_TASK_LOCAL.auth.get("sessions"), dict) else {}
        explicit_id = kwargs.get("identity")
        if isinstance(explicit_id, str) and explicit_id and explicit_id in sessions:
            kwargs["identity"] = explicit_id
            kwargs["anonymous"] = bool(kwargs.get("anonymous"))
        else:
            kwargs["identity"] = _TASK_LOCAL.auth["identity_id"]
            kwargs["anonymous"] = bool(kwargs.get("anonymous") or _TASK_LOCAL.auth.get("anonymous"))
        # 旧的可用值表可能有另一账号的令牌；产品存在时由选定账号提供认证。
        if not credential_override:
            headers = kwargs.get("headers") or {}
            kwargs["headers"] = {k: v for k, v in headers.items()
                                 if k.lower() not in ("authorization", "cookie")}
    else:
        kwargs["isolated"] = True
    kwargs.setdefault("allow_redirects", True)
    response = tools._request_for(method, url, **kwargs)
    if getattr(response, "auto_refresh_applied", False):
        refreshed_id = getattr(response, "refreshed_identity", None)
        if isinstance(refreshed_id, str) and refreshed_id and _TASK_LOCAL.auth:
            sessions = _TASK_LOCAL.auth.get("sessions")
            mat = tools._identity_state().material.get(refreshed_id)
            if isinstance(sessions, dict) and isinstance(mat, dict):
                sessions[refreshed_id] = copy.deepcopy(mat)
        rd = _current_rundir()
        if rd:
            try:
                _AUTH_CONTEXT = auth.load(rd)
            except Exception:                                 # noqa: BLE001
                pass
    return response




def _sync_identity_materials_from_tools(task_auth=None):
    """把工具层单飞续期或反 CSRF 缓存后的内存会话材料同步回 task_auth.sessions。"""
    ta = task_auth if isinstance(task_auth, dict) else (getattr(_TASK_LOCAL, "auth", None) if isinstance(getattr(_TASK_LOCAL, "auth", None), dict) else None)
    if not isinstance(ta, dict):
        return 0
    sessions = ta.get("sessions")
    if not isinstance(sessions, dict):
        return 0
    try:
        material_map = tools._identity_state().material
    except Exception:                                             # noqa: BLE001
        return 0
    updated = 0
    for iid, old_sess in list(sessions.items()):
        mat = material_map.get(iid)
        if not isinstance(mat, dict):
            continue
        changed = False
        if isinstance(mat.get("csrf_token"), dict) and mat.get("csrf_token") != (old_sess or {}).get("csrf_token"):
            changed = True
        try:
            if auth._auth_material_fingerprint(mat) != auth._auth_material_fingerprint(old_sess or {}):
                changed = True
        except Exception:                                         # noqa: BLE001
            pass
        if changed:
            sessions[iid] = copy.deepcopy(mat)
            updated += 1
    return updated


def _preflight_summary(detail):
    ref = detail.get("audit_ref")
    suffix = " [truncated]" if detail.get("response_truncated") else ""
    if ref:
        if len(ref + suffix) > 200:
            ref = "log:logs/preflight.jsonl#L%d" % detail["audit_line"]
        return ref + suffix
    if detail.get("status") is not None:
        return "有响应但缺审计引用" + suffix
    return "已尝试请求，未收到响应" if detail.get("request_attempted") else "未发请求"


def _preflight(task, endpoints, cache, audit_path):
    """基线只走已有 HTTP 入口；缓存由本次 run 独占，准备任务时串行访问。"""
    url = tools.normalize_url(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    unsafe = method in ("POST", "PATCH", "PUT", "DELETE")
    same_path = [ep for ep in endpoints
                 if urlsplit(tools.normalize_url(ep.get("url") or ep.get("endpoint") or ""))[:3]
                 == urlsplit(url)[:3]]
    context = _TASK_LOCAL.auth or {}
    identity = "anonymous" if context.get("anonymous") else context.get("identity_id", "anonymous")
    baseline = {"status": None, "body": "", "headers": {}}

    def blocked(reason, check, detail, *, bare_control=None):
        info = {"check": check, "url": url, "method": method,
                "identity_used": baseline.get("identity_used", identity),
                "status": baseline["status"], "detail": detail,
                "request_attempted": "request" in baseline,
                "response_truncated": baseline.get("response_truncated", False)}
        if baseline.get("audit_line") is not None:
            info["audit_line"] = baseline["audit_line"]
            info["audit_ref"] = baseline.get("audit_ref") or (
                "log:%s#L%d" % (audit_path, baseline["audit_line"]))
        if bare_control is not None:
            info["bare_path_control"] = bare_control
        return reason, info

    def _check_auth_and_kind(base_status=None, *, bare_control=None):
        text = _identity_semantics(task)
        origin_u = auth._origin(url)
        auth_cap = auth.auth_capability_summary(_AUTH_CONTEXT, origin_u)
        explicit_auth = _explicit_auth_requirement(task)
        anonymous = _is_anonymous_task(task)
        auth_test = (
            (task.get("attack") in ("auth_bypass", "unauth_access") or anonymous)
            and not explicit_auth
        )
        atk_norm = str(task.get("attack") or "").strip().lower()
        anon_403_auth_block = (
            anon_authz_403_block_enabled()
            and atk_norm in _STRICT_ACTOR_REQUIRED_ATTACKS
            and identity == "anonymous"
            and not auth_cap.get("configured_identities")
            and base_status == 403
            and not _rate_breaker.classify_defense_signal(
                403, baseline.get("headers") or {}, baseline.get("body") or ""
            ).get("blocked")
        )
        stateless_ok = (
            (auth_cap["mode"] == "stateless_or_none" or context.get("stateless_degraded"))
            and not auth_cap.get("configured_identities")
            and base_status != 401
            and not anon_403_auth_block
            and not explicit_auth
            and not context.get("errors")
            and not _AUTH_LOAD_ERROR
        )
        expected = bool(
            explicit_auth
            or (context and not anonymous and not context.get("anonymous"))
            or (not stateless_ok and re.search(r"(?<![a-z])authenticated(?![a-z])|requires_auth|已认证|登录后", text))
            or context.get("errors")
            or _AUTH_LOAD_ERROR
        )
        verified = any(i.get("identity_id") == identity
                       and (i.get("verified") or i.get("human_provided_session"))
                       and auth._origin(i.get("origin") or "") == origin_u
                       for i in context.get("identities", []))
        if not auth_test and anon_403_auth_block:
            return blocked("auth_unavailable", 2, "Anonymous 403 on AuthZ task with zero configured identities",
                           bare_control=bare_control)
        if not auth_test and not stateless_ok and (base_status == 401 or expected and not verified):
            return blocked("auth_unavailable", 2, "Authentication unavailable for this origin and identity",
                           bare_control=bare_control)
        kind = ATTACK_TO_KIND.get(task.get("attack"))
        if not evidence_assert.has_assertion_slot(kind):
            return blocked("no_assertion_for_kind", 3, "No assertion for attack kind",
                           bare_control=bare_control)
        return None

    # 该任务的基线来自权威状态回读。预检只检查身份与不变量声明。
    if unsafe and str(task.get("attack")) == "state_change":
        if not (task.get("identity_id") or task.get("identity_requirement")
                or task.get("requires_auth") or task.get("pin_session")
                or task.get("requires_contrast") or task.get("identity_contrast")
                or context.get("stateless_degraded")):
            return blocked("state_change_missing_identity", 2,
                           "state_change 任务未声明执行身份")
        _inv = task.get("invariant") or task.get("invariant_spec")
        if not isinstance(_inv, dict) or not _inv.get("kind"):
            return blocked("state_change_missing_invariant", 4,
                           "state_change 任务未声明 invariant")
        return _check_auth_and_kind(None)
    if (method == "POST" and task.get("attack") == "xss"
            and os.environ.get("FX_BROWSER_PROBE", "1") != "0"):
        return _check_auth_and_kind(None)
    # idor 写方法不要求前置 GET 基线，写响应本身即可作为证据。
    if unsafe and str(task.get("attack")) == "idor":
        return _check_auth_and_kind(None)
    if unsafe and task.get("pin_session") and str(task.get("attack")) == "auth_bypass":
        return _check_auth_and_kind(None)
    if unsafe:
        _rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        _has_same_method_ep = any(
            ep is not task and "task_id" not in ep
            and str(ep.get("method") or "GET").upper() == method
            for ep in same_path
        )
        _has_write_contract = (
            str(_rc.get("method") or "").upper() == method and bool(_rc.get("body_params"))
        )
        _has_write_backing = _has_same_method_ep or _has_write_contract
        if _has_write_backing:
            return _check_auth_and_kind(None)
        if not any(str(ep.get("method") or "GET").upper() == "GET" for ep in same_path):
            return blocked("baseline_unavailable_for_write_method", 1,
                           "No existing GET for this write endpoint; checks 1 and 4 skipped")
        method = "GET"

    def fetch_url(target_url, tried, *, cache_tag=None, extra_audit=None, omit_audit_body=False):
        key = (cache_tag, target_url, tried, identity) if cache_tag else (target_url, tried, identity)
        if key not in cache:
            result = {"ok": False, "status": None, "body": "", "headers": {},
                      "identity_used": identity, "request": {"url": target_url, "method": tried}}
            try:
                response = _request(tried, target_url, timeout=10, allow_redirects=False)
                result.update(ok=True, status=response.status_code, body=response.text,
                              headers={str(k).lower(): v for k, v in response.headers.items()},
                              identity_used=getattr(response, "identity_used", identity))
            except Exception as exc:
                result["error"] = auth.redact(str(exc))
            body_text = str(result.get("body") or "")
            non_empty_body = bool(body_text.strip())
            result["non_empty_body"] = non_empty_body
            audit_extra = dict(extra_audit or {})
            audit_rec = result
            if omit_audit_body:
                audit_extra.setdefault("non_empty_body", non_empty_body)
                audit_extra.setdefault("body_length", len(body_text))
                audit_rec = dict(result, body="")
                result["body"] = ""
            line_no = checks._audit(audit_rec, audit_path, return_line=True, extra=audit_extra or None)
            if line_no is not None:
                result["audit_line"] = line_no
                result["audit_ref"] = "log:%s#L%d" % (audit_path, line_no)
            result["response_truncated"] = (
                False if omit_audit_body else len(body_text) > checks.AUDIT_HEAD_LIMIT
            )
            cache[key] = result
        return cache[key]

    _omit_pf_body = str(task.get("attack") or "").strip().lower() in (
        "sensitive_file", "credential_in_asset", "token_storage",
    )
    _pf_cache_tag = "omit_body" if _omit_pf_body else None
    baseline = fetch_url(url, method, cache_tag=_pf_cache_tag, omit_audit_body=_omit_pf_body)
    tried = [method]
    bare_control_info = None
    if baseline["status"] in (404, 405):
        notes = " ".join(str(ep.get("note") or "") for ep in [task] + same_path)
        for hinted in re.findall(r"\b(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\b", notes.upper()):
            # 预检只做安全只读试探；严禁跟随未声明的写方法提示发出写请求。
            if hinted in tried or hinted not in ("GET", "HEAD", "OPTIONS"):
                continue
            method = hinted
            tried.append(method)
            baseline = fetch_url(url, method, cache_tag=_pf_cache_tag, omit_audit_body=_omit_pf_body)
            if baseline["status"] not in (404, 405):
                break
        if baseline["status"] in (404, 405):
            # 受控 query-404 例外：仅 GET + 含 query + path_traversal/lfi + 原请求 404 时做独立裸路径对照，
            # 绝不覆盖原 baseline（404），仅保留状态码与非空标志（绝不持久化裸路径正文）并在裸路径返回非空 2xx 时解除 Check 1。
            _sp = urlsplit(url)
            _allow_q404 = (
                not unsafe
                and method == "GET"
                and baseline["status"] == 404
                and bool(_sp.query)
                and str(task.get("attack") or "") in ("path_traversal", "lfi")
            )
            _q404_ok = False
            if _allow_q404:
                _bare_url = urllib.parse.urlunsplit((_sp.scheme, _sp.netloc, _sp.path or "/", "", ""))
                _bare_ctrl = fetch_url(
                    _bare_url,
                    "GET",
                    cache_tag=("bare_ctrl", url),
                    extra_audit={
                        "phase": "bare_path_control",
                        "for_url": url,
                        "parent_audit_ref": baseline.get("audit_ref"),
                    },
                    omit_audit_body=True,
                )
                bare_control_info = {
                    "url": _bare_url,
                    "status": _bare_ctrl.get("status"),
                    "non_empty_body": bool(_bare_ctrl.get("non_empty_body")),
                    "audit_line": _bare_ctrl.get("audit_line"),
                    "audit_ref": _bare_ctrl.get("audit_ref"),
                }
                _bst = _bare_ctrl.get("status")
                _q404_ok = (
                    isinstance(_bst, int)
                    and 200 <= _bst < 300
                    and bool(_bare_ctrl.get("non_empty_body"))
                )
            if not _q404_ok:
                reason = "route_not_found" if baseline["status"] == 404 else "method_not_allowed"
                return blocked(reason, 1, "Methods tried: " + ", ".join(tried),
                               bare_control=bare_control_info)
    _ak_block = _check_auth_and_kind(baseline["status"], bare_control=bare_control_info)
    if _ak_block is not None:
        return _ak_block
    kind = ATTACK_TO_KIND.get(task.get("attack"))
    reason = checks.baseline_field_blocker(
        kind, baseline, evidence_assert._OWNER_RE, write_readback=unsafe)
    if kind == "idor" and reason == "no_ownership_field":
        _pf_sp = urlsplit(url)
        _pf_path = _pf_sp.path or "/"
        _pf_q_keys = {k.lower() for k, _ in urllib.parse.parse_qsl(_pf_sp.query, keep_blank_values=True)}
        _pf_id_q = bool(_pf_q_keys & {
            "id", "uid", "user", "user_id", "userid", "account", "account_id",
            "order", "order_id", "item", "item_id", "doc", "doc_id", "record", "record_id",
        })
        _pf_id_pos = contracts.id_positions(_pf_path) and not contracts.STATIC_EXT_RE.search(_pf_path)
        if (baseline.get("status") == 403
                or evidence_assert._query_tenant_selector({"url": url}) is not None
                or _pf_id_q or _pf_id_pos):
            reason = None
    if reason:
        return blocked(reason, 4, "Baseline lacks the input required by " + str(kind),
                       bare_control=bare_control_info)
    return None


# 提示词收窄到当前端点与问题，避免模型因看不到其他任务历史而误判漏测。
GOAL_TMPL = (
    "只针对下面这一个端点、这一种问题类型做验证，不要碰其他地址：\n"
    "  端点：{endpoint}\n"
    "  HTTP 方法：{method}\n"
    "  问题类型：{label}（{attack}）\n"
    "\n"
    "这条任务本来就只负责这一种问题——不是你漏测了别的，是别的问题类型被拆成了"
    "别的任务，由它们各自负责，所以：\n"
    "  · 实际请求方法必须严格等于 {method}，禁止擅自改用其它 HTTP 方法；\n"
    "  · 不要因为看到别的参数、别的路径就去测它们；\n"
    "  · 按「先确认端点的正常行为 → 换一种编码或角度再试 → 一旦拿到能复现的证据"
    "就立刻停」的阶梯来做，最多尝试 3-4 种变体；\n"
    "  · 已经成立的结论不要重复验证；\n"
    "  · 如果试了几种变体都被拦截、都不起作用，直接说明「结论：不成立/受阻」并"
    "收尾，不要对同一种思路反复重试。"
    "{auth_note}"
    "{ladder}"
    "{known}"
    "{escalation}"
    "{avail}"
)

KNOWN_MAX = int(os.environ.get("FX_L2_KNOWN_MAX", "6"))


_IDENTITY_SUMMARY_CLAIMS = (
    "role", "team", "tenant", "org", "group", "department", "account"
)


def _auth_identity_summary(auth_ctx):
    """为已认证任务生成非敏感会话归属摘要，帮助模型区分自身归属与越权目标。"""
    if not isinstance(auth_ctx, dict) or auth_ctx.get("anonymous"):
        return ""
    if auth_ctx.get("forbid_anonymous") is not True:
        return ""
    iid = str(auth_ctx.get("identity_id") or "").strip()
    if not iid or iid == "anonymous":
        return ""
    pool = auth_ctx.get("identities")
    if not pool and isinstance(_AUTH_CONTEXT, dict):
        pool = _AUTH_CONTEXT.get("identities")
    rec = None
    for item in (pool or []):
        if isinstance(item, dict) and str(item.get("identity_id") or "").strip() == iid:
            rec = item
            break
    claims = rec.get("claims") if isinstance(rec, dict) else None
    parts = []
    if isinstance(claims, dict):
        for key in _IDENTITY_SUMMARY_CLAIMS:
            val = claims.get(key)
            if val is None or val == "":
                continue
            if isinstance(val, (str, int, bool)):
                sval = str(val).strip()
                if sval and len(sval) <= 40:
                    parts.append("%s=%s" % (key, auth.redact(sval)))
    safe_iid = auth.redact(iid)
    if parts:
        return (
            "当前会话身份为 %s（%s），属于该身份自身归属的数据为合法访问，"
            "仅跨出自身归属或越权访问他人/更高权限资源才构成漏洞。"
            % (safe_iid, ", ".join(parts))
        )
    return "当前会话身份为 %s。" % safe_iid


def _render_request_contract_block(task):
    """把严格绑定 (endpoint, method) 的请求合同安全渲染进目标提示词。"""
    method = str(task.get("method") or "GET").upper()
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    rc_method = str(rc.get("method") or method).upper()
    lines = [
        "",
        "【任务请求合同（严格按声明方法执行，禁止跨方法改写）】",
        "  · 实际请求方法必须等于 %s（不得将 GET 改发为 POST/PUT/PATCH/DELETE）。" % method,
    ]
    if rc_method == method:
        q_params = contracts.sanitize_param_names(rc.get("query_params") or ())
        p_params = contracts.sanitize_param_names(rc.get("path_params") or ())
        b_params = (
            contracts.sanitize_param_names(rc.get("body_params") or ())
            if method in ("POST", "PUT", "PATCH", "DELETE") else []
        )
        ct = str(rc.get("content_type") or "").strip().lower()
        if q_params:
            lines.append("  · 已观测查询参数：%s" % ", ".join(q_params))
        if p_params:
            lines.append("  · 路径参数：%s" % ", ".join(p_params))
        if b_params:
            lines.append("  · 已观测请求体字段：%s" % ", ".join(b_params))
        if ct and method in ("POST", "PUT", "PATCH", "DELETE"):
            lines.append("  · 请求 Content-Type：%s" % ct)
    _raw_inv = task.get("invariant") or task.get("invariant_spec")
    inv = _raw_inv if isinstance(_raw_inv, dict) else None
    if inv and inv.get("kind"):
        inv_path = str(inv.get("path") or "").replace("\r", "").replace("\n", "")[:48]
        lines.append("  · 校验不变量：%s%s" % (inv.get("kind"), f"（path={inv_path}）" if inv_path else ""))
    return "\n".join(lines) + "\n"




def _public_reset_account_hint(endpoint) -> str:
    """为密码重置任务提取同源非派生的公开测试账户名/邮箱标识（严禁包含任何口令、令牌或会话凭据）。"""
    if not isinstance(_AUTH_CONTEXT, dict):
        return ""
    ep_origin = contracts.url_origin(str(endpoint or ""))
    ctx_origin = contracts.url_origin(str(_AUTH_CONTEXT.get("origin") or ""))
    accts: list[str] = []
    for ident in (_AUTH_CONTEXT.get("identities") or ()):
        if not isinstance(ident, dict) or ident.get("derived"):
            continue
        sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
        id_origin = contracts.url_origin(str(ident.get("origin") or sess.get("origin") or ctx_origin or ""))
        if ep_origin and id_origin and id_origin != ep_origin:
            continue
        claims = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
        for raw_v in (
            ident.get("username"),
            ident.get("identity_id"),
            claims.get("username"),
            claims.get("email"),
        ):
            if not isinstance(raw_v, str):
                continue
            s = raw_v.strip()
            if not s or s.lower() == "anonymous" or len(s) > 48 or " " in s or s.startswith("eyJ"):
                continue
            safe_s = str(auth.redact(s) or "").strip()
            if safe_s and "<REDACTED" not in safe_s.upper() and safe_s not in accts:
                accts.append(safe_s)
    if not accts:
        return ""
    return (
        "\n  · 同源已知公开测试账户标识（仅供重置令牌签发响应核验，严禁调用确认改密接口修改口令）："
        + ", ".join(accts[:4])
    )


_BRIEF_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style)\b[^>]*>.*?</(?:script|style)>", re.I | re.S)
_BRIEF_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_BRIEF_HTML_TAG_RE = re.compile(r"<[^>]+>")
_BRIEF_SENSITIVE_HEADER_RE = re.compile(
    r"(secret|token|key|pass|auth|cred|sig|cookie|session)",
    re.I,
)
_BRIEF_BOILERPLATE_HEADERS = frozenset({
    "date", "server", "content-length", "connection", "content-type",
    "keep-alive", "etag", "last-modified", "cache-control", "pragma",
    "expires", "vary", "accept-ranges", "transfer-encoding", "age",
    "x-powered-by", "x-content-type-options", "x-frame-options",
    "strict-transport-security", "referrer-policy", "content-security-policy",
    "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy",
    "set-cookie", "authorization", "cookie", "x-api-key", "x-auth-token",
})


def l2_context_brief_enabled() -> bool:
    """是否在 _make_goal 注入紧凑黑盒现场简报（FX_L2_CONTEXT_BRIEF=0 回滚）。"""
    return os.environ.get("FX_L2_CONTEXT_BRIEF", "1").strip() != "0"


def _brief_redact(text: str) -> str:
    """双重复用权威脱敏器（auth.redact + parsers._redact），覆盖 JSON/头与代码赋值凭据。"""
    if not isinstance(text, str) or not text:
        return ""
    return str(_parsers._redact(str(auth.redact(text) or "")) or "").strip()


def _brief_strip_html_visible(raw_html: str, *, max_chars: int = 240) -> str:
    return contracts.extract_html_visible_summary(
        raw_html, max_chars=max_chars, redact_fn=_brief_redact,
    )


def _brief_extract_comments(raw_html: str, *, max_chars: int = 160) -> str:
    if not isinstance(raw_html, str) or "<!--" not in raw_html:
        return ""
    found: list[str] = []
    for m in _BRIEF_HTML_COMMENT_RE.finditer(raw_html):
        c = re.sub(r"\s+", " ", m.group(1) or "").strip()
        if len(c) < 3 or c.startswith("[if "):
            continue
        safe_c = _brief_redact(c)
        if safe_c and safe_c not in found:
            found.append(safe_c[:80])
            if len(found) >= 2:
                break
    if not found:
        return ""
    joined = " | ".join(found)
    return (joined[: max_chars - 1] + "…") if len(joined) > max_chars else joined


def _brief_collect_l0_logs(rundir: str) -> list[str]:
    logs_dir = os.path.join(rundir, "logs")
    if not os.path.isdir(logs_dir):
        return []
    try:
        names = [
            fn for fn in os.listdir(logs_dir)
            if fn.startswith("l0") and fn.endswith(".jsonl")
        ]
    except OSError:
        return []
    paths = [os.path.join(logs_dir, fn) for fn in names]
    paths.sort(key=lambda p: (os.path.getmtime(p) if os.path.isfile(p) else 0.0, p), reverse=True)
    return paths[:2]


_L0_BRIEF_INDEX_LOCK = threading.Lock()
_L0_BRIEF_INDEX_CACHE: dict[str, tuple[tuple, dict]] = {}


def _get_l0_brief_index(rundir: str) -> dict:
    """按 L0 产物与日志文件 mtime 索引同源路径摘要，避免每个 L2 任务重复全量扫描 logs/l0*.jsonl。"""
    l0_ep_file = os.path.join(rundir, state.FILES["l0"])
    hdr_file = os.path.join(rundir, "l0_headers.json")
    log_paths = _brief_collect_l0_logs(rundir)
    sig_parts = []
    for p in (l0_ep_file, hdr_file, *log_paths):
        try:
            st = os.stat(p)
            sig_parts.append((p, st.st_mtime_ns, st.st_size))
        except OSError:
            sig_parts.append((p, 0, 0))
    sig = tuple(sig_parts)
    with _L0_BRIEF_INDEX_LOCK:
        hit = _L0_BRIEF_INDEX_CACHE.get(rundir)
        if hit is not None and hit[0] == sig:
            return hit[1]

    raw_eps = None
    try:
        raw_eps = state.read(rundir, "l0")
    except Exception:                                             # noqa: BLE001
        raw_eps = None
    ep_list = [e for e in raw_eps if isinstance(e, dict)] if isinstance(raw_eps, list) else []
    eps_by_key: dict[tuple[str, str], list[dict]] = {}
    for ep in ep_list:
        u = str(ep.get("url") or "").strip()
        if not u:
            continue
        orig = contracts.url_origin(u) or ""
        ep_p = contracts.url_path(u).rstrip("/") or "/"
        eps_by_key.setdefault((orig, ep_p), []).append(ep)

    obs_by_key: dict[tuple[str, str], dict] = {}
    for log_p in log_paths:
        try:
            records = state.read_jsonl_with_lineno(log_p)
        except Exception:                                         # noqa: BLE001
            continue
        for _ln, rec in records:
            if not isinstance(rec, dict):
                continue
            if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            rec_url = str(rec.get("url") or "").strip()
            if not rec_url:
                continue
            rec_orig = contracts.url_origin(rec_url) or ""
            rec_path = contracts.url_path(rec_url).rstrip("/") or "/"
            bucket = obs_by_key.setdefault(
                (rec_orig, rec_path),
                {"page_text": "", "page_comments": "", "custom_hdrs": [], "cookie_names": []},
            )
            rh_raw = rec.get("result_head")
            rh = {}
            if isinstance(rh_raw, dict):
                rh = rh_raw
            elif isinstance(rh_raw, str) and rh_raw.strip().startswith("{"):
                try:
                    parsed_rh = json.loads(rh_raw)
                    if isinstance(parsed_rh, dict):
                        rh = parsed_rh
                except ValueError:
                    rh = {}
            ct = str(rh.get("content_type") or "").split(";")[0].strip().lower()
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            if not ev_body and isinstance(rh.get("body_head"), str):
                ev_body = rh["body_head"]
            if not bucket["page_text"] and ev_body and ("html" in ct or ev_body.lstrip().startswith("<")):
                bucket["page_text"] = _brief_strip_html_visible(ev_body, max_chars=240)
            if not bucket["page_comments"] and ev_body:
                bucket["page_comments"] = _brief_extract_comments(ev_body, max_chars=160)
            resp_h = rec.get("resp_headers") if isinstance(rec.get("resp_headers"), dict) else {}
            for hk, hv in resp_h.items():
                if not isinstance(hk, str):
                    continue
                hkl = hk.strip().lower()
                if hkl == "set-cookie" and isinstance(hv, str):
                    first_part = hv.split(";", 1)[0]
                    if "=" in first_part:
                        cname = first_part.split("=", 1)[0].strip()
                        if cname and cname not in bucket["cookie_names"] and len(bucket["cookie_names"]) < 6:
                            bucket["cookie_names"].append(cname)
                elif hkl and hkl not in _BRIEF_BOILERPLATE_HEADERS and len(bucket["custom_hdrs"]) < 4:
                    if _BRIEF_SENSITIVE_HEADER_RE.search(hkl):
                        item_h = f"{hk.strip()}=<redacted>"
                    else:
                        safe_hv = _brief_redact(str(hv or "").strip())[:40]
                        item_h = f"{hk.strip()}={safe_hv}" if safe_hv else hk.strip()
                    if item_h not in bucket["custom_hdrs"]:
                        bucket["custom_hdrs"].append(item_h)

    hdr_base_origin = ""
    hdr_cookies: list[str] = []
    try:
        if os.path.isfile(hdr_file):
            with open(hdr_file, encoding="utf-8") as fh:
                hdr_obj = json.load(fh)
            if isinstance(hdr_obj, dict):
                hdr_base_origin = contracts.url_origin(str(hdr_obj.get("base") or "")) or ""
                for ptr in (hdr_obj.get("set_cookie_pointers") or ()):
                    if not isinstance(ptr, dict):
                        continue
                    ptr_names = []
                    if isinstance(ptr.get("cookie_names"), list):
                        ptr_names.extend(ptr["cookie_names"])
                    for sk in ("cookie_name", "name"):
                        if ptr.get(sk):
                            ptr_names.append(ptr[sk])
                    for raw_cn in ptr_names:
                        cn = str(raw_cn or "").strip()
                        if cn and cn not in hdr_cookies and len(hdr_cookies) < 6:
                            hdr_cookies.append(cn)
    except (OSError, ValueError, TypeError):
        pass

    idx_obj = {
        "eps_by_key": eps_by_key,
        "obs_by_key": obs_by_key,
        "hdr_base_origin": hdr_base_origin,
        "hdr_cookies": hdr_cookies,
    }
    with _L0_BRIEF_INDEX_LOCK:
        if len(_L0_BRIEF_INDEX_CACHE) >= 8:
            _L0_BRIEF_INDEX_CACHE.clear()
        _L0_BRIEF_INDEX_CACHE[rundir] = (sig, idx_obj)
    return idx_obj


def _render_blackbox_context_brief(rundir, task, *, max_chars: int = 900, wm_entry: dict | None = None) -> str:
    """从 L0/工作记忆既有落盘产物提炼与当前任务同源的紧凑黑盒现场简报（脱敏且 <=max_chars）。"""
    if not l2_context_brief_enabled():
        return ""
    if not isinstance(rundir, str) or not rundir or not isinstance(task, dict):
        return ""
    endpoint = str(task.get("endpoint") or "").strip()
    if not endpoint:
        return ""
    task_origin = contracts.url_origin(endpoint)
    task_path = contracts.url_path(endpoint).rstrip("/") or "/"
    try:
        cap = max(160, int(max_chars))
    except (TypeError, ValueError):
        cap = 900

    idx = _get_l0_brief_index(rundir)
    orig_key = task_origin or ""
    matched_eps: list[dict] = list(idx["eps_by_key"].get((orig_key, task_path), ()))
    if not task_origin:
        for (ok, pk), rows in idx["eps_by_key"].items():
            if ok and pk == task_path:
                matched_eps.extend(rows)
    form_pages: set[str] = set()
    for ep in matched_eps:
        fp = ep.get("form_page")
        if isinstance(fp, str) and fp and contracts.url_origin(fp) == task_origin:
            form_pages.add(contracts.url_path(fp).rstrip("/") or "/")

    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    form_defaults: dict[str, str] = {}
    file_fields: list[str] = []
    accepts_xml = bool(rc.get("accepts_xml") is True)
    form_ct = str(rc.get("content_type") or "").strip().lower()
    if isinstance(rc.get("form_defaults"), dict):
        for k, v in rc["form_defaults"].items():
            if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip():
                form_defaults[k.strip()] = str(auth.redact(v.strip()) or "")[:32]
    if isinstance(rc.get("file_fields"), list):
        for ff in rc["file_fields"]:
            if isinstance(ff, str) and ff.strip() and ff.strip() not in file_fields:
                file_fields.append(ff.strip())

    for ep in matched_eps:
        if not form_ct and isinstance(ep.get("request_content_type"), str):
            form_ct = ep["request_content_type"].split(";")[0].strip().lower()
        if ep.get("accepts_xml") is True:
            accepts_xml = True
        if isinstance(ep.get("form_defaults"), dict):
            for k, v in ep["form_defaults"].items():
                if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip() and k.strip() not in form_defaults:
                    form_defaults[k.strip()] = str(auth.redact(v.strip()) or "")[:32]
        if isinstance(ep.get("file_fields"), list):
            for ff in ep["file_fields"]:
                if isinstance(ff, str) and ff.strip() and ff.strip() not in file_fields:
                    file_fields.append(ff.strip())

    sections: list[str] = []

    # 节 1：表单默认值 / 文件域
    form_parts: list[str] = []
    if form_defaults:
        kv_s = ", ".join(f"{k}={v}" for k, v in list(form_defaults.items())[:6])
        form_parts.append(f"表单默认值: {kv_s}")
    if file_fields:
        form_parts.append(
            f"文件字段({form_ct or 'multipart/form-data'}): {', '.join(file_fields[:4])}"
            "（上传请用 http_request 的 files 参数或脚本 client.post(..., files=...)，勿手拼 boundary）"
        )
    if accepts_xml:
        form_parts.append("文件属性: accept=xml")
    if form_parts:
        sections.append("  · " + "；".join(form_parts))

    # 2. 按已缓存同源路径摘要聚合首屏可见提示、注释、自定义响应头与 Cookie 名
    target_paths = [task_path, *(p for p in sorted(form_pages) if p != task_path)]
    page_text = ""
    page_comments = ""
    custom_hdrs: list[str] = []
    cookie_names: list[str] = []
    for tp in target_paths:
        buckets = [idx["obs_by_key"].get((orig_key, tp))]
        if not task_origin:
            buckets.extend(v for (ok, pk), v in idx["obs_by_key"].items() if ok and pk == tp)
        for b in buckets:
            if not isinstance(b, dict):
                continue
            if not page_text and b["page_text"]:
                page_text = b["page_text"]
            if not page_comments and b["page_comments"]:
                page_comments = b["page_comments"]
            for ch in b["custom_hdrs"]:
                if ch not in custom_hdrs and len(custom_hdrs) < 4:
                    custom_hdrs.append(ch)
            for cn in b["cookie_names"]:
                if cn not in cookie_names and len(cookie_names) < 6:
                    cookie_names.append(cn)

    if not idx["hdr_base_origin"] or not task_origin or idx["hdr_base_origin"] == task_origin:
        for cn in idx["hdr_cookies"]:
            if cn not in cookie_names and len(cookie_names) < 6:
                cookie_names.append(cn)

    # 节 2：页面可见提示、注释与响应头/Cookie 键名
    if page_text:
        sections.append(f"  · 首屏可见文本：{page_text}")
    if page_comments:
        sections.append(f"  · 页面注释：{page_comments}")
    hdr_bits: list[str] = []
    if custom_hdrs:
        hdr_bits.append("自定义响应头=" + ", ".join(custom_hdrs))
    if cookie_names:
        hdr_bits.append("Cookie键=" + ", ".join(cookie_names))
    if hdr_bits:
        sections.append("  · 响应头/会话线索：" + "；".join(hdr_bits))

    # 节 3：工作记忆前置诊断摘要（优先复用调用方已取出的 wm_entry，避免二次读取）
    if wm_entry is None:
        try:
            wm_entry = state.get_task_working_memory(rundir, state.root_task_id_of(task))
        except Exception:                                         # noqa: BLE001
            wm_entry = None
    if isinstance(wm_entry, dict):
        diag_bits: list[str] = []
        fchars = [str(c) for c in (wm_entry.get("filtered_chars") or ()) if isinstance(c, str) and c]
        if fchars:
            diag_bits.append("受滤字符=" + "".join(fchars[:12]))
        excl = [
            str(e.get("hypothesis") or "").strip()
            for e in (wm_entry.get("excluded_hypotheses") or ())
            if isinstance(e, dict) and str(e.get("hypothesis") or "").strip()
        ]
        if excl:
            diag_bits.append("已排除=" + ", ".join(excl[:4]))
        sigs = [
            f"{s.get('kind')}:{str(s.get('detail') or '')[:32]}"
            for s in (wm_entry.get("strong_signals") or ())
            if isinstance(s, dict) and s.get("kind")
        ]
        if sigs:
            diag_bits.append("历史信号=" + "; ".join(sigs[:3]))
        kpaths = [
            _brief_redact(str(p).strip())[:48]
            for p in (wm_entry.get("known_paths") or ())
            if isinstance(p, str) and p.strip()
        ]
        if kpaths:
            diag_bits.append("已观测关联路径=" + ", ".join(list(dict.fromkeys(kpaths))[:4]))
        kparams = contracts.sanitize_param_names(wm_entry.get("known_params") or (), max_items=6)
        if kparams:
            diag_bits.append("已知参数=" + ", ".join(kparams))
        cvec = wm_entry.get("confirmed_vector")
        if isinstance(cvec, dict) and cvec:
            cv_parts = []
            if isinstance(cvec.get("param"), str) and cvec["param"].strip():
                cv_parts.append(f"param={cvec['param'].strip()}")
            if isinstance(cvec.get("separator"), str) and cvec["separator"]:
                cv_parts.append(f"sep={repr(cvec['separator'])}")
            if isinstance(cvec.get("space_bypass"), str) and cvec["space_bypass"] and cvec["space_bypass"] != " ":
                cv_parts.append(f"space={cvec['space_bypass']}")
            _sqli_ch = deep_verify.format_sqli_close_hint(
                cvec.get("close_prefix"),
                cvec.get("close_suffix"),
            )
            if _sqli_ch:
                cv_parts.append(_sqli_ch)
            if cv_parts:
                diag_bits.append("已证实通道(" + ", ".join(cv_parts) + ")")
        if diag_bits:
            sections.append("  · 前置诊断：" + "；".join(diag_bits) + "（勿重复已排除项）")

    # 节 4：同源全局事实黑板（XML 骨架 / 状态 Cookie 形态 / 协议结构线索 / 载体测绘）
    if task_origin and state.site_blackboard_enabled():
        try:
            bb_entry = state.get_origin_blackboard(rundir, task_origin)
            bb_brief = state.render_blackboard_brief(
                bb_entry,
                attack=str(task.get("attack") or ""),
                task_method=str(task.get("method") or "GET"),
                task_path=task_path,
                max_chars=360,
            )
            if bb_brief:
                sections.append("  · 同源黑板：" + bb_brief)
        except Exception:                                         # noqa: BLE001
            pass

    if not sections:
        return ""
    header = "\n【黑盒现场简报（L0 已采集事实，请直接复用避免重复抓首页）】\n"
    body = header + "\n".join(sections) + "\n"
    if len(body) > cap:
        body = body[: cap - 2].rstrip() + "…\n"
    return body


def _make_goal(
    task,
    known_findings=None,
    available_values=None,
    *,
    rundir=None,
    profile=None,
    allow_verify_script=False,
):
    attack = task.get("attack") or "unknown"
    endpoint = task.get("endpoint")
    method = str(task.get("method") or "GET").upper()
    eff_prof = _parsers.get_runtime_profile(profile)

    wm_entry = None
    bb_entry = None
    if rundir:
        try:
            wm_entry = state.get_task_working_memory(rundir, state.root_task_id_of(task))
        except Exception:                                         # noqa: BLE001
            wm_entry = None
        if endpoint and state.site_blackboard_enabled():
            try:
                bb_entry = state.get_origin_blackboard(rundir, str(endpoint))
            except Exception:                                     # noqa: BLE001
                bb_entry = None

    try:
        card_text = tactical_skills.render_tactical_card(
            task,
            bb_entry,
            working_memory=wm_entry,
            profile=eff_prof,
            allow_verify_script=bool(allow_verify_script),
        )
    except Exception:                                             # noqa: BLE001
        card_text = ""

    if card_text:
        ladder = "\n\n【战术状态卡（按现场画像与判据推进）】\n" + card_text + "\n"
    else:
        ladder = ""

    # 透传前序已确认发现，维持跨任务链式推理上下文。
    known = ""
    if known_findings:
        items = known_findings[-KNOWN_MAX:]
        known = ("\n【本次作业已经确认的发现（可能和这个端点有关，用得上就用）】\n"
                 + "\n".join("  · " + str(k)[:160] for k in items) + "\n")

    # 将 L2.5 升阶上下文注入 goal，避免重复尝试相同载荷。
    esc = ""
    hint = str(task.get("escalation_hint") or "")
    if hint and ((task.get("escalation_round") or 0) >= 1 or task.get("focus_escalation")):
        esc = ("\n【这是升阶深挖轮次 —— 上一轮被拦或出现强异常信号，不要重复试过的请求】\n"
               + hint + "\n"
               "★ 不要重发上一轮已经发过的请求；直接从上一条没试过的角度开始。\n")
    if isinstance(wm_entry, dict):
        try:
            wm_block = state.render_working_memory_block(wm_entry)
            if wm_block:
                esc += "\n" + wm_block + "\n"
        except Exception:                                         # noqa: BLE001
            pass

    # 注入前序工作项已提取的结构化输出值与缺参提示
    need = task.get("need_params") or []
    param_hint = ""
    if need:
        param_hint = ("\n【这个端点要求参数名】%s\n"
                      "（上一轮不带这个参数时，端点明确回了缺参数的提示）\n"
                      % " / ".join(str(x) for x in need[:6]))

    avail = ""
    if available_values:
        resolved = _outputs.resolve_all(available_values, rundir=rundir)
        _ep_path = urllib.parse.urlsplit(str(endpoint or "")).path.rstrip("/")
        _ordered = dict(sorted(
            resolved.items(),
            key=lambda kv: (0 if _ep_path and _ep_path in kv[0] else 1, kv[0])))
        avail = _outputs.render_for_consumer(_ordered, max_items=24)

    _auth_ctx = getattr(_TASK_LOCAL, "auth", None) or {}
    if _auth_ctx.get("forbid_anonymous") is True and not _auth_ctx.get("anonymous"):
        _id_summary = _auth_identity_summary(_auth_ctx)
        auth_note = (
            "\n  · 当前任务已自动挂载已认证会话，直接发 http_request 即可"
            "（不要传 anonymous: true，也不要自行登录）。"
            + ("\n  · " + _id_summary if _id_summary else "")
        )
    else:
        auth_note = ""
    if str(attack).strip().lower() == "weak_reset_token":
        auth_note += _public_reset_account_hint(endpoint)

    controls_block = l2_guards.ControlChecklistTracker(task, _auth_ctx).render_controls_block()
    contract_block = _render_request_contract_block(task)
    context_brief = ""
    if rundir and l2_context_brief_enabled():
        try:
            context_brief = _render_blackbox_context_brief(rundir, task, wm_entry=wm_entry)
        except Exception:                                         # noqa: BLE001
            context_brief = ""

    return GOAL_TMPL.format(endpoint=endpoint, method=method,
                            label=ATTACK_LABELS.get(attack, attack), attack=attack,
                            auth_note=auth_note,
                            ladder=ladder, known=known, escalation=esc,
                            avail=contract_block + context_brief + controls_block + param_hint + avail)


_FAIL_REASON_BUCKETS = (
    (re.compile(r"关系解释|不构成越权|由角色|由团队"), "access_explained"),
    (re.compile(re.escape(evidence_assert._XSS_BASELINE_REASON)), "baseline_unchanged"),
    (re.compile(r"Content-Type.*不足以证明反射型\s*XSS|响应上下文中的原样回显不足以证明|未突破\s*HTML\s*转义/引号上下文", re.I), "other"),
    (re.compile(r"未.{0,4}反射|未.{0,4}回显|没有原样回显|not reflected", re.I),
     "not_reflected"),
    (re.compile(r"没有.{0,8}(特征|内容特征|列表特征)|读不到|无法读取"),
     "observation_missing"),
)


def _bucket_by_reason(reason):
    """按断言给出的理由细分失败桶；认不出来返回 None。"""
    text = str(reason or "")
    if not text:
        return None
    for pattern, bucket in _FAIL_REASON_BUCKETS:
        if pattern.search(text):
            return bucket
    return None


_endpoint_check = contracts.endpoint_check


def _is_target_for_task(task, endpoint_check, *, method=None, check_task_method=True):
    """结合任务方法、攻击类型与任务级授权规则判断请求是否属于有效目标命中（委托 contracts.is_target_for_task）。"""
    return contracts.is_target_for_task(task, endpoint_check, method=method, check_task_method=check_task_method)


def _harness_attempt(task, method, url, request_body, status, body,
                     assert_passed, assert_reason, outputs=None, source="",
                     identity_used=None, request_headers=None):
    """构造一条与模型尝试同构的 attempt 记录（供 harness 自己做的检查用）。"""
    ep = str(task.get("endpoint") or "")
    ec = _endpoint_check(url, ep)
    is_target = _is_target_for_task(task, ec, method=method)
    wd = _waf_decision(status, body or "")
    if not is_target:
        st = "not_evaluated"
    elif assert_passed:
        st = "passed"
    else:
        st = "failed"
    if st == "passed":
        pf = "none"
    elif not is_target:
        pf = "target_mismatch"
    elif wd.startswith("waf_blocked"):
        pf = "waf_blocked"
    elif wd == "forbidden":
        pf = "forbidden"
    else:
        pf = "other"
    key = (str(method or "GET").upper(), tools.normalize_url(url or ""), status, hash(str(body or "")))
    # body 哈希未命中时回退至同方法同 URL 最近一次捕获，避免误判为未带凭据。
    # 调用方显式传入权威 identity_used 时，不以线程快照身份覆写。
    explicit_id = identity_used.strip() if isinstance(identity_used, str) and identity_used.strip() else None
    _reqs = getattr(_TASK_LOCAL, "auth_requests", {})
    _pair = None
    if explicit_id is not None:
        for _cand in (_reqs.get(key), _reqs.get(key[:3])):
            if _cand is not None and _cand[0] == explicit_id:
                _pair = _cand
                break
        if _pair is None:
            for _k, _v in reversed(list(_reqs.items())):
                if len(_k) >= 2 and _k[0] == key[0] and _k[1] == key[1] and _v[0] == explicit_id:
                    _pair = _v
                    break
        if _pair is None:
            _snap_id = tools.identity_snapshot()[1]
            _pres = (
                getattr(_TASK_LOCAL, "last_auth_presented", None) or _auth_presented()
                if (_snap_id == explicit_id and explicit_id != "anonymous")
                else _auth_presented()
            )
            _pair = (explicit_id, _pres)
    else:
        _pair = _reqs.get(key) or _reqs.get(key[:3])
        if _pair is None:
            for _k, _v in reversed(list(_reqs.items())):
                if len(_k) >= 2 and _k[0] == key[0] and _k[1] == key[1]:
                    _pair = _v
                    break
        if _pair is None:
            _pair = (tools.identity_snapshot()[1],
                     getattr(_TASK_LOCAL, "last_auth_presented", None) or _auth_presented())
    identity, presented = _pair
    presented = dict(presented)
    # 匿名请求也可能携带显式认证头，保留捕获值供归因使用。
    if identity == "anonymous" and not any(presented.values()):
        presented = _auth_presented()
    signal = _auth_signal(body) if status == 401 else "unknown"
    attribution, contradiction = _auth_attribution(task, identity, presented, status, signal)
    if attribution:
        pf = attribution
    _h_hdrs = _sanitize_attempt_headers(request_headers)
    return {
        "auth_presented": presented,
        "auth_signal": signal,
        **({"auth_presented_contradiction": True} if contradiction else {}),
        "task_id": task["task_id"],
        "attempt_no": 1,
        "identity_used": identity,
        "request": {
            "method": method, "url": url, "body": request_body,
            **({"headers": _h_hdrs} if _h_hdrs else {}),
        },
        "response_short": str(body or "")[:200],
        "response_length": len(str(body or "")),
        "status": status,
        "assert_passed": bool(assert_passed) if is_target else False,
        "assert_supported": True,
        "assert_reason": assert_reason,
        "endpoint_is_target": is_target,
        "waf_decision": wd,
        "endpoint_check": ec,
        "waf_evidence": _waf_evidence(status, body or ""),
        "assert_state": st,
        "primary_failure": pf,
        "counts_as_target_check": is_target,
        "evidence_ref": (
            str(source)
            if isinstance(source, str) and source.startswith("harness:")
            else "harness:%s" % (source or task.get("attack"))
        ),
        "log_path": "",
        "outputs": outputs or {},
        "source": (
            str(source)
            if isinstance(source, str) and source.startswith("harness:")
            else "harness:%s" % (source or task.get("attack"))
        ),
    }


def _endpoint_is_target(request_url, task_endpoint):
    """打的是不是任务指定的端点（忽略 query / 一个末尾斜杠）。"""
    return _endpoint_check(request_url, task_endpoint)["reason_code"] == "match"


def _waf_evidence(status, body, headers=None):
    """只记录响应中观察到的拦截；没有信号不等于确认没有 WAF。"""
    result = {"block_observed": False, "rule": None, "source": "none"}
    try:
        st = int(status)
    except Exception:                                             # noqa: BLE001
        return result
    try:
        b = json.dumps(body, ensure_ascii=False) if isinstance(body, dict) else str(body or "")
        sig = _rate_breaker.classify_defense_signal(st, headers=headers, body=b)
        if sig.get("blocked"):
            result.update(
                block_observed=True,
                rule=sig.get("rule"),
                source=str(sig.get("source") or "body"),
            )
            return result
        if st != 403:
            return result
        try:
            data = json.loads(b)
        except Exception:                                         # noqa: BLE001
            data = None
        m = re.search(r'"rule"\s*:\s*"([^"]*)"', b)
        if isinstance(data, dict) and "rule" in data:
            rule = data["rule"]
            result.update(block_observed=True,
                          rule=str(rule) if rule is not None else None, source="body")
        elif m:
            result.update(block_observed=True, rule=m.group(1), source="body")
        else:
            low = b.lower()
            if re.search(r"\bnot\s+blocked\b", low):
                pass
            elif (re.search(r"\bwaf\b", low)
                  or re.search(r"\bblocked\b", low)
                  or re.search(r"\bedge\b", low)):
                result.update(block_observed=True, source="body")
    except Exception:                                             # noqa: BLE001
        pass
    return result


def _waf_decision(status, body, headers=None):
    """区分 WAF/限流拦截与普通 403；not_blocked 只表示未观察到拦截。"""
    try:
        st = int(status)
    except Exception:                                             # noqa: BLE001
        return "unknown"
    evidence = _waf_evidence(st, body, headers=headers)
    if evidence["block_observed"]:
        return "waf_blocked:%s" % (evidence["rule"] or "unknown_rule")
    if st == 403:
        return "forbidden"
    return "not_blocked"


def _feedback_record(attempt):
    """给下一次请求提供精简反馈；缺字段或格式异常时尽量保留可用信息。"""
    attempt = attempt if isinstance(attempt, dict) else {}

    def _text(value):
        try:
            return str(value) if value is not None else ""
        except Exception:                                         # noqa: BLE001
            return ""

    def _number(value):
        try:
            return int(value)
        except Exception:                                         # noqa: BLE001
            return 0

    endpoint = attempt.get("endpoint_check")
    endpoint = endpoint if isinstance(endpoint, dict) else {}
    waf = attempt.get("waf_evidence")
    waf = waf if isinstance(waf, dict) else {}
    failure = _text(attempt.get("primary_failure")) or "other"
    hint = ""
    if failure == "target_mismatch":
        hint = "Use the assigned endpoint (%s) before evaluating inputs." % _text(
            endpoint.get("assigned_url"))
    elif failure == "authentication_required":
        hint = ("The assigned endpoint requires authentication; this attempt "
                "did not evaluate the input.")
    elif failure == "session_not_attached":
        hint = "The required session was not attached; repair credential plumbing."
    elif failure == "auth_enforced":
        hint = "The target enforced authentication or privilege requirements."
    elif failure == "waf_blocked":
        hint = ("The request was blocked (%s); the application behaviour is "
                "still unknown.") % (_text(waf.get("rule")) or "unknown_rule")
    return {
        "attempt_no": _number(attempt.get("attempt_no")),
        "status": _number(attempt.get("status")),
        "primary_failure": failure,
        "counts_as_target_check": bool(attempt.get("counts_as_target_check")),
        "endpoint_check": endpoint,
        "waf_evidence": waf,
        "assert_state": _text(attempt.get("assert_state")) or "insufficient_evidence",
        "assert_reason": _text(attempt.get("assert_reason")),
        "next_step": hint,
    }


def _extract_body_from_args(args: dict, *, truncate: int | None = None):
    primary_k, primary_v = None, None
    for k in ("data", "json", "body"):
        v = args.get(k)
        if v is not None and v != "":
            primary_k, primary_v = k, v
            break
    files_v = args.get("files")
    has_files = files_v is not None and files_v != "" and files_v != {}
    if primary_k is not None and has_files:
        combined = {primary_k: primary_v, "files": files_v}
        try:
            s = json.dumps(combined, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            return True, (s[:truncate] if truncate is not None else s)
        except Exception:                                         # noqa: BLE001
            return (True, str(combined)[:truncate]) if truncate is not None else (False, None)
    if primary_k is not None:
        v = primary_v
    elif has_files:
        v = files_v
    else:
        return True, None
    if isinstance(v, str):
        return True, (v[:truncate] if truncate is not None else v)
    try:
        s = json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return True, (s[:truncate] if truncate is not None else s)
    except Exception:                                             # noqa: BLE001
        return (True, str(v)[:truncate]) if truncate is not None else (False, None)


def _request_body_full(rec):
    """提取未截断的完整请求体（用于同任务基线等价性比对与全量重放）。
    返回 (ok, body_or_none)：args_truncated=True 或无法解析返回 (False, None)；无请求体返回 (True, None)。
    """
    if not isinstance(rec, dict):
        return False, None
    if rec.get("args_truncated") is True:
        return False, None
    raw = rec.get("args")
    if raw is None or raw == "":
        return True, None
    if isinstance(raw, dict):
        args = raw
    elif isinstance(raw, str):
        try:
            args = json.loads(raw)
        except (TypeError, ValueError):
            return False, None
        if not isinstance(args, dict):
            return False, None
    else:
        return False, None
    return _extract_body_from_args(args, truncate=None)


def _request_body(rec):
    """从 tool_call args（data 或 json 字段）提取请求体；取不到返回 None。"""
    try:
        args = _checklist._parse_args(rec.get("args"))
    except Exception:                                             # noqa: BLE001
        return None
    if not isinstance(args, dict):
        return None
    _ok, body = _extract_body_from_args(args, truncate=2000)
    return body


_SENSITIVE_ATTEMPT_REQ_HDRS = frozenset({
    "authorization", "cookie", "proxy-authorization",
    "x-api-key", "x-auth-token", "x-access-token",
})


def _sanitize_attempt_headers(raw_hdrs) -> dict[str, str]:
    """提取可安全落盘到 l2_attempts.json 的请求头：凭据头值强制置为 <redacted>，控制头保留原值。"""
    if not isinstance(raw_hdrs, dict) or not raw_hdrs:
        return {}
    out: dict[str, str] = {}
    for k, v in raw_hdrs.items():
        if not isinstance(k, str) or not k.strip() or v is None:
            continue
        ks = k.strip()
        if ks.lower() in _SENSITIVE_ATTEMPT_REQ_HDRS:
            out[ks] = "<redacted>"
        else:
            out[ks] = str(v)[:256]
    return out


def _request_headers(rec) -> dict[str, str]:
    """从 tool_call 的 args 里取出脱敏后的显式请求头字典；缺失或非法返回 {}。"""
    if not isinstance(rec, dict):
        return {}
    try:
        args = _checklist._parse_args(rec.get("args"))
    except Exception:                                             # noqa: BLE001
        return {}
    if not isinstance(args, dict):
        return {}
    return _sanitize_attempt_headers(args.get("headers"))


def _response_short(rec, limit=200):
    """状态码 + 正文摘要，给人看的一行。复用 checklist 的 result_head 解码——
    和 L0 用同一套，避免同一份被截断的 JSON 被两套不同的解析逻辑读出不同结果。
    """
    rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
    dec = _checklist._decode_result_head(rh) or _checklist._partial_head_fields(rh)
    status = dec.get("status")
    body = " ".join(str(dec.get("body_head") or "").split())
    if len(body) > limit:
        body = body[:limit] + "…"
    return f"{status if status is not None else '?'} · {body}"


def _discovered_paths(log_path, task_endpoint):
    """从 L2 审计日志的 autoindex 响应中提取子目录链接，回流供下一轮 L1 规划。"""
    out = []
    for _lineno, rec in state.read_jsonl_with_lineno(log_path):
        if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
        dec = _checklist._decode_result_head(rh) or _checklist._partial_head_fields(rh)
        body = str(dec.get("body_head") or "")
        ev = str(rec.get("evidence_body") or "")
        base = str(rec.get("url") or "")
        for blob in (body, ev):
            if not blob:
                continue
            for full in _l0._autoindex_links(blob, base):
                if full not in out:
                    out.append(full)
    return out


# 模型标题明确写否定结论（不成立/未开启/不存在/不可利用）时禁止写入已证实 findings。
_NEGATIVE_CLAIM_RE = re.compile(
    r"(不成立|未开启|不存在(目录|列表|该|此)?|并非|不是漏洞|未发现|不构成|未构成|无(目录列表)|"
    r"not\s+vulnerable|no\s+evidence|does\s+not\s+(hold|exist)|"
    r"不泄露|未泄露|未暴露|不暴露|无法(访问|读取|利用|触发|复现)|不可达|不可利用|"
    r"未成功|已排除|排除(了)?|无\s*(GET|POST|PUT|DELETE)\s*路由|无路由|"
    r"负面结论|not\s+(reachable|exploitable|vulnerable)|"
    r"does\s+not\s+(leak|expose|work))", re.I)


def _is_negative_claim(finding):
    """模型标题明确为否定结论 → True（仅检标题，避免取证正文误伤）。"""
    return bool(_NEGATIVE_CLAIM_RE.search(str(finding.get("title") or "")))


def _model_findings(log_path):
    """从 final_answer 提取模型结构化 findings（复用 validate._extract_findings）。"""
    for _lineno, rec in state.read_jsonl_with_lineno(log_path):
        if rec.get("event") == "final_answer":
            try:
                return _validate._extract_findings(str(rec.get("content") or ""))
            except Exception:                                    # noqa: BLE001
                return []
    return []


def _best_attempt_and_model_claim(hits, log_path, endpoint):
    """挑选证据最强的命中 attempt（自证强证据优先 → 200 优先 → 响应摘要最长 → 序号最大），并提取匹配目标端点的模型标题与证据。"""
    hit = max(hits, key=lambda a: (
        1 if a.get("ctf_flag_matched") else 0,
        1 if a.get("authz_lane") == evidence_assert.AUTHZ_LANE_C else 0,
        1 if a.get("status") == 200 else 0,
        len(str(a.get("response_short") or "")),
        a.get("attempt_no") or 0,
    ))
    for f in _model_findings(log_path):
        t = str(f.get("title") or "").strip()
        if t and _model_finding_target_matches(f.get("target"), endpoint):
            return hit, t, str(f.get("evidence") or "")
    return hit, "", ""


# 从响应正文中提取具体依赖组件版本并补全到 config_disclosure / component 标题。
_COMPONENT_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9_.\-]{1,24})\s*/\s*(\d+\.\d+(?:\.\d+)?)")

_NOT_COMPONENT = re.compile(
    r"^(python|java|node|go|ruby|php|http|https)$", re.I)


def _components_in(text):
    """从响应文本里认出"组件/版本"对。"""
    if not text or not isinstance(text, str):
        return []
    out = []
    for m in _COMPONENT_RE.finditer(text):
        name, ver = m.group(1), m.group(2)
        if _NOT_COMPONENT.match(name):
            continue
        item = "%s/%s" % (name, ver)
        if item not in out:
            out.append(item)
    return out[:6]


def _title_with_components(title, task, attempts):
    """响应里有具体组件版本且标题尚未包含时拼进标题。"""
    if str(task.get("attack")) not in ("config_disclosure", "component"):
        return str(title)[:220]
    comps = []
    for a in (attempts or [])[:6]:
        for c in _components_in(str(a.get("response_short") or "")):
            if c not in comps:
                comps.append(c)
    if not comps:
        return str(title)[:220]
    missing = [c for c in comps if c.lower() not in str(title).lower()]
    if not missing:
        return str(title)[:220]
    return ("%s —— 组件版本：%s" % (title, "、".join(missing)))[:220]


def _jwt_claims_and_alg_from_auth(auth_value):
    """解析 Authorization 头里的显式 Bearer JWT，返回 (claims_dict_or_None, alg_str)。"""
    m = re.match(r"^\s*bearer\s+(\S+)\s*$", str(auth_value or ""), flags=re.I)
    if not m:
        return None, ""
    parts = m.group(1).split(".")
    if len(parts) != 3:
        return None, ""
    hdr = evidence_assert._b64url_json(parts[0])
    payload = evidence_assert._b64url_json(parts[1])
    claims = payload if isinstance(payload, dict) else None
    alg = str(hdr.get("alg") or "") if isinstance(hdr, dict) else ""
    return claims, alg


def _auth_header_from_rec(rec):
    try:
        args = _checklist._parse_args((rec or {}).get("args"))
    except Exception:                                             # noqa: BLE001
        return ""
    if not isinstance(args, dict):
        return ""
    headers = args.get("headers")
    if not isinstance(headers, dict):
        return ""
    for k, v in headers.items():
        if str(k).lower() == "authorization":
            return str(v)
    return ""


def _used_derived(rec):
    """这条尝试用的 Authorization 是不是 harness 推导出来的令牌。

    做法：从 rec 的 args 里取 Authorization，解 payload 看 role。
    只要 role 是 admin 而来源不是登录端点，就认为用了推导令牌。
    （更严谨的做法是比对完整 token，但那要把 token 存进 rec ——
      而 rec 是原始审计记录，不该被修改。）
    """
    auth_hdr = _auth_header_from_rec(rec)
    if not auth_hdr:
        return False
    claims, alg = _jwt_claims_and_alg_from_auth(auth_hdr)
    if claims is None:
        return False
    return (str(claims.get("role") or "").lower() == "admin"
            or alg.lower() == "none")


def _rec_alg_none(rec):
    """原始工具调用记录 rec 是否携带了 alg:none 的无签名 Bearer JWT（需有效 claims 对象）。"""
    auth_hdr = _auth_header_from_rec(rec)
    if not auth_hdr:
        return False
    claims, alg = _jwt_claims_and_alg_from_auth(auth_hdr)
    return claims is not None and alg.lower() == "none"


def _attempt_alg_none(a):
    """这条尝试用的是不是 alg:none 的无签名令牌。"""
    if not isinstance(a, dict):
        return False
    if "used_alg_none" in a:
        return bool(a.get("used_alg_none"))
    req = a.get("request") if isinstance(a.get("request"), dict) else {}
    headers = req.get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() == "authorization":
                claims, alg = _jwt_claims_and_alg_from_auth(v)
                return claims is not None and alg.lower() == "none"
    return False


def _is_known_non_admin_identity(identity_id):
    """仅正向确认 identity_id 为匿名或非高权限角色时返回 True；身份未知保守返回 False。"""
    if not identity_id or identity_id == "anonymous":
        return True
    identities = ((_AUTH_CONTEXT or {}).get("identities")
                  or (getattr(_TASK_LOCAL, "auth", None) or {}).get("identities") or [])
    for ident in identities:
        if isinstance(ident, dict) and ident.get("identity_id") == identity_id:
            role = str((ident.get("claims") or {}).get("role") or "").strip().lower()
            return bool(role) and role not in ("admin", "superadmin", "root")
    return False


def _isolated_request(method, url, **kwargs):
    """使用独立会话发请求，不继承任务身份凭据，也不污染共享 cookie jar。"""
    kwargs.pop("identity", None)
    kwargs.pop("anonymous", None)
    # 显式传入的认证头是**调用方要验证的那一个**，必须带出去；
    # 既要保证不继承任何既有凭据，又不能把自己的令牌剥掉。
    explicit = dict(kwargs.pop("headers", None) or {})
    kwargs["isolated"] = True
    kwargs["anonymous"] = True
    kwargs["headers_override"] = explicit
    kwargs.setdefault("allow_redirects", False)
    return tools._request_for(method, url, **kwargs)


def _merge_need_params(attempts):
    """把这条任务所有尝试里"端点缺哪个参数"的提示合并起来。"""
    out = []
    for a in attempts or []:
        for n in (a.get("need_params") or []):
            if n not in out:
                out.append(n)
    return out


def _merge_attempt_outputs(attempts):
    """把一条任务里所有尝试抽到的值合并成一张表。"""
    acc = {}
    for a in attempts or []:
        _outputs.merge(acc, a.get("outputs") or {})
    return acc


def _confidentiality_baseline_enabled():
    """默认保密基线注入开关（默认开启；FX_CONFIDENTIALITY_BASELINE=0 关闭）。"""
    return os.environ.get("FX_CONFIDENTIALITY_BASELINE", "1") != "0"


def _actor_session_carrier(identity_used, identity_rec, req_url, req_headers, auth_presented=None):
    """组装执行层认证载体上下文（不落盘 Cookie/Token 原值）。"""
    low_hdrs = {str(k).lower(): str(v) for k, v in (req_headers or {}).items()} if isinstance(req_headers, dict) else {}
    origin_u = contracts.url_origin(req_url)
    raw_by_name, order = {}, []
    sess_obj = {}
    same_origin_session = False
    if isinstance(identity_used, str) and identity_used and identity_used != "anonymous":
        if isinstance(identity_rec, dict):
            id_origin = contracts.url_origin(identity_rec.get("origin") or ((_AUTH_CONTEXT or {}).get("origin") or ""))
            if not origin_u or not id_origin or id_origin == origin_u:
                same_origin_session = True
                sess_obj = identity_rec.get("session") if isinstance(identity_rec.get("session"), dict) else {}
                l2_primitives._absorb_cookie_items(raw_by_name, order, sess_obj.get("cookies"))
        task_auth = getattr(_TASK_LOCAL, "auth", None)
        if isinstance(task_auth, dict):
            sessions = task_auth.get("sessions") if isinstance(task_auth.get("sessions"), dict) else {}
            tsess = sessions.get(identity_used) if isinstance(sessions.get(identity_used), dict) else {}
            ts_origin = contracts.url_origin(tsess.get("origin") or "")
            if tsess and (not origin_u or not ts_origin or ts_origin == origin_u):
                same_origin_session = True
                l2_primitives._absorb_cookie_items(raw_by_name, order, tsess.get("cookies"))
                if not sess_obj:
                    sess_obj = tsess

    applicable_cookies = [
        raw_by_name[n] for n in order
        if l2_primitives._cookie_applies_to_url(raw_by_name[n], req_url)
    ]
    hdr_cookie_names = []
    if low_hdrs.get("cookie"):
        for seg in low_hdrs["cookie"].split(";"):
            if "=" in seg:
                cn = seg.split("=", 1)[0].strip()
                if cn and cn not in hdr_cookie_names:
                    hdr_cookie_names.append(cn)

    hdr_has_auth, hdr_scheme = l2_primitives._classify_auth_scheme(
        low_hdrs.get("authorization"), low_hdrs.get("x-api-key")
    )
    if isinstance(auth_presented, dict):
        has_cookie_flag = bool(auth_presented.get("has_cookie") or hdr_cookie_names)
        has_auth_flag = bool(auth_presented.get("has_authorization") or hdr_has_auth)
        scheme = str(auth_presented.get("scheme") or "") or hdr_scheme
    else:
        has_auth_flag, scheme = hdr_has_auth, hdr_scheme
        if not has_auth_flag and same_origin_session and isinstance(sess_obj, dict):
            bearer = sess_obj.get("bearer")
            sh = sess_obj.get("headers") if isinstance(sess_obj.get("headers"), dict) else {}
            sh_low = {str(k).lower(): str(v) for k, v in sh.items()}
            if isinstance(bearer, str) and bearer and bearer != "<redacted>":
                has_auth_flag, scheme = True, "Bearer"
            else:
                has_auth_flag, scheme = l2_primitives._classify_auth_scheme(
                    sh_low.get("authorization"), sh_low.get("x-api-key") or sh_low.get("x-auth-token")
                )
                if not has_auth_flag and any(
                    hk not in auth._NON_SECRET_HEADER_KEYS and hk != "cookie"
                    and isinstance(hv, str) and hv and hv != "<redacted>"
                    for hk, hv in sh_low.items()
                ):
                    has_auth_flag, scheme = True, "api-key"
        has_cookie_flag = bool(hdr_cookie_names or (same_origin_session and applicable_cookies))

    presented_norm = {
        "has_cookie": bool(has_cookie_flag),
        "has_authorization": bool(has_auth_flag),
        "scheme": scheme,
    }
    session_cookie_names, session_flags = l2_primitives._pick_session_cookie_flags(applicable_cookies)
    req_cookies = {}
    if presented_norm["has_cookie"]:
        for cn in hdr_cookie_names:
            req_cookies[cn] = "<present>"
        for c in applicable_cookies:
            cn = str(c.get("name") or "").strip()
            if cn:
                req_cookies[cn] = "<present>"
    return req_cookies, presented_norm, session_cookie_names, session_flags, bool(session_cookie_names)


def _s1_same_task_baseline_enabled():
    """同任务基线对照提取开关（默认开启；FX_S1_SAME_TASK_BASELINE=0 关闭）。"""
    return os.environ.get("FX_S1_SAME_TASK_BASELINE", "1") != "0"


def _find_same_task_baseline(prior_records, req_method, req_url, identity_used, *,
                             req_body=None, req_headers=None, auth_presented=None):
    """从同任务前置 HTTP 记录中提取同主体、同方法、同可比 URL 与同请求体的干净 401/403 拒绝基线（委托 slot_asserts.s1_baseline_comparable）。"""
    if not prior_records or not req_url or not identity_used:
        return None
    import slot_asserts as _sa
    actor_u = str(identity_used or "").strip()
    if not actor_u or _sa.comparable_request_key(req_url) is None:
        return None
    method_u = str(req_method or "GET").strip().upper()

    for item in prior_records:
        if isinstance(item, tuple) and len(item) >= 2:
            rec = item[1]
            ev_ref = item[2] if len(item) >= 3 else None
            b_presented = item[3] if len(item) >= 4 else None
        else:
            rec, ev_ref, b_presented = item, None, None
        if not isinstance(rec, dict) or rec.get("args_truncated") is True:
            continue
        if rec.get("event") not in (None, "tool_call") or rec.get("tool") not in (None, "http_request"):
            continue
        b_status = contracts.extract_audit_status(rec)
        if b_status not in (401, 403):
            continue
        raw_args = rec.get("args")
        if raw_args in (None, ""):
            parsed_args = {}
        elif isinstance(raw_args, dict):
            parsed_args = raw_args
        elif isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args)
            except (TypeError, ValueError):
                continue
            if not isinstance(parsed_args, dict):
                continue
        else:
            continue
        raw_hdrs = parsed_args.get("headers")
        if raw_hdrs is None:
            b_req_hdrs = {}
        elif isinstance(raw_hdrs, dict):
            b_req_hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
        else:
            continue
        b_body_ok, b_req_body = _request_body_full(rec)
        if not b_body_ok:
            continue
        rh_d = _decode_rec_head(rec)
        b_body_text = str(rec.get("evidence_body") or rh_d.get("body_head") or "")
        if _waf_decision(b_status, b_body_text).startswith("waf_blocked"):
            continue
        ref_str = str(ev_ref or rec.get("evidence_ref") or "").strip()
        if not ref_str:
            continue
        cand = {
            "actor": str(rec.get("identity_used") or "anonymous").strip(),
            "method": str(rec.get("method") or parsed_args.get("method") or "GET").strip().upper(),
            "url": str(rec.get("url") or parsed_args.get("url") or "").strip(),
            "status": b_status,
            "ref": ref_str,
            "request_headers": b_req_hdrs,
            "request_body": b_req_body,
            "auth_presented": b_presented if isinstance(b_presented, dict) else None,
            "waf_blocked": False,
            "headers": {str(k).lower(): str(v) for k, v in (rh_d.get("headers") or {}).items()} if isinstance(rh_d.get("headers"), dict) else {},
            "body": str(rec.get("evidence_body") or ""),
        }
        ok, _ = _sa.s1_baseline_comparable(
            cand, principal=actor_u, req_method=method_u, req_url=req_url,
            req_hdrs=req_headers, req_body=req_body, req_auth_presented=auth_presented,
            require_bypass_header=False,
        )
        if ok:
            return cand
    return None


def _build_http_assertion_context(task, rec, *, identity_used, identity_rec, auth_mode, request,
                                  status, body, baseline, extra, default_baseline_factory):
    """Build HTTP assertion inputs from the selected identity and the audited request/response."""
    resolved = auth.resolve_principal(identity_rec or {})
    rh_str = str(rec.get("result_head") or "")
    rh_dec = _checklist._decode_result_head(rh_str) or _checklist._partial_head_fields(rh_str) or {}
    resp_headers = {}
    if isinstance(rec.get("resp_headers"), dict):
        resp_headers.update({str(k).lower(): str(v) for k, v in rec["resp_headers"].items() if v is not None})
    if isinstance(rh_dec.get("headers"), dict):
        for k, v in rh_dec["headers"].items():
            if v is not None:
                resp_headers.setdefault(str(k).lower(), str(v))
    for hk, rk in (("location", "location"), ("server", "server"), ("x-powered-by", "powered_by")):
        if rh_dec.get(rk) and hk not in resp_headers:
            resp_headers[hk] = str(rh_dec[rk])
    # 按记录自身、result_head、响应头顺序取 MIME，缺失时由正文推断。
    resp_content_type = str(
        rec.get("content_type")
        or rh_dec.get("content_type")
        or resp_headers.get("content-type")
        or "")
    extra_copy = dict(extra) if isinstance(extra, dict) else {}
    diff_arg = extra_copy.pop("differential", None)
    snaps_arg = extra_copy.pop("snapshots", None)
    assertion_context = evidence_assert.build_assertion_context(
        task=task,
        actor=l2_primitives._actor_from_resolved(identity_used, resolved, auth_mode),
        request=request,
        response={
            "status": None if status == -1 else status,
            "headers": resp_headers,
            "set_cookies": [],
            "content_type": resp_content_type,
            "body": body,
        },
        baseline=baseline,
        differential=diff_arg,
        snapshots=snaps_arg,
        extra=extra_copy or None,
    )
    return l2_primitives._enrich_assertion_context(
        assertion_context,
        task,
        default_baseline_factory=default_baseline_factory,
        baseline_enabled=_confidentiality_baseline_enabled(),
        profile=getattr(_TASK_LOCAL, "profile", None),
        flag_regex=getattr(_TASK_LOCAL, "flag_regex", None),
    )


def _extract_rec_response_length(rec) -> int | None:
    """从审计记录的 result_head.length 或完整未截断 evidence_body 恢复真实响应字节/字符长度。"""
    if not isinstance(rec, dict):
        return None
    dec = _decode_rec_head(rec)
    ln = dec.get("length")
    if isinstance(ln, int) and not isinstance(ln, bool) and ln >= 0:
        return ln
    ev = rec.get("evidence_body")
    if isinstance(ev, str) and ev:
        return len(ev)
    return None


def _decode_rec_head(rec):
    rh = rec.get("result_head") if isinstance(rec, dict) and isinstance(rec.get("result_head"), str) else ""
    return _checklist._decode_result_head(rh) or _checklist._partial_head_fields(rh) or {}


def _clean_audit_ref(ref):
    s = str(ref or "").strip()
    return "" if (not s or confidentiality._GT_FORBIDDEN_RE.search(s)) else s


def _unpack_prior_records(prior_records):
    out = []
    for item in prior_records or ():
        if isinstance(item, (tuple, list)) and len(item) >= 2 and isinstance(item[1], dict):
            ref = str(item[2]).strip() if len(item) >= 3 and item[2] else ""
            pres = item[3] if len(item) >= 4 and isinstance(item[3], dict) else None
            out.append((item[1], ref, pres))
        elif isinstance(item, dict):
            out.append((item, str(item.get("evidence_ref") or "").strip(), None))
    return out


def _parse_rec_args_dict(rec):
    raw_args = rec.get("args")
    if isinstance(raw_args, dict):
        return dict(raw_args)
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            obj = json.loads(raw_args)
        except (TypeError, ValueError, RecursionError):
            return {}
        return dict(obj) if isinstance(obj, dict) else {}
    return {}


def _sorted_url_query(u):
    try:
        return tuple(sorted(urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query, keep_blank_values=True)))
    except ValueError:
        return ()


def _write_matches_readback_path(task, task_ep, ep_origin, p_rec, p_url, p_st, req_path, *, allow_parent=False):
    ep_path = contracts.url_path(task_ep).rstrip("/") or "/"
    ep_segs = [s for s in ep_path.split("/") if s]
    ep_ids = {s for s in ep_segs if contracts.looks_like_object_id(s)}
    ep_leaf = next((s.lower() for s in reversed(ep_segs) if not contracts.looks_like_object_id(s)), "")
    req_segs = [s for s in req_path.split("/") if s]
    req_ids = {s for s in req_segs if contracts.looks_like_object_id(s)}
    explicit_rb, _ = contracts.resolve_explicit_readback_urls(task, task_ep)
    inferred_rb = l2_primitives._infer_readback_url(task, task_ep)
    static_rb_paths = {
        contracts.url_path(u).rstrip("/") or "/"
        for u in list(explicit_rb) + ([inferred_rb] if inferred_rb else []) + [task_ep.split("?", 1)[0]]
        if u and contracts.url_origin(u) == ep_origin
    }
    p_dec = _decode_rec_head(p_rec)
    resp_hdrs = p_dec.get("headers") if isinstance(p_dec.get("headers"), dict) else {}
    if p_dec.get("location") and "location" not in {k.lower() for k in resp_hdrs}:
        resp_hdrs = dict(resp_hdrs, Location=p_dec["location"])
    p_body = str(p_rec.get("evidence_body") or p_dec.get("body") or p_dec.get("body_head") or "")
    resp_rb_paths = {
        contracts.url_path(u).rstrip("/") or "/"
        for u in l2_primitives.extract_response_readback_urls(p_url, status=p_st, headers=resp_hdrs, body=p_body)
    }
    same_obj_or_leaf = bool(
        (ep_ids and (ep_ids & req_ids))
        or (ep_leaf and len(ep_leaf) >= 3 and req_segs and req_segs[-1].lower() == ep_leaf)
    )
    is_parent = bool(allow_parent and req_path != "/" and ep_path.startswith(req_path + "/"))
    return req_path in resp_rb_paths or req_path in static_rb_paths or is_parent or same_obj_or_leaf


def _find_prior_get_snapshot(norm_prior, before_idx, ep_origin, req_path, req_url):
    req_q_norm = _sorted_url_query(req_url)
    for idx in range(before_idx, -1, -1):
        b_rec, b_ref, _ = norm_prior[idx]
        b_args = _parse_rec_args_dict(b_rec)
        if str(b_rec.get("method") or b_args.get("method") or "").upper() != "GET":
            continue
        b_url = str(b_rec.get("url") or b_args.get("url") or "").strip()
        if contracts.url_origin(b_url) != ep_origin or (contracts.url_path(b_url).rstrip("/") or "/") != req_path:
            continue
        if _sorted_url_query(b_url) != req_q_norm:
            continue
        b_st = contracts.extract_audit_status(b_rec)
        if isinstance(b_st, int) and 200 <= b_st < 300 and isinstance(b_rec.get("evidence_body"), str):
            return b_rec["evidence_body"], b_ref
    return None, ""


def _correlate_write_readback_record(task, rec, req_method, req_url, prior_records):
    """跨步写后回读关联（XSS 写步骤 + 写前/写后同源展示页回读）。"""
    if ATTACK_TO_KIND.get(task.get("attack")) != "xss":
        return None
    if str(task.get("method") or "GET").upper() not in contracts.WRITE_METHODS or req_method != "GET":
        return None
    task_ep = str(task.get("endpoint") or "")
    ep_origin = contracts.url_origin(task_ep)
    if not ep_origin or contracts.url_origin(req_url) != ep_origin or not prior_records:
        return None
    norm_prior = _unpack_prior_records(prior_records)
    if not norm_prior:
        return None
    req_path = contracts.url_path(req_url).rstrip("/") or "/"

    matched_write, matched_idx = None, -1
    for idx in range(len(norm_prior) - 1, -1, -1):
        p_rec, p_ref, _ = norm_prior[idx]
        p_method, p_url = str(p_rec.get("method") or "").upper(), str(p_rec.get("url") or "")
        p_st = contracts.extract_audit_status(p_rec)
        if p_method not in contracts.WRITE_METHODS or not p_url or not (isinstance(p_st, int) and 200 <= p_st < 400):
            continue
        if not _is_target_for_task(task, _endpoint_check(p_url, task_ep), method=p_method):
            continue
        p_args_raw = p_rec.get("args")
        p_args_str = json.dumps(p_args_raw, ensure_ascii=False) if isinstance(p_args_raw, dict) else str(p_args_raw or "")
        hit_payload = next((pl for pl in evidence_assert._args_payloads(p_args_str) if evidence_assert._extract_xss_fragments(pl)), "")
        if hit_payload and _write_matches_readback_path(task, task_ep, ep_origin, p_rec, p_url, p_st, req_path):
            matched_write, matched_idx = (p_ref, p_st, hit_payload), idx
            break
    if matched_write is None:
        return None
    w_ref, w_st, hit_payload = matched_write
    before_body, before_ref = _find_prior_get_snapshot(norm_prior, matched_idx - 1, ep_origin, req_path, req_url)
    if before_body is None:
        return None
    return {
        "write_readback": {
            "before_body": before_body,
            "after_body": rec.get("evidence_body"),
            "payload": hit_payload,
            "write_status": w_st,
            "readback_url": req_url,
            "content_type": str(_decode_rec_head(rec).get("content_type") or ""),
        },
        "paired_write_ref": w_ref,
        "paired_before_ref": before_ref,
    }


def _correlate_csrf_readback_record(task, rec, req_method, req_url, prior_records):
    """跨步关联 CSRF 写前 GET -> 跨站写 -> 写后 GET 状态归因。"""
    if ATTACK_TO_KIND.get(task.get("attack")) != "csrf":
        return None
    if str(task.get("method") or "POST").upper() not in contracts.WRITE_METHODS or req_method != "GET":
        return None
    task_ep = str(task.get("endpoint") or "")
    ep_origin = contracts.url_origin(task_ep)
    if not ep_origin or contracts.url_origin(req_url) != ep_origin or not prior_records:
        return None
    cur_st, after_body = contracts.extract_audit_status(rec), rec.get("evidence_body")
    if not (isinstance(cur_st, int) and 200 <= cur_st < 300 and isinstance(after_body, str)):
        return None
    norm_prior = _unpack_prior_records(prior_records)
    if len(norm_prior) < 2:
        return None
    req_path = contracts.url_path(req_url).rstrip("/") or "/"

    matched_write, matched_idx = None, -1
    for idx in range(len(norm_prior) - 1, -1, -1):
        p_rec, p_ref, p_pres = norm_prior[idx]
        if p_rec.get("args_truncated") is True:
            continue
        p_args = _parse_rec_args_dict(p_rec)
        p_method = str(p_rec.get("method") or p_args.get("method") or "").upper()
        p_url = str(p_rec.get("url") or p_args.get("url") or "").strip()
        p_st = contracts.extract_audit_status(p_rec)
        if p_method not in contracts.WRITE_METHODS or not p_url or not (isinstance(p_st, int) and 200 <= p_st < 400):
            continue
        if not _is_target_for_task(task, _endpoint_check(p_url, task_ep), method=p_method):
            continue
        p_hdrs = p_args.get("headers") if isinstance(p_args.get("headers"), dict) else {}
        hdr_low = {str(k).lower(): str(v).strip() for k, v in p_hdrs.items() if isinstance(v, str)}
        x_hdr = hdr_low.get("origin") or hdr_low.get("referer") or ""
        if not x_hdr or contracts.url_origin(x_hdr) == ep_origin:
            continue
        if _write_matches_readback_path(task, task_ep, ep_origin, p_rec, p_url, p_st, req_path, allow_parent=True):
            matched_write, matched_idx = (p_rec, p_ref, p_pres), idx
            break
    if matched_write is None:
        return None
    w_rec, w_ref, w_pres = matched_write
    before_body, before_ref = _find_prior_get_snapshot(norm_prior, matched_idx - 1, ep_origin, req_path, req_url)
    if before_body is None:
        return None
    return {
        "write_rec": w_rec,
        "write_presented": w_pres,
        "snapshots": {"before_raw": before_body, "after_raw": after_body},
        "paired_write_ref": _clean_audit_ref(w_ref),
        "paired_before_ref": _clean_audit_ref(before_ref),
    }


_SQLI_CLEAN_DISQUALIFY_RE = re.compile(r"(?:--|/\*|\bUNION\b|\bSLEEP\s*\(|\bPG_SLEEP\s*\(|\bWAITFOR\b)", re.I)


def _extract_sqli_step_entry(rec, step_ref: str):
    if not isinstance(rec, dict) or rec.get("args_truncated") is True:
        return None
    if rec.get("event") not in (None, "tool_call") or rec.get("tool") not in (None, "http_request"):
        return None
    st = contracts.extract_audit_status(rec)
    if not (isinstance(st, int) and st > 0):
        return None
    p_args = _parse_rec_args_dict(rec)
    m_u = str(rec.get("method") or p_args.get("method") or "GET").strip().upper()
    raw_u = str(rec.get("url") or p_args.get("url") or "").strip()
    if not raw_u:
        return None
    origin = contracts.url_origin(raw_u)
    if not origin:
        return None
    try:
        sp = urllib.parse.urlsplit(raw_u)
    except ValueError:
        return None
    base_u = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", "", ""))
    kv: dict[str, str] = {}
    for qk, qv in urllib.parse.parse_qsl(sp.query, keep_blank_values=True):
        if qk:
            kv[f"q:{qk}"] = qv

    b_ok, b_full = _request_body_full(rec)
    b_raw = b_full if b_ok else _request_body(rec)
    if isinstance(b_raw, dict):
        for bk, bv in b_raw.items():
            if not isinstance(bv, (dict, list)):
                kv[f"b:{bk}"] = "" if bv is None else str(bv)
    elif isinstance(b_raw, str) and b_raw.strip():
        s = b_raw.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                b_obj = json.loads(s)
            except ValueError:
                b_obj = None
            if isinstance(b_obj, dict):
                for bk, bv in b_obj.items():
                    if not isinstance(bv, (dict, list)):
                        kv[f"b:{bk}"] = "" if bv is None else str(bv)
        elif "=" in s and not s.startswith("--"):
            for fk, fv in urllib.parse.parse_qsl(s, keep_blank_values=True):
                if fk:
                    kv[f"b:{fk}"] = fv
    if not kv:
        return None

    rh_d = _decode_rec_head(rec)
    resp_hdrs = (
        {str(k).lower(): str(v) for k, v in (rh_d.get("headers") or {}).items()}
        if isinstance(rh_d.get("headers"), dict) else {}
    )
    resp_ct = str(rec.get("content_type") or rh_d.get("content_type") or resp_hdrs.get("content-type") or "")
    sc_raw = str(resp_hdrs.get("set-cookie") or "")
    issued_sess = False
    if sc_raw:
        import slot_asserts as _sa_sq
        issued_sess = any(
            pc and pc.get("name") and pc["name"].lower() not in _sa_sq._NON_SESSION_COOKIES and pc.get("value")
            for pc in (_sa_sq._parse_set_cookie(part) for part in _sa_sq._split_set_cookie_header(sc_raw))
        )
    return {
        "method": m_u,
        "base_url": base_u,
        "url": raw_u,
        "kv": kv,
        "status": st,
        "body": str(rec.get("evidence_body") or ""),
        "content_type": resp_ct,
        "headers": resp_hdrs,
        "issued_session_cookie": issued_sess,
        "ref": _clean_audit_ref(step_ref),
    }


def _classify_sqli_param_val(val: str, *, allow_and_tautology: bool = False) -> str | None:
    s = str(val or "")
    if allow_and_tautology:
        if evidence_assert._SQLI_BOOL_CONTRADICTION_RE.search(s):
            return "ctl"
        if evidence_assert._SQLI_BOOL_TAUTOLOGY_RE.search(s):
            return "inj"
    else:
        if evidence_assert._SQLI_FALSE_PRED_RE.search(s):
            return "ctl"
        if evidence_assert._SQLI_TRUE_PRED_RE.search(s):
            return "inj"
    if not _SQLI_CLEAN_DISQUALIFY_RE.search(s) and "'" not in s and '"' not in s:
        return "base"
    return None


def _correlate_sqli_differential_record(task, rec, req_method, req_url, prior_records):
    """将同任务模型已执行的单参数布尔差分三元组（或双代数布尔对五元组）关联入 differential。"""
    if ATTACK_TO_KIND.get(task.get("attack")) != "sqli" or not prior_records:
        return None
    ep_chk = _endpoint_check(req_url, task.get("endpoint"))
    if not _is_target_for_task(task, ep_chk, method=req_method):
        return None

    cur_ref = str(rec.get("evidence_ref") or "").strip()
    cur_ent = _extract_sqli_step_entry(rec, cur_ref)
    if cur_ent is None:
        return None

    norm_prior = _unpack_prior_records(prior_records)
    prior_ents = []
    for p_rec, p_ref, _p_pres in norm_prior:
        pe = _extract_sqli_step_entry(p_rec, p_ref)
        if pe is not None and pe["method"] == cur_ent["method"] and pe["base_url"] == cur_ent["base_url"]:
            prior_ents.append(pe)
    if len(prior_ents) < 2:
        return None

    for p_key, cur_val in cur_ent["kv"].items():
        cur_role = _classify_sqli_param_val(cur_val, allow_and_tautology=True)
        if cur_role not in ("inj", "ctl"):
            continue
        cur_siblings = {k: v for k, v in cur_ent["kv"].items() if k != p_key}
        # 若存在其余兄弟字段（如登录口令字段），要求其余字段非空且各步严格一致
        if cur_siblings and any(not str(v).strip() for v in cur_siblings.values()):
            continue
        inj_list = [dict(cur_ent, value=cur_val)] if cur_role == "inj" else []
        ctl_list = [dict(cur_ent, value=cur_val)] if cur_role == "ctl" else []
        base_e = None
        for pe in reversed(prior_ents):
            if set(pe["kv"].keys()) != set(cur_ent["kv"].keys()):
                continue
            pe_siblings = {k: v for k, v in pe["kv"].items() if k != p_key}
            if pe_siblings != cur_siblings:
                continue
            pv = pe["kv"][p_key]
            p_role = _classify_sqli_param_val(pv, allow_and_tautology=True)
            if p_role == "base" and base_e is None:
                base_e = dict(pe, value=pv)
            elif p_role == "inj" and all(pv != x["value"] for x in inj_list) and len(inj_list) < 2:
                inj_list.append(dict(pe, value=pv))
            elif p_role == "ctl" and all(pv != x["value"] for x in ctl_list) and len(ctl_list) < 2:
                ctl_list.append(dict(pe, value=pv))
            if base_e is not None and len(inj_list) >= 2 and len(ctl_list) >= 2:
                break
        if base_e is not None and inj_list and ctl_list:
            inj_e = inj_list[0]
            ctl_e = ctl_list[0]
            strict_or_pair = bool(
                evidence_assert._SQLI_TRUE_PRED_RE.search(str(inj_e.get("value") or ""))
                and evidence_assert._SQLI_FALSE_PRED_RE.search(str(ctl_e.get("value") or ""))
            )
            has_dual = len(inj_list) >= 2 and len(ctl_list) >= 2
            if not strict_or_pair and not has_dual:
                continue
            other_ref = inj_e["ref"] if cur_role == "ctl" else ctl_e["ref"]
            disp_param = p_key.split(":", 1)[1] if ":" in p_key else p_key
            diff_out = {
                "param": disp_param,
                "same_sibling_fields": True,
                "boolean_pair_verified": strict_or_pair,
                "baseline": base_e,
                "injected": inj_e,
                "control": ctl_e,
            }
            if has_dual:
                diff_out["injected2"] = inj_list[1]
                diff_out["control2"] = ctl_list[1]
            return {
                "differential": diff_out,
                "eval_body": inj_e["body"],
                "eval_status": inj_e["status"],
                "paired_write_ref": other_ref,
                "paired_before_ref": base_e["ref"],
            }
    return None


_MULTIPART_FILE_RE = re.compile(
    r'Content-Disposition:\s*form-data;\s*name="([^"]{1,64})";\s*filename="([^"]{1,128})"(?:\r?\n[^\r\n]*)*?\r?\n\r?\n([\s\S]{1,4096}?)\r?\n--',
    re.I,
)


def _extract_upload_file_entries(p_rec, p_args) -> list[tuple[str, str, str]]:
    """从上传写请求审计记录提取 [(field_name, filename, content)]，兼容结构化 files= 与原始 multipart 正文。"""
    entries: list[tuple[str, str, str]] = []
    files_obj = p_args.get("files") if isinstance(p_args, dict) else None
    if isinstance(files_obj, dict):
        for raw_k, spec in files_obj.items():
            fld = str(raw_k or "").strip()
            if not fld:
                continue
            fname = f"{fld}.txt"
            fcontent = ""
            if isinstance(spec, dict):
                if spec.get("filename") is not None:
                    fname = str(spec.get("filename") or "").strip()
                raw_c = spec.get("content")
                if isinstance(raw_c, str):
                    fcontent = raw_c.strip()
            elif isinstance(spec, (list, tuple)) and len(spec) in (2, 3):
                fname = str(spec[0] or "").strip()
                if isinstance(spec[1], str):
                    fcontent = spec[1].strip()
            elif isinstance(spec, str):
                fcontent = spec.strip()
            if fname and fcontent:
                entries.append((fld, fname, fcontent))
    if not entries:
        b_ok, b_full = _request_body_full(p_rec)
        m = _MULTIPART_FILE_RE.search(str(b_full if b_ok else (_request_body(p_rec) or "")))
        if m:
            fld, fname, fcontent = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
            if fname and fcontent:
                entries.append((fld, fname, fcontent))
    return entries


def _correlate_upload_readback_record(task, rec, req_method, req_url, prior_records):
    """跨步关联模型自主执行的 multipart 文件上传 + 同源文件名直读回验。"""
    if ATTACK_TO_KIND.get(task.get("attack")) != "upload":
        return None
    if str(task.get("method") or "POST").upper() not in contracts.WRITE_METHODS or req_method != "GET" or not prior_records:
        return None
    task_ep = str(task.get("endpoint") or "")
    ep_origin = contracts.url_origin(task_ep)
    if not ep_origin or contracts.url_origin(req_url) != ep_origin:
        return None
    cur_st, after_body = contracts.extract_audit_status(rec), rec.get("evidence_body")
    if not (isinstance(cur_st, int) and 200 <= cur_st < 300 and isinstance(after_body, str) and after_body):
        return None

    req_path = contracts.url_path(req_url).rstrip("/")
    for p_rec, p_ref, _ in reversed(_unpack_prior_records(prior_records)):
        if p_rec.get("args_truncated") is True:
            continue
        p_args = _parse_rec_args_dict(p_rec)
        p_method = str(p_rec.get("method") or p_args.get("method") or "").upper()
        p_url = str(p_rec.get("url") or p_args.get("url") or "").strip()
        p_st = contracts.extract_audit_status(p_rec)
        if p_method not in contracts.WRITE_METHODS or not p_url or not (isinstance(p_st, int) and 200 <= p_st < 400):
            continue
        if not _is_target_for_task(task, _endpoint_check(p_url, task_ep), method=p_method):
            continue
        for fld_name, fname, fcontent in _extract_upload_file_entries(p_rec, p_args):
            if not fname or not req_path.lower().endswith("/" + fname.lower()):
                continue
            token = next((ln.strip() for ln in fcontent.splitlines() if len(ln.strip()) >= 6), "")
            if not token or token not in after_body:
                continue
            cur_dec = _decode_rec_head(rec)
            cur_hdrs = {str(k).lower(): str(v) for k, v in (cur_dec.get("headers") or {}).items()} if isinstance(cur_dec.get("headers"), dict) else {}
            return {
                "upload_probe": {
                    "write_status": p_st,
                    "write_accepted": True,
                    "readback_status": cur_st,
                    "marker": token,
                    "filename": fname,
                    "file_field": fld_name,
                    "readback_url": req_url,
                    "readback_content_type": str(rec.get("content_type") or cur_dec.get("content_type") or cur_hdrs.get("content-type") or ""),
                    "readback_content_disposition": str(cur_hdrs.get("content-disposition") or ""),
                },
                "paired_write_ref": _clean_audit_ref(p_ref),
            }
    return None


def _collect_prior_reset_observations(req_url: str, prior_records) -> list[dict]:
    """从当前任务前序同源同路径 2xx 重置响应中提取已签发的 (account, token) 观测，供双发零熵恒等比对。"""
    if not prior_records or not req_url:
        return []
    req_origin = contracts.url_origin(req_url)
    req_path = contracts.url_path(req_url)
    if not req_origin or not req_path:
        return []
    out: list[dict] = []
    for p_rec, p_ref, _p_pres in _unpack_prior_records(prior_records):
        if p_rec.get("args_truncated") is True:
            continue
        p_st = contracts.extract_audit_status(p_rec)
        if not (isinstance(p_st, int) and 200 <= p_st < 300):
            continue
        p_args = _parse_rec_args_dict(p_rec)
        p_url = str(p_rec.get("url") or p_args.get("url") or "").strip()
        if not p_url or contracts.url_origin(p_url) != req_origin or contracts.url_path(p_url) != req_path:
            continue
        tok_field, tok_val = evidence_assert._extract_reset_token_from_body(
            str(p_rec.get("evidence_body") or ""), p_url,
        )
        if not tok_val:
            continue
        pb_ok, pb_full = _request_body_full(p_rec)
        p_body = pb_full if pb_ok else _request_body(p_rec)
        acct = evidence_assert._extract_requested_reset_account(
            p_rec.get("args"), {"request": {"body": p_body}},
        )
        out.append({"account": acct, "token": tok_val, "field": tok_field, "ref": p_ref})
    return out


def _xss_get_baseline_enabled():
    return os.environ.get("FX_XSS_GET_BASELINE", "1").strip() != "0"


def _find_clean_xss_get_baseline(prior_records, req_url):
    """在当前任务已执行的同路径 GET 记录中，查找请求参数不含任何 XSS 片段的 2xx 清洁响应作为基线。"""
    if not prior_records or not isinstance(req_url, str) or not req_url:
        return None
    req_origin = contracts.url_origin(req_url)
    if not req_origin:
        return None
    req_path = contracts.url_path(req_url)
    try:
        unquoted_req_path = urllib.parse.unquote(req_path)
    except Exception:                                            # noqa: BLE001
        unquoted_req_path = req_path
    if any(ch in unquoted_req_path for ch in ("<", ">", '"', "'")) or evidence_assert._extract_xss_fragments(unquoted_req_path):
        return None

    matched = None
    for rec, step_ref, _ in _unpack_prior_records(prior_records):
        if rec.get("event") not in (None, "tool_call") or rec.get("tool") not in (None, "http_request") or rec.get("args_truncated") is True:
            continue
        raw_args = rec.get("args")
        if raw_args in (None, ""):
            parsed_args = {}
        elif isinstance(raw_args, dict):
            parsed_args = raw_args
        elif isinstance(raw_args, str):
            try:
                parsed_args = json.loads(raw_args)
            except (TypeError, ValueError, RecursionError):
                continue
            if not isinstance(parsed_args, dict):
                continue
        else:
            continue
        if str(rec.get("method") or parsed_args.get("method") or "GET").strip().upper() != "GET":
            continue
        rec_status = contracts.extract_audit_status(rec)
        if not (isinstance(rec_status, int) and 200 <= rec_status < 300):
            continue
        rec_url_raw = rec.get("url") if rec.get("url") is not None else parsed_args.get("url")
        if not isinstance(rec_url_raw, str) or not rec_url_raw.strip():
            continue
        rec_url = rec_url_raw.strip()
        if contracts.url_origin(rec_url) != req_origin or contracts.url_path(rec_url) != req_path:
            continue
        try:
            q_pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(rec_url).query, keep_blank_values=True)
        except ValueError:
            continue
        param_vals = list(evidence_assert._args_payloads(dict(parsed_args, url=rec_url)))
        for body_k in ("data", "body"):
            bv = parsed_args.get(body_k)
            if bv not in (None, ""):
                param_vals.append(bv if isinstance(bv, str) else json.dumps(bv, ensure_ascii=False))
        if any(evidence_assert._extract_xss_fragments(f"{qk}={qv}") for qk, qv in q_pairs):
            continue
        for qk, qv in q_pairs:
            param_vals.extend((qk, qv))
        if any(isinstance(pv, str) and (any(ch in pv for ch in ("<", ">", '"', "'")) or evidence_assert._extract_xss_fragments(pv)) for pv in param_vals):
            continue
        hdr_map = parsed_args.get("headers") if isinstance(parsed_args.get("headers"), dict) else {}
        if any("<" in str(hv or "") or ">" in str(hv or "") or evidence_assert._extract_xss_fragments(str(hv or "")) for hv in hdr_map.values()):
            continue
        ev_body = rec.get("evidence_body")
        if not isinstance(ev_body, str):
            continue
        matched = {
            "url": rec_url,
            "method": "GET",
            "status": rec_status,
            "body": ev_body,
            "ref": _clean_audit_ref(step_ref or rec.get("evidence_ref")),
        }
    return matched


def _evaluate_http_assertion(task, rec, prior_records=None, auth_presented=None):
    """Evaluate HTTP assertion once so should_report_fn and attempt.assert_passed share one verdict."""
    kind = ATTACK_TO_KIND.get(task.get("attack"), "unknown")
    status = contracts.extract_audit_status(rec)
    _raw_ident = rec.get("identity_used")
    _invalid_ident = (_raw_ident is not None and not isinstance(_raw_ident, str))
    identity_used = _raw_ident.strip() if isinstance(_raw_ident, str) and _raw_ident.strip() else "anonymous"
    raw_args = rec.get("args")
    if isinstance(raw_args, dict):
        assertion_args = dict(raw_args)
    else:
        try:
            assertion_args = json.loads(raw_args or "{}")
        except (TypeError, ValueError, RecursionError):
            assertion_args = {}
    if not isinstance(assertion_args, dict):
        assertion_args = {}
    assertion_args["identity_used"] = identity_used

    req_url = str(rec.get("url") or assertion_args.get("url") or task.get("endpoint") or "")
    req_method = str(rec.get("method") or assertion_args.get("method")
                     or task.get("method") or "GET").upper()
    req_body_ok, req_body_full = _request_body_full(rec)
    req_body = req_body_full if req_body_ok else _request_body(rec)
    origin_u = contracts.url_origin(req_url)

    task_auth_local = getattr(_TASK_LOCAL, "auth", None)
    # 当前任务会话记录优先于全局快照且约束同源，不以旧角色覆盖本次任务核验。
    identity_rec = auth.select_identity_record(
        identity_used, task_auth=task_auth_local, auth_context=_AUTH_CONTEXT, origin=origin_u,
    )
    auth_mode = auth.auth_capability_summary(_AUTH_CONTEXT, origin_u)["mode"]
    req_headers = assertion_args.get("headers") if isinstance(assertion_args.get("headers"), dict) else {}
    req_cookies, presented_norm, session_cookie_names, session_cookie_flags, cookie_session = _actor_session_carrier(
        identity_used, identity_rec, req_url, req_headers, auth_presented=auth_presented,
    )
    extra = {
        "session_cookie_names": session_cookie_names,
        "session_cookie_flags": session_cookie_flags,
        "cookie_session": cookie_session,
    }
    if kind == "credential_in_asset" and rec.get("login_proof"):
        extra["login_proof"] = rec.get("login_proof")
    wr_corr = _correlate_write_readback_record(task, rec, req_method, req_url, prior_records)
    if wr_corr is not None:
        extra["write_readback"] = wr_corr["write_readback"]
    csrf_corr = _correlate_csrf_readback_record(task, rec, req_method, req_url, prior_records)
    if csrf_corr is not None:
        w_rec = csrf_corr["write_rec"]
        w_args = _parse_rec_args_dict(w_rec)
        w_ident_raw = w_rec.get("identity_used")
        w_ident = w_ident_raw.strip() if isinstance(w_ident_raw, str) and w_ident_raw.strip() else identity_used
        w_args["identity_used"] = w_ident
        w_url = str(w_rec.get("url") or w_args.get("url") or task.get("endpoint") or req_url)
        w_method = str(w_rec.get("method") or w_args.get("method") or task.get("method") or "POST").upper()
        wb_ok, wb_full = _request_body_full(w_rec)
        w_body = wb_full if wb_ok else _request_body(w_rec)
        w_hdrs = w_args.get("headers") if isinstance(w_args.get("headers"), dict) else {}
        w_id_rec = auth.select_identity_record(
            w_ident, task_auth=task_auth_local, auth_context=_AUTH_CONTEXT, origin=contracts.url_origin(w_url),
        )
        w_cookies, w_pres, w_sc_names, w_sc_flags, w_cookie_sess = _actor_session_carrier(
            w_ident, w_id_rec, w_url, w_hdrs, auth_presented=csrf_corr.get("write_presented"),
        )
        identity_used = w_ident
        identity_rec = w_id_rec
        assertion_args = w_args
        req_url = w_url
        req_method = w_method
        req_body = w_body
        req_headers = w_hdrs
        req_cookies = w_cookies
        presented_norm = w_pres
        extra.update({
            "session_cookie_names": w_sc_names,
            "session_cookie_flags": w_sc_flags,
            "cookie_session": w_cookie_sess,
            "snapshots": csrf_corr["snapshots"],
        })
    sqli_corr = _correlate_sqli_differential_record(task, rec, req_method, req_url, prior_records)
    if sqli_corr is not None:
        extra["differential"] = sqli_corr["differential"]
    up_corr = _correlate_upload_readback_record(task, rec, req_method, req_url, prior_records)
    if up_corr is not None:
        extra["upload_probe"] = up_corr["upload_probe"]
    if kind == "weak_reset_token" and prior_records:
        reset_obs = _collect_prior_reset_observations(req_url, prior_records)
        if reset_obs:
            extra["reset_observations"] = reset_obs
    login_baseline = None
    if kind == "auth_bypass":
        known_ids = []
        _id_lists = []
        if isinstance(task_auth_local, dict) and isinstance(task_auth_local.get("identities"), (list, tuple)):
            _id_lists.append(task_auth_local["identities"])
        if isinstance(_AUTH_CONTEXT, dict) and isinstance(_AUTH_CONTEXT.get("identities"), (list, tuple)):
            _id_lists.append(_AUTH_CONTEXT["identities"])
        for _id_pool in _id_lists:
            for _id_obj in _id_pool:
                if not isinstance(_id_obj, dict):
                    continue
                for _k in ("identity_id", "username"):
                    _v = _id_obj.get(_k)
                    if isinstance(_v, str) and _v.strip() and _v.strip().lower() != "anonymous":
                        known_ids.append(_v.strip())
        if known_ids:
            extra["known_identities"] = list(dict.fromkeys(known_ids))
        if prior_records:
            login_baseline = evidence_assert.find_login_negative_baseline(
                prior_records, req_method, req_url, req_body=req_body, req_args=assertion_args,
            )
    elif kind in ("func_authz", "unauth_access") and prior_records and _s1_same_task_baseline_enabled():
        if req_body_ok:
            login_baseline = _find_same_task_baseline(
                prior_records, req_method, req_url, identity_used,
                req_body=req_body_full, req_headers=req_headers, auth_presented=presented_norm,
            )
    elif (
        kind in ("xss", "verbose_error")
        and wr_corr is None
        and req_method == "GET"
        and prior_records
        and _xss_get_baseline_enabled()
    ):
        login_baseline = _find_clean_xss_get_baseline(prior_records, req_url)
    raw_body = csrf_corr["write_rec"].get("evidence_body") if csrf_corr is not None else rec.get("evidence_body")
    response_body = "" if kind == "xss" and not isinstance(raw_body, str) else str(raw_body or "")
    eval_status = contracts.extract_audit_status(csrf_corr["write_rec"]) if csrf_corr is not None else status
    eval_rh = str((csrf_corr["write_rec"] if csrf_corr is not None else rec).get("result_head") or "")
    if sqli_corr is not None:
        response_body = str(sqli_corr.get("eval_body") or response_body)
        if isinstance(sqli_corr.get("eval_status"), int):
            eval_status = sqli_corr["eval_status"]
    assertion_context = _build_http_assertion_context(
        task, (csrf_corr["write_rec"] if csrf_corr is not None else rec),
        identity_used=identity_used, identity_rec=identity_rec, auth_mode=auth_mode,
        request={"method": req_method, "url": req_url, "headers": req_headers, "cookies": req_cookies,
                 "auth_presented": presented_norm, "body": req_body},
        status=eval_status, body=response_body, baseline=login_baseline,
        extra=extra, default_baseline_factory=confidentiality.default_baseline,
    )
    if identity_rec is not None and "viewer" in assertion_context:
        assertion_context["viewer"]["claims_source"] = identity_rec.get("claims_source") or "l0_auth.json"
    if _invalid_ident:
        endpoint_check = _endpoint_check(rec.get("url"), task.get("endpoint"))
        endpoint_is_target = _is_target_for_task(task, endpoint_check, method=req_method)
        return {
            "kind": kind,
            "status": None if status == -1 else status,
            "identity_used": identity_used,
            "assertion_context": assertion_context,
            "passed": False,
            "reason": "审计身份字段类型非法，无法采信",
            "supported": False,
            "tier": None,
            "terminal": False,
            "missing": ["audit_identity_invalid"],
            "proposition": None,
            "endpoint_check": endpoint_check,
            "endpoint_is_target": endpoint_is_target,
            "assert_passed": False,
            "baseline_ref": "",
        }
    if status == -1:
        endpoint_check = _endpoint_check(rec.get("url"), task.get("endpoint"))
        endpoint_is_target = _is_target_for_task(task, endpoint_check, method=req_method)
        return {
            "kind": kind,
            "status": None,
            "identity_used": identity_used,
            "assertion_context": assertion_context,
            "passed": False,
            "reason": "审计状态码缺失、为空或截断，无法采信",
            "supported": False,
            "tier": None,
            "terminal": False,
            "missing": ["audit_status_invalid"],
            "proposition": None,
            "endpoint_check": endpoint_check,
            "endpoint_is_target": endpoint_is_target,
            "assert_passed": False,
            "baseline_ref": "",
        }
    if kind == "state_change" and (
        "before_body" not in assertion_args or "after_body" not in assertion_args
    ):
        endpoint_check = _endpoint_check(rec.get("url"), task.get("endpoint"))
        endpoint_is_target = endpoint_check["reason_code"] == "match"
        return {
            "kind": kind,
            "status": status,
            "identity_used": identity_used,
            "assertion_context": assertion_context,
            "passed": False,
            "reason": "状态变更单步请求，等待写后回读与前后快照比对",
            "supported": False,
            "tier": None,
            "terminal": False,
            "missing": ["等待写后回读与前后快照比对"],
            "proposition": None,
            "endpoint_check": endpoint_check,
            "endpoint_is_target": endpoint_is_target,
            "assert_passed": False,
        }
    if csrf_corr is None:
        req_method = str(rec.get("method") or assertion_args.get("method")
                         or task.get("method") or "GET").upper()
    verdict = evidence_assert.assess_evidence(
        kind, response_body,
        json.dumps(assertion_args), eval_status, eval_rh,
        context=assertion_context,
        proposition={
            "principal": identity_used,
            "action": req_method,
            "resource": (task.get("endpoint") if up_corr is not None else req_url),
        })
    endpoint_check = _endpoint_check(rec.get("url"), task.get("endpoint"))
    endpoint_is_target = _is_target_for_task(task, endpoint_check, method=req_method)
    if (
        wr_corr is not None
        or csrf_corr is not None
        or sqli_corr is not None
        or up_corr is not None
        or (bool(verdict.get("ctf_flag_matched")) and endpoint_check.get("reason_code") != "out_of_scope")
    ):
        endpoint_is_target = True
    authz_obs_in_scope = contracts.is_authz_observation_in_scope(task, endpoint_check, method=req_method)
    passed = bool(verdict.get("passed"))
    supported = bool(verdict.get("supported"))
    assert_passed = bool(passed and supported and endpoint_is_target)
    baseline_ref = ""
    if isinstance(login_baseline, dict):
        baseline_ref = str(login_baseline.get("ref") or login_baseline.get("evidence_ref") or "").strip()
    elif wr_corr is not None:
        baseline_ref = str(wr_corr.get("paired_before_ref") or "").strip()
    elif csrf_corr is not None:
        baseline_ref = str(csrf_corr.get("paired_before_ref") or "").strip()
    elif sqli_corr is not None:
        baseline_ref = str(sqli_corr.get("paired_before_ref") or "").strip()
    paired_write_ref = ""
    for _c_obj in (wr_corr, csrf_corr, sqli_corr, up_corr):
        if _c_obj is not None and _c_obj.get("paired_write_ref"):
            paired_write_ref = str(_c_obj.get("paired_write_ref") or "").strip()
            break
    xss_subtype = None
    if kind == "xss":
        if wr_corr is not None:
            xss_subtype = "stored"
        elif "dom" in str(verdict.get("reason") or "").lower():
            xss_subtype = "dom"
        else:
            xss_subtype = "reflected"
    return {
        "kind": kind,
        "status": status,
        "identity_used": identity_used,
        "assertion_context": assertion_context,
        "verdict": verdict,
        "tier": verdict.get("tier"),
        "authz_lane": verdict.get("authz_lane"),
        "authz_capped_to_t2": bool(verdict.get("authz_capped_to_t2")),
        "ctf_flag_matched": bool(verdict.get("ctf_flag_matched")),
        "ctf_flag_value": verdict.get("ctf_flag_value"),
        "terminal": bool(verdict.get("terminal")),
        "missing": list(verdict.get("missing") or []),
        "proposition": dict(verdict.get("proposition") or {}),
        "passed": passed,
        "reason": str(verdict.get("reason") or ""),
        "supported": supported,
        "endpoint_check": endpoint_check,
        "endpoint_is_target": endpoint_is_target,
        "authz_observation_in_scope": authz_obs_in_scope,
        "assert_passed": assert_passed,
        "baseline_ref": baseline_ref,
        "paired_write_ref": paired_write_ref,
        "xss_subtype": xss_subtype,
    }


def _assert_http_record(task, rec, prior_records=None, auth_presented=None):
    """Evaluate deterministic HTTP assertion using the exact attempt.assert_passed criteria."""
    return _evaluate_http_assertion(
        task, rec, prior_records=prior_records, auth_presented=auth_presented
    )["assert_passed"]


_HEALTHY_REPORT_OUTCOMES = frozenset({"skipped", "written"})


def _build_report_health(summary, report_mode):
    """Extract structured report health metadata from agent.run_job() return summary."""
    if not isinstance(summary, dict):
        return None
    outcome = summary.get("outcome")
    probe_status = summary.get("probe_status")
    fallback_outcome = summary.get("fallback_outcome")
    error = summary.get("error") or summary.get("abort_reason")
    incomplete = bool(summary.get("incomplete") or summary.get("status") == "incomplete")
    val = summary.get("validation") if isinstance(summary.get("validation"), dict) else {}
    if outcome is not None:
        healthy = (outcome in _HEALTHY_REPORT_OUTCOMES) and (not incomplete)
    else:
        healthy = not incomplete
    dropped_incomplete = int(summary.get("dropped_incomplete") or 0)
    malformed_entries = int(summary.get("malformed_entries") or 0)
    degraded = bool(summary.get("degraded") or dropped_incomplete > 0 or malformed_entries > 0)
    return {
        "report_mode": summary.get("report_mode") or report_mode,
        "healthy": healthy,
        "degraded": degraded,
        "status": summary.get("status") or ("incomplete" if incomplete else "complete"),
        "outcome": outcome,
        "probe_status": probe_status,
        "fallback_outcome": fallback_outcome,
        "error": error,
        "dropped_incomplete": dropped_incomplete,
        "malformed_entries": malformed_entries,
        "model_calls": summary.get("model_calls"),
        "model_seconds": summary.get("model_seconds"),
        "validation": {
            "checked": int(val.get("checked") or 0),
            "accepted": int(val.get("accepted") or 0),
            "rejected": int(val.get("rejected") or 0),
        },
    }


def _report_health_from_log(log_path):
    """Fallback extractor of report health from an L2 job log when attempts/finding are empty."""
    if not log_path or not os.path.isfile(log_path):
        return None
    try:
        recs = [rec for _ln, rec in state.read_jsonl_with_lineno(log_path)]
    except (OSError, UnicodeError):
        return None
    je = next((r for r in reversed(recs) if r.get("event") == "job_end"), None)
    if not je:
        return None
    fa = next((r for r in reversed(recs) if r.get("event") == "final_answer"), None) or {}
    outcome = je.get("outcome") or fa.get("minimal_outcome")
    status = je.get("status") or fa.get("status")
    if outcome is None and status is None:
        return None
    incomplete = bool(status == "incomplete" or fa.get("incomplete"))
    if outcome is not None:
        healthy = (outcome in _HEALTHY_REPORT_OUTCOMES) and (not incomplete)
    else:
        healthy = not incomplete
    val = fa.get("validation") if isinstance(fa.get("validation"), dict) else {}
    dropped_incomplete = int(je.get("dropped_incomplete") or 0)
    malformed_entries = int(je.get("malformed_entries") or fa.get("malformed_entries") or 0)
    degraded = bool(je.get("degraded") or fa.get("degraded") or dropped_incomplete > 0 or malformed_entries > 0)
    return {
        "report_mode": "l2_minimal" if (outcome is not None or fa.get("minimal")) else "full",
        "healthy": healthy,
        "degraded": degraded,
        "status": status or ("incomplete" if incomplete else "complete"),
        "outcome": outcome,
        "probe_status": je.get("probe_status") or fa.get("probe_status"),
        "fallback_outcome": je.get("fallback_outcome"),
        "error": je.get("abort_reason") or fa.get("abort_reason"),
        "dropped_incomplete": dropped_incomplete,
        "malformed_entries": malformed_entries,
        "model_calls": None,
        "model_seconds": je.get("model_seconds"),
        "validation": {
            "checked": int(val.get("checked") or 0),
            "accepted": int(val.get("accepted") or 0),
            "rejected": int(val.get("rejected") or 0),
        },
    }


def _resolve_rec_auth_presented(rec, captured, direct_idx, *, identity_hint="anonymous", fallback_hdrs=None):
    """单一真相源：按直接 http_request 与 run_verify_script 两条通路对齐解析实际出站认证摘要。"""
    if identity_hint == "anonymous":
        return _auth_presented()
    if isinstance(rec, dict) and rec.get("via") == "run_verify_script":
        raw_ap = rec.get("auth_presented")
        if isinstance(raw_ap, dict):
            sch = raw_ap.get("scheme")
            raw_cc = raw_ap.get("cookie_count")
            safe_cc = max(0, int(raw_cc)) if isinstance(raw_cc, int) and not isinstance(raw_cc, bool) else 0
            return {
                "has_authorization": bool(raw_ap.get("has_authorization")),
                "scheme": sch if sch in ("Bearer", "Basic", "api-key", "other") else None,
                "has_cookie": bool(raw_ap.get("has_cookie")),
                "cookie_count": safe_cc,
            }
        return _auth_presented(fallback_hdrs, identity_hint)
    if isinstance(captured, list) and direct_idx is not None and 0 <= direct_idx < len(captured):
        item = captured[direct_idx]
        if isinstance(item, dict):
            return dict(item)
    return _auth_presented(fallback_hdrs, identity_hint)


def _has_asserted_http(task, log_path):
    """Evaluate HTTP assertions on an L2 job log and return (wants_report, probe_status).

    probe_status distinguishes:
      - matched:         at least one http_request passed assertion
      - not_matched:     at least one http_request was scanned, none passed
      - no_http_records: readable log had zero http_request tool_call records
      - log_missing:     log_path is empty or file does not exist
      - log_unreadable:  file could not be read/decoded or contained malformed lines without a hit
    """
    if not log_path or not os.path.isfile(log_path):
        return False, "log_missing"
    http_records = 0
    direct_http_idx = 0
    bad_lines = 0
    seen_http = []
    try:
        with open(log_path, encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, 1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    bad_lines += 1
                    continue
                if not isinstance(rec, dict):
                    bad_lines += 1
                    continue
                if rec.get("event") != "tool_call":
                    continue
                if rec.get("tool") == "run_verify_script":
                    if _extract_verify_script_ctf_flag(
                        rec,
                        profile=str(getattr(_TASK_LOCAL, "profile", None) or ""),
                        flag_regex=getattr(_TASK_LOCAL, "flag_regex", None),
                    )[0]:
                        return True, "matched"
                    continue
                if rec.get("tool") != "http_request":
                    continue
                http_records += 1
                if rec.get("via") == "run_verify_script":
                    cur_direct_idx = None
                else:
                    cur_direct_idx = direct_http_idx
                    direct_http_idx += 1
                _cap_list = getattr(_TASK_LOCAL, "auth_attempts", None)
                _ap_rec = _resolve_rec_auth_presented(
                    rec, _cap_list, cur_direct_idx,
                    identity_hint=str(rec.get("identity_used") or "anonymous"),
                )
                if _assert_http_record(task, rec, prior_records=seen_http, auth_presented=_ap_rec):
                    return True, "matched"
                _inferred_rundir = os.path.dirname(os.path.dirname(os.path.abspath(log_path)))
                _norm_ref = state.normalize_evidence_ref(_inferred_rundir, log_path, lineno)
                seen_http.append((lineno, rec, _norm_ref, _ap_rec))
    except (OSError, UnicodeError):
        return False, "log_unreadable"
    if bad_lines > 0:
        return False, "log_unreadable"
    if http_records == 0:
        return False, "no_http_records"
    return False, "not_matched"


def _model_finding_target_matches(raw_target, task_endpoint):
    """校验模型自报 finding 的 target 是否指向当前任务被测端点。"""
    s = str(raw_target or "").strip()
    ep = str(task_endpoint or "").strip()
    if not s or not ep:
        return True
    s = re.sub(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+", "", s, flags=re.I).strip()
    s = s.split()[0] if s else ""
    if s.startswith("/"):
        p_ep = urllib.parse.urlsplit(ep)
        cand = urllib.parse.urlunsplit((p_ep.scheme, p_ep.netloc, "", "", "")) + s if p_ep.netloc else s
        return _endpoint_is_target(cand, ep)
    if re.match(r"^https?://", s, re.I):
        return _endpoint_is_target(s, ep)
    return True


def _read_anon_baseline_audited(rundir, url):
    """独立匿名 GET 基线请求并写入 harness.jsonl，返回状态/正文与真实物理行指针。"""
    resp = _isolated_request("GET", url, timeout=10)
    ev_ref, _ln, _ap = _audit_harness_event(
        rundir,
        method="GET",
        url=url,
        status=resp.status_code,
        body=resp.text,
        identity="anonymous",
        source="anon_baseline",
    )
    return {"status": resp.status_code, "body": resp.text, "evidence_ref": ev_ref}


def _make_guard_readback_fn(rundir, task):
    """构造写后回读函数，所有回读观测写入 harness.jsonl 并带物理行指针。
    统一复用 l2_primitives._infer_readback_url（底层委托 contracts.resolve_explicit_readback_urls），
    兼容 state_url 并对非容器 support_endpoints 安全兜底。
    """
    ep = task.get("endpoint") or ""
    rb_url = l2_primitives._infer_readback_url(task, ep)
    if not rb_url:
        return None

    def _rb():
        body, st, ref, _ap, _ln = _read_state_audited(rundir, rb_url)
        return {"url": rb_url, "status": st, "body": body, "evidence_ref": ref}

    return _rb


def _bound_snapshot(task):
    snapshot = getattr(_TASK_LOCAL, "state_before", None)
    if l2_primitives.is_bound_state_before(task, snapshot, getattr(_TASK_LOCAL, "auth", None)):
        return snapshot, None
    if snapshot is not None and str(task.get("attack") or "").strip().lower() == "state_change":
        return None, l2_primitives.SNAPSHOT_MISMATCH
    return None, None


def _state_gate_skip(task, code, why, identity):
    attempt = l2_primitives.gate_skip_attempt(
        _harness_attempt, task, code, why, source="state_change_gate_skipped", identity_used=identity,
    )
    attempt.update(counts_as_target_check=False, endpoint_is_target=False)
    return l2_primitives._project_assert_fields(attempt)


_extract_verify_script_ctf_flag = ctf_extract.extract_verify_script_ctf_flag
_log_contains_ctf_flag = ctf_extract.log_contains_ctf_flag


def _sync_working_memory_after_task(
    rundir, task, task_status, attempts, finding, log_path,
    *, profile: str = "blackbox", rounds_consumed: int = 0,
):
    """将本轮执行产出的参数提示、拦截特征、增量轮数与终止状态原子回写工作记忆。"""
    if not rundir or not isinstance(task, dict):
        return
    rid = state.root_task_id_of(task)
    if not rid:
        return
    wm_existing = state.get_task_working_memory(rundir, rid)
    if not task.get("focus_escalation") and wm_existing is None:
        return

    need_params = []
    filtered_clues = []
    for a in attempts or ():
        if not isinstance(a, dict):
            continue
        raw_np = a.get("need_params")
        if isinstance(raw_np, (list, tuple)):
            for np in raw_np:
                if isinstance(np, str) and np.strip() and np.strip() not in need_params:
                    need_params.append(np.strip())
        st = a.get("status")
        pf = str(a.get("primary_failure") or "")
        if st in (403, 406, 429) or pf == "waf_blocked":
            tag = f"http_{st}" if st else "waf_blocked"
            if tag not in filtered_clues:
                filtered_clues.append(tag)

    delta_used = max(0, int(rounds_consumed or 0))
    ctf_hit = (
        str(profile or "").lower() == "ctf"
        and isinstance(finding, dict)
        and bool(finding.get("ctf_flag_matched"))
    )
    ctf_continue = (
        str(profile or "").lower() == "ctf"
        and deep_verify.ctf_continue_on_safe_t3()
        and isinstance(finding, dict)
        and not finding.get("ctf_flag_matched")
        and str(task.get("attack") or "").strip().lower() in deep_verify.SUPPORTED_ATTACKS
    )
    if ctf_hit:
        next_status = "stopped_ctf_flag"
    elif (
        isinstance(finding, dict)
        and finding.get("tier") == evidence_assert.TIER_T3
        and task_status == "proven"
        and not ctf_continue
    ):
        next_status = "stopped_t3"
    else:
        next_status = "active"

    patch = {
        "endpoint": str(task.get("endpoint") or ""),
        "method": str(task.get("method") or "GET").upper(),
        "attack": str(task.get("attack") or "").lower(),
        "profile": _parsers.normalize_profile(profile),
        "status": next_status,
        "rounds_delta": delta_used,
    }
    if wm_existing is None:
        try:
            raw_fb = int(task.get("focus_rounds") or 16)
        except (TypeError, ValueError):
            raw_fb = 16
        patch["round_budget"] = max(4, min(25, raw_fb))
    if need_params:
        patch["known_params"] = need_params
    if filtered_clues:
        patch["filtered_chars"] = filtered_clues
    try:
        state.update_task_working_memory(rundir, rid, patch)
    except Exception as exc:                                      # noqa: BLE001
        try:
            state.append_jsonl_with_ref(
                rundir,
                os.path.join(rundir, "logs", "wm_errors.jsonl"),
                {
                    "ts": state.now(),
                    "event": "wm_sync_error",
                    "root_task_id": rid,
                    "task_id": str(task.get("task_id") or ""),
                    "error": f"{type(exc).__name__}: {auth.redact(str(exc))[:160]}",
                },
                set_evidence_ref=False,
            )
        except Exception:                                         # noqa: BLE001
            pass


def _with_task_attack_context(fn):
    import functools

    @functools.wraps(fn)
    def _wrapped(*args, **kwargs):
        task_arg = None
        if len(args) > 1 and isinstance(args[1], dict):
            task_arg = args[1]
        elif isinstance(kwargs.get("task"), dict):
            task_arg = kwargs.get("task")
        elif args and isinstance(args[0], dict):
            task_arg = args[0]
        prev = tools.set_task_attack((task_arg or {}).get("attack") if isinstance(task_arg, dict) else "")
        try:
            return fn(*args, **kwargs)
        finally:
            tools.set_task_attack(prev or "")

    return _wrapped


def _with_task_runtime_profile(fn):
    import functools

    @functools.wraps(fn)
    def _wrapped(rundir, task, rounds, known_findings=None, available_values=None):
        meta = state.read(rundir, "meta") or {}
        meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
        eff_prof = _parsers.normalize_profile(
            getattr(_TASK_LOCAL, "profile", None) or meta_cfg.get("profile") or "blackbox"
        )
        eff_freg = getattr(_TASK_LOCAL, "flag_regex", None)
        if eff_freg is None:
            eff_freg = meta_cfg.get("flag_regex")
        with _parsers.runtime_profile(eff_prof, flag_regex=eff_freg):
            return fn(rundir, task, rounds, known_findings=known_findings, available_values=available_values)

    return _wrapped


_SPECIALIST_BASE_ROUND_ATTACKS = frozenset({
    "sqli", "ssti", "cmdi", "xxe", "ssrf", "lfi", "path_traversal", "auth_bypass",
})


def _has_same_origin_xml_skeleton(rundir, endpoint: str) -> bool:
    if not (rundir and endpoint and state.site_blackboard_enabled()):
        return False
    try:
        bb = state.get_origin_blackboard(rundir, endpoint)
        return bool(isinstance(bb, dict) and bb.get("xml_skeletons"))
    except Exception:                                             # noqa: BLE001
        return False


def _is_high_value_specialist_task(rundir, task) -> bool:
    """判定是否为拥有可控输入载体或门控特征的 priority=1 主动技术/认证任务。"""
    if not isinstance(task, dict) or not budget.l2_adaptive_task_rounds_enabled():
        return False
    pr = task.get("priority")
    if not (isinstance(pr, int) and not isinstance(pr, bool) and pr == 1):
        return False
    atk = str(task.get("attack") or "").strip().lower()
    if atk not in _SPECIALIST_BASE_ROUND_ATTACKS:
        return False
    ep = str(task.get("endpoint") or "").strip()
    meth = str(task.get("method") or "GET").strip().upper()
    tpath = contracts.url_path(ep) if ep else ""
    if tpath and contracts.STATIC_EXT_RE.search(tpath):
        return False
    if atk == "auth_bypass":
        return True
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    file_fields_low = {
        str(ff).strip().lower()
        for ff in (rc.get("file_fields") or ())
        if isinstance(ff, str) and str(ff).strip()
    }
    has_file_up = bool(task.get("has_file_input") or rc.get("has_file_input") or file_fields_low)
    scalar_body_params = [
        bp for bp in (rc.get("body_params") or ())
        if isinstance(bp, str) and bp.strip().lower() not in file_fields_low
    ]
    xml_declared = bool(
        rc.get("accepts_xml") is True
        or "xml" in str(rc.get("content_type") or "").lower()
    )
    llm_planned_post = bool(meth == "POST" and str(task.get("source") or "") == "llm_plan")
    if atk == "xxe" and has_file_up and not xml_declared:
        return bool(llm_planned_post and _has_same_origin_xml_skeleton(rundir, ep))
    if task.get("focus_params") or task.get("need_params"):
        return True
    if rc.get("query_params") or scalar_body_params or xml_declared:
        return True
    if ep:
        try:
            if urllib.parse.urlsplit(ep).query:
                return True
        except ValueError:
            pass
    if rundir and ep and state.site_blackboard_enabled():
        try:
            bb = state.get_origin_blackboard(rundir, ep)
            if atk == "xxe" and meth == "POST" and not has_file_up and bb.get("xml_skeletons"):
                return True
            norm_tp = tpath.rstrip("/") or "/"
            cf_map = bb.get("carrier_fingerprints") if isinstance(bb.get("carrier_fingerprints"), dict) else {}
            if cf_map.get(f"{meth}|{norm_tp}"):
                return True
        except Exception:                                         # noqa: BLE001
            pass
    return False


@_with_task_runtime_profile
@_with_task_attack_context
def _run_identity_task(rundir, task, rounds, known_findings=None, available_values=None):
    """执行单个任务的 run_job，返回 (task_status, attempts, finding_or_None, error_or_None, log_path)。
    捕获单任务运行异常并隔离返回，避免中断其余任务。
    """
    meta = state.read(rundir, "meta") or {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    scope = meta.get("scope") or []
    scope_ports = meta_cfg.get("scope_ports") or None
    log_path = state.run_log_path(rundir, f"l2-{task['task_id']}")
    # 此入口也可独立调用，且 worker 当前身份可能与预热前不同。
    code, why = l2_primitives.state_change_write_gate_error(
        task, allow_probe=getattr(_TASK_LOCAL, "allow_state_probe", None),
    )
    if not code:
        _valid_sb, mismatch = _bound_snapshot(task)
        if mismatch:
            code, why = mismatch
    if code:
        actor = getattr(_TASK_LOCAL, "auth", None)
        identity = actor.get("identity_id") if isinstance(actor, dict) else None
        skip = _state_gate_skip(task, code, why, str(identity or "anonymous"))
        return "exhausted", [skip], None, code, log_path
    _atk_l = str(task.get("attack") or "").strip().lower()
    _is_a_tier = _atk_l in authz_queue.A_TIER_ATTACKS
    _focus_enabled = os.environ.get("FX_FOCUS_ESCALATION", "1").strip() != "0"
    _is_focus = bool(_focus_enabled and task.get("focus_escalation") is True and not _is_a_tier)
    _a_round_cap = None
    if evidence_assert.authz_force_human_enabled() and _is_a_tier:
        try:
            _a_cap = max(1, int(os.environ.get("FX_AUTHZ_EARLY_HANDOFF_ROUNDS", "2")))
        except ValueError:
            _a_cap = 2
        if _a_cap < rounds:
            _a_round_cap = _a_cap

    _bp = getattr(_TASK_LOCAL, "budget_policy", None)
    _is_hv_carrier = (not _is_focus) and _is_high_value_specialist_task(rundir, task)
    eff_rounds = budget.recommended_l2_task_rounds(
        rounds,
        is_focus=_is_focus,
        focus_rounds=task.get("focus_rounds") if _is_focus else None,
        budget_policy=_bp,
        high_value_carrier=_is_hv_carrier,
    )
    _focus_override = getattr(_TASK_LOCAL, "focus_round_budget_override", None)
    if _focus_override is not None:
        eff_rounds = max(1, min(eff_rounds, int(_focus_override)))

    _TASK_LOCAL.auth_attempts = []
    report_mode = os.environ.get("FX_L2_REPORT_MODE", L2_REPORT_MODE)
    should_report = ((lambda lp, _t=task: _has_asserted_http(_t, lp))
                     if report_mode == "l2_minimal" else None)

    import codeexec as _codeexec
    _allow_vs = bool(
        _is_focus and _codeexec.verify_script_enabled(explicit_allow=(task.get("allow_verify_script") is True))
    )
    if _allow_vs:
        tool_allowlist = list(L2_FOCUS_TOOL_ALLOWLIST)
    else:
        tool_allowlist = _l2_tool_allowlist()

    eff_profile = str(getattr(_TASK_LOCAL, "profile", None) or meta_cfg.get("profile") or "blackbox").strip().lower()
    if eff_profile not in ("blackbox", "ctf"):
        eff_profile = "blackbox"
    eff_flag_re = getattr(_TASK_LOCAL, "flag_regex", None)
    if eff_flag_re is None:
        eff_flag_re = meta_cfg.get("flag_regex")

    control_tracker = l2_guards.ControlChecklistTracker(task, _TASK_LOCAL.auth)
    anon_cache = {}

    def _cached_anon_baseline(u):
        key = str(u or "")
        if key not in anon_cache:
            try:
                anon_cache[key] = _read_anon_baseline_audited(rundir, key)
            except Exception:                                     # noqa: BLE001
                anon_cache[key] = None
        return anon_cache[key]

    _stop_seen_http = []

    def _stop_already_asserted(rec):
        _ap_rec = getattr(_TASK_LOCAL, "last_auth_presented", None)
        if not isinstance(_ap_rec, dict):
            _ap_rec = None
        ok_a = _assert_http_record(task, rec, prior_records=_stop_seen_http, auth_presented=_ap_rec)
        _step_no = len(_stop_seen_http) + 1
        _step_ref = str(rec.get("evidence_ref") or ("log:logs/live-%s#L%d" % (task.get("task_id") or "task", _step_no)))
        _stop_seen_http.append((_step_no, rec, _step_ref, _ap_rec))
        return ok_a

    stop_tracker = l2_guards.RepetitionStopTracker(
        task,
        rundir=rundir,
        readback_fn=_make_guard_readback_fn(rundir, task),
        anon_baseline_fn=_cached_anon_baseline,
        already_asserted_fn=_stop_already_asserted,
        state_before=_valid_sb,
    )

    def _completion_gate(lp, rno, max_r):
        _, p_stat = _has_asserted_http(task, lp)
        return control_tracker.check_completion(
            lp, rno, max_r,
            already_passed=(p_stat == "matched"),
            stop_triggered=(stop_tracker.stop_info is not None),
            has_external_readback=stop_tracker.has_readback_evidence,
            has_external_pre_snapshot=l2_guards._is_valid_readback_snapshot(_valid_sb),
        )

    _ie = getattr(_TASK_LOCAL, "interrupt_event", None)
    _a_rounds_seen = [0]
    if (_bp is not None and _bp.enabled) or _ie is not None or _a_round_cap is not None or _is_focus:
        def _brake_fn():
            _a_rounds_seen[0] += 1
            if _a_round_cap is not None and _a_rounds_seen[0] > _a_round_cap:
                return True
            if _ie is not None and _ie.is_set():
                return True
            if _is_focus and _a_rounds_seen[0] >= 2:
                if eff_profile == "ctf" and _log_contains_ctf_flag(log_path, profile="ctf", flag_regex=eff_flag_re):
                    return True
                if _has_asserted_http(task, log_path)[1] == "matched":
                    _ctf_extract_keep = (
                        eff_profile == "ctf"
                        and deep_verify.ctf_continue_on_safe_t3()
                        and str(task.get("attack") or "").strip().lower() in deep_verify.SUPPORTED_ATTACKS
                    )
                    if not _ctf_extract_keep:
                        return True
            if _bp is not None and _bp.enabled:
                if _bp.should_brake_in_flight():
                    return True
                if _is_focus:
                    _dyn_cap = budget.recommended_l2_task_rounds(
                        rounds,
                        is_focus=True,
                        focus_rounds=eff_rounds,
                        budget_policy=_bp,
                    )
                    if _a_rounds_seen[0] > _dyn_cap:
                        return True
            return False
    else:
        _brake_fn = None

    _prev_task_method = getattr(_TASK_LOCAL, "task_method", None)
    previous_task = getattr(_TASK_LOCAL, "write_gate_task", None)
    _TASK_LOCAL.task_method = str(task.get("method") or "").upper()
    _TASK_LOCAL.write_gate_task = task
    _oob_ep = getattr(_TASK_LOCAL, "oob_endpoint", None)
    _target_origin = contracts.url_origin(str(meta.get("target") or task.get("endpoint") or ""))
    try:
        # 传入指定端点，便于工具调用偏离时提示模型修正。
        def _invoke_job():
            job_kw = dict(
                target=task["endpoint"],
                goal=_make_goal(
                    task,
                    known_findings,
                    available_values,
                    rundir=rundir,
                    profile=eff_profile,
                    allow_verify_script=bool(_allow_vs),
                ),
                scope_hosts=scope,
                system_prompt_path=_resolve_l2_sys_prompt(),
                log_path=log_path,
                scope_wildcard=False,
                expected_endpoint=task.get("endpoint"),
                auth_context=_TASK_LOCAL.auth,
                tool_allowlist=tool_allowlist,
                report_mode=report_mode,
                should_report_fn=should_report,
                keep_system_static=_l2_static_sys(),
                completion_gate_fn=_completion_gate,
                post_tool_hook=stop_tracker.on_tool_result,
                round_brake_fn=_brake_fn,
            )
            if scope_ports:
                job_kw["scope_ports"] = scope_ports
            job_kw["max_rounds"] = eff_rounds
            with pathscan.l2_pathscan_budget_scope(True):
                return agent.run_job(**job_kw)

        if _allow_vs:
            import deep_verify as _deep_verify
            _raw_allow_sp = getattr(_TASK_LOCAL, "allow_state_probe", None)
            if _raw_allow_sp is None and "allow_state_probe" in meta_cfg:
                _raw_allow_sp = bool(meta_cfg.get("allow_state_probe"))
            _dv_ok, _dv_reason = _deep_verify.write_probe_allowed(
                task, _deep_verify.resolve_verify_mode(eff_profile), allow_probe=_raw_allow_sp,
            )
            _vs_write_gate_err = None if _dv_ok else str(_dv_reason or "state_change_probe_disabled")
            _eff_allow_sp = l2_primitives.resolve_state_probe_allowed(_raw_allow_sp)
            with tools.verify_script_context(
                authorized=True,
                oob_endpoint=_oob_ep,
                target_origin=_target_origin,
                rundir=rundir,
                profile=eff_profile,
                flag_regex=eff_flag_re,
                audit_log_path=log_path,
                task_method=str(task.get("method") or "GET").upper(),
                write_gate_error=_vs_write_gate_err,
                allow_state_probe=_eff_allow_sp,
                focus_extraction=bool(task.get("focus_extraction")),
            ):
                summary = _invoke_job()
        else:
            tools.clear_verify_script_context()
            summary = _invoke_job()
        _sync_identity_materials_from_tools()
    except Exception as e:                                        # noqa: BLE001
        return "error", [], None, f"{type(e).__name__}: {e}", log_path
    finally:
        _TASK_LOCAL.task_method = _prev_task_method
        _TASK_LOCAL.write_gate_task = previous_task
    if control_tracker.control_ids:
        control_tracker.evaluate_controls(
            log_path,
            has_external_readback=stop_tracker.has_readback_evidence,
            has_external_pre_snapshot=l2_guards._is_valid_readback_snapshot(_valid_sb),
        )
    _maybe_rewarm_l2_prefix(log_path, tool_allowlist, rundir=rundir)
    report_health = _build_report_health(summary, report_mode)

    kind = ATTACK_TO_KIND.get(task.get("attack"), "unknown")
    attempts = []
    seen_http = []
    direct_http_idx = 0
    for lineno, rec in state.read_jsonl_with_lineno(log_path):
        if rec.get("event") != "tool_call":
            continue
        if rec.get("tool") == "run_verify_script":
            vs_flag, vs_refs = _extract_verify_script_ctf_flag(
                rec, profile=eff_profile, flag_regex=eff_flag_re,
            )
            if vs_flag:
                _vs_ev_ref = state.normalize_evidence_ref(rundir, log_path, lineno)
                _all_vs_refs = [r for r in dict.fromkeys([_vs_ev_ref] + list(vs_refs)) if r]
                _vs_id = str(rec.get("identity_used") or "anonymous")
                _vs_reason = "run_verify_script 输出命中 CTF 旗帜正则（自证 C 档自动确认）"
                _vs_short = str(rec.get("evidence_body") or vs_flag)[:200]
                attempts.append({
                    "task_id": task["task_id"],
                    "attempt_no": len(attempts) + 1,
                    "identity_used": _vs_id,
                    "auth_presented": _auth_presented(None, _vs_id),
                    "auth_signal": "unknown",
                    "request": {"method": str(task.get("method") or "GET").upper(), "url": task.get("endpoint"), "body": None},
                    "response_short": f"200 · {_vs_short}",
                    "status": 200,
                    "assert_passed": True,
                    "assert_supported": True,
                    "assert_tier": evidence_assert.TIER_T3,
                    "authz_lane": evidence_assert.AUTHZ_LANE_C,
                    "ctf_flag_matched": True,
                    "ctf_flag_value": vs_flag,
                    "assert_terminal": True,
                    "assert_missing": [],
                    "assert_proposition": {
                        "principal": _vs_id,
                        "action": str(task.get("method") or "GET").upper(),
                        "resource": str(task.get("endpoint") or ""),
                        "expected": {
                            "decision": "deny",
                            "basis_kind": "ctf_flag",
                            "rule": "CTF 档位命中目标旗帜正则，自证高敏暴露",
                            "rule_ref": "profile://ctf/flag-regex",
                        },
                        "observed": _vs_reason,
                    },
                    "assert_reason": _vs_reason,
                    "endpoint_is_target": True,
                    "authz_observation_in_scope": False,
                    "waf_decision": "none",
                    "endpoint_check": {"matched": True, "reason_code": "match"},
                    "waf_evidence": None,
                    "assert_state": "passed",
                    "primary_failure": "none",
                    "counts_as_target_check": True,
                    "evidence_ref": _vs_ev_ref,
                    **({"evidence_refs": _all_vs_refs} if len(_all_vs_refs) > 1 else {}),
                    "log_path": log_path,
                    "outputs": {},
                    "used_derived_token": False,
                    "used_alg_none": False,
                    "need_params": [],
                    **({"report_health": dict(report_health)} if report_health is not None else {}),
                })
            continue
        if rec.get("tool") != "http_request":
            continue
        if rec.get("via") == "run_verify_script":
            cur_direct_idx = None
        else:
            cur_direct_idx = direct_http_idx
            direct_http_idx += 1
        identity_hint = rec.get("identity_used") or "anonymous"
        captured = _TASK_LOCAL.auth_attempts
        _rec_request = rec.get("request") if isinstance(rec.get("request"), dict) else {}
        _fallback_hdrs = _rec_request.get("headers") if isinstance(_rec_request.get("headers"), dict) else None
        if _fallback_hdrs is None and isinstance(rec.get("args"), str) and rec.get("args"):
            try:
                _parsed_args = json.loads(rec["args"])
                if isinstance(_parsed_args, dict) and isinstance(_parsed_args.get("headers"), dict):
                    _fallback_hdrs = _parsed_args["headers"]
            except ValueError:
                pass
        presented = _resolve_rec_auth_presented(
            rec, captured, cur_direct_idx,
            identity_hint=identity_hint,
            fallback_hdrs=_fallback_hdrs,
        )
        ev = _evaluate_http_assertion(task, rec, prior_records=seen_http, auth_presented=presented)
        _cur_ev_ref = state.normalize_evidence_ref(rundir, log_path, lineno)
        seen_http.append((lineno, rec, _cur_ev_ref, presented))
        status = ev["status"]
        identity_used = ev["identity_used"]
        assertion_context = ev["assertion_context"]
        passed, reason, supported = ev["passed"], ev["reason"], ev["supported"]
        tier = ev.get("tier")
        endpoint_check = ev["endpoint_check"]
        endpoint_is_target = ev["endpoint_is_target"]
        # 拦截判定使用保留的正文；缺失时回退到未做显示截断的 body_head。
        waf_body = rec.get("evidence_body")
        if not waf_body:
            rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
            dec = _checklist._decode_result_head(rh) or _checklist._partial_head_fields(rh)
            waf_body = dec.get("body_head") or ""
        if identity_used == "anonymous":
            presented = _auth_presented()
        auth_signal = _auth_signal(waf_body) if status == 401 else "unknown"
        attribution, contradiction = _auth_attribution(
            task, identity_used, presented, status, auth_signal)
        waf_decision = _waf_decision(status, waf_body)
        if not endpoint_is_target:
            assert_state = "not_evaluated"
        else:
            assert_state = evidence_assert.TIER_TO_ASSERT_STATE.get(tier)
            if assert_state is None:
                assert_state = ("insufficient_evidence" if supported else "not_evaluated")
        _is_target = endpoint_check["reason_code"] in ("match", "same_family")
        if attribution:
            primary_failure = attribution
        elif assert_state == "passed":
            primary_failure = "none"
        elif tier == evidence_assert.TIER_T2:
            primary_failure = "needs_validation"
        elif tier == evidence_assert.TIER_EXPLAINED:
            primary_failure = "explained"
        elif not _is_target:
            primary_failure = "target_mismatch"
        elif waf_decision.startswith("waf_blocked"):
            primary_failure = "waf_blocked"
        elif waf_decision == "forbidden":
            primary_failure = "forbidden"
        elif status == 401:
            primary_failure = "other"
        elif status == 404:
            primary_failure = "not_found"
        elif status == 200 and assert_state == "failed":
            primary_failure = (_bucket_by_reason(reason)
                               or "not_reflected")
        elif assert_state == "insufficient_evidence":
            primary_failure = "insufficient_evidence"
        elif assert_state == "not_evaluated":
            primary_failure = "insufficient_evidence"
        else:
            primary_failure = "other"

        rec_meta = (
            stop_tracker.records_meta[cur_direct_idx]
            if cur_direct_idx is not None and cur_direct_idx < len(stop_tracker.records_meta)
            else {}
        )
        obs_tag = rec_meta.get("obs_tag")
        extra_stop_fields = {}
        if obs_tag == "identical_to_anonymous":
            extra_stop_fields["obs_tag"] = "identical_to_anonymous"
            if rec_meta.get("anon_evidence_ref"):
                extra_stop_fields["anon_evidence_ref"] = rec_meta["anon_evidence_ref"]
            if not (passed and supported and endpoint_is_target):
                leak_body = str(rec_meta.get("body") or "") or waf_body
                leaked, leak_kind, leak_reason = l2_guards.assess_same_as_anon_leak(
                    leak_body, status, str(rec.get("result_head") or ""), str(rec.get("args") or "{}")
                )
                if leaked and endpoint_is_target:
                    passed = True
                    supported = True
                    tier = evidence_assert.TIER_T3
                    assert_state = "passed"
                    primary_failure = "none"
                    reason = leak_reason
                    ev["authz_lane"] = evidence_assert.AUTHZ_LANE_C
                    ev["authz_capped_to_t2"] = False
                    ev["missing"] = []
                    ev["terminal"] = True
                    ev["proposition"] = dict(ev.get("proposition") or {})
                    ev["proposition"]["observed"] = leak_reason
                    extra_stop_fields["leak_kind"] = leak_kind
                elif endpoint_is_target:
                    # 绝不写 benign：未能判定双侧泄露时如实保持 insufficient_evidence
                    assert_state = "insufficient_evidence"
                    primary_failure = "insufficient_evidence"

        _rec_req_hdrs = _request_headers(rec)
        attempts.append({
            "task_id": task["task_id"],
            "attempt_no": len(attempts) + 1,
            "identity_used": identity_used,
            "auth_presented": presented,
            "auth_signal": auth_signal,
            **({"auth_presented_contradiction": True} if contradiction else {}),
            **({"idor_relationship": assertion_context["idor_relationship"]}
               if kind == "idor" and "idor_relationship" in assertion_context else {}),
            "request": {
                "method": rec.get("method"), "url": rec.get("url"),
                "body": _request_body(rec),
                **({"headers": _rec_req_hdrs} if _rec_req_hdrs else {}),
            },
            "response_short": _response_short(rec),
            **({"response_length": _rec_rlen} if (_rec_rlen := _extract_rec_response_length(rec)) is not None else {}),
            "status": status,
            "assert_passed": bool(passed and supported and endpoint_is_target),
            "assert_supported": bool(supported),
            "assert_tier": tier,
            **({"authz_lane": ev["authz_lane"]} if ev.get("authz_lane") else {}),
            **({"authz_capped_to_t2": True} if ev.get("authz_capped_to_t2") else {}),
            **({"ctf_flag_matched": True} if ev.get("ctf_flag_matched") else {}),
            **({"ctf_flag_value": str(ev["ctf_flag_value"])} if ev.get("ctf_flag_value") else {}),
            "assert_terminal": bool(ev.get("terminal")) if tier is not None else False,
            "assert_missing": list(ev.get("missing") or []),
            "assert_proposition": dict(ev.get("proposition") or {}),
            "assert_reason": reason,
            "endpoint_is_target": endpoint_is_target,
            "authz_observation_in_scope": bool(ev.get("authz_observation_in_scope")),
            "waf_decision": waf_decision,
            "endpoint_check": endpoint_check,
            "waf_evidence": _waf_evidence(status, waf_body),
            "assert_state": assert_state,
            "primary_failure": primary_failure,
            "counts_as_target_check": endpoint_is_target,
            "evidence_ref": _cur_ev_ref,
            **({"baseline_ref": ev["baseline_ref"]} if ev.get("baseline_ref") else {}),
            **({"paired_write_ref": ev["paired_write_ref"]} if ev.get("paired_write_ref") else {}),
            **({"xss_subtype": ev["xss_subtype"]} if ev.get("xss_subtype") else {}),
            **({"evidence_refs": [r for r in dict.fromkeys((_cur_ev_ref, ev.get("paired_write_ref"), ev.get("baseline_ref"))) if r]}
               if (ev.get("baseline_ref") or ev.get("paired_write_ref")) else {}),
            "log_path": log_path,
            "outputs": _outputs.extract_from_record(
                rec, state.normalize_evidence_ref(rundir, log_path, lineno)),
            "used_derived_token": _used_derived(rec),
            "used_alg_none": _rec_alg_none(rec),
            "need_params": _l0._params_from_error(
                str(rec.get("evidence_body") or "")
                + str(rec.get("result_head") or "")),
            **extra_stop_fields,
            **({"report_health": dict(report_health)} if report_health is not None else {}),
        })

    if stop_tracker.stop_info and attempts:
        last_att = attempts[-1]
        sinfo = stop_tracker.stop_info
        last_att["stop_reason"] = sinfo.get("stop_reason")
        last_att.setdefault("obs_tag", sinfo.get("obs_tag"))
        if sinfo.get("evidence_refs"):
            last_att["stop_evidence_refs"] = list(sinfo["evidence_refs"])
        if sinfo.get("obs_tag") == "async_accepted_unsettled" and not last_att["assert_passed"]:
            last_att["assert_state"] = "insufficient_evidence"
            last_att["primary_failure"] = "insufficient_evidence"

    _sum_stop_reason = summary.get("stop_reason") if isinstance(summary, dict) else None
    _sum_gate_err = summary.get("control_gate_error") if isinstance(summary, dict) else None
    if attempts and (_sum_stop_reason == "post_tool_hook_error" or _sum_gate_err or control_tracker.last_missing):
        last_att = attempts[-1]
        if _sum_stop_reason == "post_tool_hook_error":
            last_att.setdefault("stop_reason", "post_tool_hook_error")
            last_att.setdefault("obs_tag", summary.get("obs_tag") or "guard_error")
        if _sum_gate_err:
            last_att["control_gate_error"] = _sum_gate_err
        if control_tracker.last_missing and not any(a["assert_passed"] for a in attempts):
            last_att["missing_controls"] = list(control_tracker.last_missing)
            if last_att.get("assert_state") != "passed":
                last_att["assert_state"] = "insufficient_evidence"
                last_att["primary_failure"] = "insufficient_evidence"

    task_status = "proven" if any(a["assert_passed"] for a in attempts) else "exhausted"

    finding = None
    negative = False
    if task_status == "proven":
        _passed = [a for a in attempts if a["assert_passed"]]
        hit, m_title, m_ev = _best_attempt_and_model_claim(_passed, log_path, task.get("endpoint"))
        _attack_label = ATTACK_LABELS.get(task.get("attack"), task.get("attack"))
        _assert_reason = str(hit.get("assert_reason") or "").strip()
        _raw_title = (
            m_title if m_title
            else ("%s：%s（%s）" % (_attack_label, task.get("endpoint"), _assert_reason[:80])
                  if _assert_reason else "%s：%s" % (_attack_label, task.get("endpoint")))
        )
        if _assert_reason and _assert_reason not in m_ev:
            _m_ev_out = ((m_ev[:420] + "\n[断言核验] " + _assert_reason) if m_ev else ("[断言核验] " + _assert_reason))[:600]
        else:
            _m_ev_out = m_ev[:600]
        _hit_flag_val = str(hit.get("ctf_flag_value") or "").strip()
        if _hit_flag_val and _hit_flag_val not in _m_ev_out:
            _m_ev_out = (
                f"{_m_ev_out[:440]}\n[CTF Flag] {_hit_flag_val}" if _m_ev_out else f"[CTF Flag] {_hit_flag_val}"
            )[:600]
        _is_anon_secret_leak = (
            hit.get("obs_tag") == "identical_to_anonymous" and bool(hit.get("leak_kind"))
        )
        _finding_attack = "unauth_access" if _is_anon_secret_leak else task.get("attack")
        _finding_refs = [
            r for r in dict.fromkeys((
                hit.get("evidence_ref"),
                *(hit.get("evidence_refs") or ()),
                hit.get("paired_write_ref"),
                hit.get("baseline_ref"),
                hit.get("anon_evidence_ref"),
            ))
            if r
        ]
        _hit_req_url = str((hit.get("request") or {}).get("url") or "").strip()
        finding = {
            "task_id": task["task_id"],
            "endpoint": task["endpoint"],
            **({"target": _hit_req_url} if hit.get("ctf_flag_matched") and _hit_req_url else {}),
            "attack": _finding_attack,
            **({"xss_subtype": hit["xss_subtype"]} if hit.get("xss_subtype") else {}),
            **({"source_task_attack": task.get("attack"), "evidence_kind": hit["leak_kind"]}
               if _is_anon_secret_leak else {}),
            "title": _title_with_components(_raw_title, task, attempts),
            "model_evidence": _m_ev_out,
            "request": hit["request"],
            "identity_used": hit["identity_used"],
            "response_short": hit["response_short"],
            "evidence_ref": hit["evidence_ref"],
            **({"evidence_refs": _finding_refs} if len(_finding_refs) > 1 or _is_anon_secret_leak else {}),
            "assert_passed": bool(hit["assert_passed"]),
            "assert_supported": True,
            "assert_reason": hit["assert_reason"],
            "tier": evidence_assert.TIER_T3,
            **({"authz_lane": hit["authz_lane"]} if hit.get("authz_lane") else {}),
            **({"ctf_flag_matched": True} if hit.get("ctf_flag_matched") else {}),
            **({"ctf_flag_value": _hit_flag_val} if _hit_flag_val else {}),
            "confidence": "confirmed",
            "proposition": dict(hit.get("assert_proposition") or {}),
            "missing": [],
            "outputs": _merge_attempt_outputs(attempts),
            **({"report_health": dict(report_health)} if report_health is not None else {}),
        }
        if _is_negative_claim(finding) and not finding.get("ctf_flag_matched"):
            negative = True
            for _a in _passed:
                _a["negative_claim"] = True
                _a["raw_assert_passed"] = True
                _a["assert_passed"] = False
                _a["assert_state"] = "failed"
                _a.pop("ctf_flag_matched", None)
                _a.pop("ctf_flag_value", None)
            task["negative_claim"] = True
            finding = None
            task_status = "exhausted"
        elif (task.get("attack") in ("auth_bypass", "unauth_access", "idor")
                and hit.get("used_derived_token")
                and hit.get("status") == 200):
            _resp_body = re.sub(r"^\d{3}\s*·\s*", "", str(hit.get("response_short") or ""))
            if len(_resp_body) >= 40:
                _used_alg_none = _attempt_alg_none(hit)
                if _used_alg_none or _is_known_non_admin_identity(hit.get("identity_used")):
                    finding["assert_passed"] = True
                    _new_reason = (
                        "用 alg:none 的无签名令牌访问成功" if _used_alg_none
                        else "用泄露密钥签的 admin 令牌访问成功")
                    finding["assert_reason"] = _new_reason
                    finding["title"] = (
                        ("接受 alg:none 的无签名 JWT —— 任意人可伪造身份越权：%s"
                         if _used_alg_none else
                         "用泄露的 JWT 密钥伪造 admin 令牌即可越权访问管理面：%s")
                        % str(task.get("endpoint") or ""))[:220]
                    _base_ev = re.sub(
                        r"\n?\[断言核验\].*$", "",
                        str(finding.get("model_evidence") or ""), flags=re.S
                    ).strip()
                    finding["model_evidence"] = (
                        (_base_ev[:420] + "\n[断言核验] " + _new_reason)
                        if _base_ev else ("[断言核验] " + _new_reason)
                    )[:600]
    elif _emit_t2_enabled():
        _t2_hits = [
            a for a in attempts
            if a.get("assert_tier") == evidence_assert.TIER_T2
            and a.get("endpoint_is_target") and a.get("evidence_ref")
            and (a.get("assert_missing") or [])
        ]
        if _t2_hits:
            hit, m_title, m_ev = _best_attempt_and_model_claim(_t2_hits, log_path, task.get("endpoint"))
            _missing = [str(x) for x in (hit.get("assert_missing") or []) if str(x).strip()]
            _attack_label = ATTACK_LABELS.get(task.get("attack"), task.get("attack"))
            _reason = str(hit.get("assert_reason") or "").strip()
            _raw_title = (
                m_title if m_title
                else "%s：%s（待核实：%s）" % (_attack_label, task.get("endpoint"), _missing[0][:60])
            )
            _m_ev_out = ((m_ev[:420] + "\n[待核实] " + _reason) if m_ev and _reason
                         else (m_ev or ("[待核实] " + _reason)))[:600]
            prop = dict(hit.get("assert_proposition") or {})
            prop.setdefault("principal", hit.get("identity_used") or "anonymous")
            prop.setdefault("action", str(task.get("method") or "GET").upper())
            prop.setdefault("resource", str(task.get("endpoint") or ""))
            prop.setdefault("expected", None)
            prop["observed"] = str(prop.get("observed") or _reason or hit.get("response_short") or "")
            _t2_refs = [r for r in dict.fromkeys(
                (hit.get("evidence_ref"), hit.get("baseline_ref"), hit.get("anon_evidence_ref"))) if r]
            finding = {
                "task_id": task["task_id"],
                "endpoint": task["endpoint"],
                "attack": task.get("attack"),
                "title": _title_with_components(_raw_title, task, attempts),
                "model_evidence": _m_ev_out,
                "request": hit["request"],
                "identity_used": hit["identity_used"],
                "response_short": hit["response_short"],
                "evidence_ref": hit["evidence_ref"],
                **({"evidence_refs": _t2_refs} if _t2_refs else {}),
                "tier": evidence_assert.TIER_T2,
                **({"authz_lane": hit["authz_lane"]} if hit.get("authz_lane") else {}),
                "confidence": "needs_validation",
                "review_state": "needs_confirm",
                "assert_passed": False,
                "assert_supported": True,
                "assert_reason": _reason,
                "missing": _missing,
                "proposition": prop,
                "outputs": _merge_attempt_outputs(attempts),
                **({"report_health": dict(report_health)} if report_health is not None else {}),
            }
            if _is_negative_claim(finding):
                finding = None
    if finding is None:
        for _mf in _model_findings(log_path):
            if not _model_finding_target_matches(_mf.get("target"), task.get("endpoint")):
                continue
            if _is_negative_claim(_mf):
                negative = True
                task["negative_claim"] = True
                if attempts:
                    attempts[-1]["negative_claim"] = True
                break
    if isinstance(summary, dict) and summary.get("rounds"):
        task["_last_rounds_used"] = int(summary.get("rounds") or 0)
    if rundir and log_path and state.site_blackboard_enabled():
        try:
            _settle_origin = contracts.url_origin(str(task.get("endpoint") or ""))
            if _settle_origin:
                _before_da = len(state.list_derived_artifacts(rundir, origin=_settle_origin))
                state.harvest_log_to_blackboard(rundir, log_path, _settle_origin)
                _after_da = len(state.list_derived_artifacts(rundir, origin=_settle_origin))
                if _after_da > _before_da:
                    task["_harvested_derived_count"] = _after_da - _before_da
        except Exception:                                         # noqa: BLE001
            pass
    if rundir and log_path:
        try:
            _jwt_origin = contracts.url_origin(str(task.get("endpoint") or ""))
            if _jwt_origin:
                _jwt_saved = _harvest_check_jwt_weak_secrets(
                    rundir, log_path, _jwt_origin,
                    source_task_id=str(task.get("task_id") or ""),
                )
                if _jwt_saved > 0:
                    task["_harvested_derived_count"] = int(task.get("_harvested_derived_count") or 0) + _jwt_saved
                    task["_harvested_check_jwt_done"] = True
        except Exception:                                         # noqa: BLE001
            pass
    return task_status, attempts, finding, None, log_path


@_with_task_attack_context
def _run_one_task(rundir, task, rounds, known_findings=None, available_values=None):
    auth_state = _TASK_LOCAL.auth if isinstance(_TASK_LOCAL.auth, dict) else {}
    t_dict = task if isinstance(task, dict) else {}
    raw_fixed = t_dict.get("identity_id")
    fixed_id = raw_fixed.strip() if isinstance(raw_fixed, str) and raw_fixed.strip() else None
    pinned = bool(t_dict.get("pin_session") or auth_state.get("pin_session"))
    has_contrast_req = t_dict.get("identity_contrast") is not None or bool(t_dict.get("requires_contrast"))
    if auth_state.get("auth_conflict") or ((pinned or fixed_id) and has_contrast_req):
        # 冲突的身份配置（如固定身份/pin_session 与 identity_contrast 同时声明）严禁进入派发，零副作用 fail-closed
        return "exhausted", [], None, "identity_config_conflict", ""
    if pinned or fixed_id:
        # 调度入口防线：pin_session 或固定 identity_id 任务严禁按 contrast 切换到第二账号
        primary_id = fixed_id or auth_state.get("identity_id") or tools.identity_snapshot()[0]
        identities = [primary_id]
    else:
        identities = list(
            auth_state.get("contrast") or [auth_state.get("identity_id") or tools.identity_snapshot()[0]]
        )
    attempts, finding, error, log_path = [], None, None, ""
    status = "exhausted"
    ran = []
    total_rounds_used = 0
    _pre_wm_sig_before = None
    _pre_cookies_before = 0
    _rt_factory = getattr(_TASK_LOCAL, "primitive_runtime_factory", None)
    # 在进入单/双身份分支与 Agent 循环前，确保占位符/需绑定 Consumer 任务已解析真实对象 ID
    if (
        callable(_rt_factory)
        and (bool(t_dict.get("needs_resource_binding")) or contracts.has_placeholders(str(t_dict.get("endpoint") or "")))
    ):
        try:
            _maybe_bind_stateful_task(rundir, t_dict, _rt_factory(rundir, t_dict))
        except Exception:                                         # noqa: BLE001
            pass
    if (
        len(identities) == 1
        and callable(_rt_factory)
        and _can_pre_agent_primitive(t_dict)
        and not l2_primitives.state_change_write_gate_error(
            t_dict, allow_probe=getattr(_TASK_LOCAL, "allow_state_probe", None),
        )[0]
    ):
        _id0 = identities[0]
        if _TASK_LOCAL.auth:
            _TASK_LOCAL.auth["identity_id"] = _id0
            tools.set_identity(_id0, sessions=_TASK_LOCAL.auth["sessions"])
        _pre_attempts: list[dict] = []
        _pre_finding = _run_post_primitive(
            rundir, t_dict, _pre_attempts,
            runtime_factory=lambda: _rt_factory(rundir, t_dict),
        )
        _pre_attempts = [a for a in _pre_attempts if isinstance(a, dict)]
        _meta_pre = state.read(rundir, "meta") or {}
        _mcfg_pre = _meta_pre.get("config") if isinstance(_meta_pre.get("config"), dict) else {}
        _prof_pre = str(
            getattr(_TASK_LOCAL, "profile", None) or _mcfg_pre.get("profile") or "blackbox"
        ).strip().lower()
        _pre_is_t3 = (
            isinstance(_pre_finding, dict)
            and _pre_finding.get("tier") != evidence_assert.TIER_T2
            and _pre_finding.get("assert_passed") is not False
        )
        if _pre_is_t3 and (_prof_pre != "ctf" or bool(_pre_finding.get("ctf_flag_matched"))):
            t_dict["_last_rounds_used"] = 0
            t_dict["_pre_primitive_short_circuited"] = True
            return "proven", _pre_attempts, _pre_finding, None, ""
        if not _pre_attempts_have_followup_signal(t_dict, _pre_attempts, _pre_finding, _prof_pre):
            t_dict["_last_rounds_used"] = 0
            t_dict["_pre_primitive_zero_signal_closed"] = True
            return "exhausted", _pre_attempts, None, None, ""
        t_dict["_pre_primitive_ran"] = True
        t_dict["_pre_primitive_was_t3"] = _pre_is_t3
        if _pre_attempts:
            attempts.extend(_pre_attempts)
        if isinstance(_pre_finding, dict):
            finding = _pre_finding
            if _pre_is_t3:
                status = "proven"
        try:
            _wm0 = state.get_task_working_memory(rundir, state.root_task_id_of(t_dict)) or {}
            _pre_wm_sig_before = (
                len(_wm0.get("known_paths") or ()),
                len(_wm0.get("observed_params") or ()),
            )
        except Exception:                                         # noqa: BLE001
            _pre_wm_sig_before = (0, 0)
        _pre_cookies_before = _active_cookie_count(_id0)
    _focus_on_exec = (
        os.environ.get("FX_FOCUS_ESCALATION", "1").strip() != "0"
        and t_dict.get("focus_escalation") is True
        and str(t_dict.get("attack") or "").strip().lower() not in authz_queue.A_TIER_ATTACKS
    )
    rem_focus_budget = None
    if _focus_on_exec:
        try:
            rem_focus_budget = max(1, min(25, int(t_dict.get("focus_rounds") or rounds)))
        except (TypeError, ValueError):
            rem_focus_budget = max(1, min(25, int(rounds or 2)))

    for identity_id in identities:
        _ie_one = getattr(_TASK_LOCAL, "interrupt_event", None)
        if _ie_one is not None and _ie_one.is_set() and ran:
            break
        if rem_focus_budget is not None and rem_focus_budget <= 0 and ran:
            break
        if _TASK_LOCAL.auth:
            _TASK_LOCAL.auth["identity_id"] = identity_id
            tools.set_identity(identity_id, sessions=_TASK_LOCAL.auth["sessions"])
        _prev_focus_override = getattr(_TASK_LOCAL, "focus_round_budget_override", None)
        _TASK_LOCAL.focus_round_budget_override = rem_focus_budget
        try:
            outcome, rows, hit, err, path = _run_identity_task(
                rundir, task, rounds, known_findings, available_values)
        finally:
            _TASK_LOCAL.focus_round_budget_override = _prev_focus_override
        # 读取 attempt 行前先校验为 dict，跳过坏行。
        rows = [row for row in (rows or []) if isinstance(row, dict)]
        id_used = int(t_dict.pop("_last_rounds_used", 0) or (rounds if rows else 0))
        total_rounds_used += max(0, id_used)
        if rem_focus_budget is not None:
            rem_focus_budget = max(0, rem_focus_budget - max(0, id_used))
        for row in rows:
            used = row.get("identity_used")
            if used in identities and used not in ran:
                ran.append(used)
        attempts.extend(rows)
        if isinstance(hit, dict) and (
                finding is None
                or (bool(hit.get("ctf_flag_matched")) and not bool(finding.get("ctf_flag_matched")))
                or (finding.get("tier") != evidence_assert.TIER_T3
                    and hit.get("tier") == evidence_assert.TIER_T3)):
            finding = hit
        error, log_path = err or error, path
        if outcome == "proven" or status != "proven":
            status = outcome
        if any(
            r.get("stop_reason") in (
                "same_as_anon_200", "soft_404_signature",
                "async_accepted_unsettled", "post_tool_hook_error",
            ) or r.get("obs_tag") == "async_accepted_unsettled"
            for r in rows
        ):
            break
    t_dict["_last_rounds_used"] = total_rounds_used
    if t_dict.get("_pre_primitive_ran"):
        for _idx_a, _att_a in enumerate(attempts, 1):
            if isinstance(_att_a, dict):
                _att_a["attempt_no"] = _idx_a
        _new_ctx = False
        try:
            _wm1 = state.get_task_working_memory(rundir, state.root_task_id_of(t_dict)) or {}
            _wm_sig_after = (
                len(_wm1.get("known_paths") or ()),
                len(_wm1.get("observed_params") or ()),
            )
            if _pre_wm_sig_before is not None and _wm_sig_after != _pre_wm_sig_before:
                _new_ctx = True
        except Exception:                                         # noqa: BLE001
            pass
        _cur_id1 = identities[0] if identities else "anonymous"
        if _active_cookie_count(_cur_id1) != _pre_cookies_before:
            _new_ctx = True
        if not _new_ctx and any(
            isinstance(a, dict) and isinstance(a.get("outputs"), dict) and a["outputs"]
            for a in attempts
        ):
            _new_ctx = True
        t_dict["_pre_primitive_llm_new_context"] = _new_ctx
    if len(ran) >= 2:
        _TASK_LOCAL.auth["contrast_ran"] = ran
        for attempt in attempts:
            attempt["identity_contrast"] = ran
        if finding:
            finding["identity_contrast"] = ran
    return status, attempts, finding, error, log_path


def _run_submitted_task(rundir, task, rounds, known, available, task_auth,
                        budget_policy=None, state_before=None,
                        profile=None, flag_regex=None, interrupt_event=None,
                        oob_endpoint=None, allow_state_probe=None,
                        primitive_runtime_factory=None):
    prev_rundir = _current_rundir()
    prev_rt_prof = _parsers.get_local_runtime_profile()
    prev_rt_freg = _parsers.get_local_runtime_flag_regex()
    _TASK_LOCAL.rundir = rundir
    _TASK_LOCAL.auth = task_auth
    _TASK_LOCAL.state_before = state_before
    _TASK_LOCAL.budget_policy = budget_policy
    _TASK_LOCAL.profile = profile
    _parsers.set_runtime_profile(profile or "blackbox", flag_regex=flag_regex)
    _TASK_LOCAL.flag_regex = flag_regex
    _TASK_LOCAL.interrupt_event = interrupt_event
    _TASK_LOCAL.oob_endpoint = oob_endpoint
    _TASK_LOCAL.allow_state_probe = allow_state_probe
    _TASK_LOCAL.primitive_runtime_factory = primitive_runtime_factory
    _TASK_LOCAL.auth_requests = {}
    tools.clear_identity()
    if task_auth:
        tools.set_identity(task_auth["identity_id"], sessions=task_auth["sessions"])
    t0 = time.time()
    try:
        try:
            result = _run_one_task(rundir, task, rounds, known, available)
        except Exception as exc:                                   # noqa: BLE001
            result = ("error", [], None, "%s: %s" % (type(exc).__name__, exc), "")
        return result, time.time() - t0, _TASK_LOCAL.auth, tools._identity_state()
    finally:
        _TASK_LOCAL.auth = None
        _TASK_LOCAL.state_before = None
        _TASK_LOCAL.budget_policy = None
        _TASK_LOCAL.profile = None
        _TASK_LOCAL.flag_regex = None
        _TASK_LOCAL.interrupt_event = None
        _TASK_LOCAL.oob_endpoint = None
        _TASK_LOCAL.allow_state_probe = None
        _TASK_LOCAL.primitive_runtime_factory = None
        try:
            if hasattr(tools, "clear_known_dead_roots"):
                tools.clear_known_dead_roots()
        except Exception:                                         # noqa: BLE001
            pass
        tools.set_task_attack("")
        _TASK_LOCAL.rundir = prev_rundir
        if prev_rt_prof is None:
            _parsers.clear_runtime_profile()
        else:
            _parsers.set_runtime_profile(prev_rt_prof, flag_regex=prev_rt_freg)
        # cookie jar 随结果交回主线程；线程下一次领取全新的身份上下文。
        del tools._IDENTITY_LOCAL.state


def _task_concurrency_info(task):
    """提取任务影响的资源标识集与是否属于可变写操作，用于多 worker 阶段互斥。"""
    keys = set()
    t = task if isinstance(task, dict) else {}
    method = str(t.get("method") or "GET").strip().upper()
    atk_norm = str(t.get("attack") or "").strip().lower()
    has_state_ref = any(
        isinstance(t.get(k), str) and t.get(k).strip()
        for k in ("readback_url", "read_url", "read_page", "state_url")
    )
    is_read_safe_post_tech = bool(
        method == "POST"
        and atk_norm in _READ_SAFE_POST_TECH_ATTACKS
        and not has_state_ref
        and not t.get("invariant")
        and not t.get("invariant_spec")
        and not t.get("pin_session")
        and not t.get("allow_state_probe")
    )
    is_mutating = bool(
        (method in contracts.WRITE_METHODS and not is_read_safe_post_tech)
        or atk_norm == "state_change"
        or t.get("invariant")
        or t.get("invariant_spec")
        or t.get("pin_session")
    )
    ep_clean = str(t.get("endpoint") or "").strip()
    urls = [ep_clean] if ep_clean else []
    if is_mutating:
        ep_for_lock = ep_clean
        for _rbk in ("readback_url", "read_url", "read_page", "state_url"):
            _rbv = t.get(_rbk)
            if isinstance(_rbv, str) and _rbv.strip():
                try:
                    urls.append(urllib.parse.urljoin(ep_for_lock, _rbv.strip()) if ep_for_lock else _rbv.strip())
                except ValueError:
                    urls.append(_rbv.strip())
        _raw_t_sup = t.get("support_endpoints")
        if isinstance(_raw_t_sup, (list, tuple)):
            for u in _raw_t_sup:
                if isinstance(u, str) and u.strip():
                    try:
                        urls.append(urllib.parse.urljoin(ep_for_lock, u.strip()) if ep_for_lock else u.strip())
                    except ValueError:
                        urls.append(u.strip())
    for u in urls:
        if not u:
            continue
        try:
            sp = urllib.parse.urlsplit(u)
            org = contracts.url_origin(u) or f"{sp.scheme.lower()}://{sp.netloc.lower()}"
            p = (sp.path or "/").rstrip("/") or "/"
            keys.add(f"res:{org}{p}")
            segs = [s for s in p.split("/") if s]
            # 仅当 3 段及以上且末段为子动作/子资源名（非对象 ID）时归并到父对象键
            if len(segs) >= 3 and not re.match(r"^(?:\d+|[0-9a-fA-F]{8,}|(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9-]{2,24})$", segs[-1]):
                parent = "/" + "/".join(segs[:-1])
                keys.add(f"res:{org}{parent}")
        except ValueError:
            keys.add(f"raw:{u}")
    return keys, is_mutating


def _append_post_primitive_error(task, attempts, *, error_code, why):
    err_att = _harness_attempt(
        task, str(task.get("method") or "GET").upper(), str(task.get("endpoint") or ""),
        None, None, "", False, why, source="post_primitive_error",
        identity_used=str((getattr(_TASK_LOCAL, "auth", None) or {}).get("identity_id") or "anonymous"),
    )
    err_att["assert_error"] = str(error_code)
    err_att["assert_tier"] = None
    err_att["assert_terminal"] = False
    err_att["assert_supported"] = False
    err_att["assert_passed"] = False
    err_att["assert_state"] = "not_evaluated"
    err_att["evidence_ref"] = ""
    err_att["evidence_refs"] = []
    err_att["attempt_no"] = len(attempts) + 1
    attempts.append(l2_primitives._project_assert_fields(err_att))


_BYPASS_CLOSEOUT_ATTACKS = frozenset({"auth_bypass", "func_authz", "unauth_access"})
_NON_BYPASS_CONTROL_HDRS = frozenset({
    "authorization", "cookie", "proxy-authorization", "host", "content-length",
    "user-agent", "accept", "accept-encoding", "accept-language", "connection",
    "content-type",
})


def recover_single_var_secret_bypass(task, attempts, *, runtime=None):
    """确定性收口：模型尾轮空报告时，从审计 attempt 序列恢复单变量 401/403→200 自证秘密绕过（C 档）。

    红线约束：
      - 仅认同源同端点同方法的严格单变量不可信客户端头对照（匿名基线 401/403 → 单头 200）；
      - 必须经 evidence_assert 判定为 T3 且 authz_lane == C_self_proving_secret；
      - 普通业务/管理面 403→200（无自证凭据/连接串）绝不自动确认，严守 a_tier_auto_confirmed == 0。
    """
    if os.environ.get("FX_L2_BYPASS_SECRET_CLOSEOUT", "1").strip() == "0":
        return None
    if not isinstance(task, dict) or not isinstance(attempts, (list, tuple)) or not attempts:
        return None
    atk = str(task.get("attack") or "").strip().lower()
    if atk not in _BYPASS_CLOSEOUT_ATTACKS:
        return None
    endpoint = str(task.get("endpoint") or "").strip()
    ep_origin = contracts.url_origin(endpoint)
    ep_path = (contracts.url_path(endpoint) or "/").rstrip("/") or "/"
    method = str(task.get("method") or "GET").strip().upper()
    if not ep_origin:
        return None

    rundir = (runtime or {}).get("rundir") if isinstance(runtime, dict) else None

    def _extract_att_body(att, ev_ref: str, st: int) -> str:
        raw_b = att.get("response_body")
        if isinstance(raw_b, str) and raw_b.strip():
            return raw_b
        if st == 200 and rundir and ev_ref:
            try:
                res_ev = state.resolve_evidence_ref(rundir, ev_ref)
                if isinstance(res_ev, dict) and res_ev.get("ok") and isinstance(res_ev.get("record"), dict):
                    rec_ev = res_ev["record"]
                    ev_b = rec_ev.get("evidence_body") or rec_ev.get("body")
                    if isinstance(ev_b, str) and ev_b.strip():
                        return ev_b
                    rh_ev = rec_ev.get("result_head")
                    if isinstance(rh_ev, str) and rh_ev.strip():
                        dec_ev = _checklist._decode_result_head(rh_ev) or _checklist._partial_head_fields(rh_ev)
                        bh_ev = dec_ev.get("body_head") if isinstance(dec_ev, dict) else None
                        if isinstance(bh_ev, str) and bh_ev.strip():
                            return bh_ev
            except Exception:                                     # noqa: BLE001
                pass
        short_b = str(att.get("response_short") or att.get("evidence") or "")
        return re.sub(r"^\d{3}\s*·\s*", "", short_b, count=1)

    def _att_req_parts(att):
        if not isinstance(att, dict):
            return None
        id_used = str(att.get("identity_used") or "").strip().lower()
        if id_used and id_used != "anonymous":
            return None
        pres = att.get("auth_presented")
        if isinstance(pres, dict) and (pres.get("has_auth_header") or pres.get("has_cookie")):
            return None
        req = att.get("request") if isinstance(att.get("request"), dict) else {}
        r_url = str(req.get("url") or att.get("url") or "").strip()
        if not r_url:
            return None
        if contracts.url_origin(r_url) != ep_origin:
            return None
        r_path = (contracts.url_path(r_url) or "/").rstrip("/") or "/"
        if r_path != ep_path:
            return None
        r_m = str(req.get("method") or att.get("method") or method).strip().upper()
        if r_m != method:
            return None
        st = att.get("status")
        if not (isinstance(st, int) and not isinstance(st, bool)):
            return None
        raw_hdrs = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        norm_hdrs = {
            str(k).strip().lower(): str(v)
            for k, v in raw_hdrs.items()
            if isinstance(k, str) and k.strip() and v is not None
        }
        disp_hdrs = {
            str(k).strip().lower(): str(k).strip()
            for k in raw_hdrs.keys()
            if isinstance(k, str) and k.strip()
        }
        ev_ref = str(att.get("evidence_ref") or "").strip()
        body = _extract_att_body(att, ev_ref, st)
        return {"status": st, "hdrs": norm_hdrs, "disp_hdrs": disp_hdrs, "body": body, "ref": ev_ref, "url": r_url, "method": r_m, "raw_hdrs": raw_hdrs}

    parsed = [p for p in (_att_req_parts(a) for a in attempts) if p is not None]
    baselines = [
        p for p in parsed
        if p["status"] in (401, 403)
        and "authorization" not in p["hdrs"]
        and "cookie" not in p["hdrs"]
    ]
    if not baselines:
        return None
    for probe in parsed:
        if probe["status"] != 200 or not probe["body"].strip():
            continue
        if "authorization" in probe["hdrs"] or "cookie" in probe["hdrs"]:
            continue
        for base_p in baselines:
            diff_keys = [
                k for k in probe["hdrs"].keys()
                if k not in base_p["hdrs"] or probe["hdrs"][k] != base_p["hdrs"][k]
            ]
            removed_keys = [k for k in base_p["hdrs"].keys() if k not in probe["hdrs"]]
            if removed_keys or len(diff_keys) != 1:
                continue
            hdr_low = diff_keys[0]
            if hdr_low in _NON_BYPASS_CONTROL_HDRS:
                continue
            hdr_name = probe["disp_hdrs"].get(hdr_low, hdr_low)
            req_args = json.dumps({"method": probe["method"], "url": probe["url"], "headers": dict(probe["raw_hdrs"])}, ensure_ascii=False)
            ctx = {
                "profile": (runtime or {}).get("profile") if isinstance(runtime, dict) else "blackbox",
                "actor": {"identity_id": "anonymous", "is_anonymous": True},
                "request": {"method": probe["method"], "url": probe["url"], "headers": dict(probe["raw_hdrs"])},
                "baseline": {
                    "actor": "anonymous", "url": base_p["url"], "method": base_p["method"],
                    "status": base_p["status"], "request_headers": dict(base_p["raw_hdrs"]),
                    "body": base_p["body"], "evidence_ref": base_p["ref"],
                },
                "contrast": {
                    "actor": "anonymous", "url": probe["url"], "method": probe["method"],
                    "status": probe["status"], "body": probe["body"],
                },
                "bypass_header_control": {"header": hdr_name, "single_variable": True},
            }
            verdict = evidence_assert.assess_evidence(
                "auth_bypass", probe["body"], req_args, probe["status"], "", context=ctx,
            )
            if (
                verdict.get("passed") is True
                and verdict.get("supported") is True
                and verdict.get("tier") == evidence_assert.TIER_T3
                and verdict.get("authz_lane") == evidence_assert.AUTHZ_LANE_C
            ):
                refs = [r for r in dict.fromkeys((base_p["ref"], probe["ref"])) if r]
                fnd = {
                    "task_id": task.get("task_id"),
                    "attack": atk,
                    "endpoint": endpoint,
                    "target": probe["url"],
                    "method": probe["method"],
                    "title": f"{atk}：{endpoint} 单变量请求头 {hdr_name} 绕过并暴露敏感凭据",
                    "evidence": probe["body"][:2000],
                    "response_short": probe["body"][:600],
                    "request": {"method": probe["method"], "url": probe["url"], "headers": dict(probe["raw_hdrs"]), "body": None},
                    "evidence_ref": probe["ref"] or base_p["ref"] or "harness://bypass_secret_closeout",
                    "evidence_refs": refs,
                    "tier": evidence_assert.TIER_T3,
                    "authz_lane": evidence_assert.AUTHZ_LANE_C,
                    "assert_passed": True,
                    "assert_supported": True,
                    "assert_tier": evidence_assert.TIER_T3,
                    "assert_reason": str(verdict.get("reason") or ""),
                    "source": "harness:closeout:bypass_header_secret",
                    "reason": str(verdict.get("reason") or ""),
                }
                if isinstance(verdict.get("proposition"), dict):
                    fnd["proposition"] = verdict["proposition"]
                return fnd
    return None


def _maybe_bind_stateful_task(rundir, task, rt):
    """为包含占位符或需有状态对象绑定的 Consumer 任务绑定真实 ID（必要时按安全配额触发 1 次低权 Producer 自建）。"""
    if not isinstance(task, dict) or not isinstance(rt, dict) or not rundir:
        return task
    ep = str(task.get("endpoint") or "")
    if not ep:
        return task
    need_bind = bool(task.get("needs_resource_binding")) or contracts.has_placeholders(ep)
    if not need_bind:
        return task
    try:
        import resource_graph as _rg_mod
        meta = state.read(rundir, "meta") or {}
        meta_cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
        rg = _rg_mod.load_resource_graph(rundir)
        auth_ctx = rt.get("auth_context") if isinstance(rt.get("auth_context"), dict) else {}
        idents = [i for i in (auth_ctx.get("identities") or ()) if isinstance(i, dict) and i.get("identity_id")]
        # 优先选取低权已认证测试身份作为自建属主
        low_actor = None
        if idents:
            idents_sorted = sorted(idents, key=lambda x: _identity_rank(x))
            low_actor = idents_sorted[0]
        pref_owner = str(low_actor.get("identity_id")) if isinstance(low_actor, dict) else None
        bound = _rg_mod.resolve_consumer_binding(rg, task, preferred_owner=pref_owner)
        if not bound and low_actor and _rg_mod.stateful_create_enabled(meta_cfg):
            iso_fn = rt.get("isolated_request_fn")
            req_fn = rt.get("request_fn")
            actor_req_fn = req_fn
            if callable(iso_fn):
                sess_src = low_actor.get("session") if isinstance(low_actor.get("session"), dict) else low_actor
                try:
                    a_hdrs, a_cookies = auth.materialise(sess_src)
                except Exception:                                 # noqa: BLE001
                    a_hdrs, a_cookies = {}, []
                if a_hdrs or a_cookies:
                    def _actor_bound_req(method, url, _iso=iso_fn, _hdrs=a_hdrs, _cks=a_cookies, **kw):
                        merged_h = dict(_hdrs) if isinstance(_hdrs, dict) else {}
                        extra_h = kw.pop("headers", None)
                        if isinstance(extra_h, dict):
                            merged_h.update(extra_h)
                        if _cks:
                            ck_pairs = [
                                f"{c['name']}={c['value']}"
                                for c in _cks
                                if isinstance(c, dict) and c.get("name") and c.get("value") is not None
                            ]
                            if ck_pairs and not any(str(k).lower() == "cookie" for k in merged_h):
                                merged_h["Cookie"] = "; ".join(ck_pairs)
                        return _iso(method, url, headers=merged_h, **kw)
                    actor_req_fn = _actor_bound_req
            if callable(actor_req_fn):
                bound = _rg_mod.try_self_create_for_consumer(
                    rundir, task,
                    request_fn=actor_req_fn,
                    actor=low_actor,
                    meta_cfg=meta_cfg,
                    audit_fn=rt.get("audit_fn"),
                )
        if bound and bound.get("object_id"):
            bound_url = _rg_mod.bind_url_placeholder(ep, str(bound["object_id"]))
            if bound_url and not contracts.has_placeholders(bound_url):
                task["endpoint"] = bound_url
                task["bound_object_id"] = str(bound["object_id"])
                task["resource_family"] = str(bound.get("resource") or "")
                if bound.get("owner_identity"):
                    task["bound_owner_identity"] = str(bound["owner_identity"])
                task.pop("needs_resource_binding", None)
    except Exception:                                             # noqa: BLE001
        pass
    return task


def _run_post_primitive(rundir, task, attempts, *, runtime=None, runtime_factory=None):
    """在生产调度入口原子执行后置原语：runtime 构造与原语执行均在隔离内，校验 finding 完整性后再提交 attempts。"""
    pending = []
    _sync_identity_materials_from_tools()
    try:
        rt = runtime_factory() if runtime is None and callable(runtime_factory) else runtime
    except Exception as exc:                                      # noqa: BLE001
        _append_post_primitive_error(
            task, attempts, error_code="primitive_runtime_error",
            why="后置原语运行时构造异常：%s: %s" % (type(exc).__name__, str(exc)[:160]),
        )
        return None
    task = _maybe_bind_stateful_task(rundir, task, rt)
    try:
        prim_finding = l2_primitives.run_primitive(task, attempts, rt, attempts_out=pending)
    except Exception as exc:                                      # noqa: BLE001
        _append_post_primitive_error(
            task, attempts, error_code="primitive_exception",
            why="后置原语执行异常：%s: %s" % (type(exc).__name__, str(exc)[:160]),
        )
        return None

    if prim_finding is not None and not l2_primitives._is_valid_finding(prim_finding):
        _append_post_primitive_error(
            task, attempts, error_code="invalid_primitive_finding",
            why="后置原语返回无效 finding（缺少 task_id 或 title），已拒绝提交孤立结果",
        )
        return None

    # 启用 T2 发布时，若原语返回 None 却夹带待提交的 T2 attempt，拒绝提交孤立 T2 并记录失败原因。
    if prim_finding is None and l2_primitives._emit_t2_enabled():
        if any(isinstance(a, dict) and a.get("assert_tier") == evidence_assert.TIER_T2 for a in pending):
            _append_post_primitive_error(
                task, attempts, error_code="orphan_t2_attempt",
                why="后置原语未返回有效 finding 却产出 T2 attempt，已拒绝提交孤立 T2",
            )
            return None

    base_no = len(attempts)
    for idx, att in enumerate(pending, 1):
        if isinstance(att, dict):
            att["attempt_no"] = base_no + idx
            attempts.append(att)
    return prim_finding


def _set_nonempty(record, key, values):
    if values:
        record[key] = values
    else:
        record.pop(key, None)


def _apply_promoted_payload(dst, promoted, route_fallback):
    for key in (*_MERGE_FIELDS, "tier", "evidence_ref"):
        source = route_fallback if key in _ROUTING_FIELDS and key not in promoted else promoted
        if key in source:
            dst[key] = copy.deepcopy(source[key])
        else:
            dst.pop(key, None)
    dst.pop("status", None)
    dst.pop("review_state", None)


def _undo_finding_append(record, delta):
    """新增记录已被并发更新时，由存活的升级或佐证接替失败的所有者。"""
    incoming = delta["inc_task_id"]
    corroborations = [
        row for row in (record.get("tier_corroborations") or [])
        if isinstance(row, dict) and isinstance(row.get("task_id"), str)
        and row["task_id"] and row["task_id"] != incoming
    ]
    upgrades = [
        row for row in (record.get("upgrade_history") or [])
        if isinstance(row, dict) and isinstance(row.get("by_task_id"), str)
        and row["by_task_id"] and row["by_task_id"] != incoming
    ]
    removed_refs = set(delta["inc_refs"])
    promoted_refs = []
    if upgrades:
        owner = upgrades.pop()["by_task_id"]
    elif corroborations:
        promoted = max(corroborations, key=lambda c: _TIER_RANK.get(str(c.get("tier") or ""), 0))
        owner = promoted["task_id"]
        promoted_refs = [r for r in (promoted.get("evidence_refs") or []) if isinstance(r, str) and r]
        removed_refs.difference_update(promoted_refs)
        _apply_promoted_payload(record, promoted, delta["after"])
        corroborations = [c for c in corroborations if c is not promoted]
    else:
        return None
    record["task_id"] = owner
    if isinstance(record.get("merged_task_ids"), list):
        _set_nonempty(record, "merged_task_ids", [t for t in record["merged_task_ids"] if t not in (incoming, owner)])
    for key in ("evidence_refs", "merged_evidence_refs"):
        if isinstance(record.get(key), list):
            _set_nonempty(record, key, [r for r in record[key] if r not in removed_refs])
    if promoted_refs:
        record["evidence_refs"] = _dedupe_str_list(promoted_refs + list(record.get("evidence_refs") or []))
        record["evidence_ref"] = promoted.get("evidence_ref") or promoted_refs[0]
    elif record.get("evidence_ref") in removed_refs:
        record["evidence_ref"] = next((r for r in record.get("evidence_refs", ()) if isinstance(r, str) and r), "")
    _set_nonempty(record, "upgrade_history", upgrades)
    _set_nonempty(record, "tier_corroborations", corroborations)
    return record


def _undo_finding_merge(kept_live, delta):
    before_obj = delta["before"]
    inc_tid = delta.get("inc_task_id")
    only_mine_refs = set(delta["inc_refs"]).difference(delta["old_refs"])
    if inc_tid and isinstance(kept_live.get("merged_task_ids"), list):
        kept_live["merged_task_ids"] = [m for m in kept_live["merged_task_ids"] if m != inc_tid]
        if not kept_live["merged_task_ids"] and "merged_task_ids" not in before_obj:
            kept_live.pop("merged_task_ids", None)
    # 清理本次失败任务自身的佐证记录，并检视是否仍有并发成功的同级/更高级 T3 佐证
    corr_list = [
        c for c in (kept_live.get("tier_corroborations") or [])
        if isinstance(c, dict) and (not inc_tid or c.get("task_id") != inc_tid)
    ]
    if corr_list:
        kept_live["tier_corroborations"] = corr_list
    elif "tier_corroborations" not in before_obj:
        kept_live.pop("tier_corroborations", None)
    uh_list = list(kept_live.get("upgrade_history") or [])
    my_uh_idx = None
    if delta.get("upgraded"):
        for uidx in range(len(uh_list) - 1, -1, -1):
            ue = uh_list[uidx]
            if not isinstance(ue, dict):
                continue
            ue_tid = ue.get("by_task_id")
            # 严禁在同秒时间戳碰撞下按 at 误匹配明确属于另一并发任务的升级条目
            if inc_tid and isinstance(ue_tid, str) and ue_tid:
                is_mine = (ue_tid == inc_tid)
            else:
                is_mine = bool(delta.get("upgrade_at") and ue.get("at") == delta.get("upgrade_at"))
            if is_mine:
                my_uh_idx = uidx
                break
    no_later_upgrade = delta.get("upgraded") and (my_uh_idx is None or my_uh_idx == len(uh_list) - 1)
    _surviving_t3 = [
        c for c in corr_list
        if _TIER_RANK.get(str(c.get("tier") or ""), 0) >= _TIER_RANK.get(evidence_assert.TIER_T3, 0)
    ]
    if no_later_upgrade and _surviving_t3:
        # 另一并发任务已独立提交有效 T3 并落盘：绝不降回 T2，改为由该并发 T3 佐证接替升级主体（严禁从旧 T2 回退污染字段）
        prom = _surviving_t3[-1]
        if my_uh_idx is not None:
            uh_list[my_uh_idx] = dict(uh_list[my_uh_idx], by_task_id=prom.get("task_id"))
            kept_live["upgrade_history"] = uh_list
        _apply_promoted_payload(kept_live, prom, before_obj)
        for rk in ("evidence_refs", "merged_evidence_refs"):
            if isinstance(kept_live.get(rk), list):
                kept_live[rk] = [r for r in kept_live[rk] if r not in only_mine_refs]
        prom_refs = [r for r in (prom.get("evidence_refs") or []) if isinstance(r, str) and r]
        if prom_refs:
            kept_live["evidence_refs"] = _dedupe_str_list(prom_refs + list(kept_live.get("evidence_refs") or []))
            kept_live["evidence_ref"] = prom.get("evidence_ref") or prom_refs[0]
        rem_corr = [c for c in corr_list if c is not prom]
        if rem_corr:
            kept_live["tier_corroborations"] = rem_corr
        elif "tier_corroborations" not in before_obj:
            kept_live.pop("tier_corroborations", None)
    elif no_later_upgrade:
        if my_uh_idx is not None:
            del uh_list[my_uh_idx]
            if uh_list:
                kept_live["upgrade_history"] = uh_list
            elif "upgrade_history" not in before_obj:
                kept_live.pop("upgrade_history", None)
        # 无并发 T3 佐证时：保留并发提交者新增的引用（排除原 old_refs 与原 merged_evidence_refs）与 merged_task_ids，完整还原升级前字段
        _pre_known_refs = set(delta.get("old_refs") or ()) | {
            r for r in (before_obj.get("merged_evidence_refs") or ()) if isinstance(r, str)
        }
        conc_refs = [
            r for r in (list(kept_live.get("evidence_refs") or []) + list(kept_live.get("merged_evidence_refs") or []))
            if isinstance(r, str) and r and r not in only_mine_refs and r not in _pre_known_refs
        ]
        for key in (*_MERGE_FIELDS, "tier", "evidence_ref", "status", "review_state"):
            if key in before_obj:
                kept_live[key] = copy.deepcopy(before_obj[key])
            else:
                kept_live.pop(key, None)
        restored_refs = _dedupe_str_list(list(delta.get("old_refs") or []) + conc_refs)
        if restored_refs:
            kept_live["evidence_refs"] = restored_refs
        elif "evidence_refs" in before_obj:
            kept_live["evidence_refs"] = copy.deepcopy(before_obj["evidence_refs"])
        else:
            kept_live.pop("evidence_refs", None)
        restored_merged = _dedupe_str_list(list(before_obj.get("merged_evidence_refs") or []) + conc_refs)
        if restored_merged:
            kept_live["merged_evidence_refs"] = restored_merged
        else:
            kept_live.pop("merged_evidence_refs", None)
    else:
        if my_uh_idx is not None:
            del uh_list[my_uh_idx]
            if uh_list:
                kept_live["upgrade_history"] = uh_list
            elif "upgrade_history" not in before_obj:
                kept_live.pop("upgrade_history", None)
        for rk in ("evidence_refs", "merged_evidence_refs"):
            if isinstance(kept_live.get(rk), list):
                kept_live[rk] = [r for r in kept_live[rk] if r not in only_mine_refs]
                if not kept_live[rk] and rk not in before_obj:
                    kept_live.pop(rk, None)
        if kept_live.get("evidence_ref") in only_mine_refs:
            rem = [r for r in (kept_live.get("evidence_refs") or []) if isinstance(r, str) and r]
            kept_live["evidence_ref"] = rem[0] if rem else before_obj.get("evidence_ref", "")
    return kept_live


def _rollback_finding(cur, delta):
    """先匹配完整写后记录。若有并发提交，只撤回失败任务自己的贡献。"""
    live = list(cur or [])
    appended = delta["kind"] == "append"
    indices = range(len(live) - 1, -1, -1)
    for idx in indices:
        if live[idx] == delta["after"]:
            if appended:
                del live[idx]
            else:
                live[idx] = delta["before"]
            return live

    fid = delta["finding_id"]
    owner = delta["inc_task_id"] if appended else delta["kept_task_id"]
    for idx in indices:
        record = live[idx]
        if not isinstance(record, dict):
            continue
        if fid:
            if record.get("finding_id") != fid:
                continue
        elif not owner or record.get("task_id") != owner:
            continue
        elif appended and record.get("dedup_key") != delta["dedup_key"]:
            continue
        undo = _undo_finding_append if appended else _undo_finding_merge
        survivor = undo(copy.deepcopy(record), delta)
        if survivor is None:
            del live[idx]
        else:
            live[idx] = survivor
        break
    return live


def _persist_task_artifacts(rundir, finding, attempts, *, deduped_into=None):
    """事务落盘顺序一致：先在内存完成脱敏，再按 finding → attempts 顺序在锁内落盘；
    若 attempts 落盘失败，自动回滚本次写入的 finding 并重置去重引用，杜绝任务标 error 却留存已提交 finding 的分裂态。
    """
    dedup_box = deduped_into if isinstance(deduped_into, dict) else {"task_id": None}
    redacted_finding = None
    redacted_attempts = None
    if finding:
        try:
            redacted_finding = auth.redact(finding)
        except Exception as exc:                                  # noqa: BLE001
            return False, "l2_findings 脱敏失败（%s）：%s" % (type(exc).__name__, str(exc)[:160])
    if attempts:
        try:
            redacted_attempts = auth.redact(attempts)
        except Exception as exc:                                  # noqa: BLE001
            return False, "l2_attempts 脱敏失败（%s）：%s" % (type(exc).__name__, str(exc)[:160])

    with _STATE_LOCK:
        delta = {}
        if redacted_finding is not None:
            def _append_finding(cur, _f=redacted_finding):
                cur_list = list(cur or [])
                pre_snap = copy.deepcopy(cur_list)
                inc_tid = _f.get("task_id") if isinstance(_f.get("task_id"), str) else None
                inc_refs = _dedupe_str_list(
                    ([_f.get("evidence_ref")] if _f.get("evidence_ref") else [])
                    + list(_f.get("evidence_refs") or [])
                )
                out_list = _apply_l2_finding_dedup(cur_list, _f, deduped_into=dedup_box)
                delta.update(inc_task_id=inc_tid, inc_refs=inc_refs)
                if len(out_list) > len(pre_snap):
                    delta["kind"] = "append"
                    delta["after"] = copy.deepcopy(out_list[-1])
                    delta["finding_id"] = out_list[-1].get("finding_id")
                    delta["dedup_key"] = copy.deepcopy(out_list[-1].get("dedup_key"))
                else:
                    for old_it, new_it in zip(pre_snap, out_list):
                        if old_it != new_it:
                            old_refs = _dedupe_str_list(
                                ([old_it.get("evidence_ref")] if old_it.get("evidence_ref") else [])
                                + list(old_it.get("evidence_refs") or [])
                            )
                            old_uh = list(old_it.get("upgrade_history") or [])
                            new_uh = list(new_it.get("upgrade_history") or [])
                            upgraded = len(new_uh) > len(old_uh)
                            delta["kind"] = "replace"
                            delta["before"] = old_it
                            delta["after"] = copy.deepcopy(new_it)
                            delta["finding_id"] = new_it.get("finding_id") or old_it.get("finding_id")
                            delta["kept_task_id"] = old_it.get("task_id")
                            delta["old_refs"] = list(old_refs)
                            delta["upgraded"] = upgraded
                            delta["upgrade_at"] = (new_uh[-1].get("at") if upgraded and isinstance(new_uh[-1], dict) else None)
                            break
                return out_list

            try:
                state.update(rundir, "l2_findings", _append_finding, default=[])
            except Exception as exc:                              # noqa: BLE001
                return False, "l2_findings 落盘失败（%s）：%s" % (type(exc).__name__, str(exc)[:160])

        if redacted_attempts is not None:
            try:
                state.update(
                    rundir, "l2_attempts",
                    lambda cur, _new=redacted_attempts: (cur or []) + _new, default=[],
                )
            except Exception as exc:                              # noqa: BLE001
                err_msg = "l2_attempts 落盘失败（%s）：%s" % (type(exc).__name__, str(exc)[:160])
                if redacted_finding is not None:
                    dedup_box["task_id"] = None
                    if delta.get("kind"):
                        try:
                            state.update(rundir, "l2_findings", lambda cur: _rollback_finding(cur, delta), default=[])
                        except Exception as rb_exc:               # noqa: BLE001
                            err_msg += "；l2_findings 回滚失败（%s）：%s" % (type(rb_exc).__name__, str(rb_exc)[:120])
                return False, err_msg

    return True, None


def _classify_derived_artifact_kind(name, value):
    """委托 state.classify_derived_artifact_kind（单一真相源，零靶场词）。"""
    return state.classify_derived_artifact_kind(name, value)


def _record_outputs_to_derived_artifacts(rundir, target_url, outputs_map, *,
                                         source_url="", source_task_id="", source_ref=""):
    """将 outputs 中捕获的同源敏感配置/凭据/令牌写入 0600 derived_artifacts.json。"""
    if not rundir or not target_url or not isinstance(outputs_map, dict):
        return 0
    art_origin_url = str(source_url or "").strip()
    if not art_origin_url and source_ref:
        resolved_ref = state.resolve_evidence_ref(rundir, source_ref)
        if isinstance(resolved_ref, dict) and resolved_ref.get("ok"):
            rec_ref = resolved_ref.get("record")
            if isinstance(rec_ref, dict) and rec_ref.get("url"):
                art_origin_url = str(rec_ref["url"]).strip()
    if not art_origin_url:
        return 0
    resolved = _outputs.resolve_all(outputs_map, rundir=rundir)
    saved = 0
    for name, item in resolved.items():
        if not isinstance(item, dict):
            continue
        val = item.get("value")
        if not isinstance(val, str) or not val.strip() or state.is_derived_placeholder_value(val):
            continue
        kind = _classify_derived_artifact_kind(name, val)
        if not kind:
            continue
        try:
            state.record_derived_artifact(
                rundir,
                {
                    "kind": kind,
                    "name": str(name),
                    "value": val.strip(),
                    "origin": art_origin_url,
                    "source_task_id": source_task_id,
                    "source_ref": source_ref,
                },
                target_origin=target_url,
            )
            saved += 1
        except (ValueError, OSError):
            continue
    return saved


_DERIVED_BIND_ATTACKS = frozenset({
    "sqli", "ssti", "cmdi", "ssrf", "xxe", "path_traversal", "lfi",
    "verbose_error", "weak_reset_token", "jwt_alg_none", "auth_bypass",
})
_DERIVED_HIGH_PRIV_PATH_RE = re.compile(
    r"/(?:admin|internal|manage|ops|console|staff)(?:/|$)",
    re.I,
)


def _derived_probe_urls(rundir, target_origin, tasks=None, *, limit=3):
    """为派生材料验证挑选同源只读端点（分层优先高区分度 403/管理受限端点，再回退普通 401/需认证端点）。"""
    origin = contracts.url_origin(target_origin or "")
    if not origin:
        return []
    max_n = max(1, int(limit or 3))
    l0_rows = state.read(rundir, "l0") if rundir else None
    l0_status_by_path = {}
    if isinstance(l0_rows, list):
        for ep in l0_rows:
            if not isinstance(ep, dict):
                continue
            em = str(ep.get("method") or "GET").upper()
            if em not in ("GET", "HEAD"):
                continue
            eu = tools.normalize_url(str(ep.get("url") or ""))
            if not eu or contracts.url_origin(eu) != origin:
                continue
            ep_path = contracts.url_path(eu)
            st = ep.get("status")
            if isinstance(st, int) and st in (401, 403):
                # 同路径若观测到 403，优先保留高区分度 403
                if l0_status_by_path.get(ep_path) != 403:
                    l0_status_by_path[ep_path] = st

    tier1, tier2 = [], []
    seen_t1, seen_t2 = set(), set()

    def _normalize_readonly_url(raw, *, method="GET"):
        m = str(method or "GET").upper()
        if m not in ("GET", "HEAD"):
            return None, None
        u = tools.normalize_url(str(raw or ""))
        if not u or contracts.has_placeholders(u):
            return None, None
        if contracts.url_origin(u) != origin:
            return None, None
        key = contracts.url_path(u)
        if not key or contracts.STATIC_EXT_RE.search(key):
            return None, None
        return u, key

    def _push(raw, *, method="GET", high_priv=False):
        u, key = _normalize_readonly_url(raw, method=method)
        if not u or not key:
            return
        if high_priv:
            if key not in seen_t1:
                seen_t1.add(key)
                tier1.append(u)
        else:
            if key not in seen_t1 and key not in seen_t2:
                seen_t2.add(key)
                tier2.append(u)

    for t in tasks or ():
        if not isinstance(t, dict):
            continue
        if str(t.get("status") or "") not in ("pending", "exhausted"):
            continue
        atk = str(t.get("attack") or "").strip().lower()
        if atk in ("missing_headers", "cookie_flags", "cors", "dir_listing",
                   "sensitive_file", "config_disclosure", "credential_in_asset", "token_storage",
                   "csrf", "mass_assignment", "state_change", "stale_session"):
            continue
        ep_raw = t.get("endpoint")
        u_chk, path_chk = _normalize_readonly_url(ep_raw, method=t.get("method"))
        if not u_chk or not path_chk:
            continue
        pf = str(t.get("primary_failure") or "").strip().lower()
        l0_st = l0_status_by_path.get(path_chk)
        is_tier1 = bool(
            l0_st == 403
            or pf in ("auth_enforced", "forbidden")
            or _DERIVED_HIGH_PRIV_PATH_RE.search(path_chk)
        )
        is_tier2 = bool(
            l0_st == 401
            or t.get("requires_auth")
            or atk in _DERIVED_BIND_ATTACKS
            or pf in ("session_not_attached", "auth_setup_failed")
        )
        if is_tier1:
            _push(u_chk, method=t.get("method"), high_priv=True)
        elif is_tier2:
            _push(u_chk, method=t.get("method"), high_priv=False)

    if isinstance(l0_rows, list):
        for ep in l0_rows:
            if not isinstance(ep, dict):
                continue
            st = ep.get("status")
            if st not in (401, 403):
                continue
            u_chk, path_chk = _normalize_readonly_url(ep.get("url"), method=ep.get("method"))
            if not u_chk or not path_chk:
                continue
            high = bool(st == 403 or _DERIVED_HIGH_PRIV_PATH_RE.search(path_chk))
            _push(u_chk, method=ep.get("method"), high_priv=high)

    merged = list(tier1)
    for u2 in tier2:
        if contracts.url_path(u2) not in seen_t1:
            merged.append(u2)
    return merged[:max_n]


_DERIVED_ROLE_CANDIDATES = ("admin", "operator", "superadmin", "root", "user")


def _derived_claim_variants(rundir, origin, *, limit=14):
    """按已知同源身份与通用角色构造受控 JWT claims 候选（先真实角色，再常见角色）。"""
    now = int(time.time())
    out, seen = [], set()

    def _add(sub, role, extra=None):
        sub_s, role_s = str(sub or "").strip(), str(role or "").strip()
        if not sub_s or not role_s or sub_s.lower() == "anonymous":
            return
        claims = {"sub": sub_s, "role": role_s, "iat": now, "exp": now + 3600}
        if role_s.lower() in ("admin", "superadmin", "root"):
            claims["is_admin"] = True
        if isinstance(extra, dict):
            for k in ("uid", "team", "tenant"):
                val = extra.get(k)
                if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                    claims[k] = val
        key = json.dumps(claims, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(claims)

    role_candidates = list(_DERIVED_ROLE_CANDIDATES)
    if rundir and origin:
        try:
            bb_snap = state.get_origin_blackboard(rundir, origin)
            for bb_role in (bb_snap.get("role_enums") or ()):
                if isinstance(bb_role, str) and bb_role.strip() and bb_role.strip() not in role_candidates:
                    role_candidates.insert(0, bb_role.strip())
        except Exception:                                         # noqa: BLE001
            pass
    role_candidates = role_candidates[:12]

    try:
        auth_ctx = auth.load(rundir)
    except Exception:                                             # noqa: BLE001
        auth_ctx = None
    if not isinstance(auth_ctx, dict):
        auth_ctx = {}
    for ident in auth_ctx.get("identities") or ():
        if not isinstance(ident, dict):
            continue
        iid = str(ident.get("identity_id") or "").strip()
        if not iid or iid == "anonymous":
            continue
        id_origin = contracts.url_origin(ident.get("origin") or auth_ctx.get("origin") or "")
        if id_origin and id_origin != origin:
            continue
        claims = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
        role = str(claims.get("role") or "").strip()
        extra = {"uid": claims.get("uid"), "team": claims.get("team")}
        if role:
            _add(iid, role, extra)
        for r in role_candidates:
            _add(iid, r, extra)
    for sub in ("admin", "parallax-derived"):
        for r in role_candidates:
            _add(sub, r)
    return out[:max(1, int(limit or 14))]


def _derived_probe_baseline(url, *, request_fn=None, timeout=8):
    req = request_fn or _isolated_request
    try:
        return req("GET", url, headers={}, timeout=timeout, allow_redirects=False)
    except TypeError:
        try:
            return req("GET", url, timeout=timeout, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
    except Exception:                                             # noqa: BLE001
        return None


def _derived_probe_accepts(url, headers, *, request_fn=None, timeout=8, baseline=None):
    """同一端点先取匿名基线再带伪造令牌重放；仅 401/403 → 2xx 非登录页才判接受。"""
    req = request_fn or _isolated_request
    base = baseline if baseline is not None else _derived_probe_baseline(
        url, request_fn=req, timeout=timeout)
    if base is None:
        return None, None
    base_st = getattr(base, "status_code", None)
    if base_st not in (401, 403):
        return None, base
    try:
        resp = req("GET", url, headers=dict(headers or {}), timeout=timeout,
                   allow_redirects=False)
    except Exception:                                             # noqa: BLE001
        return None, base
    st = getattr(resp, "status_code", None)
    if not isinstance(st, int) or not (200 <= st < 300):
        return None, base
    if ((getattr(resp, "text", None) or "").strip()
            and (getattr(resp, "text", None) or "").strip()
            == (getattr(base, "text", None) or "").strip()):
        return None, base
    hdrs = {str(k).lower(): v for k, v in
            (getattr(resp, "headers", None) or {}).items()}
    try:
        usable, _why = evidence_assert.auth_content_usable(
            getattr(resp, "text", None) or "", str(hdrs.get("content-type") or ""))
    except Exception:                                             # noqa: BLE001
        usable = False
    if not usable:
        return None, base
    return resp, base


def opportunistic_passive_enabled() -> bool:
    """开关：是否在任意 L2 任务落盘后顺手对同源 4xx/5xx 响应执行零发包详细报错被动捕获。"""
    return os.environ.get("FX_L2_OPPORTUNISTIC_PASSIVE", "1").strip() != "0"


def _strip_url_query_fragment(url: str) -> str:
    try:
        sp = urllib.parse.urlsplit(str(url or "").strip())
        if sp.scheme and sp.netloc:
            return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
    except ValueError:
        pass
    return str(url or "").strip()


def _harvest_opportunistic_verbose_errors(
    rundir,
    task,
    log_path,
    attempts=None,
    *,
    target_origin: str = "",
) -> list[dict]:
    """零额外发包：扫描任务审计日志（最多 16 条 http_request）与 attempts，捕获同源 >=400 响应的详细报错/堆栈/SQL DML/源码路径泄露。"""
    if not opportunistic_passive_enabled() or not rundir or not isinstance(task, dict):
        return []
    src_attack = str(task.get("attack") or "").strip().lower()
    if src_attack == "verbose_error":
        return []
    base_url = str(target_origin or task.get("endpoint") or "").strip()
    norm_origin = contracts.url_origin(base_url)
    if not norm_origin:
        return []

    candidates: list[tuple[str, str, int, str, str, str]] = []
    seen_log_url = 0
    if isinstance(log_path, str) and log_path and os.path.isfile(log_path):
        try:
            records = state.read_jsonl_with_lineno(log_path)
        except Exception:                                         # noqa: BLE001
            records = []
        for lineno, rec in records:
            if seen_log_url >= 16:
                break
            if not isinstance(rec, dict) or rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            seen_log_url += 1
            rh_raw = rec.get("result_head")
            if isinstance(rh_raw, dict):
                rh_d = rh_raw
            elif isinstance(rh_raw, str) and rh_raw:
                rh_d = _checklist._decode_result_head(rh_raw) or _checklist._partial_head_fields(rh_raw)
            else:
                rh_d = {}
            if not isinstance(rh_d, dict):
                rh_d = {}
            st = rh_d.get("status")
            if not isinstance(st, int) or isinstance(st, bool) or st < 400:
                continue
            req_url = str(rec.get("url") or rh_d.get("final_url") or "").strip()
            if not req_url or contracts.url_origin(req_url) != norm_origin:
                continue
            req_method = str(rec.get("method") or "GET").strip().upper() or "GET"
            body_text = ""
            if isinstance(rec.get("evidence_body"), str) and rec["evidence_body"].strip():
                body_text = rec["evidence_body"]
            elif isinstance(rh_d.get("body_head"), str) and rh_d["body_head"].strip():
                body_text = rh_d["body_head"]
            if not body_text:
                continue
            ev_ref = state.normalize_evidence_ref(rundir, log_path, lineno)
            actor_id = str(rec.get("identity_used") or rh_d.get("identity_used") or "anonymous")
            candidates.append((req_method, req_url, st, body_text, ev_ref, actor_id))

    if not candidates and isinstance(attempts, list):
        for att in attempts[:16]:
            if not isinstance(att, dict):
                continue
            st = att.get("status")
            if not isinstance(st, int) or isinstance(st, bool) or st < 400:
                continue
            req_d = att.get("request") if isinstance(att.get("request"), dict) else {}
            req_url = str(req_d.get("url") or att.get("url") or task.get("endpoint") or "").strip()
            if not req_url or contracts.url_origin(req_url) != norm_origin:
                continue
            req_method = str(req_d.get("method") or att.get("method") or task.get("method") or "GET").strip().upper() or "GET"
            body_text = str(att.get("response_short") or "")
            if not body_text.strip():
                continue
            ev_ref = str(att.get("evidence_ref") or "")
            actor_id = str(att.get("identity_used") or "anonymous")
            candidates.append((req_method, req_url, st, body_text, ev_ref, actor_id))

    harvested: list[dict] = []
    seen_ep_key: set[tuple[str, str]] = set()
    for req_method, req_url, st, body_text, ev_ref, actor_id in candidates:
        clean_ep = _strip_url_query_fragment(req_url) or req_url
        ep_key = (req_method, clean_ep)
        if ep_key in seen_ep_key:
            continue
        try:
            verdict = evidence_assert.assess_evidence(
                "verbose_error",
                body_text,
                json.dumps({"method": req_method, "url": req_url}, ensure_ascii=False),
                st,
                "",
            )
        except Exception:                                         # noqa: BLE001
            continue
        if not isinstance(verdict, dict):
            continue
        if not (verdict.get("passed") and verdict.get("supported") and verdict.get("tier") == evidence_assert.TIER_T3):
            continue
        seen_ep_key.add(ep_key)
        reason = str(verdict.get("reason") or "").strip()
        fnd = {
            "task_id": str(task.get("task_id") or ""),
            "endpoint": clean_ep,
            "attack": "verbose_error",
            "source_task_attack": src_attack,
            "title": f"详细报错信息泄露：{clean_ep}"[:220],
            "model_evidence": body_text[:600],
            "request": {"method": req_method, "url": req_url},
            "identity_used": actor_id,
            "response_short": f"{st} · {body_text[:400]}",
            "evidence_ref": ev_ref,
            "assert_passed": True,
            "assert_supported": True,
            "assert_reason": reason,
            "tier": evidence_assert.TIER_T3,
            "confidence": "confirmed",
            "proposition": dict(verdict.get("proposition") or {}),
            "missing": [],
            "outputs": {},
        }
        try:
            redacted_f = auth.redact(fnd)
            with _STATE_LOCK:
                state.update(
                    rundir,
                    "l2_findings",
                    lambda cur, _f=redacted_f: _apply_l2_finding_dedup(list(cur or []), _f),
                    default=[],
                )
            harvested.append(redacted_f)
        except Exception:                                         # noqa: BLE001
            continue
    return harvested


def _sweep_late_oob_hits(rundir, listener) -> list[dict]:
    """在 L2 任务循环结束、停止监听器前回收延迟到达的异步 OOB 回调命中，确认 T3 finding。"""
    if os.environ.get("FX_OOB_LATE_SWEEP", "1").strip() == "0":
        return []
    if not rundir or listener is None or not hasattr(listener, "list_unclaimed_hits"):
        return []
    try:
        items = listener.list_unclaimed_hits()
    except Exception:                                             # noqa: BLE001
        return []
    recovered: list[dict] = []
    for item in items or ():
        if not isinstance(item, dict):
            continue
        p_meta = item.get("probe_meta") if isinstance(item.get("probe_meta"), dict) else {}
        ev_refs_hit = [str(r) for r in (item.get("evidence_refs") or ()) if isinstance(r, str) and r.strip()]
        if not ev_refs_hit or not p_meta.get("endpoint"):
            continue
        oob_ref = ev_refs_hit[0]
        probe_ref = str(p_meta.get("probe_ref") or "").strip()
        all_refs = [r for r in dict.fromkeys((oob_ref, probe_ref)) if r]
        atk = str(p_meta.get("attack") or "ssrf").strip().lower() or "ssrf"
        ep = str(p_meta.get("endpoint") or "").strip()
        meth = str(p_meta.get("method") or "GET").strip().upper() or "GET"
        tid = str(p_meta.get("task_id") or item.get("task_id") or "").strip()
        req_meta = p_meta.get("request") if isinstance(p_meta.get("request"), dict) else {"method": meth, "url": ep}
        oob_obs = {
            "hit": True,
            "hit_count": int(item.get("hit_count") or len(ev_refs_hit)),
            "token": str(item.get("token") or ""),
            "task_id": tid,
            "evidence_ref": oob_ref,
        }
        try:
            verdict = evidence_assert.assess_evidence(
                "ssrf", "", json.dumps(req_meta, ensure_ascii=False), 200, "",
                context={"oob_observation": oob_obs},
            )
        except Exception:                                         # noqa: BLE001
            continue
        if not (isinstance(verdict, dict) and verdict.get("passed") and verdict.get("supported") and verdict.get("tier") == evidence_assert.TIER_T3):
            continue
        fnd = {
            "task_id": tid,
            "endpoint": ep,
            "method": meth,
            "attack": atk,
            "title": f"{atk.upper()} 延迟带外回调确认：{ep}"[:220],
            "model_evidence": f"延迟异步 OOB 回调命中 {oob_obs['hit_count']} 次（{oob_ref}）",
            "request": req_meta,
            "identity_used": "anonymous",
            "response_short": f"OOB callback hit_count={oob_obs['hit_count']}",
            "evidence_ref": oob_ref,
            "evidence_refs": all_refs,
            "assert_passed": True,
            "assert_supported": True,
            "assert_reason": str(verdict.get("reason") or "延迟带外回调确认"),
            "tier": evidence_assert.TIER_T3,
            "confidence": "confirmed",
            "source": "harness:oob_late_sweep",
            "proposition": dict(verdict.get("proposition") or {}),
            "missing": [],
            "outputs": {},
        }
        try:
            redacted_f = auth.redact(fnd)
            with _STATE_LOCK:
                state.update(
                    rundir,
                    "l2_findings",
                    lambda cur, _f=redacted_f: _apply_l2_finding_dedup(list(cur or []), _f),
                    default=[],
                )
            if hasattr(listener, "mark_token_claimed"):
                listener.mark_token_claimed(str(item.get("token") or ""))
            recovered.append(redacted_f)
        except Exception:                                         # noqa: BLE001
            continue
    return recovered


def _harvest_check_jwt_weak_secrets(rundir, log_path, target_origin, *, source_task_id: str = "") -> int:
    """扫描单任务审计日志中 check_jwt 离线爆破命中的非空 weak_secret，同源登记为 jwt_secret 派生材料。"""
    if not rundir or not isinstance(log_path, str) or not log_path:
        return 0
    if not os.path.isfile(log_path):
        return 0
    norm_origin = contracts.url_origin(str(target_origin or ""))
    if not norm_origin:
        return 0
    try:
        records = state.read_jsonl_with_lineno(log_path)
    except Exception:                                             # noqa: BLE001
        return 0
    saved = 0
    for lineno, rec in records:
        if not isinstance(rec, dict) or rec.get("event") != "tool_call" or rec.get("tool") != "check_jwt":
            continue
        try:
            args_d = _checklist._parse_args(rec.get("args"))
            if isinstance(args_d, dict) and isinstance(args_d.get("url"), str) and args_d["url"].strip():
                if contracts.url_origin(args_d["url"].strip()) != norm_origin:
                    continue
            rh_raw = rec.get("result_head")
            if isinstance(rh_raw, dict):
                rh_d = rh_raw
            elif isinstance(rh_raw, str) and rh_raw:
                rh_d = _checklist._decode_result_head(rh_raw) or _checklist._partial_head_fields(rh_raw)
                if "weak_secret" not in rh_d:
                    m_ws = re.search(r'"weak_secret"\s*:\s*"([^"\\]{1,200})"', rh_raw)
                    if m_ws:
                        rh_d["weak_secret"] = m_ws.group(1)
            else:
                rh_d = {}
            ws = rh_d.get("weak_secret") if isinstance(rh_d, dict) else None
            if not isinstance(ws, str):
                continue
            ws_clean = ws.strip()
            if (
                not ws_clean
                or ws_clean.startswith("<")
                or state.is_derived_placeholder_value(ws_clean)
            ):
                continue
            ev_ref = state.normalize_evidence_ref(rundir, log_path, lineno)
            before_n = len(state.list_derived_artifacts(rundir, origin=norm_origin, kind="jwt_secret"))
            state.record_derived_artifact(
                rundir,
                {
                    "kind": "jwt_secret",
                    "name": "check_jwt_weak_secret",
                    "value": ws_clean,
                    "origin": norm_origin,
                    "source_ref": ev_ref,
                    "source_task_id": str(source_task_id or "")[:64],
                },
                target_origin=norm_origin,
            )
            after_n = len(state.list_derived_artifacts(rundir, origin=norm_origin, kind="jwt_secret"))
            saved += max(1, after_n - before_n)
        except Exception:                                         # noqa: BLE001
            continue
    return saved


def _forge_asymmetric_jwt(pem_text: str, claims: dict | None = None) -> tuple[str | None, str]:
    """用泄露的 RSA/EC PEM 私钥签发 RS256/ES256/ES384/ES512 JWT；库不可用或密钥非法时安全返回 (None, reason)。"""
    if not isinstance(pem_text, str) or "PRIVATE KEY" not in pem_text:
        return None, "invalid_pem_format"
    try:
        import base64 as _b64_mod
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils as asym_utils
    except Exception:                                             # noqa: BLE001
        return None, "cryptography_unavailable"
    try:
        priv_key = serialization.load_pem_private_key(pem_text.strip().encode("utf-8"), password=None)
    except Exception:                                             # noqa: BLE001
        return None, "pem_parse_failed"

    def _b64u(raw_b: bytes) -> str:
        return _b64_mod.urlsafe_b64encode(raw_b).rstrip(b"=").decode("ascii")

    payload = {"sub": "admin", "role": "admin"} if claims is None else claims
    try:
        if isinstance(priv_key, rsa.RSAPrivateKey):
            alg = "RS256"
            h_seg = _b64u(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
            p_seg = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            sig = priv_key.sign(f"{h_seg}.{p_seg}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
            return f"{h_seg}.{p_seg}.{_b64u(sig)}", alg
        if isinstance(priv_key, ec.EllipticCurvePrivateKey):
            ksize = int(getattr(priv_key.curve, "key_size", 256) or 256)
            if ksize <= 256:
                alg, h_alg, coord_len = "ES256", hashes.SHA256(), 32
            elif ksize <= 384:
                alg, h_alg, coord_len = "ES384", hashes.SHA384(), 48
            else:
                alg, h_alg, coord_len = "ES512", hashes.SHA512(), 66
            h_seg = _b64u(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
            p_seg = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            der_sig = priv_key.sign(f"{h_seg}.{p_seg}".encode("ascii"), ec.ECDSA(h_alg))
            r_int, s_int = asym_utils.decode_dss_signature(der_sig)
            raw_sig = r_int.to_bytes(coord_len, "big") + s_int.to_bytes(coord_len, "big")
            return f"{h_seg}.{p_seg}.{_b64u(raw_sig)}", alg
    except Exception:                                             # noqa: BLE001
        return None, "sign_failed"
    return None, "unsupported_private_key_type"


_DERIVED_LOGIN_ROUTE_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|logon|auth(?:/login|/signin|/token|/session)?|session|token)"
    r"(?:/|\.[A-Za-z0-9]{1,5}|$)",
    re.I,
)
_DERIVED_LOGIN_EXCLUDE_RE = re.compile(
    r"(?:^|/)(?:logout|signout|sign-out|revoke|register|signup|sign-up|forgot|reset|refresh)(?:/|\.[A-Za-z0-9]{1,5}|$)",
    re.I,
)
_SAFE_COOKIE_NAME_RE = re.compile(r"\A[A-Za-z0-9_.\-]{1,64}\Z")


def _discover_derived_login_candidates(
    rundir,
    origin: str,
    tasks=None,
    *,
    require_scope_check: bool = False,
    limit: int = 3,
) -> list[dict]:
    """从同源认证配置、tasks、l0_endpoints.json 与 site_blackboard.discovered_routes 收集候选登录端点（最多 3 个）。"""
    if not origin:
        return []
    primary: list[dict] = []
    secondary_get: list[dict] = []
    seen_primary: set[str] = set()
    seen_get: set[str] = set()

    def _validate_same_origin(raw_u) -> str | None:
        if not isinstance(raw_u, str) or not raw_u.strip():
            return None
        s = raw_u.strip()
        if contracts.has_ambiguous_url_syntax(s) or contracts.has_placeholders(s):
            return None
        norm = tools.normalize_url(s)
        if not norm or contracts.url_origin(norm) != origin:
            return None
        if not auth._urllib3_origin_matches(norm, origin):
            return None
        if require_scope_check or tools.SCOPE_HOSTS:
            try:
                tools.check_scope(norm)
            except Exception:                                     # noqa: BLE001
                return None
        return norm

    def _consider(raw_u, method: str = "POST", *, body_params=(), req_ct: str = "", explicit_login: bool = False):
        u = _validate_same_origin(raw_u)
        if not u:
            return
        u_path = contracts.url_path(u)
        if contracts.STATIC_EXT_RE.search(u_path) or _DERIVED_LOGIN_EXCLUDE_RE.search(u_path):
            return
        m_up = str(method or "POST").strip().upper()
        if not explicit_login and not _DERIVED_LOGIN_ROUTE_RE.search(u_path):
            return
        b_clean = contracts.sanitize_param_names(body_params or (), max_items=8)
        ct_clean = str(req_ct or "").split(";")[0].strip().lower()
        if m_up == "POST":
            if u not in seen_primary:
                seen_primary.add(u)
                primary.append({"url": u, "body_params": b_clean, "content_type": ct_clean})
        elif m_up == "GET" and re.search(r"(?:^|/)(?:login|signin|sign-in|logon)(?:\.[A-Za-z0-9]{1,5})?$", u_path, re.I):
            if u not in seen_primary and u not in seen_get:
                seen_get.add(u)
                secondary_get.append({"url": u, "body_params": b_clean, "content_type": ct_clean})

    if rundir:
        for loader in (auth.load, auth.load_seed):
            try:
                a_obj = loader(rundir)
            except Exception:                                     # noqa: BLE001
                a_obj = None
            if not isinstance(a_obj, dict):
                continue
            for ident in (a_obj.get("identities") or a_obj.get("accounts") or ()):
                if isinstance(ident, dict) and isinstance(ident.get("login"), dict):
                    lcfg = ident["login"]
                    _consider(
                        lcfg.get("url"),
                        str(lcfg.get("method") or "POST"),
                        body_params=list((lcfg.get("fields") or {}).keys()) if isinstance(lcfg.get("fields"), dict) else (),
                        req_ct=("application/json" if lcfg.get("encoding") == "json" else ""),
                        explicit_login=True,
                    )

    for t in (tasks if isinstance(tasks, (list, tuple)) else ()):
        if not isinstance(t, dict):
            continue
        rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
        _consider(
            t.get("endpoint"),
            str(t.get("method") or rc.get("method") or "GET"),
            body_params=(rc.get("body_params") or ()),
            req_ct=str(rc.get("content_type") or ""),
        )

    if rundir:
        try:
            l0_rows = state.read(rundir, "l0")
        except Exception:                                         # noqa: BLE001
            l0_rows = None
        if isinstance(l0_rows, list):
            for ep in l0_rows:
                if not isinstance(ep, dict):
                    continue
                rc = ep.get("request_contract") if isinstance(ep.get("request_contract"), dict) else {}
                _consider(
                    ep.get("url"),
                    str(ep.get("method") or rc.get("method") or "GET"),
                    body_params=(ep.get("body_params") or rc.get("body_params") or ()),
                    req_ct=str(ep.get("request_content_type") or rc.get("content_type") or ""),
                )
        try:
            bb_snap = state.get_origin_blackboard(rundir, origin)
        except Exception:                                         # noqa: BLE001
            bb_snap = {}
        for dr in (bb_snap.get("discovered_routes") or ()):
            if not isinstance(dr, dict):
                continue
            _consider(
                dr.get("url"),
                str(dr.get("method") or "GET"),
                body_params=(dr.get("body_params") or ()),
                req_ct=str(dr.get("request_content_type") or ""),
            )

    merged = list(primary)
    for item in secondary_get:
        if item["url"] not in seen_primary:
            merged.append(item)
    return merged[:max(1, int(limit or 3))]


def _collect_derived_cookie_names(rundir, origin: str, *, hint_name: str = "", limit: int = 4) -> list[str]:
    """收集合并同源 l0_headers.json、site_blackboard.state_cookies 与通用认证 Cookie 名（最多 4 个）。"""
    names: list[str] = []
    seen: set[str] = set()

    def _add(raw_n) -> None:
        if not isinstance(raw_n, str):
            return
        cn = raw_n.strip()
        if "=" in cn:
            cn = cn.split("=", 1)[0].strip()
        if not cn or not _SAFE_COOKIE_NAME_RE.fullmatch(cn):
            return
        if cn not in seen:
            seen.add(cn)
            names.append(cn)

    if hint_name:
        hl = hint_name.strip()
        if (
            _SAFE_COOKIE_NAME_RE.fullmatch(hl)
            and hl.lower() not in ("session_cookie", "cookie_token", "cookie", "secret", "set-cookie")
            and not hl.isupper()
        ):
            _add(hl)

    if rundir:
        try:
            hdr_path = os.path.join(rundir, "l0_headers.json")
            if os.path.isfile(hdr_path):
                with open(hdr_path, encoding="utf-8") as fh:
                    hdr_obj = json.load(fh)
                if isinstance(hdr_obj, dict):
                    hdr_base = str(hdr_obj.get("base") or hdr_obj.get("origin") or "").strip()
                    if not hdr_base or contracts.url_origin(hdr_base) == origin:
                        for bucket_k in ("set_cookies", "weak_cookies"):
                            raw_b = hdr_obj.get(bucket_k)
                            if isinstance(raw_b, list):
                                for it in raw_b:
                                    if isinstance(it, dict):
                                        _add(it.get("name") or it.get("cookie_name"))
                                    elif isinstance(it, str):
                                        _add(it.split(";", 1)[0])
                            elif isinstance(raw_b, dict):
                                for k in raw_b.keys():
                                    _add(k)
                        for ptr in (hdr_obj.get("set_cookie_pointers") or ()):
                            if isinstance(ptr, dict):
                                for cn_p in (ptr.get("cookie_names") if isinstance(ptr.get("cookie_names"), list) else ()):
                                    _add(cn_p)
                                _add(ptr.get("cookie_name") or ptr.get("name"))
        except Exception:                                         # noqa: BLE001
            pass
        try:
            bb_snap = state.get_origin_blackboard(rundir, origin)
            for ck in (bb_snap.get("state_cookies") or ()):
                if isinstance(ck, dict):
                    _add(ck.get("name"))
        except Exception:                                         # noqa: BLE001
            pass

    for common_cn in ("access_token", "token", "jwt", "auth_token", "session"):
        _add(common_cn)
    return names[:max(1, int(limit or 4))]


def _collect_derived_auth_headers(rundir, origin: str, *, include_api_defaults: bool = False, limit: int = 3) -> list[str]:
    """收集同源 site_blackboard.auth_headers 自定义鉴权头名（api_key 时附加 X-API-Key / X-Auth-Token，最多 3 个）。"""
    raw_list: list[str] = []
    if rundir and origin:
        try:
            bb_snap = state.get_origin_blackboard(rundir, origin)
            for h in (bb_snap.get("auth_headers") or ()):
                if isinstance(h, str) and h.strip().lower() not in ("authorization", "cookie"):
                    raw_list.append(h.strip())
        except Exception:                                         # noqa: BLE001
            pass
    if include_api_defaults:
        raw_list.extend(["X-API-Key", "X-Auth-Token"])
    cleaned = contracts.sanitize_header_names(raw_list, max_items=12)
    out: list[str] = []
    seen_low: set[str] = set()
    for h in cleaned:
        hl = h.lower()
        if hl in ("authorization", "cookie") or hl in seen_low:
            continue
        seen_low.add(hl)
        out.append(h)
        if len(out) >= max(1, int(limit or 3)):
            break
    return out


def _audit_derived_probe(rundir, url, status, *, identity, artifact_kind,
                         fingerprint, phase, body="", method="GET"):
    if not rundir:
        return
    try:
        _audit_harness_event(
            rundir, method=method, url=url, status=status, body=body,
            identity=identity, source="derived_artifact_verify", redact_body=True,
            extra={
                "phase": phase,
                "artifact_kind": artifact_kind,
                "artifact_fingerprint": str(fingerprint or "")[:16],
            },
        )
    except Exception:                                             # noqa: BLE001
        pass


def _bind_derived_identity_to_pending(rundir, identity_id, probe_urls, *, override_derived_for_paths: bool = False):
    """把已验证的派生身份绑定到后续非 A 档受限任务，驱动鉴权后接口探测。"""
    if not identity_id or not isinstance(probe_urls, list):
        return 0
    probe_paths = {
        contracts.url_path(u) for u in probe_urls
        if isinstance(u, str) and contracts.url_origin(u)
    }
    bound = []

    def _mut(cur):
        bound.clear()
        out = []
        for t in cur or []:
            if not isinstance(t, dict):
                out.append(t)
                continue
            endpoint = str(t.get("endpoint") or "")
            ep_in_probe = bool(probe_paths and contracts.url_path(endpoint) in probe_paths)
            if t.get("preferred_identity_id"):
                can_override = (
                    override_derived_for_paths
                    and ep_in_probe
                    and t.get("preferred_identity_id") != identity_id
                    and (t.get("derived_identity_bound") is True or t.get("reopened_by_derived_auth") is True)
                )
                if not can_override:
                    out.append(t)
                    continue
            atk = str(t.get("attack") or "").strip().lower()
            if t.get("status") != "pending" or atk in auth._AUTHZ_LOW_PRIV_ATTACKS:
                out.append(t)
                continue
            pf = str(t.get("primary_failure") or t.get("error") or "").strip().lower()
            if not (t.get("requires_auth") or t.get("reopened_by_derived_auth") or pf in (
                    "auth_enforced", "session_not_attached", "auth_setup_failed")
                    or ep_in_probe):
                out.append(t)
                continue
            nt = dict(t, preferred_identity_id=identity_id, derived_identity_bound=True)
            bound.append(str(t.get("task_id") or ""))
            out.append(nt)
        return out

    try:
        state.update(rundir, "l1", _mut, default=[])
    except Exception:                                             # noqa: BLE001
        return 0
    return len(bound)


def _auto_verify_derived_artifacts(rundir, target_origin, *, tasks=None,
                                   request_fn=None, max_probes=3, max_total_probes=30):
    """任务执行前消费 derived_artifacts：主动试登/多载体验签/alg:none 重放 → 写回身份池 → 绑定并重开受阻任务。

    安全边界：严格同源、共享有界探测上限、每次独立请求（不继承任务会话且禁跨源重定向）、
    仅 401/403 基线被 2xx 非登录页逆转（或负向对照确认登录签发有效会话）时才登记身份；
    单条材料异常只隔离跳过并留脱敏审计。
    """
    summary = {"enabled": True, "probed": 0, "registered_ids": [],
               "skipped": [], "errors": []}
    if os.environ.get("FX_DERIVED_AUTH_AUTO", "1") == "0":
        summary["enabled"] = False
        summary["skipped"].append("disabled")
        return summary
    origin = contracts.url_origin(target_origin or "")
    if not origin:
        summary["skipped"].append("invalid_target_origin")
        return summary
    try:
        raw_artifacts = state.list_derived_artifacts(rundir, origin=origin)
    except Exception as exc:                                      # noqa: BLE001
        summary["errors"].append("load_derived_artifacts:%s" % type(exc).__name__)
        return summary
    artifacts = [
        a for a in (raw_artifacts or ())
        if isinstance(a, dict) and contracts.url_origin(str(a.get("origin") or "")) == origin
    ]
    if not artifacts:
        summary["skipped"].append("no_derived_artifacts")
        return summary

    eff_tasks = tasks
    if eff_tasks is None and rundir:
        try:
            loaded_l1 = state.read(rundir, "l1")
            if isinstance(loaded_l1, list):
                eff_tasks = loaded_l1
        except Exception:                                         # noqa: BLE001
            eff_tasks = None

    # 全载体消费（credential_pair 试登 + Bearer/Cookie/自定义头多载体验签）
    _SUPPORTED_FULL_KINDS = frozenset({
        "credential_pair", "jwt_secret", "private_key",
        "bearer_jwt", "session_cookie", "cookie_token", "api_key",
    })
    cred_pairs = [a for a in artifacts if str(a.get("kind") or "").lower() == "credential_pair"]
    jwt_secrets = [a for a in artifacts if str(a.get("kind") or "").lower() == "jwt_secret"]
    private_keys = [a for a in artifacts if str(a.get("kind") or "").lower() == "private_key"]
    bearer_tokens = [a for a in artifacts if str(a.get("kind") or "").lower() == "bearer_jwt"]
    cookie_tokens = [a for a in artifacts if str(a.get("kind") or "").lower() in ("session_cookie", "cookie_token")]
    api_keys = [a for a in artifacts if str(a.get("kind") or "").lower() == "api_key"]
    unsupported = [a for a in artifacts if str(a.get("kind") or "").lower() not in _SUPPORTED_FULL_KINDS]

    if not any((cred_pairs, jwt_secrets, private_keys, bearer_tokens, cookie_tokens, api_keys)):
        summary["skipped"].append("no_verifiable_artifact_kind")
        return summary

    urls = [
        u for u in _derived_probe_urls(rundir, origin, eff_tasks, limit=max(1, int(max_probes or 3)))
        if contracts.url_origin(u) == origin and auth._urllib3_origin_matches(u, origin)
    ]
    login_cands = (
        _discover_derived_login_candidates(
            rundir, origin, eff_tasks,
            require_scope_check=(request_fn is None),
            limit=3,
        )
        if cred_pairs
        else []
    )
    if not urls and not login_cands:
        summary["skipped"].append("no_probe_endpoint")
        return summary

    ckpt = state.read(rundir, "checkpoint")
    ckpt = ckpt if isinstance(ckpt, dict) else {}
    verified_map = ckpt.get("derived_verified_artifacts")
    verified_map = dict(verified_map) if isinstance(verified_map, dict) else {}
    probe_urls: list[str] = []
    registrations: list[str] = []
    reg_pairs: list[tuple[str, str]] = []
    reopened_ids_all: list[str] = []
    req_exec = request_fn or _isolated_request

    def _register(spec, fingerprint, kind, url, *, carrier="bearer"):
        try:
            reg = auth.register_derived_identity(
                rundir, spec, target_origin=origin, reopen_blocked=True)
        except Exception as exc:                                  # noqa: BLE001
            summary["errors"].append("register:%s:%s" % (kind, type(exc).__name__))
            return None
        iid = str(spec.get("identity_id") or "")
        if not reg.get("ok") or not iid:
            summary["errors"].append("register:%s:not_ok" % kind)
            return None
        for rtid in (reg.get("reopened_task_ids") or ()):
            if isinstance(rtid, str) and rtid and rtid not in reopened_ids_all:
                reopened_ids_all.append(rtid)
        verified_map[str(fingerprint or "")] = {
            "identity_id": iid,
            "kind": kind,
            "carrier": carrier,
            "probe_url": url,
            "verified_at": state.now(),
        }
        registrations.append(iid)
        if url:
            reg_pairs.append((iid, url))
        summary["registered_ids"].append(iid)
        return iid

    baseline_cache = {}

    def _baseline_for(url):
        if url not in baseline_cache:
            if contracts.url_origin(url) != origin or not auth._urllib3_origin_matches(url, origin):
                baseline_cache[url] = None
            else:
                baseline_cache[url] = _derived_probe_baseline(url, request_fn=request_fn)
        return baseline_cache[url]

    def _carrier_headers(carrier_kind: str, carrier_name: str, tok_val: str) -> dict[str, str]:
        if carrier_kind == "bearer":
            return {"Authorization": "Bearer " + tok_val}
        if carrier_kind == "cookie":
            return {"Cookie": f"{carrier_name}={tok_val}"}
        return {carrier_name: tok_val}

    def _apply_carrier_to_spec(spec: dict, carrier_kind: str, carrier_name: str, tok_val: str) -> dict:
        if carrier_kind == "bearer":
            spec["bearer"] = tok_val
        elif carrier_kind == "cookie":
            spec["cookies"] = [{"name": carrier_name, "value": tok_val, "path": "/"}]
        elif carrier_kind == "header":
            spec["headers"] = {carrier_name: tok_val}
        return spec

    # 1. credential_pair 有界在线试登（按 (username, password) 去重，最多尝试 4 组 × 最多 3 个同源登录 URL）
    if cred_pairs:
        if not login_cands:
            summary["skipped"].append("credential_pair:no_login_endpoint")
        else:
            import hashlib as _hl_mod
            dedup_creds: list[tuple[str, str, str]] = []
            seen_up: set[tuple[str, str]] = set()
            for art in cred_pairs:
                if not isinstance(art, dict):
                    continue
                if contracts.url_origin(str(art.get("origin") or "")) != origin:
                    summary["skipped"].append("credential_pair:cross_origin")
                    continue
                fp = str(art.get("fingerprint") or "")
                raw_meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
                raw_u = raw_meta.get("username")
                if not (isinstance(raw_u, str) and raw_u.strip()):
                    raw_u = art.get("name")
                raw_p = art.get("value")
                if not isinstance(raw_u, str) or not isinstance(raw_p, str):
                    summary["errors"].append("credential_pair:invalid_type")
                    continue
                u_s, p_s = raw_u.strip(), raw_p.strip()
                if (
                    not u_s or not p_s
                    or state.is_derived_placeholder_value(u_s)
                    or state.is_derived_placeholder_value(p_s)
                    or any(ch in u_s for ch in ("\r", "\n", "\x00"))
                    or any(ch in p_s for ch in ("\r", "\n", "\x00"))
                    or len(u_s) > 128 or len(p_s) > 512
                ):
                    summary["skipped"].append("credential_pair:placeholder_or_empty")
                    continue
                cred_key = f"cred:{_hl_mod.sha256(u_s.encode('utf-8')).hexdigest()[:8]}:{fp}"
                if (fp and fp in verified_map) or cred_key in verified_map:
                    summary["skipped"].append("credential_pair:already_verified:%s" % (fp or "?"))
                    continue
                if (u_s, p_s) in seen_up:
                    continue
                seen_up.add((u_s, p_s))
                dedup_creds.append((u_s, p_s, cred_key))
                if len(dedup_creds) >= 4:
                    break

            for u_s, p_s, cred_key in dedup_creds:
                if summary["probed"] >= max_total_probes:
                    summary["skipped"].append("probe_budget_exhausted")
                    break
                logged_in = False
                for lcand in login_cands:
                    if logged_in or summary["probed"] >= max_total_probes:
                        break
                    login_url = lcand["url"]
                    if contracts.url_origin(login_url) != origin or not auth._urllib3_origin_matches(login_url, origin):
                        continue
                    b_params = lcand.get("body_params") or []
                    ct_hint = str(lcand.get("content_type") or "")
                    u_fld = next((k for k in b_params if k.lower() in ("username", "email", "user", "login", "account")), "")
                    p_fld = next((k for k in b_params if k.lower() in ("password", "pass", "passwd", "pwd")), "")
                    default_uf = "email" if "@" in u_s else "username"
                    field_pairs = []
                    if u_fld and p_fld:
                        field_pairs.append((u_fld, p_fld))
                    for fp_cand in ((default_uf, "password"), ("email" if default_uf == "username" else "username", "password")):
                        if fp_cand not in field_pairs:
                            field_pairs.append(fp_cand)
                    encodings = ("form", "json") if ("form" in ct_hint or "urlencoded" in ct_hint) else ("json", "form")

                    attempts_plan = [(field_pairs[0], encodings[0]), (field_pairs[0], encodings[1])]
                    if len(field_pairs) > 1:
                        attempts_plan.append((field_pairs[1], encodings[0]))

                    for (uf, pf_k), enc in attempts_plan:
                        if summary["probed"] >= max_total_probes:
                            summary["skipped"].append("probe_budget_exhausted")
                            break
                        payload_login = {uf: u_s, pf_k: p_s}
                        summary["probed"] += 1
                        try:
                            send_kw = {"timeout": 8, "allow_redirects": False}
                            if enc == "json":
                                send_kw["json"] = payload_login
                            else:
                                send_kw["data"] = payload_login
                            pos_resp = req_exec("POST", login_url, **send_kw)
                        except Exception:                         # noqa: BLE001
                            continue
                        pos_st = getattr(pos_resp, "status_code", None)
                        _audit_derived_probe(
                            rundir, login_url, pos_st,
                            identity="derived:credential_pair",
                            artifact_kind="credential_pair",
                            fingerprint=cred_key,
                            phase=f"credential_pair_login_{enc}",
                            method="POST",
                        )
                        pos_ok, issued_tok, pos_cookies, _ = l2_primitives._check_cred_login_response(pos_resp)
                        if not pos_ok:
                            continue

                        # 在受保护 401/403 端点验活会话逆转，或对登录接口做一次无效口令负向对照防伪 200
                        verified_probe_url = ""
                        sess_probe_hdrs: dict[str, str] = {}
                        if issued_tok:
                            sess_probe_hdrs["Authorization"] = "Bearer " + issued_tok
                        if pos_cookies:
                            sess_probe_hdrs["Cookie"] = "; ".join(
                                f"{c['name']}={c['value']}" for c in pos_cookies if c.get("name") and c.get("value")
                            )
                        for p_url in urls:
                            if summary["probed"] >= max_total_probes:
                                break
                            base = _baseline_for(p_url)
                            if getattr(base, "status_code", None) not in (401, 403):
                                continue
                            summary["probed"] += 1
                            v_resp, _ = _derived_probe_accepts(
                                p_url, sess_probe_hdrs, request_fn=request_fn, baseline=base,
                            )
                            _audit_derived_probe(
                                rundir, p_url,
                                getattr(v_resp, "status_code", None) if v_resp is not None else getattr(base, "status_code", None),
                                identity="derived:credential_pair",
                                artifact_kind="credential_pair",
                                fingerprint=cred_key,
                                phase="credential_pair_verify",
                            )
                            if v_resp is not None:
                                verified_probe_url = p_url
                                break

                        neg_confirmed = False
                        if not verified_probe_url and summary["probed"] < max_total_probes:
                            ctrl_pw = f"__parallax_invalid_{uuid.uuid4().hex[:10]}__"
                            summary["probed"] += 1
                            try:
                                neg_kw = {"timeout": 8, "allow_redirects": False}
                                if enc == "json":
                                    neg_kw["json"] = {uf: u_s, pf_k: ctrl_pw}
                                else:
                                    neg_kw["data"] = {uf: u_s, pf_k: ctrl_pw}
                                neg_resp = req_exec("POST", login_url, **neg_kw)
                                neg_ok, _, _, _ = l2_primitives._check_cred_login_response(neg_resp)
                                _audit_derived_probe(
                                    rundir, login_url, getattr(neg_resp, "status_code", None),
                                    identity="derived:credential_pair",
                                    artifact_kind="credential_pair",
                                    fingerprint=cred_key,
                                    phase="credential_pair_neg_control",
                                    method="POST",
                                )
                                neg_confirmed = not neg_ok
                            except Exception:                     # noqa: BLE001
                                neg_confirmed = False

                        if not verified_probe_url and not neg_confirmed:
                            continue

                        safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", u_s).strip("_")[:24] or "user"
                        fp_short = cred_key.rsplit(":", 1)[-1][:8] or uuid.uuid4().hex[:6]
                        spec_cred: dict = {
                            "identity_id": f"derived-cred-{safe_slug}-{fp_short}",
                            "origin": origin,
                            "username": u_s,
                            "claims": {"sub": u_s},
                        }
                        if issued_tok:
                            spec_cred["bearer"] = issued_tok
                            tc, _ = _jwt_claims_and_alg_from_auth("Bearer " + issued_tok)
                            if isinstance(tc, dict) and isinstance(tc.get("role"), str) and tc["role"].strip():
                                spec_cred["role"] = tc["role"].strip()
                                spec_cred["claims"]["role"] = tc["role"].strip()
                        if pos_cookies:
                            spec_cred["cookies"] = [
                                {"name": c["name"], "value": c["value"], "path": "/"}
                                for c in pos_cookies
                                if isinstance(c, dict) and c.get("name") and c.get("value")
                            ]
                        hit_u = verified_probe_url or login_url
                        if verified_probe_url:
                            probe_urls.append(verified_probe_url)
                        _register(
                            spec_cred, cred_key, "credential_pair", hit_u,
                            carrier=("bearer" if issued_tok and not pos_cookies else "cookie"),
                        )
                        logged_in = True
                        break
                if not logged_in:
                    summary["skipped"].append("credential_pair:not_accepted:%s" % cred_key[-12:])

    # 2. 多载体令牌与密钥验签（Bearer + 会话 Cookie + 自定义鉴权头）
    if urls:
        claim_variants = _derived_claim_variants(rundir, origin)
        # Bearer 试前 5 个互异角色变体；Cookie/自定义头试前 2 个高权角色变体以严格控制探测预算
        seen_b_roles: set[str] = set()
        bearer_claims: list[dict] = []
        for cv in claim_variants:
            rk = (str(cv.get("sub") or ""), str(cv.get("role") or ""))
            if str(cv.get("role") or "") not in seen_b_roles or len(bearer_claims) < 5:
                seen_b_roles.add(str(cv.get("role") or ""))
                bearer_claims.append(cv)
            if len(bearer_claims) >= 6:
                break
        compact_claims: list[dict] = []
        seen_c_roles: set[str] = set()
        for cv in claim_variants:
            r_name = str(cv.get("role") or "")
            if r_name and r_name not in seen_c_roles:
                seen_c_roles.add(r_name)
                compact_claims.append(cv)
            if len(compact_claims) >= 2:
                break
        if not compact_claims and claim_variants:
            compact_claims = claim_variants[:1]

        base_cookie_names = _collect_derived_cookie_names(rundir, origin, limit=4)
        bb_auth_headers = _collect_derived_auth_headers(rundir, origin, include_api_defaults=False, limit=3)
        api_auth_headers = _collect_derived_auth_headers(rundir, origin, include_api_defaults=True, limit=3)

        def _try_multi_carrier(make_token, *, kind, fingerprint, audit_identity, carriers_with_variants):
            for c_kind, c_name, c_variants in carriers_with_variants:
                for url in urls:
                    base = _baseline_for(url)
                    if getattr(base, "status_code", None) not in (401, 403):
                        continue
                    for claims in c_variants:
                        if summary["probed"] >= max_total_probes:
                            summary["skipped"].append("probe_budget_exhausted")
                            return None, None, None, None, None
                        tok = make_token(claims)
                        if not isinstance(tok, str) or not tok.strip() or "\r" in tok or "\n" in tok:
                            continue
                        hdrs = _carrier_headers(c_kind, c_name, tok)
                        summary["probed"] += 1
                        resp, _ = _derived_probe_accepts(
                            url, hdrs, request_fn=request_fn, baseline=base,
                        )
                        _audit_derived_probe(
                            rundir, url,
                            getattr(resp, "status_code", None) if resp is not None
                            else getattr(base, "status_code", None),
                            identity=audit_identity, artifact_kind=kind,
                            fingerprint=fingerprint, phase=f"{kind}_{c_kind}_probe",
                        )
                        if resp is not None:
                            return url, claims, tok, c_kind, c_name
            return None, None, None, None, None

        jwt_carriers = (
            [("bearer", "Authorization", bearer_claims)]
            + [("cookie", cn, compact_claims) for cn in base_cookie_names]
            + [("header", hn, compact_claims) for hn in bb_auth_headers]
        )

        # 2a. jwt_secret (HS256)
        for art in jwt_secrets:
            fp = str(art.get("fingerprint") or "")
            if not fp or fp in verified_map:
                summary["skipped"].append("jwt_secret:already_verified:%s" % (fp or "?"))
                continue
            secret = art.get("value")
            if not isinstance(secret, str) or not secret.strip():
                summary["errors"].append("jwt_secret:empty_value")
                continue
            accepted_url, accepted_claims, token, c_kind, c_name = _try_multi_carrier(
                lambda claims, _s=secret: _outputs.forge_jwt(_s, claims=claims, alg="HS256"),
                kind="jwt_secret", fingerprint=fp, audit_identity="derived:jwt_secret",
                carriers_with_variants=jwt_carriers,
            )
            if not accepted_url or not token or not c_kind:
                summary["skipped"].append("jwt_secret:not_accepted:%s" % (fp or "?"))
                continue
            probe_urls.append(accepted_url)
            role = str((accepted_claims or {}).get("role") or "admin")
            spec_jwt = _apply_carrier_to_spec({
                "identity_id": "derived-jwt-%s" % (fp[:10] or uuid.uuid4().hex[:8]),
                "origin": origin,
                "role": role,
                "claims": {k: accepted_claims[k] for k in ("sub", "role") if isinstance(accepted_claims, dict) and k in accepted_claims},
            }, c_kind, c_name, token)
            _register(spec_jwt, fp, "jwt_secret", accepted_url, carrier=f"{c_kind}:{c_name}")

        # 2b. private_key (RS256 / ES256 / ES384 / ES512)
        for art in private_keys:
            fp = str(art.get("fingerprint") or "")
            if not fp or fp in verified_map:
                summary["skipped"].append("private_key:already_verified:%s" % (fp or "?"))
                continue
            pem_val = art.get("value")
            if not isinstance(pem_val, str) or not pem_val.strip():
                summary["skipped"].append("private_key:empty_value")
                continue
            test_tok, alg_or_err = _forge_asymmetric_jwt(pem_val, compact_claims[0] if compact_claims else None)
            if not test_tok:
                summary["skipped"].append(f"private_key:{alg_or_err}:{fp or '?'}")
                continue
            accepted_url, accepted_claims, token, c_kind, c_name = _try_multi_carrier(
                lambda claims, _p=pem_val: (_forge_asymmetric_jwt(_p, claims)[0] or ""),
                kind="private_key", fingerprint=fp, audit_identity="derived:private_key",
                carriers_with_variants=jwt_carriers,
            )
            if not accepted_url or not token or not c_kind:
                summary["skipped"].append("private_key:not_accepted:%s" % (fp or "?"))
                continue
            probe_urls.append(accepted_url)
            role = str((accepted_claims or {}).get("role") or "admin")
            spec_pk = _apply_carrier_to_spec({
                "identity_id": "derived-pk-%s" % (fp[:10] or uuid.uuid4().hex[:8]),
                "origin": origin,
                "role": role,
                "claims": {k: accepted_claims[k] for k in ("sub", "role") if isinstance(accepted_claims, dict) and k in accepted_claims},
            }, c_kind, c_name, token)
            _register(spec_pk, fp, "private_key", accepted_url, carrier=f"{c_kind}:{c_name}")

        # 2c. bearer_jwt（支持 Bearer、Cookie 与黑板鉴权头多载体回放）
        for art in bearer_tokens:
            fp = str(art.get("fingerprint") or "")
            if not fp or fp in verified_map:
                summary["skipped"].append("bearer_jwt:already_verified:%s" % (fp or "?"))
                continue
            token_raw = art.get("value")
            if not isinstance(token_raw, str) or not token_raw.strip():
                summary["errors"].append("bearer_jwt:empty_value")
                continue
            tok_s = token_raw.strip()
            tok_carriers = (
                [("bearer", "Authorization", (None,))]
                + [("cookie", cn, (None,)) for cn in base_cookie_names]
                + [("header", hn, (None,)) for hn in bb_auth_headers]
            )
            accepted_url, _, _, c_kind, c_name = _try_multi_carrier(
                lambda _c, _t=tok_s: _t,
                kind="bearer_jwt", fingerprint=fp, audit_identity="derived:bearer_jwt",
                carriers_with_variants=tok_carriers,
            )
            if not accepted_url or not c_kind:
                summary["skipped"].append("bearer_jwt:not_accepted:%s" % (fp or "?"))
                continue
            probe_urls.append(accepted_url)
            t_claims, _ = _jwt_claims_and_alg_from_auth("Bearer " + tok_s)
            role = str((t_claims or {}).get("role") or "").strip()
            spec_b = _apply_carrier_to_spec({
                "identity_id": "derived-bearer-%s" % (fp[:10] or uuid.uuid4().hex[:8]),
                "origin": origin,
            }, c_kind, c_name, tok_s)
            if role:
                spec_b["role"] = role
                spec_b["claims"] = {"role": role}
            _register(spec_b, fp, "bearer_jwt", accepted_url, carrier=f"{c_kind}:{c_name}")

        # 2d. session_cookie / cookie_token（优先 Cookie 载体，其次 Bearer / 自定义头）
        for art in cookie_tokens:
            fp = str(art.get("fingerprint") or "")
            akind = str(art.get("kind") or "session_cookie").lower()
            if not fp or fp in verified_map:
                summary["skipped"].append(f"{akind}:already_verified:{fp or '?'}")
                continue
            ck_val = art.get("value")
            if not isinstance(ck_val, str) or not ck_val.strip():
                summary["errors"].append(f"{akind}:empty_value")
                continue
            tok_s = ck_val.strip()
            ck_names_art = _collect_derived_cookie_names(
                rundir, origin, hint_name=str(art.get("name") or ""), limit=4,
            )
            ck_carriers = (
                [("cookie", cn, (None,)) for cn in ck_names_art]
                + [("bearer", "Authorization", (None,))]
                + [("header", hn, (None,)) for hn in bb_auth_headers]
            )
            accepted_url, _, _, c_kind, c_name = _try_multi_carrier(
                lambda _c, _t=tok_s: _t,
                kind=akind, fingerprint=fp, audit_identity=f"derived:{akind}",
                carriers_with_variants=ck_carriers,
            )
            if not accepted_url or not c_kind:
                summary["skipped"].append(f"{akind}:not_accepted:{fp or '?'}")
                continue
            probe_urls.append(accepted_url)
            spec_ck = _apply_carrier_to_spec({
                "identity_id": "derived-cookie-%s" % (fp[:10] or uuid.uuid4().hex[:8]),
                "origin": origin,
            }, c_kind, c_name, tok_s)
            _register(spec_ck, fp, akind, accepted_url, carrier=f"{c_kind}:{c_name}")

        # 2e. api_key（优先黑板鉴权头 + X-API-Key/X-Auth-Token，其次 Bearer / Cookie）
        for art in api_keys:
            fp = str(art.get("fingerprint") or "")
            if not fp or fp in verified_map:
                summary["skipped"].append("api_key:already_verified:%s" % (fp or "?"))
                continue
            key_val = art.get("value")
            if not isinstance(key_val, str) or not key_val.strip():
                summary["errors"].append("api_key:empty_value")
                continue
            tok_s = key_val.strip()
            ak_carriers = (
                [("header", hn, (None,)) for hn in api_auth_headers]
                + [("bearer", "Authorization", (None,))]
                + [("cookie", cn, (None,)) for cn in base_cookie_names]
            )
            accepted_url, _, _, c_kind, c_name = _try_multi_carrier(
                lambda _c, _t=tok_s: _t,
                kind="api_key", fingerprint=fp, audit_identity="derived:api_key",
                carriers_with_variants=ak_carriers,
            )
            if not accepted_url or not c_kind:
                summary["skipped"].append("api_key:not_accepted:%s" % (fp or "?"))
                continue
            probe_urls.append(accepted_url)
            spec_ak = _apply_carrier_to_spec({
                "identity_id": "derived-apikey-%s" % (fp[:10] or uuid.uuid4().hex[:8]),
                "origin": origin,
            }, c_kind, c_name, tok_s)
            _register(spec_ak, fp, "api_key", accepted_url, carrier=f"{c_kind}:{c_name}")

        # 2f. jwt_alg_none 兜底探测（在真实泄露材料验证之后利用剩余预算探测）
        algnone_key = "alg_none:%s" % origin
        if algnone_key not in verified_map:
            if summary["probed"] < max_total_probes:
                accepted_url, accepted_claims, token, c_kind, c_name = _try_multi_carrier(
                    lambda claims: _outputs.forge_jwt(None, claims=claims, alg="none"),
                    kind="jwt_alg_none", fingerprint=algnone_key,
                    audit_identity="derived:alg_none",
                    carriers_with_variants=[("bearer", "Authorization", bearer_claims)],
                )
                if accepted_url and token and c_kind:
                    probe_urls.append(accepted_url)
                    role = str((accepted_claims or {}).get("role") or "admin")
                    spec_alg = _apply_carrier_to_spec({
                        "identity_id": "derived-alg-none",
                        "origin": origin,
                        "role": role,
                        "claims": {k: accepted_claims[k] for k in ("sub", "role") if isinstance(accepted_claims, dict) and k in accepted_claims},
                    }, c_kind, c_name, token)
                    _register(spec_alg, algnone_key, "jwt_alg_none", accepted_url, carrier=f"{c_kind}:{c_name}")
                else:
                    summary["skipped"].append("jwt_alg_none:not_accepted")
            else:
                summary["skipped"].append("probe_budget_exhausted")
        else:
            summary["skipped"].append("jwt_alg_none:already_verified")

    if unsupported:
        summary["skipped"].append("unsupported_kinds:%d" % len(unsupported))
    if reopened_ids_all:
        summary["reopened_task_ids"] = list(reopened_ids_all)

    bind_ids = list(registrations)
    bind_urls = list(probe_urls)
    if not bind_ids:
        for row in verified_map.values():
            if isinstance(row, dict) and row.get("identity_id"):
                bind_ids.append(str(row["identity_id"]))
                if isinstance(row.get("probe_url"), str) and row["probe_url"]:
                    bind_urls.append(row["probe_url"])
    if bind_ids:
        try:
            existing = {
                i.get("identity_id") for i in (auth.load(rundir) or {}).get("identities", [])
                if isinstance(i, dict)
            }
        except Exception:                                         # noqa: BLE001
            existing = set()
        bind_ids = [i for i in dict.fromkeys(bind_ids) if i in existing]
    if bind_ids:
        bound_total = 0
        claimed_paths: set[str] = set()
        for p_iid, p_url in reg_pairs:
            p_path = contracts.url_path(p_url) if p_url else ""
            if p_iid in bind_ids and p_url and p_path not in claimed_paths:
                claimed_paths.add(p_path)
                bound_total += _bind_derived_identity_to_pending(
                    rundir, p_iid, [p_url], override_derived_for_paths=True,
                )
        bound_total += _bind_derived_identity_to_pending(rundir, bind_ids[0], bind_urls)
        bound = max(bound_total, len(reopened_ids_all))
        summary["bound_task_count"] = bound
        try:
            state.update_checkpoint(
                rundir, derived_verified_artifacts=verified_map,
                derived_bound_task_count=bound, derived_bound_identity=bind_ids[0])
        except Exception:                                         # noqa: BLE001
            pass
    elif registrations:
        try:
            state.update_checkpoint(rundir, derived_verified_artifacts=verified_map)
        except Exception:                                         # noqa: BLE001
            pass
    return summary


# 高权新身份有界只读增量测绘（默认黑盒开启）
_INCREMENTAL_RECON_MAX_REQUESTS = 30
_INCREMENTAL_RECON_MAX_TASKS = 12
_INCREMENTAL_PATH_SKIP_EXT = frozenset({
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
    ".ttf", ".eot", ".map", ".webp", ".mp4", ".mp3", ".avi", ".pdf", ".zip",
})
_INCREMENTAL_UNSAFE_PATH_RE = re.compile(
    r"(?:^|/)(?:delete|remove|destroy|drop|purge|truncate|logout|signout|revoke|cancel|reset|"
    r"deactivate|disable|restore|shutdown|reboot)(?:/|$)",
    re.I,
)
_INCREMENTAL_QUOTED_PATH_RE = re.compile(r"""(["'`])(/[A-Za-z0-9_\-./~%?=&@!]{1,180})\1""")
_INCREMENTAL_HTML_ATTR_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'<>\s]{1,240})["']""", re.I)


def incremental_recon_enabled() -> bool:
    """回滚开关：FX_L2_INCREMENTAL_RECON=0 关闭高权新身份增量重爬。"""
    return os.environ.get("FX_L2_INCREMENTAL_RECON", "1").strip() != "0"


def _incremental_recon_min_remaining_sec() -> float:
    try:
        return max(0.0, float(os.environ.get("FX_L2_INCREMENTAL_RECON_MIN_REMAINING_SEC", "180")))
    except (TypeError, ValueError):
        return 180.0


def incremental_recon_budget_allows(budget_policy) -> bool:
    """剩余总预算 >= 180s（未启用预算限制时视为满足）才允许高权增量重爬。"""
    if budget_policy is None or not getattr(budget_policy, "enabled", False):
        return True
    try:
        return float(budget_policy.remaining()) >= _incremental_recon_min_remaining_sec()
    except Exception:                                             # noqa: BLE001
        return False


def _identity_role_rank_for_recon(ident) -> int:
    if not isinstance(ident, dict):
        return 4
    role = ""
    try:
        resolved = auth.resolve_principal(ident)
        role = str(resolved.get("role") or "").strip()
    except Exception:                                             # noqa: BLE001
        role = ""
    if not role:
        role = str(_safe_claims_dict(ident).get("role") or "").strip()
    if not role:
        sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
        echo = sess.get("claims_echo") if isinstance(sess.get("claims_echo"), dict) else {}
        role = str(echo.get("role") or "").strip()
    return _l0._identity_role_rank(role, str(ident.get("identity_id") or ""))


def _identity_principal_key_for_recon(ident) -> tuple[str, str, str]:
    """生成用于区分高权主体是否不同的规范化主体键 (subject, role, team)。"""
    if not isinstance(ident, dict):
        return ("", "", "")
    resolved = {}
    try:
        r = auth.resolve_principal(ident)
        if isinstance(r, dict):
            resolved = r
    except Exception:                                             # noqa: BLE001
        resolved = {}
    claims = _safe_claims_dict(ident)
    sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
    echo = sess.get("claims_echo") if isinstance(sess.get("claims_echo"), dict) else {}
    subject = ""
    for src in (resolved, claims, echo, ident):
        for k in ("sub", "email", "username", "user", "account", "user_id", "uid", "id"):
            val = src.get(k)
            if val is not None and str(val).strip():
                subject = str(val).strip().lower()
                break
        if subject:
            break
    if not subject:
        subject = str(ident.get("identity_id") or "").strip().lower()
    role = str(resolved.get("role") or claims.get("role") or echo.get("role") or "").strip().lower()
    team = str(resolved.get("team") or claims.get("team") or echo.get("team") or "").strip().lower()
    return (subject, role, team)


def _initial_recon_baseline(auth_ctx, origin) -> tuple[int, set[tuple[str, str, str]]]:
    """返回初始已核验（优先 L0 已完成认证重爬）身份的最低 rank 值与高权主体集合。"""
    target_origin = contracts.url_origin(str(origin or ""))
    if not target_origin or not isinstance(auth_ctx, dict):
        return 4, set()
    identities = auth_ctx.get("identities")
    if not isinstance(identities, list):
        return 4, set()
    initial_verified = []
    initial_crawled = []
    for ident in identities:
        if not isinstance(ident, dict):
            continue
        io = contracts.url_origin(str(ident.get("origin") or auth_ctx.get("origin") or ""))
        if io != target_origin:
            continue
        if ident.get("source") in ("derived-artifact", "human-hot-inject"):
            continue
        if ident.get("verification_failed") is True or (
            isinstance(ident.get("verified"), dict) and ident["verified"].get("ok") is False
        ):
            continue
        if not auth._is_verified_record(ident.get("verified")):
            continue
        initial_verified.append(ident)
        if ident.get("l0_auth_crawled") is True:
            initial_crawled.append(ident)
    pool = initial_crawled if initial_crawled else initial_verified
    if not pool:
        return 4, set()
    ranks = []
    high_priv_principals: set[tuple[str, str, str]] = set()
    for ident in pool:
        r = _identity_role_rank_for_recon(ident)
        ranks.append(r)
        if r <= 1:
            high_priv_principals.add(_identity_principal_key_for_recon(ident))
    return (min(ranks) if ranks else 4), high_priv_principals


def select_incremental_recon_candidate(
    auth_ctx,
    origin,
    new_ids,
    *,
    initial_min_role_rank: int,
    initial_high_priv_principals: set | None = None,
    done_ids: set | None = None,
    derived_done_origins: set | None = None,
):
    """挑选可触发有界只读增量测绘的高权新身份；无合格候选时返回 None。

    触发条件（二选一）：
      1. rank < initial_min_role_rank（权限高于初始已核验/已重爬身份）；
      2. source == 'derived-artifact' 且 rank <= 1 且主体不同于初始高权主体，
         同时该 origin 尚未触发过派生高权增测（每源站最多 1 次硬上限）。
    """
    target_origin = contracts.url_origin(str(origin or ""))
    if not target_origin or not isinstance(auth_ctx, dict):
        return None
    identities = auth_ctx.get("identities")
    if not isinstance(identities, list):
        return None
    new_id_set = {str(x).strip() for x in (new_ids or ()) if str(x).strip()}
    if not new_id_set:
        return None
    done_set = done_ids if isinstance(done_ids, set) else set()
    derived_origins = derived_done_origins if isinstance(derived_done_origins, set) else set()
    init_hp = initial_high_priv_principals if isinstance(initial_high_priv_principals, (set, frozenset)) else set()
    candidates = []
    for ident in identities:
        if not isinstance(ident, dict):
            continue
        iid = str(ident.get("identity_id") or "").strip()
        if not iid or iid not in new_id_set or iid in done_set:
            continue
        io = contracts.url_origin(str(ident.get("origin") or auth_ctx.get("origin") or ""))
        if io != target_origin:
            continue
        if ident.get("verification_failed") is True or (
            isinstance(ident.get("verified"), dict) and ident["verified"].get("ok") is False
        ):
            continue
        src = ident.get("source")
        is_verified = auth._is_verified_record(ident.get("verified"))
        if not (is_verified or src in ("derived-artifact", "human-hot-inject")):
            continue
        rank = _identity_role_rank_for_recon(ident)
        strictly_higher = rank < initial_min_role_rank
        derived_new_hp = (
            src == "derived-artifact"
            and rank <= 1
            and target_origin not in derived_origins
            and _identity_principal_key_for_recon(ident) not in init_hp
        )
        if not (strictly_higher or derived_new_hp):
            continue
        candidates.append((rank, iid, ident))
    if not candidates:
        return None
    candidates.sort(key=lambda x: (x[0], x[1]))
    return candidates[0]


def _incremental_session_headers(identity_rec) -> dict:
    if not isinstance(identity_rec, dict):
        return {}
    sess = identity_rec.get("session") if isinstance(identity_rec.get("session"), dict) else {}
    try:
        headers, cookies = auth.materialise(sess)
    except Exception:                                             # noqa: BLE001
        return {}
    out = {}
    for k, v in (headers or {}).items():
        if not isinstance(k, str) or not isinstance(v, str) or not v or v == "<redacted>":
            continue
        if k.lower() in ("host", "content-length", "cookie"):
            continue
        out[k] = v
    cookie_parts = []
    for c in (cookies or ()):
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        val = c.get("value")
        if name and isinstance(val, str) and val and val != "<redacted>":
            cookie_parts.append(f"{name}={val}")
    if cookie_parts:
        out["Cookie"] = "; ".join(cookie_parts)
    return out


def _incremental_is_js_response(url: str, ctype: str, body: str) -> bool:
    path = urllib.parse.urlsplit(str(url or "")).path.lower()
    ct = str(ctype or "").lower()
    if path.endswith((".js", ".mjs")) or "javascript" in ct or "ecmascript" in ct:
        return True
    head = str(body or "")[:1500].lstrip()
    return bool(
        head and re.match(r"(?i)(?:import\s|export\s|const\s|let\s|var\s|function\s|\(function|!function|webpack)", head)
        and ("fetch(" in (body or "")[:200000] or "axios" in (body or "")[:200000] or "/api/" in (body or "")[:200000])
    )


def _incremental_route_dict(origin: str, method, url, *, query_params=(), body_params=(), param_types=None,
                            req_ct="", json_like=False, graphql_op=None):
    origin_n = contracts.url_origin(str(origin or ""))
    if not origin_n or not isinstance(url, str) or not url.strip():
        return None
    raw_u = url.strip()
    if "\\" in raw_u or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_u):
        return None
    try:
        abs_u = urllib.parse.urljoin(origin_n + "/", raw_u)
    except ValueError:
        return None
    if contracts.url_origin(abs_u) != origin_n or contracts.has_placeholders(abs_u):
        return None
    meth = str(method or "GET").strip().upper()
    if meth not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        return None
    sp = urllib.parse.urlsplit(abs_u)
    clean_u = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", sp.query, ""))
    q_keys = list(dict.fromkeys(
        [str(k) for k, _ in urllib.parse.parse_qsl(sp.query, keep_blank_values=True) if k]
        + contracts.sanitize_param_names(query_params or (), max_items=16)
    ))
    b_keys = contracts.sanitize_param_names(body_params or (), max_items=16)
    return {
        "url": clean_u,
        "method": meth,
        "query_params": q_keys,
        "body_params": b_keys,
        "param_types": contracts.sanitize_param_types(param_types or {}),
        "request_content_type": str(req_ct or "")[:64],
        "json_like": bool(json_like or "json" in str(req_ct or "").lower()),
        "graphql_op": graphql_op if isinstance(graphql_op, dict) else None,
        "source": "incremental_recon",
    }


def _incremental_extract_routes(body: str, page_url: str, origin: str, *, ctype: str = "") -> list[dict]:
    routes = []
    seen = set()

    def _add(r):
        if not isinstance(r, dict):
            return
        key = (r.get("method"), contracts.url_path(r.get("url") or ""), tuple(r.get("query_params") or ()))
        if key in seen:
            return
        seen.add(key)
        routes.append(r)

    text = str(body or "")
    if not text:
        return routes
    if _incremental_is_js_response(page_url, ctype, text):
        try:
            src_endpoints = _l0._source_endpoints(text[:512000], page_url)
        except Exception:                                         # noqa: BLE001
            src_endpoints = []
        for rec in src_endpoints[:160]:
            if not isinstance(rec, dict):
                continue
            dpath = str(rec.get("declared_path") or "").strip()
            if not dpath:
                continue
            full = urllib.parse.urljoin(origin + "/", dpath)
            _add(_incremental_route_dict(
                origin, rec.get("method") or "GET", full,
                query_params=rec.get("query_params") or (),
                body_params=rec.get("body_params") or (),
                param_types=rec.get("param_types") or {},
                req_ct=rec.get("request_content_type") or "",
                json_like=("json" in str(rec.get("request_content_type") or "").lower()),
                graphql_op=rec.get("graphql_op"),
            ))
        try:
            for cu in _l0.discover_lazy_chunk_urls(text[:512000], page_url, html_bodies=()):
                _add(_incremental_route_dict(origin, "GET", cu))
        except Exception:                                         # noqa: BLE001
            pass
    # HTML 链接/脚本/表单属性
    for m in _INCREMENTAL_HTML_ATTR_RE.finditer(text[:512000]):
        ref = str(m.group(1) or "").strip()
        if not ref or ref.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
            continue
        full = urllib.parse.urljoin(page_url, ref)
        if contracts.url_origin(full) != contracts.url_origin(origin):
            continue
        _add(_incremental_route_dict(origin, "GET", full))
    # 通用引号路径字面量（JS fetch / JSON links / 页面配置）
    for m in _INCREMENTAL_QUOTED_PATH_RE.finditer(text[:512000]):
        raw_p = str(m.group(2) or "").strip()
        if not raw_p or any(ch in raw_p for ch in "{}$<>:\\"):
            continue
        if raw_p.startswith("//"):
            continue
        full = urllib.parse.urljoin(page_url, raw_p)
        if contracts.url_origin(full) != contracts.url_origin(origin):
            continue
        _add(_incremental_route_dict(origin, "GET", full))
    return routes


def run_incremental_recon(rundir, target_origin, identity_record, *, budget_policy=None,
                          max_requests: int = _INCREMENTAL_RECON_MAX_REQUESTS,
                          max_tasks: int = _INCREMENTAL_RECON_MAX_TASKS,
                          scope_ports=None, profile: str = "blackbox"):
    """高权新身份有界只读增量重爬：最多 max_requests 个安全 GET，提取路由与对象 ID 并生成增量任务。"""
    summary = {
        "enabled": incremental_recon_enabled(),
        "identity_id": "",
        "requests": 0,
        "routes": 0,
        "tasks": [],
        "ids_added": 0,
        "errors": [],
        "skipped_reason": "",
    }
    if not incremental_recon_enabled():
        summary["skipped_reason"] = "disabled"
        return summary
    if str(profile or "blackbox").strip().lower() != "blackbox":
        summary["skipped_reason"] = "profile_not_blackbox"
        return summary
    if not incremental_recon_budget_allows(budget_policy):
        summary["skipped_reason"] = "budget_insufficient"
        return summary
    origin = contracts.url_origin(str(target_origin or ""))
    if not origin or not isinstance(identity_record, dict):
        summary["skipped_reason"] = "invalid_origin_or_identity"
        return summary
    if identity_record.get("verification_failed") is True or (
        isinstance(identity_record.get("verified"), dict)
        and identity_record["verified"].get("ok") is False
    ):
        summary["skipped_reason"] = "identity_verification_failed"
        return summary
    iid = str(identity_record.get("identity_id") or "").strip()
    if not iid or iid == "anonymous":
        summary["skipped_reason"] = "invalid_identity"
        return summary
    summary["identity_id"] = iid
    headers = _incremental_session_headers(identity_record)
    if not headers:
        summary["skipped_reason"] = "no_session_material"
        return summary
    try:
        max_req = max(1, min(_INCREMENTAL_RECON_MAX_REQUESTS, int(max_requests or 0)))
    except (TypeError, ValueError):
        max_req = _INCREMENTAL_RECON_MAX_REQUESTS
    try:
        max_t = max(0, min(24, int(max_tasks or 0)))
    except (TypeError, ValueError):
        max_t = _INCREMENTAL_RECON_MAX_TASKS
    scope_hosts = []
    try:
        meta = state.read(rundir, "meta") or {}
        scope_hosts = list(meta.get("scope") or [])
        if scope_ports is None:
            cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
            scope_ports = cfg.get("scope_ports") or None
    except Exception:                                             # noqa: BLE001
        meta = {}
        scope_hosts = []
    if not tools.SCOPE_HOSTS and scope_hosts:
        try:
            tools.set_scope(scope_hosts, ports=scope_ports, wildcard=False)
        except Exception:                                         # noqa: BLE001
            pass
    try:
        tools.check_scope(origin)
    except Exception:                                             # noqa: BLE001
        summary["skipped_reason"] = "out_of_scope"
        return summary

    ids_path = os.path.join(rundir, "l0_ids.json")
    ids_envelope = {"version": 2, "buckets": {}}
    try:
        if os.path.isfile(ids_path):
            with open(ids_path, encoding="utf-8") as fh:
                loaded_ids = json.load(fh)
            if isinstance(loaded_ids, dict):
                if loaded_ids.get("version") == 2 and isinstance(loaded_ids.get("buckets"), dict):
                    ids_envelope = loaded_ids
                else:
                    ids_envelope = {"version": 2, "buckets": dict(loaded_ids)}
    except Exception:                                             # noqa: BLE001
        ids_envelope = {"version": 2, "buckets": {}}
    ids_changed = False
    discovered_id_rows: list[dict] = []
    seen_id_sigs = set()
    for items in ids_envelope.get("buckets", {}).values():
        if isinstance(items, list):
            for it in items:
                if isinstance(it, dict):
                    seen_id_sigs.add((it.get("collection"), it.get("value"), it.get("field"), it.get("record_key")))

    route_map: dict[tuple[str, str], dict] = {}
    route_order: list[tuple[str, str]] = []

    def _remember_route(r):
        if not isinstance(r, dict) or not r.get("url"):
            return
        key = (r["method"], r["url"])
        if key not in route_map:
            route_map[key] = r
            route_order.append(key)
        else:
            cur = route_map[key]
            for pk in ("query_params", "body_params"):
                if r.get(pk):
                    cur[pk] = list(dict.fromkeys(list(cur.get(pk) or ()) + list(r.get(pk) or ())))[:16]
            if r.get("param_types") and not cur.get("param_types"):
                cur["param_types"] = dict(r["param_types"])
            if r.get("request_content_type") and not cur.get("request_content_type"):
                cur["request_content_type"] = r["request_content_type"]
            if r.get("graphql_op") and not cur.get("graphql_op"):
                cur["graphql_op"] = r["graphql_op"]

    # 种子 URL：根路径 + L0 已观测的同源页面/脚本 + 黑板/已发现路由（全部仅 GET）
    seeds = [origin + "/"]
    try:
        l0_rows = state.read(rundir, "l0") or []
    except Exception:                                             # noqa: BLE001
        l0_rows = []
    for ep in l0_rows if isinstance(l0_rows, list) else []:
        if not isinstance(ep, dict):
            continue
        u = str(ep.get("url") or "").strip()
        if not u or str(ep.get("method") or "GET").upper() != "GET":
            continue
        if contracts.url_origin(u) != origin or contracts.has_placeholders(u):
            continue
        if _INCREMENTAL_UNSAFE_PATH_RE.search(contracts.url_path(u)):
            continue
        seeds.append(u)
        if len(seeds) >= 12:
            break
    try:
        bb = state.get_origin_blackboard(rundir, origin)
        for dr in (bb.get("discovered_routes") or ()) if isinstance(bb, dict) else ():
            if isinstance(dr, dict) and str(dr.get("method") or "GET").upper() == "GET" and dr.get("url"):
                seeds.append(str(dr["url"]))
        for raw_du in (state.read(rundir, "l2_discovered") or ()):
            if isinstance(raw_du, str) and raw_du.strip():
                seeds.append(raw_du.strip())
    except Exception:                                             # noqa: BLE001
        pass
    queue = []
    queued = set()
    for u in seeds:
        try:
            abs_u = urllib.parse.urljoin(origin + "/", str(u))
        except ValueError:
            continue
        if contracts.url_origin(abs_u) != origin or contracts.has_placeholders(abs_u):
            continue
        sp = urllib.parse.urlsplit(abs_u)
        if _INCREMENTAL_UNSAFE_PATH_RE.search(sp.path or "/"):
            continue
        clean = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", sp.query, ""))
        if clean not in queued:
            queued.add(clean)
            queue.append(clean)

    fetched = set()
    fetched_status_by_path: dict[str, int] = {}
    audit_log_path = os.path.join(rundir, "logs", "l2_incremental_recon.jsonl")
    request_count = 0
    while queue and request_count < max_req:
        if budget_policy is not None and getattr(budget_policy, "enabled", False):
            try:
                if float(budget_policy.remaining()) <= 5.0:
                    break
            except Exception:                                     # noqa: BLE001
                break
        url = queue.pop(0)
        if url in fetched:
            continue
        sp = urllib.parse.urlsplit(url)
        path_low = (sp.path or "/").lower()
        if any(path_low.endswith(ext) for ext in _INCREMENTAL_PATH_SKIP_EXT):
            continue
        if _INCREMENTAL_UNSAFE_PATH_RE.search(sp.path or "/"):
            continue
        fetched.add(url)
        request_count += 1
        status = None
        body = ""
        ctype = ""
        try:
            tools.check_scope(url)
            resp = tools._request_for(
                "GET", url, identity=iid, anonymous=True, isolated=True,
                headers_override=headers, timeout=8, allow_redirects=False,
            )
            status = getattr(resp, "status_code", None)
            if isinstance(status, int):
                _fp = contracts.url_path(url)
                if _fp and (_fp not in fetched_status_by_path or (200 <= status < 300)):
                    fetched_status_by_path[_fp] = status
            ctype = str((getattr(resp, "headers", None) or {}).get("content-type") or "")
            body = (getattr(resp, "text", None) or "")[:512000]
        except Exception as exc:                                  # noqa: BLE001
            summary["errors"].append(f"{contracts.url_path(url)}:{type(exc).__name__}")
            continue
        safe_ev_body = auth.redact(body[:400])
        rec_audit = {
            "ts": state.now(),
            "event": "tool_call",
            "tool": "incremental_recon",
            "method": "GET",
            "url": auth.redact(url),
            "status": status,
            "length": len(body),
            "observed_by": iid,
            "result_head": json.dumps({
                "status": status, "content_type": ctype, "body_head": safe_ev_body,
            }, ensure_ascii=False),
            "evidence_body": safe_ev_body,
        }
        ref = ""
        try:
            ref, _ln = state.append_jsonl_with_ref(rundir, audit_log_path, rec_audit, set_evidence_ref=True)
        except Exception:                                         # noqa: BLE001
            ref = ""
        if status in (301, 302, 303, 307, 308):
            loc = str((getattr(resp, "headers", None) or {}).get("location") or "").strip()
            if loc and not _INCREMENTAL_UNSAFE_PATH_RE.search(contracts.url_path(urllib.parse.urljoin(url, loc))):
                nxt = urllib.parse.urljoin(url, loc)
                if contracts.url_origin(nxt) == origin and not contracts.has_placeholders(nxt):
                    nsp = urllib.parse.urlsplit(nxt)
                    nclean = urllib.parse.urlunsplit((nsp.scheme, nsp.netloc, nsp.path or "/", nsp.query, ""))
                    if nclean not in queued and nclean not in fetched:
                        queued.add(nclean)
                        queue.append(nclean)
        if isinstance(status, int) and 200 <= status < 300 and body:
            try:
                if body.lstrip().startswith(("{", "[")):
                    before_sigs = set(seen_id_sigs)
                    changed = _l0._collect_ids(body[:512000], url, ids_envelope, identity=iid, from_log=ref or None)
                    if changed:
                        ids_changed = True
                        for items in ids_envelope.get("buckets", {}).values():
                            if not isinstance(items, list):
                                continue
                            for it in items:
                                if not isinstance(it, dict):
                                    continue
                                sig = (it.get("collection"), it.get("value"), it.get("field"), it.get("record_key"))
                                if sig not in before_sigs and sig not in seen_id_sigs:
                                    seen_id_sigs.add(sig)
                                    discovered_id_rows.append({
                                        "collection": it.get("collection"), "value": it.get("value"),
                                        "field": it.get("field"), "record_key": it.get("record_key"),
                                        "source_url": url, "evidence_ref": ref or "",
                                    })
            except Exception:                                     # noqa: BLE001
                pass
            try:
                routes_here = _incremental_extract_routes(body, url, origin, ctype=ctype)
            except Exception:                                     # noqa: BLE001
                routes_here = []
            for r in routes_here:
                _remember_route(r)
                if r.get("method") == "GET":
                    ru = r.get("url") or ""
                    if not ru or ru in queued or ru in fetched:
                        continue
                    rsp = urllib.parse.urlsplit(ru)
                    rpl = (rsp.path or "/").lower()
                    if any(rpl.endswith(ext) for ext in _INCREMENTAL_PATH_SKIP_EXT):
                        continue
                    if _INCREMENTAL_UNSAFE_PATH_RE.search(rsp.path or "/"):
                        continue
                    if len(queue) < 48:
                        queued.add(ru)
                        queue.append(ru)

    summary["requests"] = request_count
    if ids_changed:
        try:
            with _STATE_LOCK:
                state._atomic_write(ids_path, json.dumps(ids_envelope, ensure_ascii=False, indent=2) + "\n")
        except Exception as exc:                                  # noqa: BLE001
            summary["errors"].append(f"ids_write:{type(exc).__name__}")
    summary["ids_added"] = len(discovered_id_rows)

    all_routes = [route_map[k] for k in route_order if k in route_map]
    summary["routes"] = len(all_routes)
    # 回写黑板与 l2_discovered（只读发现，不写任何状态）
    try:
        bb_routes = [{
            "url": r["url"], "method": r["method"],
            "query_params": list(r.get("query_params") or ()),
            "body_params": list(r.get("body_params") or ()),
            "param_types": dict(r.get("param_types") or {}),
            "request_content_type": r.get("request_content_type") or "",
        } for r in all_routes if r.get("method") == "GET"][:48]
        if bb_routes and state.site_blackboard_enabled():
            state.update_site_blackboard(rundir, origin, {"discovered_routes": bb_routes})
        get_urls = list(dict.fromkeys(r["url"] for r in all_routes if r.get("method") == "GET"))
        if get_urls:
            def _mut_disc(cur):
                out = list(cur or [])
                for gu in get_urls[:48]:
                    if gu not in out:
                        out.append(gu)
                return out[:200]
            state.update(rundir, "l2_discovered", _mut_disc, default=[])
    except Exception:                                             # noqa: BLE001
        pass

    # 从新发现路由生成有界只读增量任务（写入 l1 原子队列）
    new_tasks: list[dict] = []
    if max_t > 0 and all_routes:
        try:
            l1_now = state.read(rundir, "l1") or []
        except Exception:                                         # noqa: BLE001
            l1_now = []
        existing_ids = {str(t.get("task_id")) for t in l1_now if isinstance(t, dict) and t.get("task_id")}
        existing_ep_methods = {
            (str(t.get("method") or "GET").upper(), contracts.url_path(str(t.get("endpoint") or "")))
            for t in l1_now if isinstance(t, dict) and t.get("endpoint")
        }
        l0_2xx_get_paths = {
            contracts.url_path(str(ep.get("url") or ""))
            for ep in (l0_rows if isinstance(l0_rows, list) else ())
            if isinstance(ep, dict)
            and ep.get("url")
            and str(ep.get("method") or "GET").upper() == "GET"
            and isinstance(ep.get("status"), int)
            and 200 <= ep["status"] < 300
        }
        known_declared_ep_methods = existing_ep_methods | {
            (str(ep.get("method") or "GET").upper(), contracts.url_path(str(ep.get("url") or "")))
            for ep in (l0_rows if isinstance(l0_rows, list) else ())
            if isinstance(ep, dict) and ep.get("url")
        }
        sensitive_re = getattr(l1_plan, "_SENSITIVE_EXT_RE", re.compile(r"\.(?:env|bak|sql|git|conf|ini|yml|yaml)\Z", re.I))
        seen_route_keys = set()
        candidates = []
        for r in all_routes:
            u = r.get("url") or ""
            if not u or contracts.url_origin(u) != origin or contracts.has_placeholders(u):
                continue
            d_meth = str(r.get("method") or "GET").upper()
            d_path = contracts.url_path(u)
            if _INCREMENTAL_UNSAFE_PATH_RE.search(d_path):
                continue
            if any(d_path.lower().endswith(ext) for ext in _INCREMENTAL_PATH_SKIP_EXT) or d_path.lower().endswith((".js", ".mjs")):
                continue
            if fetched_status_by_path.get(d_path) in (404, 405, 410):
                continue
            is_boundary = d_meth in ("PUT", "PATCH", "DELETE")
            eff_meth = "GET" if is_boundary else d_meth
            if eff_meth != "GET":
                # 增量测绘默认只读：发现写路由转为只读边界核验，绝不自动发写请求
                eff_meth = "GET"
                is_boundary = True
            if is_boundary and (d_meth, d_path) in known_declared_ep_methods:
                continue
            if eff_meth == "GET" and not is_boundary and d_path in l0_2xx_get_paths:
                continue
            if (eff_meth, d_path) in existing_ep_methods or (eff_meth, d_path) in seen_route_keys:
                continue
            if sensitive_re.search(d_path):
                d_atk = "sensitive_file"
            elif is_boundary:
                d_atk = "unauth_access"
            elif _DERIVED_HIGH_PRIV_PATH_RE.search(d_path):
                d_atk = "func_authz"
            elif (r.get("query_params") or r.get("body_params")):
                d_atk = "sqli"
            else:
                d_atk = "unauth_access"
            if d_atk not in l1_plan.ATTACK_SPECS:
                d_atk = "unauth_access"
            rc_disc = contracts.build_request_contract({
                "url": u, "method": eff_meth,
                "query_params": r.get("query_params") or [],
                "body_params": ([] if is_boundary else (r.get("body_params") or [])),
                "request_content_type": ("" if is_boundary else (r.get("request_content_type") or "")),
                "param_types": ({} if is_boundary else (r.get("param_types") or {})),
                "json_like": (False if is_boundary else bool(r.get("json_like"))),
                "graphql_op": (None if is_boundary else r.get("graphql_op")),
            }, method=eff_meth)
            base_tid = l1_plan._stable_id(d_meth, u, d_atk)
            tid = f"{base_tid}-inc1"
            if tid in existing_ids or base_tid in existing_ids:
                continue
            new_t = {
                "task_id": tid,
                "root_task_id": base_tid,
                "endpoint": u,
                "method": eff_meth,
                "attack": d_atk,
                "primitive": l1_plan.ATTACK_SPECS[d_atk]["primitive"],
                "priority": 1,
                "tier": 1,
                "order_phase": 1,
                "reason": (
                    f"高权新身份 {iid} 有界只读增量重爬发现的同源隐藏路由"
                    + (f"（声明方法 {d_meth}，安全只读边界核验）" if is_boundary else "跟进核验")
                ),
                "source": "incremental_recon",
                "status": "pending",
                "escalation_round": 1,
                "request_contract": rc_disc,
                "incremental_identity_id": iid,
            }
            if is_boundary:
                new_t["discovered_method"] = d_meth
                new_t["note"] = f"discovered_method={d_meth}; safe_methods=GET,OPTIONS"
            if d_atk not in auth._AUTHZ_LOW_PRIV_ATTACKS:
                new_t["preferred_identity_id"] = iid
                new_t["derived_identity_bound"] = True
            if d_atk == "func_authz" or _DERIVED_HIGH_PRIV_PATH_RE.search(d_path):
                new_t["requires_auth"] = True
            if rc_disc.get("query_params") or rc_disc.get("body_params"):
                new_t["need_params"] = list(dict.fromkeys(
                    list(rc_disc.get("query_params") or ()) + list(rc_disc.get("body_params") or ())
                ))[:6]
            if discovered_id_rows:
                # 仅附带同集合/同端点的对象 ID 提示，避免跨路由灌入无关对象 ID
                rel_ids = [
                    row for row in discovered_id_rows
                    if row.get("collection") and (
                        row["collection"].rstrip("/") == d_path.rstrip("/")
                        or row["collection"].rstrip("/").startswith(d_path.rstrip("/") + "/")
                    )
                ][:8]
                if rel_ids:
                    new_t["discovered_object_ids"] = rel_ids
            candidates.append(new_t)
            seen_route_keys.add((eff_meth, d_path))
            existing_ep_methods.add((eff_meth, d_path))
            if len(candidates) >= max_t:
                break
        if candidates:
            def _mut_l1(cur):
                lst = list(cur or [])
                cur_ids = {str(t.get("task_id")) for t in lst if isinstance(t, dict) and t.get("task_id")}
                for t in candidates:
                    if t["task_id"] not in cur_ids:
                        lst.append(t)
                        cur_ids.add(t["task_id"])
                return lst
            try:
                with _STATE_LOCK:
                    state.update(rundir, "l1", _mut_l1, default=[])
                new_tasks = candidates
            except Exception as exc:                              # noqa: BLE001
                summary["errors"].append(f"l1_write:{type(exc).__name__}")
                new_tasks = []
    summary["tasks"] = new_tasks
    try:
        state.append_jsonl_with_ref(
            rundir, audit_log_path,
            {
                "ts": state.now(),
                "event": "incremental_recon_summary",
                "identity_id": iid,
                "requests": request_count,
                "routes": len(all_routes),
                "tasks": len(new_tasks),
                "ids_added": len(discovered_id_rows),
                "skipped_reason": "",
            },
            set_evidence_ref=False,
        )
    except Exception:                                             # noqa: BLE001
        pass
    return summary


def _with_run_runtime_profile(fn):
    import functools

    @functools.wraps(fn)
    def _wrapped(rundir, *args, **kwargs):
        meta = state.read(rundir, "meta") or {}
        meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
        eff_prof = _parsers.normalize_profile(kwargs.get("profile") or meta_cfg.get("profile") or "blackbox")
        eff_freg = kwargs.get("flag_regex") if kwargs.get("flag_regex") is not None else meta_cfg.get("flag_regex")
        with _parsers.runtime_profile(eff_prof, flag_regex=eff_freg):
            return fn(rundir, *args, **kwargs)

    return _wrapped


def _with_l2_survival_guard(fn):
    import functools

    @functools.wraps(fn)
    def _wrapped(rundir, *args, **kwargs):
        if not _rate_breaker.l2_rate_guard_enabled():
            return fn(rundir, *args, **kwargs)
        with _rate_breaker.open_rundir_guard(
            rundir,
            on_proxy_rotate=tools.set_active_proxy,
            legacy_in_memory=True,
        ):
            return fn(rundir, *args, **kwargs)

    return _wrapped


@_with_run_runtime_profile
@_with_l2_survival_guard
@_browser_job
def run(rundir, *, rounds=DEFAULT_ROUNDS, max_tasks=None, only=None,
        time_budget_sec=None, budget_clock=None, budget_policy=None,
        resume_deferred=False, profile=None, flag_regex=None,
        interrupt_event=None):
    tasks = state.read(rundir, "l1")
    if tasks is None:
        raise state.LayerError("l1_tasks.json 不存在——请先跑 `l1`")

    meta = state.read(rundir, "meta") or {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    eff_profile = str(profile or meta_cfg.get("profile") or "blackbox").strip().lower()
    if eff_profile not in ("blackbox", "ctf"):
        eff_profile = "blackbox"
    eff_flag_regex = flag_regex if flag_regex is not None else meta_cfg.get("flag_regex")

    try:
        auth.reset_auto_refresh_state()
    except Exception:                                             # noqa: BLE001
        pass
    # 若 rundir 存在 hot_auth.json，先自动合并入 l0_auth.json
    if hasattr(auth, "maybe_ingest_hot_auth"):
        try:
            auth.maybe_ingest_hot_auth(rundir, target_origin=meta.get("target"))
        except Exception as exc:                                  # noqa: BLE001
            print(f"  ⚠️ hot_auth.json 注入失败（已忽略）：{type(exc).__name__}: {exc}")

    global _AUTH_CONTEXT, _AUTH_LOAD_ERROR
    _AUTH_CONTEXT, _AUTH_LOAD_ERROR, _TASK_LOCAL.auth = None, None, None
    try:
        _AUTH_CONTEXT = auth.load(rundir)
    except Exception as exc:
        _AUTH_LOAD_ERROR = "auth product could not be loaded (%s): %s" % (
            type(exc).__name__, auth.redact(str(exc)))
    scope = meta.get("scope") or []
    scope_ports = meta_cfg.get("scope_ports") or None
    tools.set_scope(scope, ports=scope_ports, wildcard=False)
    try:
        _dead_roots = set()
        for _ep_r in (state.read(rundir, "l0") or ()):
            if not isinstance(_ep_r, dict):
                continue
            if str(_ep_r.get("method") or "GET").upper() != "GET":
                continue
            _eu = str(_ep_r.get("url") or "").strip()
            if not _eu:
                continue
            _sp_r = urllib.parse.urlsplit(_eu)
            if (_sp_r.path or "/") != "/" or _sp_r.query:
                continue
            if _ep_r.get("status") in (404, 405, 410) and _ep_r.get("html_like") is not True:
                _ro = contracts.url_origin(_eu)
                if _ro:
                    _dead_roots.add(_ro)
        if hasattr(tools, "set_known_dead_roots"):
            tools.set_known_dead_roots(_dead_roots)
    except Exception:                                             # noqa: BLE001
        pass
    initial_min_role_rank, initial_high_priv_principals = _initial_recon_baseline(
        _AUTH_CONTEXT, str(meta.get("target") or "")
    )

    # 执行前消费已落盘派生材料，仅在 401/403 被实际 2xx 逆转时写回身份池并绑定受限任务。
    derived_auto = {"registered_ids": [], "probed": 0}
    try:
        derived_auto = _auto_verify_derived_artifacts(
            rundir, str(meta.get("target") or ""), tasks=tasks)
        if derived_auto.get("registered_ids"):
            try:
                _AUTH_CONTEXT = auth.load(rundir)
            except Exception as exc:                              # noqa: BLE001
                print("  ⚠️ 派生身份已登记但认证上下文重载失败：%s" % type(exc).__name__)
            print("  🔑 任务前派生材料验证：登记身份 %d 个，绑定受限任务 %d 个" % (
                len(derived_auto.get("registered_ids") or []),
                int(derived_auto.get("bound_task_count") or 0)))
        if (derived_auto.get("registered_ids")
                or int(derived_auto.get("bound_task_count") or 0)):
            # register_derived_identity 可能重开 401/403 受阻任务，续跑也可能补绑
            # preferred_identity_id；必须刷新任务快照，否则本轮 pending 仍是旧列表。
            tasks = state.read(rundir, "l1") or tasks
    except Exception as exc:                                      # noqa: BLE001
        derived_auto = {"registered_ids": [], "probed": 0,
                        "errors": ["auto_verify:%s" % type(exc).__name__]}

    try:
        _boot_res = auth.auto_bootstrap_self_registered_identities(
            rundir,
            str(meta.get("target") or ""),
            list(state.read(rundir, "l0") or []),
        )
        if isinstance(_boot_res, dict) and _boot_res.get("registered_ids"):
            _AUTH_CONTEXT = auth.load(rundir)
            tasks = state.read(rundir, "l1") or tasks
            if (
                os.environ.get("FX_AUTH_SELF_BOOTSTRAP_REPRIORITIZE", "1").strip() != "0"
                and len(_boot_res["registered_ids"]) >= 2
                and isinstance(tasks, list)
            ):
                _promo_cnt = 0
                for _bt in tasks:
                    if _promo_cnt >= 6:
                        break
                    if not isinstance(_bt, dict):
                        continue
                    if (
                        str(_bt.get("status") or "") == "pending"
                        and str(_bt.get("attack") or "").strip().lower() in ("idor", "func_authz", "mass_assignment")
                        and int(_bt.get("order_phase") or 2) >= 3
                    ):
                        _bt["order_phase"] = 1
                        _bt["tier"] = 1
                        _promo_cnt += 1
                if _promo_cnt > 0:
                    state.write(rundir, "l1", tasks)
                    tasks = state.read(rundir, "l1") or tasks
            print("  🔑 无种子黑盒自注册会话自举：登记身份 %d 个（%s，发包 %d 次）" % (
                len(_boot_res["registered_ids"]),
                ",".join(_boot_res["registered_ids"]),
                int(_boot_res.get("requests_made") or 0),
            ))
    except Exception as exc:                                      # noqa: BLE001
        print("  ⚠️ 自注册会话自举跳过（已隔离）：%s" % type(exc).__name__)

    # 主线程协作式 SIGINT 暂停处理（首击等待在途任务落盘，次击立即中断）
    ie = interrupt_event if interrupt_event is not None else threading.Event()
    _prev_sigint = None
    _installed_sigint = False
    if interrupt_event is None and threading.current_thread() is threading.main_thread():
        _prev_sigint = signal.getsignal(signal.SIGINT)

        def _on_sigint(signum, frame):
            if not ie.is_set():
                ie.set()
                print("\n  ⏸️ 收到 SIGINT：停止派发新任务，等待在途任务落盘后优雅暂停（再次 Ctrl+C 强制退出）...")
            else:
                if callable(_prev_sigint):
                    _prev_sigint(signum, frame)
                else:
                    raise KeyboardInterrupt

        try:
            signal.signal(signal.SIGINT, _on_sigint)
            _installed_sigint = True
        except (ValueError, OSError):
            _installed_sigint = False

    _oob_listener = None
    _oob_endpoint = (None, None)
    _TASK_LOCAL.profile = eff_profile
    _TASK_LOCAL.flag_regex = eff_flag_regex
    _TASK_LOCAL.interrupt_event = ie
    eff_allow_state_probe = l2_primitives.resolve_state_probe_allowed(
        default=bool(meta_cfg.get("allow_state_probe") is True)
    )
    _TASK_LOCAL.allow_state_probe = eff_allow_state_probe

    def _cleanup_run_locals():
        if _installed_sigint and _prev_sigint is not None:
            try:
                signal.signal(signal.SIGINT, _prev_sigint)
            except (ValueError, OSError):
                pass
        _TASK_LOCAL.profile = None
        _TASK_LOCAL.flag_regex = None
        _TASK_LOCAL.interrupt_event = None
        _TASK_LOCAL.oob_endpoint = None
        _TASK_LOCAL.allow_state_probe = None
        _TASK_LOCAL.primitive_runtime_factory = None
        try:
            if hasattr(tools, "clear_known_dead_roots"):
                tools.clear_known_dead_roots()
        except Exception:                                         # noqa: BLE001
            pass

    try:
        preflight_enabled = os.environ.get("FX_L2_PREFLIGHT", "1") != "0"
        # 每次 run 新建，键为规范化端点、实际方法、所用身份。
        baseline_cache = {}
        endpoints = list(state.read(rundir, "l0") or []) if preflight_enabled else []

        only_set = set(only) if only else None
        pending = [
            t for t in tasks
            if isinstance(t, dict)
            and (t.get("status") == "pending"
                 or ((only_set is not None or resume_deferred) and t.get("status") in ("budget_deferred", "wave1_paused_for_l25")))
            and (only_set is None or t.get("task_id") in only_set)
        ]
        pending.sort(key=budget.task_sort_key)
        if max_tasks is not None:
            pending = pending[:max_tasks]

        if budget_policy is None:
            eff_budget_sec = budget.resolve_budget_seconds(time_budget_sec)
            budget_policy = budget.TimeBudgetPolicy(eff_budget_sec, clock=budget_clock)
        _TASK_LOCAL.budget_policy = budget_policy

        if not pending:
            extra = "，或 --only 指定的 id 都不在列表里" if only_set else ""
            print(f"  （没有待执行任务：l1_tasks.json 里没有 status==pending 的条目{extra}）")
            budget_extra = (
                {"budget_deferred": 0, "wave1_paused": 0, "budget_summary": budget_policy.summary()}
                if budget_policy.enabled
                else {}
            )
            _cleanup_run_locals()
            return {"tasks_run": 0, "proven": 0, "exhausted": 0, "error": 0, "attempts": 0, **budget_extra}
    except BaseException:
        _cleanup_run_locals()
        raise

    with _REWARM_LOCK:
        _REWARM_STATE["count"] = 0
    _prefix_warmed = False

    def _ensure_prefix_warmed():
        nonlocal _prefix_warmed
        if not _prefix_warmed and _l2_static_sys():
            _prefix_warmed = True
            _warmup_l2_prefix(_l2_tool_allowlist(), rundir=rundir)

    try:
        # 并发上限对齐模型侧槽位数，避免槽位闲置。
        workers = max(1, min(8, int(os.environ.get("FX_L2_WORKERS", "2"))))
    except ValueError:
        workers = 2

    counts = {"proven": 0, "exhausted": 0, "error": 0}
    counted_status_by_tid = {}
    dispatched_ids = set()
    completed_ids = set()
    reenqueued_ids = {
        str(t.get("task_id"))
        for t in (tasks or [])
        if isinstance(t, dict)
        and t.get("task_id")
        and t.get("reenqueued_by_derived_auth") is True
    }
    in_flight_ids = set()
    current_consumed_watermark = -1

    def _record_task_outcome(tid, final_status):
        key = str(tid or "")
        if key and key in counted_status_by_tid:
            prev_st = counted_status_by_tid[key]
            counts[prev_st] = max(0, counts.get(prev_st, 0) - 1)
        counts[final_status] = counts.get(final_status, 0) + 1
        if key:
            counted_status_by_tid[key] = final_status
            completed_ids.add(key)

    report_unhealthy = 0
    n_attempts = 0
    # 已确认发现摘要，跨任务累加传递。
    try:
        known = ["%s %s —— %s" % (f.get("attack"), f.get("endpoint"), f.get("assert_reason"))
                 for f in (state.read(rundir, "l2_findings") or [])
                 if isinstance(f, dict)]
    except BaseException:
        _cleanup_run_locals()
        raise
    # 从已有 findings 恢复可用值表以支持续跑。
    available = {}
    # 按任务端点前缀注入 L0 收集到的真实对象标识候选。
    try:
        from l1_plan import _ID_SEG_RE
    except Exception:                                             # noqa: BLE001
        _ID_SEG_RE = __import__("re").compile(r"\A[\w-]{2,24}\Z")
    try:
        _ids_path = os.path.join(rundir, "l0_ids.json")
        if os.path.isfile(_ids_path):
            with open(_ids_path, encoding="utf-8") as _fh:
                _ids = json.load(_fh)
            _buckets = (_ids.get("buckets") if isinstance(_ids, dict)
                        and "buckets" in _ids else _ids) or {}
            for _bucket, _entries in _buckets.items():
                _vals = []
                for _entry in _entries or []:
                    _v = _entry.get("value") if isinstance(_entry, dict) else _entry
                    if not isinstance(_v, str) or not _v or _v in _vals:
                        continue
                    # 仅保留对象标识形态的值，过滤团队名与显示名称。
                    if _ID_SEG_RE.fullmatch(_v):
                        _vals.append(_v)
                if _vals:
                    # state=resolved 为 render_for_consumer 的渲染前提。
                    available.setdefault("l0_ids:%s" % _bucket, {
                        "value": ", ".join(_vals[:8]), "source": "l0_ids",
                        "state": "resolved"})
    except Exception:                                             # noqa: BLE001
        pass
    try:
        for f in (state.read(rundir, "l2_findings") or []):
            if isinstance(f, dict):
                _outputs.merge(available, f.get("outputs") or {})
    except BaseException:
        _cleanup_run_locals()
        raise

    def _build_primitive_runtime(rd, task):
        origin_u = contracts.url_origin(str(task.get("endpoint") or ""))
        return {
            "rundir": rd,
            "profile": eff_profile,
            "flag_regex": eff_flag_regex,
            "allow_state_probe": eff_allow_state_probe,
            "oob_listener": _oob_listener,
            "oob_endpoint": _oob_endpoint,
            "auth_context": _AUTH_CONTEXT,
            "auth_cap": auth.auth_capability_summary(_AUTH_CONTEXT, origin_u),
            "task_auth": _TASK_LOCAL.auth,
            "state_before": getattr(_TASK_LOCAL, "state_before", None),
            "browser_job": _BROWSER_JOB,
            "request_fn": _request,
            "isolated_request_fn": _isolated_request,
            "audit_fn": _audit_harness_event,
            "harness_attempt_fn": _harness_attempt,
            "attach_audit_fn": _attach_attempt_audit,
            "read_state_fn": _read_state_audited,
        }

    _PASSIVE_FAST_ATTACKS = frozenset({
        "missing_headers", "cookie_flags", "cors",
        "sensitive_file", "dir_listing", "config_disclosure", "credential_in_asset", "token_storage",
    })
    _PASSIVE_ONLY_ATTACKS = frozenset({
        "missing_headers", "cookie_flags", "cors", "token_storage", "dir_listing",
        *(("credential_in_asset",) if os.environ.get("FX_CRED_ASSET_VERIFY", "1").strip() != "0" else ()),
    })

    def _is_passive_fast(task):
        atk_name = str(task.get("attack") or "").lower()
        if atk_name == "credential_in_asset" and os.environ.get("FX_CRED_ASSET_VERIFY", "1").strip() == "0":
            return False
        method_u = str(task.get("method") or "GET").upper()
        if method_u not in ("GET", "HEAD", "OPTIONS"):
            return False
        return (atk_name in _PASSIVE_FAST_ATTACKS
                or str(task.get("primitive") or "") == "passive_http_audit")

    def _record_prepare_gate_skip(task, code, why, *, identity_used=None):
        """单点隔离地落盘准备阶段门禁跳过记录；即使审计落盘抛异常也收敛为单任务 error，绝不中断整轮流水线。"""
        nonlocal n_attempts
        if identity_used is None:
            _id_raw = task.get("identity_id")
            identity_used = _id_raw.strip() if isinstance(_id_raw, str) and _id_raw.strip() else "anonymous"
        attempt = _state_gate_skip(task, code, why, identity_used)
        att_ok, att_err = _persist_task_artifacts(rundir, None, [attempt])
        final_status = "exhausted" if att_ok else "error"
        final_err = code if att_ok else ("%s; %s" % (code, att_err))
        try:
            with _STATE_LOCK:
                state.update(rundir, "l1", lambda cur, _t=task["task_id"], _st=final_status, _c=code, _e=final_err: [
                    dict(x, status=_st, primary_failure=_c, error=_e)
                    if x.get("task_id") == _t else x for x in (cur or [])], default=[])
        except Exception:                                         # noqa: BLE001
            final_status = "error"
        _record_task_outcome(task.get("task_id"), final_status)
        if att_ok:
            n_attempts += 1
            # 被默认写门禁跳过的高风险 state_change 入口同步入队人工确认卡
            if str(task.get("attack") or "").strip().lower() == "state_change":
                try:
                    _card = authz_queue.build_write_gate_card(
                        task,
                        why=why,
                        identity_used=identity_used,
                        actor_source="state_change_gate",
                        origin=contracts.url_origin(str(meta.get("target") or "")) or "",
                    )
                    if _card is not None:
                        with _STATE_LOCK:
                            authz_queue.upsert_observation(rundir, _card)
                except Exception:                                 # noqa: BLE001
                    pass
        return False

    _incremental_recon_done_ids: set[str] = set()
    _incremental_recon_derived_origins_done: set[str] = set()

    def _maybe_run_incremental_recon(new_ids):
        """高权新身份（高于初始已重爬基准或全新派生高权主体）在剩余预算 >=180s 时有界只读增量重爬。"""
        if not incremental_recon_enabled() or eff_profile != "blackbox":
            return None
        if not incremental_recon_budget_allows(budget_policy):
            return None
        target_origin = contracts.url_origin(str(meta.get("target") or ""))
        picked = select_incremental_recon_candidate(
            _AUTH_CONTEXT,
            target_origin,
            new_ids,
            initial_min_role_rank=initial_min_role_rank,
            initial_high_priv_principals=initial_high_priv_principals,
            done_ids=_incremental_recon_done_ids,
            derived_done_origins=_incremental_recon_derived_origins_done,
        )
        if picked is None:
            return None
        _rank, iid, ident = picked
        _incremental_recon_done_ids.add(iid)
        if ident.get("source") == "derived-artifact" and _rank <= 1 and target_origin:
            _incremental_recon_derived_origins_done.add(target_origin)
        try:
            max_req = max(1, min(_INCREMENTAL_RECON_MAX_REQUESTS, int(os.environ.get("FX_L2_INCREMENTAL_RECON_MAX_REQUESTS", str(_INCREMENTAL_RECON_MAX_REQUESTS)))))
        except (TypeError, ValueError):
            max_req = _INCREMENTAL_RECON_MAX_REQUESTS
        try:
            max_tasks = max(0, min(24, int(os.environ.get("FX_L2_INCREMENTAL_RECON_MAX_TASKS", str(_INCREMENTAL_RECON_MAX_TASKS)))))
        except (TypeError, ValueError):
            max_tasks = _INCREMENTAL_RECON_MAX_TASKS
        try:
            res = run_incremental_recon(
                rundir, target_origin, ident,
                budget_policy=budget_policy, max_requests=max_req, max_tasks=max_tasks,
                scope_ports=scope_ports, profile=eff_profile,
            )
        except Exception as exc:                                  # noqa: BLE001
            print("  ⚠️ 高权增量测绘隔离失败：%s: %s" % (type(exc).__name__, auth.redact(str(exc))[:120]))
            return None
        added = [t for t in (res.get("tasks") or ()) if isinstance(t, dict)]
        if added:
            existing_pending_ids = {
                str(pt.get("task_id") or "") for pt in pending
                if isinstance(pt, dict) and pt.get("task_id")
            }
            for _t in added:
                _tid = str(_t.get("task_id") or "")
                if _tid and _tid not in existing_pending_ids and (only_set is None or _tid in only_set):
                    pending.append(_t)
                    existing_pending_ids.add(_tid)
            print("  🛰️ 高权新身份增测 %s：GET %d 次，发现路由 %d 条，新增待测任务 %d 条，对象 ID %d 个" % (
                iid, int(res.get("requests") or 0), int(res.get("routes") or 0),
                len(added), int(res.get("ids_added") or 0)))
        return res

    def _sync_derived_auth_mid_run():
        """单轮运行中捕获新派生材料后立即验签写回身份池，并同步绑定剩余待跑任务。"""
        global _AUTH_CONTEXT, _AUTH_LOAD_ERROR
        try:
            latest_l1 = state.read(rundir, "l1") or pending
            mid = _auto_verify_derived_artifacts(
                rundir, str(meta.get("target") or ""), tasks=latest_l1)
        except Exception:                                         # noqa: BLE001
            mid = {}
        new_ids = list(mid.get("registered_ids") or [])
        bound_cnt = int(mid.get("bound_task_count") or 0)
        try:
            ckpt_now = state.read(rundir, "checkpoint")
            ckpt_dids = ckpt_now.get("derived_identities") if isinstance(ckpt_now, dict) else None
        except Exception:                                         # noqa: BLE001
            ckpt_dids = None
        if isinstance(ckpt_dids, list) and ckpt_dids:
            loaded_ids = {
                i.get("identity_id")
                for i in ((_AUTH_CONTEXT.get("identities") if isinstance(_AUTH_CONTEXT, dict) else None) or ())
                if isinstance(i, dict) and isinstance(i.get("identity_id"), str)
            }
            for did in ckpt_dids:
                if isinstance(did, str) and did and did not in loaded_ids and did not in new_ids:
                    new_ids.append(did)
        if not new_ids and not bound_cnt:
            return
        if new_ids:
            try:
                _AUTH_CONTEXT = auth.load(rundir)
                _AUTH_LOAD_ERROR = None
            except Exception as exc:                              # noqa: BLE001
                print("  ⚠️ 运行中派生身份重载失败：%s" % type(exc).__name__)
            merged_ids = list(dict.fromkeys(
                list(derived_auto.get("registered_ids") or []) + new_ids
            ))
            derived_auto["registered_ids"] = merged_ids
            baseline_cache.clear()
            print("  🔑 运行中派生材料验证：新增身份 %d 个，绑定受限任务 %d 个" % (
                len(new_ids), bound_cnt))
        disk_l1 = state.read(rundir, "l1") or []
        by_tid = {
            t.get("task_id"): t for t in disk_l1
            if isinstance(t, dict) and t.get("task_id")
        }
        for pt in pending:
            if not isinstance(pt, dict):
                continue
            fresh = by_tid.get(pt.get("task_id"))
            if isinstance(fresh, dict) and fresh.get("preferred_identity_id") and not pt.get("preferred_identity_id"):
                pt["preferred_identity_id"] = fresh["preferred_identity_id"]
                pt["derived_identity_bound"] = True
        if os.environ.get("FX_DERIVED_MID_REENQUEUE", "1").strip() != "0":
            in_flight_or_queued = {
                pt.get("task_id") for idx_p, pt in enumerate(pending)
                if isinstance(pt, dict) and idx_p > current_consumed_watermark
            } | in_flight_ids
            newly_reopened = []
            revert_to_terminal = {}
            for dt in disk_l1:
                if not isinstance(dt, dict):
                    continue
                tid = str(dt.get("task_id") or "")
                if not tid or dt.get("status") != "pending" or dt.get("reopened_by_derived_auth") is not True:
                    continue
                if (tid in reenqueued_ids or dt.get("reenqueued_by_derived_auth") is True) and tid in completed_ids:
                    revert_to_terminal[tid] = counted_status_by_tid.get(tid, "exhausted")
                    continue
                if (
                    tid in dispatched_ids
                    and tid in completed_ids
                    and tid not in reenqueued_ids
                    and tid not in in_flight_or_queued
                    and (only_set is None or tid in only_set)
                ):
                    reenqueued_ids.add(tid)
                    completed_ids.discard(tid)
                    newly_reopened.append(dict(dt, reenqueued_by_derived_auth=True))
            if newly_reopened or revert_to_terminal:
                reopen_id_set = {str(x.get("task_id")) for x in newly_reopened}
                with _STATE_LOCK:
                    state.update(
                        rundir,
                        "l1",
                        lambda cur, _rset=reopen_id_set, _rev=revert_to_terminal: [
                            (
                                dict(x, reenqueued_by_derived_auth=True)
                                if isinstance(x, dict) and str(x.get("task_id") or "") in _rset
                                else (
                                    dict(x, status=_rev[str(x.get("task_id"))], reenqueued_by_derived_auth=True)
                                    if isinstance(x, dict) and str(x.get("task_id") or "") in _rev
                                    else x
                                )
                            )
                            for x in (cur or [])
                        ],
                        default=[],
                    )
            if newly_reopened:
                pending.extend(newly_reopened)
        if new_ids:
            try:
                _maybe_run_incremental_recon(new_ids)
            except Exception as exc:                              # noqa: BLE001
                print("  ⚠️ 高权增量测绘调度失败：%s" % type(exc).__name__)

    try:
        if derived_auto.get("registered_ids"):
            _maybe_run_incremental_recon(list(derived_auto.get("registered_ids") or ()))
    except Exception as exc:                                      # noqa: BLE001
        print("  ⚠️ 初始高权增量测绘失败：%s" % type(exc).__name__)

    def _prepare_task(task):
        nonlocal n_attempts
        # 在认证和预热前拒绝未授权写任务。
        code, why = l2_primitives.state_change_write_gate_error(
            task, allow_probe=eff_allow_state_probe,
        )
        if code:
            return _record_prepare_gate_skip(task, code, why)
        _begin_task_auth(task)
        _, mismatch = _bound_snapshot(task)
        if mismatch:
            actor = getattr(_TASK_LOCAL, "auth", None)
            identity = actor.get("identity_id") if isinstance(actor, dict) else None
            return _record_prepare_gate_skip(task, *mismatch, identity_used=str(identity or "anonymous"))
        setup_attempts = _auth_failure_attempts(task)
        if setup_attempts:
            with _STATE_LOCK:
                state.update(rundir, "l2_attempts",
                             lambda cur, _new=auth.redact(setup_attempts): (cur or []) + _new, default=[])
            n_attempts += len(setup_attempts)
            _exp_auth = _explicit_auth_requirement(task)
            _anon_task = _is_anonymous_task(task)
            _auth_test = (
                (task.get("attack") in ("auth_bypass", "unauth_access") or _anon_task)
                and not _exp_auth
            )
            if not _auth_test or _AUTH_LOAD_ERROR:
                state.update(rundir, "l1", lambda cur, _t=task["task_id"]: [
                    dict(x, status="exhausted", primary_failure="auth_setup_failed",
                         error="auth_setup_failed")
                    if x.get("task_id") == _t else x for x in (cur or [])], default=[])
                _record_task_outcome(task.get("task_id"), "exhausted")
                return False
        if preflight_enabled:
            log_path = os.path.join(rundir, "logs", "preflight.jsonl")
            failure = _preflight(task, endpoints, baseline_cache, log_path)
            if failure:
                blocker, detail = failure
                audit_ref = str(detail.get("audit_ref") or "")
                pf_truncated = bool(detail.get("response_truncated"))
                attempt = _harness_attempt(
                    task, detail["method"], detail["url"], None, detail["status"],
                    "", False, blocker, source="preflight")
                attempt["response_short"] = _preflight_summary(detail)
                attempt.update(assert_state="not_evaluated", assert_supported=False,
                               primary_failure=blocker, preflight=detail,
                               identity_used=detail["identity_used"], log_path=log_path,
                               counts_as_target_check=False,
                               response_truncated=pf_truncated)
                if audit_ref:
                    attempt["evidence_ref"] = audit_ref
                    attempt["audit_ref"] = audit_ref
                if detail.get("audit_line") is not None:
                    attempt["audit_line"] = detail["audit_line"]
                if task.get("l0_provenance"):
                    attempt["l0_provenance"] = task["l0_provenance"]
                if attempt.get("auth_presented_contradiction"):
                    attempt["primary_failure"] = "session_not_attached"
                state.update(rundir, "l2_attempts",
                             lambda cur: (cur or []) + [auth.redact(attempt)], default=[])
                state.update(rundir, "l1", lambda cur: [
                    dict(t, status="exhausted", primary_failure=blocker,
                         preflight=detail, error=blocker, log_path=log_path)
                    if t.get("task_id") == task["task_id"] else t
                    for t in (cur or [])], default=[])
                _record_task_outcome(task.get("task_id"), "exhausted")
                n_attempts += 1
                return False

        atk = str(task.get("attack") or "").lower()
        if _is_passive_fast(task):
            passive_attempts = []
            try:
                pf = l2_primitives.run_passive_http_audit(
                    task, [], _build_primitive_runtime(rundir, task), attempts_out=passive_attempts
                )
            except Exception:                                     # noqa: BLE001
                pf = None
            if atk in ("config_disclosure", "sensitive_file", "credential_in_asset"):
                _sync_derived_auth_mid_run()
            kind = ATTACK_TO_KIND.get(atk, "unknown")
            if pf is not None:
                _dd = {}
                _pf_tier = str(pf.get("tier") or "")
                _pf_proven = _pf_tier != evidence_assert.TIER_T2 and pf.get("assert_passed") is not False
                with _STATE_LOCK:
                    state.update(rundir, "l2_findings",
                                 lambda cur, _f=auth.redact(pf), _dd=_dd: _apply_l2_finding_dedup(cur, _f, _dd), default=[])
                if passive_attempts:
                    with _STATE_LOCK:
                        state.update(rundir, "l2_attempts",
                                     lambda cur, _new=auth.redact(passive_attempts): (cur or []) + _new, default=[])
                _pf_status = "proven" if _pf_proven else "exhausted"
                state.update(rundir, "l1", lambda cur, _t=task["task_id"], _dd=_dd, _st=_pf_status: [
                    dict(x, status=_st, **({"finding_deduped_into": _dd["task_id"]} if _dd.get("task_id") and _dd["task_id"] != _t else {}))
                    if x.get("task_id") == _t else x for x in (cur or [])], default=[])
                if _pf_proven:
                    known.append("%s %s —— %s" % (atk, pf.get("endpoint"), pf.get("assert_reason")))
                    _record_task_outcome(task.get("task_id"), "proven")
                    print("    + 被动审计命中：%s %s" % (atk, task.get("endpoint")))
                else:
                    _record_task_outcome(task.get("task_id"), "exhausted")
                    print("    ? 被动审计待核实（T2）：%s %s" % (atk, task.get("endpoint")))
                n_attempts += max(1, len(passive_attempts))
                if eff_profile == "ctf" and bool(pf.get("ctf_flag_matched")):
                    if task.get("target_affinity") == "sibling" and _has_remaining_focus_tasks():
                        print("  ℹ️ 兄弟分支被动审计命中旗帜，因焦点子树仍有待测任务，继续完成焦点任务")
                    else:
                        nonlocal ctf_flag_hit
                        ctf_flag_hit = True
                        print("  🚩 CTF 档被动审计命中旗帜正则，立即早停收尾")
                return False
            if passive_attempts:
                with _STATE_LOCK:
                    state.update(rundir, "l2_attempts",
                                 lambda cur, _new=auth.redact(passive_attempts): (cur or []) + _new, default=[])
                n_attempts += len(passive_attempts)
            if (not evidence_assert.is_implemented(kind) or atk in _PASSIVE_ONLY_ATTACKS
                    or any(a.get("assert_tier") == evidence_assert.TIER_T2 for a in passive_attempts)):
                state.update(rundir, "l1", lambda cur, _t=task["task_id"]: [
                    dict(x, status="exhausted") if x.get("task_id") == _t else x for x in (cur or [])], default=[])
                _record_task_outcome(task.get("task_id"), "exhausted")
                return False
        if preflight_enabled and d0_fingerprint.d0_fingerprint_enabled() and state.site_blackboard_enabled():
            try:
                d0_fingerprint.run_d0_fingerprint(rundir, [task])
            except Exception:                                     # noqa: BLE001
                pass
        return True

    def _has_remaining_focus_tasks() -> bool:
        return any(
            isinstance(t, dict)
            and t.get("target_affinity") == "focus"
            and str(t.get("task_id") or "") not in completed_ids
            for t in pending
        )

    deferred_records = []
    # D02: 同族只读任务无差分退火折叠跟踪（连续 3 次同状态零发现后折叠剩余 tier>=2 同簇任务）
    _family_no_diff_streak: dict[tuple, list] = {}

    def _anneal_family_key(t_obj: dict):
        if not isinstance(t_obj, dict) or not budget.closure_prune_enabled():
            return None
        if str(t_obj.get("method") or "GET").upper() not in ("GET", "HEAD"):
            return None
        if t_obj.get("focus_escalation") is True or t_obj.get("bound_object_id"):
            return None
        ep_u = str(t_obj.get("endpoint") or "")
        orig = contracts.url_origin(ep_u)
        if not orig:
            return None
        try:
            import resource_graph as _rg_mod
            tpl = _rg_mod._template_path(ep_u)
        except Exception:                                         # noqa: BLE001
            tpl = contracts.url_path(ep_u)
        return (orig, tpl, str(t_obj.get("attack") or "").strip().lower())

    def _should_skip_before_dispatch(t_obj: dict) -> str | None:
        if not isinstance(t_obj, dict):
            return None
        cur_guard = _rate_breaker.current_run_guard()
        if cur_guard is not None and hasattr(cur_guard, "is_human_challenge_paused"):
            if cur_guard.is_human_challenge_paused(str(t_obj.get("endpoint") or "")):
                return "human_challenge_required"
        if budget.closure_prune_enabled():
            try:
                t_tier = int(t_obj.get("tier", 2))
            except (TypeError, ValueError):
                t_tier = 2
            if t_tier >= 2:
                fk = _anneal_family_key(t_obj)
                st_rec = _family_no_diff_streak.get(fk) if fk is not None else None
                if st_rec is not None and st_rec[1] >= 3:
                    return "family_no_diff_annealed"
        return None

    def _defer_task(task, reason):
        tid = task.get("task_id")
        key = str(tid or "")
        if key and key in counted_status_by_tid:
            prev_st = counted_status_by_tid.pop(key)
            counts[prev_st] = max(0, counts.get(prev_st, 0) - 1)
            completed_ids.discard(key)
        budget_policy.record_deferred(tid, reason)
        deferred_records.append((tid, reason))

    def _flush_deferred():
        if not deferred_records:
            return
        by_tid = {tid: rsn for tid, rsn in deferred_records if tid}
        if not by_tid:
            budget_policy.reconcile_deferred([])
            return
        actual_transitions = []

        def _cas_defer(cur):
            actual_transitions.clear()
            out_rows = []
            for t in (cur or []):
                tid = t.get("task_id")
                st = t.get("status") or "pending"
                if tid in by_tid and (
                    st in ("pending", "wave1_paused_for_l25")
                    or (st == "budget_deferred" and by_tid[tid] == "wave1_paused_for_l25")
                ):
                    rsn = by_tid[tid]
                    target_st = "wave1_paused_for_l25" if rsn == "wave1_paused_for_l25" else "budget_deferred"
                    actual_transitions.append((tid, rsn))
                    out_rows.append(dict(t, status=target_st, defer_reason=rsn))
                else:
                    out_rows.append(t)
            return out_rows

        with _STATE_LOCK:
            state.update(rundir, "l1", _cas_defer, default=[])
        budget_policy.reconcile_deferred(actual_transitions)

    def _task_results():
        nonlocal current_consumed_watermark
        if workers == 1:
            idx = -1
            for task in pending:
                if ie.is_set() or ctf_flag_hit:
                    break
                idx += 1
                current_consumed_watermark = idx
                _pre_skip_rsn = _should_skip_before_dispatch(task)
                if _pre_skip_rsn:
                    _defer_task(task, _pre_skip_rsn)
                    continue
                allowed, defer_reason = budget_policy.check_dispatch(task)
                if not allowed:
                    _defer_task(task, defer_reason)
                    if defer_reason in ("budget_dispatch_cutoff", "wave1_paused_for_l25") and all(
                        not budget_policy.check_dispatch(rem)[0] for rem in pending[idx + 1:]
                    ):
                        for rem in pending[idx + 1:]:
                            rem_ok, rem_rsn = budget_policy.check_dispatch(rem)
                            if not rem_ok:
                                _defer_task(rem, rem_rsn or defer_reason)
                        break
                    continue
                if task.get("task_id"):
                    dispatched_ids.add(str(task["task_id"]))
                if _prepare_task(task):
                    if ie.is_set():
                        break
                    allowed2, defer_reason2 = budget_policy.commit_dispatch(task)
                    if not allowed2:
                        _defer_task(task, defer_reason2)
                        if defer_reason2 in ("budget_dispatch_cutoff", "wave1_paused_for_l25") and all(
                            not budget_policy.check_dispatch(rem)[0] for rem in pending[idx + 1:]
                        ):
                            for rem in pending[idx + 1:]:
                                rem_ok, rem_rsn = budget_policy.check_dispatch(rem)
                                if not rem_ok:
                                    _defer_task(rem, rem_rsn or defer_reason2)
                            break
                        continue
                    _ensure_prefix_warmed()
                    t0 = time.time()
                    _TASK_LOCAL.primitive_runtime_factory = _build_primitive_runtime
                    try:
                        result = _run_one_task(
                            rundir, task, rounds, known_findings=known, available_values=available)
                    finally:
                        _TASK_LOCAL.primitive_runtime_factory = None
                    yield task, result, time.time() - t0
            return

        # 有界预取：任务只看到提交时的已提交状态，主线程按提交顺序取结果。
        queue = deque()
        index = 0
        cutoff_hit = False
        with _threaded_audit(), ThreadPoolExecutor(max_workers=workers) as executor:
            while queue or (not cutoff_hit and not ie.is_set() and not ctf_flag_hit and index < len(pending)):
                while not cutoff_hit and not ie.is_set() and not ctf_flag_hit and len(queue) < workers and index < len(pending):
                    task = pending[index]
                    t_keys, t_mut = _task_concurrency_info(task)
                    if queue and any((t_keys & q_keys) and (t_mut or q_mut)
                                     for _qt, _qf, _qa, _qsb, q_keys, q_mut in queue):
                        break
                    _pre_skip_rsn = _should_skip_before_dispatch(task)
                    if _pre_skip_rsn:
                        index += 1
                        current_consumed_watermark = index - 1
                        _defer_task(task, _pre_skip_rsn)
                        continue
                    allowed, defer_reason = budget_policy.check_dispatch(task)
                    if not allowed:
                        index += 1
                        current_consumed_watermark = index - 1
                        _defer_task(task, defer_reason)
                        if defer_reason in ("budget_dispatch_cutoff", "wave1_paused_for_l25") and all(
                            not budget_policy.check_dispatch(rem)[0] for rem in pending[index:]
                        ):
                            cutoff_hit = True
                            for rem in pending[index:]:
                                rem_ok, rem_rsn = budget_policy.check_dispatch(rem)
                                if not rem_ok:
                                    _defer_task(rem, rem_rsn or defer_reason)
                            index = len(pending)
                            current_consumed_watermark = index - 1
                            break
                        continue
                    index += 1
                    current_consumed_watermark = index - 1
                    if task.get("task_id"):
                        dispatched_ids.add(str(task["task_id"]))
                    if not _prepare_task(task):
                        continue
                    if ie.is_set():
                        break
                    allowed2, defer_reason2 = budget_policy.commit_dispatch(task)
                    if not allowed2:
                        _defer_task(task, defer_reason2)
                        if defer_reason2 in ("budget_dispatch_cutoff", "wave1_paused_for_l25") and all(
                            not budget_policy.check_dispatch(rem)[0] for rem in pending[index:]
                        ):
                            cutoff_hit = True
                            for rem in pending[index:]:
                                rem_ok, rem_rsn = budget_policy.check_dispatch(rem)
                                if not rem_ok:
                                    _defer_task(rem, rem_rsn or defer_reason2)
                            index = len(pending)
                            current_consumed_watermark = index - 1
                            break
                        continue
                    _ensure_prefix_warmed()
                    task_auth = copy.deepcopy(_TASK_LOCAL.auth)
                    task_state_before = copy.deepcopy(getattr(_TASK_LOCAL, "state_before", None))
                    future = executor.submit(
                        _run_submitted_task, rundir, task, rounds,
                        copy.deepcopy(known), copy.deepcopy(available),
                        task_auth, budget_policy, task_state_before,
                        eff_profile, eff_flag_regex, ie, _oob_endpoint,
                        eff_allow_state_probe, _build_primitive_runtime)
                    if task.get("task_id"):
                        in_flight_ids.add(str(task["task_id"]))
                    queue.append((task, future, task_auth, task_state_before, t_keys, t_mut))
                if not queue:
                    continue
                task, future, task_auth, task_state_before, _t_keys, _t_mut = queue.popleft()
                if task.get("task_id"):
                    in_flight_ids.discard(str(task["task_id"]))
                try:
                    result, dt, task_auth, identity_state = future.result()
                except Exception as exc:                           # noqa: BLE001
                    result = ("error", [], None, "%s: %s" % (type(exc).__name__, exc), "")
                    dt = 0.0
                    identity_state = None
                tools.clear_identity()
                if identity_state is not None:
                    tools._IDENTITY_LOCAL.state = identity_state
                elif task_auth:
                    tools.set_identity(task_auth["identity_id"], sessions=task_auth["sessions"])
                _TASK_LOCAL.auth = task_auth
                _TASK_LOCAL.state_before = task_state_before
                yield task, result, dt

    ctf_flag_hit = False
    if oob_listener.oob_enabled():
        try:
            _oast_provider = meta_cfg.get("oast_provider")
            if not _oast_provider:
                _oast_provider = os.environ.get("FX_OAST_PROVIDER") or os.environ.get("FX_OAST_POLL_URL") or ""
            _use_bridge = (
                os.environ.get("FX_OOB_CONTAINER_BRIDGE", "1").strip() != "0"
                and not os.environ.get("FX_OOB_BIND_HOST")
                and not _oast_provider
            )
            if _use_bridge:
                try:
                    _oob_listener = oob_listener.OOBListener(
                        rundir=rundir, profile=eff_profile, flag_regex=eff_flag_regex,
                        bind_host="0.0.0.0", callback_host="127.0.0.1", provider_url="",
                    )
                    _oob_endpoint = _oob_listener.start()
                except OSError:
                    if _oob_listener is not None:
                        _oob_listener.stop()
                    _oob_listener = oob_listener.OOBListener(
                        rundir=rundir, profile=eff_profile, flag_regex=eff_flag_regex,
                        provider_url=_oast_provider,
                    )
                    _oob_endpoint = _oob_listener.start()
            else:
                _oob_listener = oob_listener.OOBListener(
                    rundir=rundir, profile=eff_profile, flag_regex=eff_flag_regex,
                    provider_url=_oast_provider,
                )
                _oob_endpoint = _oob_listener.start()
            _TASK_LOCAL.oob_endpoint = _oob_endpoint
        except Exception as exc:                                  # noqa: BLE001
            print(f"  ⚠️ OOB 回调监听器启动失败（已降级关闭）：{type(exc).__name__}: {exc}")
            if _oob_listener is not None:
                _oob_listener.stop()
            _oob_listener = None
            _oob_endpoint = (None, None)
            _TASK_LOCAL.oob_endpoint = None
    try:
        for task, result, dt in _task_results():
            task_status, attempts, finding, err, log_path = result
            _need_params = None

            # 统一后置原语兜底
            _halted_by_guard = bool(task.get("negative_claim")) or any(
                a.get("stop_reason") in (
                    "same_as_anon_200", "soft_404_signature",
                    "async_accepted_unsettled", "sync_200_readback_unchanged",
                    "post_tool_hook_error",
                    *l2_primitives.STATE_CHANGE_GATE_REASONS,
                ) or a.get("obs_tag") in ("async_accepted_unsettled", "identical_to_anonymous")
                or a.get("negative_claim") is True
                for a in (attempts or [])
            )
            _has_t2_attempt = any(a.get("assert_tier") == evidence_assert.TIER_T2
                                  for a in attempts)
            _post_atk_low = str(task.get("attack") or "").strip().lower()
            _can_upgrade_t2 = (
                (
                    _post_atk_low in ("csrf", "upload", "file_upload")
                    or (_post_atk_low in deep_verify.SUPPORTED_ATTACKS and _post_atk_low not in authz_queue.A_TIER_ATTACKS)
                )
                and (not finding or finding.get("tier") == evidence_assert.TIER_T2)
            )
            _needs_ctf_extract = (
                eff_profile == "ctf"
                and deep_verify.ctf_continue_on_safe_t3()
                and isinstance(finding, dict)
                and finding.get("tier") != evidence_assert.TIER_T2
                and not finding.get("ctf_flag_matched")
                and _post_atk_low in deep_verify.SUPPORTED_ATTACKS
            )
            _pre_sc = bool(task.pop("_pre_primitive_short_circuited", False))
            _pre_ran = bool(task.pop("_pre_primitive_ran", False))
            _pre_was_t3 = bool(task.pop("_pre_primitive_was_t3", False))
            _pre_new_ctx = bool(task.pop("_pre_primitive_llm_new_context", False))
            _skip_dup_post = _pre_sc or (
                _pre_ran and not _pre_new_ctx and not (_needs_ctf_extract and not _pre_was_t3)
            )
            if (
                (((not finding and not _has_t2_attempt) or _can_upgrade_t2) or _needs_ctf_extract)
                and not _halted_by_guard
                and not _is_passive_fast(task)
                and not _skip_dup_post
            ):
                prim_task = dict(task, _skip_safe_proof=True) if _needs_ctf_extract else task
                prim_finding = _run_post_primitive(
                    rundir, prim_task, attempts, runtime_factory=lambda: _build_primitive_runtime(rundir, task),
                )
                if _needs_ctf_extract:
                    if (
                        isinstance(prim_finding, dict)
                        and prim_finding.get("ctf_flag_matched") is True
                    ):
                        finding = prim_finding
                        task_status = "proven"
                elif prim_finding is not None and (not finding or prim_finding.get("tier") == evidence_assert.TIER_T3):
                    finding = prim_finding
                    if finding.get("tier") != evidence_assert.TIER_T2:
                        task_status = "proven"
                elif (
                    prim_finding is None
                    and finding is not None
                    and finding.get("tier") == evidence_assert.TIER_T2
                    and str(task.get("attack") or "").strip().lower() == "csrf"
                    and any(
                        isinstance(a, dict)
                        and a.get("source") == "harness:csrf_diff"
                        and a.get("assert_tier") == evidence_assert.TIER_EXPLAINED
                        for a in attempts
                    )
                ):
                    finding = None

            if (
                (not finding or finding.get("tier") != evidence_assert.TIER_T3)
                and _post_atk_low in _BYPASS_CLOSEOUT_ATTACKS
                and not _halted_by_guard
            ):
                _closeout_fnd = recover_single_var_secret_bypass(
                    task, attempts, runtime={"profile": eff_profile, "rundir": rundir},
                )
                if isinstance(_closeout_fnd, dict):
                    finding = _closeout_fnd
                    task_status = "proven"

            # 统一计数（每任务仅计一次）
            if (_TASK_LOCAL.auth or {}).get("contrast_ran"):
                for attempt in attempts:
                    attempt["identity_contrast"] = _TASK_LOCAL.auth["contrast_ran"]
            _unhealthy_att = next(
                (a["report_health"] for a in reversed(attempts or [])
                 if isinstance(a.get("report_health"), dict)
                 and not a["report_health"].get("healthy")),
                None,
            )
            _task_rh = (
                _unhealthy_att
                or (finding.get("report_health") if isinstance(finding, dict) else None)
                or next((a["report_health"] for a in reversed(attempts or [])
                         if isinstance(a.get("report_health"), dict)), None)
                or _report_health_from_log(log_path)
            )
            if _task_rh is not None:
                for attempt in attempts or []:
                    if isinstance(attempt, dict) and "report_health" not in attempt:
                        attempt["report_health"] = dict(_task_rh)
            if isinstance(finding, dict) and "report_health" not in finding and _task_rh is not None:
                finding["report_health"] = dict(_task_rh)
            if _task_rh and not _task_rh.get("healthy"):
                report_unhealthy += 1

            _deduped_into = {"task_id": None}

            _is_neg_task = bool(task.get("negative_claim")) or any(
                a.get("negative_claim") is True for a in (attempts or [])
            )

            _persist_ok, _persist_err = _persist_task_artifacts(
                rundir, finding, attempts, deduped_into=_deduped_into,
            )
            if not _persist_ok:
                task_status = "error"
                err = ("%s; %s" % (err, _persist_err)) if err else _persist_err
                finding = None
            else:
                try:
                    _opp_fnds = _harvest_opportunistic_verbose_errors(
                        rundir, task, log_path, attempts=attempts,
                        target_origin=str(meta.get("target") or task.get("endpoint") or ""),
                    )
                    for _of in _opp_fnds:
                        known.append("%s %s —— %s" % (
                            _of.get("attack"), _of.get("endpoint"), _of.get("assert_reason"),
                        ))
                except Exception as _opp_exc:                     # noqa: BLE001
                    print("  ⚠️ 被动详细报错捕获失败（已隔离）：%s" % type(_opp_exc).__name__)

            # 在落盘收敛后统一计数与输出，保证与 l1 状态一致
            n_attempts += len(attempts) if _persist_ok else 0
            _rh_note = (" · report=%s" % _task_rh.get("outcome")
                        if (_task_rh and not _task_rh.get("healthy") and _task_rh.get("outcome"))
                        else "")
            tail = (f" · {err}" if err else "") + _rh_note
            print(f"  [{task['task_id']}] {task.get('attack')} {task.get('endpoint')} → "
                  f"{task_status}（{len(attempts)} 次尝试，{dt:.1f}s）{tail}")

            def _mark_task(cur, _tid=task["task_id"], _status=task_status,
                           _log=log_path, _err=err, _np=_need_params,
                           _rh=_task_rh, _dedup=_deduped_into, _neg=_is_neg_task,
                           _reenq=bool(task.get("reenqueued_by_derived_auth"))):
                cur = cur or []
                for t in cur:
                    if t.get("task_id") == _tid:
                        t["status"] = _status
                        if _reenq:
                            t["reenqueued_by_derived_auth"] = True
                        if task.get("pin_session"):
                            t["pin_session"] = True
                        if _neg:
                            t["negative_claim"] = True
                        t["log_path"] = _log
                        if _err:
                            t["error"] = _err
                        if _np:
                            t["need_params"] = _np
                        if _rh is not None:
                            t["report_health"] = dict(_rh)
                        if _dedup and _dedup.get("task_id") and _dedup.get("task_id") != _tid:
                            t["finding_deduped_into"] = _dedup["task_id"]
                return cur
            try:
                news = _discovered_paths(log_path, task.get("endpoint"))
                if news:
                    state.update(rundir, "l2_discovered",
                                 lambda cur, _n=news: sorted(set(cur or []) | set(_n)),
                                 default=[])
            except Exception:                                     # noqa: BLE001
                pass

            state.update(rundir, "l1", _mark_task, default=[])
            _record_task_outcome(task.get("task_id"), task_status)

            try:
                _sync_working_memory_after_task(
                    rundir, task, task_status, attempts, finding, log_path,
                    profile=eff_profile,
                    rounds_consumed=int(task.pop("_last_rounds_used", 0) or (rounds if attempts else 0)),
                )
            except Exception as _wm_exc:                          # noqa: BLE001
                print("  ⚠️ working_memory 同步失败（已隔离）：%s" % type(_wm_exc).__name__)

            derived_saved_mid = int(task.pop("_harvested_derived_count", 0) or 0)
            if not task.pop("_harvested_check_jwt_done", False) and log_path:
                derived_saved_mid += _harvest_check_jwt_weak_secrets(
                    rundir, log_path,
                    str(meta.get("target") or task.get("endpoint") or ""),
                    source_task_id=str(task.get("task_id") or ""),
                )
            if finding and finding.get("tier") != evidence_assert.TIER_T2:
                known.append("%s %s —— %s" % (finding.get("attack"),
                                              finding.get("endpoint"),
                                              finding.get("assert_reason")))
                if finding.get("outputs"):
                    before = len(available)
                    _outputs.merge(available, finding["outputs"])
                    if len(available) > before:
                        print("    + 新增 %d 个可传递的值" % (len(available) - before))
                    derived_saved_mid += _record_outputs_to_derived_artifacts(
                        rundir, meta.get("target"), finding["outputs"],
                        source_url=str((finding.get("request") or {}).get("url") or finding.get("endpoint") or task.get("endpoint") or ""),
                        source_task_id=str(task.get("task_id") or ""),
                        source_ref=str(finding.get("evidence_ref") or ""),
                    )
            for _att_out in (attempts or ()):
                if isinstance(_att_out, dict) and isinstance(_att_out.get("outputs"), dict) and _att_out["outputs"]:
                    derived_saved_mid += _record_outputs_to_derived_artifacts(
                        rundir, meta.get("target"), _att_out["outputs"],
                        source_url=str((_att_out.get("request") or {}).get("url") or task.get("endpoint") or ""),
                        source_task_id=str(task.get("task_id") or ""),
                        source_ref=str(_att_out.get("evidence_ref") or ""),
                    )
            if derived_saved_mid > 0 or (
                isinstance(finding, dict)
                and str(finding.get("attack") or "").strip().lower() == "jwt_alg_none"
                and finding.get("assert_passed") is True
            ):
                _sync_derived_auth_mid_run()
            # D02: 更新同族无差分退火计数器
            _fk_done = _anneal_family_key(task)
            if _fk_done is not None:
                _last_st = None
                for _att_d in reversed(attempts or ()):
                    if isinstance(_att_d, dict) and _att_d.get("status") is not None:
                        _last_st = _att_d.get("status")
                        break
                if finding is not None or err or _last_st is None:
                    _family_no_diff_streak.pop(_fk_done, None)
                else:
                    _cur_s = _family_no_diff_streak.get(_fk_done)
                    if _cur_s is not None and _cur_s[0] == _last_st:
                        _cur_s[1] += 1
                    else:
                        _family_no_diff_streak[_fk_done] = [_last_st, 1]
            if (
                eff_profile == "ctf"
                and _persist_ok
                and isinstance(finding, dict)
                and bool(finding.get("ctf_flag_matched"))
            ):
                if task.get("target_affinity") == "sibling" and _has_remaining_focus_tasks():
                    print("  ℹ️ 兄弟分支命中旗帜，因焦点子树仍有待测任务，继续完成焦点任务")
                else:
                    ctf_flag_hit = True
                    print("  🚩 CTF 档命中旗帜正则，立即早停收尾")
                    break
        if _oob_listener is not None:
            try:
                _late_oob = _sweep_late_oob_hits(rundir, _oob_listener)
                for _lf in _late_oob:
                    known.append("%s %s —— %s" % (_lf.get("attack"), _lf.get("endpoint"), _lf.get("assert_reason")))
            except Exception as _oob_exc:                         # noqa: BLE001
                print("  ⚠️ 延迟 OOB 回收跳过（已隔离）：%s" % type(_oob_exc).__name__)
    finally:
        if _oob_listener is not None:
            try:
                _oob_listener.stop()
            except Exception:                                     # noqa: BLE001
                pass
        _cleanup_run_locals()

    _flush_deferred()

    # D03: 将人机挑战暂停端点清单同步至检查点供 CLI/副驾驶提示人工处理
    _end_guard = _rate_breaker.current_run_guard()
    _hc_eps = _end_guard.list_human_challenge_endpoints() if (
        _end_guard is not None and hasattr(_end_guard, "list_human_challenge_endpoints")
    ) else []
    if _hc_eps:
        try:
            state.update_checkpoint(rundir, human_challenge_endpoints=_hc_eps)
        except Exception:                                         # noqa: BLE001
            pass

    # 无论是否产出 l2_findings 或被中断，同步越权观察队列
    authz_queue_count = 0
    try:
        q_rows = authz_queue.sync_queue(rundir) or []
        authz_queue_count = len(q_rows)
    except Exception:                                             # noqa: BLE001
        pass

    tasks_dispatched = sum(counts.values())
    wave1_paused_cnt = int(budget_policy.deferred_by_reason.get("wave1_paused_for_l25", 0))
    terminal_deferred_cnt = max(0, int(budget_policy.deferred_count) - wave1_paused_cnt)
    budget_extra = (
        {
            "budget_deferred": terminal_deferred_cnt,
            "wave1_paused": wave1_paused_cnt,
            "budget_summary": budget_policy.summary(),
        }
        if budget_policy.enabled
        else {}
    )
    extra_meta = {}
    if ie.is_set():
        extra_meta["interrupted"] = True
    if ctf_flag_hit:
        extra_meta["ctf_flag_hit"] = True
    if authz_queue_count:
        extra_meta["authz_queue_count"] = authz_queue_count
    if derived_auto.get("registered_ids"):
        extra_meta["derived_verified_identities"] = len(derived_auto.get("registered_ids") or [])
    return {"tasks_run": tasks_dispatched, **counts, "attempts": n_attempts,
            "report_unhealthy": report_unhealthy, **budget_extra, **extra_meta}
