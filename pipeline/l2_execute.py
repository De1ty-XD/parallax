#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L2 执行层：按任务调用 mvp/agent.run_job()，收窄到单端点单问题。"""
import copy, functools, hashlib, json, os, re, signal, sys, threading, time, types, urllib.parse, uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import wraps
from urllib.parse import urlsplit

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MVP = os.path.join(_ROOT, "mvp")
for _p in (_MVP, os.path.dirname(os.path.abspath(__file__))):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import agent, auth, authz_queue, budget, checks, confidentiality, contracts  # noqa: E402
import ctf_extract, d0_fingerprint, dedup, deep_verify, evidence_assert      # noqa: E402
import l1_plan, l2_guards, l2_primitives, oob_listener, pathscan             # noqa: E402
import state, tactical_skills, tools                                         # noqa: E402
import checklist as _checklist          # noqa: E402
import l0_recon as _l0                  # noqa: E402
import outputs as _outputs              # noqa: E402
import parsers as _parsers              # noqa: E402
import rate_breaker as _rate_breaker    # noqa: E402
import validate as _validate            # noqa: E402
from l1_plan import ATTACK_LABELS, ATTACK_TO_KIND  # noqa: E402

SYS_PROMPT = os.path.join(_ROOT, "mvp", "prompts", "system-l2.md")
CLEAN_SYS_PROMPT = SYS_PROMPT
PREFLIGHT_BLOCKERS = checks.PREFLIGHT_BLOCKERS
DEFAULT_ROUNDS = int(os.environ.get("FX_L2_ROUNDS", "2"))
L2_REPORT_MODE = "l2_minimal"
L2_TOOL_ALLOWLIST = [
    "http_request", "run_js_scan", "check_headers", "check_methods", "check_cookies",
    "extract_tokens", "check_jwt", "check_cors", "check_ssti", "check_unauth_access",
    "check_error_handling", "check_session_token", "compute", "run_pathscan",
]
L2_FOCUS_TOOL_ALLOWLIST = [*L2_TOOL_ALLOWLIST, "run_verify_script"]


def _resolve_l2_sys_prompt() -> str:
    return SYS_PROMPT


def _emit_t2_enabled():
    return os.environ.get("FX_ASSERT_EMIT_T2", "1") != "0"


def _l2_tool_allowlist():
    return list(L2_TOOL_ALLOWLIST)


def _l2_static_sys():
    return os.environ.get("FX_L2_STATIC_SYS", "1") != "0"


def _warmup_l2_prefix(tool_allowlist, rundir=None):
    if getattr(agent, "_EXTERNAL_API", False):
        return False
    prev_log = agent.audit.LOG_PATH
    if rundir:
        agent.audit.init(state.run_log_path(rundir, "l2_warmup"))
    _rtok = agent._MODEL_ROUND.set(0)
    try:
        payload = {
            "model": agent.ALIAS, "tools": tools.specs(allowlist=tool_allowlist),
            "messages": [{"role": "system", "content": agent.load_system_prompt(_resolve_l2_sys_prompt())}, {"role": "user", "content": "Ready"}],
            "max_tokens": 1, "temperature": 0, "cache_prompt": True, "chat_template_kwargs": {"enable_thinking": False},
        }
        resp = agent._post("/v1/chat/completions", payload, timeout=120)
        tim = (resp or {}).get("timings") or {}
        if not tim:
            u = (resp or {}).get("usage") or {}
            pd = u.get("prompt_tokens_details") or {}
            tim = {"cache_n": pd.get("cached_tokens") if isinstance(pd, dict) else None, "prompt_n": u.get("prompt_tokens"), "predicted_n": u.get("completion_tokens")}
        agent.audit.log("prefix_warmup", ok=True, cache_n=tim.get("cache_n"), prompt_n=tim.get("prompt_n"), prompt_ms=tim.get("prompt_ms"), predicted_n=tim.get("predicted_n"))
        return True
    except Exception as exc:                                    # noqa: BLE001
        agent.audit.log("prefix_warmup", ok=False, error=f"{type(exc).__name__}: {exc}")
        print(f"  ⚠️ 前缀预热失败（{type(exc).__name__}）—— 跳过，不影响后续任务")
        return False
    finally:
        agent._MODEL_ROUND.reset(_rtok)
        if rundir:
            agent.audit.LOG_PATH = prev_log


_REWARM_LOCK = threading.Lock()
_REWARM_MAX = 3
_REWARM_STATE = {"count": 0}


def _round1_cache_missed(log_path, min_prompt_n=None):
    min_n = 1024 if min_prompt_n is None else min_prompt_n
    if not log_path or not os.path.isfile(log_path):
        return False
    try:
        for _ln, rec in state.read_jsonl_with_lineno(log_path):
            if rec.get("event") == "model_timings" and rec.get("round") == 1:
                pn = rec.get("prompt_n")
                return rec.get("cache_n") == 0 and isinstance(pn, (int, float)) and pn >= min_n
    except Exception:                                             # noqa: BLE001
        return False
    return False


def _maybe_rewarm_l2_prefix(log_path, tool_allowlist, rundir=None, max_rewarms=_REWARM_MAX):
    if not _l2_static_sys() or getattr(agent, "_EXTERNAL_API", False) or not _round1_cache_missed(log_path):
        return False
    try:
        with _REWARM_LOCK:
            if _REWARM_STATE["count"] >= max_rewarms:
                return False
            _REWARM_STATE["count"] += 1
            return bool(_warmup_l2_prefix(tool_allowlist, rundir=rundir))
    except Exception:                                             # noqa: BLE001
        return False


_AUTH_CONTEXT = None
_AUTH_LOAD_ERROR = None


class _TaskLocal(threading.local):
    def __init__(self):
        self.auth = None
        self.rundir = None
        self.last_harness_audit = None


_TASK_LOCAL = _TaskLocal()
_STATE_LOCK = threading.RLock()
_HARNESS_AUDIT_LOCK = threading.Lock()


def pre_agent_primitive_enabled() -> bool:
    return os.environ.get("FX_L2_PRE_AGENT_PRIMITIVE", "1").strip() != "0"


def zero_signal_fast_close_enabled() -> bool:
    return os.environ.get("FX_L2_ZERO_SIGNAL_FAST_CLOSE", "1").strip() != "0"


def anon_authz_403_block_enabled() -> bool:
    return os.environ.get("FX_PREFLIGHT_ANON_AUTHZ_403_BLOCK", "1").strip() != "0"


_STRICT_ACTOR_REQUIRED_ATTACKS = frozenset({"idor", "func_authz", "stale_session"})
_ZERO_SIGNAL_FAST_CLOSE_ATTACKS = frozenset({
    "sqli", "ssti", "cmdi", "xxe", "path_traversal", "lfi",
    "type_confusion", "proto_pollution", "graphql", "oauth_redirect",
})
_ZERO_SIGNAL_ERR_HINT_RE = re.compile(r"(?i)(?:sql|syntax|exception|traceback|stack|root:x:0:0|uid=\d+)")
_READ_SAFE_POST_TECH_ATTACKS = frozenset({
    "sqli", "auth_bypass", "ssti", "xxe", "cmdi", "lfi", "path_traversal", "ssrf", "xss",
})


def _pre_attempts_have_followup_signal(task: dict, pre_attempts: list[dict], pre_finding, profile: str) -> bool:
    if not zero_signal_fast_close_enabled() or profile == "ctf" or isinstance(pre_finding, dict):
        return True
    atk = str((task or {}).get("attack") or "").strip().lower()
    if atk not in _ZERO_SIGNAL_FAST_CLOSE_ATTACKS:
        return True
    http_atts = [a for a in (pre_attempts or ()) if isinstance(a, dict) and isinstance(a.get("status"), int)]
    if len(http_atts) < 2:
        return True
    if any(
        a.get("assert_passed") is True
        or a.get("assert_tier") == evidence_assert.TIER_T2
        or int(a["status"]) >= 500
        for a in http_atts
    ):
        return True
    sts = {int(a["status"]) for a in http_atts}
    if sts <= {401, 403, 404, 405}:
        return False
    if len(sts) > 1:
        return True
    bodies = [str(a.get("response_short") or "") for a in http_atts]
    lens = [
        int(a["response_length"])
        if isinstance(a.get("response_length"), int) and not isinstance(a.get("response_length"), bool)
        else len(b)
        for a, b in zip(http_atts, bodies)
    ]
    return (max(lens) - min(lens) > 12) or bool(_ZERO_SIGNAL_ERR_HINT_RE.search(" ".join(bodies)))


def _can_pre_agent_primitive(task) -> bool:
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
    has_xxe_surface = atk == "xxe" and (
        "xml" in str(rc.get("content_type") or "").lower() or rc.get("accepts_xml") is True
    )
    return has_params or has_xxe_surface


def _active_cookie_count(identity_id: str) -> int:
    try:
        owner = getattr(tools._identity_state(), "owner", None)
        if owner is None:
            return 0
        with tools._SESSION_LOCK:
            return sum(
                len(sess.cookies)
                for (k_owner, _k_orig, k_id), sess in tools._SESSIONS.items()
                if k_owner is owner and k_id == identity_id
            )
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
    rundir, *, method=None, url="", request_body=None, status=None, body="",
    identity=None, source="", tool="http_request", event="tool_call",
    ok=None, redact_body=False, extra=None,
):
    """将 harness 请求或浏览器动作/观测落盘到 <rundir>/logs/harness.jsonl 并返回规范指针。"""
    if not rundir:
        return "", None, ""
    audit_path = os.path.join(rundir, "logs", "harness.jsonl")
    safe_req_body = None if request_body is None else ("" if redact_body else auth.redact(str(request_body)))
    if identity is None:
        identity = (_TASK_LOCAL.auth or {}).get("identity_id") or tools.identity_snapshot()[1]
    safe_extra = _redact_obj(dict(extra)) if isinstance(extra, dict) else {}
    if source and "probe_source" not in safe_extra:
        safe_extra["probe_source"] = source
    if redact_body:
        safe_extra["contains_secret"] = True
    res = {
        "ok": (status is not None) if ok is None else bool(ok), "status": status,
        "body": "" if redact_body else auth.redact(str(body or "")), "identity_used": identity,
        "request": {"method": str(method).upper() if method else None, "url": auth.redact(str(url or "")), "body": safe_req_body},
    }
    with _HARNESS_AUDIT_LOCK:
        line_no = checks._audit(res, audit_path, return_line=True, tool=tool, event=event, extra=safe_extra)
    return (state.normalize_evidence_ref(rundir, audit_path, line_no) if line_no else ""), (line_no or None), audit_path


def _attach_attempt_audit(attempt, ev_ref="", ev_refs=None, log_path="", audit_line=None):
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
            if first_log := next((r for r in attempt["evidence_refs"] if state.parse_evidence_ref(r) is not None), ""):
                attempt.update(evidence_ref=first_log, audit_ref=first_log)
    if log_path:
        attempt["log_path"] = log_path
    if isinstance(audit_line, int) and audit_line > 0:
        attempt["audit_line"] = audit_line
    return attempt


_dedupe_str_list = state.dedupe_str_list


def _finding_refs(f):
    if not isinstance(f, dict):
        return []
    return _dedupe_str_list(list(f.get("evidence_refs") or []) + ([f["evidence_ref"]] if isinstance(f.get("evidence_ref"), str) else []) + list(f.get("merged_evidence_refs") or []))


_TIER_RANK = {evidence_assert.TIER_T3: 3, evidence_assert.TIER_T2: 2}


def _endpoint_identity(finding):
    if not isinstance(finding, dict):
        return None
    req = finding.get("request") if isinstance(finding.get("request"), dict) else {}
    for raw in (finding.get("endpoint"), finding.get("target"), req.get("url")):
        if raw_s := str(raw or "").strip():
            origin, path, query = dedup.resource_key(raw_s)
            if origin:
                return (origin, path, query)
    return None


def _legacy_record_mergeable(kept, finding):
    old_key, new_key = _endpoint_identity(kept), _endpoint_identity(finding)
    if old_key is None or new_key is None or old_key != new_key:
        return False
    old_coords, new_coords = dedup.proposition_coordinates(kept), dedup.proposition_coordinates(finding)
    old_res, new_res = old_coords[0], new_coords[0]
    if (old_res and new_res and old_res[0] and new_res[0] and old_res != new_res) or (old_coords[3] and new_coords[3] and old_coords[3] != new_coords[3]):
        return False
    old_m, new_m = dedup.finding_method(kept, default=""), dedup.finding_method(finding, default="")
    return not (old_m and new_m and old_m != new_m)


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
    cur, tid = list(cur or []), finding.get("task_id")
    finding_id = dedup.finding_identity(finding)
    finding["dedup_key"] = list(dedup.l2_dedup_key(finding))

    if finding_id:
        finding["finding_id"] = finding_id
        kept = next((x for x in cur if (x.get("finding_id") or dedup.finding_identity(x)) == finding_id), None)
        if kept is None and tid is not None:
            kept = next((x for x in cur if x.get("task_id") == tid and not x.get("tier") and _legacy_record_mergeable(x, finding)), None)
        if kept is None:
            return cur + [finding]
        kept["finding_id"] = finding_id
        kept_tid = kept.get("task_id")
        kept_tier, new_tier = str(kept.get("tier") or ""), str(finding.get("tier") or "")
        old_refs, inc_refs = _finding_refs(kept), _finding_refs(finding)
        merged_refs = _dedupe_str_list(old_refs + inc_refs)
        if deduped_into is not None:
            deduped_into.update(task_id=kept_tid, finding_id=finding_id, dedup_key=list(finding["dedup_key"]))
        if tid and tid != kept_tid and tid not in (merged_tids := list(kept.get("merged_task_ids") or [])):
            kept["merged_task_ids"] = [*merged_tids, tid]

        new_rank, kept_rank = _TIER_RANK.get(new_tier, 0), _TIER_RANK.get(kept_tier, 0)
        same_tier_stronger = new_rank == kept_rank > 0 and (
            (bool(finding.get("ctf_flag_matched")) and not bool(kept.get("ctf_flag_matched")))
            or (new_tier == evidence_assert.TIER_T3 and finding.get("authz_lane") == evidence_assert.AUTHZ_LANE_C and kept.get("authz_lane") != evidence_assert.AUTHZ_LANE_C)
        )
        if new_rank > kept_rank or same_tier_stronger:
            kept.setdefault("upgrade_history", []).append({
                "from_tier": kept_tier or None, "to_tier": new_tier, "by_task_id": tid or None,
                "evidence_refs": old_refs, "missing": list(kept.get("missing") or []),
                "assert_reason": str(kept.get("assert_reason") or ""), "at": state.now(),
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
                kept.update(evidence_ref=finding.get("evidence_ref") or inc_refs[0], evidence_refs=inc_refs)
            if old_refs:
                kept["merged_evidence_refs"] = _dedupe_str_list(list(kept.get("merged_evidence_refs") or []) + old_refs)
        else:
            if tid and tid != kept_tid and new_tier in (evidence_assert.TIER_T2, evidence_assert.TIER_T3):
                kept.setdefault("tier_corroborations", []).append({
                    "task_id": tid, "tier": new_tier, "evidence_ref": finding.get("evidence_ref") or (inc_refs[0] if inc_refs else ""),
                    "evidence_refs": list(inc_refs), **{ck: copy.deepcopy(finding[ck]) for ck in _MERGE_FIELDS if ck in finding},
                })
            if merged_refs:
                kept["evidence_refs"] = merged_refs
                if not state.parse_evidence_ref(kept.get("evidence_ref")):
                    if log_inc := next((r for r in merged_refs if state.parse_evidence_ref(r)), ""):
                        kept["evidence_ref"] = log_inc
            if new_tier == kept_tier == evidence_assert.TIER_T2:
                kept["missing"] = _dedupe_str_list(list(kept.get("missing") or []) + list(finding.get("missing") or []))
            if inc_refs:
                kept["merged_evidence_refs"] = _dedupe_str_list(list(kept.get("merged_evidence_refs") or []) + inc_refs)
        return cur

    if any(x.get("task_id") == tid for x in cur):
        return cur
    key = dedup.l2_dedup_key(finding)
    if not key[0]:
        return cur + [finding]
    kept = next((x for x in cur if (tuple(x["dedup_key"]) if isinstance(x.get("dedup_key"), list) else dedup.l2_dedup_key(x)) == key), None)
    if kept is None:
        return cur + [finding]
    kept_tid = kept.get("task_id")
    if isinstance(deduped_into, dict):
        deduped_into.update(task_id=kept_tid, dedup_key=list(key))
    if tid and tid != kept_tid and tid not in (merged_tids := list(kept.get("merged_task_ids") or [])):
        kept["merged_task_ids"] = [*merged_tids, tid]
    if inc_refs := _dedupe_str_list(list(finding.get("evidence_refs") or []) + ([finding["evidence_ref"]] if finding.get("evidence_ref") else [])):
        kept["merged_evidence_refs"] = _dedupe_str_list(list(kept.get("merged_evidence_refs") or []) + inc_refs)
        if not state.parse_evidence_ref(kept.get("evidence_ref")):
            if log_inc := [r for r in inc_refs if state.parse_evidence_ref(r)]:
                kept.update(evidence_ref=log_inc[0], evidence_refs=_dedupe_str_list(list(kept.get("evidence_refs") or []) + log_inc))
    return cur


class _BrowserJob:
    """作业内延迟启动一次；所有浏览器调用都在收集结果的主线程执行。"""
    def __init__(self):
        self.runtime, self.browser, self.failure = None, None, None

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
            self.browser, self.runtime = None, None

    def observe(self, url, session, method="GET"):
        result, context, surv_guard = {"ok": False, "marker": None, "text": "", "error": None}, None, _rate_breaker.current_run_guard()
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
                    self.failure = f"browser launch failed ({type(exc).__name__})"
                    print(f"[browser_xss] {self.failure}", file=sys.stderr, flush=True)
                    self.close()
                    result["error"] = self.failure
                    return result
            context = self.browser.new_context(extra_http_headers=dict(session.get("headers") or {}), ignore_https_errors=True)
            cookies = [{k: v for k, v in ck.items() if k in ("name", "value", "domain", "path", "secure", "expires") and v is not None} for ck in (session.get("cookies") or [])]
            if cookies:
                context.add_cookies(cookies)
            origin = urlsplit(url)[:2]
            context.route("**/*", lambda route: route.abort() if (urlsplit(route.request.url)[:2] != origin or route.request.method not in ("GET", "HEAD", "OPTIONS", method)) else route.continue_())
            page, dialog_marks = context.new_page(), []
            page.set_default_timeout(3000)

            def _on_dialog(dlg):
                try:
                    if msg := str(dlg.message or "").strip():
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
            result.update(marker=dom_mark, text=body_text[:600], status=response.status if response else None)
            if response and (response.status >= 400 or "json" in response.headers.get("content-type", "").lower()):
                result["error"] = "browser navigation did not return a page"
            else:
                result["ok"] = True
        except Exception as exc:
            result["error"] = f"browser observation failed ({type(exc).__name__})"
        finally:
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass
        return result


def _read_state_audited(rundir, url):
    audit_path = os.path.join(rundir, "logs", "harness.jsonl") if rundir else None
    if audit_path:
        try:
            res = checks.read_state(audit_path, url, return_line=True)
            if isinstance(res, tuple) and len(res) == 3:
                body, st, ln = res
                return body, st, (state.normalize_evidence_ref(rundir, audit_path, ln) if ln else ""), audit_path, ln
            return res[0], res[1], "", audit_path, None
        except TypeError:
            pass
    body, st = checks.read_state(audit_path, url)
    return body, st, "", audit_path or "", None


_BROWSER_JOB = None


def _browser_job(function):
    @wraps(function)
    def call(*args, **kwargs):
        global _BROWSER_JOB
        previous, prev_rundir = _BROWSER_JOB, _current_rundir()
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


def _auth_presented(headers=None, identity="anonymous"):
    """只保留实际出站凭据的类型和数量，绝不记录值或长度。"""
    result = {"has_authorization": False, "scheme": None, "has_cookie": False, "cookie_count": 0}
    if identity == "anonymous":
        return result
    hdrs = {str(k).lower(): v for k, v in (headers or {}).items()}
    authorization = str(hdrs.get("authorization") or "").strip()
    api_key = str(hdrs.get("x-api-key") or hdrs.get("x-auth-token") or "").strip()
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
                and str(hdrs.get(shkl) or "").strip()
            ):
                api_key = "<present>"
                break
    if authorization:
        scheme = authorization.split(None, 1)[0].lower()
        result.update(has_authorization=True, scheme={"bearer": "Bearer", "basic": "Basic"}.get(scheme, "other"))
    elif api_key:
        result.update(has_authorization=True, scheme="api-key")
    cookies = str(hdrs.get("cookie") or "")
    result["cookie_count"] = sum(1 for part in cookies.split(";") if "=" in part)
    result["has_cookie"] = bool(cookies.strip())
    return result


def _auth_signal(body):
    text = str(body or "").lower()
    if re.search(
        r"forbidden|insufficient[ _-]+permission|lacks?[ _-]+scope|insufficient[ _-]+scope|not[ _-]+allowed|"
        r"(?:role.{0,40}(?:required|missing)|(?:missing|required).{0,40}role)",
        text,
    ):
        return "insufficient_scope"
    if re.search(r"(?:invalid|expired).{0,40}(?:token|signature)|(?:token|signature).{0,40}(?:invalid|expired)", text):
        return "token_invalid"
    if re.search(
        r"session[ _-]+required|not[ _-]+authenticated|login[ _-]+required|"
        r"authorization[ _-]+missing|missing[ _-]+authorization",
        text,
    ):
        return "session_missing"
    return "unknown"


def _expects_authenticated_session(task):
    t = task or {}
    if t.get("anonymous") or t.get("attack") == "unauth_access":
        return False
    return bool(
        t.get("requires_auth")
        or t.get("identity_id")
        or t.get("attack") in ("idor", "state_change", "func_authz", "mass_assignment", "stale_session", "csrf")
        or t.get("pin_session")
    )


def _auth_attribution(task, identity, presented, status, signal):
    contradiction = identity != "anonymous" and not (presented["has_authorization"] or presented["has_cookie"])
    anonymous_probe = bool(task.get("anonymous") or task.get("attack") == "unauth_access")
    stateless_degraded = bool((getattr(_TASK_LOCAL, "auth", None) or {}).get("stateless_degraded"))
    if contradiction or (not stateless_degraded and _expects_authenticated_session(task) and identity == "anonymous"):
        return "session_not_attached", contradiction
    if status == 401:
        if (anonymous_probe and identity == "anonymous") or (identity != "anonymous" and signal == "insufficient_scope"):
            return "auth_enforced", contradiction
        if identity != "anonymous":
            return "authentication_required", contradiction
    return None, contradiction


_original_request_for = tools._request_for


@wraps(_original_request_for)
def _capture_auth_request(*args, **kwargs):
    try:
        response = _original_request_for(*args, **kwargs)
    except tools.requests.RequestException as exc:
        _TASK_LOCAL.last_auth_presented = _auth_presented(
            getattr(getattr(exc, "request", None), "headers", {}), tools.identity_snapshot()[1],
        )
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
            return {"error": "method_not_allowed_for_readonly_task", "declared_method": decl_method, "attempted_method": req_method}
        if decl_method in contracts.WRITE_METHODS and req_method in contracts.WRITE_METHODS and req_method != decl_method:
            return {"error": "method_not_allowed_for_write_task", "declared_method": decl_method, "attempted_method": req_method}
        if req_method not in ("GET", "HEAD", "OPTIONS"):
            gate_error = getattr(_TASK_LOCAL, "task_write_gate_error", None)
            if not gate_error:
                gate_error, _ = l2_primitives.state_change_write_gate_error(
                    getattr(_TASK_LOCAL, "write_gate_task", None),
                    allow_probe=getattr(_TASK_LOCAL, "allow_state_probe", None),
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
    module = agent.audit
    originals = {name: getattr(module, name) for name in ("init", "log", "tail")}
    local = threading.local()

    def current():
        if not hasattr(local, "namespace"):
            ns = dict(vars(module), LOG_PATH=None)
            for name, fn in originals.items():
                ns[name] = types.FunctionType(fn.__code__, ns, name, fn.__defaults__, fn.__closure__)
            local.namespace = ns
        return local.namespace

    for name, fn in originals.items():
        setattr(module, name, wraps(fn)(lambda *a, _n=name, **kw: current()[_n](*a, **kw)))
    try:
        yield
    finally:
        for name, fn in originals.items():
            setattr(module, name, fn)


_CONTRAST_RE = re.compile(
    r"idor|cross[-_ ](?:account|user|tenant)|tenant[-_ ](?:isolation|boundary)|"
    r"role[-_ ]boundary|ownership|two[-_ ]identit|privilege[-_ ]escalation|"
    r"水平越权|跨(?:账号|用户|租户)|角色边界"
)
_ROLE_CONTRAST_RE = re.compile(r"role[-_ ]boundary|privilege[-_ ]escalation|角色边界|提权|垂直越权")
_TENANT_CONTRAST_RE = re.compile(r"idor|水平越权|tenant|team|org|organization|workspace|department|租户|团队")


def _safe_claims_dict(identity):
    raw = identity.get("claims") if isinstance(identity, dict) else None
    return raw if isinstance(raw, dict) else {}


def _has_principal_conflicts(identity):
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
    rank_map = {
        "guest": 0, "viewer": 0, "reader": 0, "readonly": 0,
        "member": 1, "user": 1, "basic": 1, "standard": 1,
        "editor": 2, "manager": 3, "admin": 4, "administrator": 4,
        "owner": 5, "root": 6, "superadmin": 6,
    }
    return (rank_map.get(role, 2), iid if isinstance(iid, str) else "")


def _identity_semantics(task):
    values = []
    for key in (
        "attack", "kind", "check", "title", "description", "requirements",
        "identity_requirement", "auth_requirement", "reason", "purpose",
    ):
        val = task.get(key)
        if isinstance(val, dict):
            val = {k: v for k, v in val.items() if v}
        values.append(str(val or ""))
    return " ".join(values).lower()


def _maybe_identity_contrast(task, finding, identities):
    """只提供对比账号，不据此改变访问控制断言的结果。"""
    t = task if isinstance(task, dict) else {}
    req_id = t.get("identity_id")
    if t.get("pin_session") or (isinstance(req_id, str) and req_id.strip()):
        return None
    explicit = t.get("identity_contrast")
    text = _identity_semantics(t) + " " + str((finding or {}).get("title") or "").lower()
    if not explicit and not t.get("requires_contrast") and not _CONTRAST_RE.search(text):
        return None
    valid_idents = [i for i in (identities or ()) if isinstance(i, dict) and isinstance(i.get("identity_id"), str) and i["identity_id"].strip()]
    ordered_all = sorted({i["identity_id"]: i for i in valid_idents}.values(), key=_identity_rank)
    if explicit is not None:
        if isinstance(explicit, (list, tuple)) and len(explicit) == 2 and all(isinstance(x, str) and x.strip() for x in explicit):
            by_id, id0, id1 = {i["identity_id"]: i for i in ordered_all}, explicit[0].strip(), explicit[1].strip()
            if id0 in by_id and id1 in by_id and id0 != id1 and not _has_principal_conflicts(by_id[id0]) and not _has_principal_conflicts(by_id[id1]):
                return (by_id[id0], by_id[id1])
        return None
    ordered = [i for i in ordered_all if not _has_principal_conflicts(i)]
    if len(ordered) < 2:
        return None
    first = ordered[0]
    prefer_role = bool(_ROLE_CONTRAST_RE.search(text)) and not re.search(r"tenant|team|org|organization|workspace|department|租户|团队", text)
    prefer_tenant = (not prefer_role) and (str(t.get("attack") or "").lower() == "idor" or bool(_TENANT_CONTRAST_RE.search(text)))
    prov = t.get("l0_provenance") if isinstance(t.get("l0_provenance"), dict) else {}
    obs_by, obs_team = str(prov.get("observed_by") or "").strip(), str(prov.get("source_identity_team") or "").strip().lower()
    if prefer_tenant and (obs_by or obs_team) and str(t.get("method") or "GET").strip().upper() not in contracts.WRITE_METHODS:
        base_rank = _identity_rank(ordered[0])[0]
        eligible = [i for i in ordered if auth._is_verified_record(i.get("verified")) and _identity_rank(i)[0] <= base_rank]
        cross_team = [i for i in eligible if i.get("identity_id") != obs_by and obs_team and (tm := str(evidence_assert.viewer_team(_safe_claims_dict(i)) or "").strip().lower()) and tm != obs_team]
        other_user = [i for i in eligible if i.get("identity_id") != obs_by]
        owner_ref = [i for i in ordered if i.get("identity_id") == obs_by]
        if cross_team:
            first = cross_team[0]
            if (second := (owner_ref[0] if owner_ref else next((i for i in ordered if i["identity_id"] != first["identity_id"]), None))) is not None:
                return first, second
        elif other_user and owner_ref:
            return other_user[0], owner_ref[0]
    second = None
    if prefer_tenant and (first_team := evidence_assert.viewer_team(_safe_claims_dict(first))):
        second = next((c for c in ordered[1:] if (ct := evidence_assert.viewer_team(_safe_claims_dict(c))) and ct != first_team), None)
    return first, (second or next((i for i in ordered[1:] if _safe_claims_dict(i).get("role") != _safe_claims_dict(first).get("role")), ordered[1]))


_AUTH_REQ_WORD_RE = re.compile(r"(?<![a-z])authenticated(?![a-z])|requires_auth|已认证|登录后")


def _explicit_auth_requirement(task):
    t = task if isinstance(task, dict) else {}
    req = t.get("identity_requirement") or t.get("auth_requirement") or t.get("requirements") or ""
    if isinstance(req, dict):
        req = {k: v for k, v in req.items() if v}
    return bool(
        t.get("requires_auth") or t.get("pin_session") or t.get("requires_contrast")
        or t.get("identity_contrast") or t.get("identity_id")
        or _AUTH_REQ_WORD_RE.search(str(req).lower())
    )


def _is_anonymous_task(task):
    t = task if isinstance(task, dict) else {}
    req = t.get("identity_requirement") or t.get("auth_requirement") or t.get("requirements") or ""
    if isinstance(req, dict):
        req = {k: v for k, v in req.items() if v}
    authenticated = bool(t.get("requires_auth") or _AUTH_REQ_WORD_RE.search(str(req).lower()))
    explicit_auth = _explicit_auth_requirement(t)
    anonymous = bool(
        t.get("anonymous") or t.get("attack") == "unauth_access"
        or (
            not authenticated and not _expects_authenticated_session(t) and not explicit_auth
            and re.search(r"anonymous|unauthenticated|匿名", _identity_semantics(t))
        )
    )
    if t.get("pin_session") or (explicit_auth and t.get("anonymous") is not True):
        anonymous = False
    return anonymous


def _make_origin_tombstones(auth_ctx, origin, exclude_ids=()):
    if not isinstance(auth_ctx, dict) or not isinstance(auth_ctx.get("identities"), list):
        return []
    excl = {x for x in (exclude_ids or ()) if isinstance(x, str)}
    out = []
    for item in auth_ctx["identities"]:
        if not isinstance(item, dict) or auth._origin(item.get("origin") or auth_ctx.get("origin") or "") != origin:
            continue
        if isinstance(item.get("identity_id"), str) and item["identity_id"] in excl:
            continue
        cp = copy.deepcopy(item)
        sess = cp.get("session")
        rec_sess = dict(sess, login_subject_verified=False) if isinstance(sess, dict) else {}
        out.append(dict(cp, session=rec_sess, verified=None, verification_failed=True))
    return out


def _stateless_task_session_enabled() -> bool:
    return os.environ.get("FX_STATELESS_TASK_SESSION", "1").strip() != "0"


def _begin_task_auth(task):
    """作业入口恢复 → 验证 → 至多一次重登 → 再验证；无认证靶场显式降级为匿名。"""
    if isinstance(task, dict):
        tools.set_task_attack(task.get("attack"))
    _TASK_LOCAL.auth, _TASK_LOCAL.state_before, _TASK_LOCAL.auth_requests = None, None, {}
    text = _identity_semantics(task)
    if re.search(r"revok|revocat|old[-_ ]session|撤销|吊销|旧会话", text):
        task["pin_session"] = True
    origin = auth._origin(tools.normalize_url(task.get("endpoint") or ""))

    def _anon_sess(use_ts=False):
        return {"origin": origin, "headers": {}, "cookies": [], "anonymous": True, **({"stateless_task_session": True} if use_ts else {})}

    raw_req = task.get("identity_id") if isinstance(task, dict) else None
    req_early = raw_req.strip() if isinstance(raw_req, str) and raw_req.strip() else None
    invalid_req = raw_req not in (None, "") and req_early is None
    pinned = bool(isinstance(task, dict) and task.get("pin_session"))
    has_contrast = ((task.get("identity_contrast") is not None) or bool(task.get("requires_contrast"))) if isinstance(task, dict) else False
    anon_fixed = isinstance(task, dict) and task.get("anonymous") is True and (pinned or (req_early is not None and req_early.lower() != "anonymous"))
    if invalid_req or anon_fixed or ((pinned or req_early is not None) and has_contrast):
        early_errs = [
            *(["invalid identity_id type"] if invalid_req else []),
            *(["anonymous task conflicts with fixed identity or pin_session"] if anon_fixed else []),
            *(["pin_session cannot be combined with identity_contrast" if pinned else "fixed identity_id conflicts with identity_contrast"] if (pinned or req_early is not None) and has_contrast else []),
        ]
        _TASK_LOCAL.auth = {
            "version": 1, "origin": origin, "identity_id": "anonymous", "sessions": {"anonymous": _anon_sess()},
            "identities": _make_origin_tombstones(_AUTH_CONTEXT, origin), "anonymous": True, "pin_session": pinned,
            "auth_conflict": True, "errors": early_errs, "forbid_anonymous": False, "stateless_degraded": False,
        }
        tools.set_identity("anonymous", sessions=_TASK_LOCAL.auth["sessions"])
        return _TASK_LOCAL.auth

    auth_cap = auth.auth_capability_summary(_AUTH_CONTEXT, origin)
    errors, explicit_auth, anonymous = [], _explicit_auth_requirement(task), _is_anonymous_task(task)
    if _AUTH_CONTEXT is None and not _AUTH_LOAD_ERROR:
        if explicit_auth and not anonymous:
            err_msg = "cross-account comparison requires two distinct identities" if has_contrast else "no auth context available for authenticated task"
            _TASK_LOCAL.auth = {"version": 1, "origin": origin, "identity_id": "anonymous", "sessions": {"anonymous": _anon_sess()}, "identities": [], "anonymous": True, "pin_session": pinned, "errors": [err_msg], "forbid_anonymous": False, "stateless_degraded": False}
        else:
            use_ts = bool(not anonymous and not pinned and _stateless_task_session_enabled())
            _TASK_LOCAL.auth = {"version": 1, "origin": origin, "identity_id": "anonymous", "sessions": {"anonymous": _anon_sess(use_ts)}, "identities": [], "anonymous": True, "pin_session": pinned, "errors": [], "forbid_anonymous": False, "stateless_degraded": True, **({"stateless_task_session": True} if use_ts else {})}
        tools.set_identity("anonymous", sessions=_TASK_LOCAL.auth["sessions"])
        return _TASK_LOCAL.auth

    ctx_origin = auth._origin(_AUTH_CONTEXT.get("origin") or "") if isinstance(_AUTH_CONTEXT, dict) else ""
    same_origin_raw = [i for i in _AUTH_CONTEXT["identities"] if isinstance(i, dict) and auth._origin(i.get("origin") or _AUTH_CONTEXT.get("origin") or "") == origin] if isinstance(_AUTH_CONTEXT, dict) and isinstance(_AUTH_CONTEXT.get("identities"), list) else []
    has_invalid_ids = any(not (isinstance(i.get("identity_id"), str) and i["identity_id"].strip()) for i in same_origin_raw)
    stateless_degraded, use_task_sess = False, False
    if auth_cap["mode"] == "stateless_or_none" and not (bool(auth_cap.get("configured_identities")) or has_invalid_ids) and not (ctx_origin and ctx_origin != origin) and not _AUTH_LOAD_ERROR and not explicit_auth:
        use_task_sess = bool(not anonymous and not pinned and _stateless_task_session_enabled())
        anonymous, stateless_degraded = True, True

    prepared = {
        "version": 1, "origin": origin, "identity_id": "anonymous",
        "sessions": {"anonymous": _anon_sess(True)} if use_task_sess else {},
        "identities": [], "anonymous": anonymous, "pin_session": pinned,
        "errors": errors, "stateless_degraded": stateless_degraded,
        **({"stateless_task_session": True} if use_task_sess else {}),
    }
    _TASK_LOCAL.auth = prepared
    if _AUTH_LOAD_ERROR or ctx_origin != origin:
        errors.append(_AUTH_LOAD_ERROR or "auth context origin mismatch")
        prepared["identities"] = _make_origin_tombstones(_AUTH_CONTEXT, origin)
    elif anonymous:
        if has_invalid_ids:
            errors.append("invalid identity record in auth context")
    else:
        raw_origin_ids = [copy.deepcopy(i) for i in _AUTH_CONTEXT["identities"] if isinstance(i, dict) and auth._origin(i.get("origin") or "") == origin]
        all_candidates = [i for i in raw_origin_ids if isinstance(i.get("identity_id"), str) and i["identity_id"].strip()]
        if has_invalid_ids or len(all_candidates) < len(raw_origin_ids):
            errors.append("invalid identity record in auth context")
        ep_path_l = contracts.url_path(str(task.get("endpoint") or "")).lower()
        candidates = [
            i for i in all_candidates
            if not auth.is_dead_auto_discovered_identity(i)
            and (not (spfx := str(i.get("scope_prefix") or "").strip().lower().rstrip("/")) or ep_path_l == spfx or ep_path_l.startswith(spfx + "/"))
        ]
        if not candidates and all_candidates and not explicit_auth and not pinned and not task.get("identity_id"):
            prepared.update(anonymous=True, stateless_degraded=True)
            if _stateless_task_session_enabled():
                prepared.update(stateless_task_session=True, sessions={"anonymous": _anon_sess(True)})
            return prepared

        verified = [i for i in candidates if auth._is_verified_record(i.get("verified"))]
        fixed_single, auth_conflict = (pinned or req_early is not None or invalid_req), bool(invalid_req)
        pair = None if fixed_single else _maybe_identity_contrast(task, None, verified if len(verified) >= 2 else candidates)
        if not fixed_single and not pair and (has_contrast or _CONTRAST_RE.search(text)):
            errors.append("cross-account comparison requires two distinct identities")

        if auth_conflict:
            prepared["auth_conflict"], selected = True, []
        elif req_early is not None:
            req_m = [i for i in all_candidates if i.get("identity_id") == req_early]
            if not req_m:
                errors.append(f"requested identity not found in origin auth context: {req_early}")
                selected = []
            elif _has_principal_conflicts(req_m[0]):
                errors.append(f"requested identity has conflicting claims: {req_early}")
                selected = []
            else:
                selected = req_m[:1]
        else:
            clean_pool = [i for i in (verified or candidates) if not _has_principal_conflicts(i)]
            pref_id, atk_low = str(task.get("preferred_identity_id") or "").strip(), str(task.get("attack") or "").strip().lower()
            pref_m = [i for i in candidates if i.get("identity_id") == pref_id and not _has_principal_conflicts(i)] if (pref_id and not pair and atk_low not in auth._AUTHZ_LOW_PRIV_ATTACKS) else []
            selected = pref_m[:1] if pref_m else (list(pair) if pair else sorted(clean_pool, key=_identity_rank)[:1])
            if not selected and (verified or candidates):
                errors.append("all candidate identities have conflicting claims")
        if not selected and not auth_conflict:
            errors.append("no identity available for controlled verification")

        def _mount_identity(who: dict, *, primary: bool) -> None:
            sess, iid = who.get("session") or {}, who["identity_id"]
            tomb_sess = dict(sess, login_subject_verified=False) if isinstance(sess, dict) else {}
            if not primary and (fixed_single or auth_conflict):
                prepared["identities"].append(dict(who, session=tomb_sess, verified=None, verification_failed=True))
                return
            has_login = bool((who.get("login") or {}).get("url"))
            has_vurls = bool(who.get("verification_urls") or who.get("verification_url") or who.get("verify_url"))
            if who.get("source") in ("human-hot-inject", "derived-artifact") and not has_vurls and not has_login and isinstance(sess, dict) and any(auth.materialise(sess)):
                hdrs, cks = auth.materialise(sess)
                prepared["sessions"][iid] = {"origin": origin, "headers": hdrs, "cookies": cks, "identity_id": iid, "pin_session": pinned, "login": who.get("login") or {}, "password": who.get("password"), "password_ref": who.get("password_ref"), "verified": False if primary else None, "rundir": getattr(_TASK_LOCAL, "rundir", None)}
                prepared["identities"].append(dict(who, session=sess, verified=None, verification_failed=False, human_provided_session=True))
                return
            try:
                proof = auth.verify(origin, sess, who, require_subject=not has_login)
                if not proof.get("ok") and not pinned:
                    if not has_login:
                        if primary:
                            errors.append(f"{iid}: pre-authenticated session failed verification (no login recipe)")
                    elif (fresh := auth.login(origin, who)) is None:
                        if primary:
                            errors.append(f"{iid}: {who.get('login_failure_reason', 'recorded login failed')}")
                    else:
                        sess = fresh
                        proof = auth.verify(origin, sess, who, require_subject=False)
                        if not proof.get("ok"):
                            proof = auth.login_proof(sess, who) or proof
            except Exception as exc:                              # noqa: BLE001
                proof = {"ok": False, "signal": f"auth recovery failed ({type(exc).__name__}): {auth.redact(str(exc))}"}
            ok_p = bool(proof.get("ok"))
            if not ok_p:
                if not primary:
                    prepared["identities"].append(dict(who, session=tomb_sess, verified=None, verification_failed=True))
                    return
                errors.append(f"{iid}: {proof.get('signal')} (HTTP {proof.get('status')})")
            hdrs, cks = auth.materialise(sess)
            prepared["sessions"][iid] = {"origin": origin, "headers": hdrs, "cookies": cks, "identity_id": iid, "pin_session": pinned, "login": who.get("login") or {}, "password": who.get("password"), "password_ref": who.get("password_ref"), "verified": ok_p, "rundir": getattr(_TASK_LOCAL, "rundir", None)}
            prepared["identities"].append(dict(who, session=(sess if ok_p else tomb_sess), verified=(proof if ok_p else None), **({} if (not primary and ok_p) else {"verification_failed": not ok_p})))

        for ident in selected:
            _mount_identity(ident, primary=True)
        sel_ids = {y["identity_id"] for y in selected if isinstance(y.get("identity_id"), str)}
        for extra_who in candidates:
            xid = extra_who.get("identity_id")
            if isinstance(xid, str) and xid in sel_ids:
                continue
            if not (fixed_single or auth_conflict) and (_has_principal_conflicts(extra_who) or not (auth._is_verified_record(extra_who.get("verified")) or extra_who.get("source") in ("human-hot-inject", "derived-artifact"))):
                continue
            _mount_identity(extra_who, primary=False)
        if selected:
            prepared["identity_id"] = selected[0]["identity_id"]
        if pair and not fixed_single and len(selected) >= 2:
            prepared["contrast"] = [i["identity_id"] for i in selected]

    if anonymous or not prepared["sessions"]:
        prepared["anonymous"] = True
        prepared["sessions"]["anonymous"] = _anon_sess()
    prepared["forbid_anonymous"] = bool(not stateless_degraded and _expects_authenticated_session(task) and not prepared["anonymous"] and prepared["identity_id"] != "anonymous")
    tools.set_identity(prepared["identity_id"], sessions=prepared["sessions"])

    if str(task.get("attack") or "").strip().lower() == "state_change" and not anonymous and not prepared.get("auth_conflict") and prepared["identity_id"] != "anonymous":
        ep_raw = task.get("endpoint") or ""
        cand_urls = l2_primitives.allowed_readback_urls(task, ep_raw)[0] or ([tools.normalize_url(rb)] if (rb := l2_primitives._infer_readback_url(task, ep_raw)) else [])
        if cand_urls:
            orig_id = prepared["identity_id"]
            if pinned or req_early is not None:
                id_order = [orig_id] if orig_id != "anonymous" else []
            else:
                ver_ids = [i["identity_id"] for i in prepared["identities"] if i.get("identity_id") and i["identity_id"] not in ("anonymous", orig_id) and i.get("verified")]
                id_order = ([orig_id] if orig_id != "anonymous" else []) + ver_ids + [iid for iid in prepared["sessions"] if iid not in ("anonymous", orig_id, *ver_ids)]
            try:
                for cid in id_order:
                    prepared["identity_id"] = cid
                    tools.set_identity(cid)
                    for cu in cand_urls:
                        try:
                            b, st, ref, ap, ln = _read_state_audited(_current_rundir(), cu)
                        except Exception:                         # noqa: BLE001
                            continue
                        if isinstance(st, int) and 200 <= st < 300 and isinstance(b, str) and b.strip():
                            _TASK_LOCAL.state_before = {"task_id": task.get("task_id"), "url": cu, "body": b, "status": st, "identity": cid, "audit_ref": ref, "audit_path": ap, "audit_line": ln}
                            break
                    if _TASK_LOCAL.state_before is not None:
                        break
            finally:
                prepared["identity_id"] = orig_id
                tools.set_identity(orig_id)
    return prepared


def _auth_failure_attempts(task):
    if not _TASK_LOCAL.auth or not _TASK_LOCAL.auth.get("errors"):
        return []
    attempt = _harness_attempt(task, None, task.get("endpoint"), None, None, "", False, "auth_setup_failed", source="auth_setup")
    attempt.update(
        primary_failure="auth_setup_failed", assert_state="not_evaluated",
        counts_as_target_check=False, endpoint_is_target=False,
        auth_setup_failed={"reason": auth.redact("; ".join(_TASK_LOCAL.auth["errors"]))},
    )
    return [attempt]


def _request(method, url, *, credential_override=False, **kwargs):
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
        if not credential_override:
            kwargs["headers"] = {k: v for k, v in (kwargs.get("headers") or {}).items() if k.lower() not in ("authorization", "cookie")}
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
            except Exception:                                     # noqa: BLE001
                pass
    return response


def _sync_identity_materials_from_tools(task_auth=None):
    ta = task_auth if isinstance(task_auth, dict) else (getattr(_TASK_LOCAL, "auth", None) if isinstance(getattr(_TASK_LOCAL, "auth", None), dict) else None)
    sessions = ta.get("sessions") if isinstance(ta, dict) else None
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
        changed = isinstance(mat.get("csrf_token"), dict) and mat.get("csrf_token") != (old_sess or {}).get("csrf_token")
        if not changed:
            try:
                changed = auth._auth_material_fingerprint(mat) != auth._auth_material_fingerprint(old_sess or {})
            except Exception:                                     # noqa: BLE001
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
            ref = f"log:logs/preflight.jsonl#L{detail['audit_line']}"
        return ref + suffix
    if detail.get("status") is not None:
        return "有响应但缺审计引用" + suffix
    return "已尝试请求，未收到响应" if detail.get("request_attempted") else "未发请求"


def _preflight(task, endpoints, cache, audit_path):
    """基线只走已有 HTTP 入口；缓存由本次 run 独占，准备任务时串行访问。"""
    url, method = tools.normalize_url(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    unsafe = method in ("POST", "PATCH", "PUT", "DELETE")
    same_path = [ep for ep in endpoints if urlsplit(tools.normalize_url(ep.get("url") or ep.get("endpoint") or ""))[:3] == urlsplit(url)[:3]]
    context = _TASK_LOCAL.auth or {}
    identity = "anonymous" if context.get("anonymous") else context.get("identity_id", "anonymous")
    baseline = {"status": None, "body": "", "headers": {}}
    if unsafe and tools.is_strict_readonly():
        return "strict_readonly", {"check": 1, "url": url, "method": method, "identity_used": identity, "status": None, "detail": "Write method blocked by --strict-readonly", "request_attempted": False, "response_truncated": False}

    def blocked(reason, check, detail, *, bare_control=None):
        info = {
            "check": check, "url": url, "method": method, "identity_used": baseline.get("identity_used", identity),
            "status": baseline["status"], "detail": detail, "request_attempted": "request" in baseline,
            "response_truncated": baseline.get("response_truncated", False),
            **({"audit_line": baseline["audit_line"], "audit_ref": baseline.get("audit_ref") or f"log:{audit_path}#L{baseline['audit_line']}"} if baseline.get("audit_line") is not None else {}),
            **({"bare_path_control": bare_control} if bare_control is not None else {}),
        }
        return reason, info

    def _check_auth_and_kind(base_status=None, *, bare_control=None):
        origin_u = auth._origin(url)
        auth_cap = auth.auth_capability_summary(_AUTH_CONTEXT, origin_u)
        explicit_auth, anonymous = _explicit_auth_requirement(task), _is_anonymous_task(task)
        auth_test = (task.get("attack") in ("auth_bypass", "unauth_access") or anonymous) and not explicit_auth
        atk_norm = str(task.get("attack") or "").strip().lower()
        anon_403_auth_block = (
            anon_authz_403_block_enabled() and atk_norm in _STRICT_ACTOR_REQUIRED_ATTACKS
            and identity == "anonymous" and not auth_cap.get("configured_identities") and base_status == 403
            and not _rate_breaker.classify_defense_signal(403, baseline.get("headers") or {}, baseline.get("body") or "").get("blocked")
        )
        stateless_ok = (
            (auth_cap["mode"] == "stateless_or_none" or context.get("stateless_degraded"))
            and not auth_cap.get("configured_identities") and base_status != 401 and not anon_403_auth_block
            and not explicit_auth and not context.get("errors") and not _AUTH_LOAD_ERROR
        )
        expected = bool(explicit_auth or (context and not anonymous and not context.get("anonymous")) or (not stateless_ok and _AUTH_REQ_WORD_RE.search(_identity_semantics(task))) or context.get("errors") or _AUTH_LOAD_ERROR)
        verified = any(i.get("identity_id") == identity and (i.get("verified") or i.get("human_provided_session")) and auth._origin(i.get("origin") or "") == origin_u for i in context.get("identities", []))
        if not auth_test and anon_403_auth_block:
            return blocked("auth_unavailable", 2, "Anonymous 403 on AuthZ task with zero configured identities", bare_control=bare_control)
        if not auth_test and not stateless_ok and (base_status == 401 or (expected and not verified)):
            return blocked("auth_unavailable", 2, "Authentication unavailable for this origin and identity", bare_control=bare_control)
        if not evidence_assert.has_assertion_slot(ATTACK_TO_KIND.get(task.get("attack"))):
            return blocked("no_assertion_for_kind", 3, "No assertion for attack kind", bare_control=bare_control)
        return None

    atk_str = str(task.get("attack") or "")
    if unsafe and atk_str == "state_change":
        if not (task.get("identity_id") or task.get("identity_requirement") or task.get("requires_auth") or task.get("pin_session") or task.get("requires_contrast") or task.get("identity_contrast") or context.get("stateless_degraded")):
            return blocked("state_change_missing_identity", 2, "state_change 任务未声明执行身份")
        inv = task.get("invariant") or task.get("invariant_spec")
        if not isinstance(inv, dict) or not inv.get("kind"):
            return blocked("state_change_missing_invariant", 4, "state_change 任务未声明 invariant")
        return _check_auth_and_kind(None)
    if (method == "POST" and atk_str == "xss" and os.environ.get("FX_BROWSER_PROBE", "1") != "0") or (unsafe and atk_str == "idor") or (unsafe and task.get("pin_session") and atk_str == "auth_bypass"):
        return _check_auth_and_kind(None)
    if unsafe:
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        if any(ep is not task and "task_id" not in ep and str(ep.get("method") or "GET").upper() == method for ep in same_path) or (str(rc.get("method") or "").upper() == method and bool(rc.get("body_params"))):
            return _check_auth_and_kind(None)
        if not any(str(ep.get("method") or "GET").upper() == "GET" for ep in same_path):
            return blocked("baseline_unavailable_for_write_method", 1, "No existing GET for this write endpoint; checks 1 and 4 skipped")
        method = "GET"

    def fetch_url(target_url, tried, *, cache_tag=None, extra_audit=None, omit_audit_body=False):
        key = (cache_tag, target_url, tried, identity) if cache_tag else (target_url, tried, identity)
        if key not in cache:
            result = {"ok": False, "status": None, "body": "", "headers": {}, "identity_used": identity, "request": {"url": target_url, "method": tried}}
            try:
                resp = _request(tried, target_url, timeout=10, allow_redirects=False)
                result.update(ok=True, status=resp.status_code, body=resp.text, headers={str(k).lower(): v for k, v in resp.headers.items()}, identity_used=getattr(resp, "identity_used", identity))
            except Exception as exc:
                result["error"] = auth.redact(str(exc))
            body_text = str(result.get("body") or "")
            non_empty = bool(body_text.strip())
            result["non_empty_body"] = non_empty
            audit_extra, audit_rec = dict(extra_audit or {}), result
            if omit_audit_body:
                audit_extra.setdefault("non_empty_body", non_empty)
                audit_extra.setdefault("body_length", len(body_text))
                audit_rec = dict(result, body="")
                result["body"] = ""
            if (line_no := checks._audit(audit_rec, audit_path, return_line=True, extra=audit_extra or None)) is not None:
                result.update(audit_line=line_no, audit_ref=f"log:{audit_path}#L{line_no}")
            result["response_truncated"] = False if omit_audit_body else len(body_text) > checks.AUDIT_HEAD_LIMIT
            cache[key] = result
        return cache[key]

    omit_pf_body = atk_str.strip().lower() in ("sensitive_file", "credential_in_asset", "token_storage")
    pf_tag = "omit_body" if omit_pf_body else None
    baseline, tried, bare_control_info = fetch_url(url, method, cache_tag=pf_tag, omit_audit_body=omit_pf_body), [method], None
    if baseline["status"] in (404, 405):
        notes = " ".join(str(ep.get("note") or "") for ep in [task] + same_path)
        for hinted in re.findall(r"\b(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\b", notes.upper()):
            if hinted not in tried and hinted in ("GET", "HEAD", "OPTIONS"):
                method = hinted
                tried.append(method)
                baseline = fetch_url(url, method, cache_tag=pf_tag, omit_audit_body=omit_pf_body)
                if baseline["status"] not in (404, 405):
                    break
        if baseline["status"] in (404, 405):
            sp, q404_ok = urlsplit(url), False
            if not unsafe and method == "GET" and baseline["status"] == 404 and bool(sp.query) and atk_str in ("path_traversal", "lfi"):
                bare_url = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", "", ""))
                bare_ctrl = fetch_url(bare_url, "GET", cache_tag=("bare_ctrl", url), omit_audit_body=True, extra_audit={"phase": "bare_path_control", "for_url": url, "parent_audit_ref": baseline.get("audit_ref")})
                bare_control_info = {"url": bare_url, "status": bare_ctrl.get("status"), "non_empty_body": bool(bare_ctrl.get("non_empty_body")), "audit_line": bare_ctrl.get("audit_line"), "audit_ref": bare_ctrl.get("audit_ref")}
                bst = bare_ctrl.get("status")
                q404_ok = isinstance(bst, int) and 200 <= bst < 300 and bool(bare_ctrl.get("non_empty_body"))
            if not q404_ok:
                return blocked("route_not_found" if baseline["status"] == 404 else "method_not_allowed", 1, "Methods tried: " + ", ".join(tried), bare_control=bare_control_info)
    if (ak_block := _check_auth_and_kind(baseline["status"], bare_control=bare_control_info)) is not None:
        return ak_block
    kind = ATTACK_TO_KIND.get(task.get("attack"))
    reason = checks.baseline_field_blocker(kind, baseline, evidence_assert._OWNER_RE, write_readback=unsafe)
    if kind == "idor" and reason == "no_ownership_field":
        pf_sp = urlsplit(url)
        pf_path = pf_sp.path or "/"
        pf_q_keys = {k.lower() for k, _ in urllib.parse.parse_qsl(pf_sp.query, keep_blank_values=True)}
        pf_id_q = bool(pf_q_keys & {"id", "uid", "user", "user_id", "userid", "account", "account_id", "order", "order_id", "item", "item_id", "doc", "doc_id", "record", "record_id"})
        if baseline.get("status") == 403 or evidence_assert._query_tenant_selector({"url": url}) is not None or pf_id_q or (contracts.id_positions(pf_path) and not contracts.STATIC_EXT_RE.search(pf_path)):
            reason = None
    return blocked(reason, 4, "Baseline lacks the input required by " + str(kind), bare_control=bare_control_info) if reason else None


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
_IDENTITY_SUMMARY_CLAIMS = ("role", "team", "tenant", "org", "group", "department", "account")


def _auth_identity_summary(auth_ctx):
    if not isinstance(auth_ctx, dict) or auth_ctx.get("anonymous") or auth_ctx.get("forbid_anonymous") is not True:
        return ""
    iid = str(auth_ctx.get("identity_id") or "").strip()
    if not iid or iid == "anonymous":
        return ""
    pool = auth_ctx.get("identities") or ((_AUTH_CONTEXT or {}).get("identities") if isinstance(_AUTH_CONTEXT, dict) else None)
    rec = next((it for it in (pool or ()) if isinstance(it, dict) and str(it.get("identity_id") or "").strip() == iid), None)
    claims = rec.get("claims") if isinstance(rec, dict) else None
    parts = []
    if isinstance(claims, dict):
        for key in _IDENTITY_SUMMARY_CLAIMS:
            val = claims.get(key)
            if isinstance(val, (str, int, bool)) and str(val).strip() and len(str(val).strip()) <= 40:
                parts.append(f"{key}={auth.redact(str(val).strip())}")
    safe_iid = auth.redact(iid)
    if parts:
        return f"当前会话身份为 {safe_iid}（{', '.join(parts)}），属于该身份自身归属的数据为合法访问，仅跨出自身归属或越权访问他人/更高权限资源才构成漏洞。"
    return f"当前会话身份为 {safe_iid}。"


def _render_request_contract_block(task):
    method = str(task.get("method") or "GET").upper()
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    lines = [
        "",
        "【任务请求合同（严格按声明方法执行，禁止跨方法改写）】",
        f"  · 实际请求方法必须等于 {method}（不得将 GET 改发为 POST/PUT/PATCH/DELETE）。",
    ]
    if str(rc.get("method") or method).upper() == method:
        q_params = contracts.sanitize_param_names(rc.get("query_params") or ())
        p_params = contracts.sanitize_param_names(rc.get("path_params") or ())
        b_params = contracts.sanitize_param_names(rc.get("body_params") or ()) if method in ("POST", "PUT", "PATCH", "DELETE") else []
        ct = str(rc.get("content_type") or "").strip().lower()
        if q_params:
            lines.append("  · 已观测查询参数：" + ", ".join(q_params))
        if p_params:
            lines.append("  · 路径参数：" + ", ".join(p_params))
        if b_params:
            lines.append("  · 已观测请求体字段：" + ", ".join(b_params))
        if ct and method in ("POST", "PUT", "PATCH", "DELETE"):
            lines.append("  · 请求 Content-Type：" + ct)
    inv = task.get("invariant") or task.get("invariant_spec")
    if isinstance(inv, dict) and inv.get("kind"):
        inv_path = str(inv.get("path") or "").replace("\r", "").replace("\n", "")[:48]
        lines.append(f"  · 校验不变量：{inv['kind']}" + (f"（path={inv_path}）" if inv_path else ""))
    return "\n".join(lines) + "\n"


def _public_reset_account_hint(endpoint) -> str:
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
        for raw_v in (ident.get("username"), ident.get("identity_id"), claims.get("username"), claims.get("email")):
            if isinstance(raw_v, str):
                s = raw_v.strip()
                if s and s.lower() != "anonymous" and len(s) <= 48 and " " not in s and not s.startswith("eyJ"):
                    safe_s = str(auth.redact(s) or "").strip()
                    if safe_s and "<REDACTED" not in safe_s.upper() and safe_s not in accts:
                        accts.append(safe_s)
    if not accts:
        return ""
    return "\n  · 同源已知公开测试账户标识（仅供重置令牌签发响应核验，严禁调用确认改密接口修改口令）：" + ", ".join(accts[:4])


_BRIEF_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_BRIEF_SENSITIVE_HEADER_RE = re.compile(r"(secret|token|key|pass|auth|cred|sig|cookie|session)", re.I)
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
    return os.environ.get("FX_L2_CONTEXT_BRIEF", "1").strip() != "0"


def _brief_redact(text: str) -> str:
    if not isinstance(text, str) or not text:
        return ""
    return str(_parsers._redact(str(auth.redact(text) or "")) or "").strip()


def _brief_strip_html_visible(raw_html: str, *, max_chars: int = 240) -> str:
    return contracts.extract_html_visible_summary(raw_html, max_chars=max_chars, redact_fn=_brief_redact)


def _brief_extract_comments(raw_html: str, *, max_chars: int = 160) -> str:
    if not isinstance(raw_html, str) or "<!--" not in raw_html:
        return ""
    found: list[str] = []
    for m in _BRIEF_HTML_COMMENT_RE.finditer(raw_html):
        c = re.sub(r"\s+", " ", m.group(1) or "").strip()
        if len(c) >= 3 and not c.startswith("[if ") and (safe_c := _brief_redact(c)) and safe_c not in found:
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
        paths = [os.path.join(logs_dir, fn) for fn in os.listdir(logs_dir) if fn.startswith("l0") and fn.endswith(".jsonl")]
    except OSError:
        return []
    paths.sort(key=lambda p: (os.path.getmtime(p) if os.path.isfile(p) else 0.0, p), reverse=True)
    return paths[:2]


_L0_BRIEF_INDEX_LOCK = threading.Lock()
_L0_BRIEF_INDEX_CACHE: dict[str, tuple[tuple, dict]] = {}


def _get_l0_brief_index(rundir: str) -> dict:
    l0_ep_file, hdr_file = os.path.join(rundir, state.FILES["l0"]), os.path.join(rundir, "l0_headers.json")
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
        if (hit := _L0_BRIEF_INDEX_CACHE.get(rundir)) is not None and hit[0] == sig:
            return hit[1]

    try:
        raw_eps = state.read(rundir, "l0")
    except Exception:                                             # noqa: BLE001
        raw_eps = None
    eps_by_key: dict[tuple[str, str], list[dict]] = {}
    for ep in (raw_eps if isinstance(raw_eps, list) else ()):
        if isinstance(ep, dict) and (u := str(ep.get("url") or "").strip()):
            eps_by_key.setdefault((contracts.url_origin(u) or "", contracts.url_path(u).rstrip("/") or "/"), []).append(ep)

    obs_by_key: dict[tuple[str, str], dict] = {}
    for log_p in log_paths:
        try:
            records = state.read_jsonl_with_lineno(log_p)
        except Exception:                                         # noqa: BLE001
            continue
        for _ln, rec in records:
            if not isinstance(rec, dict) or rec.get("event") != "tool_call" or rec.get("tool") != "http_request" or not (rec_url := str(rec.get("url") or "").strip()):
                continue
            bucket = obs_by_key.setdefault((contracts.url_origin(rec_url) or "", contracts.url_path(rec_url).rstrip("/") or "/"), {"page_text": "", "page_comments": "", "custom_hdrs": [], "cookie_names": []})
            rh_raw = rec.get("result_head")
            rh = rh_raw if isinstance(rh_raw, dict) else {}
            if isinstance(rh_raw, str) and rh_raw.strip().startswith("{"):
                try:
                    parsed_rh = json.loads(rh_raw)
                    rh = parsed_rh if isinstance(parsed_rh, dict) else {}
                except ValueError:
                    rh = {}
            ct = str(rh.get("content_type") or "").split(";")[0].strip().lower()
            ev_body = rec["evidence_body"] if isinstance(rec.get("evidence_body"), str) and rec["evidence_body"] else (rh["body_head"] if isinstance(rh.get("body_head"), str) else "")
            if not bucket["page_text"] and ev_body and ("html" in ct or ev_body.lstrip().startswith("<")):
                bucket["page_text"] = _brief_strip_html_visible(ev_body, max_chars=240)
            if not bucket["page_comments"] and ev_body:
                bucket["page_comments"] = _brief_extract_comments(ev_body, max_chars=160)
            for hk, hv in ((rec.get("resp_headers") if isinstance(rec.get("resp_headers"), dict) else {}).items()):
                if not isinstance(hk, str):
                    continue
                hkl = hk.strip().lower()
                if hkl == "set-cookie" and isinstance(hv, str) and "=" in (fp := hv.split(";", 1)[0]) and (cname := fp.split("=", 1)[0].strip()):
                    if cname not in bucket["cookie_names"] and len(bucket["cookie_names"]) < 6:
                        bucket["cookie_names"].append(cname)
                elif hkl and hkl not in _BRIEF_BOILERPLATE_HEADERS and len(bucket["custom_hdrs"]) < 4:
                    item_h = f"{hk.strip()}=<redacted>" if _BRIEF_SENSITIVE_HEADER_RE.search(hkl) else (f"{hk.strip()}={safe_hv}" if (safe_hv := _brief_redact(str(hv or "").strip())[:40]) else hk.strip())
                    if item_h not in bucket["custom_hdrs"]:
                        bucket["custom_hdrs"].append(item_h)

    hdr_base_origin, hdr_cookies = "", []
    try:
        if os.path.isfile(hdr_file):
            with open(hdr_file, encoding="utf-8") as fh:
                hdr_obj = json.load(fh)
            if isinstance(hdr_obj, dict):
                hdr_base_origin = contracts.url_origin(str(hdr_obj.get("base") or "")) or ""
                for ptr in (hdr_obj.get("set_cookie_pointers") or ()):
                    if isinstance(ptr, dict):
                        ptr_names = [*(ptr["cookie_names"] if isinstance(ptr.get("cookie_names"), list) else ()), *(ptr[sk] for sk in ("cookie_name", "name") if ptr.get(sk))]
                        for raw_cn in ptr_names:
                            if (cn := str(raw_cn or "").strip()) and cn not in hdr_cookies and len(hdr_cookies) < 6:
                                hdr_cookies.append(cn)
    except (OSError, ValueError, TypeError):
        pass

    idx_obj = {"eps_by_key": eps_by_key, "obs_by_key": obs_by_key, "hdr_base_origin": hdr_base_origin, "hdr_cookies": hdr_cookies}
    with _L0_BRIEF_INDEX_LOCK:
        if len(_L0_BRIEF_INDEX_CACHE) >= 8:
            _L0_BRIEF_INDEX_CACHE.clear()
        _L0_BRIEF_INDEX_CACHE[rundir] = (sig, idx_obj)
    return idx_obj


def _render_blackbox_context_brief(rundir, task, *, max_chars: int = 900, wm_entry: dict | None = None) -> str:
    if not l2_context_brief_enabled() or not isinstance(rundir, str) or not rundir or not isinstance(task, dict) or not (endpoint := str(task.get("endpoint") or "").strip()):
        return ""
    task_origin, task_path = contracts.url_origin(endpoint), (contracts.url_path(endpoint).rstrip("/") or "/")
    try:
        cap = max(160, int(max_chars))
    except (TypeError, ValueError):
        cap = 900

    idx, orig_key = _get_l0_brief_index(rundir), (task_origin or "")
    matched_eps = list(idx["eps_by_key"].get((orig_key, task_path), ()))
    if not task_origin:
        for (ok, pk), rows in idx["eps_by_key"].items():
            if ok and pk == task_path:
                matched_eps.extend(rows)
    form_pages = {contracts.url_path(fp).rstrip("/") or "/" for ep in matched_eps if isinstance((fp := ep.get("form_page")), str) and fp and contracts.url_origin(fp) == task_origin}

    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    form_defaults, file_fields, accepts_xml, form_ct = {}, [], bool(rc.get("accepts_xml") is True), str(rc.get("content_type") or "").strip().lower()
    for src_d in ([rc] + matched_eps):
        if not form_ct and isinstance(src_d.get("request_content_type"), str):
            form_ct = src_d["request_content_type"].split(";")[0].strip().lower()
        accepts_xml = accepts_xml or (src_d.get("accepts_xml") is True)
        if isinstance(src_d.get("form_defaults"), dict):
            for k, v in src_d["form_defaults"].items():
                if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip() and k.strip() not in form_defaults:
                    form_defaults[k.strip()] = str(auth.redact(v.strip()) or "")[:32]
        if isinstance(src_d.get("file_fields"), list):
            for ff in src_d["file_fields"]:
                if isinstance(ff, str) and ff.strip() and ff.strip() not in file_fields:
                    file_fields.append(ff.strip())

    sections, form_parts = [], []
    if form_defaults:
        form_parts.append("表单默认值: " + ", ".join(f"{k}={v}" for k, v in list(form_defaults.items())[:6]))
    if file_fields:
        form_parts.append(f"文件字段({form_ct or 'multipart/form-data'}): {', '.join(file_fields[:4])}（上传请用 http_request 的 files 参数或脚本 client.post(..., files=...)，勿手拼 boundary）")
    if accepts_xml:
        form_parts.append("文件属性: accept=xml")
    if form_parts:
        sections.append("  · " + "；".join(form_parts))

    page_text, page_comments, custom_hdrs, cookie_names = "", "", [], []
    for tp in [task_path, *(p for p in sorted(form_pages) if p != task_path)]:
        buckets = [idx["obs_by_key"].get((orig_key, tp)), *([v for (ok, pk), v in idx["obs_by_key"].items() if ok and pk == tp] if not task_origin else ())]
        for b in buckets:
            if isinstance(b, dict):
                page_text, page_comments = (page_text or b["page_text"]), (page_comments or b["page_comments"])
                custom_hdrs.extend(ch for ch in b["custom_hdrs"] if ch not in custom_hdrs and len(custom_hdrs) < 4)
                cookie_names.extend(cn for cn in b["cookie_names"] if cn not in cookie_names and len(cookie_names) < 6)
    if not idx["hdr_base_origin"] or not task_origin or idx["hdr_base_origin"] == task_origin:
        for cn in idx["hdr_cookies"]:
            if cn not in cookie_names and len(cookie_names) < 6:
                cookie_names.append(cn)

    if page_text:
        sections.append(f"  · 首屏可见文本：{page_text}")
    if page_comments:
        sections.append(f"  · 页面注释：{page_comments}")
    hdr_bits = [*([f"自定义响应头={', '.join(custom_hdrs[:4])}"] if custom_hdrs else []), *([f"Cookie键={', '.join(cookie_names[:6])}"] if cookie_names else [])]
    if hdr_bits:
        sections.append("  · 响应头/会话线索：" + "；".join(hdr_bits))

    if wm_entry is None:
        try:
            wm_entry = state.get_task_working_memory(rundir, state.root_task_id_of(task))
        except Exception:                                         # noqa: BLE001
            wm_entry = None
    if isinstance(wm_entry, dict):
        diag_bits = []
        if fchars := [str(c) for c in (wm_entry.get("filtered_chars") or ()) if isinstance(c, str) and c]:
            diag_bits.append("受滤字符=" + "".join(fchars[:12]))
        if excl := [str(e.get("hypothesis") or "").strip() for e in (wm_entry.get("excluded_hypotheses") or ()) if isinstance(e, dict) and str(e.get("hypothesis") or "").strip()]:
            diag_bits.append("已排除=" + ", ".join(excl[:4]))
        if sigs := [f"{s.get('kind')}:{str(s.get('detail') or '')[:32]}" for s in (wm_entry.get("strong_signals") or ()) if isinstance(s, dict) and s.get("kind")]:
            diag_bits.append("历史信号=" + "; ".join(sigs[:3]))
        if kpaths := [_brief_redact(str(p).strip())[:48] for p in (wm_entry.get("known_paths") or ()) if isinstance(p, str) and p.strip()]:
            diag_bits.append("已观测关联路径=" + ", ".join(list(dict.fromkeys(kpaths))[:4]))
        if kparams := contracts.sanitize_param_names(wm_entry.get("known_params") or (), max_items=6):
            diag_bits.append("已知参数=" + ", ".join(kparams))
        if isinstance((cvec := wm_entry.get("confirmed_vector")), dict) and cvec:
            cv_parts = [
                *([f"param={cvec['param'].strip()}"] if isinstance(cvec.get("param"), str) and cvec["param"].strip() else []),
                *([f"sep={repr(cvec['separator'])}"] if isinstance(cvec.get("separator"), str) and cvec["separator"] else []),
                *([f"space={cvec['space_bypass']}"] if isinstance(cvec.get("space_bypass"), str) and cvec["space_bypass"] and cvec["space_bypass"] != " " else []),
                *([sqli_ch] if (sqli_ch := deep_verify.format_sqli_close_hint(cvec.get("close_prefix"), cvec.get("close_suffix"))) else []),
            ]
            if cv_parts:
                diag_bits.append("已证实通道(" + ", ".join(cv_parts) + ")")
        if diag_bits:
            sections.append("  · 前置诊断：" + "；".join(diag_bits) + "（勿重复已排除项）")

    if task_origin and state.site_blackboard_enabled():
        try:
            if bb_brief := state.render_blackboard_brief(state.get_origin_blackboard(rundir, task_origin), attack=str(task.get("attack") or ""), task_method=str(task.get("method") or "GET"), task_path=task_path, max_chars=360):
                sections.append("  · 同源黑板：" + bb_brief)
        except Exception:                                         # noqa: BLE001
            pass

    if not sections:
        return ""
    body = "\n【黑盒现场简报（L0 已采集事实，请直接复用避免重复抓首页）】\n" + "\n".join(sections) + "\n"
    return (body[: cap - 2].rstrip() + "…\n") if len(body) > cap else body


def _make_goal(task, known_findings=None, available_values=None, *, rundir=None, profile=None, allow_verify_script=False):
    attack, endpoint, method = (task.get("attack") or "unknown"), task.get("endpoint"), str(task.get("method") or "GET").upper()
    eff_prof, wm_entry, bb_entry = _parsers.get_runtime_profile(profile), None, None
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
        card_text = tactical_skills.render_tactical_card(task, bb_entry, working_memory=wm_entry, profile=eff_prof, allow_verify_script=bool(allow_verify_script))
    except Exception:                                             # noqa: BLE001
        card_text = ""
    ladder = ("\n\n【战术状态卡（按现场画像与判据推进）】\n" + card_text + "\n") if card_text else ""
    known = ("\n【本次作业已经确认的发现（可能和这个端点有关，用得上就用）】\n" + "\n".join("  · " + str(k)[:160] for k in known_findings[-KNOWN_MAX:]) + "\n") if known_findings else ""
    hint = str(task.get("escalation_hint") or "")
    esc = ("\n【这是升阶深挖轮次 —— 上一轮被拦或出现强异常信号，不要重复试过的请求】\n" + hint + "\n★ 不要重发上一轮已经发过的请求；直接从上一条没试过的角度开始。\n") if hint and ((task.get("escalation_round") or 0) >= 1 or task.get("focus_escalation")) else ""
    if isinstance(wm_entry, dict):
        try:
            if wm_block := state.render_working_memory_block(wm_entry):
                esc += "\n" + wm_block + "\n"
        except Exception:                                         # noqa: BLE001
            pass
    need = task.get("need_params") or []
    param_hint = f"\n【这个端点要求参数名】{' / '.join(str(x) for x in need[:6])}\n（上一轮不带这个参数时，端点明确回了缺参数的提示）\n" if need else ""
    avail = ""
    if available_values:
        resolved = _outputs.resolve_all(available_values, rundir=rundir)
        ep_path = urllib.parse.urlsplit(str(endpoint or "")).path.rstrip("/")
        avail = _outputs.render_for_consumer(dict(sorted(resolved.items(), key=lambda kv: (0 if ep_path and ep_path in kv[0] else 1, kv[0]))), max_items=24)
    auth_ctx = getattr(_TASK_LOCAL, "auth", None) or {}
    auth_note = ("\n  · 当前任务已自动挂载已认证会话，直接发 http_request 即可（不要传 anonymous: true，也不要自行登录）。" + (f"\n  · {id_sum}" if (id_sum := _auth_identity_summary(auth_ctx)) else "")) if (auth_ctx.get("forbid_anonymous") is True and not auth_ctx.get("anonymous")) else ""
    if str(attack).strip().lower() == "weak_reset_token":
        auth_note += _public_reset_account_hint(endpoint)
    context_brief = ""
    if rundir and l2_context_brief_enabled():
        try:
            context_brief = _render_blackbox_context_brief(rundir, task, wm_entry=wm_entry)
        except Exception:                                         # noqa: BLE001
            context_brief = ""
    return GOAL_TMPL.format(
        endpoint=endpoint, method=method, label=ATTACK_LABELS.get(attack, attack), attack=attack,
        auth_note=auth_note, ladder=ladder, known=known, escalation=esc,
        avail=_render_request_contract_block(task) + context_brief + l2_guards.ControlChecklistTracker(task, auth_ctx).render_controls_block() + param_hint + avail,
    )


_FAIL_REASON_BUCKETS = (
    (re.compile(r"关系解释|不构成越权|由角色|由团队"), "access_explained"),
    (re.compile(re.escape(evidence_assert._XSS_BASELINE_REASON)), "baseline_unchanged"),
    (re.compile(r"Content-Type.*不足以证明反射型\s*XSS|响应上下文中的原样回显不足以证明|未突破\s*HTML\s*转义/引号上下文", re.I), "other"),
    (re.compile(r"未.{0,4}反射|未.{0,4}回显|没有原样回显|not reflected", re.I), "not_reflected"),
    (re.compile(r"没有.{0,8}(特征|内容特征|列表特征)|读不到|无法读取"), "observation_missing"),
)


def _bucket_by_reason(reason):
    text = str(reason or "")
    if not text:
        return None
    return next((bucket for pattern, bucket in _FAIL_REASON_BUCKETS if pattern.search(text)), None)


_endpoint_check = contracts.endpoint_check


def _is_target_for_task(task, endpoint_check, *, method=None, check_task_method=True):
    return contracts.is_target_for_task(task, endpoint_check, method=method, check_task_method=check_task_method)


def _endpoint_is_target(request_url, task_endpoint):
    return _endpoint_check(request_url, task_endpoint)["reason_code"] == "match"


def _waf_evidence(status, body, headers=None):
    result = {"block_observed": False, "rule": None, "source": "none"}
    try:
        st = int(status)
    except Exception:                                             # noqa: BLE001
        return result
    try:
        b = json.dumps(body, ensure_ascii=False) if isinstance(body, dict) else str(body or "")
        sig = _rate_breaker.classify_defense_signal(st, headers=headers, body=b)
        if sig.get("blocked"):
            result.update(block_observed=True, rule=sig.get("rule"), source=str(sig.get("source") or "body"))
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
            result.update(block_observed=True, rule=str(rule) if rule is not None else None, source="body")
        elif m:
            result.update(block_observed=True, rule=m.group(1), source="body")
        else:
            low = b.lower()
            if not re.search(r"\bnot\s+blocked\b", low) and re.search(r"\b(?:waf|blocked|edge)\b", low):
                result.update(block_observed=True, source="body")
    except Exception:                                             # noqa: BLE001
        pass
    return result


def _waf_decision(status, body, headers=None):
    try:
        st = int(status)
    except Exception:                                             # noqa: BLE001
        return "unknown"
    evidence = _waf_evidence(st, body, headers=headers)
    if evidence["block_observed"]:
        return f"waf_blocked:{evidence['rule'] or 'unknown_rule'}"
    return "forbidden" if st == 403 else "not_blocked"


def _harness_attempt(
    task, method, url, request_body, status, body, assert_passed, assert_reason,
    outputs=None, source="", identity_used=None, request_headers=None,
):
    ep = str(task.get("endpoint") or "")
    ec = _endpoint_check(url, ep)
    is_target = _is_target_for_task(task, ec, method=method)
    wd = _waf_decision(status, body or "")
    st = "not_evaluated" if not is_target else ("passed" if assert_passed else "failed")
    pf = "none" if st == "passed" else ("target_mismatch" if not is_target else ("waf_blocked" if wd.startswith("waf_blocked") else ("forbidden" if wd == "forbidden" else "other")))

    key = (str(method or "GET").upper(), tools.normalize_url(url or ""), status, hash(str(body or "")))
    explicit_id = identity_used.strip() if isinstance(identity_used, str) and identity_used.strip() else None
    reqs = getattr(_TASK_LOCAL, "auth_requests", {})
    if explicit_id is not None:
        pair = next((c for c in (reqs.get(key), reqs.get(key[:3])) if c is not None and c[0] == explicit_id), None)
        if pair is None:
            pair = next((v for k, v in reversed(list(reqs.items())) if len(k) >= 2 and k[:2] == key[:2] and v[0] == explicit_id), None)
        if pair is None:
            pres = (getattr(_TASK_LOCAL, "last_auth_presented", None) or _auth_presented()) if (tools.identity_snapshot()[1] == explicit_id and explicit_id != "anonymous") else _auth_presented()
            pair = (explicit_id, pres)
    else:
        pair = reqs.get(key) or reqs.get(key[:3]) or next((v for k, v in reversed(list(reqs.items())) if len(k) >= 2 and k[:2] == key[:2]), None)
        if pair is None:
            pair = (tools.identity_snapshot()[1], getattr(_TASK_LOCAL, "last_auth_presented", None) or _auth_presented())

    identity, presented = pair[0], dict(pair[1])
    if identity == "anonymous" and not any(presented.values()):
        presented = _auth_presented()
    signal = _auth_signal(body) if status == 401 else "unknown"
    attribution, contradiction = _auth_attribution(task, identity, presented, status, signal)
    if attribution:
        pf = attribution
    h_hdrs = _sanitize_attempt_headers(request_headers)
    src_str = str(source) if isinstance(source, str) and source.startswith("harness:") else f"harness:{source or task.get('attack')}"
    return {
        "auth_presented": presented, "auth_signal": signal, **({"auth_presented_contradiction": True} if contradiction else {}),
        "task_id": task["task_id"], "attempt_no": 1, "identity_used": identity,
        "request": {"method": method, "url": url, "body": request_body, **({"headers": h_hdrs} if h_hdrs else {})},
        "response_short": str(body or "")[:200], "response_length": len(str(body or "")), "status": status,
        "assert_passed": bool(assert_passed) if is_target else False, "assert_supported": True, "assert_reason": assert_reason,
        "endpoint_is_target": is_target, "waf_decision": wd, "endpoint_check": ec, "waf_evidence": _waf_evidence(status, body or ""),
        "assert_state": st, "primary_failure": pf, "counts_as_target_check": is_target,
        "evidence_ref": src_str, "log_path": "", "outputs": outputs or {}, "source": src_str,
    }


def _strict_rec_args_dict(rec) -> dict | None:
    raw = rec.get("args") if isinstance(rec, dict) else None
    if raw in (None, ""):
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else None
        except (TypeError, ValueError, RecursionError):
            return None
    return None


def _extract_body_from_args(args: dict, *, truncate: int | None = None):
    primary_k, primary_v = next(((k, args[k]) for k in ("data", "json", "body") if args.get(k) not in (None, "")), (None, None))
    files_v = args.get("files")
    has_files = files_v not in (None, "", {})
    if primary_k is None and not has_files:
        return True, None
    v = {primary_k: primary_v, "files": files_v} if (primary_k is not None and has_files) else (primary_v if primary_k is not None else files_v)
    if isinstance(v, str):
        return True, (v[:truncate] if truncate is not None else v)
    try:
        s = json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return True, (s[:truncate] if truncate is not None else s)
    except Exception:                                             # noqa: BLE001
        return (True, str(v)[:truncate]) if truncate is not None else (False, None)


def _request_body_full(rec):
    if not isinstance(rec, dict) or rec.get("args_truncated") is True:
        return False, None
    args = _strict_rec_args_dict(rec)
    return (False, None) if args is None else _extract_body_from_args(args, truncate=None)


def _request_body(rec):
    try:
        args = _checklist._parse_args(rec.get("args"))
    except Exception:                                             # noqa: BLE001
        return None
    return _extract_body_from_args(args, truncate=2000)[1] if isinstance(args, dict) else None


_SENSITIVE_ATTEMPT_REQ_HDRS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "x-access-token",
})


def _sanitize_attempt_headers(raw_hdrs) -> dict[str, str]:
    if not isinstance(raw_hdrs, dict) or not raw_hdrs:
        return {}
    return {
        k.strip(): ("<redacted>" if k.strip().lower() in _SENSITIVE_ATTEMPT_REQ_HDRS else str(v)[:256])
        for k, v in raw_hdrs.items()
        if isinstance(k, str) and k.strip() and v is not None
    }


def _request_headers(rec) -> dict[str, str]:
    if not isinstance(rec, dict):
        return {}
    try:
        args = _checklist._parse_args(rec.get("args"))
    except Exception:                                             # noqa: BLE001
        return {}
    return _sanitize_attempt_headers(args.get("headers")) if isinstance(args, dict) else {}


def _response_short(rec, limit=200):
    dec = _decode_rec_head(rec)
    status = dec.get("status")
    body = " ".join(str(dec.get("body_head") or "").split())
    if len(body) > limit:
        body = body[:limit] + "…"
    return f"{status if status is not None else '?'} · {body}"


def _discovered_paths(log_path, task_endpoint):
    out = []
    for _lineno, rec in state.read_jsonl_with_lineno(log_path):
        if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        dec = _decode_rec_head(rec)
        base = str(rec.get("url") or "")
        for blob in (str(dec.get("body_head") or ""), str(rec.get("evidence_body") or "")):
            if blob:
                for full in _l0._autoindex_links(blob, base):
                    if full not in out:
                        out.append(full)
    return out


_NEGATIVE_CLAIM_RE = re.compile(
    r"(不成立|未开启|不存在(目录|列表|该|此)?|并非|不是漏洞|未发现|不构成|未构成|无(目录列表)|"
    r"not\s+vulnerable|no\s+evidence|does\s+not\s+(hold|exist)|"
    r"不泄露|未泄露|未暴露|不暴露|无法(访问|读取|利用|触发|复现)|不可达|不可利用|"
    r"未成功|已排除|排除(了)?|无\s*(GET|POST|PUT|DELETE)\s*路由|无路由|"
    r"负面结论|not\s+(reachable|exploitable|vulnerable)|does\s+not\s+(leak|expose|work))",
    re.I,
)


def _is_negative_claim(finding):
    return bool(_NEGATIVE_CLAIM_RE.search(str(finding.get("title") or "")))


def _model_findings(log_path):
    for _lineno, rec in state.read_jsonl_with_lineno(log_path):
        if rec.get("event") == "final_answer":
            try:
                return _validate._extract_findings(str(rec.get("content") or ""))
            except Exception:                                    # noqa: BLE001
                return []
    return []


def _best_attempt_and_model_claim(hits, log_path, endpoint):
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


_COMPONENT_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.\-]{1,24})\s*/\s*(\d+\.\d+(?:\.\d+)?)")
_NOT_COMPONENT = re.compile(r"^(python|java|node|go|ruby|php|http|https)$", re.I)


def _components_in(text):
    if not text or not isinstance(text, str):
        return []
    out = []
    for m in _COMPONENT_RE.finditer(text):
        name, ver = m.group(1), m.group(2)
        item = f"{name}/{ver}"
        if not _NOT_COMPONENT.match(name) and item not in out:
            out.append(item)
    return out[:6]


def _title_with_components(title, task, attempts):
    if str(task.get("attack")) not in ("config_disclosure", "component"):
        return str(title)[:220]
    comps = []
    for a in (attempts or [])[:6]:
        for c in _components_in(str(a.get("response_short") or "")):
            if c not in comps:
                comps.append(c)
    missing = [c for c in comps if c.lower() not in str(title).lower()]
    return (f"{title} —— 组件版本：{'、'.join(missing)}" if missing else str(title))[:220]


def _jwt_claims_and_alg_from_auth(auth_value):
    m = re.match(r"^\s*bearer\s+(\S+)\s*$", str(auth_value or ""), flags=re.I)
    if not m:
        return None, ""
    parts = m.group(1).split(".")
    if len(parts) != 3:
        return None, ""
    hdr = evidence_assert._b64url_json(parts[0])
    payload = evidence_assert._b64url_json(parts[1])
    return (payload if isinstance(payload, dict) else None), (str(hdr.get("alg") or "") if isinstance(hdr, dict) else "")


def _auth_header_from_rec(rec):
    try:
        args = _checklist._parse_args((rec or {}).get("args"))
    except Exception:                                             # noqa: BLE001
        return ""
    headers = args.get("headers") if isinstance(args, dict) else None
    if not isinstance(headers, dict):
        return ""
    return next((str(v) for k, v in headers.items() if str(k).lower() == "authorization"), "")


def _used_derived(rec):
    auth_hdr = _auth_header_from_rec(rec)
    if not auth_hdr:
        return False
    claims, alg = _jwt_claims_and_alg_from_auth(auth_hdr)
    return claims is not None and (str(claims.get("role") or "").lower() == "admin" or alg.lower() == "none")


def _rec_alg_none(rec):
    auth_hdr = _auth_header_from_rec(rec)
    if not auth_hdr:
        return False
    claims, alg = _jwt_claims_and_alg_from_auth(auth_hdr)
    return claims is not None and alg.lower() == "none"


def _attempt_alg_none(a):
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
    if not identity_id or identity_id == "anonymous":
        return True
    identities = ((_AUTH_CONTEXT or {}).get("identities") or (getattr(_TASK_LOCAL, "auth", None) or {}).get("identities") or [])
    for ident in identities:
        if isinstance(ident, dict) and ident.get("identity_id") == identity_id:
            role = str((ident.get("claims") or {}).get("role") or "").strip().lower()
            return bool(role) and role not in ("admin", "superadmin", "root")
    return False


def _isolated_request(method, url, **kwargs):
    kwargs.pop("identity", None)
    kwargs.pop("anonymous", None)
    explicit = dict(kwargs.pop("headers", None) or {})
    kwargs.update(isolated=True, anonymous=True, headers_override=explicit)
    kwargs.setdefault("allow_redirects", False)
    return tools._request_for(method, url, **kwargs)


def _merge_need_params(attempts):
    out = []
    for a in attempts or []:
        for n in (a.get("need_params") or []):
            if n not in out:
                out.append(n)
    return out


def _merge_attempt_outputs(attempts):
    acc = {}
    for a in attempts or []:
        _outputs.merge(acc, a.get("outputs") or {})
    return acc


def _confidentiality_baseline_enabled():
    return os.environ.get("FX_CONFIDENTIALITY_BASELINE", "1") != "0"


def _actor_session_carrier(identity_used, identity_rec, req_url, req_headers, auth_presented=None):
    """组装执行层认证载体上下文（不落盘 Cookie/Token 原值）。"""
    low_hdrs = {str(k).lower(): str(v) for k, v in (req_headers or {}).items()} if isinstance(req_headers, dict) else {}
    origin_u = contracts.url_origin(req_url)
    raw_by_name, order, sess_obj, same_origin_session = {}, [], {}, False
    if isinstance(identity_used, str) and identity_used and identity_used != "anonymous":
        if isinstance(identity_rec, dict):
            id_origin = contracts.url_origin(identity_rec.get("origin") or ((_AUTH_CONTEXT or {}).get("origin") or ""))
            if not origin_u or not id_origin or id_origin == origin_u:
                same_origin_session = True
                sess_obj = identity_rec.get("session") if isinstance(identity_rec.get("session"), dict) else {}
                l2_primitives._absorb_cookie_items(raw_by_name, order, sess_obj.get("cookies"))
        task_auth = getattr(_TASK_LOCAL, "auth", None)
        if isinstance(task_auth, dict) and isinstance(task_auth.get("sessions"), dict):
            tsess = task_auth["sessions"].get(identity_used)
            if isinstance(tsess, dict):
                ts_origin = contracts.url_origin(tsess.get("origin") or "")
                if not origin_u or not ts_origin or ts_origin == origin_u:
                    same_origin_session = True
                    l2_primitives._absorb_cookie_items(raw_by_name, order, tsess.get("cookies"))
                    if not sess_obj:
                        sess_obj = tsess

    applicable_cookies = [raw_by_name[n] for n in order if l2_primitives._cookie_applies_to_url(raw_by_name[n], req_url)]
    hdr_cookie_names = []
    if low_hdrs.get("cookie"):
        for seg in low_hdrs["cookie"].split(";"):
            if "=" in seg and (cn := seg.split("=", 1)[0].strip()) and cn not in hdr_cookie_names:
                hdr_cookie_names.append(cn)

    hdr_has_auth, hdr_scheme = l2_primitives._classify_auth_scheme(low_hdrs.get("authorization"), low_hdrs.get("x-api-key"))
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
                    sh_low.get("authorization"), sh_low.get("x-api-key") or sh_low.get("x-auth-token"),
                )
                if not has_auth_flag and any(
                    hk not in auth._NON_SECRET_HEADER_KEYS and hk != "cookie" and isinstance(hv, str) and hv and hv != "<redacted>"
                    for hk, hv in sh_low.items()
                ):
                    has_auth_flag, scheme = True, "api-key"
        has_cookie_flag = bool(hdr_cookie_names or (same_origin_session and applicable_cookies))

    presented_norm = {"has_cookie": bool(has_cookie_flag), "has_authorization": bool(has_auth_flag), "scheme": scheme}
    session_cookie_names, session_flags = l2_primitives._pick_session_cookie_flags(applicable_cookies)
    req_cookies = {}
    if presented_norm["has_cookie"]:
        for cn in hdr_cookie_names:
            req_cookies[cn] = "<present>"
        for c in applicable_cookies:
            if cn := str(c.get("name") or "").strip():
                req_cookies[cn] = "<present>"
    return req_cookies, presented_norm, session_cookie_names, session_flags, bool(session_cookie_names)


def _s1_same_task_baseline_enabled():
    return os.environ.get("FX_S1_SAME_TASK_BASELINE", "1") != "0"


def _find_same_task_baseline(prior_records, req_method, req_url, identity_used, *, req_body=None, req_headers=None, auth_presented=None):
    if not prior_records or not req_url or not identity_used:
        return None
    import slot_asserts as _sa
    actor_u, method_u = str(identity_used or "").strip(), str(req_method or "GET").strip().upper()
    if not actor_u or _sa.comparable_request_key(req_url) is None:
        return None
    for item in prior_records:
        rec, ev_ref, b_presented = (item[1], (item[2] if len(item) >= 3 else None), (item[3] if len(item) >= 4 else None)) if (isinstance(item, tuple) and len(item) >= 2) else (item, None, None)
        if not isinstance(rec, dict) or rec.get("args_truncated") is True or rec.get("event") not in (None, "tool_call") or rec.get("tool") not in (None, "http_request"):
            continue
        if (b_status := contracts.extract_audit_status(rec)) not in (401, 403) or (parsed_args := _strict_rec_args_dict(rec)) is None:
            continue
        raw_hdrs = parsed_args.get("headers")
        if raw_hdrs is not None and not isinstance(raw_hdrs, dict):
            continue
        b_req_hdrs = {str(k).lower(): str(v) for k, v in (raw_hdrs or {}).items()}
        b_body_ok, b_req_body = _request_body_full(rec)
        if not b_body_ok or not (ref_str := str(ev_ref or rec.get("evidence_ref") or "").strip()):
            continue
        rh_d = _decode_rec_head(rec)
        if _waf_decision(b_status, str(rec.get("evidence_body") or rh_d.get("body_head") or "")).startswith("waf_blocked"):
            continue
        cand = {
            "actor": str(rec.get("identity_used") or "anonymous").strip(), "method": str(rec.get("method") or parsed_args.get("method") or "GET").strip().upper(),
            "url": str(rec.get("url") or parsed_args.get("url") or "").strip(), "status": b_status, "ref": ref_str,
            "request_headers": b_req_hdrs, "request_body": b_req_body, "auth_presented": b_presented if isinstance(b_presented, dict) else None,
            "waf_blocked": False, "headers": {str(k).lower(): str(v) for k, v in (rh_d.get("headers") or {}).items()} if isinstance(rh_d.get("headers"), dict) else {},
            "body": str(rec.get("evidence_body") or ""),
        }
        if _sa.s1_baseline_comparable(cand, principal=actor_u, req_method=method_u, req_url=req_url, req_hdrs=req_headers, req_body=req_body, req_auth_presented=auth_presented, require_bypass_header=False)[0]:
            return cand
    return None


def _build_http_assertion_context(task, rec, *, identity_used, identity_rec, auth_mode, request, status, body, baseline, extra, default_baseline_factory):
    resolved, rh_dec = auth.resolve_principal(identity_rec or {}), _decode_rec_head(rec)
    resp_headers = {str(k).lower(): str(v) for k, v in (rec.get("resp_headers") or {}).items() if v is not None} if isinstance(rec.get("resp_headers"), dict) else {}
    if isinstance(rh_dec.get("headers"), dict):
        for k, v in rh_dec["headers"].items():
            if v is not None:
                resp_headers.setdefault(str(k).lower(), str(v))
    for hk, rk in (("location", "location"), ("server", "server"), ("x-powered-by", "powered_by")):
        if rh_dec.get(rk) and hk not in resp_headers:
            resp_headers[hk] = str(rh_dec[rk])
    resp_ct = str(rec.get("content_type") or rh_dec.get("content_type") or resp_headers.get("content-type") or "")
    extra_copy = dict(extra) if isinstance(extra, dict) else {}
    diff_arg, snaps_arg = extra_copy.pop("differential", None), extra_copy.pop("snapshots", None)
    assertion_context = evidence_assert.build_assertion_context(
        task=task, actor=l2_primitives._actor_from_resolved(identity_used, resolved, auth_mode), request=request,
        response={"status": None if status == -1 else status, "headers": resp_headers, "set_cookies": [], "content_type": resp_ct, "body": body},
        baseline=baseline, differential=diff_arg, snapshots=snaps_arg, extra=extra_copy or None,
    )
    return l2_primitives._enrich_assertion_context(
        assertion_context, task, default_baseline_factory=default_baseline_factory,
        baseline_enabled=_confidentiality_baseline_enabled(), profile=getattr(_TASK_LOCAL, "profile", None), flag_regex=getattr(_TASK_LOCAL, "flag_regex", None),
    )


def _extract_rec_response_length(rec) -> int | None:
    if not isinstance(rec, dict):
        return None
    ln = _decode_rec_head(rec).get("length")
    if isinstance(ln, int) and not isinstance(ln, bool) and ln >= 0:
        return ln
    ev = rec.get("evidence_body")
    return len(ev) if isinstance(ev, str) and ev else None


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
            out.append((
                item[1],
                str(item[2]).strip() if len(item) >= 3 and item[2] else "",
                item[3] if len(item) >= 4 and isinstance(item[3], dict) else None,
            ))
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
            return dict(obj) if isinstance(obj, dict) else {}
        except (TypeError, ValueError, RecursionError):
            return {}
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
        for u in [*explicit_rb, *([inferred_rb] if inferred_rb else []), task_ep.split("?", 1)[0]]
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
        if contracts.url_origin(b_url) == ep_origin and (contracts.url_path(b_url).rstrip("/") or "/") == req_path and _sorted_url_query(b_url) == req_q_norm:
            b_st = contracts.extract_audit_status(b_rec)
            if isinstance(b_st, int) and 200 <= b_st < 300 and isinstance(b_rec.get("evidence_body"), str):
                return b_rec["evidence_body"], b_ref
    return None, ""


def _correlate_write_readback_record(task, rec, req_method, req_url, prior_records):
    if ATTACK_TO_KIND.get(task.get("attack")) != "xss":
        return None
    if str(task.get("method") or "GET").upper() not in contracts.WRITE_METHODS or req_method != "GET" or not prior_records:
        return None
    task_ep = str(task.get("endpoint") or "")
    ep_origin = contracts.url_origin(task_ep)
    if not ep_origin or contracts.url_origin(req_url) != ep_origin:
        return None
    norm_prior = _unpack_prior_records(prior_records)
    req_path = contracts.url_path(req_url).rstrip("/") or "/"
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
            before_body, before_ref = _find_prior_get_snapshot(norm_prior, idx - 1, ep_origin, req_path, req_url)
            if before_body is None:
                return None
            return {
                "write_readback": {
                    "before_body": before_body, "after_body": rec.get("evidence_body"),
                    "payload": hit_payload, "write_status": p_st, "readback_url": req_url,
                    "content_type": str(_decode_rec_head(rec).get("content_type") or ""),
                },
                "paired_write_ref": p_ref,
                "paired_before_ref": before_ref,
            }
    return None


def _correlate_csrf_readback_record(task, rec, req_method, req_url, prior_records):
    if ATTACK_TO_KIND.get(task.get("attack")) != "csrf":
        return None
    if str(task.get("method") or "POST").upper() not in contracts.WRITE_METHODS or req_method != "GET" or not prior_records:
        return None
    task_ep = str(task.get("endpoint") or "")
    ep_origin = contracts.url_origin(task_ep)
    cur_st, after_body = contracts.extract_audit_status(rec), rec.get("evidence_body")
    if not ep_origin or contracts.url_origin(req_url) != ep_origin or not (isinstance(cur_st, int) and 200 <= cur_st < 300 and isinstance(after_body, str)):
        return None
    norm_prior = _unpack_prior_records(prior_records)
    if len(norm_prior) < 2:
        return None
    req_path = contracts.url_path(req_url).rstrip("/") or "/"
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
            before_body, before_ref = _find_prior_get_snapshot(norm_prior, idx - 1, ep_origin, req_path, req_url)
            if before_body is None:
                return None
            return {
                "write_rec": p_rec,
                "write_presented": p_pres,
                "snapshots": {"before_raw": before_body, "after_raw": after_body},
                "paired_write_ref": _clean_audit_ref(p_ref),
                "paired_before_ref": _clean_audit_ref(before_ref),
            }
    return None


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
    if not raw_u or not contracts.url_origin(raw_u):
        return None
    try:
        sp = urllib.parse.urlsplit(raw_u)
    except ValueError:
        return None
    base_u = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", "", ""))
    kv = {f"q:{qk}": qv for qk, qv in urllib.parse.parse_qsl(sp.query, keep_blank_values=True) if qk}

    b_ok, b_full = _request_body_full(rec)
    b_raw = b_full if b_ok else _request_body(rec)
    if isinstance(b_raw, dict):
        kv.update({f"b:{bk}": ("" if bv is None else str(bv)) for bk, bv in b_raw.items() if not isinstance(bv, (dict, list))})
    elif isinstance(b_raw, str) and b_raw.strip():
        s = b_raw.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                b_obj = json.loads(s)
                if isinstance(b_obj, dict):
                    kv.update({f"b:{bk}": ("" if bv is None else str(bv)) for bk, bv in b_obj.items() if not isinstance(bv, (dict, list))})
            except ValueError:
                pass
        elif "=" in s and not s.startswith("--"):
            kv.update({f"b:{fk}": fv for fk, fv in urllib.parse.parse_qsl(s, keep_blank_values=True) if fk})
    if not kv:
        return None

    rh_d = _decode_rec_head(rec)
    resp_hdrs = {str(k).lower(): str(v) for k, v in (rh_d.get("headers") or {}).items()} if isinstance(rh_d.get("headers"), dict) else {}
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
        "method": m_u, "base_url": base_u, "url": raw_u, "kv": kv, "status": st,
        "body": str(rec.get("evidence_body") or ""), "content_type": resp_ct,
        "headers": resp_hdrs, "issued_session_cookie": issued_sess, "ref": _clean_audit_ref(step_ref),
    }


def _classify_sqli_param_val(val: str, *, allow_and_tautology: bool = False) -> str | None:
    s = str(val or "")
    ctl_re = evidence_assert._SQLI_BOOL_CONTRADICTION_RE if allow_and_tautology else evidence_assert._SQLI_FALSE_PRED_RE
    inj_re = evidence_assert._SQLI_BOOL_TAUTOLOGY_RE if allow_and_tautology else evidence_assert._SQLI_TRUE_PRED_RE
    if ctl_re.search(s):
        return "ctl"
    if inj_re.search(s):
        return "inj"
    return "base" if (not _SQLI_CLEAN_DISQUALIFY_RE.search(s) and "'" not in s and '"' not in s) else None


def _correlate_sqli_differential_record(task, rec, req_method, req_url, prior_records):
    if ATTACK_TO_KIND.get(task.get("attack")) != "sqli" or not prior_records:
        return None
    if not _is_target_for_task(task, _endpoint_check(req_url, task.get("endpoint")), method=req_method):
        return None
    cur_ent = _extract_sqli_step_entry(rec, str(rec.get("evidence_ref") or "").strip())
    if cur_ent is None:
        return None
    prior_ents = [
        pe for p_rec, p_ref, _ in _unpack_prior_records(prior_records)
        if (pe := _extract_sqli_step_entry(p_rec, p_ref)) is not None
        and pe["method"] == cur_ent["method"] and pe["base_url"] == cur_ent["base_url"]
    ]
    if len(prior_ents) < 2:
        return None

    for p_key, cur_val in cur_ent["kv"].items():
        cur_role = _classify_sqli_param_val(cur_val, allow_and_tautology=True)
        if cur_role not in ("inj", "ctl"):
            continue
        cur_siblings = {k: v for k, v in cur_ent["kv"].items() if k != p_key}
        if cur_siblings and any(not str(v).strip() for v in cur_siblings.values()):
            continue
        inj_list = [dict(cur_ent, value=cur_val)] if cur_role == "inj" else []
        ctl_list = [dict(cur_ent, value=cur_val)] if cur_role == "ctl" else []
        base_e = None
        for pe in reversed(prior_ents):
            if set(pe["kv"].keys()) != set(cur_ent["kv"].keys()) or {k: v for k, v in pe["kv"].items() if k != p_key} != cur_siblings:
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
            inj_e, ctl_e = inj_list[0], ctl_list[0]
            strict_or = bool(
                evidence_assert._SQLI_TRUE_PRED_RE.search(str(inj_e.get("value") or ""))
                and evidence_assert._SQLI_FALSE_PRED_RE.search(str(ctl_e.get("value") or ""))
            )
            has_dual = len(inj_list) >= 2 and len(ctl_list) >= 2
            if not strict_or and not has_dual:
                continue
            diff_out = {
                "param": p_key.split(":", 1)[1] if ":" in p_key else p_key,
                "same_sibling_fields": True, "boolean_pair_verified": strict_or,
                "baseline": base_e, "injected": inj_e, "control": ctl_e,
                **({"injected2": inj_list[1], "control2": ctl_list[1]} if has_dual else {}),
            }
            return {
                "differential": diff_out, "eval_body": inj_e["body"], "eval_status": inj_e["status"],
                "paired_write_ref": (inj_e["ref"] if cur_role == "ctl" else ctl_e["ref"]),
                "paired_before_ref": base_e["ref"],
            }
    return None


_MULTIPART_FILE_RE = re.compile(
    r'Content-Disposition:\s*form-data;\s*name="([^"]{1,64})";\s*filename="([^"]{1,128})"(?:\r?\n[^\r\n]*)*?\r?\n\r?\n([\s\S]{1,4096}?)\r?\n--',
    re.I,
)


def _extract_upload_file_entries(p_rec, p_args) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    files_obj = p_args.get("files") if isinstance(p_args, dict) else None
    if isinstance(files_obj, dict):
        for raw_k, spec in files_obj.items():
            fld = str(raw_k or "").strip()
            if not fld:
                continue
            fname, fcontent = f"{fld}.txt", ""
            if isinstance(spec, dict):
                if spec.get("filename") is not None:
                    fname = str(spec.get("filename") or "").strip()
                if isinstance(spec.get("content"), str):
                    fcontent = spec["content"].strip()
            elif isinstance(spec, (list, tuple)) and len(spec) in (2, 3):
                fname = str(spec[0] or "").strip()
                fcontent = spec[1].strip() if isinstance(spec[1], str) else ""
            elif isinstance(spec, str):
                fcontent = spec.strip()
            if fname and fcontent:
                entries.append((fld, fname, fcontent))
    if not entries:
        b_ok, b_full = _request_body_full(p_rec)
        m = _MULTIPART_FILE_RE.search(str(b_full if b_ok else (_request_body(p_rec) or "")))
        if m and m.group(2).strip() and m.group(3).strip():
            entries.append((m.group(1).strip(), m.group(2).strip(), m.group(3).strip()))
    return entries


def _correlate_upload_readback_record(task, rec, req_method, req_url, prior_records):
    if ATTACK_TO_KIND.get(task.get("attack")) != "upload":
        return None
    if str(task.get("method") or "POST").upper() not in contracts.WRITE_METHODS or req_method != "GET" or not prior_records:
        return None
    task_ep = str(task.get("endpoint") or "")
    ep_origin = contracts.url_origin(task_ep)
    cur_st, after_body = contracts.extract_audit_status(rec), rec.get("evidence_body")
    if not ep_origin or contracts.url_origin(req_url) != ep_origin or not (isinstance(cur_st, int) and 200 <= cur_st < 300 and isinstance(after_body, str) and after_body):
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
            if fname and req_path.lower().endswith("/" + fname.lower()):
                token = next((ln.strip() for ln in fcontent.splitlines() if len(ln.strip()) >= 6), "")
                if token and token in after_body:
                    cur_dec = _decode_rec_head(rec)
                    cur_hdrs = {str(k).lower(): str(v) for k, v in (cur_dec.get("headers") or {}).items()} if isinstance(cur_dec.get("headers"), dict) else {}
                    return {
                        "upload_probe": {
                            "write_status": p_st, "write_accepted": True, "readback_status": cur_st,
                            "marker": token, "filename": fname, "file_field": fld_name, "readback_url": req_url,
                            "readback_content_type": str(rec.get("content_type") or cur_dec.get("content_type") or cur_hdrs.get("content-type") or ""),
                            "readback_content_disposition": str(cur_hdrs.get("content-disposition") or ""),
                        },
                        "paired_write_ref": _clean_audit_ref(p_ref),
                    }
    return None


def _collect_prior_reset_observations(req_url: str, prior_records) -> list[dict]:
    if not prior_records or not req_url:
        return []
    req_origin, req_path = contracts.url_origin(req_url), contracts.url_path(req_url)
    if not req_origin or not req_path:
        return []
    out: list[dict] = []
    for p_rec, p_ref, _ in _unpack_prior_records(prior_records):
        if p_rec.get("args_truncated") is True:
            continue
        p_st = contracts.extract_audit_status(p_rec)
        if not (isinstance(p_st, int) and 200 <= p_st < 300):
            continue
        p_args = _parse_rec_args_dict(p_rec)
        p_url = str(p_rec.get("url") or p_args.get("url") or "").strip()
        if not p_url or contracts.url_origin(p_url) != req_origin or contracts.url_path(p_url) != req_path:
            continue
        tok_field, tok_val = evidence_assert._extract_reset_token_from_body(str(p_rec.get("evidence_body") or ""), p_url)
        if tok_val:
            pb_ok, pb_full = _request_body_full(p_rec)
            acct = evidence_assert._extract_requested_reset_account(p_rec.get("args"), {"request": {"body": pb_full if pb_ok else _request_body(p_rec)}})
            out.append({"account": acct, "token": tok_val, "field": tok_field, "ref": p_ref})
    return out


def _xss_get_baseline_enabled():
    return os.environ.get("FX_XSS_GET_BASELINE", "1").strip() != "0"


def _find_clean_xss_get_baseline(prior_records, req_url):
    if not prior_records or not isinstance(req_url, str) or not req_url:
        return None
    req_origin, req_path = contracts.url_origin(req_url), contracts.url_path(req_url)
    if not req_origin:
        return None
    try:
        unq_path = urllib.parse.unquote(req_path)
    except Exception:                                            # noqa: BLE001
        unq_path = req_path
    if any(ch in unq_path for ch in ("<", ">", '"', "'")) or evidence_assert._extract_xss_fragments(unq_path):
        return None
    matched = None
    for rec, step_ref, _ in _unpack_prior_records(prior_records):
        if rec.get("event") not in (None, "tool_call") or rec.get("tool") not in (None, "http_request") or rec.get("args_truncated") is True:
            continue
        if (parsed_args := _strict_rec_args_dict(rec)) is None or str(rec.get("method") or parsed_args.get("method") or "GET").strip().upper() != "GET":
            continue
        rec_status = contracts.extract_audit_status(rec)
        rec_url_raw = rec.get("url") if rec.get("url") is not None else parsed_args.get("url")
        if not (isinstance(rec_status, int) and 200 <= rec_status < 300 and isinstance(rec_url_raw, str) and (rec_url := rec_url_raw.strip())):
            continue
        if contracts.url_origin(rec_url) != req_origin or contracts.url_path(rec_url) != req_path:
            continue
        try:
            q_pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(rec_url).query, keep_blank_values=True)
        except ValueError:
            continue
        if any(evidence_assert._extract_xss_fragments(f"{qk}={qv}") for qk, qv in q_pairs):
            continue
        param_vals = [
            *evidence_assert._args_payloads(dict(parsed_args, url=rec_url)),
            *((bv if isinstance(bv, str) else json.dumps(bv, ensure_ascii=False)) for bk in ("data", "body") if (bv := parsed_args.get(bk)) not in (None, "")),
            *(v for qk, qv in q_pairs for v in (qk, qv)),
        ]
        if any(isinstance(pv, str) and (any(ch in pv for ch in ("<", ">", '"', "'")) or evidence_assert._extract_xss_fragments(pv)) for pv in param_vals):
            continue
        hdr_map = parsed_args.get("headers") if isinstance(parsed_args.get("headers"), dict) else {}
        if any("<" in str(hv or "") or ">" in str(hv or "") or evidence_assert._extract_xss_fragments(str(hv or "")) for hv in hdr_map.values()):
            continue
        if isinstance((ev_body := rec.get("evidence_body")), str):
            matched = {"url": rec_url, "method": "GET", "status": rec_status, "body": ev_body, "ref": _clean_audit_ref(step_ref or rec.get("evidence_ref"))}
    return matched


def _evaluate_http_assertion(task, rec, prior_records=None, auth_presented=None):
    """Evaluate HTTP assertion once so should_report_fn and attempt.assert_passed share one verdict."""
    kind, status = ATTACK_TO_KIND.get(task.get("attack"), "unknown"), contracts.extract_audit_status(rec)
    raw_ident = rec.get("identity_used")
    invalid_ident = raw_ident is not None and not isinstance(raw_ident, str)
    identity_used = raw_ident.strip() if isinstance(raw_ident, str) and raw_ident.strip() else "anonymous"
    assertion_args = _parse_rec_args_dict(rec)
    assertion_args["identity_used"] = identity_used

    req_url = str(rec.get("url") or assertion_args.get("url") or task.get("endpoint") or "")
    req_method = str(rec.get("method") or assertion_args.get("method") or task.get("method") or "GET").upper()
    req_body_ok, req_body_full = _request_body_full(rec)
    req_body = req_body_full if req_body_ok else _request_body(rec)
    origin_u, task_auth_local = contracts.url_origin(req_url), getattr(_TASK_LOCAL, "auth", None)
    identity_rec = auth.select_identity_record(identity_used, task_auth=task_auth_local, auth_context=_AUTH_CONTEXT, origin=origin_u)
    auth_mode = auth.auth_capability_summary(_AUTH_CONTEXT, origin_u)["mode"]
    req_headers = assertion_args.get("headers") if isinstance(assertion_args.get("headers"), dict) else {}
    req_cookies, presented_norm, sc_names, sc_flags, cookie_session = _actor_session_carrier(identity_used, identity_rec, req_url, req_headers, auth_presented=auth_presented)
    extra = {
        "session_cookie_names": sc_names, "session_cookie_flags": sc_flags, "cookie_session": cookie_session,
        **({"login_proof": rec["login_proof"]} if kind == "credential_in_asset" and rec.get("login_proof") else {}),
        **({"pre_redaction_protected": rec["pre_redaction_protected"]} if isinstance(rec.get("pre_redaction_protected"), dict) and rec["pre_redaction_protected"].get("has_protected") else {}),
    }

    if (wr_corr := _correlate_write_readback_record(task, rec, req_method, req_url, prior_records)) is not None:
        extra["write_readback"] = wr_corr["write_readback"]
    if (csrf_corr := _correlate_csrf_readback_record(task, rec, req_method, req_url, prior_records)) is not None:
        w_rec = csrf_corr["write_rec"]
        w_args, w_ir = _parse_rec_args_dict(w_rec), w_rec.get("identity_used")
        identity_used = w_ir.strip() if isinstance(w_ir, str) and w_ir.strip() else identity_used
        w_args["identity_used"] = identity_used
        req_url = str(w_rec.get("url") or w_args.get("url") or task.get("endpoint") or req_url)
        req_method = str(w_rec.get("method") or w_args.get("method") or task.get("method") or "POST").upper()
        wb_ok, wb_full = _request_body_full(w_rec)
        req_body = wb_full if wb_ok else _request_body(w_rec)
        req_headers = w_args.get("headers") if isinstance(w_args.get("headers"), dict) else {}
        identity_rec = auth.select_identity_record(identity_used, task_auth=task_auth_local, auth_context=_AUTH_CONTEXT, origin=contracts.url_origin(req_url))
        req_cookies, presented_norm, w_sc_names, w_sc_flags, w_cookie_sess = _actor_session_carrier(identity_used, identity_rec, req_url, req_headers, auth_presented=csrf_corr.get("write_presented"))
        assertion_args = w_args
        extra.update(session_cookie_names=w_sc_names, session_cookie_flags=w_sc_flags, cookie_session=w_cookie_sess, snapshots=csrf_corr["snapshots"])
    if (sqli_corr := _correlate_sqli_differential_record(task, rec, req_method, req_url, prior_records)) is not None:
        extra["differential"] = sqli_corr["differential"]
    if (up_corr := _correlate_upload_readback_record(task, rec, req_method, req_url, prior_records)) is not None:
        extra["upload_probe"] = up_corr["upload_probe"]
    if kind == "weak_reset_token" and prior_records and (reset_obs := _collect_prior_reset_observations(req_url, prior_records)):
        extra["reset_observations"] = reset_obs

    login_baseline = None
    if kind == "auth_bypass":
        known_ids = [
            v.strip() for src_ctx in (task_auth_local, _AUTH_CONTEXT)
            if isinstance(src_ctx, dict) and isinstance(src_ctx.get("identities"), (list, tuple))
            for id_obj in src_ctx["identities"] if isinstance(id_obj, dict)
            for k in ("identity_id", "username") if isinstance((v := id_obj.get(k)), str) and v.strip() and v.strip().lower() != "anonymous"
        ]
        if known_ids:
            extra["known_identities"] = list(dict.fromkeys(known_ids))
        if prior_records:
            login_baseline = evidence_assert.find_login_negative_baseline(prior_records, req_method, req_url, req_body=req_body, req_args=assertion_args)
    elif kind in ("func_authz", "unauth_access") and prior_records and _s1_same_task_baseline_enabled() and req_body_ok:
        login_baseline = _find_same_task_baseline(prior_records, req_method, req_url, identity_used, req_body=req_body_full, req_headers=req_headers, auth_presented=presented_norm)
    elif kind in ("xss", "verbose_error") and wr_corr is None and req_method == "GET" and prior_records and _xss_get_baseline_enabled():
        login_baseline = _find_clean_xss_get_baseline(prior_records, req_url)

    eval_rec = csrf_corr["write_rec"] if csrf_corr is not None else rec
    raw_body = eval_rec.get("evidence_body")
    response_body = "" if kind == "xss" and not isinstance(raw_body, str) else str(raw_body or "")
    eval_status = contracts.extract_audit_status(eval_rec) if csrf_corr is not None else status
    if sqli_corr is not None:
        response_body = str(sqli_corr.get("eval_body") or response_body)
        if isinstance(sqli_corr.get("eval_status"), int):
            eval_status = sqli_corr["eval_status"]

    assertion_context = _build_http_assertion_context(
        task, eval_rec, identity_used=identity_used, identity_rec=identity_rec, auth_mode=auth_mode,
        request={"method": req_method, "url": req_url, "headers": req_headers, "cookies": req_cookies, "auth_presented": presented_norm, "body": req_body},
        status=eval_status, body=response_body, baseline=login_baseline, extra=extra, default_baseline_factory=confidentiality.default_baseline,
    )
    if identity_rec is not None and "viewer" in assertion_context:
        assertion_context["viewer"]["claims_source"] = identity_rec.get("claims_source") or "l0_auth.json"

    def _early_reject(st_val, rsn, miss, *, exact_ep_match=False):
        ec = _endpoint_check(rec.get("url"), task.get("endpoint"))
        is_tgt = (ec["reason_code"] == "match") if exact_ep_match else _is_target_for_task(task, ec, method=req_method)
        return {"kind": kind, "status": st_val, "identity_used": identity_used, "assertion_context": assertion_context, "passed": False, "reason": rsn, "supported": False, "tier": None, "terminal": False, "missing": [miss], "proposition": None, "endpoint_check": ec, "endpoint_is_target": is_tgt, "assert_passed": False, **({} if exact_ep_match else {"baseline_ref": ""})}

    if invalid_ident:
        return _early_reject(None if status == -1 else status, "审计身份字段类型非法，无法采信", "audit_identity_invalid")
    if status == -1:
        return _early_reject(None, "审计状态码缺失、为空或截断，无法采信", "audit_status_invalid")
    if kind == "state_change" and ("before_body" not in assertion_args or "after_body" not in assertion_args):
        return _early_reject(status, "状态变更单步请求，等待写后回读与前后快照比对", "等待写后回读与前后快照比对", exact_ep_match=True)

    verdict = evidence_assert.assess_evidence(
        kind, response_body, json.dumps(assertion_args), eval_status, str(eval_rec.get("result_head") or ""),
        context=assertion_context, proposition={"principal": identity_used, "action": req_method, "resource": task.get("endpoint") if up_corr is not None else req_url},
    )
    endpoint_check = _endpoint_check(rec.get("url"), task.get("endpoint"))
    endpoint_is_target = _is_target_for_task(task, endpoint_check, method=req_method) or any(c is not None for c in (wr_corr, csrf_corr, sqli_corr, up_corr)) or (bool(verdict.get("ctf_flag_matched")) and endpoint_check.get("reason_code") != "out_of_scope")
    passed, supported = bool(verdict.get("passed")), bool(verdict.get("supported"))
    baseline_ref = str(login_baseline.get("ref") or login_baseline.get("evidence_ref") or "").strip() if isinstance(login_baseline, dict) else next((str(c.get("paired_before_ref") or "").strip() for c in (wr_corr, csrf_corr, sqli_corr) if c is not None and c.get("paired_before_ref")), "")
    paired_write_ref = next((str(c.get("paired_write_ref") or "").strip() for c in (wr_corr, csrf_corr, sqli_corr, up_corr) if c is not None and c.get("paired_write_ref")), "")
    xss_subtype = ("stored" if wr_corr is not None else ("dom" if "dom" in str(verdict.get("reason") or "").lower() else "reflected")) if kind == "xss" else None
    return {
        "kind": kind, "status": status, "identity_used": identity_used, "assertion_context": assertion_context,
        "verdict": verdict, "tier": verdict.get("tier"), "authz_lane": verdict.get("authz_lane"),
        "authz_capped_to_t2": bool(verdict.get("authz_capped_to_t2")), "ctf_flag_matched": bool(verdict.get("ctf_flag_matched")),
        "ctf_flag_value": verdict.get("ctf_flag_value"), "terminal": bool(verdict.get("terminal")),
        "missing": list(verdict.get("missing") or []), "proposition": dict(verdict.get("proposition") or {}),
        "passed": passed, "reason": str(verdict.get("reason") or ""), "supported": supported,
        "endpoint_check": endpoint_check, "endpoint_is_target": endpoint_is_target,
        "authz_observation_in_scope": contracts.is_authz_observation_in_scope(task, endpoint_check, method=req_method),
        "assert_passed": bool(passed and supported and endpoint_is_target),
        "baseline_ref": baseline_ref, "paired_write_ref": paired_write_ref, "xss_subtype": xss_subtype,
    }


def _assert_http_record(task, rec, prior_records=None, auth_presented=None):
    return _evaluate_http_assertion(task, rec, prior_records=prior_records, auth_presented=auth_presented)["assert_passed"]


_HEALTHY_REPORT_OUTCOMES = frozenset({"skipped", "written"})


def _build_report_health(summary, report_mode):
    if not isinstance(summary, dict):
        return None
    outcome, incomplete = summary.get("outcome"), bool(summary.get("incomplete") or summary.get("status") == "incomplete")
    val = summary.get("validation") if isinstance(summary.get("validation"), dict) else {}
    dropped, malformed = int(summary.get("dropped_incomplete") or 0), int(summary.get("malformed_entries") or 0)
    return {
        "report_mode": summary.get("report_mode") or report_mode, "healthy": ((outcome in _HEALTHY_REPORT_OUTCOMES) and not incomplete) if outcome is not None else (not incomplete),
        "degraded": bool(summary.get("degraded") or dropped > 0 or malformed > 0), "status": summary.get("status") or ("incomplete" if incomplete else "complete"),
        "outcome": outcome, "probe_status": summary.get("probe_status"), "fallback_outcome": summary.get("fallback_outcome"),
        "error": summary.get("error") or summary.get("abort_reason"), "dropped_incomplete": dropped, "malformed_entries": malformed,
        "model_calls": summary.get("model_calls"), "model_seconds": summary.get("model_seconds"),
        "validation": {"checked": int(val.get("checked") or 0), "accepted": int(val.get("accepted") or 0), "rejected": int(val.get("rejected") or 0)},
    }


def _report_health_from_log(log_path):
    if not log_path or not os.path.isfile(log_path):
        return None
    try:
        recs = [rec for _ln, rec in state.read_jsonl_with_lineno(log_path)]
    except (OSError, UnicodeError):
        return None
    je = next((r for r in reversed(recs) if r.get("event") == "job_end"), None)
    fa = next((r for r in reversed(recs) if r.get("event") == "final_answer"), None) or {}
    if not je or ((outcome := je.get("outcome") or fa.get("minimal_outcome")) is None and (status := je.get("status") or fa.get("status")) is None):
        return None
    status, mode = (je.get("status") or fa.get("status")), ("l2_minimal" if (outcome is not None or fa.get("minimal")) else "full")
    return _build_report_health({"report_mode": mode, "outcome": outcome, "status": status, "incomplete": bool(status == "incomplete" or fa.get("incomplete")), "degraded": bool(je.get("degraded") or fa.get("degraded")), "dropped_incomplete": je.get("dropped_incomplete"), "malformed_entries": je.get("malformed_entries") or fa.get("malformed_entries"), "probe_status": je.get("probe_status") or fa.get("probe_status"), "fallback_outcome": je.get("fallback_outcome"), "error": je.get("abort_reason") or fa.get("abort_reason"), "model_calls": None, "model_seconds": je.get("model_seconds"), "validation": fa.get("validation")}, mode)


def _resolve_rec_auth_presented(rec, captured, direct_idx, *, identity_hint="anonymous", fallback_hdrs=None):
    if identity_hint == "anonymous":
        return _auth_presented()
    if isinstance(rec, dict) and rec.get("via") == "run_verify_script":
        raw_ap = rec.get("auth_presented")
        if isinstance(raw_ap, dict):
            sch, raw_cc = raw_ap.get("scheme"), raw_ap.get("cookie_count")
            return {
                "has_authorization": bool(raw_ap.get("has_authorization")),
                "scheme": sch if sch in ("Bearer", "Basic", "api-key", "other") else None,
                "has_cookie": bool(raw_ap.get("has_cookie")),
                "cookie_count": max(0, int(raw_cc)) if isinstance(raw_cc, int) and not isinstance(raw_cc, bool) else 0,
            }
        return _auth_presented(fallback_hdrs, identity_hint)
    if isinstance(captured, list) and direct_idx is not None and 0 <= direct_idx < len(captured) and isinstance(captured[direct_idx], dict):
        return dict(captured[direct_idx])
    return _auth_presented(fallback_hdrs, identity_hint)


def _has_asserted_http(task, log_path):
    if not log_path or not os.path.isfile(log_path):
        return False, "log_missing"
    http_records, direct_http_idx, bad_lines, seen_http = 0, 0, 0, []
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
                        rec, profile=str(getattr(_TASK_LOCAL, "profile", None) or ""),
                        flag_regex=getattr(_TASK_LOCAL, "flag_regex", None),
                    )[0]:
                        return True, "matched"
                    continue
                if rec.get("tool") != "http_request":
                    continue
                http_records += 1
                cur_direct_idx = None if rec.get("via") == "run_verify_script" else direct_http_idx
                if cur_direct_idx is not None:
                    direct_http_idx += 1
                ap_rec = _resolve_rec_auth_presented(
                    rec, getattr(_TASK_LOCAL, "auth_attempts", None), cur_direct_idx,
                    identity_hint=str(rec.get("identity_used") or "anonymous"),
                )
                if _assert_http_record(task, rec, prior_records=seen_http, auth_presented=ap_rec):
                    return True, "matched"
                inferred_rd = os.path.dirname(os.path.dirname(os.path.abspath(log_path)))
                seen_http.append((lineno, rec, state.normalize_evidence_ref(inferred_rd, log_path, lineno), ap_rec))
    except (OSError, UnicodeError):
        return False, "log_unreadable"
    if bad_lines > 0:
        return False, "log_unreadable"
    return (False, "no_http_records") if http_records == 0 else (False, "not_matched")


def _model_finding_target_matches(raw_target, task_endpoint):
    s, ep = str(raw_target or "").strip(), str(task_endpoint or "").strip()
    if not s or not ep:
        return True
    s = re.sub(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+", "", s, flags=re.I).strip()
    s = s.split()[0] if s else ""
    if s.startswith("/"):
        p_ep = urllib.parse.urlsplit(ep)
        cand = urllib.parse.urlunsplit((p_ep.scheme, p_ep.netloc, "", "", "")) + s if p_ep.netloc else s
        return _endpoint_is_target(cand, ep)
    return _endpoint_is_target(s, ep) if re.match(r"^https?://", s, re.I) else True


def _read_anon_baseline_audited(rundir, url):
    resp = _isolated_request("GET", url, timeout=10)
    ev_ref, _ln, _ap = _audit_harness_event(rundir, method="GET", url=url, status=resp.status_code, body=resp.text, identity="anonymous", source="anon_baseline")
    return {"status": resp.status_code, "body": resp.text, "evidence_ref": ev_ref}


def _make_guard_readback_fn(rundir, task):
    rb_url = l2_primitives._infer_readback_url(task, task.get("endpoint") or "")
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
    attempt = l2_primitives.gate_skip_attempt(_harness_attempt, task, code, why, source="state_change_gate_skipped", identity_used=identity)
    attempt.update(counts_as_target_check=False, endpoint_is_target=False)
    return l2_primitives._project_assert_fields(attempt)


_extract_verify_script_ctf_flag = ctf_extract.extract_verify_script_ctf_flag
_log_contains_ctf_flag = ctf_extract.log_contains_ctf_flag


def _sync_working_memory_after_task(rundir, task, task_status, attempts, finding, log_path, *, profile: str = "blackbox", rounds_consumed: int = 0):
    if not rundir or not isinstance(task, dict):
        return
    rid = state.root_task_id_of(task)
    if not rid:
        return
    wm_existing = state.get_task_working_memory(rundir, rid)
    if not task.get("focus_escalation") and wm_existing is None:
        return

    need_params, filtered_clues = [], []
    for a in attempts or ():
        if not isinstance(a, dict):
            continue
        if isinstance(a.get("need_params"), (list, tuple)):
            for np in a["need_params"]:
                if isinstance(np, str) and np.strip() and np.strip() not in need_params:
                    need_params.append(np.strip())
        st, pf = a.get("status"), str(a.get("primary_failure") or "")
        if st in (403, 406, 429) or pf == "waf_blocked":
            tag = f"http_{st}" if st else "waf_blocked"
            if tag not in filtered_clues:
                filtered_clues.append(tag)

    prof_low = str(profile or "").lower()
    ctf_hit = prof_low == "ctf" and isinstance(finding, dict) and bool(finding.get("ctf_flag_matched"))
    ctf_continue = (
        prof_low == "ctf" and deep_verify.ctf_continue_on_safe_t3()
        and isinstance(finding, dict) and not finding.get("ctf_flag_matched")
        and str(task.get("attack") or "").strip().lower() in deep_verify.SUPPORTED_ATTACKS
    )
    if ctf_hit:
        next_status = "stopped_ctf_flag"
    elif isinstance(finding, dict) and finding.get("tier") == evidence_assert.TIER_T3 and task_status == "proven" and not ctf_continue:
        next_status = "stopped_t3"
    else:
        next_status = "active"

    patch = {
        "endpoint": str(task.get("endpoint") or ""), "method": str(task.get("method") or "GET").upper(),
        "attack": str(task.get("attack") or "").lower(), "profile": _parsers.normalize_profile(profile),
        "status": next_status, "rounds_delta": max(0, int(rounds_consumed or 0)),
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
                rundir, os.path.join(rundir, "logs", "wm_errors.jsonl"),
                {"ts": state.now(), "event": "wm_sync_error", "root_task_id": rid, "task_id": str(task.get("task_id") or ""), "error": f"{type(exc).__name__}: {auth.redact(str(exc))[:160]}"},
                set_evidence_ref=False,
            )
        except Exception:                                         # noqa: BLE001
            pass


def _with_task_attack_context(fn):
    @functools.wraps(fn)
    def _wrapped(*args, **kwargs):
        task_arg = (
            args[1] if len(args) > 1 and isinstance(args[1], dict)
            else (kwargs["task"] if isinstance(kwargs.get("task"), dict) else (args[0] if args and isinstance(args[0], dict) else None))
        )
        prev = tools.set_task_attack((task_arg or {}).get("attack") if isinstance(task_arg, dict) else "")
        try:
            return fn(*args, **kwargs)
        finally:
            tools.set_task_attack(prev or "")
    return _wrapped


def _with_task_runtime_profile(fn):
    @functools.wraps(fn)
    def _wrapped(rundir, task, rounds, known_findings=None, available_values=None):
        meta = state.read(rundir, "meta") or {}
        meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
        eff_prof = _parsers.normalize_profile(getattr(_TASK_LOCAL, "profile", None) or meta_cfg.get("profile") or "blackbox")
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
    if not isinstance(task, dict) or not budget.l2_adaptive_task_rounds_enabled():
        return False
    pr = task.get("priority")
    if not (isinstance(pr, int) and not isinstance(pr, bool) and pr == 1):
        return False
    atk = str(task.get("attack") or "").strip().lower()
    if atk not in _SPECIALIST_BASE_ROUND_ATTACKS:
        return False
    ep, meth = str(task.get("endpoint") or "").strip(), str(task.get("method") or "GET").strip().upper()
    tpath = contracts.url_path(ep) if ep else ""
    if tpath and contracts.STATIC_EXT_RE.search(tpath):
        return False
    if atk == "auth_bypass":
        return True
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    file_fields_low = {str(ff).strip().lower() for ff in (rc.get("file_fields") or ()) if isinstance(ff, str) and str(ff).strip()}
    has_file_up = bool(task.get("has_file_input") or rc.get("has_file_input") or file_fields_low)
    scalar_body_params = [bp for bp in (rc.get("body_params") or ()) if isinstance(bp, str) and bp.strip().lower() not in file_fields_low]
    xml_declared = bool(rc.get("accepts_xml") is True or "xml" in str(rc.get("content_type") or "").lower())
    if atk == "xxe" and has_file_up and not xml_declared:
        return bool(meth == "POST" and str(task.get("source") or "") == "llm_plan" and _has_same_origin_xml_skeleton(rundir, ep))
    if task.get("focus_params") or task.get("need_params") or rc.get("query_params") or scalar_body_params or xml_declared:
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
            cf_map = bb.get("carrier_fingerprints") if isinstance(bb.get("carrier_fingerprints"), dict) else {}
            if cf_map.get(f"{meth}|{tpath.rstrip('/') or '/'}"):
                return True
        except Exception:                                         # noqa: BLE001
            pass
    return False


@_with_task_runtime_profile
@_with_task_attack_context
def _run_identity_task(rundir, task, rounds, known_findings=None, available_values=None):
    """执行单个任务的 run_job，返回 (task_status, attempts, finding_or_None, error_or_None, log_path)。"""
    meta = state.read(rundir, "meta") or {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    scope, scope_ports = meta.get("scope") or [], meta_cfg.get("scope_ports") or None
    log_path = state.run_log_path(rundir, f"l2-{task['task_id']}")

    code, why = l2_primitives.state_change_write_gate_error(task, allow_probe=getattr(_TASK_LOCAL, "allow_state_probe", None))
    valid_sb = None
    if not code:
        valid_sb, mismatch = _bound_snapshot(task)
        if mismatch:
            code, why = mismatch
    if code:
        actor = getattr(_TASK_LOCAL, "auth", None)
        identity = actor.get("identity_id") if isinstance(actor, dict) else None
        return "exhausted", [_state_gate_skip(task, code, why, str(identity or "anonymous"))], None, code, log_path

    atk_l = str(task.get("attack") or "").strip().lower()
    is_a_tier = atk_l in authz_queue.A_TIER_ATTACKS
    is_focus = bool(os.environ.get("FX_FOCUS_ESCALATION", "1").strip() != "0" and task.get("focus_escalation") is True and not is_a_tier)
    a_round_cap = None
    if evidence_assert.authz_force_human_enabled() and is_a_tier:
        try:
            a_cap = max(1, int(os.environ.get("FX_AUTHZ_EARLY_HANDOFF_ROUNDS", "2")))
        except ValueError:
            a_cap = 2
        if a_cap < rounds:
            a_round_cap = a_cap

    bp = getattr(_TASK_LOCAL, "budget_policy", None)
    eff_rounds = budget.recommended_l2_task_rounds(rounds, is_focus=is_focus, focus_rounds=task.get("focus_rounds") if is_focus else None, budget_policy=bp, high_value_carrier=(not is_focus) and _is_high_value_specialist_task(rundir, task))
    if (focus_override := getattr(_TASK_LOCAL, "focus_round_budget_override", None)) is not None:
        eff_rounds = max(1, min(eff_rounds, int(focus_override)))

    _TASK_LOCAL.auth_attempts = []
    report_mode = os.environ.get("FX_L2_REPORT_MODE", L2_REPORT_MODE)
    should_report = (lambda lp, _t=task: _has_asserted_http(_t, lp)) if report_mode == "l2_minimal" else None

    import codeexec as _codeexec
    allow_vs = bool(is_focus and _codeexec.verify_script_enabled(explicit_allow=(task.get("allow_verify_script") is True)))
    tool_allowlist = list(L2_FOCUS_TOOL_ALLOWLIST) if allow_vs else _l2_tool_allowlist()
    eff_profile = str(getattr(_TASK_LOCAL, "profile", None) or meta_cfg.get("profile") or "blackbox").strip().lower()
    eff_profile = eff_profile if eff_profile in ("blackbox", "ctf") else "blackbox"
    eff_flag_re = meta_cfg.get("flag_regex") if getattr(_TASK_LOCAL, "flag_regex", None) is None else getattr(_TASK_LOCAL, "flag_regex", None)

    control_tracker, anon_cache, stop_seen_http = l2_guards.ControlChecklistTracker(task, _TASK_LOCAL.auth), {}, []

    def _cached_anon_baseline(u):
        key = str(u or "")
        if key not in anon_cache:
            try:
                anon_cache[key] = _read_anon_baseline_audited(rundir, key)
            except Exception:                                     # noqa: BLE001
                anon_cache[key] = None
        return anon_cache[key]

    def _stop_already_asserted(rec):
        ap_rec = ap if isinstance((ap := getattr(_TASK_LOCAL, "last_auth_presented", None)), dict) else None
        ok_a = _assert_http_record(task, rec, prior_records=stop_seen_http, auth_presented=ap_rec)
        step_no = len(stop_seen_http) + 1
        stop_seen_http.append((step_no, rec, str(rec.get("evidence_ref") or f"log:logs/live-{task.get('task_id') or 'task'}#L{step_no}"), ap_rec))
        return ok_a

    stop_tracker = l2_guards.RepetitionStopTracker(task, rundir=rundir, readback_fn=_make_guard_readback_fn(rundir, task), anon_baseline_fn=_cached_anon_baseline, already_asserted_fn=_stop_already_asserted, state_before=valid_sb)
    _completion_gate = lambda lp, rno, max_r: control_tracker.check_completion(lp, rno, max_r, already_passed=(_has_asserted_http(task, lp)[1] == "matched"), stop_triggered=(stop_tracker.stop_info is not None), has_external_readback=stop_tracker.has_readback_evidence, has_external_pre_snapshot=l2_guards._is_valid_readback_snapshot(valid_sb))

    ie, rounds_seen, _brake_fn = getattr(_TASK_LOCAL, "interrupt_event", None), [0], None
    if (bp is not None and bp.enabled) or ie is not None or a_round_cap is not None or is_focus:
        def _brake_fn():
            rounds_seen[0] += 1
            if (a_round_cap is not None and rounds_seen[0] > a_round_cap) or (ie is not None and ie.is_set()):
                return True
            if is_focus and rounds_seen[0] >= 2:
                if eff_profile == "ctf" and _log_contains_ctf_flag(log_path, profile="ctf", flag_regex=eff_flag_re):
                    return True
                if _has_asserted_http(task, log_path)[1] == "matched" and not (eff_profile == "ctf" and deep_verify.ctf_continue_on_safe_t3() and atk_l in deep_verify.SUPPORTED_ATTACKS):
                    return True
            return bool(bp is not None and bp.enabled and (bp.should_brake_in_flight() or (is_focus and rounds_seen[0] > budget.recommended_l2_task_rounds(rounds, is_focus=True, focus_rounds=eff_rounds, budget_policy=bp))))

    prev_method, prev_wg_task = getattr(_TASK_LOCAL, "task_method", None), getattr(_TASK_LOCAL, "write_gate_task", None)
    _TASK_LOCAL.task_method, _TASK_LOCAL.write_gate_task = str(task.get("method") or "").upper(), task
    try:
        def _invoke_job():
            with pathscan.l2_pathscan_budget_scope(True):
                return agent.run_job(
                    target=task["endpoint"], goal=_make_goal(task, known_findings, available_values, rundir=rundir, profile=eff_profile, allow_verify_script=bool(allow_vs)),
                    scope_hosts=scope, system_prompt_path=_resolve_l2_sys_prompt(), log_path=log_path, scope_wildcard=False,
                    expected_endpoint=task.get("endpoint"), auth_context=_TASK_LOCAL.auth, tool_allowlist=tool_allowlist,
                    report_mode=report_mode, should_report_fn=should_report, keep_system_static=_l2_static_sys(),
                    completion_gate_fn=_completion_gate, post_tool_hook=stop_tracker.on_tool_result, round_brake_fn=_brake_fn,
                    max_rounds=eff_rounds, **({"scope_ports": scope_ports} if scope_ports else {}),
                )

        if allow_vs:
            raw_sp = getattr(_TASK_LOCAL, "allow_state_probe", None)
            if raw_sp is None and "allow_state_probe" in meta_cfg:
                raw_sp = bool(meta_cfg.get("allow_state_probe"))
            dv_ok, dv_rsn = deep_verify.write_probe_allowed(task, deep_verify.resolve_verify_mode(eff_profile), allow_probe=raw_sp)
            with tools.verify_script_context(
                authorized=True, oob_endpoint=getattr(_TASK_LOCAL, "oob_endpoint", None),
                target_origin=contracts.url_origin(str(meta.get("target") or task.get("endpoint") or "")),
                rundir=rundir, profile=eff_profile, flag_regex=eff_flag_re, audit_log_path=log_path,
                task_method=str(task.get("method") or "GET").upper(),
                write_gate_error=None if dv_ok else str(dv_rsn or "state_change_probe_disabled"),
                allow_state_probe=l2_primitives.resolve_state_probe_allowed(raw_sp),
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
        _TASK_LOCAL.task_method, _TASK_LOCAL.write_gate_task = prev_method, prev_wg_task

    if control_tracker.control_ids:
        control_tracker.evaluate_controls(log_path, has_external_readback=stop_tracker.has_readback_evidence, has_external_pre_snapshot=l2_guards._is_valid_readback_snapshot(valid_sb))
    _maybe_rewarm_l2_prefix(log_path, tool_allowlist, rundir=rundir)
    report_health = _build_report_health(summary, report_mode)
    rh_extra = {"report_health": dict(report_health)} if report_health is not None else {}

    kind, attempts, seen_http, direct_http_idx = ATTACK_TO_KIND.get(task.get("attack"), "unknown"), [], [], 0
    for lineno, rec in state.read_jsonl_with_lineno(log_path):
        if rec.get("event") != "tool_call":
            continue
        if rec.get("tool") == "run_verify_script":
            vs_flag, vs_refs = _extract_verify_script_ctf_flag(rec, profile=eff_profile, flag_regex=eff_flag_re)
            if vs_flag:
                vs_ev_ref = state.normalize_evidence_ref(rundir, log_path, lineno)
                all_vs_refs = [r for r in dict.fromkeys([vs_ev_ref, *vs_refs]) if r]
                vs_id, t_meth = str(rec.get("identity_used") or "anonymous"), str(task.get("method") or "GET").upper()
                vs_reason = "run_verify_script 输出命中 CTF 旗帜正则（自证 C 档自动确认）"
                attempts.append({
                    "task_id": task["task_id"], "attempt_no": len(attempts) + 1, "identity_used": vs_id,
                    "auth_presented": _auth_presented(None, vs_id), "auth_signal": "unknown",
                    "request": {"method": t_meth, "url": task.get("endpoint"), "body": None},
                    "response_short": f"200 · {str(rec.get('evidence_body') or vs_flag)[:200]}", "status": 200,
                    "assert_passed": True, "assert_supported": True, "assert_tier": evidence_assert.TIER_T3,
                    "authz_lane": evidence_assert.AUTHZ_LANE_C, "ctf_flag_matched": True, "ctf_flag_value": vs_flag,
                    "assert_terminal": True, "assert_missing": [],
                    "assert_proposition": {"principal": vs_id, "action": t_meth, "resource": str(task.get("endpoint") or ""), "expected": {"decision": "deny", "basis_kind": "ctf_flag", "rule": "CTF 档位命中目标旗帜正则，自证高敏暴露", "rule_ref": "profile://ctf/flag-regex"}, "observed": vs_reason},
                    "assert_reason": vs_reason, "endpoint_is_target": True, "authz_observation_in_scope": False,
                    "waf_decision": "none", "endpoint_check": {"matched": True, "reason_code": "match"},
                    "waf_evidence": None, "assert_state": "passed", "primary_failure": "none", "counts_as_target_check": True,
                    "evidence_ref": vs_ev_ref, **({"evidence_refs": all_vs_refs} if len(all_vs_refs) > 1 else {}),
                    "log_path": log_path, "outputs": {}, "used_derived_token": False, "used_alg_none": False, "need_params": [], **rh_extra,
                })
            continue
        if rec.get("tool") != "http_request":
            continue
        cur_direct_idx = None if rec.get("via") == "run_verify_script" else direct_http_idx
        if cur_direct_idx is not None:
            direct_http_idx += 1
        rec_req = rec.get("request") if isinstance(rec.get("request"), dict) else {}
        fb_hdrs = rec_req["headers"] if isinstance(rec_req.get("headers"), dict) else (pa["headers"] if isinstance((pa := _parse_rec_args_dict(rec)).get("headers"), dict) else None)
        presented = _resolve_rec_auth_presented(rec, _TASK_LOCAL.auth_attempts, cur_direct_idx, identity_hint=rec.get("identity_used") or "anonymous", fallback_hdrs=fb_hdrs)
        ev = _evaluate_http_assertion(task, rec, prior_records=seen_http, auth_presented=presented)
        cur_ev_ref = state.normalize_evidence_ref(rundir, log_path, lineno)
        seen_http.append((lineno, rec, cur_ev_ref, presented))
        status, identity_used, assertion_context = ev["status"], ev["identity_used"], ev["assertion_context"]
        passed, reason, supported, tier = ev["passed"], ev["reason"], ev["supported"], ev.get("tier")
        endpoint_check, endpoint_is_target = ev["endpoint_check"], ev["endpoint_is_target"]
        waf_body = rec.get("evidence_body") or (_decode_rec_head(rec).get("body_head") or "")
        if identity_used == "anonymous":
            presented = _auth_presented()
        auth_signal = _auth_signal(waf_body) if status == 401 else "unknown"
        attribution, contradiction = _auth_attribution(task, identity_used, presented, status, auth_signal)
        waf_decision = _waf_decision(status, waf_body)
        assert_state = "not_evaluated" if not endpoint_is_target else (evidence_assert.TIER_TO_ASSERT_STATE.get(tier) or ("insufficient_evidence" if supported else "not_evaluated"))

        if attribution:
            primary_failure = attribution
        elif assert_state == "passed":
            primary_failure = "none"
        elif tier == evidence_assert.TIER_T2:
            primary_failure = "needs_validation"
        elif tier == evidence_assert.TIER_EXPLAINED:
            primary_failure = "explained"
        elif endpoint_check["reason_code"] not in ("match", "same_family"):
            primary_failure = "target_mismatch"
        elif waf_decision.startswith("waf_blocked"):
            primary_failure = "waf_blocked"
        elif waf_decision == "forbidden":
            primary_failure = "forbidden"
        elif status == 404:
            primary_failure = "not_found"
        elif status == 200 and assert_state == "failed":
            primary_failure = _bucket_by_reason(reason) or "not_reflected"
        elif status != 401 and assert_state in ("insufficient_evidence", "not_evaluated"):
            primary_failure = "insufficient_evidence"
        else:
            primary_failure = "other"

        rec_meta = stop_tracker.records_meta[cur_direct_idx] if cur_direct_idx is not None and cur_direct_idx < len(stop_tracker.records_meta) else {}
        extra_stop_fields = {}
        if rec_meta.get("obs_tag") == "identical_to_anonymous":
            extra_stop_fields["obs_tag"] = "identical_to_anonymous"
            if rec_meta.get("anon_evidence_ref"):
                extra_stop_fields["anon_evidence_ref"] = rec_meta["anon_evidence_ref"]
            if not (passed and supported and endpoint_is_target):
                leaked, leak_kind, leak_reason = l2_guards.assess_same_as_anon_leak(str(rec_meta.get("body") or "") or waf_body, status, str(rec.get("result_head") or ""), str(rec.get("args") or "{}"))
                if leaked and endpoint_is_target:
                    passed, supported, tier, assert_state, primary_failure, reason = True, True, evidence_assert.TIER_T3, "passed", "none", leak_reason
                    ev.update(authz_lane=evidence_assert.AUTHZ_LANE_C, authz_capped_to_t2=False, missing=[], terminal=True, proposition=dict(ev.get("proposition") or {}, observed=leak_reason))
                    extra_stop_fields["leak_kind"] = leak_kind
                elif endpoint_is_target:
                    assert_state = primary_failure = "insufficient_evidence"

        rec_req_hdrs = _request_headers(rec)
        attempts.append({
            "task_id": task["task_id"], "attempt_no": len(attempts) + 1, "identity_used": identity_used, "auth_presented": presented, "auth_signal": auth_signal,
            **({"auth_presented_contradiction": True} if contradiction else {}),
            **({"idor_relationship": assertion_context["idor_relationship"]} if kind == "idor" and "idor_relationship" in assertion_context else {}),
            "request": {"method": rec.get("method"), "url": rec.get("url"), "body": _request_body(rec), **({"headers": rec_req_hdrs} if rec_req_hdrs else {})},
            "response_short": _response_short(rec), **({"response_length": rlen} if (rlen := _extract_rec_response_length(rec)) is not None else {}),
            "status": status, "assert_passed": bool(passed and supported and endpoint_is_target), "assert_supported": bool(supported), "assert_tier": tier,
            **({"authz_lane": ev["authz_lane"]} if ev.get("authz_lane") else {}), **({"authz_capped_to_t2": True} if ev.get("authz_capped_to_t2") else {}),
            **({"ctf_flag_matched": True} if ev.get("ctf_flag_matched") else {}), **({"ctf_flag_value": str(ev["ctf_flag_value"])} if ev.get("ctf_flag_value") else {}),
            "assert_terminal": bool(ev.get("terminal")) if tier is not None else False, "assert_missing": list(ev.get("missing") or []),
            "assert_proposition": dict(ev.get("proposition") or {}), "assert_reason": reason, "endpoint_is_target": endpoint_is_target,
            "authz_observation_in_scope": bool(ev.get("authz_observation_in_scope")), "waf_decision": waf_decision, "endpoint_check": endpoint_check,
            "waf_evidence": _waf_evidence(status, waf_body), "assert_state": assert_state, "primary_failure": primary_failure, "counts_as_target_check": endpoint_is_target,
            "evidence_ref": cur_ev_ref, **({"baseline_ref": ev["baseline_ref"]} if ev.get("baseline_ref") else {}),
            **({"paired_write_ref": ev["paired_write_ref"]} if ev.get("paired_write_ref") else {}), **({"xss_subtype": ev["xss_subtype"]} if ev.get("xss_subtype") else {}),
            **({"evidence_refs": [r for r in dict.fromkeys((cur_ev_ref, ev.get("paired_write_ref"), ev.get("baseline_ref"))) if r]} if (ev.get("baseline_ref") or ev.get("paired_write_ref")) else {}),
            "log_path": log_path, "outputs": _outputs.extract_from_record(rec, cur_ev_ref), "used_derived_token": _used_derived(rec), "used_alg_none": _rec_alg_none(rec),
            "need_params": _l0._params_from_error(str(rec.get("evidence_body") or "") + str(rec.get("result_head") or "")), **extra_stop_fields, **rh_extra,
        })

    if stop_tracker.stop_info and attempts:
        last_att, sinfo = attempts[-1], stop_tracker.stop_info
        last_att["stop_reason"] = sinfo.get("stop_reason")
        last_att.setdefault("obs_tag", sinfo.get("obs_tag"))
        if sinfo.get("evidence_refs"):
            last_att["stop_evidence_refs"] = list(sinfo["evidence_refs"])
        if sinfo.get("obs_tag") == "async_accepted_unsettled" and not last_att["assert_passed"]:
            last_att["assert_state"] = last_att["primary_failure"] = "insufficient_evidence"

    sum_stop = summary.get("stop_reason") if isinstance(summary, dict) else None
    sum_gate_err = summary.get("control_gate_error") if isinstance(summary, dict) else None
    if attempts and (sum_stop == "post_tool_hook_error" or sum_gate_err or control_tracker.last_missing):
        last_att = attempts[-1]
        if sum_stop == "post_tool_hook_error":
            last_att.setdefault("stop_reason", "post_tool_hook_error")
            last_att.setdefault("obs_tag", summary.get("obs_tag") or "guard_error")
        if sum_gate_err:
            last_att["control_gate_error"] = sum_gate_err
        if control_tracker.last_missing and not any(a["assert_passed"] for a in attempts):
            last_att["missing_controls"] = list(control_tracker.last_missing)
            if last_att.get("assert_state") != "passed":
                last_att["assert_state"] = last_att["primary_failure"] = "insufficient_evidence"

    task_status, finding = ("proven" if any(a["assert_passed"] for a in attempts) else "exhausted"), None
    if task_status == "proven":
        passed_atts = [a for a in attempts if a["assert_passed"]]
        hit, m_title, m_ev = _best_attempt_and_model_claim(passed_atts, log_path, task.get("endpoint"))
        attack_label, assert_reason = ATTACK_LABELS.get(task.get("attack"), task.get("attack")), str(hit.get("assert_reason") or "").strip()
        raw_title = m_title or (f"{attack_label}：{task.get('endpoint')}（{assert_reason[:80]}）" if assert_reason else f"{attack_label}：{task.get('endpoint')}")
        m_ev_out = (((m_ev[:420] + "\n[断言核验] " + assert_reason) if m_ev else ("[断言核验] " + assert_reason)) if (assert_reason and assert_reason not in m_ev) else m_ev)[:600]
        if (hit_flag_val := str(hit.get("ctf_flag_value") or "").strip()) and hit_flag_val not in m_ev_out:
            m_ev_out = (f"{m_ev_out[:440]}\n[CTF Flag] {hit_flag_val}" if m_ev_out else f"[CTF Flag] {hit_flag_val}")[:600]
        is_anon_leak = hit.get("obs_tag") == "identical_to_anonymous" and bool(hit.get("leak_kind"))
        f_refs = [r for r in dict.fromkeys((hit.get("evidence_ref"), *(hit.get("evidence_refs") or ()), hit.get("paired_write_ref"), hit.get("baseline_ref"), hit.get("anon_evidence_ref"))) if r]
        hit_req_url = str((hit.get("request") or {}).get("url") or "").strip()
        finding = {
            "task_id": task["task_id"], "endpoint": task["endpoint"], **({"target": hit_req_url} if hit.get("ctf_flag_matched") and hit_req_url else {}),
            "attack": "unauth_access" if is_anon_leak else task.get("attack"), **({"xss_subtype": hit["xss_subtype"]} if hit.get("xss_subtype") else {}),
            **({"source_task_attack": task.get("attack"), "evidence_kind": hit["leak_kind"]} if is_anon_leak else {}),
            "title": _title_with_components(raw_title, task, attempts), "model_evidence": m_ev_out, "request": hit["request"],
            "identity_used": hit["identity_used"], "response_short": hit["response_short"], "evidence_ref": hit["evidence_ref"],
            **({"evidence_refs": f_refs} if len(f_refs) > 1 or is_anon_leak else {}),
            "assert_passed": bool(hit["assert_passed"]), "assert_supported": True, "assert_reason": hit["assert_reason"], "tier": evidence_assert.TIER_T3,
            **({"authz_lane": hit["authz_lane"]} if hit.get("authz_lane") else {}), **({"ctf_flag_matched": True} if hit.get("ctf_flag_matched") else {}),
            **({"ctf_flag_value": hit_flag_val} if hit_flag_val else {}), "confidence": "confirmed",
            "proposition": dict(hit.get("assert_proposition") or {}), "missing": [], "outputs": _merge_attempt_outputs(attempts), **rh_extra,
        }
        if _is_negative_claim(finding) and not finding.get("ctf_flag_matched"):
            for a_it in passed_atts:
                a_it.update(negative_claim=True, raw_assert_passed=True, assert_passed=False, assert_state="failed")
                a_it.pop("ctf_flag_matched", None)
                a_it.pop("ctf_flag_value", None)
            task["negative_claim"], finding, task_status = True, None, "exhausted"
        elif task.get("attack") in ("auth_bypass", "unauth_access", "idor") and hit.get("used_derived_token") and hit.get("status") == 200 and len(re.sub(r"^\d{3}\s*·\s*", "", str(hit.get("response_short") or ""))) >= 40:
            used_alg_none = _attempt_alg_none(hit)
            if used_alg_none or _is_known_non_admin_identity(hit.get("identity_used")):
                new_reason = "用 alg:none 的无签名令牌访问成功" if used_alg_none else "用泄露密钥签的 admin 令牌访问成功"
                base_ev = re.sub(r"\n?\[断言核验\].*$", "", str(finding.get("model_evidence") or ""), flags=re.S).strip()
                finding.update(
                    assert_passed=True, assert_reason=new_reason,
                    title=(f"接受 alg:none 的无签名 JWT —— 任意人可伪造身份越权：{task.get('endpoint') or ''}" if used_alg_none else f"用泄露的 JWT 密钥伪造 admin 令牌即可越权访问管理面：{task.get('endpoint') or ''}")[:220],
                    model_evidence=((base_ev[:420] + "\n[断言核验] " + new_reason) if base_ev else ("[断言核验] " + new_reason))[:600],
                )
    elif _emit_t2_enabled():
        if t2_hits := [a for a in attempts if a.get("assert_tier") == evidence_assert.TIER_T2 and a.get("endpoint_is_target") and a.get("evidence_ref") and (a.get("assert_missing") or [])]:
            hit, m_title, m_ev = _best_attempt_and_model_claim(t2_hits, log_path, task.get("endpoint"))
            missing = [str(x) for x in (hit.get("assert_missing") or []) if str(x).strip()]
            attack_label, reason = ATTACK_LABELS.get(task.get("attack"), task.get("attack")), str(hit.get("assert_reason") or "").strip()
            raw_title = m_title or f"{attack_label}：{task.get('endpoint')}（待核实：{missing[0][:60]}）"
            m_ev_out = ((m_ev[:420] + "\n[待核实] " + reason) if m_ev and reason else (m_ev or ("[待核实] " + reason)))[:600]
            prop = {"principal": hit.get("identity_used") or "anonymous", "action": str(task.get("method") or "GET").upper(), "resource": str(task.get("endpoint") or ""), "expected": None, **(hit.get("assert_proposition") or {})}
            prop["observed"] = str(prop.get("observed") or reason or hit.get("response_short") or "")
            t2_refs = [r for r in dict.fromkeys((hit.get("evidence_ref"), hit.get("baseline_ref"), hit.get("anon_evidence_ref"))) if r]
            finding = {
                "task_id": task["task_id"], "endpoint": task["endpoint"], "attack": task.get("attack"),
                "title": _title_with_components(raw_title, task, attempts), "model_evidence": m_ev_out, "request": hit["request"],
                "identity_used": hit["identity_used"], "response_short": hit["response_short"], "evidence_ref": hit["evidence_ref"],
                **({"evidence_refs": t2_refs} if t2_refs else {}), "tier": evidence_assert.TIER_T2, **({"authz_lane": hit["authz_lane"]} if hit.get("authz_lane") else {}),
                "confidence": "needs_validation", "review_state": "needs_confirm", "assert_passed": False, "assert_supported": True,
                "assert_reason": reason, "missing": missing, "proposition": prop, "outputs": _merge_attempt_outputs(attempts), **rh_extra,
            }
            if _is_negative_claim(finding):
                finding = None
    if finding is None and any(_model_finding_target_matches(mf.get("target"), task.get("endpoint")) and _is_negative_claim(mf) for mf in _model_findings(log_path)):
        task["negative_claim"] = True
        if attempts:
            attempts[-1]["negative_claim"] = True
    if isinstance(summary, dict) and summary.get("rounds"):
        task["_last_rounds_used"] = int(summary.get("rounds") or 0)
    if rundir and log_path and (settle_origin := contracts.url_origin(str(task.get("endpoint") or ""))):
        if state.site_blackboard_enabled():
            try:
                before_da = len(state.list_derived_artifacts(rundir, origin=settle_origin))
                state.harvest_log_to_blackboard(rundir, log_path, settle_origin)
                if (after_da := len(state.list_derived_artifacts(rundir, origin=settle_origin))) > before_da:
                    task["_harvested_derived_count"] = after_da - before_da
            except Exception:                                     # noqa: BLE001
                pass
        try:
            if (jwt_saved := _harvest_check_jwt_weak_secrets(rundir, log_path, settle_origin, source_task_id=str(task.get("task_id") or ""))) > 0:
                task["_harvested_derived_count"] = int(task.get("_harvested_derived_count") or 0) + jwt_saved
                task["_harvested_check_jwt_done"] = True
        except Exception:                                         # noqa: BLE001
            pass
    return task_status, attempts, finding, None, log_path


@_with_task_attack_context
def _run_one_task(rundir, task, rounds, known_findings=None, available_values=None):
    auth_state, t_dict = (_TASK_LOCAL.auth if isinstance(_TASK_LOCAL.auth, dict) else {}), (task if isinstance(task, dict) else {})
    raw_fixed = t_dict.get("identity_id")
    fixed_id = raw_fixed.strip() if isinstance(raw_fixed, str) and raw_fixed.strip() else None
    pinned = bool(t_dict.get("pin_session") or auth_state.get("pin_session"))
    if auth_state.get("auth_conflict") or ((pinned or fixed_id) and (t_dict.get("identity_contrast") is not None or bool(t_dict.get("requires_contrast")))):
        return "exhausted", [], None, "identity_config_conflict", ""
    def_id = auth_state.get("identity_id") or tools.identity_snapshot()[0]
    identities = [fixed_id or def_id] if (pinned or fixed_id) else list(auth_state.get("contrast") or [def_id])

    attempts, finding, error, log_path, status, ran = [], None, None, "", "exhausted", []
    total_rounds_used, pre_wm_sig_before, pre_cookies_before = 0, None, 0
    rt_factory = getattr(_TASK_LOCAL, "primitive_runtime_factory", None)
    if callable(rt_factory) and (bool(t_dict.get("needs_resource_binding")) or contracts.has_placeholders(str(t_dict.get("endpoint") or ""))):
        try:
            _maybe_bind_stateful_task(rundir, t_dict, rt_factory(rundir, t_dict))
        except Exception:                                         # noqa: BLE001
            pass
    if len(identities) == 1 and callable(rt_factory) and _can_pre_agent_primitive(t_dict) and not l2_primitives.state_change_write_gate_error(t_dict, allow_probe=getattr(_TASK_LOCAL, "allow_state_probe", None))[0]:
        id0 = identities[0]
        if _TASK_LOCAL.auth:
            _TASK_LOCAL.auth["identity_id"] = id0
            tools.set_identity(id0, sessions=_TASK_LOCAL.auth["sessions"])
        pre_atts: list[dict] = []
        pre_fnd = _run_post_primitive(rundir, t_dict, pre_atts, runtime_factory=lambda: rt_factory(rundir, t_dict))
        pre_atts = [a for a in pre_atts if isinstance(a, dict)]
        meta_pre = state.read(rundir, "meta") or {}
        mcfg_pre = meta_pre.get("config") if isinstance(meta_pre.get("config"), dict) else {}
        prof_pre = str(getattr(_TASK_LOCAL, "profile", None) or mcfg_pre.get("profile") or "blackbox").strip().lower()
        pre_is_t3 = isinstance(pre_fnd, dict) and pre_fnd.get("tier") != evidence_assert.TIER_T2 and pre_fnd.get("assert_passed") is not False
        if pre_is_t3 and (prof_pre != "ctf" or bool(pre_fnd.get("ctf_flag_matched"))):
            t_dict.update(_last_rounds_used=0, _pre_primitive_short_circuited=True)
            return "proven", pre_atts, pre_fnd, None, ""
        if not _pre_attempts_have_followup_signal(t_dict, pre_atts, pre_fnd, prof_pre):
            t_dict.update(_last_rounds_used=0, _pre_primitive_zero_signal_closed=True)
            return "exhausted", pre_atts, None, None, ""
        t_dict.update(_pre_primitive_ran=True, _pre_primitive_was_t3=pre_is_t3)
        attempts.extend(pre_atts)
        if isinstance(pre_fnd, dict):
            finding, status = pre_fnd, ("proven" if pre_is_t3 else status)
        try:
            wm0 = state.get_task_working_memory(rundir, state.root_task_id_of(t_dict)) or {}
            pre_wm_sig_before = (len(wm0.get("known_paths") or ()), len(wm0.get("observed_params") or ()))
        except Exception:                                         # noqa: BLE001
            pre_wm_sig_before = (0, 0)
        pre_cookies_before = _active_cookie_count(id0)

    rem_focus_budget = None
    if os.environ.get("FX_FOCUS_ESCALATION", "1").strip() != "0" and t_dict.get("focus_escalation") is True and str(t_dict.get("attack") or "").strip().lower() not in authz_queue.A_TIER_ATTACKS:
        try:
            rem_focus_budget = max(1, min(25, int(t_dict.get("focus_rounds") or rounds)))
        except (TypeError, ValueError):
            rem_focus_budget = max(1, min(25, int(rounds or 2)))

    for identity_id in identities:
        ie_one = getattr(_TASK_LOCAL, "interrupt_event", None)
        if (ie_one is not None and ie_one.is_set() and ran) or (rem_focus_budget is not None and rem_focus_budget <= 0 and ran):
            break
        if _TASK_LOCAL.auth:
            _TASK_LOCAL.auth["identity_id"] = identity_id
            tools.set_identity(identity_id, sessions=_TASK_LOCAL.auth["sessions"])
        prev_fo = getattr(_TASK_LOCAL, "focus_round_budget_override", None)
        _TASK_LOCAL.focus_round_budget_override = rem_focus_budget
        try:
            outcome, rows, hit, err, path = _run_identity_task(rundir, task, rounds, known_findings, available_values)
        finally:
            _TASK_LOCAL.focus_round_budget_override = prev_fo
        rows = [row for row in (rows or []) if isinstance(row, dict)]
        id_used = max(0, int(t_dict.pop("_last_rounds_used", 0) or (rounds if rows else 0)))
        total_rounds_used += id_used
        if rem_focus_budget is not None:
            rem_focus_budget = max(0, rem_focus_budget - id_used)
        for row in rows:
            if (used := row.get("identity_used")) in identities and used not in ran:
                ran.append(used)
        attempts.extend(rows)
        if isinstance(hit, dict) and (finding is None or (bool(hit.get("ctf_flag_matched")) and not bool(finding.get("ctf_flag_matched"))) or (finding.get("tier") != evidence_assert.TIER_T3 and hit.get("tier") == evidence_assert.TIER_T3)):
            finding = hit
        error, log_path = err or error, path
        if outcome == "proven" or status != "proven":
            status = outcome
        if any(r.get("stop_reason") in ("same_as_anon_200", "soft_404_signature", "async_accepted_unsettled", "post_tool_hook_error") or r.get("obs_tag") == "async_accepted_unsettled" for r in rows):
            break

    t_dict["_last_rounds_used"] = total_rounds_used
    if t_dict.get("_pre_primitive_ran"):
        for idx_a, att_a in enumerate(attempts, 1):
            if isinstance(att_a, dict):
                att_a["attempt_no"] = idx_a
        new_ctx = _active_cookie_count(identities[0] if identities else "anonymous") != pre_cookies_before or any(isinstance(a, dict) and isinstance(a.get("outputs"), dict) and a["outputs"] for a in attempts)
        if not new_ctx and pre_wm_sig_before is not None:
            try:
                wm1 = state.get_task_working_memory(rundir, state.root_task_id_of(t_dict)) or {}
                new_ctx = (len(wm1.get("known_paths") or ()), len(wm1.get("observed_params") or ())) != pre_wm_sig_before
            except Exception:                                     # noqa: BLE001
                pass
        t_dict["_pre_primitive_llm_new_context"] = new_ctx
    if len(ran) >= 2:
        _TASK_LOCAL.auth["contrast_ran"] = ran
        for attempt in attempts:
            attempt["identity_contrast"] = ran
        if finding:
            finding["identity_contrast"] = ran
    return status, attempts, finding, error, log_path


def _run_submitted_task(
    rundir, task, rounds, known, available, task_auth, budget_policy=None,
    state_before=None, profile=None, flag_regex=None, interrupt_event=None,
    oob_endpoint=None, allow_state_probe=None, primitive_runtime_factory=None,
):
    prev_rundir = _current_rundir()
    prev_rt_prof, prev_rt_freg = _parsers.get_local_runtime_profile(), _parsers.get_local_runtime_flag_regex()
    _TASK_LOCAL.rundir, _TASK_LOCAL.auth, _TASK_LOCAL.state_before = rundir, task_auth, state_before
    _TASK_LOCAL.budget_policy, _TASK_LOCAL.profile, _TASK_LOCAL.flag_regex = budget_policy, profile, flag_regex
    _TASK_LOCAL.interrupt_event, _TASK_LOCAL.oob_endpoint = interrupt_event, oob_endpoint
    _TASK_LOCAL.allow_state_probe, _TASK_LOCAL.primitive_runtime_factory = allow_state_probe, primitive_runtime_factory
    _TASK_LOCAL.auth_requests = {}
    _parsers.set_runtime_profile(profile or "blackbox", flag_regex=flag_regex)
    tools.clear_identity()
    if task_auth:
        tools.set_identity(task_auth["identity_id"], sessions=task_auth["sessions"])
    t0 = time.time()
    try:
        try:
            result = _run_one_task(rundir, task, rounds, known, available)
        except Exception as exc:                                   # noqa: BLE001
            result = ("error", [], None, f"{type(exc).__name__}: {exc}", "")
        return result, time.time() - t0, _TASK_LOCAL.auth, tools._identity_state()
    finally:
        for attr in ("auth", "state_before", "budget_policy", "profile", "flag_regex", "interrupt_event", "oob_endpoint", "allow_state_probe", "primitive_runtime_factory"):
            setattr(_TASK_LOCAL, attr, None)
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
        del tools._IDENTITY_LOCAL.state


def _task_concurrency_info(task):
    keys = set()
    t = task if isinstance(task, dict) else {}
    method = str(t.get("method") or "GET").strip().upper()
    atk_norm = str(t.get("attack") or "").strip().lower()
    has_state_ref = any(isinstance(t.get(k), str) and t.get(k).strip() for k in ("readback_url", "read_url", "read_page", "state_url"))
    is_read_safe_post = (
        method == "POST" and atk_norm in _READ_SAFE_POST_TECH_ATTACKS and not has_state_ref
        and not t.get("invariant") and not t.get("invariant_spec") and not t.get("pin_session") and not t.get("allow_state_probe")
    )
    is_mutating = bool(
        (method in contracts.WRITE_METHODS and not is_read_safe_post)
        or atk_norm == "state_change" or t.get("invariant") or t.get("invariant_spec") or t.get("pin_session")
    )
    ep_clean = str(t.get("endpoint") or "").strip()
    urls = [ep_clean] if ep_clean else []
    if is_mutating:
        extra_refs = [t.get(k) for k in ("readback_url", "read_url", "read_page", "state_url")]
        if isinstance(t.get("support_endpoints"), (list, tuple)):
            extra_refs.extend(t["support_endpoints"])
        for u in extra_refs:
            if isinstance(u, str) and u.strip():
                try:
                    urls.append(urllib.parse.urljoin(ep_clean, u.strip()) if ep_clean else u.strip())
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
            if len(segs) >= 3 and not re.match(r"^(?:\d+|[0-9a-fA-F]{8,}|(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9-]{2,24})$", segs[-1]):
                keys.add(f"res:{org}/{'/'.join(segs[:-1])}")
        except ValueError:
            keys.add(f"raw:{u}")
    return keys, is_mutating


def _append_post_primitive_error(task, attempts, *, error_code, why):
    err_att = _harness_attempt(
        task, str(task.get("method") or "GET").upper(), str(task.get("endpoint") or ""),
        None, None, "", False, why, source="post_primitive_error",
        identity_used=str((getattr(_TASK_LOCAL, "auth", None) or {}).get("identity_id") or "anonymous"),
    )
    err_att.update(
        assert_error=str(error_code), assert_tier=None, assert_terminal=False,
        assert_supported=False, assert_passed=False, assert_state="not_evaluated",
        evidence_ref="", evidence_refs=[], attempt_no=len(attempts) + 1,
    )
    attempts.append(l2_primitives._project_assert_fields(err_att))


_BYPASS_CLOSEOUT_ATTACKS = frozenset({"auth_bypass", "func_authz", "unauth_access"})
_NON_BYPASS_CONTROL_HDRS = frozenset({
    "authorization", "cookie", "proxy-authorization", "host", "content-length",
    "user-agent", "accept", "accept-encoding", "accept-language", "connection", "content-type",
})


def recover_single_var_secret_bypass(task, attempts, *, runtime=None):
    """确定性收口：模型尾轮空报告时，从审计 attempt 序列恢复单变量 401/403→200 自证秘密绕过（C 档）。"""
    if os.environ.get("FX_L2_BYPASS_SECRET_CLOSEOUT", "1").strip() == "0" or not isinstance(task, dict) or not isinstance(attempts, (list, tuple)) or not attempts:
        return None
    atk, endpoint = str(task.get("attack") or "").strip().lower(), str(task.get("endpoint") or "").strip()
    ep_origin = contracts.url_origin(endpoint)
    if atk not in _BYPASS_CLOSEOUT_ATTACKS or not ep_origin:
        return None
    ep_path, method = ((contracts.url_path(endpoint) or "/").rstrip("/") or "/"), str(task.get("method") or "GET").strip().upper()
    rundir = (runtime or {}).get("rundir") if isinstance(runtime, dict) else None

    def _extract_att_body(att, ev_ref: str, st: int) -> str:
        if isinstance((raw_b := att.get("response_body")), str) and raw_b.strip():
            return raw_b
        if st == 200 and rundir and ev_ref:
            try:
                res_ev = state.resolve_evidence_ref(rundir, ev_ref)
                rec_ev = res_ev.get("record") if isinstance(res_ev, dict) and res_ev.get("ok") else None
                if isinstance(rec_ev, dict) and isinstance((ev_b := (rec_ev.get("evidence_body") or rec_ev.get("body") or _decode_rec_head(rec_ev).get("body_head"))), str) and ev_b.strip():
                    return ev_b
            except Exception:                                     # noqa: BLE001
                pass
        return re.sub(r"^\d{3}\s*·\s*", "", str(att.get("response_short") or att.get("evidence") or ""), count=1)

    parsed = []
    for att in attempts:
        if not isinstance(att, dict):
            continue
        id_used, pres = str(att.get("identity_used") or "").strip().lower(), att.get("auth_presented")
        if (id_used and id_used != "anonymous") or (isinstance(pres, dict) and (pres.get("has_auth_header") or pres.get("has_cookie"))):
            continue
        req = att.get("request") if isinstance(att.get("request"), dict) else {}
        r_url, r_m, st = str(req.get("url") or att.get("url") or "").strip(), str(req.get("method") or att.get("method") or method).strip().upper(), att.get("status")
        if not r_url or contracts.url_origin(r_url) != ep_origin or ((contracts.url_path(r_url) or "/").rstrip("/") or "/") != ep_path or r_m != method or not (isinstance(st, int) and not isinstance(st, bool)):
            continue
        raw_hdrs = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        norm_hdrs = {str(k).strip().lower(): str(v) for k, v in raw_hdrs.items() if isinstance(k, str) and k.strip() and v is not None}
        if "authorization" in norm_hdrs or "cookie" in norm_hdrs:
            continue
        ev_ref = str(att.get("evidence_ref") or "").strip()
        parsed.append({"status": st, "hdrs": norm_hdrs, "disp_hdrs": {str(k).strip().lower(): str(k).strip() for k in raw_hdrs if isinstance(k, str) and k.strip()}, "body": _extract_att_body(att, ev_ref, st), "ref": ev_ref, "url": r_url, "method": r_m, "raw_hdrs": raw_hdrs})

    if not (baselines := [p for p in parsed if p["status"] in (401, 403)]):
        return None
    for probe in parsed:
        if probe["status"] != 200 or not probe["body"].strip():
            continue
        for base_p in baselines:
            diff_keys = [k for k in probe["hdrs"] if k not in base_p["hdrs"] or probe["hdrs"][k] != base_p["hdrs"][k]]
            if any(k not in probe["hdrs"] for k in base_p["hdrs"]) or len(diff_keys) != 1 or diff_keys[0] in _NON_BYPASS_CONTROL_HDRS:
                continue
            hdr_name = probe["disp_hdrs"].get(diff_keys[0], diff_keys[0])
            ctx = {
                "profile": (runtime or {}).get("profile") if isinstance(runtime, dict) else "blackbox",
                "actor": {"identity_id": "anonymous", "is_anonymous": True},
                "request": {"method": probe["method"], "url": probe["url"], "headers": dict(probe["raw_hdrs"])},
                "baseline": {"actor": "anonymous", "url": base_p["url"], "method": base_p["method"], "status": base_p["status"], "request_headers": dict(base_p["raw_hdrs"]), "body": base_p["body"], "evidence_ref": base_p["ref"]},
                "contrast": {"actor": "anonymous", "url": probe["url"], "method": probe["method"], "status": probe["status"], "body": probe["body"]},
                "bypass_header_control": {"header": hdr_name, "single_variable": True},
            }
            verdict = evidence_assert.assess_evidence("auth_bypass", probe["body"], json.dumps({"method": probe["method"], "url": probe["url"], "headers": dict(probe["raw_hdrs"])}, ensure_ascii=False), probe["status"], "", context=ctx)
            if verdict.get("passed") is True and verdict.get("supported") is True and verdict.get("tier") == evidence_assert.TIER_T3 and verdict.get("authz_lane") == evidence_assert.AUTHZ_LANE_C:
                rsn = str(verdict.get("reason") or "")
                return {
                    "task_id": task.get("task_id"), "attack": atk, "endpoint": endpoint, "target": probe["url"], "method": probe["method"],
                    "title": f"{atk}：{endpoint} 单变量请求头 {hdr_name} 绕过并暴露敏感凭据", "evidence": probe["body"][:2000], "response_short": probe["body"][:600],
                    "request": {"method": probe["method"], "url": probe["url"], "headers": dict(probe["raw_hdrs"]), "body": None},
                    "evidence_ref": probe["ref"] or base_p["ref"] or "harness://bypass_secret_closeout", "evidence_refs": [r for r in dict.fromkeys((base_p["ref"], probe["ref"])) if r],
                    "tier": evidence_assert.TIER_T3, "authz_lane": evidence_assert.AUTHZ_LANE_C, "assert_passed": True, "assert_supported": True,
                    "assert_tier": evidence_assert.TIER_T3, "assert_reason": rsn, "source": "harness:closeout:bypass_header_secret", "reason": rsn,
                    **({"proposition": verdict["proposition"]} if isinstance(verdict.get("proposition"), dict) else {}),
                }
    return None


def _maybe_bind_stateful_task(rundir, task, rt):
    if not isinstance(task, dict) or not isinstance(rt, dict) or not rundir:
        return task
    ep = str(task.get("endpoint") or "")
    if not ep or not (bool(task.get("needs_resource_binding")) or contracts.has_placeholders(ep)):
        return task
    try:
        import resource_graph as _rg_mod
        meta = state.read(rundir, "meta") or {}
        meta_cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
        rg = _rg_mod.load_resource_graph(rundir)
        auth_ctx = rt.get("auth_context") if isinstance(rt.get("auth_context"), dict) else {}
        idents = sorted([i for i in (auth_ctx.get("identities") or ()) if isinstance(i, dict) and i.get("identity_id")], key=_identity_rank)
        low_actor = idents[0] if idents else None
        bound = _rg_mod.resolve_consumer_binding(rg, task, preferred_owner=str(low_actor["identity_id"]) if low_actor else None)
        if not bound and low_actor and _rg_mod.stateful_create_enabled(meta_cfg):
            iso_fn, actor_req_fn = rt.get("isolated_request_fn"), rt.get("request_fn")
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
                        if _cks and not any(str(k).lower() == "cookie" for k in merged_h):
                            ck_pairs = [f"{c['name']}={c['value']}" for c in _cks if isinstance(c, dict) and c.get("name") and c.get("value") is not None]
                            if ck_pairs:
                                merged_h["Cookie"] = "; ".join(ck_pairs)
                        return _iso(method, url, headers=merged_h, **kw)
                    actor_req_fn = _actor_bound_req
            if callable(actor_req_fn):
                bound = _rg_mod.try_self_create_for_consumer(rundir, task, request_fn=actor_req_fn, actor=low_actor, meta_cfg=meta_cfg, audit_fn=rt.get("audit_fn"))
        if bound and bound.get("object_id"):
            bound_url = _rg_mod.bind_url_placeholder(ep, str(bound["object_id"]))
            if bound_url and not contracts.has_placeholders(bound_url):
                task.update(endpoint=bound_url, bound_object_id=str(bound["object_id"]), resource_family=str(bound.get("resource") or ""))
                if bound.get("owner_identity"):
                    task["bound_owner_identity"] = str(bound["owner_identity"])
                task.pop("needs_resource_binding", None)
    except Exception:                                             # noqa: BLE001
        pass
    return task


def _run_post_primitive(rundir, task, attempts, *, runtime=None, runtime_factory=None):
    pending = []
    _sync_identity_materials_from_tools()
    try:
        rt = runtime_factory() if runtime is None and callable(runtime_factory) else runtime
    except Exception as exc:                                      # noqa: BLE001
        _append_post_primitive_error(task, attempts, error_code="primitive_runtime_error", why=f"后置原语运行时构造异常：{type(exc).__name__}: {str(exc)[:160]}")
        return None
    task = _maybe_bind_stateful_task(rundir, task, rt)
    try:
        prim_finding = l2_primitives.run_primitive(task, attempts, rt, attempts_out=pending)
    except Exception as exc:                                      # noqa: BLE001
        _append_post_primitive_error(task, attempts, error_code="primitive_exception", why=f"后置原语执行异常：{type(exc).__name__}: {str(exc)[:160]}")
        return None
    if prim_finding is not None and not l2_primitives._is_valid_finding(prim_finding):
        _append_post_primitive_error(task, attempts, error_code="invalid_primitive_finding", why="后置原语返回无效 finding（缺少 task_id 或 title），已拒绝提交孤立结果")
        return None
    if prim_finding is None and l2_primitives._emit_t2_enabled() and any(isinstance(a, dict) and a.get("assert_tier") == evidence_assert.TIER_T2 for a in pending):
        _append_post_primitive_error(task, attempts, error_code="orphan_t2_attempt", why="后置原语未返回有效 finding 却产出 T2 attempt，已拒绝提交孤立 T2")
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
    incoming = delta["inc_task_id"]
    corroborations = [
        row for row in (record.get("tier_corroborations") or [])
        if isinstance(row, dict) and isinstance(row.get("task_id"), str) and row["task_id"] and row["task_id"] != incoming
    ]
    upgrades = [
        row for row in (record.get("upgrade_history") or [])
        if isinstance(row, dict) and isinstance(row.get("by_task_id"), str) and row["by_task_id"] and row["by_task_id"] != incoming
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
    corr_list = [c for c in (kept_live.get("tier_corroborations") or []) if isinstance(c, dict) and (not inc_tid or c.get("task_id") != inc_tid)]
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
            is_mine = (ue_tid == inc_tid) if (inc_tid and isinstance(ue_tid, str) and ue_tid) else bool(delta.get("upgrade_at") and ue.get("at") == delta.get("upgrade_at"))
            if is_mine:
                my_uh_idx = uidx
                break
    no_later_upgrade = delta.get("upgraded") and (my_uh_idx is None or my_uh_idx == len(uh_list) - 1)
    surviving_t3 = [c for c in corr_list if _TIER_RANK.get(str(c.get("tier") or ""), 0) >= _TIER_RANK.get(evidence_assert.TIER_T3, 0)]
    if no_later_upgrade and surviving_t3:
        prom = surviving_t3[-1]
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
        pre_known_refs = set(delta.get("old_refs") or ()) | {r for r in (before_obj.get("merged_evidence_refs") or ()) if isinstance(r, str)}
        conc_refs = [
            r for r in (list(kept_live.get("evidence_refs") or []) + list(kept_live.get("merged_evidence_refs") or []))
            if isinstance(r, str) and r and r not in only_mine_refs and r not in pre_known_refs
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
        _set_nonempty(kept_live, "merged_evidence_refs", _dedupe_str_list(list(before_obj.get("merged_evidence_refs") or []) + conc_refs))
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
    live = list(cur or [])
    appended = delta["kind"] == "append"
    for idx in range(len(live) - 1, -1, -1):
        if live[idx] == delta["after"]:
            if appended:
                del live[idx]
            else:
                live[idx] = delta["before"]
            return live
    fid = delta["finding_id"]
    owner = delta["inc_task_id"] if appended else delta["kept_task_id"]
    for idx in range(len(live) - 1, -1, -1):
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
        survivor = (_undo_finding_append if appended else _undo_finding_merge)(copy.deepcopy(record), delta)
        if survivor is None:
            del live[idx]
        else:
            live[idx] = survivor
        break
    return live


def _persist_task_artifacts(rundir, finding, attempts, *, deduped_into=None):
    """事务落盘顺序一致：先脱敏，再锁内按 finding → attempts 落盘，失败自动回滚 finding。"""
    dedup_box = deduped_into if isinstance(deduped_into, dict) else {"task_id": None}
    redacted_finding, redacted_attempts = None, None
    if finding:
        try:
            redacted_finding = auth.redact(finding)
        except Exception as exc:                                  # noqa: BLE001
            return False, f"l2_findings 脱敏失败（{type(exc).__name__}）：{str(exc)[:160]}"
    if attempts:
        try:
            redacted_attempts = auth.redact(attempts)
        except Exception as exc:                                  # noqa: BLE001
            return False, f"l2_attempts 脱敏失败（{type(exc).__name__}）：{str(exc)[:160]}"

    with _STATE_LOCK:
        delta = {}
        if redacted_finding is not None:
            def _append_finding(cur, _f=redacted_finding):
                cur_list = list(cur or [])
                pre_snap = copy.deepcopy(cur_list)
                inc_tid = _f.get("task_id") if isinstance(_f.get("task_id"), str) else None
                inc_refs = _dedupe_str_list(([_f["evidence_ref"]] if _f.get("evidence_ref") else []) + list(_f.get("evidence_refs") or []))
                out_list = _apply_l2_finding_dedup(cur_list, _f, deduped_into=dedup_box)
                delta.update(inc_task_id=inc_tid, inc_refs=inc_refs)
                if len(out_list) > len(pre_snap):
                    delta.update(kind="append", after=copy.deepcopy(out_list[-1]), finding_id=out_list[-1].get("finding_id"), dedup_key=copy.deepcopy(out_list[-1].get("dedup_key")))
                else:
                    for old_it, new_it in zip(pre_snap, out_list):
                        if old_it != new_it:
                            old_refs = _dedupe_str_list(([old_it["evidence_ref"]] if old_it.get("evidence_ref") else []) + list(old_it.get("evidence_refs") or []))
                            old_uh, new_uh = list(old_it.get("upgrade_history") or []), list(new_it.get("upgrade_history") or [])
                            upgraded = len(new_uh) > len(old_uh)
                            delta.update(
                                kind="replace", before=old_it, after=copy.deepcopy(new_it),
                                finding_id=new_it.get("finding_id") or old_it.get("finding_id"),
                                kept_task_id=old_it.get("task_id"), old_refs=list(old_refs), upgraded=upgraded,
                                upgrade_at=(new_uh[-1].get("at") if upgraded and isinstance(new_uh[-1], dict) else None),
                            )
                            break
                return out_list

            try:
                state.update(rundir, "l2_findings", _append_finding, default=[])
            except Exception as exc:                              # noqa: BLE001
                return False, f"l2_findings 落盘失败（{type(exc).__name__}）：{str(exc)[:160]}"

        if redacted_attempts is not None:
            try:
                state.update(rundir, "l2_attempts", lambda cur, _new=redacted_attempts: (cur or []) + _new, default=[])
            except Exception as exc:                              # noqa: BLE001
                err_msg = f"l2_attempts 落盘失败（{type(exc).__name__}）：{str(exc)[:160]}"
                if redacted_finding is not None:
                    dedup_box["task_id"] = None
                    if delta.get("kind"):
                        try:
                            state.update(rundir, "l2_findings", lambda cur: _rollback_finding(cur, delta), default=[])
                        except Exception as rb_exc:               # noqa: BLE001
                            err_msg += f"；l2_findings 回滚失败（{type(rb_exc).__name__}）：{str(rb_exc)[:120]}"
                return False, err_msg
    return True, None


def _classify_derived_artifact_kind(name, value):
    return state.classify_derived_artifact_kind(name, value)


def _record_outputs_to_derived_artifacts(rundir, target_url, outputs_map, *, source_url="", source_task_id="", source_ref=""):
    if not rundir or not target_url or not isinstance(outputs_map, dict):
        return 0
    art_origin_url = str(source_url or "").strip()
    if not art_origin_url and source_ref:
        resolved_ref = state.resolve_evidence_ref(rundir, source_ref)
        rec_ref = resolved_ref.get("record") if isinstance(resolved_ref, dict) and resolved_ref.get("ok") else None
        if isinstance(rec_ref, dict) and rec_ref.get("url"):
            art_origin_url = str(rec_ref["url"]).strip()
    if not art_origin_url:
        return 0
    saved = 0
    for name, item in _outputs.resolve_all(outputs_map, rundir=rundir).items():
        val = item.get("value") if isinstance(item, dict) else None
        if not isinstance(val, str) or not val.strip() or state.is_derived_placeholder_value(val):
            continue
        kind = _classify_derived_artifact_kind(name, val)
        if not kind:
            continue
        try:
            state.record_derived_artifact(
                rundir,
                {"kind": kind, "name": str(name), "value": val.strip(), "origin": art_origin_url, "source_task_id": source_task_id, "source_ref": source_ref},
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
_DERIVED_HIGH_PRIV_PATH_RE = re.compile(r"/(?:admin|internal|manage|ops|console|staff)(?:/|$)", re.I)
_DERIVED_SKIP_PROBE_ATTACKS = frozenset({
    "missing_headers", "cookie_flags", "cors", "dir_listing", "sensitive_file",
    "config_disclosure", "credential_in_asset", "token_storage",
    "csrf", "mass_assignment", "state_change", "stale_session",
})


def _derived_probe_urls(rundir, target_origin, tasks=None, *, limit=3):
    origin = contracts.url_origin(target_origin or "")
    if not origin:
        return []
    max_n = max(1, int(limit or 3))
    l0_rows = state.read(rundir, "l0") if rundir else None
    l0_status_by_path = {}
    if isinstance(l0_rows, list):
        for ep in l0_rows:
            if isinstance(ep, dict) and str(ep.get("method") or "GET").upper() in ("GET", "HEAD"):
                eu = tools.normalize_url(str(ep.get("url") or ""))
                st = ep.get("status")
                if eu and contracts.url_origin(eu) == origin and isinstance(st, int) and st in (401, 403):
                    ep_p = contracts.url_path(eu)
                    if l0_status_by_path.get(ep_p) != 403:
                        l0_status_by_path[ep_p] = st

    tier1, tier2, seen_t1, seen_t2 = [], [], set(), set()

    def _norm_ro(raw, *, method="GET"):
        if str(method or "GET").upper() not in ("GET", "HEAD"):
            return None, None
        u = tools.normalize_url(str(raw or ""))
        if not u or contracts.has_placeholders(u) or contracts.url_origin(u) != origin:
            return None, None
        key = contracts.url_path(u)
        return (u, key) if (key and not contracts.STATIC_EXT_RE.search(key)) else (None, None)

    def _push(raw, *, method="GET", high_priv=False):
        u, key = _norm_ro(raw, method=method)
        if not u or not key:
            return
        if high_priv and key not in seen_t1:
            seen_t1.add(key)
            tier1.append(u)
        elif not high_priv and key not in seen_t1 and key not in seen_t2:
            seen_t2.add(key)
            tier2.append(u)

    for t in tasks or ():
        if not isinstance(t, dict) or str(t.get("status") or "") not in ("pending", "exhausted"):
            continue
        atk = str(t.get("attack") or "").strip().lower()
        if atk in _DERIVED_SKIP_PROBE_ATTACKS:
            continue
        u_chk, path_chk = _norm_ro(t.get("endpoint"), method=t.get("method"))
        if not u_chk or not path_chk:
            continue
        pf = str(t.get("primary_failure") or "").strip().lower()
        l0_st = l0_status_by_path.get(path_chk)
        if l0_st == 403 or pf in ("auth_enforced", "forbidden") or _DERIVED_HIGH_PRIV_PATH_RE.search(path_chk):
            _push(u_chk, method=t.get("method"), high_priv=True)
        elif l0_st == 401 or t.get("requires_auth") or atk in _DERIVED_BIND_ATTACKS or pf in ("session_not_attached", "auth_setup_failed"):
            _push(u_chk, method=t.get("method"), high_priv=False)

    if isinstance(l0_rows, list):
        for ep in l0_rows:
            if isinstance(ep, dict) and ep.get("status") in (401, 403):
                u_chk, path_chk = _norm_ro(ep.get("url"), method=ep.get("method"))
                if u_chk and path_chk:
                    _push(u_chk, method=ep.get("method"), high_priv=bool(ep.get("status") == 403 or _DERIVED_HIGH_PRIV_PATH_RE.search(path_chk)))

    return (tier1 + [u2 for u2 in tier2 if contracts.url_path(u2) not in seen_t1])[:max_n]


_DERIVED_ROLE_CANDIDATES = ("admin", "operator", "superadmin", "root", "user")


def _derived_claim_variants(rundir, origin, *, limit=14):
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
            for bb_role in (state.get_origin_blackboard(rundir, origin).get("role_enums") or ()):
                if isinstance(bb_role, str) and bb_role.strip() and bb_role.strip() not in role_candidates:
                    role_candidates.insert(0, bb_role.strip())
        except Exception:                                         # noqa: BLE001
            pass
    role_candidates = role_candidates[:12]
    try:
        auth_ctx = auth.load(rundir)
    except Exception:                                             # noqa: BLE001
        auth_ctx = None
    if isinstance(auth_ctx, dict):
        for ident in auth_ctx.get("identities") or ():
            if not isinstance(ident, dict):
                continue
            iid = str(ident.get("identity_id") or "").strip()
            id_origin = contracts.url_origin(ident.get("origin") or auth_ctx.get("origin") or "")
            if not iid or iid == "anonymous" or (id_origin and id_origin != origin):
                continue
            claims = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
            role, extra = str(claims.get("role") or "").strip(), {"uid": claims.get("uid"), "team": claims.get("team")}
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
    req = request_fn or _isolated_request
    base = baseline if baseline is not None else _derived_probe_baseline(url, request_fn=req, timeout=timeout)
    if base is None or getattr(base, "status_code", None) not in (401, 403):
        return None, base
    try:
        resp = req("GET", url, headers=dict(headers or {}), timeout=timeout, allow_redirects=False)
    except Exception:                                             # noqa: BLE001
        return None, base
    st = getattr(resp, "status_code", None)
    if not isinstance(st, int) or not (200 <= st < 300):
        return None, base
    r_txt = (getattr(resp, "text", None) or "").strip()
    if r_txt and r_txt == (getattr(base, "text", None) or "").strip():
        return None, base
    hdrs = {str(k).lower(): v for k, v in (getattr(resp, "headers", None) or {}).items()}
    try:
        usable, _ = evidence_assert.auth_content_usable(getattr(resp, "text", None) or "", str(hdrs.get("content-type") or ""))
    except Exception:                                             # noqa: BLE001
        usable = False
    return (resp, base) if usable else (None, base)


def opportunistic_passive_enabled() -> bool:
    return os.environ.get("FX_L2_OPPORTUNISTIC_PASSIVE", "1").strip() != "0"


def _strip_url_query_fragment(url: str) -> str:
    try:
        sp = urllib.parse.urlsplit(str(url or "").strip())
        if sp.scheme and sp.netloc:
            return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
    except ValueError:
        pass
    return str(url or "").strip()


def _persist_opportunistic_finding(rundir, fnd: dict, att_rec: dict) -> dict:
    redacted_f = auth.redact(fnd)
    redacted_a = auth.redact(att_rec)
    with _STATE_LOCK:
        state.update(rundir, "l2_findings", lambda cur, _f=redacted_f: _apply_l2_finding_dedup(list(cur or []), _f), default=[])
        state.update(rundir, "l2_attempts", lambda cur, _a=redacted_a: list(cur or []) + [_a], default=[])
    return redacted_f


def _harvest_opportunistic_verbose_errors(rundir, task, log_path, attempts=None, *, target_origin: str = "") -> list[dict]:
    if not opportunistic_passive_enabled() or not rundir or not isinstance(task, dict):
        return []
    src_attack = str(task.get("attack") or "").strip().lower()
    norm_origin = contracts.url_origin(str(target_origin or task.get("endpoint") or "").strip())
    if src_attack == "verbose_error" or not norm_origin:
        return []

    candidates: list[tuple[str, str, int, str, str, str]] = []
    if isinstance(log_path, str) and log_path and os.path.isfile(log_path):
        try:
            records = state.read_jsonl_with_lineno(log_path)
        except Exception:                                         # noqa: BLE001
            records = []
        seen_log_url = 0
        for lineno, rec in records:
            if seen_log_url >= 16:
                break
            if not isinstance(rec, dict) or rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            seen_log_url += 1
            rh_raw = rec.get("result_head")
            rh_d = rh_raw if isinstance(rh_raw, dict) else (_decode_rec_head(rec) if isinstance(rh_raw, str) and rh_raw else {})
            if not isinstance(rh_d, dict):
                rh_d = {}
            st = rh_d.get("status")
            req_url = str(rec.get("url") or rh_d.get("final_url") or "").strip()
            if not isinstance(st, int) or isinstance(st, bool) or st < 400 or not req_url or contracts.url_origin(req_url) != norm_origin:
                continue
            body_text = rec["evidence_body"] if isinstance(rec.get("evidence_body"), str) and rec["evidence_body"].strip() else (rh_d["body_head"] if isinstance(rh_d.get("body_head"), str) and rh_d["body_head"].strip() else "")
            if body_text:
                candidates.append((
                    str(rec.get("method") or "GET").strip().upper() or "GET", req_url, st, body_text,
                    state.normalize_evidence_ref(rundir, log_path, lineno),
                    str(rec.get("identity_used") or rh_d.get("identity_used") or "anonymous"),
                ))

    if not candidates and isinstance(attempts, list):
        for att in attempts[:16]:
            if not isinstance(att, dict):
                continue
            st = att.get("status")
            req_d = att.get("request") if isinstance(att.get("request"), dict) else {}
            req_url = str(req_d.get("url") or att.get("url") or task.get("endpoint") or "").strip()
            body_text = str(att.get("response_short") or "")
            if isinstance(st, int) and not isinstance(st, bool) and st >= 400 and req_url and contracts.url_origin(req_url) == norm_origin and body_text.strip():
                candidates.append((
                    str(req_d.get("method") or att.get("method") or task.get("method") or "GET").strip().upper() or "GET",
                    req_url, st, body_text, str(att.get("evidence_ref") or ""), str(att.get("identity_used") or "anonymous"),
                ))

    existing_reasons: set[tuple[str, str]] = set()
    try:
        for ex_f in (state.read(rundir, "l2_findings") or ()):
            if isinstance(ex_f, dict) and str(ex_f.get("attack") or "") == "verbose_error":
                ex_orig, ex_rsn = contracts.url_origin(str(ex_f.get("endpoint") or "")) or "", str(ex_f.get("assert_reason") or "").strip()
                if ex_orig and ex_rsn:
                    existing_reasons.add((ex_orig, ex_rsn))
    except Exception:                                             # noqa: BLE001
        pass

    harvested, seen_ep_key = [], set()
    for req_method, req_url, st, body_text, ev_ref, actor_id in candidates:
        clean_ep = _strip_url_query_fragment(req_url) or req_url
        if (req_method, clean_ep) in seen_ep_key:
            continue
        try:
            verdict = evidence_assert.assess_evidence("verbose_error", body_text, json.dumps({"method": req_method, "url": req_url}, ensure_ascii=False), st, "")
        except Exception:                                         # noqa: BLE001
            continue
        if not (isinstance(verdict, dict) and verdict.get("passed") and verdict.get("supported") and verdict.get("tier") == evidence_assert.TIER_T3):
            continue
        reason = str(verdict.get("reason") or "").strip()
        if reason and (norm_origin, reason) in existing_reasons:
            continue
        seen_ep_key.add((req_method, clean_ep))
        if reason:
            existing_reasons.add((norm_origin, reason))
        tid = str(task.get("task_id") or "")
        fnd = {
            "task_id": tid, "endpoint": clean_ep, "attack": "verbose_error", "source_task_attack": src_attack,
            "title": f"详细报错信息泄露：{clean_ep}"[:220], "model_evidence": body_text[:600],
            "request": {"method": req_method, "url": req_url}, "identity_used": actor_id,
            "response_short": f"{st} · {body_text[:400]}", "evidence_ref": ev_ref,
            "assert_passed": True, "assert_supported": True, "assert_reason": reason,
            "tier": evidence_assert.TIER_T3, "confidence": "confirmed",
            "proposition": dict(verdict.get("proposition") or {}), "missing": [], "outputs": {},
        }
        att_rec = {
            "task_id": tid, "attempt_no": 1, "identity_used": actor_id,
            "request": {"method": req_method, "url": req_url}, "response_short": f"{st} · {body_text[:200]}",
            "response_length": len(body_text), "status": st, "assert_passed": True, "assert_supported": True,
            "assert_reason": reason, "assert_state": "passed", "evidence_ref": ev_ref,
            "source": "harness:opportunistic_verbose_error",
        }
        try:
            harvested.append(_persist_opportunistic_finding(rundir, fnd, att_rec))
        except Exception:                                         # noqa: BLE001
            continue
    return harvested


def _sweep_late_oob_hits(rundir, listener) -> list[dict]:
    if os.environ.get("FX_OOB_LATE_SWEEP", "1").strip() == "0" or not rundir or listener is None or not hasattr(listener, "list_unclaimed_hits"):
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
        all_refs = [r for r in dict.fromkeys((oob_ref, str(p_meta.get("probe_ref") or "").strip())) if r]
        atk = str(p_meta.get("attack") or "ssrf").strip().lower() or "ssrf"
        ident_used = str(p_meta.get("identity_used") or "anonymous").strip() or "anonymous"
        ep = str(p_meta.get("endpoint") or "").strip()
        meth = str(p_meta.get("method") or "GET").strip().upper() or "GET"
        tid = str(p_meta.get("task_id") or item.get("task_id") or "").strip()
        req_meta = p_meta.get("request") if isinstance(p_meta.get("request"), dict) else {"method": meth, "url": ep}
        hit_cnt = int(item.get("hit_count") or len(ev_refs_hit))
        oob_obs = {"hit": True, "hit_count": hit_cnt, "token": str(item.get("token") or ""), "task_id": tid, "evidence_ref": oob_ref}
        try:
            verdict = evidence_assert.assess_evidence("ssrf", "", json.dumps(req_meta, ensure_ascii=False), 200, "", context={"oob_observation": oob_obs})
        except Exception:                                         # noqa: BLE001
            continue
        if not (isinstance(verdict, dict) and verdict.get("passed") and verdict.get("supported") and verdict.get("tier") == evidence_assert.TIER_T3):
            continue
        raw_rsn = str(verdict.get("reason") or "延迟带外回调确认")
        if atk != "ssrf":
            raw_rsn = raw_rsn.replace("确认 SSRF", f"确认 {atk.upper()}")
        resp_short = f"OOB callback hit_count={hit_cnt}"
        fnd = {
            "task_id": tid, "endpoint": ep, "method": meth, "attack": atk,
            "title": f"{atk.upper()} 延迟带外回调确认：{ep}"[:220],
            "model_evidence": f"延迟异步 OOB 回调命中 {hit_cnt} 次（{oob_ref}）",
            "request": req_meta, "identity_used": ident_used, "response_short": resp_short,
            "evidence_ref": oob_ref, "evidence_refs": all_refs, "assert_passed": True, "assert_supported": True,
            "assert_reason": raw_rsn, "tier": evidence_assert.TIER_T3, "confidence": "confirmed",
            "source": "harness:oob_late_sweep", "proposition": dict(verdict.get("proposition") or {}),
            "missing": [], "outputs": {},
        }
        att_rec = {
            "task_id": tid, "attempt_no": 1, "identity_used": ident_used, "request": req_meta,
            "response_short": resp_short, "status": 200, "assert_passed": True, "assert_supported": True,
            "assert_reason": raw_rsn, "assert_state": "passed", "evidence_ref": oob_ref,
            "evidence_refs": all_refs, "source": "harness:oob_late_sweep",
        }
        try:
            redacted_f = _persist_opportunistic_finding(rundir, fnd, att_rec)
            if hasattr(listener, "mark_token_claimed"):
                listener.mark_token_claimed(str(item.get("token") or ""))
            recovered.append(redacted_f)
        except Exception:                                         # noqa: BLE001
            continue
    return recovered


def _harvest_check_jwt_weak_secrets(rundir, log_path, target_origin, *, source_task_id: str = "") -> int:
    if not rundir or not isinstance(log_path, str) or not log_path or not os.path.isfile(log_path):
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
            if isinstance(args_d, dict) and isinstance(args_d.get("url"), str) and args_d["url"].strip() and contracts.url_origin(args_d["url"].strip()) != norm_origin:
                continue
            rh_raw = rec.get("result_head")
            if isinstance(rh_raw, dict):
                rh_d = rh_raw
            elif isinstance(rh_raw, str) and rh_raw:
                rh_d = _decode_rec_head(rec)
                if "weak_secret" not in rh_d and (m_ws := re.search(r'"weak_secret"\s*:\s*"([^"\\]{1,200})"', rh_raw)):
                    rh_d["weak_secret"] = m_ws.group(1)
            else:
                rh_d = {}
            ws = rh_d.get("weak_secret") if isinstance(rh_d, dict) else None
            ws_clean = ws.strip() if isinstance(ws, str) else ""
            if not ws_clean or ws_clean.startswith("<") or state.is_derived_placeholder_value(ws_clean):
                continue
            before_n = len(state.list_derived_artifacts(rundir, origin=norm_origin, kind="jwt_secret"))
            state.record_derived_artifact(
                rundir,
                {"kind": "jwt_secret", "name": "check_jwt_weak_secret", "value": ws_clean, "origin": norm_origin, "source_ref": state.normalize_evidence_ref(rundir, log_path, lineno), "source_task_id": str(source_task_id or "")[:64]},
                target_origin=norm_origin,
            )
            after_n = len(state.list_derived_artifacts(rundir, origin=norm_origin, kind="jwt_secret"))
            saved += max(1, after_n - before_n)
        except Exception:                                         # noqa: BLE001
            continue
    return saved


def _forge_asymmetric_jwt(pem_text: str, claims: dict | None = None) -> tuple[str | None, str]:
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
            h_seg = _b64u(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
            p_seg = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            sig = priv_key.sign(f"{h_seg}.{p_seg}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
            return f"{h_seg}.{p_seg}.{_b64u(sig)}", "RS256"
        if isinstance(priv_key, ec.EllipticCurvePrivateKey):
            ksize = int(getattr(priv_key.curve, "key_size", 256) or 256)
            alg, h_alg, coord_len = ("ES256", hashes.SHA256(), 32) if ksize <= 256 else (("ES384", hashes.SHA384(), 48) if ksize <= 384 else ("ES512", hashes.SHA512(), 66))
            h_seg = _b64u(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
            p_seg = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            r_int, s_int = asym_utils.decode_dss_signature(priv_key.sign(f"{h_seg}.{p_seg}".encode("ascii"), ec.ECDSA(h_alg)))
            return f"{h_seg}.{p_seg}.{_b64u(r_int.to_bytes(coord_len, 'big') + s_int.to_bytes(coord_len, 'big'))}", alg
    except Exception:                                             # noqa: BLE001
        return None, "sign_failed"
    return None, "unsupported_private_key_type"


_DERIVED_LOGIN_ROUTE_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|logon|auth(?:/login|/signin|/token|/session)?|session|token)(?:/|\.[A-Za-z0-9]{1,5}|$)",
    re.I,
)
_DERIVED_LOGIN_EXCLUDE_RE = re.compile(
    r"(?:^|/)(?:logout|signout|sign-out|revoke|register|signup|sign-up|forgot|reset|refresh)(?:/|\.[A-Za-z0-9]{1,5}|$)",
    re.I,
)
_SAFE_COOKIE_NAME_RE = re.compile(r"\A[A-Za-z0-9_.\-]{1,64}\Z")


def _discover_derived_login_candidates(rundir, origin: str, tasks=None, *, require_scope_check: bool = False, limit: int = 3) -> list[dict]:
    if not origin:
        return []
    primary, secondary_get, seen_primary, seen_get = [], [], set(), set()

    def _consider(raw_u, method: str = "POST", *, body_params=(), req_ct: str = "", explicit_login: bool = False):
        if not isinstance(raw_u, str) or not raw_u.strip():
            return
        s = raw_u.strip()
        if contracts.has_ambiguous_url_syntax(s) or contracts.has_placeholders(s):
            return
        u = tools.normalize_url(s)
        if not u or contracts.url_origin(u) != origin or not auth._urllib3_origin_matches(u, origin):
            return
        if require_scope_check or tools.SCOPE_HOSTS:
            try:
                tools.check_scope(u)
            except Exception:                                     # noqa: BLE001
                return
        u_path = contracts.url_path(u)
        if contracts.STATIC_EXT_RE.search(u_path) or _DERIVED_LOGIN_EXCLUDE_RE.search(u_path):
            return
        if not explicit_login and not _DERIVED_LOGIN_ROUTE_RE.search(u_path):
            return
        m_up = str(method or "POST").strip().upper()
        item = {"url": u, "body_params": contracts.sanitize_param_names(body_params or (), max_items=8), "content_type": str(req_ct or "").split(";")[0].strip().lower()}
        if m_up == "POST" and u not in seen_primary:
            seen_primary.add(u)
            primary.append(item)
        elif m_up == "GET" and re.search(r"(?:^|/)(?:login|signin|sign-in|logon)(?:\.[A-Za-z0-9]{1,5})?$", u_path, re.I) and u not in seen_primary and u not in seen_get:
            seen_get.add(u)
            secondary_get.append(item)

    if rundir:
        for loader in (auth.load, auth.load_seed):
            try:
                a_obj = loader(rundir)
            except Exception:                                     # noqa: BLE001
                a_obj = None
            if isinstance(a_obj, dict):
                for ident in (a_obj.get("identities") or a_obj.get("accounts") or ()):
                    if isinstance(ident, dict) and isinstance(ident.get("login"), dict):
                        lcfg = ident["login"]
                        _consider(
                            lcfg.get("url"), str(lcfg.get("method") or "POST"),
                            body_params=list(lcfg["fields"].keys()) if isinstance(lcfg.get("fields"), dict) else (),
                            req_ct="application/json" if lcfg.get("encoding") == "json" else "", explicit_login=True,
                        )
    for t in (tasks if isinstance(tasks, (list, tuple)) else ()):
        if isinstance(t, dict):
            rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
            _consider(t.get("endpoint"), str(t.get("method") or rc.get("method") or "GET"), body_params=rc.get("body_params") or (), req_ct=str(rc.get("content_type") or ""))
    if rundir:
        try:
            l0_rows = state.read(rundir, "l0")
        except Exception:                                         # noqa: BLE001
            l0_rows = None
        for ep in (l0_rows if isinstance(l0_rows, list) else ()):
            if isinstance(ep, dict):
                rc = ep.get("request_contract") if isinstance(ep.get("request_contract"), dict) else {}
                _consider(ep.get("url"), str(ep.get("method") or rc.get("method") or "GET"), body_params=ep.get("body_params") or rc.get("body_params") or (), req_ct=str(ep.get("request_content_type") or rc.get("content_type") or ""))
        try:
            bb_routes = state.get_origin_blackboard(rundir, origin).get("discovered_routes") or ()
        except Exception:                                         # noqa: BLE001
            bb_routes = ()
        for dr in bb_routes:
            if isinstance(dr, dict):
                _consider(dr.get("url"), str(dr.get("method") or "GET"), body_params=dr.get("body_params") or (), req_ct=str(dr.get("request_content_type") or ""))

    return (primary + [it for it in secondary_get if it["url"] not in seen_primary])[:max(1, int(limit or 3))]


def _collect_derived_cookie_names(rundir, origin: str, *, hint_name: str = "", limit: int = 4) -> list[str]:
    names, seen = [], set()

    def _add(raw_n) -> None:
        if isinstance(raw_n, str):
            cn = raw_n.split("=", 1)[0].strip()
            if cn and _SAFE_COOKIE_NAME_RE.fullmatch(cn) and cn not in seen:
                seen.add(cn)
                names.append(cn)

    if hint_name:
        hl = hint_name.strip()
        if _SAFE_COOKIE_NAME_RE.fullmatch(hl) and hl.lower() not in ("session_cookie", "cookie_token", "cookie", "secret", "set-cookie") and not hl.isupper():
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
                        for bk in ("set_cookies", "weak_cookies"):
                            raw_b = hdr_obj.get(bk)
                            if isinstance(raw_b, list):
                                for it in raw_b:
                                    _add((it.get("name") or it.get("cookie_name")) if isinstance(it, dict) else (it.split(";", 1)[0] if isinstance(it, str) else None))
                            elif isinstance(raw_b, dict):
                                for k in raw_b:
                                    _add(k)
                        for ptr in (hdr_obj.get("set_cookie_pointers") or ()):
                            if isinstance(ptr, dict):
                                for cn_p in (ptr["cookie_names"] if isinstance(ptr.get("cookie_names"), list) else ()):
                                    _add(cn_p)
                                _add(ptr.get("cookie_name") or ptr.get("name"))
        except Exception:                                         # noqa: BLE001
            pass
        try:
            for ck in (state.get_origin_blackboard(rundir, origin).get("state_cookies") or ()):
                if isinstance(ck, dict):
                    _add(ck.get("name"))
        except Exception:                                         # noqa: BLE001
            pass
    for common_cn in ("access_token", "token", "jwt", "auth_token", "session"):
        _add(common_cn)
    return names[:max(1, int(limit or 4))]


def _collect_derived_auth_headers(rundir, origin: str, *, include_api_defaults: bool = False, limit: int = 3) -> list[str]:
    raw_list: list[str] = []
    if rundir and origin:
        try:
            raw_list.extend(
                h.strip() for h in (state.get_origin_blackboard(rundir, origin).get("auth_headers") or ())
                if isinstance(h, str) and h.strip().lower() not in ("authorization", "cookie")
            )
        except Exception:                                         # noqa: BLE001
            pass
    if include_api_defaults:
        raw_list.extend(["X-API-Key", "X-Auth-Token"])
    out, seen_low = [], set()
    for h in contracts.sanitize_header_names(raw_list, max_items=12):
        hl = h.lower()
        if hl not in ("authorization", "cookie") and hl not in seen_low:
            seen_low.add(hl)
            out.append(h)
            if len(out) >= max(1, int(limit or 3)):
                break
    return out


def _audit_derived_probe(rundir, url, status, *, identity, artifact_kind, fingerprint, phase, body="", method="GET"):
    if not rundir:
        return
    try:
        _audit_harness_event(
            rundir, method=method, url=url, status=status, body=body,
            identity=identity, source="derived_artifact_verify", redact_body=True,
            extra={"phase": phase, "artifact_kind": artifact_kind, "artifact_fingerprint": str(fingerprint or "")[:16]},
        )
    except Exception:                                             # noqa: BLE001
        pass


def _bind_derived_identity_to_pending(rundir, identity_id, probe_urls, *, override_derived_for_paths: bool = False):
    if not identity_id or not isinstance(probe_urls, list):
        return 0
    probe_paths = {contracts.url_path(u) for u in probe_urls if isinstance(u, str) and contracts.url_origin(u)}
    bound = []

    def _mut(cur):
        bound.clear()
        out = []
        for t in cur or []:
            if not isinstance(t, dict):
                out.append(t)
                continue
            ep_in_probe = bool(probe_paths and contracts.url_path(str(t.get("endpoint") or "")) in probe_paths)
            if t.get("preferred_identity_id"):
                can_override = (
                    override_derived_for_paths and ep_in_probe and t.get("preferred_identity_id") != identity_id
                    and (t.get("derived_identity_bound") is True or t.get("reopened_by_derived_auth") is True)
                )
                if not can_override:
                    out.append(t)
                    continue
            atk = str(t.get("attack") or "").strip().lower()
            pf = str(t.get("primary_failure") or t.get("error") or "").strip().lower()
            if (
                t.get("status") != "pending" or atk in auth._AUTHZ_LOW_PRIV_ATTACKS
                or not (t.get("requires_auth") or t.get("reopened_by_derived_auth") or pf in ("auth_enforced", "session_not_attached", "auth_setup_failed") or ep_in_probe)
            ):
                out.append(t)
                continue
            bound.append(str(t.get("task_id") or ""))
            out.append(dict(t, preferred_identity_id=identity_id, derived_identity_bound=True))
        return out

    try:
        state.update(rundir, "l1", _mut, default=[])
    except Exception:                                             # noqa: BLE001
        return 0
    return len(bound)


def _auto_verify_derived_artifacts(rundir, target_origin, *, tasks=None, request_fn=None, max_probes=3, max_total_probes=30):
    """任务执行前消费 derived_artifacts：主动试登/声明式多载体验签/alg:none 重放 → 写回身份池 → 绑定并重开受阻任务。"""
    summary = {"enabled": True, "probed": 0, "registered_ids": [], "skipped": [], "errors": []}
    if os.environ.get("FX_DERIVED_AUTH_AUTO", "1") == "0":
        summary.update(enabled=False, skipped=["disabled"])
        return summary
    if not (origin := contracts.url_origin(target_origin or "")):
        summary["skipped"].append("invalid_target_origin")
        return summary
    try:
        raw_artifacts = state.list_derived_artifacts(rundir, origin=origin)
    except Exception as exc:                                      # noqa: BLE001
        summary["errors"].append(f"load_derived_artifacts:{type(exc).__name__}")
        return summary
    if not (artifacts := [a for a in (raw_artifacts or ()) if isinstance(a, dict) and contracts.url_origin(str(a.get("origin") or "")) == origin]):
        summary["skipped"].append("no_derived_artifacts")
        return summary
    eff_tasks = tasks
    if eff_tasks is None and rundir:
        try:
            eff_tasks = l1_r if isinstance((l1_r := state.read(rundir, "l1")), list) else None
        except Exception:                                         # noqa: BLE001
            eff_tasks = None

    by_kind: dict[str, list[dict]] = {k: [] for k in ("credential_pair", "jwt_secret", "private_key", "bearer_jwt", "cookie", "api_key")}
    unsupported = []
    for a in artifacts:
        kl = str(a.get("kind") or "").lower()
        (by_kind["cookie"] if kl in ("session_cookie", "cookie_token") else (by_kind[kl] if kl in by_kind else unsupported)).append(a)
    if not any(by_kind.values()):
        summary["skipped"].append("no_verifiable_artifact_kind")
        return summary

    urls = [u for u in _derived_probe_urls(rundir, origin, eff_tasks, limit=max(1, int(max_probes or 3))) if contracts.url_origin(u) == origin and auth._urllib3_origin_matches(u, origin)]
    login_cands = _discover_derived_login_candidates(rundir, origin, eff_tasks, require_scope_check=(request_fn is None), limit=3) if by_kind["credential_pair"] else []
    if not urls and not login_cands:
        summary["skipped"].append("no_probe_endpoint")
        return summary

    ckpt = state.read(rundir, "checkpoint")
    verified_map = dict(ckpt["derived_verified_artifacts"]) if isinstance(ckpt, dict) and isinstance(ckpt.get("derived_verified_artifacts"), dict) else {}
    probe_urls, registrations, reg_pairs, reopened_ids_all = [], [], [], []
    req_exec, baseline_cache = (request_fn or _isolated_request), {}

    def _baseline_for(u):
        if u not in baseline_cache:
            baseline_cache[u] = _derived_probe_baseline(u, request_fn=request_fn) if (contracts.url_origin(u) == origin and auth._urllib3_origin_matches(u, origin)) else None
        return baseline_cache[u]

    def _register(spec, fingerprint, kind, url, *, carrier="bearer"):
        try:
            reg = auth.register_derived_identity(rundir, spec, target_origin=origin, reopen_blocked=True)
        except Exception as exc:                                  # noqa: BLE001
            summary["errors"].append(f"register:{kind}:{type(exc).__name__}")
            return None
        if not reg.get("ok") or not (iid := str(spec.get("identity_id") or "")):
            summary["errors"].append(f"register:{kind}:not_ok")
            return None
        reopened_ids_all.extend(r for r in (reg.get("reopened_task_ids") or ()) if isinstance(r, str) and r and r not in reopened_ids_all)
        verified_map[str(fingerprint or "")] = {"identity_id": iid, "kind": kind, "carrier": carrier, "probe_url": url, "verified_at": state.now()}
        registrations.append(iid)
        if url:
            reg_pairs.append((iid, url))
        summary["registered_ids"].append(iid)
        return iid

    _apply_carrier_to_spec = lambda spec, ck, cn, tv: (spec.update({"bearer": tv} if ck == "bearer" else ({"cookies": [{"name": cn, "value": tv, "path": "/"}]} if ck == "cookie" else ({"headers": {cn: tv}} if ck == "header" else {}))) or spec)

    if by_kind["credential_pair"]:
        if not login_cands:
            summary["skipped"].append("credential_pair:no_login_endpoint")
        else:
            dedup_creds, seen_up = [], set()
            for art in by_kind["credential_pair"]:
                if contracts.url_origin(str(art.get("origin") or "")) != origin:
                    summary["skipped"].append("credential_pair:cross_origin")
                    continue
                fp, raw_meta = str(art.get("fingerprint") or ""), (art.get("meta") if isinstance(art.get("meta"), dict) else {})
                raw_u, raw_p = (raw_meta["username"] if isinstance(raw_meta.get("username"), str) and raw_meta["username"].strip() else art.get("name")), art.get("value")
                if not isinstance(raw_u, str) or not isinstance(raw_p, str):
                    summary["errors"].append("credential_pair:invalid_type")
                elif not (u_s := raw_u.strip()) or not (p_s := raw_p.strip()) or state.is_derived_placeholder_value(u_s) or state.is_derived_placeholder_value(p_s) or any(ch in u_s or ch in p_s for ch in ("\r", "\n", "\x00")) or len(u_s) > 128 or len(p_s) > 512:
                    summary["skipped"].append("credential_pair:placeholder_or_empty")
                elif (fp and fp in verified_map) or (cred_key := f"cred:{hashlib.sha256(u_s.encode('utf-8')).hexdigest()[:8]}:{fp}") in verified_map:
                    summary["skipped"].append(f"credential_pair:already_verified:{fp or '?'}")
                elif (u_s, p_s) not in seen_up and len(dedup_creds) < 4:
                    seen_up.add((u_s, p_s))
                    dedup_creds.append((u_s, p_s, cred_key))

            for u_s, p_s, cred_key in dedup_creds:
                if summary["probed"] >= max_total_probes:
                    summary["skipped"].append("probe_budget_exhausted")
                    break
                logged_in = False
                for lcand in login_cands:
                    login_url = lcand["url"]
                    if logged_in or summary["probed"] >= max_total_probes or contracts.url_origin(login_url) != origin or not auth._urllib3_origin_matches(login_url, origin):
                        continue
                    b_params, ct_hint = lcand.get("body_params") or [], str(lcand.get("content_type") or "")
                    u_fld = next((k for k in b_params if k.lower() in ("username", "email", "user", "login", "account")), "")
                    p_fld = next((k for k in b_params if k.lower() in ("password", "pass", "passwd", "pwd")), "")
                    def_uf = "email" if "@" in u_s else "username"
                    fps = list(dict.fromkeys([*([(u_fld, p_fld)] if (u_fld and p_fld) else []), (def_uf, "password"), ("email" if def_uf == "username" else "username", "password")]))
                    encs = ("form", "json") if ("form" in ct_hint or "urlencoded" in ct_hint) else ("json", "form")
                    for (uf, pf_k), enc in [(fps[0], encs[0]), (fps[0], encs[1]), *([(fps[1], encs[0])] if len(fps) > 1 else [])]:
                        if summary["probed"] >= max_total_probes:
                            summary["skipped"].append("probe_budget_exhausted")
                            break
                        summary["probed"] += 1
                        try:
                            pos_resp = req_exec("POST", login_url, timeout=8, allow_redirects=False, **({enc if enc == "json" else "data": {uf: u_s, pf_k: p_s}}))
                        except Exception:                         # noqa: BLE001
                            continue
                        _audit_derived_probe(rundir, login_url, getattr(pos_resp, "status_code", None), identity="derived:credential_pair", artifact_kind="credential_pair", fingerprint=cred_key, phase=f"credential_pair_login_{enc}", method="POST")
                        pos_ok, issued_tok, pos_cks, _ = l2_primitives._check_cred_login_response(pos_resp)
                        if not pos_ok:
                            continue
                        ver_url, sess_hdrs = "", {**({"Authorization": "Bearer " + issued_tok} if issued_tok else {}), **({"Cookie": "; ".join(f"{c['name']}={c['value']}" for c in pos_cks if c.get("name") and c.get("value"))} if pos_cks else {})}
                        for p_url in urls:
                            if summary["probed"] >= max_total_probes:
                                break
                            if getattr((base := _baseline_for(p_url)), "status_code", None) in (401, 403):
                                summary["probed"] += 1
                                v_resp, _ = _derived_probe_accepts(p_url, sess_hdrs, request_fn=request_fn, baseline=base)
                                _audit_derived_probe(rundir, p_url, getattr(v_resp if v_resp is not None else base, "status_code", None), identity="derived:credential_pair", artifact_kind="credential_pair", fingerprint=cred_key, phase="credential_pair_verify")
                                if v_resp is not None:
                                    ver_url = p_url
                                    break
                        neg_ok_ctrl = False
                        if not ver_url and summary["probed"] < max_total_probes:
                            summary["probed"] += 1
                            try:
                                neg_resp = req_exec("POST", login_url, timeout=8, allow_redirects=False, **({enc if enc == "json" else "data": {uf: u_s, pf_k: f"__parallax_invalid_{uuid.uuid4().hex[:10]}__"}}))
                                neg_ok_ctrl = not l2_primitives._check_cred_login_response(neg_resp)[0]
                                _audit_derived_probe(rundir, login_url, getattr(neg_resp, "status_code", None), identity="derived:credential_pair", artifact_kind="credential_pair", fingerprint=cred_key, phase="credential_pair_neg_control", method="POST")
                            except Exception:                     # noqa: BLE001
                                pass
                        if not ver_url and not neg_ok_ctrl:
                            continue
                        slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", u_s).strip("_")[:24] or "user"
                        spec_cred: dict = {"identity_id": f"derived-cred-{slug}-{cred_key.rsplit(':', 1)[-1][:8] or uuid.uuid4().hex[:6]}", "origin": origin, "username": u_s, "claims": {"sub": u_s}}
                        if issued_tok:
                            spec_cred["bearer"] = issued_tok
                            if isinstance((tc := _jwt_claims_and_alg_from_auth("Bearer " + issued_tok)[0]), dict) and isinstance(tc.get("role"), str) and tc["role"].strip():
                                spec_cred["role"] = spec_cred["claims"]["role"] = tc["role"].strip()
                        if pos_cks:
                            spec_cred["cookies"] = [{"name": c["name"], "value": c["value"], "path": "/"} for c in pos_cks if isinstance(c, dict) and c.get("name") and c.get("value")]
                        if ver_url:
                            probe_urls.append(ver_url)
                        _register(spec_cred, cred_key, "credential_pair", ver_url or login_url, carrier=("bearer" if issued_tok and not pos_cks else "cookie"))
                        logged_in = True
                        break
                if not logged_in:
                    summary["skipped"].append(f"credential_pair:not_accepted:{cred_key[-12:]}")

    if urls:
        claim_variants = _derived_claim_variants(rundir, origin)
        bearer_claims, seen_b, compact_claims, seen_c = [], set(), [], set()
        for cv in claim_variants:
            rs = str(cv.get("role") or "")
            if len(bearer_claims) < 6 and (rs not in seen_b or len(bearer_claims) < 5):
                seen_b.add(rs)
                bearer_claims.append(cv)
            if rs and rs not in seen_c and len(compact_claims) < 2:
                seen_c.add(rs)
                compact_claims.append(cv)
        compact_claims = compact_claims or claim_variants[:1]
        base_cookies, bb_hdrs, api_hdrs = _collect_derived_cookie_names(rundir, origin, limit=4), _collect_derived_auth_headers(rundir, origin, include_api_defaults=False, limit=3), _collect_derived_auth_headers(rundir, origin, include_api_defaults=True, limit=3)

        def _try_multi_carrier(make_token, *, kind, fingerprint, audit_identity, carriers_with_variants):
            for c_kind, c_name, c_variants in carriers_with_variants:
                for url in urls:
                    if getattr((base := _baseline_for(url)), "status_code", None) not in (401, 403):
                        continue
                    for claims in c_variants:
                        if summary["probed"] >= max_total_probes:
                            summary["skipped"].append("probe_budget_exhausted")
                            return None, None, None, None, None
                        if not isinstance((tok := make_token(claims)), str) or not tok.strip() or "\r" in tok or "\n" in tok:
                            continue
                        hdrs = {"Authorization": "Bearer " + tok} if c_kind == "bearer" else ({"Cookie": f"{c_name}={tok}"} if c_kind == "cookie" else {c_name: tok})
                        summary["probed"] += 1
                        resp, _ = _derived_probe_accepts(url, hdrs, request_fn=request_fn, baseline=base)
                        _audit_derived_probe(rundir, url, getattr(resp if resp is not None else base, "status_code", None), identity=audit_identity, artifact_kind=kind, fingerprint=fingerprint, phase=f"{kind}_{c_kind}_probe")
                        if resp is not None:
                            return url, claims, tok, c_kind, c_name
            return None, None, None, None, None

        jwt_c = [("bearer", "Authorization", bearer_claims), *[("cookie", cn, compact_claims) for cn in base_cookies], *[("header", hn, compact_claims) for hn in bb_hdrs]]
        tok_c = [("bearer", "Authorization", (None,)), *[("cookie", cn, (None,)) for cn in base_cookies], *[("header", hn, (None,)) for hn in bb_hdrs]]
        ak_c = [*[("header", hn, (None,)) for hn in api_hdrs], ("bearer", "Authorization", (None,)), *[("cookie", cn, (None,)) for cn in base_cookies]]
        _prep_pk = lambda pem_v: ((lambda claims, _p=pem_v: (_forge_asymmetric_jwt(_p, claims)[0] or "")), None) if (pr := _forge_asymmetric_jwt(pem_v, compact_claims[0] if compact_claims else None))[0] else (None, pr[1])
        carrier_specs = (
            ("jwt_secret", by_kind["jwt_secret"], "derived-jwt", "errors", False, lambda v: (lambda c, _s=v: _outputs.forge_jwt(_s, claims=c, alg="HS256"), None), lambda _a: jwt_c, "claims"),
            ("private_key", by_kind["private_key"], "derived-pk", "skipped", True, _prep_pk, lambda _a: jwt_c, "claims"),
            ("bearer_jwt", by_kind["bearer_jwt"], "derived-bearer", "errors", True, lambda v: (lambda _c, _t=v: _t, None), lambda _a: tok_c, "decode_jwt"),
            ("cookie", by_kind["cookie"], "derived-cookie", "errors", True, lambda v: (lambda _c, _t=v: _t, None), lambda a: [*[("cookie", cn, (None,)) for cn in _collect_derived_cookie_names(rundir, origin, hint_name=str(a.get("name") or ""), limit=4)], ("bearer", "Authorization", (None,)), *[("header", hn, (None,)) for hn in bb_hdrs]], "none"),
            ("api_key", by_kind["api_key"], "derived-apikey", "errors", True, lambda v: (lambda _c, _t=v: _t, None), lambda _a: ak_c, "none"),
        )
        for k_tag, items, id_pfx, empty_bkt, strip_v, prep_fn, carriers_fn, role_mode in carrier_specs:
            for art in items:
                akind, fp, raw_val = (str(art.get("kind") or "session_cookie").lower() if k_tag == "cookie" else k_tag), str(art.get("fingerprint") or ""), art.get("value")
                if not fp or fp in verified_map:
                    summary["skipped"].append(f"{akind}:already_verified:{fp or '?'}")
                elif not isinstance(raw_val, str) or not raw_val.strip():
                    summary[empty_bkt].append(f"{akind}:empty_value")
                elif (prep := prep_fn(raw_val.strip() if strip_v else raw_val))[0] is None:
                    summary["skipped"].append(f"{akind}:{prep[1]}:{fp or '?'}")
                else:
                    acc_url, acc_claims, tok_out, c_kind, c_name = _try_multi_carrier(prep[0], kind=akind, fingerprint=fp, audit_identity=f"derived:{akind}", carriers_with_variants=carriers_fn(art))
                    if not acc_url or not tok_out or not c_kind:
                        summary["skipped"].append(f"{akind}:not_accepted:{fp or '?'}")
                        continue
                    probe_urls.append(acc_url)
                    spec_d = _apply_carrier_to_spec({"identity_id": f"{id_pfx}-{fp[:10] or uuid.uuid4().hex[:8]}", "origin": origin}, c_kind, c_name, tok_out)
                    if role_mode == "claims":
                        spec_d.update(role=str((acc_claims or {}).get("role") or "admin"), claims={k: acc_claims[k] for k in ("sub", "role") if isinstance(acc_claims, dict) and k in acc_claims})
                    elif role_mode == "decode_jwt" and (role := str((_jwt_claims_and_alg_from_auth("Bearer " + tok_out)[0] or {}).get("role") or "").strip()):
                        spec_d.update(role=role, claims={"role": role})
                    _register(spec_d, fp, akind, acc_url, carrier=f"{c_kind}:{c_name}")

        algnone_key = f"alg_none:{origin}"
        if algnone_key in verified_map:
            summary["skipped"].append("jwt_alg_none:already_verified")
        elif summary["probed"] >= max_total_probes:
            summary["skipped"].append("probe_budget_exhausted")
        else:
            acc_url, acc_claims, tok_out, c_kind, c_name = _try_multi_carrier(lambda claims: _outputs.forge_jwt(None, claims=claims, alg="none"), kind="jwt_alg_none", fingerprint=algnone_key, audit_identity="derived:alg_none", carriers_with_variants=[("bearer", "Authorization", bearer_claims)])
            if acc_url and tok_out and c_kind:
                probe_urls.append(acc_url)
                _register(_apply_carrier_to_spec({"identity_id": "derived-alg-none", "origin": origin, "role": str((acc_claims or {}).get("role") or "admin"), "claims": {k: acc_claims[k] for k in ("sub", "role") if isinstance(acc_claims, dict) and k in acc_claims}}, c_kind, c_name, tok_out), algnone_key, "jwt_alg_none", acc_url, carrier=f"{c_kind}:{c_name}")
            else:
                summary["skipped"].append("jwt_alg_none:not_accepted")

    if unsupported:
        summary["skipped"].append(f"unsupported_kinds:{len(unsupported)}")
    if reopened_ids_all:
        summary["reopened_task_ids"] = list(reopened_ids_all)
    bind_ids = list(registrations) or [str(r["identity_id"]) for r in verified_map.values() if isinstance(r, dict) and r.get("identity_id")]
    bind_urls = list(probe_urls) if registrations else [*probe_urls, *(r["probe_url"] for r in verified_map.values() if isinstance(r, dict) and r.get("identity_id") and isinstance(r.get("probe_url"), str) and r["probe_url"])]
    if bind_ids:
        try:
            existing = {i.get("identity_id") for i in (auth.load(rundir) or {}).get("identities", []) if isinstance(i, dict)}
        except Exception:                                         # noqa: BLE001
            existing = set()
        bind_ids = [i for i in dict.fromkeys(bind_ids) if i in existing]
    if bind_ids:
        bound_total, claimed_paths = 0, set()
        for p_iid, p_url in reg_pairs:
            if p_iid in bind_ids and p_url and (p_path := contracts.url_path(p_url)) not in claimed_paths:
                claimed_paths.add(p_path)
                bound_total += _bind_derived_identity_to_pending(rundir, p_iid, [p_url], override_derived_for_paths=True)
        bound = max(bound_total + _bind_derived_identity_to_pending(rundir, bind_ids[0], bind_urls), len(reopened_ids_all))
        summary["bound_task_count"] = bound
        try:
            state.update_checkpoint(rundir, derived_verified_artifacts=verified_map, derived_bound_task_count=bound, derived_bound_identity=bind_ids[0])
        except Exception:                                         # noqa: BLE001
            pass
    elif registrations:
        try:
            state.update_checkpoint(rundir, derived_verified_artifacts=verified_map)
        except Exception:                                         # noqa: BLE001
            pass
    return summary


_INCREMENTAL_RECON_MAX_REQUESTS = 30
_INCREMENTAL_RECON_MAX_TASKS = 12
_INCREMENTAL_PATH_SKIP_EXT = frozenset({".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp", ".mp4", ".mp3", ".avi", ".pdf", ".zip"})
_INCREMENTAL_UNSAFE_PATH_RE = re.compile(r"(?:^|/)(?:delete|remove|destroy|drop|purge|truncate|logout|signout|revoke|cancel|reset|deactivate|disable|restore|shutdown|reboot)(?:/|$)", re.I)
_INCREMENTAL_QUOTED_PATH_RE = re.compile(r"""(["'`])(/[A-Za-z0-9_\-./~%?=&@!]{1,180})\1""")
_INCREMENTAL_HTML_ATTR_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'<>\s]{1,240})["']""", re.I)


def incremental_recon_enabled() -> bool:
    return os.environ.get("FX_L2_INCREMENTAL_RECON", "1").strip() != "0"


def incremental_recon_budget_allows(budget_policy) -> bool:
    if budget_policy is None or not getattr(budget_policy, "enabled", False):
        return True
    try:
        min_sec = max(0.0, float(os.environ.get("FX_L2_INCREMENTAL_RECON_MIN_REMAINING_SEC", "180")))
    except (TypeError, ValueError):
        min_sec = 180.0
    try:
        return float(budget_policy.remaining()) >= min_sec
    except Exception:                                             # noqa: BLE001
        return False

def _recon_rank_and_principal(ident) -> tuple[int, tuple[str, str, str]]:
    if not isinstance(ident, dict):
        return 4, ("", "", "")
    try:
        resolved = r if isinstance((r := auth.resolve_principal(ident)), dict) else {}
    except Exception:                                             # noqa: BLE001
        resolved = {}
    claims, sess = _safe_claims_dict(ident), (ident.get("session") if isinstance(ident.get("session"), dict) else {})
    echo = sess.get("claims_echo") if isinstance(sess.get("claims_echo"), dict) else {}
    role = str(resolved.get("role") or claims.get("role") or echo.get("role") or "").strip()
    subject = next((str(val).strip().lower() for src in (resolved, claims, echo, ident) for k in ("sub", "email", "username", "user", "account", "user_id", "uid", "id") if (val := src.get(k)) is not None and str(val).strip()), str(ident.get("identity_id") or "").strip().lower())
    return _l0._identity_role_rank(role, str(ident.get("identity_id") or "")), (subject, role.lower(), str(resolved.get("team") or claims.get("team") or echo.get("team") or "").strip().lower())

def _initial_recon_baseline(auth_ctx, origin) -> tuple[int, set[tuple[str, str, str]]]:
    target_origin, identities = contracts.url_origin(str(origin or "")), (auth_ctx.get("identities") if isinstance(auth_ctx, dict) else None)
    if not target_origin or not isinstance(identities, list):
        return 4, set()
    ver = [i for i in identities if isinstance(i, dict) and contracts.url_origin(str(i.get("origin") or auth_ctx.get("origin") or "")) == target_origin and i.get("source") not in ("derived-artifact", "human-hot-inject") and i.get("verification_failed") is not True and not (isinstance(i.get("verified"), dict) and i["verified"].get("ok") is False) and auth._is_verified_record(i.get("verified"))]
    if not (pool := ([i for i in ver if i.get("l0_auth_crawled") is True] or ver)):
        return 4, set()
    rp = [_recon_rank_and_principal(i) for i in pool]
    return min(r for r, _ in rp), {pk for r, pk in rp if r <= 1}

def select_incremental_recon_candidate(auth_ctx, origin, new_ids, *, initial_min_role_rank: int, initial_high_priv_principals: set | None = None, done_ids: set | None = None, derived_done_origins: set | None = None):
    target_origin, identities = contracts.url_origin(str(origin or "")), (auth_ctx.get("identities") if isinstance(auth_ctx, dict) else None)
    new_id_set = {str(x).strip() for x in (new_ids or ()) if str(x).strip()}
    if not target_origin or not isinstance(identities, list) or not new_id_set:
        return None
    done_set, derived_origins = (done_ids if isinstance(done_ids, set) else set()), (derived_done_origins if isinstance(derived_done_origins, set) else set())
    init_hp = initial_high_priv_principals if isinstance(initial_high_priv_principals, (set, frozenset)) else set()
    cands = []
    for ident in identities:
        if isinstance(ident, dict) and (iid := str(ident.get("identity_id") or "").strip()) and iid in new_id_set and iid not in done_set and contracts.url_origin(str(ident.get("origin") or auth_ctx.get("origin") or "")) == target_origin and ident.get("verification_failed") is not True and not (isinstance(ident.get("verified"), dict) and ident["verified"].get("ok") is False):
            src = ident.get("source")
            if auth._is_verified_record(ident.get("verified")) or src in ("derived-artifact", "human-hot-inject"):
                rank, pk = _recon_rank_and_principal(ident)
                if rank < initial_min_role_rank or (src == "derived-artifact" and rank <= 1 and target_origin not in derived_origins and pk not in init_hp):
                    cands.append((rank, iid, ident))
    return min(cands, key=lambda x: (x[0], x[1])) if cands else None

def _incremental_extract_routes(body: str, page_url: str, origin: str, *, ctype: str = "") -> list[dict]:
    routes, seen, text, origin_n = [], set(), str(body or "")[:512000], contracts.url_origin(str(origin or ""))
    if not text or not origin_n:
        return routes
    def _add(method, url, *, query_params=(), body_params=(), param_types=None, req_ct="", json_like=False, graphql_op=None):
        if not isinstance(url, str) or not (raw_u := url.strip()) or "\\" in raw_u or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_u):
            return
        try:
            abs_u = urllib.parse.urljoin(origin_n + "/", raw_u)
        except ValueError:
            return
        meth = str(method or "GET").strip().upper()
        if contracts.url_origin(abs_u) != origin_n or contracts.has_placeholders(abs_u) or meth not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            return
        sp = urllib.parse.urlsplit(abs_u)
        q_keys = list(dict.fromkeys([str(k) for k, _ in urllib.parse.parse_qsl(sp.query, keep_blank_values=True) if k] + contracts.sanitize_param_names(query_params or (), max_items=16)))
        norm_u = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", sp.query, ""))
        if (key := (meth, contracts.url_path(norm_u), tuple(q_keys))) not in seen:
            seen.add(key)
            routes.append({"url": norm_u, "method": meth, "query_params": q_keys, "body_params": contracts.sanitize_param_names(body_params or (), max_items=16), "param_types": contracts.sanitize_param_types(param_types or {}), "request_content_type": str(req_ct or "")[:64], "json_like": bool(json_like or "json" in str(req_ct or "").lower()), "graphql_op": graphql_op if isinstance(graphql_op, dict) else None, "source": "incremental_recon"})
    if urllib.parse.urlsplit(str(page_url or "")).path.lower().endswith((".js", ".mjs")) or any(t in str(ctype or "").lower() for t in ("javascript", "ecmascript")) or bool((hd := text[:1500].lstrip()) and re.match(r"(?i)(?:import\s|export\s|const\s|let\s|var\s|function\s|\(function|!function|webpack)", hd) and any(k in text[:200000] for k in ("fetch(", "axios", "/api/"))):
        try:
            for rec in _l0._source_endpoints(text, page_url)[:160]:
                if isinstance(rec, dict) and (dpath := str(rec.get("declared_path") or "").strip()):
                    _add(rec.get("method") or "GET", urllib.parse.urljoin(origin_n + "/", dpath), query_params=rec.get("query_params") or (), body_params=rec.get("body_params") or (), param_types=rec.get("param_types") or {}, req_ct=rec.get("request_content_type") or "", graphql_op=rec.get("graphql_op"))
            for cu in _l0.discover_lazy_chunk_urls(text, page_url, html_bodies=()):
                _add("GET", cu)
        except Exception:                                         # noqa: BLE001
            pass
    for m in _INCREMENTAL_HTML_ATTR_RE.finditer(text):
        if (ref := str(m.group(1) or "").strip()) and not ref.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
            _add("GET", urllib.parse.urljoin(page_url, ref))
    for m in _INCREMENTAL_QUOTED_PATH_RE.finditer(text):
        if (raw_p := str(m.group(2) or "").strip()) and not raw_p.startswith("//") and not any(ch in raw_p for ch in "{}$<>:\\"):
            _add("GET", urllib.parse.urljoin(page_url, raw_p))
    for pv in contracts.paths_from_value(text[:4000], limit=32, allowed_origin=origin_n):
        if not contracts.has_placeholders(pv):
            _add("GET", pv)
    return routes

def run_incremental_recon(rundir, target_origin, identity_record, *, budget_policy=None, max_requests: int = _INCREMENTAL_RECON_MAX_REQUESTS, max_tasks: int = _INCREMENTAL_RECON_MAX_TASKS, scope_ports=None, profile: str = "blackbox"):
    """高权新身份有界只读增量重爬：最多 max_requests 个安全 GET，提取路由与对象 ID 并生成幂等增量任务。"""
    summary = {"enabled": incremental_recon_enabled(), "identity_id": "", "requests": 0, "routes": 0, "tasks": [], "ids_added": 0, "errors": [], "skipped_reason": ""}
    _skip = lambda rsn: (summary.update(skipped_reason=rsn) or summary)
    if not summary["enabled"] or str(profile or "blackbox").strip().lower() != "blackbox" or not incremental_recon_budget_allows(budget_policy):
        return _skip("disabled" if not summary["enabled"] else ("profile_not_blackbox" if str(profile or "blackbox").strip().lower() != "blackbox" else "budget_insufficient"))
    if not (origin := contracts.url_origin(str(target_origin or ""))) or not isinstance(identity_record, dict):
        return _skip("invalid_origin_or_identity")
    if identity_record.get("verification_failed") is True or (isinstance(identity_record.get("verified"), dict) and identity_record["verified"].get("ok") is False):
        return _skip("identity_verification_failed")
    if not (iid := str(identity_record.get("identity_id") or "").strip()) or iid == "anonymous":
        return _skip("invalid_identity")
    summary["identity_id"] = iid
    try:
        raw_h, raw_c = auth.materialise(identity_record.get("session") if isinstance(identity_record.get("session"), dict) else {})
    except Exception:                                             # noqa: BLE001
        raw_h, raw_c = {}, []
    headers = {k: v for k, v in (raw_h or {}).items() if isinstance(k, str) and isinstance(v, str) and v and v != "<redacted>" and k.lower() not in ("host", "content-length", "cookie")}
    if ck_parts := [f"{str(c.get('name') or '').strip()}={c['value']}" for c in (raw_c or ()) if isinstance(c, dict) and str(c.get("name") or "").strip() and isinstance(c.get("value"), str) and c["value"] and c["value"] != "<redacted>"]:
        headers["Cookie"] = "; ".join(ck_parts)
    if not headers:
        return _skip("no_session_material")
    def _clamp_int(val, lo, hi, default):
        try:
            return max(lo, min(hi, int(val or 0)))
        except (TypeError, ValueError):
            return default
    max_req, max_t = _clamp_int(max_requests, 1, _INCREMENTAL_RECON_MAX_REQUESTS, _INCREMENTAL_RECON_MAX_REQUESTS), _clamp_int(max_tasks, 0, 24, _INCREMENTAL_RECON_MAX_TASKS)
    try:
        meta = state.read(rundir, "meta") or {}
        if not tools.SCOPE_HOSTS and meta.get("scope"):
            tools.set_scope(list(meta["scope"]), ports=scope_ports or ((meta.get("config") if isinstance(meta.get("config"), dict) else {}).get("scope_ports")) or None, wildcard=False)
    except Exception:                                             # noqa: BLE001
        pass
    try:
        tools.check_scope(origin)
    except Exception:                                             # noqa: BLE001
        return _skip("out_of_scope")
    ids_path, ids_envelope = os.path.join(rundir, "l0_ids.json"), {"version": 2, "buckets": {}}
    try:
        if os.path.isfile(ids_path):
            with open(ids_path, encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                ids_envelope = loaded if (loaded.get("version") == 2 and isinstance(loaded.get("buckets"), dict)) else {"version": 2, "buckets": dict(loaded)}
    except Exception:                                             # noqa: BLE001
        pass
    seen_id_sigs = {(it.get("collection"), it.get("value"), it.get("field"), it.get("record_key")) for items in ids_envelope.get("buckets", {}).values() if isinstance(items, list) for it in items if isinstance(it, dict)}
    ids_changed, discovered_id_rows, route_map, route_order = False, [], {}, []
    l0_rows = [ep for ep in ((state.read(rundir, "l0") if rundir else None) or ()) if isinstance(ep, dict)]
    seeds = [origin + "/", *[u for ep in l0_rows if str(ep.get("method") or "GET").upper() == "GET" and (u := str(ep.get("url") or "").strip()) and contracts.url_origin(u) == origin and not contracts.has_placeholders(u) and not _INCREMENTAL_UNSAFE_PATH_RE.search(contracts.url_path(u))][:11]]
    try:
        bb = state.get_origin_blackboard(rundir, origin)
        seeds.extend(str(dr["url"]) for dr in ((bb.get("discovered_routes") or ()) if isinstance(bb, dict) else ()) if isinstance(dr, dict) and str(dr.get("method") or "GET").upper() == "GET" and dr.get("url"))
        seeds.extend(du.strip() for du in (state.read(rundir, "l2_discovered") or ()) if isinstance(du, str) and du.strip())
    except Exception:                                             # noqa: BLE001
        pass
    queue, queued, fetched, fetched_status = [], set(), set(), {}
    def _enqueue(raw_u, *, cap=None):
        if cap is None or len(queue) < cap:
            try:
                sp = urllib.parse.urlsplit(abs_u := urllib.parse.urljoin(origin + "/", str(raw_u)))
            except ValueError:
                return
            if contracts.url_origin(abs_u) == origin and not contracts.has_placeholders(abs_u) and not _INCREMENTAL_UNSAFE_PATH_RE.search(sp.path or "/") and not any((sp.path or "/").lower().endswith(ext) for ext in _INCREMENTAL_PATH_SKIP_EXT):
                if (clean := urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", sp.query, ""))) not in queued and clean not in fetched:
                    queued.add(clean)
                    queue.append(clean)
    for s in seeds:
        _enqueue(s)
    audit_log_path = os.path.join(rundir, "logs", "l2_incremental_recon.jsonl")
    while queue and summary["requests"] < max_req:
        if budget_policy is not None and getattr(budget_policy, "enabled", False):
            try:
                if float(budget_policy.remaining()) <= 5.0:
                    break
            except Exception:                                     # noqa: BLE001
                break
        if (url := queue.pop(0)) in fetched:
            continue
        fetched.add(url)
        summary["requests"] += 1
        try:
            tools.check_scope(url)
            resp = tools._request_for("GET", url, identity=iid, anonymous=True, isolated=True, headers_override=headers, timeout=8, allow_redirects=False)
            status = getattr(resp, "status_code", None)
            if isinstance(status, int) and (fp := contracts.url_path(url)) and (fp not in fetched_status or 200 <= status < 300):
                fetched_status[fp] = status
            ctype, body = str((getattr(resp, "headers", None) or {}).get("content-type") or ""), (getattr(resp, "text", None) or "")[:512000]
        except Exception as exc:                                  # noqa: BLE001
            summary["errors"].append(f"{contracts.url_path(url)}:{type(exc).__name__}")
            continue
        safe_ev = auth.redact_slice(body, 400, remember=False)
        try:
            ref, _ = state.append_jsonl_with_ref(rundir, audit_log_path, {"ts": state.now(), "event": "tool_call", "tool": "incremental_recon", "method": "GET", "url": auth.redact(url), "status": status, "length": len(body), "observed_by": iid, "result_head": json.dumps({"status": status, "content_type": ctype, "body_head": safe_ev}, ensure_ascii=False), "evidence_body": safe_ev}, set_evidence_ref=True)
        except Exception:                                         # noqa: BLE001
            ref = ""
        if status in (301, 302, 303, 307, 308) and (loc := str((getattr(resp, "headers", None) or {}).get("location") or "").strip()):
            _enqueue(urllib.parse.urljoin(url, loc))
        elif isinstance(status, int) and 200 <= status < 300 and body:
            if body.lstrip().startswith(("{", "[")):
                try:
                    before_sigs = set(seen_id_sigs)
                    if _l0._collect_ids(body, url, ids_envelope, identity=iid, from_log=ref or None):
                        ids_changed = True
                        for it in (it for items in ids_envelope.get("buckets", {}).values() if isinstance(items, list) for it in items if isinstance(it, dict)):
                            if (sig := (it.get("collection"), it.get("value"), it.get("field"), it.get("record_key"))) not in before_sigs and sig not in seen_id_sigs:
                                seen_id_sigs.add(sig)
                                discovered_id_rows.append({"collection": it.get("collection"), "value": it.get("value"), "field": it.get("field"), "record_key": it.get("record_key"), "source_url": url, "evidence_ref": ref or ""})
                except Exception:                                 # noqa: BLE001
                    pass
            for r in _incremental_extract_routes(body, url, origin, ctype=ctype):
                if (key := (r["method"], r["url"])) not in route_map:
                    route_map[key] = r
                    route_order.append(key)
                else:
                    cur = route_map[key]
                    for pk in ("query_params", "body_params"):
                        if r.get(pk):
                            cur[pk] = list(dict.fromkeys([*(cur.get(pk) or ()), *r[pk]]))[:16]
                    for fk in ("param_types", "request_content_type", "graphql_op"):
                        if r.get(fk) and not cur.get(fk):
                            cur[fk] = r[fk]
                if r.get("method") == "GET":
                    _enqueue(r["url"], cap=48)
    if ids_changed:
        try:
            with _STATE_LOCK:
                state._atomic_write(ids_path, json.dumps(ids_envelope, ensure_ascii=False, indent=2) + "\n")
        except Exception as exc:                                  # noqa: BLE001
            summary["errors"].append(f"ids_write:{type(exc).__name__}")
    all_routes = [route_map[k] for k in route_order if k in route_map]
    summary.update(ids_added=len(discovered_id_rows), routes=len(all_routes))
    try:
        if (bb_routes := [{"url": r["url"], "method": r["method"], "query_params": list(r.get("query_params") or ()), "body_params": list(r.get("body_params") or ()), "param_types": dict(r.get("param_types") or {}), "request_content_type": r.get("request_content_type") or ""} for r in all_routes if r.get("method") == "GET"][:48]) and state.site_blackboard_enabled():
            state.update_site_blackboard(rundir, origin, {"discovered_routes": bb_routes})
        if get_urls := list(dict.fromkeys(r["url"] for r in all_routes if r.get("method") == "GET"))[:48]:
            state.update(rundir, "l2_discovered", lambda cur, _g=get_urls: list(dict.fromkeys([*(cur or ()), *_g]))[:200], default=[])
    except Exception:                                             # noqa: BLE001
        pass
    if max_t > 0 and all_routes:
        l1_now = state.read(rundir, "l1") or []
        existing_ids = {str(t["task_id"]) for t in l1_now if isinstance(t, dict) and t.get("task_id")}
        existing_ep_m = {(str(t.get("method") or "GET").upper(), contracts.url_path(str(t.get("endpoint") or ""))) for t in l1_now if isinstance(t, dict) and t.get("endpoint")}
        l0_2xx_get = {contracts.url_path(str(ep["url"])) for ep in l0_rows if ep.get("url") and str(ep.get("method") or "GET").upper() == "GET" and isinstance(ep.get("status"), int) and 200 <= ep["status"] < 300}
        known_decl_m = existing_ep_m | {(str(ep.get("method") or "GET").upper(), contracts.url_path(str(ep["url"]))) for ep in l0_rows if ep.get("url")}
        sens_re, candidates = getattr(l1_plan, "_SENSITIVE_EXT_RE", re.compile(r"\.(?:env|bak|sql|git|conf|ini|yml|yaml)\Z", re.I)), []
        for r in all_routes:
            u, d_meth = (r.get("url") or ""), str(r.get("method") or "GET").upper()
            if not u or contracts.url_origin(u) != origin or contracts.has_placeholders(u):
                continue
            d_path, is_b = contracts.url_path(u), (d_meth != "GET")
            if _INCREMENTAL_UNSAFE_PATH_RE.search(d_path) or any(d_path.lower().endswith(ext) for ext in (*_INCREMENTAL_PATH_SKIP_EXT, ".js", ".mjs")) or fetched_status.get(d_path) in (404, 405, 410) or (is_b and (d_meth, d_path) in known_decl_m) or (not is_b and d_path in l0_2xx_get) or ("GET", d_path) in existing_ep_m:
                continue
            d_atk = "sensitive_file" if sens_re.search(d_path) else ("unauth_access" if is_b else ("func_authz" if _DERIVED_HIGH_PRIV_PATH_RE.search(d_path) else ("sqli" if (r.get("query_params") or r.get("body_params")) else "unauth_access")))
            d_atk = d_atk if d_atk in l1_plan.ATTACK_SPECS else "unauth_access"
            base_tid = l1_plan._stable_id(d_meth, u, d_atk)
            if (tid := f"{base_tid}-inc1") in existing_ids or base_tid in existing_ids:
                continue
            rc_disc = contracts.build_request_contract({"url": u, "method": "GET", "query_params": r.get("query_params") or [], "body_params": [] if is_b else (r.get("body_params") or []), "request_content_type": "" if is_b else (r.get("request_content_type") or ""), "param_types": {} if is_b else (r.get("param_types") or {}), "json_like": False if is_b else bool(r.get("json_like")), "graphql_op": None if is_b else r.get("graphql_op")}, method="GET")
            need_p = list(dict.fromkeys([*(rc_disc.get("query_params") or ()), *(rc_disc.get("body_params") or ())]))[:6]
            rel_ids = [row for row in discovered_id_rows if row.get("collection") and (row["collection"].rstrip("/") == d_path.rstrip("/") or row["collection"].rstrip("/").startswith(d_path.rstrip("/") + "/"))][:8]
            candidates.append({
                "task_id": tid, "root_task_id": base_tid, "endpoint": u, "method": "GET", "attack": d_atk, "primitive": l1_plan.ATTACK_SPECS[d_atk]["primitive"],
                "priority": 1, "tier": 1, "order_phase": 1, "reason": f"高权新身份 {iid} 有界只读增量重爬发现的同源隐藏路由" + (f"（声明方法 {d_meth}，安全只读边界核验）" if is_b else "跟进核验"),
                "source": "incremental_recon", "status": "pending", "escalation_round": 1, "request_contract": rc_disc, "incremental_identity_id": iid,
                **({"discovered_method": d_meth, "note": f"discovered_method={d_meth}; safe_methods=GET,OPTIONS"} if is_b else {}),
                **({"preferred_identity_id": iid, "derived_identity_bound": True} if d_atk not in auth._AUTHZ_LOW_PRIV_ATTACKS else {}),
                **({"requires_auth": True} if (d_atk == "func_authz" or _DERIVED_HIGH_PRIV_PATH_RE.search(d_path)) else {}),
                **({"need_params": need_p} if need_p else {}), **({"discovered_object_ids": rel_ids} if rel_ids else {}),
            })
            existing_ep_m.add(("GET", d_path))
            if len(candidates) >= max_t:
                break
        if candidates:
            try:
                with _STATE_LOCK:
                    state.update(rundir, "l1", lambda cur, _c=candidates: (lst := list(cur or [])) + [t for t in _c if t["task_id"] not in {str(x.get("task_id")) for x in lst if isinstance(x, dict) and x.get("task_id")}], default=[])
                summary["tasks"] = candidates
            except Exception as exc:                              # noqa: BLE001
                summary["errors"].append(f"l1_write:{type(exc).__name__}")
    try:
        state.append_jsonl_with_ref(rundir, audit_log_path, {"ts": state.now(), "event": "incremental_recon_summary", "identity_id": iid, "requests": summary["requests"], "routes": len(all_routes), "tasks": len(summary["tasks"]), "ids_added": len(discovered_id_rows), "skipped_reason": ""}, set_evidence_ref=False)
    except Exception:                                             # noqa: BLE001
        pass
    return summary


def _with_run_runtime_profile(fn):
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
    @functools.wraps(fn)
    def _wrapped(rundir, *args, **kwargs):
        if not _rate_breaker.l2_rate_guard_enabled():
            return fn(rundir, *args, **kwargs)
        with _rate_breaker.open_rundir_guard(rundir, on_proxy_rotate=tools.set_active_proxy, legacy_in_memory=True):
            return fn(rundir, *args, **kwargs)
    return _wrapped


@_with_run_runtime_profile
@_with_l2_survival_guard
@_browser_job
def run(
    rundir, *, rounds=DEFAULT_ROUNDS, max_tasks=None, only=None,
    time_budget_sec=None, budget_clock=None, budget_policy=None,
    resume_deferred=False, profile=None, flag_regex=None, interrupt_event=None,
):
    tasks = state.read(rundir, "l1")
    if tasks is None:
        raise state.LayerError("l1_tasks.json 不存在——请先跑 `l1`")

    meta = state.read(rundir, "meta") or {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    eff_profile = str(profile or meta_cfg.get("profile") or "blackbox").strip().lower()
    eff_profile = eff_profile if eff_profile in ("blackbox", "ctf") else "blackbox"
    eff_flag_regex = flag_regex if flag_regex is not None else meta_cfg.get("flag_regex")

    try:
        auth.reset_auto_refresh_state()
    except Exception:                                             # noqa: BLE001
        pass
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
        _AUTH_LOAD_ERROR = f"auth product could not be loaded ({type(exc).__name__}): {auth.redact(str(exc))}"

    scope, scope_ports = meta.get("scope") or [], meta_cfg.get("scope_ports") or None
    tools.set_scope(scope, ports=scope_ports, wildcard=False)
    try:
        dead_roots = {
            ro for ep_r in (state.read(rundir, "l0") or ())
            if isinstance(ep_r, dict) and str(ep_r.get("method") or "GET").upper() == "GET" and (eu := str(ep_r.get("url") or "").strip())
            and ((sp_r := urllib.parse.urlsplit(eu)).path or "/") == "/" and not sp_r.query
            and ep_r.get("status") in (404, 405, 410) and ep_r.get("html_like") is not True and (ro := contracts.url_origin(eu))
        }
        if hasattr(tools, "set_known_dead_roots"):
            tools.set_known_dead_roots(dead_roots)
    except Exception:                                             # noqa: BLE001
        pass

    target_str = str(meta.get("target") or "")
    initial_min_role_rank, initial_high_priv_principals = _initial_recon_baseline(_AUTH_CONTEXT, target_str)

    derived_auto = {"registered_ids": [], "probed": 0}
    try:
        derived_auto = _auto_verify_derived_artifacts(rundir, target_str, tasks=tasks)
        if derived_auto.get("registered_ids"):
            try:
                _AUTH_CONTEXT = auth.load(rundir)
            except Exception as exc:                              # noqa: BLE001
                print(f"  ⚠️ 派生身份已登记但认证上下文重载失败：{type(exc).__name__}")
            print(f"  🔑 任务前派生材料验证：登记身份 {len(derived_auto.get('registered_ids') or [])} 个，绑定受限任务 {int(derived_auto.get('bound_task_count') or 0)} 个")
        if derived_auto.get("registered_ids") or int(derived_auto.get("bound_task_count") or 0):
            tasks = state.read(rundir, "l1") or tasks
    except Exception as exc:                                      # noqa: BLE001
        derived_auto = {"registered_ids": [], "probed": 0, "errors": [f"auto_verify:{type(exc).__name__}"]}

    try:
        boot_res = auth.auto_bootstrap_self_registered_identities(rundir, target_str, list(state.read(rundir, "l0") or []))
        if isinstance(boot_res, dict) and boot_res.get("registered_ids"):
            _AUTH_CONTEXT, tasks = auth.load(rundir), (state.read(rundir, "l1") or tasks)
            if os.environ.get("FX_AUTH_SELF_BOOTSTRAP_REPRIORITIZE", "1").strip() != "0" and len(boot_res["registered_ids"]) >= 2 and isinstance(tasks, list):
                promo_cnt = 0
                for bt in tasks:
                    if promo_cnt >= 6:
                        break
                    if not isinstance(bt, dict):
                        continue
                    bt_atk, bt_ep = str(bt.get("attack") or "").strip().lower(), str(bt.get("endpoint") or "")
                    bt_has_obj = bool(bt.get("bound_object_id") or bt.get("needs_resource_binding") or contracts.id_positions(contracts.url_path(bt_ep)) or any(k.lower() in ("id", "uid", "user_id", "item_id", "order_id", "doc_id", "record_id") or k.lower().endswith("_id") for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(bt_ep).query, keep_blank_values=True)))
                    if str(bt.get("status") or "") == "pending" and bt_atk in ("idor", "func_authz", "mass_assignment") and (bt_atk != "idor" or bt_has_obj) and int(bt.get("order_phase") or 2) >= 3:
                        bt["order_phase"] = bt["tier"] = 1
                        promo_cnt += 1
                if promo_cnt > 0:
                    state.write(rundir, "l1", tasks)
                    tasks = state.read(rundir, "l1") or tasks
            print(f"  🔑 无种子黑盒自注册会话自举：登记身份 {len(boot_res['registered_ids'])} 个（{','.join(boot_res['registered_ids'])}，发包 {int(boot_res.get('requests_made') or 0)} 次）")
    except Exception as exc:                                      # noqa: BLE001
        print(f"  ⚠️ 自注册会话自举跳过（已隔离）：{type(exc).__name__}")

    ie = interrupt_event if interrupt_event is not None else threading.Event()
    prev_sigint, installed_sigint = None, False
    if interrupt_event is None and threading.current_thread() is threading.main_thread():
        prev_sigint = signal.getsignal(signal.SIGINT)

        def _on_sigint(signum, frame):
            if not ie.is_set():
                ie.set()
                print("\n  ⏸️ 收到 SIGINT：停止派发新任务，等待在途任务落盘后优雅暂停（再次 Ctrl+C 强制退出）...")
            elif callable(prev_sigint):
                prev_sigint(signum, frame)
            else:
                raise KeyboardInterrupt

        try:
            signal.signal(signal.SIGINT, _on_sigint)
            installed_sigint = True
        except (ValueError, OSError):
            installed_sigint = False

    oob_inst, oob_ep = None, (None, None)
    eff_allow_state_probe = l2_primitives.resolve_state_probe_allowed(default=bool(meta_cfg.get("allow_state_probe") is True))
    _TASK_LOCAL.profile, _TASK_LOCAL.flag_regex, _TASK_LOCAL.interrupt_event, _TASK_LOCAL.allow_state_probe = eff_profile, eff_flag_regex, ie, eff_allow_state_probe
    prev_strict_ro = tools.set_strict_readonly(bool(meta_cfg.get("strict_readonly") is True))

    def _cleanup_run_locals():
        tools.set_strict_readonly(prev_strict_ro)
        if installed_sigint and prev_sigint is not None:
            try:
                signal.signal(signal.SIGINT, prev_sigint)
            except (ValueError, OSError):
                pass
        for attr in ("profile", "flag_regex", "interrupt_event", "oob_endpoint", "allow_state_probe", "primitive_runtime_factory"):
            setattr(_TASK_LOCAL, attr, None)
        try:
            if hasattr(tools, "clear_known_dead_roots"):
                tools.clear_known_dead_roots()
        except Exception:                                         # noqa: BLE001
            pass

    try:
        preflight_enabled, baseline_cache = os.environ.get("FX_L2_PREFLIGHT", "1") != "0", {}
        endpoints = list(state.read(rundir, "l0") or []) if preflight_enabled else []
        only_set = set(only) if only else None
        pending = sorted([
            t for t in tasks
            if isinstance(t, dict) and (t.get("status") == "pending" or ((only_set is not None or resume_deferred) and t.get("status") in ("budget_deferred", "wave1_paused_for_l25")))
            and (only_set is None or t.get("task_id") in only_set)
        ], key=budget.task_sort_key)
        if max_tasks is not None:
            pending = pending[:max_tasks]
        budget_policy = budget_policy or budget.TimeBudgetPolicy(budget.resolve_budget_seconds(time_budget_sec), clock=budget_clock)
        _TASK_LOCAL.budget_policy = budget_policy
        if not pending:
            print(f"  （没有待执行任务：l1_tasks.json 里没有 status==pending 的条目{'，或 --only 指定的 id 都不在列表里' if only_set else ''}）")
            _cleanup_run_locals()
            return {"tasks_run": 0, "proven": 0, "exhausted": 0, "error": 0, "attempts": 0, **({"budget_deferred": 0, "wave1_paused": 0, "budget_summary": budget_policy.summary()} if budget_policy.enabled else {})}
        existing_findings = [f for f in (state.read(rundir, "l2_findings") or []) if isinstance(f, dict)]
    except BaseException:
        _cleanup_run_locals()
        raise

    with _REWARM_LOCK:
        _REWARM_STATE["count"] = 0
    prefix_warmed = False

    def _ensure_prefix_warmed():
        nonlocal prefix_warmed
        if not prefix_warmed and _l2_static_sys():
            prefix_warmed = True
            _warmup_l2_prefix(_l2_tool_allowlist(), rundir=rundir)

    try:
        workers = max(1, min(8, int(os.environ.get("FX_L2_WORKERS", "2"))))
    except ValueError:
        workers = 2

    counts = {"proven": 0, "exhausted": 0, "error": 0}
    counted_status_by_tid, dispatched_ids, completed_ids, in_flight_ids = {}, set(), set(), set()
    reenqueued_ids = {str(t["task_id"]) for t in (tasks or []) if isinstance(t, dict) and t.get("task_id") and t.get("reenqueued_by_derived_auth") is True}
    current_consumed_watermark, report_unhealthy, n_attempts = -1, 0, 0

    def _record_task_outcome(tid, final_status):
        if (key := str(tid or "")) and key in counted_status_by_tid:
            prev_st = counted_status_by_tid[key]
            counts[prev_st] = max(0, counts.get(prev_st, 0) - 1)
        counts[final_status] = counts.get(final_status, 0) + 1
        if key:
            counted_status_by_tid[key] = final_status
            completed_ids.add(key)

    known, available = [f"{f.get('attack')} {f.get('endpoint')} —— {f.get('assert_reason')}" for f in existing_findings], {}
    id_seg_re = getattr(l1_plan, "_ID_SEG_RE", re.compile(r"\A[\w-]{2,24}\Z"))
    try:
        ids_path = os.path.join(rundir, "l0_ids.json")
        if os.path.isfile(ids_path):
            with open(ids_path, encoding="utf-8") as fh:
                ids_obj = json.load(fh)
            for bucket, entries in (((ids_obj.get("buckets") if isinstance(ids_obj, dict) and "buckets" in ids_obj else ids_obj) or {}).items()):
                vals = []
                for entry in entries or []:
                    v = entry.get("value") if isinstance(entry, dict) else entry
                    if isinstance(v, str) and v and v not in vals and id_seg_re.fullmatch(v):
                        vals.append(v)
                if vals:
                    available.setdefault(f"l0_ids:{bucket}", {"value": ", ".join(vals[:8]), "source": "l0_ids", "state": "resolved"})
    except Exception:                                             # noqa: BLE001
        pass
    for f in existing_findings:
        _outputs.merge(available, f.get("outputs") or {})

    _build_primitive_runtime = lambda rd, task: {
        "rundir": rd, "profile": eff_profile, "flag_regex": eff_flag_regex, "allow_state_probe": eff_allow_state_probe,
        "oob_listener": oob_inst, "oob_endpoint": oob_ep, "auth_context": _AUTH_CONTEXT,
        "auth_cap": auth.auth_capability_summary(_AUTH_CONTEXT, contracts.url_origin(str(task.get("endpoint") or ""))),
        "task_auth": _TASK_LOCAL.auth, "state_before": getattr(_TASK_LOCAL, "state_before", None), "browser_job": _BROWSER_JOB,
        "request_fn": _request, "isolated_request_fn": _isolated_request, "audit_fn": _audit_harness_event,
        "harness_attempt_fn": _harness_attempt, "attach_audit_fn": _attach_attempt_audit, "read_state_fn": _read_state_audited,
    }
    passive_fast_attacks = frozenset({"missing_headers", "cookie_flags", "cors", "sensitive_file", "dir_listing", "config_disclosure", "credential_in_asset", "token_storage"})
    passive_only_attacks = frozenset({"missing_headers", "cookie_flags", "cors", "token_storage", "dir_listing", *(("credential_in_asset",) if os.environ.get("FX_CRED_ASSET_VERIFY", "1").strip() != "0" else ())})
    _is_passive_fast = lambda task: not (str(task.get("attack") or "").lower() == "credential_in_asset" and os.environ.get("FX_CRED_ASSET_VERIFY", "1").strip() == "0") and str(task.get("method") or "GET").upper() in ("GET", "HEAD", "OPTIONS") and (str(task.get("attack") or "").lower() in passive_fast_attacks or str(task.get("primitive") or "") == "passive_http_audit")

    def _record_prepare_gate_skip(task, code, why, *, identity_used=None):
        nonlocal n_attempts
        if identity_used is None:
            identity_used = id_raw.strip() if isinstance((id_raw := task.get("identity_id")), str) and id_raw.strip() else "anonymous"
        att_ok, att_err = _persist_task_artifacts(rundir, None, [_state_gate_skip(task, code, why, identity_used)])
        final_status, final_err = ("exhausted" if att_ok else "error"), (code if att_ok else f"{code}; {att_err}")
        try:
            with _STATE_LOCK:
                state.update(rundir, "l1", lambda cur, _t=task["task_id"], _st=final_status, _c=code, _e=final_err: [dict(x, status=_st, primary_failure=_c, error=_e) if x.get("task_id") == _t else x for x in (cur or [])], default=[])
        except Exception:                                         # noqa: BLE001
            final_status = "error"
        _record_task_outcome(task.get("task_id"), final_status)
        if att_ok:
            n_attempts += 1
            if str(task.get("attack") or "").strip().lower() == "state_change":
                try:
                    if (card := authz_queue.build_write_gate_card(task, why=why, identity_used=identity_used, actor_source="state_change_gate", origin=contracts.url_origin(target_str) or "")) is not None:
                        with _STATE_LOCK:
                            authz_queue.upsert_observation(rundir, card)
                except Exception:                                 # noqa: BLE001
                    pass
        return False

    inc_recon_done_ids, inc_recon_derived_origins = set(), set()

    def _maybe_run_incremental_recon(new_ids):
        if not incremental_recon_enabled() or eff_profile != "blackbox" or not incremental_recon_budget_allows(budget_policy):
            return None
        target_origin = contracts.url_origin(target_str)
        picked = select_incremental_recon_candidate(_AUTH_CONTEXT, target_origin, new_ids, initial_min_role_rank=initial_min_role_rank, initial_high_priv_principals=initial_high_priv_principals, done_ids=inc_recon_done_ids, derived_done_origins=inc_recon_derived_origins)
        if picked is None:
            return None
        rank, iid, ident = picked
        inc_recon_done_ids.add(iid)
        if ident.get("source") == "derived-artifact" and rank <= 1 and target_origin:
            inc_recon_derived_origins.add(target_origin)
        try:
            max_req = max(1, min(_INCREMENTAL_RECON_MAX_REQUESTS, int(os.environ.get("FX_L2_INCREMENTAL_RECON_MAX_REQUESTS", str(_INCREMENTAL_RECON_MAX_REQUESTS)))))
        except (TypeError, ValueError):
            max_req = _INCREMENTAL_RECON_MAX_REQUESTS
        try:
            max_t = max(0, min(24, int(os.environ.get("FX_L2_INCREMENTAL_RECON_MAX_TASKS", str(_INCREMENTAL_RECON_MAX_TASKS)))))
        except (TypeError, ValueError):
            max_t = _INCREMENTAL_RECON_MAX_TASKS
        try:
            res = run_incremental_recon(rundir, target_origin, ident, budget_policy=budget_policy, max_requests=max_req, max_tasks=max_t, scope_ports=scope_ports, profile=eff_profile)
        except Exception as exc:                                  # noqa: BLE001
            print(f"  ⚠️ 高权增量测绘隔离失败：{type(exc).__name__}: {auth.redact(str(exc))[:120]}")
            return None
        if added := [t for t in (res.get("tasks") or ()) if isinstance(t, dict)]:
            existing_pids = {str(pt.get("task_id") or "") for pt in pending if isinstance(pt, dict) and pt.get("task_id")}
            for t_new in added:
                if (tid := str(t_new.get("task_id") or "")) and tid not in existing_pids and (only_set is None or tid in only_set):
                    pending.append(t_new)
                    existing_pids.add(tid)
            print(f"  🛰️ 高权新身份增测 {iid}：GET {int(res.get('requests') or 0)} 次，发现路由 {int(res.get('routes') or 0)} 条，新增待测任务 {len(added)} 条，对象 ID {int(res.get('ids_added') or 0)} 个")
        return res

    def _sync_derived_auth_mid_run():
        global _AUTH_CONTEXT, _AUTH_LOAD_ERROR
        try:
            mid = _auto_verify_derived_artifacts(rundir, target_str, tasks=state.read(rundir, "l1") or pending)
        except Exception:                                         # noqa: BLE001
            mid = {}
        new_ids, bound_cnt = list(mid.get("registered_ids") or []), int(mid.get("bound_task_count") or 0)
        try:
            ckpt_now = state.read(rundir, "checkpoint")
            ckpt_dids = ckpt_now.get("derived_identities") if isinstance(ckpt_now, dict) else None
        except Exception:                                         # noqa: BLE001
            ckpt_dids = None
        if isinstance(ckpt_dids, list) and ckpt_dids:
            loaded_ids = {i.get("identity_id") for i in ((_AUTH_CONTEXT.get("identities") if isinstance(_AUTH_CONTEXT, dict) else None) or ()) if isinstance(i, dict) and isinstance(i.get("identity_id"), str)}
            new_ids.extend(did for did in ckpt_dids if isinstance(did, str) and did and did not in loaded_ids and did not in new_ids)
        if not new_ids and not bound_cnt:
            return
        if new_ids:
            try:
                _AUTH_CONTEXT, _AUTH_LOAD_ERROR = auth.load(rundir), None
            except Exception as exc:                              # noqa: BLE001
                print(f"  ⚠️ 运行中派生身份重载失败：{type(exc).__name__}")
            derived_auto["registered_ids"] = list(dict.fromkeys([*(derived_auto.get("registered_ids") or ()), *new_ids]))
            baseline_cache.clear()
            print(f"  🔑 运行中派生材料验证：新增身份 {len(new_ids)} 个，绑定受限任务 {bound_cnt} 个")
        disk_l1 = state.read(rundir, "l1") or []
        by_tid = {t.get("task_id"): t for t in disk_l1 if isinstance(t, dict) and t.get("task_id")}
        for pt in pending:
            if isinstance(pt, dict) and isinstance((fresh := by_tid.get(pt.get("task_id"))), dict) and fresh.get("preferred_identity_id") and not pt.get("preferred_identity_id"):
                pt.update(preferred_identity_id=fresh["preferred_identity_id"], derived_identity_bound=True)
        if os.environ.get("FX_DERIVED_MID_REENQUEUE", "1").strip() != "0":
            in_flight_or_queued = {pt.get("task_id") for idx_p, pt in enumerate(pending) if isinstance(pt, dict) and idx_p > current_consumed_watermark} | in_flight_ids
            newly_reopened, revert_to_terminal = [], {}
            for dt in disk_l1:
                if not isinstance(dt, dict) or not (tid := str(dt.get("task_id") or "")) or dt.get("status") != "pending" or dt.get("reopened_by_derived_auth") is not True:
                    continue
                if (tid in reenqueued_ids or dt.get("reenqueued_by_derived_auth") is True) and tid in completed_ids:
                    revert_to_terminal[tid] = counted_status_by_tid.get(tid, "exhausted")
                elif tid in dispatched_ids and tid in completed_ids and tid not in reenqueued_ids and tid not in in_flight_or_queued and (only_set is None or tid in only_set):
                    reenqueued_ids.add(tid)
                    completed_ids.discard(tid)
                    newly_reopened.append(dict(dt, reenqueued_by_derived_auth=True))
            if newly_reopened or revert_to_terminal:
                reopen_set = {str(x.get("task_id")) for x in newly_reopened}
                with _STATE_LOCK:
                    state.update(rundir, "l1", lambda cur, _rs=reopen_set, _rv=revert_to_terminal: [
                        dict(x, reenqueued_by_derived_auth=True) if isinstance(x, dict) and str(x.get("task_id") or "") in _rs
                        else (dict(x, status=_rv[str(x.get("task_id"))], reenqueued_by_derived_auth=True) if isinstance(x, dict) and str(x.get("task_id") or "") in _rv else x)
                        for x in (cur or [])
                    ], default=[])
            if newly_reopened:
                pending.extend(newly_reopened)
        if new_ids:
            try:
                _maybe_run_incremental_recon(new_ids)
            except Exception as exc:                              # noqa: BLE001
                print(f"  ⚠️ 高权增量测绘调度失败：{type(exc).__name__}")

    try:
        if derived_auto.get("registered_ids"):
            _maybe_run_incremental_recon(list(derived_auto.get("registered_ids") or ()))
    except Exception as exc:                                      # noqa: BLE001
        print(f"  ⚠️ 初始高权增量测绘失败：{type(exc).__name__}")

    _has_remaining_focus_tasks = lambda: any(isinstance(t, dict) and t.get("target_affinity") == "focus" and str(t.get("task_id") or "") not in completed_ids for t in pending)

    def _prepare_task(task):
        nonlocal n_attempts, ctf_flag_hit
        code, why = l2_primitives.state_change_write_gate_error(task, allow_probe=eff_allow_state_probe)
        if code:
            return _record_prepare_gate_skip(task, code, why)
        _begin_task_auth(task)
        _, mismatch = _bound_snapshot(task)
        if mismatch:
            actor = getattr(_TASK_LOCAL, "auth", None)
            return _record_prepare_gate_skip(task, *mismatch, identity_used=str((actor.get("identity_id") if isinstance(actor, dict) else None) or "anonymous"))
        if setup_attempts := _auth_failure_attempts(task):
            with _STATE_LOCK:
                state.update(rundir, "l2_attempts", lambda cur, _new=auth.redact(setup_attempts): (cur or []) + _new, default=[])
            n_attempts += len(setup_attempts)
            if not ((task.get("attack") in ("auth_bypass", "unauth_access") or _is_anonymous_task(task)) and not _explicit_auth_requirement(task)) or _AUTH_LOAD_ERROR:
                state.update(rundir, "l1", lambda cur, _t=task["task_id"]: [dict(x, status="exhausted", primary_failure="auth_setup_failed", error="auth_setup_failed") if x.get("task_id") == _t else x for x in (cur or [])], default=[])
                _record_task_outcome(task.get("task_id"), "exhausted")
                return False
        if preflight_enabled:
            pf_log = os.path.join(rundir, "logs", "preflight.jsonl")
            if failure := _preflight(task, endpoints, baseline_cache, pf_log):
                blocker, detail = failure
                audit_ref = str(detail.get("audit_ref") or "")
                attempt = _harness_attempt(task, detail["method"], detail["url"], None, detail["status"], "", False, blocker, source="preflight")
                attempt.update(
                    response_short=_preflight_summary(detail), assert_state="not_evaluated", assert_supported=False,
                    primary_failure=("session_not_attached" if attempt.get("auth_presented_contradiction") else blocker),
                    preflight=detail, identity_used=detail["identity_used"], log_path=pf_log, counts_as_target_check=False,
                    response_truncated=bool(detail.get("response_truncated")),
                    **({"evidence_ref": audit_ref, "audit_ref": audit_ref} if audit_ref else {}),
                    **({"audit_line": detail["audit_line"]} if detail.get("audit_line") is not None else {}),
                    **({"l0_provenance": task["l0_provenance"]} if task.get("l0_provenance") else {}),
                )
                state.update(rundir, "l2_attempts", lambda cur, _a=auth.redact(attempt): (cur or []) + [_a], default=[])
                state.update(rundir, "l1", lambda cur: [dict(t, status="exhausted", primary_failure=blocker, preflight=detail, error=blocker, log_path=pf_log) if t.get("task_id") == task["task_id"] else t for t in (cur or [])], default=[])
                _record_task_outcome(task.get("task_id"), "exhausted")
                n_attempts += 1
                return False

        atk = str(task.get("attack") or "").lower()
        if _is_passive_fast(task):
            passive_attempts = []
            try:
                pf = l2_primitives.run_passive_http_audit(task, [], _build_primitive_runtime(rundir, task), attempts_out=passive_attempts)
            except Exception:                                     # noqa: BLE001
                pf = None
            if atk in ("config_disclosure", "sensitive_file", "credential_in_asset"):
                _sync_derived_auth_mid_run()
            kind = ATTACK_TO_KIND.get(atk, "unknown")
            if pf is not None:
                dd, pf_proven = {}, (str(pf.get("tier") or "") != evidence_assert.TIER_T2 and pf.get("assert_passed") is not False)
                with _STATE_LOCK:
                    state.update(rundir, "l2_findings", lambda cur, _f=auth.redact(pf), _dd=dd: _apply_l2_finding_dedup(cur, _f, _dd), default=[])
                    if passive_attempts:
                        state.update(rundir, "l2_attempts", lambda cur, _new=auth.redact(passive_attempts): (cur or []) + _new, default=[])
                pf_status = "proven" if pf_proven else "exhausted"
                state.update(rundir, "l1", lambda cur, _t=task["task_id"], _dd=dd, _st=pf_status: [dict(x, status=_st, **({"finding_deduped_into": _dd["task_id"]} if _dd.get("task_id") and _dd["task_id"] != _t else {})) if x.get("task_id") == _t else x for x in (cur or [])], default=[])
                if pf_proven:
                    known.append(f"{atk} {pf.get('endpoint')} —— {pf.get('assert_reason')}")
                    _record_task_outcome(task.get("task_id"), "proven")
                    print(f"    + 被动审计命中：{atk} {task.get('endpoint')}")
                else:
                    _record_task_outcome(task.get("task_id"), "exhausted")
                    print(f"    ? 被动审计待核实（T2）：{atk} {task.get('endpoint')}")
                n_attempts += max(1, len(passive_attempts))
                if eff_profile == "ctf" and bool(pf.get("ctf_flag_matched")):
                    if task.get("target_affinity") == "sibling" and _has_remaining_focus_tasks():
                        print("  ℹ️ 兄弟分支被动审计命中旗帜，因焦点子树仍有待测任务，继续完成焦点任务")
                    else:
                        ctf_flag_hit = True
                        print("  🚩 CTF 档被动审计命中旗帜正则，立即早停收尾")
                return False
            if passive_attempts:
                with _STATE_LOCK:
                    state.update(rundir, "l2_attempts", lambda cur, _new=auth.redact(passive_attempts): (cur or []) + _new, default=[])
                n_attempts += len(passive_attempts)
            if not evidence_assert.is_implemented(kind) or atk in passive_only_attacks or any(a.get("assert_tier") == evidence_assert.TIER_T2 for a in passive_attempts):
                state.update(rundir, "l1", lambda cur, _t=task["task_id"]: [dict(x, status="exhausted") if x.get("task_id") == _t else x for x in (cur or [])], default=[])
                _record_task_outcome(task.get("task_id"), "exhausted")
                return False
        if preflight_enabled and d0_fingerprint.d0_fingerprint_enabled() and state.site_blackboard_enabled():
            try:
                d0_fingerprint.run_d0_fingerprint(rundir, [task])
            except Exception:                                     # noqa: BLE001
                pass
        return True

    deferred_records, family_no_diff_streak = [], {}

    def _anneal_family_key(t_obj: dict):
        if not isinstance(t_obj, dict) or not budget.closure_prune_enabled() or str(t_obj.get("method") or "GET").upper() not in ("GET", "HEAD") or t_obj.get("focus_escalation") is True or t_obj.get("bound_object_id"):
            return None
        ep_u = str(t_obj.get("endpoint") or "")
        if not (orig := contracts.url_origin(ep_u)):
            return None
        atk_l, raw_p = str(t_obj.get("attack") or "").strip().lower(), contracts.url_path(ep_u)
        segs = [s for s in raw_p.split("/") if s]
        if atk_l in ("unauth_access", "auth_bypass", "sensitive_file", "dir_listing") and len(segs) >= 2:
            return (orig, f"dir:/{'/'.join(s.lower() for s in segs[:-1])}", atk_l)
        try:
            import resource_graph as _rg_mod
            tpl = _rg_mod._template_path(ep_u)
        except Exception:                                         # noqa: BLE001
            tpl = raw_p
        return (orig, tpl, atk_l)

    def _should_skip_before_dispatch(t_obj: dict) -> str | None:
        if not isinstance(t_obj, dict):
            return None
        if (cur_guard := _rate_breaker.current_run_guard()) is not None and hasattr(cur_guard, "is_human_challenge_paused") and cur_guard.is_human_challenge_paused(str(t_obj.get("endpoint") or "")):
            return "human_challenge_required"
        if budget.closure_prune_enabled():
            try:
                t_tier = int(t_obj.get("tier", 2))
            except (TypeError, ValueError):
                t_tier = 2
            if (fk := _anneal_family_key(t_obj)) is not None and (st_rec := family_no_diff_streak.get(fk)) is not None:
                if (t_tier >= 2 and st_rec[1] >= 3) or (t_tier == 1 and isinstance(fk, tuple) and len(fk) >= 2 and str(fk[1]).startswith("dir:") and st_rec[0] in (401, 403, 404) and st_rec[1] >= 4):
                    return "family_no_diff_annealed"
        return None

    def _defer_task(task, reason):
        tid = task.get("task_id")
        if (key := str(tid or "")) and key in counted_status_by_tid:
            prev_st = counted_status_by_tid.pop(key)
            counts[prev_st] = max(0, counts.get(prev_st, 0) - 1)
            completed_ids.discard(key)
        budget_policy.record_deferred(tid, reason)
        deferred_records.append((tid, reason))

    def _flush_deferred():
        if not deferred_records:
            return
        if not (by_tid := {tid: rsn for tid, rsn in deferred_records if tid}):
            budget_policy.reconcile_deferred([])
            return
        actual_transitions = []

        def _cas_defer(cur):
            actual_transitions.clear()
            out_rows = []
            for t in (cur or []):
                tid, st = t.get("task_id"), (t.get("status") or "pending")
                if tid in by_tid and (st in ("pending", "wave1_paused_for_l25") or (st == "budget_deferred" and by_tid[tid] == "wave1_paused_for_l25")):
                    rsn = by_tid[tid]
                    actual_transitions.append((tid, rsn))
                    out_rows.append(dict(t, status=("wave1_paused_for_l25" if rsn == "wave1_paused_for_l25" else "budget_deferred"), defer_reason=rsn))
                else:
                    out_rows.append(t)
            return out_rows

        with _STATE_LOCK:
            state.update(rundir, "l1", _cas_defer, default=[])
        budget_policy.reconcile_deferred(actual_transitions)

    def _maybe_cutoff_remaining(start_idx: int, fallback_reason: str) -> bool:
        if fallback_reason in ("budget_dispatch_cutoff", "wave1_paused_for_l25") and all(not budget_policy.check_dispatch(rem)[0] for rem in pending[start_idx:]):
            for rem in pending[start_idx:]:
                rem_ok, rem_rsn = budget_policy.check_dispatch(rem)
                if not rem_ok:
                    _defer_task(rem, rem_rsn or fallback_reason)
            return True
        return False

    def _gate_and_prepare_dispatch(task: dict, idx: int) -> str:
        nonlocal current_consumed_watermark
        current_consumed_watermark = idx
        if pre_skip := _should_skip_before_dispatch(task):
            _defer_task(task, pre_skip)
            return "skip"
        allowed, defer_reason = budget_policy.check_dispatch(task)
        if not allowed:
            _defer_task(task, defer_reason)
            return "cutoff" if _maybe_cutoff_remaining(idx + 1, defer_reason) else "skip"
        if task.get("task_id"):
            dispatched_ids.add(str(task["task_id"]))
        if not _prepare_task(task):
            return "skip"
        if ie.is_set():
            return "stop"
        allowed2, defer_reason2 = budget_policy.commit_dispatch(task)
        if not allowed2:
            _defer_task(task, defer_reason2)
            return "cutoff" if _maybe_cutoff_remaining(idx + 1, defer_reason2) else "skip"
        _ensure_prefix_warmed()
        return "ready"

    def _task_results():
        nonlocal current_consumed_watermark
        if workers == 1:
            idx = 0
            while idx < len(pending) and not ie.is_set() and not ctf_flag_hit:
                task, gate = pending[idx], _gate_and_prepare_dispatch(pending[idx], idx)
                idx += 1
                if gate == "skip":
                    continue
                if gate in ("cutoff", "stop"):
                    break
                t0, _TASK_LOCAL.primitive_runtime_factory = time.time(), _build_primitive_runtime
                try:
                    result = _run_one_task(rundir, task, rounds, known_findings=known, available_values=available)
                finally:
                    _TASK_LOCAL.primitive_runtime_factory = None
                yield task, result, time.time() - t0
            return

        queue, index, cutoff_hit = deque(), 0, False
        with _threaded_audit(), ThreadPoolExecutor(max_workers=workers) as executor:
            while queue or (not cutoff_hit and not ie.is_set() and not ctf_flag_hit and index < len(pending)):
                while not cutoff_hit and not ie.is_set() and not ctf_flag_hit and len(queue) < workers and index < len(pending):
                    task = pending[index]
                    t_keys, t_mut = _task_concurrency_info(task)
                    if queue and any((t_keys & q_keys) and (t_mut or q_mut) for _qt, _qf, _qa, _qsb, q_keys, q_mut in queue):
                        break
                    gate = _gate_and_prepare_dispatch(task, index)
                    index += 1
                    if gate == "skip":
                        continue
                    if gate == "cutoff":
                        cutoff_hit, index = True, len(pending)
                        current_consumed_watermark = index - 1
                        break
                    if gate == "stop":
                        break
                    task_auth, task_sb = copy.deepcopy(_TASK_LOCAL.auth), copy.deepcopy(getattr(_TASK_LOCAL, "state_before", None))
                    future = executor.submit(_run_submitted_task, rundir, task, rounds, copy.deepcopy(known), copy.deepcopy(available), task_auth, budget_policy, task_sb, eff_profile, eff_flag_regex, ie, oob_ep, eff_allow_state_probe, _build_primitive_runtime)
                    if task.get("task_id"):
                        in_flight_ids.add(str(task["task_id"]))
                    queue.append((task, future, task_auth, task_sb, t_keys, t_mut))
                if not queue:
                    continue
                task, future, task_auth, task_sb, _tk, _tm = queue.popleft()
                if task.get("task_id"):
                    in_flight_ids.discard(str(task["task_id"]))
                try:
                    result, dt, task_auth, identity_state = future.result()
                except Exception as exc:                           # noqa: BLE001
                    result, dt, identity_state = ("error", [], None, f"{type(exc).__name__}: {exc}", ""), 0.0, None
                tools.clear_identity()
                if identity_state is not None:
                    tools._IDENTITY_LOCAL.state = identity_state
                elif task_auth:
                    tools.set_identity(task_auth["identity_id"], sessions=task_auth["sessions"])
                _TASK_LOCAL.auth, _TASK_LOCAL.state_before = task_auth, task_sb
                yield task, result, dt

    ctf_flag_hit = False
    if oob_listener.oob_enabled():
        try:
            oast_prov = meta_cfg.get("oast_provider") or os.environ.get("FX_OAST_PROVIDER") or os.environ.get("FX_OAST_POLL_URL") or ""
            if os.environ.get("FX_OOB_CONTAINER_BRIDGE", "0").strip() == "1" and not os.environ.get("FX_OOB_BIND_HOST") and not oast_prov:
                try:
                    oob_inst = oob_listener.OOBListener(rundir=rundir, profile=eff_profile, flag_regex=eff_flag_regex, bind_host="0.0.0.0", callback_host="127.0.0.1", provider_url="")
                    oob_ep = oob_inst.start()
                except OSError:
                    if oob_inst is not None:
                        oob_inst.stop()
                    oob_inst = oob_listener.OOBListener(rundir=rundir, profile=eff_profile, flag_regex=eff_flag_regex, provider_url=oast_prov)
                    oob_ep = oob_inst.start()
            else:
                oob_inst = oob_listener.OOBListener(rundir=rundir, profile=eff_profile, flag_regex=eff_flag_regex, provider_url=oast_prov)
                oob_ep = oob_inst.start()
            _TASK_LOCAL.oob_endpoint = oob_ep
        except Exception as exc:                                  # noqa: BLE001
            print(f"  ⚠️ OOB 回调监听器启动失败（已降级关闭）：{type(exc).__name__}: {exc}")
            if oob_inst is not None:
                oob_inst.stop()
            oob_inst, oob_ep, _TASK_LOCAL.oob_endpoint = None, (None, None), None

    try:
        for task, result, dt in _task_results():
            task_status, attempts, finding, err, log_path = result
            halted_by_guard = bool(task.get("negative_claim")) or any(
                a.get("stop_reason") in ("same_as_anon_200", "soft_404_signature", "async_accepted_unsettled", "sync_200_readback_unchanged", "post_tool_hook_error", *l2_primitives.STATE_CHANGE_GATE_REASONS)
                or a.get("obs_tag") in ("async_accepted_unsettled", "identical_to_anonymous") or a.get("negative_claim") is True
                for a in (attempts or [])
            )
            has_t2_attempt = any(a.get("assert_tier") == evidence_assert.TIER_T2 for a in attempts)
            post_atk_low = str(task.get("attack") or "").strip().lower()
            can_upgrade_t2 = (post_atk_low in ("csrf", "upload", "file_upload") or (post_atk_low in deep_verify.SUPPORTED_ATTACKS and post_atk_low not in authz_queue.A_TIER_ATTACKS)) and (not finding or finding.get("tier") == evidence_assert.TIER_T2)
            needs_ctf_extract = eff_profile == "ctf" and deep_verify.ctf_continue_on_safe_t3() and isinstance(finding, dict) and finding.get("tier") != evidence_assert.TIER_T2 and not finding.get("ctf_flag_matched") and post_atk_low in deep_verify.SUPPORTED_ATTACKS
            pre_sc, pre_ran, pre_was_t3, pre_new_ctx = bool(task.pop("_pre_primitive_short_circuited", False)), bool(task.pop("_pre_primitive_ran", False)), bool(task.pop("_pre_primitive_was_t3", False)), bool(task.pop("_pre_primitive_llm_new_context", False))
            skip_dup_post = pre_sc or (pre_ran and not pre_new_ctx and not (needs_ctf_extract and not pre_was_t3))
            if (((not finding and not has_t2_attempt) or can_upgrade_t2) or needs_ctf_extract) and not halted_by_guard and not _is_passive_fast(task) and not skip_dup_post:
                prim_finding = _run_post_primitive(rundir, (dict(task, _skip_safe_proof=True) if needs_ctf_extract else task), attempts, runtime_factory=lambda: _build_primitive_runtime(rundir, task))
                if needs_ctf_extract:
                    if isinstance(prim_finding, dict) and prim_finding.get("ctf_flag_matched") is True:
                        finding, task_status = prim_finding, "proven"
                elif prim_finding is not None and (not finding or prim_finding.get("tier") == evidence_assert.TIER_T3):
                    finding = prim_finding
                    if finding.get("tier") != evidence_assert.TIER_T2:
                        task_status = "proven"
                elif prim_finding is None and finding is not None and finding.get("tier") == evidence_assert.TIER_T2 and post_atk_low == "csrf" and any(isinstance(a, dict) and a.get("source") == "harness:csrf_diff" and a.get("assert_tier") == evidence_assert.TIER_EXPLAINED for a in attempts):
                    finding = None

            if (not finding or finding.get("tier") != evidence_assert.TIER_T3) and post_atk_low in _BYPASS_CLOSEOUT_ATTACKS and not halted_by_guard:
                if isinstance((closeout_fnd := recover_single_var_secret_bypass(task, attempts, runtime={"profile": eff_profile, "rundir": rundir})), dict):
                    finding, task_status = closeout_fnd, "proven"

            if (_TASK_LOCAL.auth or {}).get("contrast_ran"):
                for attempt in attempts:
                    attempt["identity_contrast"] = _TASK_LOCAL.auth["contrast_ran"]
            task_rh = (
                next((a["report_health"] for a in reversed(attempts or []) if isinstance(a.get("report_health"), dict) and not a["report_health"].get("healthy")), None)
                or (finding.get("report_health") if isinstance(finding, dict) else None)
                or next((a["report_health"] for a in reversed(attempts or []) if isinstance(a.get("report_health"), dict)), None)
                or _report_health_from_log(log_path)
            )
            if task_rh is not None:
                for attempt in attempts or []:
                    if isinstance(attempt, dict) and "report_health" not in attempt:
                        attempt["report_health"] = dict(task_rh)
                if isinstance(finding, dict) and "report_health" not in finding:
                    finding["report_health"] = dict(task_rh)
            if task_rh and not task_rh.get("healthy"):
                report_unhealthy += 1

            deduped_into = {"task_id": None}
            is_neg_task = bool(task.get("negative_claim")) or any(a.get("negative_claim") is True for a in (attempts or []))
            persist_ok, persist_err = _persist_task_artifacts(rundir, finding, attempts, deduped_into=deduped_into)
            if not persist_ok:
                task_status, err, finding = "error", (f"{err}; {persist_err}" if err else persist_err), None
            else:
                try:
                    for of in _harvest_opportunistic_verbose_errors(rundir, task, log_path, attempts=attempts, target_origin=str(target_str or task.get("endpoint") or "")):
                        known.append(f"{of.get('attack')} {of.get('endpoint')} —— {of.get('assert_reason')}")
                except Exception as opp_exc:                      # noqa: BLE001
                    print(f"  ⚠️ 被动详细报错捕获失败（已隔离）：{type(opp_exc).__name__}")

            n_attempts += len(attempts) if persist_ok else 0
            rh_note = f" · report={task_rh.get('outcome')}" if (task_rh and not task_rh.get("healthy") and task_rh.get("outcome")) else ""
            print(f"  [{task['task_id']}] {task.get('attack')} {task.get('endpoint')} → {task_status}（{len(attempts)} 次尝试，{dt:.1f}s）{(f' · {err}' if err else '') + rh_note}")

            def _mark_task(cur, _tid=task["task_id"], _st=task_status, _log=log_path, _err=err, _rh=task_rh, _dd=deduped_into, _neg=is_neg_task, _reenq=bool(task.get("reenqueued_by_derived_auth")), _pin=bool(task.get("pin_session"))):
                for t in (cur := (cur or [])):
                    if t.get("task_id") == _tid:
                        t.update(
                            status=_st, log_path=_log,
                            **({"reenqueued_by_derived_auth": True} if _reenq else {}),
                            **({"pin_session": True} if _pin else {}),
                            **({"negative_claim": True} if _neg else {}),
                            **({"error": _err} if _err else {}),
                            **({"report_health": dict(_rh)} if _rh is not None else {}),
                            **({"finding_deduped_into": _dd["task_id"]} if _dd and _dd.get("task_id") and _dd.get("task_id") != _tid else {}),
                        )
                return cur

            try:
                if news := _discovered_paths(log_path, task.get("endpoint")):
                    state.update(rundir, "l2_discovered", lambda cur, _n=news: sorted(set(cur or []) | set(_n)), default=[])
            except Exception:                                     # noqa: BLE001
                pass
            state.update(rundir, "l1", _mark_task, default=[])
            _record_task_outcome(task.get("task_id"), task_status)
            try:
                _sync_working_memory_after_task(rundir, task, task_status, attempts, finding, log_path, profile=eff_profile, rounds_consumed=int(task.pop("_last_rounds_used", 0) or (rounds if attempts else 0)))
            except Exception as wm_exc:                           # noqa: BLE001
                print(f"  ⚠️ working_memory 同步失败（已隔离）：{type(wm_exc).__name__}")

            derived_saved_mid = int(task.pop("_harvested_derived_count", 0) or 0)
            if not task.pop("_harvested_check_jwt_done", False) and log_path:
                derived_saved_mid += _harvest_check_jwt_weak_secrets(rundir, log_path, str(target_str or task.get("endpoint") or ""), source_task_id=str(task.get("task_id") or ""))
            if finding and finding.get("tier") != evidence_assert.TIER_T2:
                known.append(f"{finding.get('attack')} {finding.get('endpoint')} —— {finding.get('assert_reason')}")
                if finding.get("outputs"):
                    before = len(available)
                    _outputs.merge(available, finding["outputs"])
                    if len(available) > before:
                        print(f"    + 新增 {len(available) - before} 个可传递的值")
                    derived_saved_mid += _record_outputs_to_derived_artifacts(rundir, meta.get("target"), finding["outputs"], source_url=str((finding.get("request") or {}).get("url") or finding.get("endpoint") or task.get("endpoint") or ""), source_task_id=str(task.get("task_id") or ""), source_ref=str(finding.get("evidence_ref") or ""))
            for att_out in (attempts or ()):
                if isinstance(att_out, dict) and isinstance(att_out.get("outputs"), dict) and att_out["outputs"]:
                    derived_saved_mid += _record_outputs_to_derived_artifacts(rundir, meta.get("target"), att_out["outputs"], source_url=str((att_out.get("request") or {}).get("url") or task.get("endpoint") or ""), source_task_id=str(task.get("task_id") or ""), source_ref=str(att_out.get("evidence_ref") or ""))
            if derived_saved_mid > 0 or (isinstance(finding, dict) and str(finding.get("attack") or "").strip().lower() == "jwt_alg_none" and finding.get("assert_passed") is True):
                _sync_derived_auth_mid_run()

            if (fk_done := _anneal_family_key(task)) is not None:
                last_st = next((att_d.get("status") for att_d in reversed(attempts or ()) if isinstance(att_d, dict) and att_d.get("status") is not None), None)
                if finding is not None or err or last_st is None:
                    family_no_diff_streak.pop(fk_done, None)
                elif (cur_s := family_no_diff_streak.get(fk_done)) is not None and cur_s[0] == last_st:
                    cur_s[1] += 1
                else:
                    family_no_diff_streak[fk_done] = [last_st, 1]

            if eff_profile == "ctf" and persist_ok and isinstance(finding, dict) and bool(finding.get("ctf_flag_matched")):
                if task.get("target_affinity") == "sibling" and _has_remaining_focus_tasks():
                    print("  ℹ️ 兄弟分支命中旗帜，因焦点子树仍有待测任务，继续完成焦点任务")
                else:
                    ctf_flag_hit = True
                    print("  🚩 CTF 档命中旗帜正则，立即早停收尾")
                    break
        if oob_inst is not None:
            try:
                for lf in _sweep_late_oob_hits(rundir, oob_inst):
                    known.append(f"{lf.get('attack')} {lf.get('endpoint')} —— {lf.get('assert_reason')}")
            except Exception as oob_exc:                          # noqa: BLE001
                print(f"  ⚠️ 延迟 OOB 回收跳过（已隔离）：{type(oob_exc).__name__}")
    finally:
        if oob_inst is not None:
            try:
                oob_inst.stop()
            except Exception:                                     # noqa: BLE001
                pass
        _cleanup_run_locals()

    _flush_deferred()
    end_guard = _rate_breaker.current_run_guard()
    if hc_eps := (end_guard.list_human_challenge_endpoints() if (end_guard is not None and hasattr(end_guard, "list_human_challenge_endpoints")) else []):
        try:
            state.update_checkpoint(rundir, human_challenge_endpoints=hc_eps)
        except Exception:                                         # noqa: BLE001
            pass
    try:
        authz_queue_count = len(authz_queue.sync_queue(rundir) or [])
    except Exception:                                             # noqa: BLE001
        authz_queue_count = 0

    wave1_paused_cnt = int(budget_policy.deferred_by_reason.get("wave1_paused_for_l25", 0))
    budget_extra = {"budget_deferred": max(0, int(budget_policy.deferred_count) - wave1_paused_cnt), "wave1_paused": wave1_paused_cnt, "budget_summary": budget_policy.summary()} if budget_policy.enabled else {}
    return {
        "tasks_run": sum(counts.values()), **counts, "attempts": n_attempts, "report_unhealthy": report_unhealthy, **budget_extra,
        **({"interrupted": True} if ie.is_set() else {}), **({"ctf_flag_hit": True} if ctf_flag_hit else {}),
        **({"authz_queue_count": authz_queue_count} if authz_queue_count else {}),
        **({"derived_verified_identities": len(derived_auto.get("registered_ids") or [])} if derived_auto.get("registered_ids") else {}),
    }
