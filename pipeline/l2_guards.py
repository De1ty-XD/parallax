#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L2 双轻量检查点：必需对照门禁与重复试探止损策略。

约束：
1. 与 pipeline/checks.py 隔离，不向 checks.py 注入领域词。
2. 止损动作与安全定性正交：RepetitionStopTracker 仅停止无效重试，不写入 benign；
   同匿名响应仍交泄露断言核查；202 异步受理至多退避回读一次，否则保留 async_accepted_unsettled。
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MVP = os.path.join(_ROOT, "mvp")
for _p in (_HERE, _MVP):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth             # noqa: E402
import contracts        # noqa: E402
import evidence_assert  # noqa: E402
import outputs          # noqa: E402
import state            # noqa: E402

_INJECTION_ATTACKS = frozenset({"sqli", "cmdi", "ssti", "xxe", "path_traversal", "lfi"})
_HTML_SHELL_RE = re.compile(r"^\s*(?:<!doctype\s+html|<html\b)", re.I)
_SPA_MARKER_RE = re.compile(r"<div\s+id=[\"'](?:app|root)[\"']|window\.__INITIAL_STATE__", re.I)
_ERROR_LEAK_RE = re.compile(
    r"(?:sql\s*syntax|sqlite|postgres|mysql|ora-\d+|syntax\s*error|"
    r"traceback|uid=\d+|root:x:0:0|cannot\s+read\s+file)",
    re.I,
)


def _is_valid_readback_snapshot(snap):
    """仅当回读快照为 dict、状态 2xx 且正文非空可比对时视为有效快照。"""
    if not isinstance(snap, dict):
        return False
    try:
        st = int(snap.get("status") or 0)
    except (TypeError, ValueError):
        return False
    if not (200 <= st < 300):
        return False
    body = snap.get("body")
    if body is None:
        return False
    return bool(_canonical_body(body))


def _record_url(rec):
    if rec.get("url"):
        return str(rec["url"])
    try:
        args = json.loads(rec.get("args") or "{}")
    except (TypeError, ValueError):
        args = {}
    if isinstance(args, dict):
        return str(args.get("url") or args.get("target") or "")
    return ""


def _record_method(rec):
    if rec.get("method"):
        return str(rec["method"]).strip().upper()
    try:
        args = json.loads(rec.get("args") or "{}")
    except (TypeError, ValueError):
        args = {}
    if isinstance(args, dict) and args.get("method"):
        return str(args["method"]).strip().upper()
    return ""


_record_status = contracts.extract_audit_status


def _http_status_ok(status):
    """控制项成功状态判定：缺省状态兼容历史轻量日志，显式状态必须为 2xx/3xx（拒绝 4xx/5xx 与 -1）。"""
    return status is None or (200 <= status < 400)


def _same_family_path(cand_path, base_path):
    cand_segs = [s for s in str(cand_path or "").split("/") if s]
    base_segs = [s for s in str(base_path or "").split("/") if s]
    if cand_segs == base_segs:
        return True
    if not cand_segs or not base_segs:
        return False
    return contracts.same_family_segments(cand_segs, base_segs)


def _has_url_authority(u):
    s = str(u or "").strip()
    return "://" in s or s.startswith("//")


def _url_matches_scope(rec_url, target_url, support_urls, *, allow_support=False, allow_parent=False, allow_same_family=True):
    rec_u, tgt_u = str(rec_url or "").strip(), str(target_url or "").strip()
    if not rec_u or not tgt_u or contracts.has_placeholders(rec_u):
        return False
    ec = contracts.endpoint_check(rec_u, tgt_u)
    rc = ec.get("reason_code")
    if rc == "match" and ec.get("match_kind") == "exact":
        return True
    if rc == "same_family" and allow_same_family:
        return True
    if rc in ("scheme_mismatch", "host_mismatch", "missing_input", "parse_error"):
        return False
    tgt_org = contracts.url_origin(tgt_u)
    rec_path = contracts.url_path(rec_u)
    if allow_support:
        for su in support_urls or ():
            su_s = str(su or "").strip()
            if not su_s or contracts.has_placeholders(su_s):
                continue
            su_full = (tgt_org + su_s) if (tgt_org and su_s.startswith("/")) else su_s
            sec = contracts.endpoint_check(rec_u, su_full)
            if (sec.get("reason_code") == "match" and sec.get("match_kind") == "exact") or sec.get("reason_code") == "same_family":
                return True
    if allow_parent and not contracts.has_placeholders(tgt_u):
        t_segs = [s for s in contracts.url_path(tgt_u).split("/") if s]
        r_segs = [s for s in rec_path.split("/") if s]
        if len(t_segs) >= 2 and r_segs == t_segs[:-1]:
            return True
    return False


def _canonical_body(body):
    text = str(body or "").strip()
    if not text:
        return ""
    if text.startswith(("{", "[")):
        try:
            obj = json.loads(text)
            return json.dumps(obj, sort_keys=True, ensure_ascii=False)
        except (ValueError, TypeError):
            pass
    return " ".join(text.split())


def _json_obj(body):
    text = str(body or "").strip()
    if not text.startswith(("{", "[")):
        return None
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _is_soft_404_payload(status, body, headers=None, soft404_baselines=None):
    if status != 200:
        return False, ""
    text = str(body or "")
    ct = ""
    if isinstance(headers, dict):
        ct = next((str(v).lower() for k, v in headers.items() if str(k).lower() == "content-type"), "")
    if ("html" in ct or _HTML_SHELL_RE.search(text)) and _SPA_MARKER_RE.search(text):
        return True, "html_spa_shell"
    if soft404_baselines:
        canon = _canonical_body(text)
        if canon and canon in soft404_baselines:
            return True, "matched_soft404_baseline"

    obj = _json_obj(text)
    if isinstance(obj, dict):
        code = obj.get("code", obj.get("status_code"))
        ok_flag = obj.get("ok", obj.get("success", obj.get("found")))
        data = obj.get("data", obj.get("result", obj.get("item")))
        empty_data = data in (None, {}, [], "")
        if empty_data and (code in (404, 403, 4001, 4004) or ok_flag is False):
            return True, "json_negative_envelope"
    return False, ""


def _body_shape(raw_args):
    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
    except (ValueError, TypeError):
        args = {}
    if not isinstance(args, dict):
        return ""
    for k in ("json", "data", "body"):
        val = args.get(k)
        if val is not None and val != "":
            if isinstance(val, (dict, list)):
                return json.dumps(val, sort_keys=True, ensure_ascii=False)
            return str(val).strip()
    return ""


class ControlChecklistTracker:
    """检查点 A：渲染最小必需对照步骤，并在模型提前收尾时核验必需步骤是否已完成。"""

    def __init__(self, task, auth_context=None, *, max_nudges=2):
        self.task = dict(task or {})
        self.auth_context = dict(auth_context or {}) if isinstance(auth_context, dict) else {}
        self.max_nudges = int(max_nudges)
        self.nudges = 0
        self.last_missing = []
        self.last_controls_satisfied = None
        self.controls = [
            c for c in (self.task.get("required_controls") or [])
            if isinstance(c, dict) and c.get("step_id")
        ]
        self.control_ids = [str(c["step_id"]) for c in self.controls]
        _raw_sup = self.task.get("support_endpoints")
        self.support_endpoints = (
            [str(u) for u in _raw_sup if isinstance(u, str) and u]
            if isinstance(_raw_sup, (list, tuple)) else []
        )
        self.available_identities = self._collect_identities()

    def _collect_identities(self):
        pool = []
        seen = set()
        for item in self.auth_context.get("identities") or []:
            if not isinstance(item, dict):
                continue
            iid = str(item.get("identity_id") or "").strip()
            if not iid or iid == "anonymous" or iid in seen:
                continue
            seen.add(iid)
            claims = item.get("claims") if isinstance(item.get("claims"), dict) else {}
            parts = []
            for k in ("role", "team", "tenant", "org", "department"):
                v = claims.get(k)
                if isinstance(v, (str, int, bool)) and str(v).strip():
                    parts.append(f"{k}={auth.redact(str(v).strip())}")
            pool.append({"identity_id": iid, "summary": ", ".join(parts)})
        if not pool:
            for iid in sorted((self.auth_context.get("sessions") or {}).keys()):
                if iid and iid != "anonymous" and iid not in seen:
                    seen.add(iid)
                    pool.append({"identity_id": iid, "summary": ""})
        return pool

    def render_controls_block(self):
        """渲染紧凑的最小闭环步骤与可切换身份列表供 _make_goal 注入。"""
        if not self.controls and len(self.available_identities) < 2 and not self.support_endpoints:
            return ""
        lines = []
        if self.controls:
            lines.append("\n【本任务必需对照闭环（缺步不得宣布完成）】")
            for idx, c in enumerate(self.controls[:4], 1):
                lines.append(f"  {idx}. [{c['step_id']}] {c.get('desc') or c['step_id']}")
        if len(self.available_identities) >= 2 and not self.auth_context.get("anonymous"):
            id_desc = "；".join(
                f"{auth.redact(x['identity_id'])}" + (f"({x['summary']})" if x["summary"] else "")
                for x in self.available_identities[:6]
            )
            lines.append(
                f"  · 已挂载可切换身份（调 http_request 传 identity=\"<id>\" 即可切换）：{id_desc}"
            )
        if self.support_endpoints:
            lines.append(
                "  · 关联回读/参考端点：" + " | ".join(self.support_endpoints[:3])
            )
        return "\n".join(lines) + "\n"

    def evaluate_controls(
        self,
        log_path,
        *,
        has_external_readback=False,
        has_external_pre_snapshot=False,
    ):
        """按声明的 required_controls 逐项核销实际资源/身份/顺序证据，返回 (missing, hints)。"""
        if not self.control_ids:
            return [], []

        http_recs = []
        if log_path:
            for _ln, rec in state.read_jsonl_with_lineno(log_path):
                if rec.get("event") == "tool_call" and rec.get("tool") == "http_request":
                    http_recs.append(rec)

        target_url = str(self.task.get("endpoint") or "")
        rb_target = self.support_endpoints[0] if self.support_endpoints else target_url

        scoped_recs = []
        has_task_policy = bool(
            self.task.get("authorization_basis")
            or self.task.get("authz_rules")
            or self.task.get("object_governance")
            or self.task.get("object_ownership")
        )
        task_attack = str(self.task.get("attack") or "").strip().lower()
        task_method = str(self.task.get("method") or "").strip().upper()
        for idx, rec in enumerate(http_recs):
            rec_url = _record_url(rec)
            rec_method = _record_method(rec)
            # 统一委托 contracts.endpoint_check + contracts.is_target_for_task 单一真相源，
            # 同时过滤任何含未展开占位符的 URL（含 query/fragment 占位符），杜绝绕过范围守卫
            has_unexpanded_ph = contracts.has_placeholders(rec_url)
            ec_target = contracts.endpoint_check(rec_url, target_url)
            in_target = bool(rec_method) and (not has_unexpanded_ph) and contracts.is_target_for_task(
                self.task, ec_target, method=rec_method,
            )
            allow_sf_read = (
                rec_method not in contracts.WRITE_METHODS
                and task_attack == "idor"
                and not has_task_policy
            )
            # 统一委托 contracts.resolve_explicit_readback_urls 单一真相源，与实时回读和离线重放零口径分歧
            _support_candidates, _from_explicit_rb = contracts.resolve_explicit_readback_urls(self.task, target_url)
            in_support = False
            has_valid_support = bool(_support_candidates)
            support_query_rejected = False
            # 写操作/状态变更任务或显式声明 readback_url/state_url 时，若已配置有效同源回读/support 端点，
            # 严禁用动作端点 GET（如 GET /items/1）、错 query（如 /items?id=2 充当 /items）或父路径回退替代固定回读配置。
            _strict_explicit_readback = has_valid_support and (
                _from_explicit_rb
                or task_method in contracts.WRITE_METHODS
                or task_attack in ("state_change", "csrf", "mass_assignment")
            )
            if (not has_unexpanded_ph) and _support_candidates:
                for _su_full in _support_candidates:
                    if _strict_explicit_readback:
                        # 严格显式回读（含 readback_url/state_url 及写/state_change 的 support_endpoints）：
                        # 统一复用 comparable_request_key 单一真相源，保证控制清单、实时快照绑定与离线重放对
                        # origin/端口归一化、路径及有序 query（如 ?a=1&b=2 vs ?b=2&a=1）口径零分歧。
                        _rec_key = contracts._slot_asserts.comparable_request_key(rec_url)
                        _su_key = contracts._slot_asserts.comparable_request_key(_su_full)
                        if _rec_key is not None and _su_key is not None and _rec_key == _su_key:
                            in_support = True
                            break
                        if _url_matches_scope(
                            rec_url, _su_full, [],
                            allow_support=False, allow_parent=False, allow_same_family=False,
                        ):
                            support_query_rejected = True
                        continue
                    if _url_matches_scope(
                        rec_url, _su_full, [],
                        allow_support=False, allow_parent=False, allow_same_family=False,
                    ):
                        try:
                            _su_q = urllib.parse.urlsplit(_su_full).query
                            _rec_q = urllib.parse.urlsplit(rec_url).query
                        except ValueError:
                            _su_q, _rec_q = "", ""
                        if _su_q:
                            if not contracts._query_matches_fixed(_su_q, _rec_q):
                                support_query_rejected = True
                                continue
                        in_support = True
                        break
            in_target_get = contracts.is_target_for_task(
                self.task, ec_target, method="GET", check_task_method=False,
            )
            in_read = (not has_unexpanded_ph) and (
                in_support
                or (
                    not _strict_explicit_readback
                    and not support_query_rejected
                    and (
                        in_target_get
                        or (
                            ec_target.get("reason_code") != "match"
                            and _url_matches_scope(
                                rec_url, target_url, [],
                                allow_support=False, allow_parent=True, allow_same_family=allow_sf_read,
                            )
                        )
                    )
                )
            )
            scoped_recs.append({
                "idx": idx,
                "url": rec_url,
                "method": rec_method,
                "status": _record_status(rec),
                "identity": str(rec.get("identity_used") or "").strip(),
                "ok": rec.get("ok"),
                "in_target": in_target,
                "in_read": in_read,
                "in_support": in_support,
            })

        if task_method in contracts.WRITE_METHODS:
            expected_write_methods = {task_method}
        elif task_method in ("GET", "HEAD", "OPTIONS", "VIEW"):
            expected_write_methods = set()
        else:
            expected_write_methods = contracts.WRITE_METHODS
        any_target_writes = [
            r for r in scoped_recs
            if r["in_target"] and r["method"] in expected_write_methods
        ]
        target_writes = [
            r for r in any_target_writes
            if r["ok"] is not False
            and _http_status_ok(r["status"])
        ]
        first_any_write_idx = any_target_writes[0]["idx"] if any_target_writes else -1
        first_write_idx = target_writes[0]["idx"] if target_writes else -1
        last_write_idx = target_writes[-1]["idx"] if target_writes else -1

        missing = []
        hints = []

        for step_id in self.control_ids:
            if step_id in ("self_or_owner_baseline", "baseline_token_valid"):
                has_baseline = any(
                    r["in_read"]
                    and r["method"] in ("GET", "HEAD", "OPTIONS")
                    and r["identity"] and r["identity"] != "anonymous"
                    and r["ok"] is not False
                    and _http_status_ok(r["status"])
                    for r in scoped_recs
                )
                if not has_baseline:
                    missing.append(step_id)
                    hints.append(f"尚缺已认证基准请求：请先以基准身份请求 {rb_target} 获取正常基线视图。")

            elif step_id in ("pre_state_snapshot", "pre_read_owner"):
                pre_gets = [
                    r for r in scoped_recs
                    if r["in_read"] and r["method"] == "GET" and r["ok"] is not False
                    and _http_status_ok(r["status"])
                    and (first_any_write_idx < 0 or r["idx"] < first_any_write_idx)
                ]
                if not (has_external_pre_snapshot or pre_gets):
                    missing.append(step_id)
                    hints.append(f"尚缺写前状态快照：请先对 {rb_target} 发起 GET 读取动作前状态。")

            elif step_id == "cross_actor_replay":
                if len(self.available_identities) >= 2:
                    used_non_anon = []
                    for r in scoped_recs:
                        if not r["in_target"]:
                            continue
                        uid = r["identity"]
                        if uid and uid != "anonymous" and uid not in used_non_anon:
                            used_non_anon.append(uid)
                    if len(used_non_anon) < 2:
                        unused = [x["identity_id"] for x in self.available_identities if x["identity_id"] not in used_non_anon]
                        missing.append("cross_actor_replay")
                        if unused:
                            hints.append(f"尚未完成跨身份对照：请传入 identity=\"{unused[0]}\" 再请求一次被测端点。")
                        else:
                            hints.append("尚未完成跨身份对照：请切换另一已挂载身份再请求一次被测端点。")

            elif step_id in ("target_state_mutation", "revoke_session_action"):
                if not target_writes:
                    missing.append(step_id)
                    m_hint = str(self.task.get("method") or "POST").upper()
                    hints.append(f"尚未执行目标写操作：请对 {target_url} 发起 {m_hint} 操作。")

            elif step_id == "repeat_same_request":
                req_m = str(self.task.get("method") or "").upper()
                matching_writes = [
                    r for r in target_writes
                    if not req_m or req_m not in contracts.WRITE_METHODS or r["method"] == req_m
                ]
                if len(matching_writes) < 2:
                    missing.append("repeat_same_request")
                    hints.append(f"尚未完成重复幂等对照：请以相同参数再次对 {target_url} 发起写操作并比对分录差异。")

            elif step_id in ("post_state_readback", "post_read_confirm"):
                has_post_get = (
                    last_write_idx >= 0
                    and (
                        has_external_readback
                        or any(
                            r["in_read"] and r["method"] == "GET" and r["ok"] is not False
                            and _http_status_ok(r["status"])
                            and r["idx"] > last_write_idx
                            for r in scoped_recs
                        )
                    )
                )
                if not has_post_get:
                    missing.append(step_id)
                    hints.append(f"写操作后尚未回读有效状态：请在写请求之后对 {rb_target} 发起 GET 回读差异。")

            elif step_id == "pinned_token_replay":
                has_replay = False
                if first_write_idx >= 0:
                    has_replay = any(
                        (r["in_support"] or (r["in_read"] and not r["in_target"]))
                        and r["idx"] > first_write_idx
                        and r["ok"] is not False
                        for r in scoped_recs
                    )
                if not has_replay:
                    missing.append("pinned_token_replay")
                    hints.append(f"吊销后尚未重放验证：请在吊销请求之后使用同一固定会话请求 {rb_target} 核验令牌是否失效。")

        self.last_missing = list(missing)
        self.last_controls_satisfied = (len(missing) == 0)
        return missing, hints

    def check_completion(
        self,
        log_path,
        round_no,
        max_rounds,
        *,
        already_passed=False,
        stop_triggered=False,
        has_external_readback=False,
        has_external_pre_snapshot=False,
    ):
        """检查必需对照步骤；触及轮数/提醒上限时保留 missing 项而不清空缺失状态。"""
        if not self.control_ids:
            self.last_missing = []
            self.last_controls_satisfied = None
            return {
                "complete": True,
                "controls_applicable": False,
                "controls_satisfied": None,
                "missing": [],
                "capped": False,
            }

        missing, hints = self.evaluate_controls(
            log_path,
            has_external_readback=has_external_readback,
            has_external_pre_snapshot=has_external_pre_snapshot,
        )
        controls_satisfied = (len(missing) == 0)

        if already_passed or stop_triggered:
            return {
                "complete": True,
                "controls_applicable": True,
                "controls_satisfied": controls_satisfied,
                "missing": list(missing),
                "capped": False,
            }

        if controls_satisfied:
            return {
                "complete": True,
                "controls_applicable": True,
                "controls_satisfied": True,
                "missing": [],
                "capped": False,
            }

        if round_no >= max_rounds or self.nudges >= self.max_nudges:
            return {
                "complete": True,
                "controls_applicable": True,
                "controls_satisfied": False,
                "missing": list(missing),
                "capped": True,
            }

        self.nudges += 1
        nudge_msg = (
            "先不要收尾——本任务的必需对照闭环尚未走完（缺失："
            + "、".join(missing)
            + "）。\n"
            + "\n".join("  - " + h for h in hints)
            + "\n请立即调用工具补齐上述关键步骤后再给出结论。"
        )
        return {
            "complete": False,
            "controls_applicable": True,
            "controls_satisfied": False,
            "missing": list(missing),
            "capped": False,
            "nudge_message": nudge_msg,
        }


class RepetitionStopTracker:
    """检查点 B：重复试探止损跟踪器（只停无效重试，绝不写入 benign）。"""

    def __init__(
        self,
        task,
        *,
        rundir=None,
        readback_fn=None,
        anon_baseline_fn=None,
        already_asserted_fn=None,
        sleep_fn=time.sleep,
        soft404_baselines=None,
        state_before=None,
        max_async_wait_sec=1.5,
    ):
        self.task = dict(task or {})
        self.rundir = rundir
        self.readback_fn = readback_fn
        self.anon_baseline_fn = anon_baseline_fn
        self.already_asserted_fn = already_asserted_fn
        self.sleep_fn = sleep_fn
        self.soft404_baselines = set(soft404_baselines or ())
        self.state_before = dict(state_before) if isinstance(state_before, dict) else None
        self.max_async_wait_sec = float(max_async_wait_sec)

        self.soft404_streak = 0
        self.sync_noop_counts = {}
        self.validation_4xx_streak = 0
        self.literal_echo_streak = 0
        self.last_decision = None
        self.stop_info = None
        self.last_write_seq = 0
        self.valid_readback_for_write_seq = 0
        self.records_meta = []

    @property
    def has_readback_evidence(self):
        return bool(self.last_write_seq > 0 and self.valid_readback_for_write_seq == self.last_write_seq)

    def _validated_state_before(self):
        if not _is_valid_readback_snapshot(self.state_before):
            return None
        sb_tid = self.state_before.get("task_id")
        t_tid = self.task.get("task_id")
        if sb_tid and t_tid and sb_tid != t_tid:
            return None
        return self.state_before

    def on_tool_result(self, tool_name, raw_args, result, rec_meta=None):
        """每次工具执行后做 <1ms 的轻量检查，返回调度动作 dict。"""
        if tool_name != "http_request" or not isinstance(result, dict):
            return {"action": "continue"}

        meta = dict(rec_meta or {})
        try:
            args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
        except (ValueError, TypeError):
            args = {}
        if not isinstance(args, dict):
            args = {}

        method = str(args.get("method") or "GET").upper()
        url = str(args.get("url") or "")
        status = result.get("status")
        identity_used = str(result.get("identity_used") or args.get("identity") or "anonymous")
        raw_untruncated = ""
        if result.get("body") is not None:
            raw_untruncated = str(result.get("body"))
        elif result.get("body_head") is not None and not result.get("body_truncated"):
            raw_untruncated = str(result.get("body_head"))
        body = raw_untruncated or str(meta.get("evidence_body") or result.get("body_head") or "")
        headers = result.get("headers") if isinstance(result.get("headers"), dict) else {}
        attack = str(self.task.get("attack") or "")

        if method in contracts.WRITE_METHODS:
            self.last_write_seq += 1

        rec_summary = {
            "method": method,
            "url": url,
            "status": status,
            "identity_used": identity_used,
            "body": body,
            "result_head": json.dumps(result, ensure_ascii=False) if isinstance(result, dict) else "",
        }
        self.records_meta.append(rec_summary)

        # 1. STOP-SOFT-404
        is_s404, s404_kind = _is_soft_404_payload(status, body, headers, self.soft404_baselines)
        if is_s404:
            self.soft404_streak += 1
            if self.soft404_streak >= 2:
                return self._abort(
                    "soft_404_signature",
                    "soft_404_signature",
                    hint=f"⚠️ 连续命中软 404/壳响应特征（{s404_kind}），停止继续在此端点重试。",
                )
            return self._warn(
                "soft_404_signature",
                f"⚠️ 响应疑似软 404/兜底壳（{s404_kind}），请核对路径或对象 ID；若再次命中将自动止损。",
            )
        else:
            self.soft404_streak = 0

        # 2. STOP-SAME-AS-ANON（仅停止重复拉取，不标 benign；已通过越权断言则不发匿名对照）
        if attack == "idor" and status == 200 and identity_used != "anonymous" and callable(self.anon_baseline_fn):
            already_ok = False
            if callable(self.already_asserted_fn):
                try:
                    already_ok = bool(self.already_asserted_fn({
                        "url": url,
                        "args": json.dumps(args, ensure_ascii=False),
                        "result_head": rec_summary["result_head"],
                        "evidence_body": body,
                        "identity_used": identity_used,
                    }))
                except Exception:                                   # noqa: BLE001
                    already_ok = False
            anon = None if already_ok else self.anon_baseline_fn(url)
            if isinstance(anon, dict) and anon.get("status") == 200:
                anon_canon = _canonical_body(anon.get("body"))
                cur_canon = _canonical_body(body)
                if cur_canon and anon_canon == cur_canon:
                    refs = [anon["evidence_ref"]] if anon.get("evidence_ref") else []
                    rec_summary["obs_tag"] = "identical_to_anonymous"
                    rec_summary["anon_evidence_ref"] = anon.get("evidence_ref")
                    return self._abort(
                        "same_as_anon_200",
                        "identical_to_anonymous",
                        evidence_refs=refs,
                        hint="⏹️ 当前已认证 200 响应与未登录基线逐字一致，停止继续轮换其他普通身份重复拉取（将保留客观证据交由泄露断言与审校核验）。",
                    )

        # 3. STOP-ASYNC-202（至多退避回读一次；失败回读不当成有效证据或状态变化）
        obj = _json_obj(body)
        is_async_202 = (
            method in contracts.WRITE_METHODS
            and (
                status == 202
                or (
                    status == 200
                    and isinstance(obj, dict)
                    and obj.get("async") is True
                    and str(obj.get("status") or "").lower() in ("accepted", "queued", "pending")
                )
            )
        )
        if is_async_202:
            refs = []
            sb = self._validated_state_before()
            if callable(self.readback_fn):
                rb1 = self.readback_fn()
                if isinstance(rb1, dict) and rb1.get("evidence_ref"):
                    refs.append(rb1["evidence_ref"])
                rb1_ok = _is_valid_readback_snapshot(rb1)
                if rb1_ok:
                    self.valid_readback_for_write_seq = self.last_write_seq
                if sb is not None and rb1_ok and _canonical_body(rb1.get("body")) != _canonical_body(sb.get("body")):
                    return {"action": "continue"}
                self.sleep_fn(min(1.5, self.max_async_wait_sec))
                rb2 = self.readback_fn()
                if isinstance(rb2, dict) and rb2.get("evidence_ref"):
                    refs.append(rb2["evidence_ref"])
                rb2_ok = _is_valid_readback_snapshot(rb2)
                if rb2_ok:
                    self.valid_readback_for_write_seq = self.last_write_seq
                base_snap = sb if sb is not None else (rb1 if rb1_ok else None)
                if rb2_ok and base_snap is not None and _canonical_body(rb2.get("body")) != _canonical_body(base_snap.get("body")):
                    return {"action": "continue"}
            return self._abort(
                "async_accepted_unsettled",
                "async_accepted_unsettled",
                evidence_refs=refs,
                hint="⏹️ 写接口返回异步受理（202）且短期有效回读未观察到状态变化，停止重复发写请求（保留 async_accepted_unsettled 未决记录）。",
            )

        # 4. STOP-SYNC-NOOP（同步 200 写后有效回读零状态变化）
        sb_sync = self._validated_state_before()
        if (
            method in contracts.WRITE_METHODS
            and status in (200, 201)
            and sb_sync is not None
            and callable(self.readback_fn)
            and (attack == "state_change" or self.task.get("invariant"))
        ):
            rb = self.readback_fn()
            if _is_valid_readback_snapshot(rb):
                self.valid_readback_for_write_seq = self.last_write_seq
                before_canon = _canonical_body(sb_sync.get("body"))
                after_canon = _canonical_body(rb.get("body"))
                if before_canon and before_canon == after_canon:
                    refs = [r for r in (sb_sync.get("audit_ref"), rb.get("evidence_ref")) if r]
                    key = (identity_used, method, contracts.url_path(url), _body_shape(raw_args))
                    self.sync_noop_counts[key] = self.sync_noop_counts.get(key, 0) + 1
                    if self.sync_noop_counts[key] >= 2:
                        return self._abort(
                            "sync_200_readback_unchanged",
                            "sync_200_readback_unchanged",
                            evidence_refs=refs,
                            hint="⏹️ 相同姿势写请求连续两次返回 200 但回读状态零变化，停止同构重发。",
                        )
                    return self._warn(
                        "sync_200_readback_unchanged",
                        "⚠️ 写请求返回 200 但回读关联状态未发生变化；请检查参数或切换其他身份，勿重复提交相同载荷。",
                        evidence_refs=refs,
                    )

        # 5. STOP-LITERAL-OR-4XX
        if attack == "ssti" and status == 200:
            req_txt = json.dumps(args, ensure_ascii=False)
            if "{{7*7}}" in req_txt and "{{7*7}}" in body and "49" not in body:
                self.literal_echo_streak += 1
                if self.literal_echo_streak >= 2:
                    return self._abort(
                        "literal_echo_only",
                        "literal_echo_only",
                        hint="⏹️ 连续两次仅纯字面量回显模板文本而未求值，停止继续尝试。",
                    )
            else:
                self.literal_echo_streak = 0

        if attack in _INJECTION_ATTACKS and status in (400, 422) and not _ERROR_LEAK_RE.search(body):
            self.validation_4xx_streak += 1
            if self.validation_4xx_streak >= 3:
                return self._abort(
                    "uniform_4xx_validation",
                    "uniform_4xx_validation",
                    hint="⏹️ 连续 3 次返回同构 400/422 参数校验错误且无服务端异常特征，停止盲试。",
                )
        elif status not in (400, 422):
            self.validation_4xx_streak = 0

        return {"action": "continue"}

    def _warn(self, obs_tag, hint, *, evidence_refs=None):
        dec = {
            "action": "warn",
            "obs_tag": obs_tag,
            "hint": hint,
            "evidence_refs": list(dict.fromkeys(evidence_refs or [])),
        }
        self.last_decision = dec
        return dec

    def _abort(self, stop_reason, obs_tag, *, hint="", evidence_refs=None):
        dec = {
            "action": "abort",
            "stop_reason": stop_reason,
            "obs_tag": obs_tag,
            "hint": hint,
            "evidence_refs": list(dict.fromkeys(evidence_refs or [])),
        }
        self.last_decision = dec
        self.stop_info = dec
        return dec


_REDACTED_PLACEHOLDER_RE = re.compile(r"^(?:\*+|redacted|<redacted>|x{4,}|masked)$", re.I)
_PRIVATE_KEY_BLOCK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_NON_SECRET_KEY_SUFFIX_RE = re.compile(
    r"(?:^|_)(?:type|scheme|format|alg|algorithm|header|param|field|name|label|"
    r"hint|policy|length|min|max|ttl|expires_in|expires_at|endpoint|url|uri|"
    r"path|mode|method|enabled|required|status|count|version|scope|issuer|audience)\Z",
    re.I,
)
_NON_SECRET_VALUE_RE = re.compile(
    r"^(?:bearer|basic|digest|jwt|oauth|oauth2|cookie|session|header|query|body|"
    r"hs\d{3}|rs\d{3}|es\d{3}|none|required|optional|public|private|"
    r"authorization|x-api-key|api-key|token)$",
    re.I,
)
_EXPLICIT_SECRET_VALUE_RE = re.compile(
    r"(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{12,}|"
    r"ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|[a-z]+://[^/\s:@]+:[^/\s@]+@)",
)


def _is_plausible_secret_kv(key, val):
    v = str(val or "").strip()
    if not v or _REDACTED_PLACEHOLDER_RE.fullmatch(v):
        return False
    if _EXPLICIT_SECRET_VALUE_RE.search(v):
        return True
    k_norm = str(key or "").strip().lower().replace("-", "_")
    if _NON_SECRET_KEY_SUFFIX_RE.search(k_norm):
        return False
    if _NON_SECRET_VALUE_RE.fullmatch(v):
        return False
    if len(v) < 8:
        return False
    return True


def assess_same_as_anon_leak(body, status, result_head="", request_args="{}"):
    """对同匿名响应做敏感凭据/密钥泄露核验，防止双侧同泄误判安全或公开字段误升 proven。
    不因普通版本号响应头或认证方案描述字段（如 token_type=Bearer）误升。
    """
    if status != 200 or not body:
        return False, None, ""
    text = str(body)
    if _PRIVATE_KEY_BLOCK_RE.search(text):
        return True, "credential_or_secret_disclosure", "未登录与已认证响应同时包含私钥块"
    extracted = outputs.extract(text)
    real_keys = []
    for k, v in (extracted or {}).items():
        val = str((v or {}).get("value") or "").strip()
        if _is_plausible_secret_kv(k, val):
            real_keys.append(k)
    if real_keys:
        keys = ", ".join(sorted(real_keys)[:4])
        return True, "credential_or_secret_disclosure", f"未登录与已认证响应同时包含敏感凭据/密钥字段：{keys}"
    return False, None, ""
