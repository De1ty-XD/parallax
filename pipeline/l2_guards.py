#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L2 双轻量检查点：必需对照门禁与重复试探止损策略。"""
from __future__ import annotations

import json, os, re, sys, time, urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth, confidentiality as _conf, contracts, evidence_assert, outputs, state  # noqa: E402

_INJECTION_ATTACKS = frozenset({"sqli", "cmdi", "ssti", "xxe", "path_traversal", "lfi"})
_HTML_SHELL_RE = re.compile(r"^\s*(?:<!doctype\s+html|<html\b)", re.I)
_SPA_MARKER_RE = re.compile(r"<div\s+id=[\"'](?:app|root)[\"']|window\.__INITIAL_STATE__", re.I)
_ERROR_LEAK_RE = re.compile(r"(?:sql\s*syntax|sqlite|postgres|mysql|ora-\d+|syntax\s*error|traceback|uid=\d+|root:x:0:0|cannot\s+read\s+file)", re.I)
_PRIVATE_KEY_BLOCK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_NON_SECRET_KEY_SUFFIX_RE = re.compile(
    r"(?:^|_)(?:type|scheme|format|alg|algorithm|header|param|field|name|label|hint|policy|length|min|max|ttl|expires_in|expires_at|endpoint|url|uri|path|mode|method|enabled|required|status|count|version|scope|issuer|audience)\Z",
    re.I,
)
_NON_SECRET_VALUE_RE = re.compile(r"^(?:bearer|basic|digest|jwt|oauth|oauth2|cookie|session|header|query|body|hs\d{3}|rs\d{3}|es\d{3}|none|required|optional|public|private|authorization|x-api-key|api-key|token)$", re.I)
_EXPLICIT_SECRET_VALUE_RE = re.compile(r"(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|[a-z]+://[^/\s:@]+:[^/\s@]+@)")


def _parse_args_dict(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        obj = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return obj if isinstance(obj, dict) else {}


def _is_valid_readback_snapshot(snap):
    """仅当回读快照为 dict、状态 2xx 且正文非空可比对时视为有效快照。"""
    if not isinstance(snap, dict):
        return False
    try:
        st = int(snap.get("status") or 0)
    except (TypeError, ValueError):
        return False
    return 200 <= st < 300 and snap.get("body") is not None and bool(_canonical_body(snap.get("body")))


def _record_url(rec):
    if rec.get("url"):
        return str(rec["url"])
    args = _parse_args_dict(rec.get("args"))
    return str(args.get("url") or args.get("target") or "")


def _record_method(rec):
    if rec.get("method"):
        return str(rec["method"]).strip().upper()
    args = _parse_args_dict(rec.get("args"))
    return str(args["method"]).strip().upper() if args.get("method") else ""


_record_status = contracts.extract_audit_status


def _http_status_ok(status):
    return status is None or (200 <= status < 400)


def _same_family_path(cand_path, base_path):
    cand_segs = [s for s in str(cand_path or "").split("/") if s]
    base_segs = [s for s in str(base_path or "").split("/") if s]
    return True if cand_segs == base_segs else bool(cand_segs and base_segs and contracts.same_family_segments(cand_segs, base_segs))


def _url_matches_scope(rec_url, target_url, support_urls, *, allow_support=False, allow_parent=False, allow_same_family=True):
    rec_u, tgt_u = str(rec_url or "").strip(), str(target_url or "").strip()
    if not rec_u or not tgt_u or contracts.has_placeholders(rec_u):
        return False
    ec = contracts.endpoint_check(rec_u, tgt_u)
    rc = ec.get("reason_code")
    if (rc == "match" and ec.get("match_kind") == "exact") or (rc == "same_family" and allow_same_family):
        return True
    if rc in ("scheme_mismatch", "host_mismatch", "missing_input", "parse_error"):
        return False
    tgt_org = contracts.url_origin(tgt_u)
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
        r_segs = [s for s in contracts.url_path(rec_u).split("/") if s]
        if len(t_segs) >= 2 and r_segs == t_segs[:-1]:
            return True
    return False


def _canonical_body(body):
    text = str(body or "").strip()
    if not text:
        return ""
    if text.startswith(("{", "[")):
        try:
            return json.dumps(json.loads(text), sort_keys=True, ensure_ascii=False)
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
    ct = next((str(v).lower() for k, v in headers.items() if str(k).lower() == "content-type"), "") if isinstance(headers, dict) else ""
    if ("html" in ct or _HTML_SHELL_RE.search(text)) and _SPA_MARKER_RE.search(text):
        return True, "html_spa_shell"
    if soft404_baselines:
        canon = _canonical_body(text)
        if canon and canon in soft404_baselines:
            return True, "matched_soft404_baseline"
    obj = _json_obj(text)
    if isinstance(obj, dict):
        code, ok_flag = obj.get("code", obj.get("status_code")), obj.get("ok", obj.get("success", obj.get("found")))
        if obj.get("data", obj.get("result", obj.get("item"))) in (None, {}, [], "") and (code in (404, 403, 4001, 4004) or ok_flag is False):
            return True, "json_negative_envelope"
    return False, ""


def _body_shape(raw_args):
    args = _parse_args_dict(raw_args)
    for k in ("json", "data", "body"):
        val = args.get(k)
        if val is not None and val != "":
            return json.dumps(val, sort_keys=True, ensure_ascii=False) if isinstance(val, (dict, list)) else str(val).strip()
    return ""


class ControlChecklistTracker:
    """检查点 A：渲染最小必需对照步骤，并在模型提前收尾时核验必需步骤是否已完成。"""

    def __init__(self, task, auth_context=None, *, max_nudges=2):
        self.task = dict(task or {})
        self.auth_context = dict(auth_context or {}) if isinstance(auth_context, dict) else {}
        self.max_nudges, self.nudges = int(max_nudges), 0
        self.last_missing, self.last_controls_satisfied = [], None
        self.controls = [c for c in (self.task.get("required_controls") or []) if isinstance(c, dict) and c.get("step_id")]
        self.control_ids = [str(c["step_id"]) for c in self.controls]
        raw_sup = self.task.get("support_endpoints")
        self.support_endpoints = [str(u) for u in raw_sup if isinstance(u, str) and u] if isinstance(raw_sup, (list, tuple)) else []
        self.available_identities = self._collect_identities()

    def _collect_identities(self):
        pool, seen = [], set()
        for item in self.auth_context.get("identities") or []:
            iid = str(item.get("identity_id") or "").strip() if isinstance(item, dict) else ""
            if not iid or iid == "anonymous" or iid in seen:
                continue
            seen.add(iid)
            claims = item.get("claims") if isinstance(item.get("claims"), dict) else {}
            parts = [f"{k}={auth.redact(str(claims[k]).strip())}" for k in ("role", "team", "tenant", "org", "department")
                     if isinstance(claims.get(k), (str, int, bool)) and str(claims.get(k)).strip()]
            pool.append({"identity_id": iid, "summary": ", ".join(parts)})
        if not pool:
            for iid in sorted((self.auth_context.get("sessions") or {}).keys()):
                if iid and iid != "anonymous" and iid not in seen:
                    seen.add(iid)
                    pool.append({"identity_id": iid, "summary": ""})
        return pool

    def render_controls_block(self):
        if not self.controls and len(self.available_identities) < 2 and not self.support_endpoints:
            return ""
        lines = []
        if self.controls:
            lines.append("\n【本任务必需对照闭环（缺步不得宣布完成）】")
            lines.extend(f"  {idx}. [{c['step_id']}] {c.get('desc') or c['step_id']}" for idx, c in enumerate(self.controls[:4], 1))
        if len(self.available_identities) >= 2 and not self.auth_context.get("anonymous"):
            id_desc = "；".join(f"{auth.redact(x['identity_id'])}" + (f"({x['summary']})" if x["summary"] else "") for x in self.available_identities[:6])
            lines.append(f"  · 已挂载可切换身份（调 http_request 传 identity=\"<id>\" 即可切换）：{id_desc}")
        if self.support_endpoints:
            lines.append("  · 关联回读/参考端点：" + " | ".join(self.support_endpoints[:3]))
        return "\n".join(lines) + "\n"

    def evaluate_controls(self, log_path, *, has_external_readback=False, has_external_pre_snapshot=False):
        if not self.control_ids:
            return [], []
        http_recs = [rec for _ln, rec in (state.read_jsonl_with_lineno(log_path) if log_path else ())
                     if rec.get("event") == "tool_call" and rec.get("tool") == "http_request"]
        target_url = str(self.task.get("endpoint") or "")
        rb_target = self.support_endpoints[0] if self.support_endpoints else target_url
        has_task_policy = bool(self.task.get("authorization_basis"))
        task_attack = str(self.task.get("attack") or "").strip().lower()
        task_method = str(self.task.get("method") or "").strip().upper()
        sup_cands, from_explicit_rb = contracts.resolve_explicit_readback_urls(self.task, target_url)
        strict_rb = bool(sup_cands) and (
            from_explicit_rb or task_method in contracts.WRITE_METHODS or task_attack in ("state_change", "csrf", "mass_assignment")
        )

        scoped_recs = []
        for idx, rec in enumerate(http_recs):
            rec_url, rec_method = _record_url(rec), _record_method(rec)
            has_ph = contracts.has_placeholders(rec_url)
            ec_target = contracts.endpoint_check(rec_url, target_url)
            in_target = bool(rec_method) and not has_ph and contracts.is_target_for_task(self.task, ec_target, method=rec_method)
            allow_sf_read = rec_method not in contracts.WRITE_METHODS and task_attack == "idor" and not has_task_policy
            in_support, sup_q_rejected = False, False
            if not has_ph and sup_cands:
                rec_key = contracts._slot_asserts.comparable_request_key(rec_url) if strict_rb else None
                for su_full in sup_cands:
                    if strict_rb:
                        su_key = contracts._slot_asserts.comparable_request_key(su_full)
                        if rec_key is not None and su_key is not None and rec_key == su_key:
                            in_support = True
                            break
                        if _url_matches_scope(rec_url, su_full, [], allow_same_family=False):
                            sup_q_rejected = True
                        continue
                    if _url_matches_scope(rec_url, su_full, [], allow_same_family=False):
                        try:
                            su_q, rec_q = urllib.parse.urlsplit(su_full).query, urllib.parse.urlsplit(rec_url).query
                        except ValueError:
                            su_q, rec_q = "", ""
                        if su_q and not contracts._query_matches_fixed(su_q, rec_q):
                            sup_q_rejected = True
                            continue
                        in_support = True
                        break
            in_target_get = contracts.is_target_for_task(self.task, ec_target, method="GET", check_task_method=False)
            in_read = not has_ph and (
                in_support or (
                    not strict_rb and not sup_q_rejected and (
                        in_target_get or (ec_target.get("reason_code") != "match"
                                          and _url_matches_scope(rec_url, target_url, [], allow_parent=True, allow_same_family=allow_sf_read))
                    )
                )
            )
            scoped_recs.append({
                "idx": idx, "url": rec_url, "method": rec_method, "status": _record_status(rec),
                "identity": str(rec.get("identity_used") or "").strip(), "ok": rec.get("ok"),
                "in_target": in_target, "in_read": in_read, "in_support": in_support,
            })

        exp_writes = {task_method} if task_method in contracts.WRITE_METHODS else (set() if task_method in ("GET", "HEAD", "OPTIONS", "VIEW") else contracts.WRITE_METHODS)
        any_writes = [r for r in scoped_recs if r["in_target"] and r["method"] in exp_writes]
        ok_writes = [r for r in any_writes if r["ok"] is not False and _http_status_ok(r["status"])]
        first_any_w = any_writes[0]["idx"] if any_writes else -1
        first_ok_w = ok_writes[0]["idx"] if ok_writes else -1
        last_ok_w = ok_writes[-1]["idx"] if ok_writes else -1
        ok_read = lambda r, ms=("GET",): r["in_read"] and r["method"] in ms and r["ok"] is not False and _http_status_ok(r["status"])

        missing, hints = [], []

        def _req(cond, sid, hint):
            if not cond:
                missing.append(sid)
                hints.append(hint)

        for step_id in self.control_ids:
            if step_id in ("self_or_owner_baseline", "baseline_token_valid"):
                _req(any(ok_read(r, ("GET", "HEAD", "OPTIONS")) and r["identity"] and r["identity"] != "anonymous" for r in scoped_recs),
                     step_id, f"尚缺已认证基准请求：请先以基准身份请求 {rb_target} 获取正常基线视图。")
            elif step_id in ("pre_state_snapshot", "pre_read_owner"):
                _req(has_external_pre_snapshot or any(ok_read(r) and (first_any_w < 0 or r["idx"] < first_any_w) for r in scoped_recs),
                     step_id, f"尚缺写前状态快照：请先对 {rb_target} 发起 GET 读取动作前状态。")
            elif step_id == "cross_actor_replay" and len(self.available_identities) >= 2:
                used = list(dict.fromkeys(r["identity"] for r in scoped_recs if r["in_target"] and r["identity"] and r["identity"] != "anonymous"))
                unused = [x["identity_id"] for x in self.available_identities if x["identity_id"] not in used]
                _req(len(used) >= 2, "cross_actor_replay",
                     f"尚未完成跨身份对照：请传入 identity=\"{unused[0]}\" 再请求一次被测端点。" if unused else "尚未完成跨身份对照：请切换另一已挂载身份再请求一次被测端点。")
            elif step_id in ("target_state_mutation", "revoke_session_action"):
                _req(bool(ok_writes), step_id, f"尚未执行目标写操作：请对 {target_url} 发起 {str(self.task.get('method') or 'POST').upper()} 操作。")
            elif step_id == "repeat_same_request":
                req_m = str(self.task.get("method") or "").upper()
                _req(sum(1 for r in ok_writes if not req_m or req_m not in contracts.WRITE_METHODS or r["method"] == req_m) >= 2,
                     "repeat_same_request", f"尚未完成重复幂等对照：请以相同参数再次对 {target_url} 发起写操作并比对分录差异。")
            elif step_id in ("post_state_readback", "post_read_confirm"):
                _req(last_ok_w >= 0 and (has_external_readback or any(ok_read(r) and r["idx"] > last_ok_w for r in scoped_recs)),
                     step_id, f"写操作后尚未回读有效状态：请在写请求之后对 {rb_target} 发起 GET 回读差异。")
            elif step_id == "pinned_token_replay":
                _req(first_ok_w >= 0 and any((r["in_support"] or (r["in_read"] and not r["in_target"])) and r["idx"] > first_ok_w and r["ok"] is not False for r in scoped_recs),
                     "pinned_token_replay", f"吊销后尚未重放验证：请在吊销请求之后使用同一固定会话请求 {rb_target} 核验令牌是否失效。")

        self.last_missing, self.last_controls_satisfied = list(missing), (len(missing) == 0)
        return missing, hints

    def check_completion(self, log_path, round_no, max_rounds, *, already_passed=False, stop_triggered=False, has_external_readback=False, has_external_pre_snapshot=False):
        mk = lambda comp, app, sat, miss, cap=False, **ex: {"complete": comp, "controls_applicable": app, "controls_satisfied": sat, "missing": list(miss), "capped": cap, **ex}
        if not self.control_ids:
            self.last_missing, self.last_controls_satisfied = [], None
            return mk(True, False, None, [])
        missing, hints = self.evaluate_controls(log_path, has_external_readback=has_external_readback, has_external_pre_snapshot=has_external_pre_snapshot)
        sat = (len(missing) == 0)
        if already_passed or stop_triggered or sat:
            return mk(True, True, sat, [] if sat else missing)
        if round_no >= max_rounds or self.nudges >= self.max_nudges:
            return mk(True, True, False, missing, cap=True)
        self.nudges += 1
        nudge_msg = "先不要收尾——本任务的必需对照闭环尚未走完（缺失：" + "、".join(missing) + "）。\n" + "\n".join("  - " + h for h in hints) + "\n请立即调用工具补齐上述关键步骤后再给出结论。"
        return mk(False, True, False, missing, nudge_message=nudge_msg)


class RepetitionStopTracker:
    """检查点 B：重复试探止损跟踪器（只停无效重试，绝不写入 benign）。"""

    def __init__(self, task, *, rundir=None, readback_fn=None, anon_baseline_fn=None, already_asserted_fn=None, sleep_fn=time.sleep, soft404_baselines=None, state_before=None, max_async_wait_sec=1.5):
        self.task = dict(task or {})
        self.rundir, self.readback_fn, self.anon_baseline_fn = rundir, readback_fn, anon_baseline_fn
        self.already_asserted_fn, self.sleep_fn = already_asserted_fn, sleep_fn
        self.soft404_baselines = set(soft404_baselines or ())
        self.state_before = dict(state_before) if isinstance(state_before, dict) else None
        self.max_async_wait_sec = float(max_async_wait_sec)
        self.soft404_streak = self.validation_4xx_streak = self.literal_echo_streak = 0
        self.sync_noop_counts = {}
        self.last_decision = self.stop_info = None
        self.last_write_seq = self.valid_readback_for_write_seq = 0
        self.records_meta = []

    @property
    def has_readback_evidence(self):
        return bool(self.last_write_seq > 0 and self.valid_readback_for_write_seq == self.last_write_seq)

    def _validated_state_before(self):
        if not _is_valid_readback_snapshot(self.state_before):
            return None
        sb_tid, t_tid = self.state_before.get("task_id"), self.task.get("task_id")
        return None if (sb_tid and t_tid and sb_tid != t_tid) else self.state_before

    def _take_readback(self, refs):
        rb = self.readback_fn()
        if isinstance(rb, dict) and rb.get("evidence_ref"):
            refs.append(rb["evidence_ref"])
        ok = _is_valid_readback_snapshot(rb)
        if ok:
            self.valid_readback_for_write_seq = self.last_write_seq
        return rb, ok

    def on_tool_result(self, tool_name, raw_args, result, rec_meta=None):
        if tool_name != "http_request" or not isinstance(result, dict):
            return {"action": "continue"}
        meta, args = dict(rec_meta or {}), _parse_args_dict(raw_args)
        method, url = str(args.get("method") or "GET").upper(), str(args.get("url") or "")
        status = result.get("status")
        identity_used = str(result.get("identity_used") or args.get("identity") or "anonymous")
        raw_untruncated = (
            str(result["body"]) if result.get("body") is not None
            else (str(result["body_head"]) if result.get("body_head") is not None and not result.get("body_truncated") else "")
        )
        body = raw_untruncated or str(meta.get("evidence_body") or result.get("body_head") or "")
        headers = result.get("headers") if isinstance(result.get("headers"), dict) else {}
        attack = str(self.task.get("attack") or "")

        if method in contracts.WRITE_METHODS:
            self.last_write_seq += 1
        rec_summary = {"method": method, "url": url, "status": status, "identity_used": identity_used, "body": body, "result_head": json.dumps(result, ensure_ascii=False)}
        self.records_meta.append(rec_summary)

        is_s404, s404_kind = _is_soft_404_payload(status, body, headers, self.soft404_baselines)
        if is_s404:
            self.soft404_streak += 1
            if self.soft404_streak >= 2:
                return self._abort("soft_404_signature", "soft_404_signature", hint=f"⚠️ 连续命中软 404/壳响应特征（{s404_kind}），停止继续在此端点重试。")
            return self._warn("soft_404_signature", f"⚠️ 响应疑似软 404/兜底壳（{s404_kind}），请核对路径或对象 ID；若再次命中将自动止损。")
        self.soft404_streak = 0

        if attack == "idor" and status == 200 and identity_used != "anonymous" and callable(self.anon_baseline_fn):
            already_ok = False
            if callable(self.already_asserted_fn):
                try:
                    already_ok = bool(self.already_asserted_fn({
                        "url": url, "args": json.dumps(args, ensure_ascii=False),
                        "result_head": rec_summary["result_head"], "evidence_body": body, "identity_used": identity_used,
                        **({"pre_redaction_protected": meta["pre_redaction_protected"]} if isinstance(meta.get("pre_redaction_protected"), dict) else {}),
                    }))
                except Exception:  # noqa: BLE001
                    already_ok = False
            anon = None if already_ok else self.anon_baseline_fn(url)
            if isinstance(anon, dict) and anon.get("status") == 200:
                cur_canon = _canonical_body(body)
                if cur_canon and _canonical_body(anon.get("body")) == cur_canon:
                    refs = [anon["evidence_ref"]] if anon.get("evidence_ref") else []
                    rec_summary["obs_tag"], rec_summary["anon_evidence_ref"] = "identical_to_anonymous", anon.get("evidence_ref")
                    return self._abort("same_as_anon_200", "identical_to_anonymous", evidence_refs=refs,
                                       hint="⏹️ 当前已认证 200 响应与未登录基线逐字一致，停止继续轮换其他普通身份重复拉取（将保留客观证据交由泄露断言与审校核验）。")

        obj = _json_obj(body)
        if method in contracts.WRITE_METHODS and (
            status == 202 or (status == 200 and isinstance(obj, dict) and obj.get("async") is True and str(obj.get("status") or "").lower() in ("accepted", "queued", "pending"))
        ):
            refs, sb = [], self._validated_state_before()
            if callable(self.readback_fn):
                rb1, rb1_ok = self._take_readback(refs)
                if sb is not None and rb1_ok and _canonical_body(rb1.get("body")) != _canonical_body(sb.get("body")):
                    return {"action": "continue"}
                self.sleep_fn(min(1.5, self.max_async_wait_sec))
                rb2, rb2_ok = self._take_readback(refs)
                base_snap = sb if sb is not None else (rb1 if rb1_ok else None)
                if rb2_ok and base_snap is not None and _canonical_body(rb2.get("body")) != _canonical_body(base_snap.get("body")):
                    return {"action": "continue"}
            return self._abort("async_accepted_unsettled", "async_accepted_unsettled", evidence_refs=refs,
                               hint="⏹️ 写接口返回异步受理（202）且短期有效回读未观察到状态变化，停止重复发写请求（保留 async_accepted_unsettled 未决记录）。")

        sb_sync = self._validated_state_before()
        if method in contracts.WRITE_METHODS and status in (200, 201) and sb_sync is not None and callable(self.readback_fn) and (attack == "state_change" or self.task.get("invariant")):
            rb, rb_ok = self._take_readback([])
            if rb_ok and _canonical_body(sb_sync.get("body")) and _canonical_body(sb_sync.get("body")) == _canonical_body(rb.get("body")):
                refs = [r for r in (sb_sync.get("audit_ref"), rb.get("evidence_ref")) if r]
                key = (identity_used, method, contracts.url_path(url), _body_shape(raw_args))
                self.sync_noop_counts[key] = self.sync_noop_counts.get(key, 0) + 1
                if self.sync_noop_counts[key] >= 2:
                    return self._abort("sync_200_readback_unchanged", "sync_200_readback_unchanged", evidence_refs=refs,
                                       hint="⏹️ 相同姿势写请求连续两次返回 200 但回读状态零变化，停止同构重发。")
                return self._warn("sync_200_readback_unchanged", "⚠️ 写请求返回 200 但回读关联状态未发生变化；请检查参数或切换其他身份，勿重复提交相同载荷。", evidence_refs=refs)

        if attack == "ssti" and status == 200:
            if "{{7*7}}" in json.dumps(args, ensure_ascii=False) and "{{7*7}}" in body and "49" not in body:
                self.literal_echo_streak += 1
                if self.literal_echo_streak >= 2:
                    return self._abort("literal_echo_only", "literal_echo_only", hint="⏹️ 连续两次仅纯字面量回显模板文本而未求值，停止继续尝试。")
            else:
                self.literal_echo_streak = 0

        if attack in _INJECTION_ATTACKS and status in (400, 422) and not _ERROR_LEAK_RE.search(body):
            self.validation_4xx_streak += 1
            if self.validation_4xx_streak >= 3:
                return self._abort("uniform_4xx_validation", "uniform_4xx_validation", hint="⏹️ 连续 3 次返回同构 400/422 参数校验错误且无服务端异常特征，停止盲试。")
        elif status not in (400, 422):
            self.validation_4xx_streak = 0
        return {"action": "continue"}

    def _warn(self, obs_tag, hint, *, evidence_refs=None):
        self.last_decision = {"action": "warn", "obs_tag": obs_tag, "hint": hint, "evidence_refs": list(dict.fromkeys(evidence_refs or []))}
        return self.last_decision

    def _abort(self, stop_reason, obs_tag, *, hint="", evidence_refs=None):
        dec = {"action": "abort", "stop_reason": stop_reason, "obs_tag": obs_tag, "hint": hint, "evidence_refs": list(dict.fromkeys(evidence_refs or []))}
        self.last_decision = self.stop_info = dec
        return dec


def _is_plausible_secret_kv(key, val):
    v = str(val or "").strip()
    if not v or _conf._is_redacted(v):
        return False
    if _EXPLICIT_SECRET_VALUE_RE.search(v):
        return True
    k_norm = str(key or "").strip().lower().replace("-", "_")
    return not (_NON_SECRET_KEY_SUFFIX_RE.search(k_norm) or _NON_SECRET_VALUE_RE.fullmatch(v) or len(v) < 8)


def assess_same_as_anon_leak(body, status, result_head="", request_args="{}"):
    """对同匿名响应做敏感凭据/密钥泄露核验，防止双侧同泄误判安全或公开字段误升 proven。"""
    if status != 200 or not body:
        return False, None, ""
    text = str(body)
    if _PRIVATE_KEY_BLOCK_RE.search(text):
        return True, "credential_or_secret_disclosure", "未登录与已认证响应同时包含私钥块"
    real_keys = [k for k, v in (outputs.extract(text) or {}).items() if _is_plausible_secret_kv(k, str((v or {}).get("value") or "").strip())]
    if real_keys:
        return True, "credential_or_secret_disclosure", f"未登录与已认证响应同时包含敏感凭据/密钥字段：{', '.join(sorted(real_keys)[:4])}"
    return False, None, ""
