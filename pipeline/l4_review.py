#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L4 人审层：汇总证据并应用极性护栏与证据出处核验，将最终判定权保留给人工。"""
import os, re, sys, urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import authz_queue, evidence_assert, state  # noqa: E402

_SELF_NEGATION_RE = re.compile(r"(不成立|未开启|不存在目录|不存在列表|并非漏洞|不是漏洞|未发现|不构成|未能复现)", re.I)
_ABSENT_RE = re.compile(
    r"(?:不存在|未发生|未发现|不构成|未能复现)\s*(?:漏洞|越权读取|未授权访问|泄露|目录列表|任意文件读取)?|"
    r"未成立|不成立|无法成立|未开启|并非漏洞|不是漏洞|被(?:\s*(?:401|403)\s*)?(?:拒绝|拦截)|"
    r"返回\s*(?:401|403)(?!\d)|存在[^，。；\n]{0,12}(?:归属|权限|身份|访问)校验|(?:校验|控制|防护|鉴权)[^，。；\n]{0,12}生效|已修复|"
    r"\b(?:no|without)\s+(?:evidence\s+of\s+)?(?:an?\s+)?(?:vulnerability|exploit|bypass|unauthorized access)\b|"
    r"\b(?:does not|doesn't|did not|didn't|cannot|can't|not)\s+(?:exist|occur|hold|reproduce|succeed|vulnerable|exploitable|confirmed|present)\b|"
    r"\b(?:denied|blocked|prevented|rejected|fixed|patched|not reproduced)\b|"
    r"\b(?:attack|exploit|bypass)\s+(?:has\s+|was\s+)?(?:failed|unsuccessful)\b|"
    r"\b(?:vulnerability|exploit)\s+(?:is\s+|was\s+)?absent\b|\breturns?\s+(?:HTTP\s+)?(?:401|403)\b|"
    r"\b(?:ownership|authorization|access|security)\s+(?:checks?|controls?)\s+(?:are\s+|is\s+)?(?:effective|working|enforced|works?|succeeded)\b", re.I)
_PRESENT_RE = re.compile(
    r"(?:存在|发现|确认)[^，。；\n]{0,24}(?:漏洞|越权|注入|泄露|绕过)|(?:漏洞|越权|注入|攻击)[^，。；\n]{0,12}(?:成立|成功|存在|发生)|"
    r"(?:可|能够|成功)[^，。；\n]{0,24}(?:读取|直读|访问|修改|删除|伪造|执行|绕过)|"
    r"(?:越权读取|未授权访问|泄露|目录列表|任意文件读取)|\b(?:vulnerable|exploitable)\b|"
    r"\b(?:vulnerability|exploit|bypass|injection|unauthorized access)\s+(?:is\s+|was\s+)?(?:present|exists?|confirmed|successful|succeeded)\b|"
    r"\b(?:can|could|successfully)\s+(?:read|access|modify|delete|forge|execute|bypass)\b|\b(?:data (?:leak|exposure)|arbitrary (?:file read|code execution))\b", re.I)
_MISSING_CONTROL_RE = re.compile(
    r"(?:不存在|缺少|缺失|未实施|未开启|未启用)(?:鉴权|认证|授权|归属|权限|身份|访问|安全|签名|会话)?(?:校验|检查|控制|验证|鉴权|认证|授权|签名|防护)|"
    r"\b(?:no|missing|disabled)\s+(?:ownership|authorization|authentication|access|security|signature)\s+(?:checks?|controls?|verification)\b", re.I)
_BASELINE_RE = re.compile(r"基线|正常请求|对照|\b(?:baseline|control request|legitimate request)\b", re.I)
_PROMPT = "这是漏洞吗？[y]确认 [n]拒绝 [s]跳过 [q]退出并保存已审的: "
_AUTHZ_PROMPT = "越权复核三选一？[c]成立(human_confirmed) [l]合法(legitimate) [i]证据不足(insufficient) [q]退出保存: "
_UNCONFIRMED_STATES = ("needs_confirm", "insufficient_evidence")
_dedupe_str_list = state.dedupe_str_list

def classify_polarity(finding):
    """按标题和证据中的结论句分类；原始响应、证据指针不参与。"""
    f = finding if isinstance(finding, dict) else {}
    sentences = re.split(r"[。；;\n]|(?<=[.!?])\s+", str(f.get("model_evidence") or f.get("evidence") or ""))
    claim = str(f.get("title") or "") + "\n" + "\n".join(s for s in sentences if not _BASELINE_RE.search(s))
    missing_control = bool(_MISSING_CONTROL_RE.search(claim))
    claim = _MISSING_CONTROL_RE.sub(" ", claim)
    absent = bool(_ABSENT_RE.search(claim))
    present = missing_control or bool(_PRESENT_RE.search(_ABSENT_RE.sub(" ", claim)))
    if f.get("assert_passed") is True:
        return "present"
    if present and absent:
        return "unclear"
    return "absent" if absent else ("present" if present else "unclear")

def _queue_card_to_candidate_finding(card):
    tgt = card.get("target") if isinstance(card.get("target"), dict) else {}
    obs = card.get("observed_facts") if isinstance(card.get("observed_facts"), dict) else {}
    pol = card.get("pending_policy_question") if isinstance(card.get("pending_policy_question"), dict) else {}
    act = card.get("actor") if isinstance(card.get("actor"), dict) else {}
    tids = card.get("task_ids") if isinstance(card.get("task_ids"), list) else []
    fids = card.get("finding_ids") if isinstance(card.get("finding_ids"), list) else []
    refs = card.get("evidence_refs") if isinstance(card.get("evidence_refs"), list) else []
    method, url = str(tgt.get("method") or "GET").upper(), str(tgt.get("url") or tgt.get("resource_family") or "")
    fam, atk, summary, principal = str(tgt.get("resource_family") or url), str(card.get("attack") or "idor"), str(obs.get("summary") or ""), (act.get("identity_id") or "unknown")
    return {
        "card_id": card.get("card_id"), "task_id": tids[0] if tids else None, "finding_id": fids[0] if fids else None,
        "attack": atk, "authz_lane": evidence_assert.AUTHZ_LANE_A, "endpoint": url, "target": url, "method": method,
        "request": {"method": method, "url": url, "body": None}, "identity_used": principal,
        "title": f"[{atk}] {method} {fam}（待人工复核 · {card.get('observation_status') or 'needs_confirm'}）",
        "tier": evidence_assert.TIER_T2, "review_state": "needs_confirm", "status": "needs_confirm",
        "assert_passed": False, "assert_reason": summary, "missing": list(pol.get("missing_rules") or []),
        "proposition": {"principal": principal, "action": method, "resource": url, "expected": None, "observed": summary},
        "evidence_ref": refs[0] if refs else "", "evidence_refs": refs, "origin": "authz_early_handoff",
    }

def _candidates(rundir, *, include_authz_queue=True):
    error_task_ids = {t["task_id"] for t in (state.read(rundir, "l1") or []) if isinstance(t, dict) and isinstance(t.get("task_id"), str) and t["task_id"] and t.get("status") == "error"}
    findings = [f for f in (state.read(rundir, "l2_findings") or []) if isinstance(f, dict) and (f.get("task_id") is None or isinstance(f.get("task_id"), str)) and not authz_queue.finding_polluted_by_error_task(f, error_task_ids)]
    decisions = {d["task_id"]: d for d in (state.read(rundir, "l25") or []) if isinstance(d, dict) and isinstance(d.get("task_id"), str) and d["task_id"]}
    queue = []
    if include_authz_queue:
        try:
            queue = authz_queue.sync_queue(rundir) or []
        except Exception:                                         # noqa: BLE001
            raw_q = state.read(rundir, "authz_queue")
            queue = raw_q if isinstance(raw_q, list) else []

    card_by_fid, card_by_tid = {}, {}
    for c in queue:
        if isinstance(c, dict) and c.get("card_id"):
            for fid in (c.get("finding_ids") if isinstance(c.get("finding_ids"), (list, tuple)) else ()):
                if isinstance(fid, str) and fid:
                    card_by_fid[fid] = c
            for tid in (c.get("task_ids") if isinstance(c.get("task_ids"), (list, tuple)) else ()):
                if isinstance(tid, str) and tid:
                    card_by_tid.setdefault(tid, c)

    items, linked_card_ids = [], set()
    for f in findings:
        fid = f.get("finding_id") if isinstance(f.get("finding_id"), str) else ""
        tid = f.get("task_id") if isinstance(f.get("task_id"), str) else ""
        card = (card_by_fid.get(fid) if fid else None) or (card_by_tid.get(tid) if tid else None)
        if card and card.get("card_id"):
            linked_card_ids.add(card["card_id"])
        items.append({"idx": len(items) + 1, "finding": f, "l25": decisions.get(tid, {}) if tid else {}, "source": "l2_finding", "card": card})

    if include_authz_queue:
        for c in queue:
            if isinstance(c, dict) and c.get("card_id") and c["card_id"] not in linked_card_ids:
                q_f = _queue_card_to_candidate_finding(c)
                q_tid = q_f.get("task_id") if isinstance(q_f.get("task_id"), str) else ""
                items.append({"idx": len(items) + 1, "finding": q_f, "l25": decisions.get(q_tid, {}) if q_tid else {}, "source": "authz_queue", "card": c})
    return items

def provenance_gate_mode():
    return "strict" if str(os.environ.get("FX_L4_PROVENANCE_GATE", "warn") or "warn").strip().lower() == "strict" else "warn"

def _attempts_by_task(rundir):
    grouped = {}
    for att in (state.read(rundir, "l2_attempts") or []):
        if isinstance(att, dict) and isinstance(att.get("task_id"), str) and att["task_id"]:
            grouped.setdefault(att["task_id"], []).append(att)
    return grouped

def _raw_finding_refs(finding):
    if not isinstance(finding, dict):
        return []
    raw = [finding["evidence_ref"]] if isinstance(finding.get("evidence_ref"), str) else []
    if isinstance(finding.get("evidence_refs"), (list, tuple)):
        raw.extend(finding["evidence_refs"])
    return _dedupe_str_list(raw)

def _endpoint_path_key(record, *url_keys):
    d = record if isinstance(record, dict) else {}
    raw = next((d.get(k) for k in url_keys if d.get(k)), None) or (d.get("request").get("url") if isinstance(d.get("request"), dict) else None)
    if not (s := str(raw or "").strip()):
        return None
    try:
        p = urllib.parse.urlsplit(s)
    except ValueError:
        return None
    if not p.scheme or not p.hostname:
        return None
    path = (p.path.rstrip("/") or "/") if len(p.path or "/") > 1 else (p.path or "/")
    return (p.scheme.lower(), p.netloc.lower(), path)

def _resolve_finding_evidence(rundir, finding, attempts_by_task=None):
    """委托 state.resolve_evidence_refs 核验 finding 或同端点通过 attempt 的真实批次日志指针。"""
    f = finding if isinstance(finding, dict) else {}
    raw_refs = _raw_finding_refs(f)
    res = state.resolve_evidence_refs(rundir, raw_refs) if raw_refs else {"ok": False, "invalid": []}
    if res.get("ok"):
        refs = res["refs"]
        if isinstance(f.get("evidence_refs"), (list, tuple)) and f["evidence_refs"]:
            raw_to_norm = {v["raw_ref"]: v["ref"] for v in (res.get("valid") or []) if v.get("raw_ref") and v.get("ref")}
            chain = _dedupe_str_list(list(f["evidence_refs"]) + ([f["evidence_ref"]] if isinstance(f.get("evidence_ref"), str) else []))
            refs = _dedupe_str_list(raw_to_norm[r] for r in chain if r in raw_to_norm) or refs
        return {"ok": True, "status": "ok", "primary_ref": res["primary_ref"], "refs": refs, "source": "finding", "raw_refs": raw_refs, "error": ""}

    tid = f.get("task_id")
    passing = sorted(
        (a for a in ((attempts_by_task or {}).get(tid) or () if isinstance(tid, str) else ()) if isinstance(a, dict) and a.get("assert_passed") is True),
        key=lambda a: (1 if a.get("status") == 200 else 0, len(str(a.get("response_short") or "")), a.get("attempt_no") or 0),
        reverse=True,
    )
    f_ep = _endpoint_path_key(f, "endpoint", "target")
    matching = [a for a in passing if f_ep and _endpoint_path_key(a, "url", "endpoint") == f_ep]
    if passing and not matching:
        return {"ok": False, "status": "attempt_endpoint_mismatch", "primary_ref": "", "refs": [], "source": "none", "raw_refs": raw_refs, "needs_confirm": True, "error": "passing attempts belong to a different endpoint than the finding"}
    att_raw = _dedupe_str_list(
        ref for att in matching
        for ref in (*(att.get("evidence_refs") if isinstance(att.get("evidence_refs"), (list, tuple)) else ()), *(att.get(k) for k in ("evidence_ref", "audit_ref") if isinstance(att.get(k), str)))
    )
    if att_raw and (att_res := state.resolve_evidence_refs(rundir, att_raw)).get("ok"):
        return {"ok": True, "status": "recovered_from_attempt", "primary_ref": att_res["primary_ref"], "refs": att_res["refs"], "source": "attempt_fallback", "raw_refs": raw_refs, "error": ""}
    if not raw_refs:
        return {"ok": False, "status": "missing_evidence_ref", "primary_ref": "", "refs": [], "source": "none", "raw_refs": raw_refs, "error": "finding and passing attempts lack a log evidence_ref"}
    reasons = ",".join(dict.fromkeys(str(x.get("reason") or "invalid") for x in res.get("invalid", []))) or "invalid"
    return {"ok": False, "status": "unresolvable_evidence_ref", "primary_ref": "", "refs": [], "source": "none", "raw_refs": raw_refs, "error": f"evidence_ref could not be resolved in batch logs ({reasons})"}

def _render(item):
    f, d = item["finding"], item["l25"]
    req = f.get("request") if isinstance(f.get("request"), dict) else {}
    method, url = (req.get("method") or f.get("method") or "GET").upper(), (req.get("url") or f.get("endpoint") or f.get("target") or "—")
    return f"#{item['idx']}  {f.get('title')}\n    L2.5: {d.get('verdict', '—')}（{d.get('why', '')}）\n    请求  {method} {url}\n    响应  {f.get('response_short')}\n    证据  {', '.join(_raw_finding_refs(f)) or '（无证据指针）'}"

def _t2_detail(finding):
    f = finding if isinstance(finding, dict) else {}
    prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
    return {
        "finding_id": f.get("finding_id"), "tier": f.get("tier"), "proposition": prop,
        "missing": [str(x) for x in (f.get("missing") or []) if str(x).strip()],
        "observed": str(prop.get("observed") or f.get("assert_reason") or ""), "evidence_refs": _raw_finding_refs(f),
    }

def _non_confirmable_reason(finding, l25_dec):
    """返回 (is_non_confirmable, reason_code, review_state)。"""
    f, d = (finding if isinstance(finding, dict) else {}), (l25_dec if isinstance(l25_dec, dict) else {})
    if evidence_assert.authz_force_human_enabled():
        lane = str(f.get("authz_lane") or "").strip() or (
            evidence_assert.classify_authz_lane(
                f.get("attack"), verdict={"tier": f.get("tier"), "proposition": f.get("proposition"), "reason": f.get("assert_reason")},
                evidence_body=str(f.get("response_short") or f.get("model_evidence") or ""),
            ) if f.get("attack") else ""
        )
        if lane == evidence_assert.AUTHZ_LANE_A:
            return True, "authz_force_human:A_human_authz", "needs_confirm"
    if str(f.get("tier") or "") == "T2":
        return True, "finding_tier:T2", "needs_confirm"
    for prefix, val in (("finding_review_state", f.get("review_state")), ("finding_status", f.get("status")), ("l25_verdict", d.get("verdict"))):
        if val in _UNCONFIRMED_STATES:
            return True, f"{prefix}:{val}", val
    return False, None, None

def record_human_decision(rundir, card_id, verdict, *, note="", severity=None, reviewer="human", sync_global_taskcard=False):
    return authz_queue.apply_human_decision(rundir, card_id, verdict, note=note, severity=severity, reviewer=reviewer, sync_global_taskcard=sync_global_taskcard)

def export_false_positives(rundir, out_path=None):
    return authz_queue.export_false_positive_samples(rundir, out_path=out_path)

def _preserved_human_decision_for(card, prev_l4_by_card, prev_l4_by_fid, f):
    if isinstance(card, dict) and isinstance(hd := card.get("human_decision"), dict) and hd.get("verdict") in ("human_confirmed", "legitimate"):
        cid, verdict = card.get("card_id"), hd["verdict"]
        if cid and cid in prev_l4_by_card:
            return dict(prev_l4_by_card[cid])
        return {
            "card_id": cid, "task_id": f.get("task_id"), "finding_id": f.get("finding_id"),
            "attack": f.get("attack") or card.get("attack"), "authz_lane": evidence_assert.AUTHZ_LANE_A,
            "source": "authz_queue", "title": f.get("title"), "decision": verdict, "status": verdict,
            "review_state": verdict, "review_mode": "human", "severity": hd.get("severity"),
            "reason": f"human_decision:{verdict}", "note": hd.get("note") or hd.get("label") or "",
            "polarity": "present" if verdict == "human_confirmed" else None, "decided_at": hd.get("decided_at"), **_t2_detail(f),
        }
    fid = f.get("finding_id") if isinstance(f, dict) else None
    if isinstance(fid, str) and fid in prev_l4_by_fid:
        prev = prev_l4_by_fid[fid]
        if prev.get("review_mode") == "human" and prev.get("decision") in ("human_confirmed", "legitimate"):
            return dict(prev)
    return None

def _build_reviewed_decision(rundir, f, attempts_by_task, *, mode, decision, gate_mode, verdict=None, severity=None, self_neg=False):
    base = {"task_id": f.get("task_id"), "title": f.get("title"), "severity": severity, "review_mode": mode}
    if decision != "accept":
        if mode == "auto":
            return {
                **base, "decision": "reject", "reason": "self_negation" if self_neg else f"l25_verdict:{verdict}",
                "note": f"auto：标题自否定拦截（L2.5 verdict={verdict}）" if self_neg else f"auto：按 L2.5 verdict={verdict} 机械决定",
            }
        return {**base, "finding_id": f.get("finding_id"), "evidence_tier": f.get("tier") or "T3", "decision": "reject", "reason": "human_reject", "note": ""}

    prov = _resolve_finding_evidence(rundir, f, attempts_by_task)
    if prov["ok"]:
        return {
            **base, "finding_id": f.get("finding_id"), "evidence_tier": f.get("tier") or "T3", "decision": "accept",
            "evidence_ref": prov["primary_ref"], "evidence_refs": prov["refs"], "provenance_ok": True, "provenance_status": prov["status"],
            "note": f"auto：按 L2.5 verdict={verdict} 机械决定（出处={prov['status']}）" if mode == "auto" else "",
        }
    raw_ref = str(f.get("evidence_ref") or "")
    if mode == "auto" and (prov.get("needs_confirm") or gate_mode == "strict"):
        note = f"证据兜底端点不一致，保留待核：{prov['status']} — {prov['error']}" if prov.get("needs_confirm") else f"证据出处门禁拦截（strict）：{prov['status']} — {prov['error']}"
        return {
            **base, "finding_id": f.get("finding_id"), "evidence_tier": f.get("tier") or "T3", "decision": "needs_confirm",
            "status": prov["status"], "review_state": "needs_confirm", "reason": prov["status"], "origin": "provenance_guard",
            "provenance_ok": False, "provenance_status": prov["status"], "evidence_error": prov["error"], "evidence_ref": raw_ref, "evidence_refs": [], "note": note,
        }
    note = f"auto：按 L2.5 verdict={verdict} 机械决定 [证据警告: {prov['status']}]" if mode == "auto" else f"人工确认 [证据警告: {prov['status']}]"
    rec = {
        **base, "decision": "accept", "origin": "provenance_warning", "provenance_ok": False,
        "provenance_status": prov["status"], "evidence_error": prov["error"], "evidence_ref": raw_ref, "evidence_refs": [], "note": note,
    }
    if mode == "human":
        rec.update(finding_id=f.get("finding_id"), evidence_tier=f.get("tier") or "T3")
    return rec

def _prompt_choice(prompt, valid_choices, hint):
    while True:
        if (ans := input(prompt).strip().lower()) in valid_choices or ans == "q":
            return ans
        print(hint)

def run(rundir, *, interactive=True):
    prev_l4_raw = state.read(rundir, "l4")
    prev_l4 = prev_l4_raw if isinstance(prev_l4_raw, list) else []
    prev_l4_by_card = {r["card_id"]: r for r in prev_l4 if isinstance(r, dict) and isinstance(r.get("card_id"), str) and r["card_id"]}
    prev_l4_by_fid = {r["finding_id"]: r for r in prev_l4 if isinstance(r, dict) and isinstance(r.get("finding_id"), str) and r["finding_id"]}

    items = _candidates(rundir)
    decisions = []
    if not items:
        print("  （没有候选发现可审——l2_findings.json 与越权人工队列均为空）")
        state.write(rundir, "l4", decisions)
        return decisions

    attempts_by_task, gate_mode, adjudicated_card_ids = _attempts_by_task(rundir), provenance_gate_mode(), set()

    def _finalize(quit_early=False):
        if quit_early:
            seen_c = {d.get("card_id") for d in decisions if isinstance(d, dict) and d.get("card_id")}
            seen_f = {d.get("finding_id") for d in decisions if isinstance(d, dict) and d.get("finding_id")}
            for prev in prev_l4:
                if isinstance(prev, dict) and prev.get("review_mode") == "human" and prev.get("decision") in ("human_confirmed", "legitimate"):
                    pc, pf = prev.get("card_id"), prev.get("finding_id")
                    if not ((pc and pc in seen_c) or (pf and pf in seen_f)):
                        decisions.append(dict(prev))
                        if pc:
                            seen_c.add(pc)
                        if pf:
                            seen_f.add(pf)
            print(f"  已保存 {len(decisions)} 条审定结果，退出。")
        for dec in decisions:
            if dec.get("decision") == "accept":
                dec.setdefault("polarity", "present")
        state.write(rundir, "l4", decisions)
        return decisions

    for item in items:
        f = item["finding"]
        card = item.get("card") if isinstance(item.get("card"), dict) else None
        cid = card.get("card_id") if isinstance(card, dict) else None
        if cid and cid in adjudicated_card_ids:
            continue
        if (preserved := _preserved_human_decision_for(card, prev_l4_by_card, prev_l4_by_fid, f)) is not None:
            decisions.append(preserved)
            if cid:
                adjudicated_card_ids.add(cid)
            continue

        nc_blocked, nc_reason, rs = _non_confirmable_reason(f, item["l25"])
        if nc_blocked:
            if interactive and card is not None and cid:
                print(f"\n{authz_queue.render_cards_markdown([card])}", end="")
                ans = _prompt_choice(_AUTHZ_PROMPT, ("c", "l", "i"), "  输入 c(成立)/l(合法)/i(证据不足)/q(退出)")
                if ans == "q":
                    return _finalize(quit_early=True)
                v_map = {"c": "human_confirmed", "l": "legitimate", "i": "insufficient"}
                note = input("    备注（可选，直接回车跳过）: ").strip()
                sev = (input("    严重度 [critical/high/medium/low，默认 high]: ").strip() or "high") if ans == "c" else None
                decisions.append(authz_queue.apply_human_decision(rundir, cid, v_map[ans], note=note, severity=sev)["l4_entry"])
                adjudicated_card_ids.add(cid)
                continue
            rec_nc = {
                "task_id": f.get("task_id"), "title": f.get("title"), "decision": "needs_confirm", "status": "needs_confirm",
                "review_state": rs, "reason": nc_reason, "origin": f.get("origin") or item["l25"].get("origin") or "needs_confirm_guard",
                "severity": None, "note": f"隔离拦截：{nc_reason} 不得自动或直接判为 accept", **_t2_detail(f),
            }
            if card is not None and cid:
                rec_nc.update(card_id=cid, source=item.get("source") or "authz_queue", attack=f.get("attack") or card.get("attack"), authz_lane=evidence_assert.AUTHZ_LANE_A)
            decisions.append(rec_nc)
            continue

        if (polarity := classify_polarity(f)) in ("absent", "unclear"):
            status = "rejected_negative" if polarity == "absent" else "polarity_unclear"
            decisions.append({"task_id": f.get("task_id"), "title": f.get("title"), "decision": "reject", "severity": None, "polarity": polarity, "status": status, "reason": status, "note": status})
            continue

        if not interactive:
            verdict = "proven" if item["l25"].get("verdict") is None else item["l25"].get("verdict")
            self_neg = bool(_SELF_NEGATION_RE.search(_MISSING_CONTROL_RE.sub(" ", str(f.get("title") or ""))))
            decision = "reject" if self_neg else ("accept" if verdict == "proven" else "reject")
            decisions.append(_build_reviewed_decision(rundir, f, attempts_by_task, mode="auto", decision=decision, gate_mode=gate_mode, verdict=verdict, self_neg=self_neg))
            continue

        print(f"\n{_render(item)}")
        ans = _prompt_choice(_PROMPT, ("y", "n", "s"), "  输入 y/n/s/q")
        if ans == "q":
            return _finalize(quit_early=True)
        if ans == "s":
            continue
        decision = "accept" if ans == "y" else "reject"
        sev = (input("    严重度 [critical/high/medium/low，默认 medium]: ").strip() or "medium") if decision == "accept" else None
        decisions.append(_build_reviewed_decision(rundir, f, attempts_by_task, mode="human", decision=decision, gate_mode=gate_mode, severity=sev))

    return _finalize()
