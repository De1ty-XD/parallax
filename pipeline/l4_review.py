#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L4 人审层：汇总证据并应用极性护栏，将最终判定权保留给人工。
极性护栏仅阻止否定或含糊结论进入已证实集合；--auto 仅用于自动化测试与演示。
"""
import os
import re
import sys
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MVP = os.path.join(_ROOT, "mvp")
for _p in (_HERE, _MVP):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import authz_queue      # noqa: E402
import evidence_assert  # noqa: E402
import state            # noqa: E402

# 标题里出现这些词 = 模型自己下了否定结论，不该进【已证实】
_SELF_NEGATION_RE = re.compile(
    r"(不成立|未开启|不存在目录|不存在列表|并非漏洞|不是漏洞|未发现|不构成|未能复现)", re.I)

# 极性只决定候选如何路由，不改动 L2 的断言结果。
_ABSENT_RE = re.compile(
    r"(?:不存在|未发生|未发现|不构成|未能复现)\s*(?:漏洞|越权读取|未授权访问|泄露|目录列表|任意文件读取)?|"
    r"未成立|不成立|无法成立|未开启|"
    r"并非漏洞|不是漏洞|被(?:\s*(?:401|403)\s*)?(?:拒绝|拦截)|"
    r"返回\s*(?:401|403)(?!\d)|存在[^，。；\n]{0,12}(?:归属|权限|身份|访问)校验|"
    r"(?:校验|控制|防护|鉴权)[^，。；\n]{0,12}生效|已修复|"
    r"\b(?:no|without)\s+(?:evidence\s+of\s+)?(?:an?\s+)?"
    r"(?:vulnerability|exploit|bypass|unauthorized access)\b|"
    r"\b(?:does not|doesn't|did not|didn't|cannot|can't|not)\s+"
    r"(?:exist|occur|hold|reproduce|succeed|vulnerable|exploitable|confirmed|present)\b|"
    r"\b(?:denied|blocked|prevented|rejected|fixed|patched|not reproduced)\b|"
    r"\b(?:attack|exploit|bypass)\s+(?:has\s+|was\s+)?(?:failed|unsuccessful)\b|"
    r"\b(?:vulnerability|exploit)\s+(?:is\s+|was\s+)?absent\b|"
    r"\breturns?\s+(?:HTTP\s+)?(?:401|403)\b|"
    r"\b(?:ownership|authorization|access|security)\s+(?:checks?|controls?)"
    r"\s+(?:are\s+|is\s+)?(?:effective|working|enforced|works?|succeeded)\b", re.I)
_PRESENT_RE = re.compile(
    r"(?:存在|发现|确认)[^，。；\n]{0,24}(?:漏洞|越权|注入|泄露|绕过)|"
    r"(?:漏洞|越权|注入|攻击)[^，。；\n]{0,12}(?:成立|成功|存在|发生)|"
    r"(?:可|能够|成功)[^，。；\n]{0,24}(?:读取|直读|访问|修改|删除|伪造|执行|绕过)|"
    r"(?:越权读取|未授权访问|泄露|目录列表|任意文件读取)|"
    r"\b(?:vulnerable|exploitable)\b|"
    r"\b(?:vulnerability|exploit|bypass|injection|unauthorized access)"
    r"\s+(?:is\s+|was\s+)?(?:present|exists?|confirmed|successful|succeeded)\b|"
    r"\b(?:can|could|successfully)\s+(?:read|access|modify|delete|forge|execute|bypass)\b|"
    r"\b(?:data (?:leak|exposure)|arbitrary (?:file read|code execution))\b", re.I)
# 缺失控制本身是肯定风险的陈述，不能把其中的“不存在”当作漏洞不存在。
_MISSING_CONTROL_RE = re.compile(
    r"(?:不存在|缺少|缺失|未实施)(?:归属|权限|身份|访问|安全)(?:校验|检查|控制|验证)|"
    r"\b(?:no|missing)\s+(?:ownership|authorization|access|security)\s+(?:checks?|controls?)\b", re.I)
_BASELINE_RE = re.compile(r"基线|正常请求|对照|\b(?:baseline|control request|legitimate request)\b", re.I)


def polarity_enabled():
    return os.environ.get("FX_L4_POLARITY", "1") != "0"


def classify_polarity(finding):
    """按标题和证据中的结论句分类；原始响应、证据指针不参与。"""
    title = str(finding.get("title") or "")
    evidence = finding.get("model_evidence") or finding.get("evidence") or ""
    # 基线句里的状态码只描述对照请求，不代表攻击结论。
    sentences = re.split(r"[。；;\n]|(?<=[.!?])\s+", str(evidence))
    claim = title + "\n" + "\n".join(
        sentence for sentence in sentences if not _BASELINE_RE.search(sentence))
    missing_control = bool(_MISSING_CONTROL_RE.search(claim))
    claim = _MISSING_CONTROL_RE.sub(" ", claim)
    absent = bool(_ABSENT_RE.search(claim))
    # 去掉否定短语，避免把“不存在漏洞”里的“存在漏洞”再算成肯定。
    positive_claim = _ABSENT_RE.sub(" ", claim)
    present = missing_control or bool(_PRESENT_RE.search(positive_claim))
    # assert_passed=True 为确定性肯定信号，优先于标题措辞判据。
    if finding.get("assert_passed") is True:
        return "present"
    if present and absent:
        return "unclear"
    if absent:
        return "absent"
    return "present" if present else "unclear"


_PROMPT = "这是漏洞吗？[y]确认 [n]拒绝 [s]跳过 [q]退出并保存已审的: "
_AUTHZ_PROMPT = "越权复核三选一？[c]成立(human_confirmed) [l]合法(legitimate) [i]证据不足(insufficient) [q]退出保存: "


def _queue_card_to_candidate_finding(card):
    tgt = card.get("target") if isinstance(card.get("target"), dict) else {}
    obs = card.get("observed_facts") if isinstance(card.get("observed_facts"), dict) else {}
    pol = card.get("pending_policy_question") if isinstance(card.get("pending_policy_question"), dict) else {}
    act = card.get("actor") if isinstance(card.get("actor"), dict) else {}
    tids = card.get("task_ids") if isinstance(card.get("task_ids"), list) else []
    fids = card.get("finding_ids") if isinstance(card.get("finding_ids"), list) else []
    refs = card.get("evidence_refs") if isinstance(card.get("evidence_refs"), list) else []
    method = str(tgt.get("method") or "GET").upper()
    url = str(tgt.get("url") or tgt.get("resource_family") or "")
    fam = str(tgt.get("resource_family") or url)
    atk = str(card.get("attack") or "idor")
    return {
        "card_id": card.get("card_id"),
        "task_id": tids[0] if tids else None,
        "finding_id": fids[0] if fids else None,
        "attack": atk,
        "authz_lane": evidence_assert.AUTHZ_LANE_A,
        "endpoint": url,
        "target": url,
        "method": method,
        "request": {"method": method, "url": url, "body": None},
        "identity_used": act.get("identity_id") or "unknown",
        "title": f"[{atk}] {method} {fam}（待人工复核 · {card.get('observation_status') or 'needs_confirm'}）",
        "tier": evidence_assert.TIER_T2,
        "review_state": "needs_confirm",
        "status": "needs_confirm",
        "assert_passed": False,
        "assert_reason": str(obs.get("summary") or ""),
        "missing": list(pol.get("missing_rules") or []),
        "proposition": {
            "principal": act.get("identity_id") or "unknown",
            "action": method,
            "resource": url,
            "expected": None,
            "observed": str(obs.get("summary") or ""),
        },
        "evidence_ref": refs[0] if refs else "",
        "evidence_refs": refs,
        "origin": "authz_early_handoff",
    }


def _candidates(rundir, *, include_authz_queue=True):
    # 过滤状态文件中的非 dict 异常行。
    # 排除 l1_tasks.json 中已标 error 的任务及其合并/升级产物，并对非字符串 task_id 做防御。
    error_task_ids = {
        t["task_id"] for t in (state.read(rundir, "l1") or [])
        if isinstance(t, dict) and isinstance(t.get("task_id"), str) and t["task_id"] and t.get("status") == "error"
    }

    findings = [
        f for f in (state.read(rundir, "l2_findings") or [])
        if isinstance(f, dict)
        and (f.get("task_id") is None or isinstance(f.get("task_id"), str))
        and not authz_queue.finding_polluted_by_error_task(f, error_task_ids)
    ]
    decisions = {
        d["task_id"]: d
        for d in (state.read(rundir, "l25") or [])
        if isinstance(d, dict) and isinstance(d.get("task_id"), str) and d["task_id"]
    }

    queue = []
    if include_authz_queue:
        try:
            queue = authz_queue.sync_queue(rundir) or []
        except Exception:                                         # noqa: BLE001
            raw_q = state.read(rundir, "authz_queue")
            queue = raw_q if isinstance(raw_q, list) else []

    card_by_fid = {}
    card_by_tid = {}
    for c in queue:
        if not isinstance(c, dict) or not c.get("card_id"):
            continue
        for fid in (c.get("finding_ids") or ()):
            if isinstance(fid, str) and fid:
                card_by_fid[fid] = c
        for tid in (c.get("task_ids") or ()):
            if isinstance(tid, str) and tid:
                card_by_tid.setdefault(tid, c)

    items = []
    linked_card_ids = set()
    for f in findings:
        fid = f.get("finding_id") if isinstance(f.get("finding_id"), str) else ""
        tid = f.get("task_id") if isinstance(f.get("task_id"), str) else ""
        card = (card_by_fid.get(fid) if fid else None) or (card_by_tid.get(tid) if tid else None)
        if card and card.get("card_id"):
            linked_card_ids.add(card["card_id"])
        items.append({
            "idx": len(items) + 1,
            "finding": f,
            "l25": (decisions.get(tid, {}) if tid else {}),
            "source": "l2_finding",
            "card": card,
        })

    # l2_findings.json 为空时仍纳入越权队列卡片。
    if include_authz_queue:
        for c in queue:
            if not isinstance(c, dict) or not c.get("card_id"):
                continue
            if c["card_id"] in linked_card_ids:
                continue
            q_f = _queue_card_to_candidate_finding(c)
            q_tid = q_f.get("task_id") if isinstance(q_f.get("task_id"), str) else ""
            items.append({
                "idx": len(items) + 1,
                "finding": q_f,
                "l25": (decisions.get(q_tid, {}) if q_tid else {}),
                "source": "authz_queue",
                "card": c,
            })

    return items


def provenance_gate_mode():
    """证据出处门禁模式：'warn'（默认，标警告不强降）或 'strict'（无有效日志指针降为待确认）。"""
    mode = str(os.environ.get("FX_L4_PROVENANCE_GATE", "warn") or "warn").strip().lower()
    return "strict" if mode == "strict" else "warn"


def _attempts_by_task(rundir):
    """按 task_id 聚合 l2_attempts，供证据出处回溯。"""
    grouped = {}
    for att in (state.read(rundir, "l2_attempts") or []):
        if isinstance(att, dict) and isinstance(att.get("task_id"), str) and att["task_id"]:
            grouped.setdefault(att["task_id"], []).append(att)
    return grouped


_dedupe_str_list = state.dedupe_str_list


def _raw_finding_refs(finding):
    if not isinstance(finding, dict):
        return []
    raw = []
    if isinstance(finding.get("evidence_ref"), str):
        raw.append(finding["evidence_ref"])
    if isinstance(finding.get("evidence_refs"), (list, tuple)):
        raw.extend(finding["evidence_refs"])
    return _dedupe_str_list(raw)


def _attempt_candidate_refs(attempt):
    if not isinstance(attempt, dict):
        return []
    raw = []
    if isinstance(attempt.get("evidence_refs"), (list, tuple)):
        raw.extend(attempt["evidence_refs"])
    for key in ("evidence_ref", "audit_ref"):
        if isinstance(attempt.get(key), str):
            raw.append(attempt[key])
    return _dedupe_str_list(raw)


def _endpoint_path_key(value):
    """端点比对键：源站 + 路径（忽略查询与片段，探测值不改变任务端点）。"""
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    if not parts.scheme or not parts.hostname:
        return None
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return (parts.scheme.lower(), parts.netloc.lower(), path)


def _finding_endpoint_key(finding):
    f = finding if isinstance(finding, dict) else {}
    raw = f.get("endpoint") or f.get("target")
    if not raw:
        req = f.get("request") if isinstance(f.get("request"), dict) else {}
        raw = req.get("url")
    return _endpoint_path_key(raw)


def _attempt_endpoint_key(attempt):
    a = attempt if isinstance(attempt, dict) else {}
    raw = a.get("url") or a.get("endpoint")
    if not raw:
        req = a.get("request") if isinstance(a.get("request"), dict) else {}
        raw = req.get("url")
    return _endpoint_path_key(raw)


def _attempt_matches_finding_endpoint(finding, attempt):
    f_key = _finding_endpoint_key(finding)
    a_key = _attempt_endpoint_key(attempt)
    return bool(f_key and a_key and f_key == a_key)


def _resolve_finding_evidence(rundir, finding, attempts_by_task=None):
    """核验 finding 是否有可解析到本批次 logs/ 的真实日志行指针。

    仅按顺序尝试：
      1. finding 自身的 evidence_refs / evidence_ref
      2. 同 task_id 且 assert_passed 为 True 的 attempt（按最强尝试优先）
    绝不接受非日志标签或越界路径。
    """
    f = finding if isinstance(finding, dict) else {}
    raw_refs = _raw_finding_refs(f)
    res = state.resolve_evidence_refs(rundir, raw_refs) if raw_refs else {"ok": False, "invalid": []}
    if res.get("ok"):
        refs = res["refs"]
        if isinstance(f.get("evidence_refs"), (list, tuple)) and f["evidence_refs"]:
            raw_to_norm = {
                v["raw_ref"]: v["ref"]
                for v in (res.get("valid") or [])
                if v.get("raw_ref") and v.get("ref")
            }
            chain_raw = _dedupe_str_list(
                list(f["evidence_refs"])
                + ([f["evidence_ref"]] if isinstance(f.get("evidence_ref"), str) else [])
            )
            reordered = _dedupe_str_list(raw_to_norm[r] for r in chain_raw if r in raw_to_norm)
            if reordered:
                refs = reordered
        return {
            "ok": True,
            "status": "ok",
            "primary_ref": res["primary_ref"],
            "refs": refs,
            "source": "finding",
            "raw_refs": raw_refs,
            "error": "",
        }

    tid = f.get("task_id")
    att_rows = (attempts_by_task or {}).get(tid) if isinstance(tid, str) else ()
    passing = [
        a for a in (att_rows or ())
        if isinstance(a, dict) and a.get("assert_passed") is True
    ]
    passing.sort(
        key=lambda a: (
            1 if a.get("status") == 200 else 0,
            len(str(a.get("response_short") or "")),
            a.get("attempt_no") or 0,
        ),
        reverse=True,
    )
    # 同 task 可能覆盖多个命题；兜底只接受端点一致的 attempt，绝不把
    # 另一个对象/主机的通过指针挂到当前 finding 上。
    matching = [a for a in passing if _attempt_matches_finding_endpoint(f, a)]
    if passing and not matching:
        return {
            "ok": False,
            "status": "attempt_endpoint_mismatch",
            "primary_ref": "",
            "refs": [],
            "source": "none",
            "raw_refs": raw_refs,
            "error": "passing attempts belong to a different endpoint than the finding",
            "needs_confirm": True,
        }
    att_raw = []
    for att in matching:
        att_raw.extend(_attempt_candidate_refs(att))
    att_raw = _dedupe_str_list(att_raw)
    if att_raw:
        att_res = state.resolve_evidence_refs(rundir, att_raw)
        if att_res.get("ok"):
            return {
                "ok": True,
                "status": "recovered_from_attempt",
                "primary_ref": att_res["primary_ref"],
                "refs": att_res["refs"],
                "source": "attempt_fallback",
                "raw_refs": raw_refs,
                "error": "",
            }

    if not raw_refs:
        status = "missing_evidence_ref"
        error = "finding and passing attempts lack a log evidence_ref"
    else:
        reasons = ",".join(
            dict.fromkeys(str(x.get("reason") or "invalid") for x in res.get("invalid", []))
        ) or "invalid"
        status = "unresolvable_evidence_ref"
        error = f"evidence_ref could not be resolved in batch logs ({reasons})"
    return {
        "ok": False,
        "status": status,
        "primary_ref": "",
        "refs": [],
        "source": "none",
        "raw_refs": raw_refs,
        "error": error,
    }


def _render(item):
    f, d = item["finding"], item["l25"]
    req = f.get("request") if isinstance(f.get("request"), dict) else {}
    method = (req.get("method") or f.get("method") or "GET").upper()
    url = req.get("url") or f.get("endpoint") or f.get("target") or "—"
    refs = _raw_finding_refs(f)
    ev_display = ", ".join(refs) if refs else "（无证据指针）"
    return "\n".join([
        f"#{item['idx']}  {f.get('title')}",
        f"    L2.5: {d.get('verdict', '—')}（{d.get('why', '')}）",
        f"    请求  {method} {url}",
        f"    响应  {f.get('response_short')}",
        f"    证据  {ev_display}",
    ])


def _t2_detail(finding):
    """T2 在 L4/L5 共用的追踪字段（观察、缺项、命题、引用）。"""
    f = finding if isinstance(finding, dict) else {}
    prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
    return {
        "finding_id": f.get("finding_id"),
        "tier": f.get("tier"),
        "proposition": prop,
        "missing": [str(x) for x in (f.get("missing") or []) if str(x).strip()],
        "observed": str(prop.get("observed") or f.get("assert_reason") or ""),
        "evidence_refs": _raw_finding_refs(f),
    }


def _non_confirmable_reason(finding, l25_dec):
    """返回 (is_non_confirmable, reason_code, review_state)。"""
    f = finding if isinstance(finding, dict) else {}
    d = l25_dec if isinstance(l25_dec, dict) else {}
    # FX_AUTHZ_FORCE_HUMAN=1 时禁止自动或非交互晋升 A 档语义/业务越权。
    if evidence_assert.authz_force_human_enabled():
        lane = str(f.get("authz_lane") or "").strip()
        if not lane and f.get("attack"):
            lane = evidence_assert.classify_authz_lane(
                f.get("attack"),
                verdict={
                    "tier": f.get("tier"),
                    "proposition": f.get("proposition"),
                    "reason": f.get("assert_reason"),
                },
                evidence_body=str(f.get("response_short") or f.get("model_evidence") or ""),
            )
        if lane == evidence_assert.AUTHZ_LANE_A:
            return True, "authz_force_human:A_human_authz", "needs_confirm"
    # T2（待核实线索）在人工、非交互和兜底路径都不得晋升为 accept。
    if str(f.get("tier") or "") == "T2":
        return True, "finding_tier:T2", "needs_confirm"
    if f.get("review_state") in ("needs_confirm", "insufficient_evidence"):
        rs = f["review_state"]
        return True, f"finding_review_state:{rs}", rs
    if f.get("status") in ("needs_confirm", "insufficient_evidence"):
        rs = f["status"]
        return True, f"finding_status:{rs}", rs
    if d.get("verdict") in ("needs_confirm", "insufficient_evidence"):
        rs = d["verdict"]
        return True, f"l25_verdict:{rs}", rs
    return False, None, None


def record_human_decision(rundir, card_id, verdict, *, note="", severity=None,
                          reviewer="human", sync_global_taskcard=False):
    """记录人工三选一裁决（confirm / legitimate / insufficient），复用 taskcard.record_decision。"""
    return authz_queue.apply_human_decision(
        rundir, card_id, verdict, note=note, severity=severity,
        reviewer=reviewer, sync_global_taskcard=sync_global_taskcard,
    )


def export_false_positives(rundir, out_path=None):
    """导出人工裁决为合法/误报的反例样本。"""
    return authz_queue.export_false_positive_samples(rundir, out_path=out_path)


def _preserved_human_decision_for(card, prev_l4_by_card, prev_l4_by_fid, f):
    """若该确认卡或 finding 已有人审裁决（human_confirmed/legitimate），重跑 L4 时无损保留。"""
    if isinstance(card, dict):
        hd = card.get("human_decision")
        if isinstance(hd, dict) and hd.get("verdict") in ("human_confirmed", "legitimate"):
            cid = card.get("card_id")
            if cid and cid in prev_l4_by_card:
                return dict(prev_l4_by_card[cid])
            verdict = hd["verdict"]
            qstate = "human_confirmed" if verdict == "human_confirmed" else "legitimate"
            return {
                "card_id": cid,
                "task_id": f.get("task_id"),
                "finding_id": f.get("finding_id"),
                "attack": f.get("attack") or card.get("attack"),
                "authz_lane": evidence_assert.AUTHZ_LANE_A,
                "source": "authz_queue",
                "title": f.get("title"),
                "decision": verdict,
                "status": qstate,
                "review_state": qstate,
                "review_mode": "human",
                "severity": hd.get("severity"),
                "reason": f"human_decision:{verdict}",
                "note": hd.get("note") or hd.get("label") or "",
                "polarity": "present" if verdict == "human_confirmed" else None,
                "decided_at": hd.get("decided_at"),
                **_t2_detail(f),
            }
    fid = f.get("finding_id") if isinstance(f, dict) else None
    if isinstance(fid, str) and fid in prev_l4_by_fid:
        prev = prev_l4_by_fid[fid]
        if prev.get("review_mode") == "human" and prev.get("decision") in ("human_confirmed", "legitimate"):
            return dict(prev)
    return None


def run(rundir, *, interactive=True):
    prev_l4_raw = state.read(rundir, "l4")
    prev_l4 = prev_l4_raw if isinstance(prev_l4_raw, list) else []
    prev_l4_by_card = {
        r["card_id"]: r for r in prev_l4
        if isinstance(r, dict) and isinstance(r.get("card_id"), str) and r.get("card_id")
    }
    prev_l4_by_fid = {
        r["finding_id"]: r for r in prev_l4
        if isinstance(r, dict) and isinstance(r.get("finding_id"), str) and r.get("finding_id")
    }

    items = _candidates(rundir)
    decisions = []
    if not items:
        print("  （没有候选发现可审——l2_findings.json 与越权人工队列均为空）")
        state.write(rundir, "l4", decisions)
        return decisions

    attempts_by_task = _attempts_by_task(rundir)
    gate_mode = provenance_gate_mode()
    adjudicated_card_ids = set()

    def _preserve_unvisited_human_decisions():
        seen_c = {d.get("card_id") for d in decisions if isinstance(d, dict) and d.get("card_id")}
        seen_f = {d.get("finding_id") for d in decisions if isinstance(d, dict) and d.get("finding_id")}
        for prev in prev_l4:
            if not isinstance(prev, dict):
                continue
            if prev.get("review_mode") == "human" and prev.get("decision") in ("human_confirmed", "legitimate"):
                pc = prev.get("card_id")
                pf = prev.get("finding_id")
                if (pc and pc in seen_c) or (pf and pf in seen_f):
                    continue
                decisions.append(dict(prev))
                if pc:
                    seen_c.add(pc)
                if pf:
                    seen_f.add(pf)

    for item in items:
        f = item["finding"]
        card = item.get("card") if isinstance(item.get("card"), dict) else None
        cid = card.get("card_id") if isinstance(card, dict) else None
        if cid and cid in adjudicated_card_ids:
            continue
        preserved = _preserved_human_decision_for(card, prev_l4_by_card, prev_l4_by_fid, f)
        if preserved is not None:
            decisions.append(preserved)
            if cid:
                adjudicated_card_ids.add(cid)
            continue

        nc_blocked, nc_reason, rs = _non_confirmable_reason(f, item["l25"])
        if nc_blocked:
            if interactive and card is not None and cid:
                print()
                print(authz_queue.render_cards_markdown([card]))
                while True:
                    ans = input(_AUTHZ_PROMPT).strip().lower()
                    if ans in ("c", "l", "i"):
                        break
                    if ans == "q":
                        _preserve_unvisited_human_decisions()
                        print(f"  已保存 {len(decisions)} 条审定结果，退出。")
                        state.write(rundir, "l4", decisions)
                        return decisions
                    print("  输入 c(成立)/l(合法)/i(证据不足)/q(退出)")
                v_map = {"c": "human_confirmed", "l": "legitimate", "i": "insufficient"}
                note = input("    备注（可选，直接回车跳过）: ").strip()
                sev = None
                if ans == "c":
                    sev = input("    严重度 [critical/high/medium/low，默认 high]: ").strip() or "high"
                applied = authz_queue.apply_human_decision(
                    rundir, cid, v_map[ans], note=note, severity=sev,
                )
                decisions.append(applied["l4_entry"])
                adjudicated_card_ids.add(cid)
                continue

            rec_nc = {
                "task_id": f.get("task_id"),
                "title": f.get("title"),
                "decision": "needs_confirm",
                "status": "needs_confirm",
                "review_state": rs,
                "reason": nc_reason,
                "origin": f.get("origin") or item["l25"].get("origin") or "needs_confirm_guard",
                "severity": None,
                "note": f"隔离拦截：{nc_reason} 不得自动或直接判为 accept",
                **_t2_detail(f),
            }
            if card is not None and cid:
                rec_nc["card_id"] = cid
                rec_nc["source"] = item.get("source") or "authz_queue"
                rec_nc["attack"] = f.get("attack") or card.get("attack")
                rec_nc["authz_lane"] = evidence_assert.AUTHZ_LANE_A
            decisions.append(rec_nc)
            continue
        polarity = classify_polarity(f) if polarity_enabled() else None
        if polarity in ("absent", "unclear"):
            status = "rejected_negative" if polarity == "absent" else "polarity_unclear"
            decisions.append({"task_id": f.get("task_id"), "title": f.get("title"),
                              "decision": "reject", "severity": None,
                              "polarity": polarity, "status": status,
                              "reason": status,
                              "note": status})
            continue
        if not interactive:
            # 非交互分支仅用于自动化测试：L2.5 无 verdict 时按 l2_findings 已通过断言处理，
            # 并经极性护栏拦截标题自否定的条目。
            verdict = item["l25"].get("verdict")
            if verdict is None:
                verdict = "proven"
            title = str(item["finding"].get("title") or "")
            self_neg = bool(_SELF_NEGATION_RE.search(title))
            if self_neg:
                decision = "reject"
            else:
                decision = "accept" if verdict == "proven" else "reject"
            if decision == "accept":
                prov = _resolve_finding_evidence(rundir, f, attempts_by_task)
                if prov["ok"]:
                    decisions.append({
                        "task_id": f.get("task_id"),
                        "title": f.get("title"),
                        "decision": "accept",
                        "severity": None,
                        "evidence_ref": prov["primary_ref"],
                        "evidence_refs": prov["refs"],
                        "provenance_ok": True,
                        "provenance_status": prov["status"],
                        "review_mode": "auto",
                        "note": f"auto：按 L2.5 verdict={verdict} 机械决定（出处={prov['status']}）",
                        "finding_id": f.get("finding_id"),
                        "evidence_tier": f.get("tier") or "T3",
                    })
                elif prov.get("needs_confirm") or gate_mode == "strict":
                    decisions.append({
                        "task_id": f.get("task_id"),
                        "finding_id": f.get("finding_id"),
                        "evidence_tier": f.get("tier") or "T3",
                        "title": f.get("title"),
                        "decision": "needs_confirm",
                        "status": prov["status"],
                        "review_state": "needs_confirm",
                        "reason": prov["status"],
                        "origin": "provenance_guard",
                        "severity": None,
                        "provenance_ok": False,
                        "provenance_status": prov["status"],
                        "evidence_error": prov["error"],
                        "evidence_ref": str(f.get("evidence_ref") or ""),
                        "evidence_refs": [],
                        "review_mode": "auto",
                        "note": (
                            f"证据兜底端点不一致，保留待核：{prov['status']} — {prov['error']}"
                            if prov.get("needs_confirm")
                            else f"证据出处门禁拦截（strict）：{prov['status']} — {prov['error']}"
                        ),
                    })
                else:
                    decisions.append({
                        "task_id": f.get("task_id"),
                        "title": f.get("title"),
                        "decision": "accept",
                        "origin": "provenance_warning",
                        "severity": None,
                        "provenance_ok": False,
                        "provenance_status": prov["status"],
                        "evidence_error": prov["error"],
                        "evidence_ref": str(f.get("evidence_ref") or ""),
                        "evidence_refs": [],
                        "review_mode": "auto",
                        "note": f"auto：按 L2.5 verdict={verdict} 机械决定 [证据警告: {prov['status']}]",
                    })
            else:
                reject_reason = "self_negation" if self_neg else f"l25_verdict:{verdict}"
                reject_note = (
                    f"auto：标题自否定拦截（L2.5 verdict={verdict}）"
                    if self_neg
                    else f"auto：按 L2.5 verdict={verdict} 机械决定"
                )
                decisions.append({"task_id": f.get("task_id"), "title": f.get("title"),
                                  "decision": decision, "severity": None,
                                  "reason": reject_reason,
                                  "review_mode": "auto",
                                  "note": reject_note})
            continue

        print()
        print(_render(item))
        while True:
            ans = input(_PROMPT).strip().lower()
            if ans in ("y", "n", "s"):
                break
            if ans == "q":
                _preserve_unvisited_human_decisions()
                print(f"  已保存 {len(decisions)} 条审定结果，退出。")
                if polarity_enabled():
                    for reviewed in decisions:
                        if reviewed.get("decision") == "accept":
                            reviewed.setdefault("polarity", "present")
                state.write(rundir, "l4", decisions)
                return decisions
            print("  输入 y/n/s/q")
        if ans == "s":
            continue
        decision = "accept" if ans == "y" else "reject"
        severity = None
        if decision == "accept":
            severity = input("    严重度 [critical/high/medium/low，默认 medium]: ").strip() or "medium"
            prov = _resolve_finding_evidence(rundir, f, attempts_by_task)
            rec_dec = {
                "task_id": f.get("task_id"),
                "finding_id": f.get("finding_id"),
                "evidence_tier": f.get("tier") or "T3",
                "title": f.get("title"),
                "decision": decision,
                "severity": severity,
                "evidence_ref": prov["primary_ref"] if prov["ok"] else str(f.get("evidence_ref") or ""),
                "evidence_refs": prov["refs"] if prov["ok"] else [],
                "provenance_ok": bool(prov["ok"]),
                "provenance_status": prov["status"],
                "review_mode": "human",
                "note": "" if prov["ok"] else f"人工确认 [证据警告: {prov['status']}]",
            }
            if not prov["ok"]:
                rec_dec["origin"] = "provenance_warning"
                rec_dec["evidence_error"] = prov["error"]
            decisions.append(rec_dec)
        else:
            decisions.append({"task_id": f.get("task_id"),
                              "finding_id": f.get("finding_id"),
                              "evidence_tier": f.get("tier") or "T3",
                              "title": f.get("title"),
                              "decision": decision, "severity": severity,
                              "reason": "human_reject",
                              "review_mode": "human", "note": ""})

    if polarity_enabled():
        for decision in decisions:
            if decision.get("decision") == "accept":
                decision.setdefault("polarity", "present")
    state.write(rundir, "l4", decisions)
    return decisions
