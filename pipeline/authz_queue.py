#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""越权早转交队列、人工确认卡与人机回写契约（按主体+资源族+操作幂等合并，全程 auth.redact 脱敏）。"""
from __future__ import annotations

import copy, hashlib, json, os, re, shlex, sys, time, urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import auth, contracts, dedup, evidence_assert, slot_asserts, state  # noqa: E402

DECISION_SCHEMA = 2
SCHEMA_VERSION = 1
DEFAULT_SCOPE_HOSTS = ("127.0.0.1",)
A_TIER_ATTACKS = frozenset({"idor", "func_authz", "mass_assignment", "state_change", "stale_session"})
_ADMIN_ROLES = frozenset(getattr(slot_asserts, "_ADMIN_ROLES", frozenset({"admin", "administrator", "superadmin", "superuser", "root", "owner", "ops"})))
_STATE_CHANGE_GATE_CODES = frozenset({
    "state_change_disabled", "state_change_probe_disabled", "state_change_write_not_authorized",
    "state_change_fixture_not_resettable", "state_change_pre_snapshot_mismatch", "state_change_gate_skipped",
})
_VERDICT_ALIASES = {
    **{k: "human_confirmed" for k in ("human_confirmed", "confirm", "confirmed", "accept", "成立", "确认成立", "y", "yes")},
    **{k: "legitimate" for k in ("legitimate", "reject", "fp", "false_positive", "合法", "误报", "正常", "n", "no")},
    **{k: "insufficient" for k in ("insufficient", "insufficient_evidence", "needs_confirm", "证据不足", "待核", "s", "skip")},
}
_VERDICT_LABELS = {"human_confirmed": "成立（human_confirmed）", "legitimate": "合法/误报（legitimate）", "insufficient": "证据不足（insufficient_evidence）"}
_STATUS_BASE_PRIORITY = {"cross_actor_observed": 10, "write_probe_disabled": 15, "suspected_authz": 20, "identity_unknown": 28, "insufficient_evidence": 30}
_COUNTER_EVIDENCE_PENALTY = {"admin_self_access": 25, "same_as_anonymous": 30, "self_owner_row": 25, "non_business_shell": 40}
_SHELL_HINT_RE = re.compile(r"(?:登录|sign\s*in|log\s*in|<input[^>]*type=['\"]?password|spa\s*兜底|壳页|页面不含可核对记录)", re.I)
_dedupe_str_list = state.dedupe_str_list

def scope_hash(scope_hosts):
    hs = sorted({str(h).strip().lower() for h in (scope_hosts or []) if str(h).strip()}) or sorted(DEFAULT_SCOPE_HOSTS)
    return "sh-" + hashlib.sha1("|".join(hs).encode()).hexdigest()[:12]

def normalize_target(target):
    if not (t := str(target or "").strip()):
        return ""
    if "://" in t:
        p = urllib.parse.urlparse(t)
        t = f"{p.scheme.lower()}://{p.netloc.lower()}{p.path or ''}" + (f"?{p.query}" if p.query else "")
    return t.rstrip("/")

def _record_human_decision_jsonl(card_id, decision, *, note="", card=None, decisions_file):
    os.makedirs(os.path.dirname(os.path.abspath(decisions_file)), exist_ok=True)
    rec = {"schema": DECISION_SCHEMA, "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "card_id": card_id, "decision": decision, "note": note}
    if isinstance(card, dict):
        rec.update({k: card[k] for k in ("target", "scope_hash", "kind", "subject_key", "fingerprint") if card.get(k)})
    with open(decisions_file, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec

def normalize_human_verdict(raw):
    if not isinstance(raw, str) or not (key := raw.strip().lower()):
        return None
    if key in _VERDICT_ALIASES:
        return _VERDICT_ALIASES[key]
    if "成立" in key or "confirm" in key:
        return "human_confirmed"
    if any(w in key for w in ("合法", "误报", "legit", "reject")):
        return "legitimate"
    return "insufficient" if any(w in key for w in ("不足", "insufficient", "pending")) else None

def _as_dict(v):
    return v if isinstance(v, dict) else {}

def _has_200_vs_anon_deny(tw):
    d = _as_dict(tw)
    return bool(_as_dict(d.get("actor_b")).get("status") == 200 and _as_dict(d.get("anonymous")).get("status") in (401, 403))

def _safe_int(value, default=None):
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

def _body_digest(text):
    if not (raw := str(text or "").strip()):
        return ""
    if raw.startswith(("{", "[")):
        try:
            raw = json.dumps(json.loads(raw), sort_keys=True, ensure_ascii=False)
        except (ValueError, TypeError):
            pass
    else:
        raw = " ".join(raw.split())
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]

def _strip_status_prefix(response_short):
    return re.sub(r"^\d{3}\s*·\s*", "", str(response_short or "").strip()).strip()

def _strip_url_query(url):
    if not (raw := str(url or "").strip()):
        return ""
    try:
        sp = urllib.parse.urlsplit(raw)
        if sp.scheme and sp.netloc:
            return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", "", ""))
    except ValueError:
        pass
    return raw.split("?", 1)[0].split("#", 1)[0]

def resource_family_for_url(url):
    raw = str(url or "").strip()
    return dedup.normalize_dedup_endpoint(raw, generalize_numeric_id=True, generalize_object_id=True) if raw else ""

def card_dedup_key(principal, url, method):
    return (str(principal or "").strip() or "unknown", resource_family_for_url(url) or str(url or "").strip(), str(method or "GET").strip().upper() or "GET")

def make_card_id(dedup_key, *, origin=""):
    raw = "|".join([str(origin or "").strip().lower(), *(str(x or "") for x in (dedup_key or ()))])
    return "az-" + hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:12]

def build_repro_curl(method, url, *, actor_id="anonymous", auth_presented=None, request_body=None, content_type=""):
    """构造脱敏占位符一键复现 curl 命令（绝不含明文令牌/Cookie/口令）。"""
    m = str(method or "GET").strip().upper() or "GET"
    if not (clean_url := str(auth.redact(str(url or "").strip()) or "")):
        return ""
    actor = str(actor_id or "anonymous").strip() or "anonymous"
    safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", actor)[:32] or "actor"
    ap = _as_dict(auth_presented)
    parts = ["curl", "-sk", "-X", shlex.quote(m), shlex.quote(clean_url)]
    if actor not in ("anonymous", "unknown"):
        scheme = str(ap.get("scheme") or "").strip().lower()
        hdr = f"Cookie: <COOKIE_{safe_tag}>" if (ap.get("has_cookie") and not ap.get("has_authorization")) else (f"Authorization: Basic <CRED_{safe_tag}>" if scheme == "basic" else f"Authorization: Bearer <TOKEN_{safe_tag}>")
        parts.extend(["-H", shlex.quote(hdr)])
    ct = str(content_type or "").strip()
    if m in contracts.WRITE_METHODS:
        if request_body not in (None, ""):
            if isinstance(request_body, (dict, list)):
                body_str, ct = json.dumps(auth.redact(request_body), ensure_ascii=False), (ct or "application/json")
            else:
                body_str = str(auth.redact(str(request_body)))
            if ct:
                parts.extend(["-H", shlex.quote(f"Content-Type: {ct}")])
            parts.extend(["--data-raw", shlex.quote(body_str[:400])])
        elif ct:
            parts.extend(["-H", shlex.quote(f"Content-Type: {ct}")])
    return " ".join(parts)

def detect_counter_evidence(*, actor_role=None, actor_team=None, target_team=None, is_write=False, obs_tag="",
                            is_self_owner=False, status=None, body_snippet="", same_as_anon=False, is_shell=False):
    """三类反例统一作为候选反证标注与降序，绝不硬排除（防止误杀跨租户管理员与自审批）。"""
    out, seen = [], set()

    def _add(kind, reason):
        if kind not in seen:
            seen.add(kind)
            out.append({"kind": kind, "reason": reason, "priority_penalty": _COUNTER_EVIDENCE_PENALTY.get(kind, 20)})

    role_l = str(actor_role or "").strip().lower()
    a_team, t_team = str(actor_team or "").strip().lower(), str(target_team or "").strip().lower()
    if role_l in _ADMIN_ROLES and not (a_team and t_team and a_team != t_team):
        _add("admin_self_access", f"执行主体为高权角色（{role_l}）且未见跨租户冲突，可能属正常管理访问（需人工确认权限边界）")
    if same_as_anon or str(obs_tag or "") == "identical_to_anonymous":
        _add("same_as_anonymous", "已认证 200 响应与匿名基线一致，可能属公开资源或双侧未鉴权暴露（已降序）")
    if is_self_owner and not is_write:
        _add("self_owner_row", "响应对象属主与执行主体一致，只读读取可能属正常自访（已降序）")

    st, has_body, snip = _safe_int(status), (body_snippet is not None), str(body_snippet or "").strip()
    if is_shell or (has_body and st == 200 and len(snip) < 4) or st in (401, 403) or (snip and _SHELL_HINT_RE.search(snip)):
        why = f"响应为 HTTP {st} 拒绝页，缺少 2xx 业务数据（已降序）" if st in (401, 403) else ("响应为 200 空正文，缺少可核验业务内容（已降序）" if (has_body and st == 200 and len(snip) < 4) else "响应疑似登录壳/前端空壳/非业务页（已降序）")
        _add("non_business_shell", why)
    return out

def compute_card_priority(observation_status, counter_evidence=None, *, has_cross_actor_diff=False):
    base = _STATUS_BASE_PRIORITY.get(str(observation_status or ""), 25)
    return (max(1, base - 5) if has_cross_actor_diff else base) + sum(_safe_int(item.get("priority_penalty"), 0) or 0 for item in (counter_evidence or ()) if isinstance(item, dict))

def summarize_three_way_diff(actor_a=None, actor_b=None, anonymous=None):
    """构建 A / B / 匿名三方响应 diff 摘要结构（脱敏、纯确定性）。"""
    def _clean(side):
        if not isinstance(side, dict) or not (ident := str(side.get("identity") or "").strip()):
            return None
        preview = str(auth.redact(str(side.get("body_preview") or "")) or "")[:160]
        blen = _safe_int(side.get("body_len"))
        return {
            "identity": ident, "role": str(side.get("role") or "").strip() or None, "team": str(side.get("team") or "").strip() or None,
            "status": _safe_int(side.get("status")), "body_len": len(preview) if (blen is None and preview) else blen,
            "body_digest": str(side.get("body_digest") or "").strip() or (_body_digest(preview) if preview else ""),
            "body_preview": preview, "evidence_ref": str(side.get("evidence_ref") or "").strip(),
        }

    def _fmt(label, s):
        if not s:
            return f"{label}=未测"
        meta = [x for x in (s.get("role"), s.get("team")) if x]
        who = f"{s['identity']}({','.join(meta)})" if meta else s["identity"]
        blen = s.get("body_len")
        return f"{label}[{who}]=HTTP {s['status'] if s.get('status') is not None else '—'}" + (f"/{blen}B" if isinstance(blen, int) and blen >= 0 else "")

    ca, cb, cn = _clean(actor_a), _clean(actor_b), _clean(anonymous)
    notes = []
    if ca and cb and ca.get("status") == 200 and cb.get("status") == 200 and ca.get("body_digest") and cb.get("body_digest"):
        notes.append("A/B 响应正文摘要一致" if ca["body_digest"] == cb["body_digest"] else "A/B 响应正文存在差异")
    if cb and cn and cb.get("status") == 200 and cn.get("status") in (401, 403):
        notes.append("匿名被拒而 B 身份返回 200")
    elif cb and cn and cb.get("status") == 200 and cn.get("status") == 200 and cb.get("body_digest") and cb["body_digest"] == cn.get("body_digest"):
        notes.append("B 身份与匿名响应一致")
    summary = " | ".join((_fmt("A", ca), _fmt("B", cb), _fmt("匿名", cn))) + (f"（{'；'.join(notes)}）" if notes else "")
    return {"actor_a": ca, "actor_b": cb, "anonymous": cn, "diff_summary": summary}

def _identity_map(rundir):
    try:
        ctx = auth.load(rundir)
    except Exception:                                             # noqa: BLE001
        ctx = None
    out = {}
    for item in (_as_dict(ctx).get("identities") or ()):
        if isinstance(item, dict) and (iid := str(item.get("identity_id") or "").strip()):
            res = auth.resolve_principal(item)
            out[iid] = {"identity_id": iid, "role": res.get("role"), "team": res.get("team"), "verified": bool(auth._is_verified_record(item.get("verified"))), "source": str(item.get("source") or "")}
    return out

def _is_explicitly_allowed(expected, reason_text="", body_snippet=""):
    if isinstance(expected, dict) and str(expected.get("decision") or "").strip().lower() == "allow" and (str(expected.get("rule_ref") or "").strip() or str(expected.get("basis_kind") or "").strip().lower() == "delegation"):
        return True
    return "public=true" in str(reason_text or "").lower() or '"public": true' in str(body_snippet or "").lower()

def _merge_card(existing, incoming):
    if not isinstance(existing, dict):
        return copy.deepcopy(incoming)
    merged = copy.deepcopy(existing)
    prev_hd = merged.get("human_decision") if isinstance(merged.get("human_decision"), dict) else None
    inc_hd = incoming.get("human_decision") if isinstance(incoming.get("human_decision"), dict) else None
    if inc_hd and not prev_hd:
        merged["human_decision"] = dict(inc_hd)
    for lk in ("task_ids", "finding_ids", "evidence_refs"):
        merged[lk] = _dedupe_str_list(list(merged.get(lk) or []) + list(incoming.get(lk) or []))

    m_tgt, i_tgt = dict(_as_dict(merged.get("target"))), _as_dict(incoming.get("target"))
    m_tgt["observed_urls"] = _dedupe_str_list([*(m_tgt.get("observed_urls") or []), *([m_tgt["url"]] if m_tgt.get("url") else []), *(i_tgt.get("observed_urls") or []), *([i_tgt["url"]] if i_tgt.get("url") else [])])
    for tk in ("url", "resource_family"):
        if not m_tgt.get(tk) and i_tgt.get(tk):
            m_tgt[tk] = i_tgt[tk]
    merged["target"] = m_tgt

    m_act, i_act = dict(_as_dict(merged.get("actor"))), _as_dict(incoming.get("actor"))
    for ak in ("role", "team", "identity_known"):
        if not m_act.get(ak) and i_act.get(ak):
            m_act[ak] = True if ak == "identity_known" else i_act[ak]
    merged["actor"] = m_act

    m_obs, i_obs = dict(_as_dict(merged.get("observed_facts"))), _as_dict(incoming.get("observed_facts"))
    m_obs["raw_details"] = _dedupe_str_list(list(m_obs.get("raw_details") or []) + list(i_obs.get("raw_details") or []))[:8]
    if len(str(i_obs.get("summary") or "")) > len(str(m_obs.get("summary") or "")):
        m_obs["summary"] = i_obs.get("summary")
    m_diff, i_diff = _as_dict(m_obs.get("three_way_diff")), _as_dict(i_obs.get("three_way_diff"))
    if any(sides := tuple(m_diff.get(k) or i_diff.get(k) for k in ("actor_a", "actor_b", "anonymous"))):
        m_obs["three_way_diff"] = summarize_three_way_diff(*sides)
    merged["observed_facts"] = m_obs

    m_pol, i_pol = dict(_as_dict(merged.get("pending_policy_question"))), _as_dict(incoming.get("pending_policy_question"))
    m_pol["missing_rules"] = _dedupe_str_list(list(m_pol.get("missing_rules") or []) + list(i_pol.get("missing_rules") or []))
    if not m_pol.get("question") and i_pol.get("question"):
        m_pol["question"] = i_pol["question"]
    merged["pending_policy_question"] = m_pol

    m_ce_k = {str(c.get("kind")) for c in (merged.get("counter_evidence") or []) if isinstance(c, dict) and c.get("kind")}
    i_ce_k = {str(c.get("kind")) for c in (incoming.get("counter_evidence") or []) if isinstance(c, dict) and c.get("kind")}
    ce_map = {str(ce["kind"]): ce for ce in (merged.get("counter_evidence") or []) + (incoming.get("counter_evidence") or []) if isinstance(ce, dict) and ce.get("kind")}
    st_rank = {"cross_actor_observed": 0, "write_probe_disabled": 1, "suspected_authz": 2, "identity_unknown": 3, "insufficient_evidence": 4}
    m_os, i_os = str(merged.get("observation_status") or "insufficient_evidence"), str(incoming.get("observation_status") or "insufficient_evidence")
    if st_rank.get(i_os, 9) < st_rank.get(m_os, 9):
        merged["observation_status"] = i_os
    for dk in ("self_owner_row", "non_business_shell"):
        if (m_os == "cross_actor_observed" and dk not in m_ce_k) or (i_os == "cross_actor_observed" and dk not in i_ce_k):
            ce_map.pop(dk, None)
    merged["counter_evidence"] = list(ce_map.values())

    if not merged.get("repro_curl") and incoming.get("repro_curl"):
        merged["repro_curl"] = incoming["repro_curl"]
    merged["priority"] = compute_card_priority(merged.get("observation_status"), merged["counter_evidence"], has_cross_actor_diff=_has_200_vs_anon_deny(m_obs.get("three_way_diff")))
    if not prev_hd:
        merged["queue_state"] = incoming.get("queue_state") or merged.get("queue_state") or "needs_confirm"
    merged["updated_at"] = state.now()
    return merged

def build_card(*, principal, url, method, attack, observation_status, observed_summary, missing_rules=None,
               actor_role=None, actor_team=None, target_team=None, identity_known=None, actor_source="l2_attempt",
               task_id=None, finding_id=None, evidence_refs=None, three_way_diff=None, auth_presented=None,
               request_body=None, content_type="", raw_details=None, counter_evidence=None, origin=""):
    """构造一张越权人工确认卡。"""
    p, m, u = str(principal or "").strip() or "unknown", str(method or "GET").strip().upper() or "GET", str(url or "").strip()
    fam, dkey = resource_family_for_url(u) or u, card_dedup_key(p, u, m)
    cid = make_card_id(dkey, origin=(origin or contracts.url_origin(u) or ""))
    if identity_known is None:
        identity_known = p not in ("unknown", "")
    miss = _dedupe_str_list(missing_rules or []) or [
        "主动写探针默认关闭（FX_ALLOW_STATE_CHANGE_PROBE=0），待人工评估业务状态变更/职责分离并决定是否触发验证" if observation_status == "write_probe_disabled"
        else ("缺少可核验的执行主体角色/归属声明与业务授权规则" if observation_status == "identity_unknown" else "缺少适用于该主体、资源和操作的业务权限规则依据")
    ]
    role_txt, team_txt = str(actor_role or "").strip() or None, str(actor_team or "").strip() or None
    who_desc = p + (f"({'/'.join(x for x in (role_txt, team_txt) if x)})" if (role_txt or team_txt) else "")
    question = f"高风险写入口 {m} {fam} 是否存在越权状态流转、自审批或幂等缺陷？请人工确认业务规则并决定是否授权触发写验证。" if observation_status == "write_probe_disabled" else f"业务权限规则是否禁止主体 {who_desc} 对 {m} {fam} 执行当前操作？"
    tw = three_way_diff if isinstance(three_way_diff, dict) else summarize_three_way_diff()
    ce_list = [dict(x) for x in (counter_evidence or ()) if isinstance(x, dict) and x.get("kind")]
    red_u, red_fam = str(auth.redact(u) or u), str(auth.redact(fam) or fam)
    return {
        "schema_version": SCHEMA_VERSION, "card_id": cid, "dedup_key": list(dkey), "authz_lane": evidence_assert.AUTHZ_LANE_A,
        "attack": str(attack or "idor").strip().lower() or "idor", "queue_state": "needs_confirm", "observation_status": str(observation_status or "suspected_authz"),
        "priority": compute_card_priority(observation_status, ce_list, has_cross_actor_diff=_has_200_vs_anon_deny(tw)),
        "task_ids": _dedupe_str_list([task_id] if isinstance(task_id, str) else []), "finding_ids": _dedupe_str_list([finding_id] if isinstance(finding_id, str) else []),
        "actor": {"identity_id": p, "role": role_txt, "team": team_txt, "identity_known": bool(identity_known), "source": str(actor_source or "l2_attempt")},
        "target": {"method": m, "url": red_u, "resource_family": red_fam, "observed_urls": _dedupe_str_list([red_u])},
        "observed_facts": {"summary": str(auth.redact(str(observed_summary or "")) or ""), "three_way_diff": tw, "raw_details": _dedupe_str_list([str(auth.redact(str(x)) or "") for x in (raw_details or ())])[:6]},
        "pending_policy_question": {"missing_rules": miss, "question": question}, "counter_evidence": ce_list, "evidence_refs": _dedupe_str_list(evidence_refs or []),
        "repro_curl": build_repro_curl(m, u, actor_id=p, auth_presented=auth_presented, request_body=request_body, content_type=content_type),
        "human_decision": None, "updated_at": state.now(),
    }

def _extract_target_team_from_text(text):
    raw = str(text or "")
    if m := re.search(r"响应(?:属于)?租户\s*([A-Za-z0-9_.-]+)", raw):
        return m.group(1).strip().lower()
    if raw.strip().startswith("{"):
        try:
            obj = json.loads(raw)
        except (ValueError, TypeError):
            obj = None
        if isinstance(obj, dict):
            for k in ("team", "tenant", "tenant_id", "org", "organization"):
                if isinstance(v := obj.get(k), str) and v.strip():
                    return v.strip().lower()
    return None

def _build_family_actor_observations(attempts, id_meta):
    grouped = {}
    for att in attempts or ():
        if not isinstance(att, dict):
            continue
        req = _as_dict(att.get("request"))
        url, st = str(req.get("url") or att.get("url") or "").strip(), _safe_int(att.get("status"))
        if not url or st is None:
            continue
        method, fam = str(req.get("method") or att.get("method") or "GET").strip().upper(), (resource_family_for_url(url) or url)
        ident, snippet = str(att.get("identity_used") or "anonymous").strip() or "anonymous", _strip_status_prefix(att.get("response_short"))
        ref = str(att.get("evidence_ref") or "").strip() or (str(att["evidence_refs"][0] or "").strip() if isinstance(att.get("evidence_refs"), list) and att["evidence_refs"] else "")
        meta = id_meta.get(ident) or {}
        rec = {"identity": ident, "role": meta.get("role"), "team": meta.get("team"), "status": st, "body_len": len(snippet), "body_digest": _body_digest(snippet), "body_preview": snippet[:160], "evidence_ref": ref, "url": url}
        bucket = grouped.setdefault((fam, method), {})
        prev = bucket.get(ident)
        if prev is None or (st == 200 and prev.get("status") != 200) or (st == prev.get("status") and rec["body_len"] > (prev.get("body_len") or 0)):
            bucket[ident] = rec
    return grouped

def _pick_three_way_for(principal, fam, method, grouped, *, task=None, explicit_diff=None):
    if isinstance(explicit_diff, dict) and any(isinstance(explicit_diff.get(k), dict) for k in ("actor_a", "actor_b", "anonymous")):
        return summarize_three_way_diff(explicit_diff.get("actor_a"), explicit_diff.get("actor_b"), explicit_diff.get("anonymous"))
    by_actor = grouped.get((fam, method)) or {}
    actor_b = by_actor.get(principal) if principal not in ("anonymous", "unknown") else None
    obs_by = str(_as_dict(_as_dict(task).get("l0_provenance")).get("observed_by") or "").strip()
    actor_a = by_actor[obs_by] if (obs_by and obs_by != principal and obs_by in by_actor) else next((rec for iid, rec in by_actor.items() if iid not in ("anonymous", principal)), None)
    return summarize_three_way_diff(actor_a, actor_b, by_actor.get("anonymous"))

def build_write_gate_card(task, *, why: str, url: str | None = None, method: str | None = None, identity_used: str | None = None,
                          actor_role: str | None = None, actor_team: str | None = None, actor_source: str = "state_change_gate",
                          evidence_refs=None, auth_presented=None, request_body=None, origin: str = "") -> dict | None:
    t = _as_dict(task)
    if not (safe_url := _strip_url_query(url or t.get("endpoint") or "")):
        return None
    eff_method = str(method or t.get("method") or "POST").strip().upper()
    raw_ident = str(identity_used if identity_used is not None else (t.get("identity_id") or "")).strip()
    principal = raw_ident if raw_ident and raw_ident != "anonymous" else "unknown"
    return build_card(
        principal=principal, url=safe_url, method=eff_method, attack="state_change", observation_status="write_probe_disabled",
        observed_summary=f"高风险状态变更入口 {eff_method} {safe_url}：{why}",
        missing_rules=[str(why), "待人工确认该写操作的业务权限边界/职责分离规则并决定是否授权触发验证"],
        actor_role=actor_role, actor_team=actor_team, identity_known=(principal not in ("unknown", "anonymous")),
        actor_source=actor_source, task_id=t.get("task_id"), evidence_refs=evidence_refs or [], auth_presented=auth_presented,
        request_body=request_body, raw_details=[str(t.get("reason") or "")] if t.get("reason") else [], counter_evidence=[], origin=origin,
    )

def _same_as_anon_flag(item: dict, tw: dict) -> bool:
    ab, an = _as_dict(tw.get("actor_b")), _as_dict(tw.get("anonymous"))
    return bool(item.get("obs_tag") == "identical_to_anonymous" or (ab.get("status") == 200 and an.get("status") == 200 and ab.get("body_digest") and ab.get("body_digest") == an.get("body_digest")))

def _write_cards_md(rundir, queue):
    try:
        state.write_authz_cards(rundir, render_cards_markdown(queue))
    except Exception:                                             # noqa: BLE001
        pass

def upsert_observation(rundir, card):
    if not rundir or not isinstance(card, dict) or not card.get("card_id"):
        return None
    clean_card = auth.redact(card)

    def _mutate(cur):
        rows = [dict(r) for r in (cur or []) if isinstance(r, dict) and r.get("card_id")]
        by_id = {r["card_id"]: idx for idx, r in enumerate(rows)}
        cid = clean_card["card_id"]
        if cid in by_id:
            rows[by_id[cid]] = _merge_card(rows[by_id[cid]], clean_card)
        else:
            rows.append(clean_card)
        rows.sort(key=lambda c: (_safe_int(c.get("priority"), 99) or 99, str(c.get("card_id") or "")))
        return rows

    updated = state.update(rundir, "authz_queue", _mutate, default=[])
    return next((r for r in (updated or ()) if isinstance(r, dict) and r.get("card_id") == clean_card["card_id"]), clean_card)

def finding_polluted_by_error_task(f, error_task_ids):
    if not isinstance(f, dict) or not error_task_ids:
        return False
    if isinstance(f.get("task_id"), str) and f["task_id"] in error_task_ids:
        return True
    if isinstance(f.get("merged_task_ids"), (list, tuple)) and any(isinstance(t, str) and t in error_task_ids for t in f["merged_task_ids"]):
        return True
    uh = f.get("upgrade_history")
    return bool(isinstance(uh, (list, tuple)) and any(isinstance(e, dict) and isinstance(e.get("by_task_id"), str) and e["by_task_id"] in error_task_ids for e in uh))

def _extract_refs(rec: dict, *single_keys: str) -> list[str]:
    raw = list(rec.get("evidence_refs") or []) if isinstance(rec.get("evidence_refs"), (list, tuple)) else []
    return _dedupe_str_list([*raw, *(rec[k] for k in single_keys if isinstance(rec.get(k), str))])

def _classify_lane(atk, tier, prop, reason, *, lane="", task=None, body=""):
    if lane:
        return lane
    kw = {"verdict": {"tier": tier, "proposition": prop, "reason": reason}, **({"context": {"task": task}} if task is not None else {}), **({"evidence_body": body} if body else {})}
    return evidence_assert.classify_authz_lane(atk, **kw)

def _emit_observed_candidate(candidates: list, *, principal: str, url: str, method: str, attack: str, obs_summary: str,
                             id_meta: dict, grouped_obs: dict, origin: str, actor_source: str, task=None, task_id=None,
                             finding_id=None, explicit_diff=None, missing_rules=None, target_team=None, obs_tag="",
                             is_self_owner=False, status=None, body_snippet="", check_same_anon_from: dict | None = None,
                             evidence_refs=None, auth_presented=None, request_body=None, raw_detail=None, precomputed_tw=None) -> None:
    """统一的候选归一化与确认卡生成入口（供 l2_findings / l2_attempts / l0_endpoints 共用）。"""
    im = id_meta.get(principal) or {}
    tw = precomputed_tw or _pick_three_way_for(principal, resource_family_for_url(url) or url, method, grouped_obs, task=task, explicit_diff=explicit_diff)
    same_as_anon = _same_as_anon_flag(check_same_anon_from, tw) if isinstance(check_same_anon_from, dict) else False
    ce = detect_counter_evidence(
        actor_role=im.get("role"), actor_team=im.get("team"), target_team=target_team,
        is_write=(method in contracts.WRITE_METHODS or attack == "state_change"), obs_tag=str(obs_tag or ""),
        is_self_owner=is_self_owner, status=status, body_snippet=body_snippet, same_as_anon=same_as_anon,
    )
    candidates.append(build_card(
        principal=principal, url=url, method=method, attack=attack or "idor", observation_status="cross_actor_observed",
        observed_summary=obs_summary, missing_rules=missing_rules if isinstance(missing_rules, list) else [],
        actor_role=im.get("role"), actor_team=im.get("team"), target_team=target_team, actor_source=actor_source,
        task_id=task_id, finding_id=finding_id, evidence_refs=evidence_refs or [], three_way_diff=tw,
        auth_presented=auth_presented, request_body=request_body, raw_details=[raw_detail] if raw_detail else [], counter_evidence=ce, origin=origin,
    ))

def _emit_write_gate_candidate(candidates: list, task: dict, *, why: str, raw_ident: str, id_meta: dict, origin: str,
                               actor_source: str, url=None, method=None, evidence_refs=None, auth_presented=None, request_body=None) -> None:
    principal = raw_ident if raw_ident and raw_ident != "anonymous" else "unknown"
    im = id_meta.get(principal) or {}
    if (card := build_write_gate_card(task, why=why, url=url, method=method, identity_used=principal, actor_role=im.get("role"), actor_team=im.get("team"), actor_source=actor_source, evidence_refs=evidence_refs, auth_presented=auth_presented, request_body=request_body, origin=origin)) is not None:
        candidates.append(card)

def sync_queue(rundir):
    """从 L0/L1/L2 产物同步构建或幂等更新 <rundir>/authz_review_queue.json。"""
    if not rundir:
        return []
    target_origin = contracts.url_origin(str(_as_dict(state.read(rundir, "meta")).get("target") or "")) or ""
    l1_raw, l2f_raw, l2a_raw, l0_raw = (state.read(rundir, k) for k in ("l1", "l2_findings", "l2_attempts", "l0"))
    tasks = [t for t in (l1_raw if isinstance(l1_raw, list) else []) if isinstance(t, dict) and isinstance(t.get("task_id"), str)]
    task_by_id, error_task_ids = {t["task_id"]: t for t in tasks}, {t["task_id"] for t in tasks if t.get("status") == "error"}
    findings = [f for f in (l2f_raw if isinstance(l2f_raw, list) else []) if isinstance(f, dict)]
    attempts = [a for a in (l2a_raw if isinstance(l2a_raw, list) else []) if isinstance(a, dict)]
    l0_eps = [e for e in (l0_raw if isinstance(l0_raw, list) else []) if isinstance(e, dict)]

    id_meta = _identity_map(rundir)
    grouped_obs = _build_family_actor_observations(attempts, id_meta)
    candidates, auto_t3_fids, auto_t3_tids, force_human = [], set(), set(), evidence_assert.authz_force_human_enabled()

    for f in findings:
        if not finding_polluted_by_error_task(f, error_task_ids) and str(f.get("tier") or "") == evidence_assert.TIER_T3 and f.get("assert_passed") is True:
            f_lane = _classify_lane(f.get("attack"), f.get("tier"), f.get("proposition"), f.get("assert_reason"), lane=str(f.get("authz_lane") or "").strip(), body=str(f.get("response_short") or f.get("model_evidence") or "")) if (f.get("authz_lane") or f.get("attack")) else ""
            if (not force_human) or f_lane != evidence_assert.AUTHZ_LANE_A:
                if f.get("finding_id"):
                    auto_t3_fids.add(f["finding_id"])
                if f.get("task_id"):
                    auto_t3_tids.add(f["task_id"])

    for f in findings:
        if finding_polluted_by_error_task(f, error_task_ids):
            continue
        tid, atk, tier = f.get("task_id"), str(f.get("attack") or "").strip().lower(), str(f.get("tier") or "")
        prop, req = _as_dict(f.get("proposition")), _as_dict(f.get("request"))
        lane = _classify_lane(atk, tier, prop, f.get("assert_reason"), lane=str(f.get("authz_lane") or ""), task=task_by_id.get(tid) or {})
        if (lane != evidence_assert.AUTHZ_LANE_A and not (atk in A_TIER_ATTACKS and tier == evidence_assert.TIER_T2)) or (not force_human and tier == evidence_assert.TIER_T3 and f.get("assert_passed") is True) or _is_explicitly_allowed(prop.get("expected"), f.get("assert_reason"), f.get("response_short")):
            continue
        method = str(req.get("method") or f.get("method") or "GET").strip().upper()
        if not (url := str(req.get("url") or f.get("endpoint") or f.get("target") or "").strip()):
            continue
        body_snip = _strip_status_prefix(f.get("response_short"))
        obs_text = str(prop.get("observed") or f.get("assert_reason") or f.get("model_evidence") or body_snip)
        _emit_observed_candidate(
            candidates, principal=(str(prop.get("principal") or f.get("identity_used") or "unknown").strip() or "unknown"),
            url=url, method=method, attack=atk, obs_summary=obs_text, id_meta=id_meta, grouped_obs=grouped_obs, origin=target_origin,
            actor_source="l2_finding", task=task_by_id.get(tid), task_id=tid, finding_id=f.get("finding_id"), explicit_diff=f.get("three_way_diff"),
            missing_rules=f.get("missing"), target_team=_extract_target_team_from_text(obs_text) or _extract_target_team_from_text(body_snip),
            obs_tag=f.get("obs_tag"), is_self_owner=("属主就是执行者本人" in obs_text), status=(200 if body_snip else None),
            body_snippet=body_snip, check_same_anon_from=f, evidence_refs=_extract_refs(f, "evidence_ref"), request_body=req.get("body"), raw_detail=f.get("response_short"),
        )

    seen_write_gate_tids = set()
    for att in attempts:
        tid = att.get("task_id")
        if isinstance(tid, str) and tid in error_task_ids:
            continue
        task, req = _as_dict(task_by_id.get(tid) if isinstance(tid, str) else None), _as_dict(att.get("request"))
        atk = str(task.get("attack") or att.get("attack") or "").strip().lower()
        method = str(req.get("method") or att.get("method") or task.get("method") or "GET").strip().upper()
        if not (url := str(req.get("url") or att.get("url") or task.get("endpoint") or "").strip()):
            continue

        skip_code = next((str(att[k]) for k in ("skip_reason", "assert_error", "stop_reason", "primary_failure") if isinstance(att.get(k), str) and att[k] in _STATE_CHANGE_GATE_CODES), "state_change_gate_skipped" if att.get("source") == "harness:state_change_gate_skipped" else "")
        if skip_code and (atk == "state_change" or method in contracts.WRITE_METHODS):
            if tid:
                seen_write_gate_tids.add(tid)
            _emit_write_gate_candidate(
                candidates, task or {"task_id": tid}, why=str(att.get("assert_reason") or f"主动写探针拦截（{skip_code}）"),
                raw_ident=str(att.get("identity_used") or task.get("identity_id") or "").strip(), id_meta=id_meta, origin=target_origin,
                actor_source="state_change_gate", url=url, method=method, evidence_refs=_extract_refs(att, "evidence_ref"),
                auth_presented=att.get("auth_presented"), request_body=req.get("body"),
            )
            continue

        if isinstance(tid, str) and tid in auto_t3_tids:
            continue
        ec = _as_dict(att.get("endpoint_check"))
        in_scope = bool(att.get("authz_observation_in_scope")) if "authz_observation_in_scope" in att else ((bool(att.get("endpoint_is_target")) or contracts.is_authz_observation_in_scope(task, ec, method=method)) if str(ec.get("reason_code") or "") else True)
        if not in_scope:
            continue
        tier, prop = str(att.get("assert_tier") or ""), _as_dict(att.get("assert_proposition"))
        if _classify_lane(atk, tier, prop, att.get("assert_reason"), lane=str(att.get("authz_lane") or ""), task=task) != evidence_assert.AUTHZ_LANE_A:
            continue
        st, body_snip, reason_txt = _safe_int(att.get("status")), _strip_status_prefix(att.get("response_short")), str(att.get("assert_reason") or prop.get("observed") or "")
        if _is_explicitly_allowed(prop.get("expected"), reason_txt, body_snip):
            continue

        principal = str(att.get("identity_used") or prop.get("principal") or "anonymous").strip() or "anonymous"
        im, fam = id_meta.get(principal) or {}, (resource_family_for_url(url) or url)
        tw = _pick_three_way_for(principal, fam, method, grouped_obs, task=task, explicit_diff=att.get("three_way_diff"))
        is_t2 = tier == evidence_assert.TIER_T2
        is_self_owner = ("属主就是执行者本人" in reason_txt) or ("属于执行者自己的租户" in reason_txt)
        is_explained_summary = ("记录只含身份/归属摘要字段" in reason_txt) or ("集合里没有私有记录" in reason_txt)
        is_substantive_2xx = st is not None and 200 <= st < 300 and len(body_snip) >= 4 and not _SHELL_HINT_RE.search(body_snip) and not body_snip.lstrip().lower().startswith(("<!doctype html", "<html"))
        prov = _as_dict(task.get("l0_provenance"))
        obs_by, obs_team, actor_team = str(prov.get("observed_by") or "").strip(), str(prov.get("source_identity_team") or "").strip().lower(), str(im.get("team") or "").strip().lower()
        q_sel = evidence_assert._query_tenant_selector(json.dumps({"url": url}))
        is_own_tenant_query = bool(q_sel and actor_team and q_sel[1] == actor_team and "{id}" not in fam and (not obs_team or obs_team == actor_team))
        has_obj_ref = ("{id}" in fam) or ("?" in url and "=" in url)
        has_cross = bool((obs_by and obs_by != principal) or (obs_team and actor_team and actor_team != obs_team))
        is_cross_200 = bool(
            is_substantive_2xx and principal != "anonymous" and (contracts.url_path(url) or "/") != "/"
            and not (is_self_owner or is_explained_summary or is_own_tenant_query)
            and ((has_cross and (has_obj_ref or atk in ("func_authz", "mass_assignment", "stale_session"))) or (has_obj_ref and (_as_dict(tw.get("anonymous")).get("status") in (401, 403) or _as_dict(tw.get("actor_a")).get("status") == 200)))
        )
        if not (is_t2 or is_cross_200):
            continue
        obs_summary = str(prop.get("observed") or reason_txt or f"主体 {principal} {method} {url} 返回 HTTP {st}")
        if is_cross_200 and obs_team and actor_team and obs_team != actor_team and obs_team not in obs_summary.lower():
            obs_summary += f"（发现源租户 {obs_team}，当前主体租户 {actor_team}）"
        _emit_observed_candidate(
            candidates, principal=principal, url=url, method=method, attack=atk, obs_summary=obs_summary,
            id_meta=id_meta, grouped_obs=grouped_obs, origin=target_origin, actor_source="l2_attempt", task=task, task_id=tid, precomputed_tw=tw,
            missing_rules=list(att.get("assert_missing") or []) or ["缺少适用于该主体、资源和操作的业务权限规则依据"],
            target_team=_extract_target_team_from_text(reason_txt) or _extract_target_team_from_text(body_snip) or obs_team or None,
            obs_tag=att.get("obs_tag"), is_self_owner=is_self_owner, status=st, body_snippet=body_snip, check_same_anon_from=att,
            evidence_refs=_extract_refs(att, "evidence_ref", "audit_ref"), auth_presented=att.get("auth_presented"), request_body=req.get("body"), raw_detail=att.get("response_short"),
        )

    for task in tasks:
        tid = task["task_id"]
        if tid not in error_task_ids and tid not in seen_write_gate_tids and (pf := str(task.get("primary_failure") or task.get("error") or "")) in _STATE_CHANGE_GATE_CODES:
            _emit_write_gate_candidate(candidates, task, why=f"主动写探针拦截（{pf}）", raw_ident=str(task.get("identity_id") or "").strip(), id_meta=id_meta, origin=target_origin, actor_source="l1_task_gate")

    l0_by_fam = {}
    for ep in l0_eps:
        url, obs_by, st = str(ep.get("url") or "").strip(), str(ep.get("observed_by") or "").strip(), _safe_int(ep.get("status"))
        if url and obs_by and st is not None:
            l0_by_fam.setdefault((resource_family_for_url(url) or url, str(ep.get("method") or "GET").strip().upper()), []).append({"identity": obs_by, "url": url, "status": st, "from_log": str(ep.get("from_log") or "").strip()})
    for (fam, method), obs_list in l0_by_fam.items():
        if method != "GET" or contracts.STATIC_EXT_RE.search(contracts.url_path(fam)):
            continue
        actors_200, anon_rec = {}, None
        for row in obs_list:
            if row["identity"] == "anonymous":
                anon_rec = row
            elif 200 <= row["status"] < 300:
                actors_200.setdefault(row["identity"], row)
        if len(actors_200) < 2 or not (("{id}" in fam) or any("=" in r["url"] for r in actors_200.values())):
            continue
        actor_ids = sorted(actors_200)
        distinct_teams = {t for iid in actor_ids if (t := str((id_meta.get(iid) or {}).get("team") or "").strip().lower())}
        if len(distinct_teams) < 2 and not (anon_rec and anon_rec["status"] in (401, 403)):
            continue
        id_a, id_b = actor_ids[0], actor_ids[1]
        row_a, row_b, im_a, im_b = actors_200[id_a], actors_200[id_b], (id_meta.get(id_a) or {}), (id_meta.get(id_b) or {})
        tw = summarize_three_way_diff(
            {"identity": id_a, "role": im_a.get("role"), "team": im_a.get("team"), "status": row_a["status"], "evidence_ref": row_a["from_log"]},
            {"identity": id_b, "role": im_b.get("role"), "team": im_b.get("team"), "status": row_b["status"], "evidence_ref": row_b["from_log"]},
            {"identity": "anonymous", "status": anon_rec["status"], "evidence_ref": anon_rec["from_log"]} if anon_rec else None,
        )
        _emit_observed_candidate(
            candidates, principal=id_b, url=row_b["url"], method=method, attack="idor",
            obs_summary=f"L0 多身份观察：主体 {id_a}({im_a.get('team') or '未知租户'}) 与 {id_b}({im_b.get('team') or '未知租户'}) 均在资源族 {fam} 返回 HTTP 200",
            id_meta=id_meta, grouped_obs=grouped_obs, origin=target_origin, actor_source="l0_multi_actor", precomputed_tw=tw,
            missing_rules=["L0 多身份早转交观察：缺少该资源族跨主体/跨租户读取的业务权限规则"],
            target_team=im_a.get("team"), status=row_b["status"], body_snippet=None, evidence_refs=_dedupe_str_list([row_a["from_log"], row_b["from_log"]]),
        )

    def _sync_mutate(cur):
        by_id = {}
        for r in (dict(x) for x in (cur or []) if isinstance(x, dict) and x.get("card_id")):
            if not isinstance(r.get("human_decision"), dict):
                r_fids, r_tids = set(r.get("finding_ids") or ()), set(r.get("task_ids") or ())
                if (error_task_ids and (r_tids & error_task_ids)) or ((auto_t3_fids or auto_t3_tids) and ((r_fids and r_fids.issubset(auto_t3_fids)) or (r_tids and r_tids.issubset(auto_t3_tids)))):
                    continue
            by_id[r["card_id"]] = r
        for cand in candidates:
            cid = cand["card_id"]
            by_id[cid] = _merge_card(by_id[cid], cand) if cid in by_id else auth.redact(cand)
        return sorted(by_id.values(), key=lambda c: (1 if isinstance(c.get("human_decision"), dict) else 0, _safe_int(c.get("priority"), 99) or 99, str(c.get("card_id") or "")))

    queue = state.update(rundir, "authz_queue", _sync_mutate, default=[])
    _write_cards_md(rundir, queue)
    return queue

def apply_human_decision(rundir, card_id, verdict, *, note="", severity=None, reviewer="human", sync_global_taskcard=False):
    """记录人工三选一裁决（成立 / 合法 / 证据不足），原子同步队列与 L4。"""
    if (norm_v := normalize_human_verdict(verdict)) is None:
        raise ValueError(f"不支持的人工裁决值：{verdict!r}（仅支持 confirm/human_confirmed、legitimate/reject、insufficient）")
    if not (cid := str(card_id or "").strip()):
        raise ValueError("card_id 不能为空")

    queue = state.read(rundir, "authz_queue")
    if not isinstance(queue, list) or not any(isinstance(c, dict) and c.get("card_id") == cid for c in queue):
        queue = sync_queue(rundir)
    if (target_card := next((c for c in (queue or []) if isinstance(c, dict) and c.get("card_id") == cid), None)) is None:
        raise KeyError(f"未在人工队列中找到复核卡：{cid}")

    meta = _as_dict(state.read(rundir, "meta"))
    target_url = str(meta.get("target") or _as_dict(target_card.get("target")).get("url") or "")
    scope_hosts = meta.get("scope") if isinstance(meta.get("scope"), list) else []
    dec_obj = {
        "verdict": norm_v, "label": _VERDICT_LABELS[norm_v], "note": str(note or "").strip(),
        "severity": str(severity).strip().lower() if severity else ("high" if norm_v == "human_confirmed" else None),
        "reviewer": str(reviewer or "human").strip() or "human", "decided_at": state.now(),
    }
    tc_card = {
        "id": cid, "kind": "authz_handoff", "subject_key": "|".join(str(x) for x in (target_card.get("dedup_key") or [cid])),
        "fingerprint": hashlib.sha1(json.dumps(target_card.get("observed_facts") or {}, sort_keys=True, ensure_ascii=False).encode("utf-8", "replace")).hexdigest()[:12],
        "target": normalize_target(target_url), "scope_hash": scope_hash(scope_hosts),
    }
    _record_human_decision_jsonl(cid, dec_obj["label"], note=dec_obj["note"], card=tc_card, decisions_file=os.path.join(rundir, "human_decisions.jsonl"))
    if sync_global_taskcard:
        _record_human_decision_jsonl(cid, dec_obj["label"], note=dec_obj["note"], card=tc_card, decisions_file=os.path.join(rundir, "taskcard_decisions.jsonl"))

    new_q_state = norm_v if norm_v in ("human_confirmed", "legitimate") else "insufficient_evidence"
    updated_queue = state.update(rundir, "authz_queue", lambda cur: [
        ({**r, "queue_state": new_q_state, "human_decision": dict(dec_obj), "updated_at": state.now()} if r.get("card_id") == cid else r)
        for r in (cur or []) if isinstance(r, dict)
    ], default=[])

    tgt, obs, pol, act = _as_dict(target_card.get("target")), _as_dict(target_card.get("observed_facts")), _as_dict(target_card.get("pending_policy_question")), _as_dict(target_card.get("actor"))
    task_ids = [x for x in (target_card.get("task_ids") or ()) if isinstance(x, str)]
    finding_ids = [x for x in (target_card.get("finding_ids") or ()) if isinstance(x, str)]
    ev_refs = [x for x in (target_card.get("evidence_refs") or ()) if isinstance(x, str)]
    l4_entry = {
        "card_id": cid, "task_id": task_ids[0] if task_ids else None, "finding_id": finding_ids[0] if finding_ids else None,
        "attack": target_card.get("attack"), "authz_lane": evidence_assert.AUTHZ_LANE_A, "source": "authz_queue",
        "title": f"[{target_card.get('attack') or 'authz'}] {tgt.get('method') or 'GET'} {tgt.get('resource_family') or tgt.get('url') or cid}",
        "decision": norm_v if norm_v in ("human_confirmed", "legitimate") else "needs_confirm", "status": new_q_state, "review_state": new_q_state,
        "review_mode": "human", "severity": dec_obj["severity"], "reason": f"human_decision:{norm_v}", "note": dec_obj["note"] or dec_obj["label"],
        "actor": act, "target": tgt, "observed": obs.get("summary") or "", "missing": list(pol.get("missing_rules") or []),
        "evidence_ref": ev_refs[0] if ev_refs else "", "evidence_refs": ev_refs, "tier": evidence_assert.TIER_T2,
        "polarity": "present" if norm_v == "human_confirmed" else None, "decided_at": dec_obj["decided_at"],
    }

    def _upd_l4(cur):
        matched, out = False, []
        for r in (x for x in (cur or []) if isinstance(x, dict)):
            if r.get("card_id") == cid or (finding_ids and r.get("finding_id") in finding_ids):
                if not matched:
                    out.append({**r, **l4_entry, **({"title": r["title"]} if r.get("title") else {})})
                    matched = True
            else:
                out.append(r)
        return out if matched else [*out, l4_entry]

    state.update(rundir, "l4", _upd_l4, default=[])
    _write_cards_md(rundir, updated_queue)
    return {"card_id": cid, "verdict": norm_v, "queue_state": new_q_state, "human_decision": dec_obj, "l4_entry": l4_entry}

def export_false_positive_samples(rundir, out_path=None):
    queue, meta = state.read(rundir, "authz_queue"), _as_dict(state.read(rundir, "meta"))
    samples = []
    for card in (queue if isinstance(queue, list) else ()):
        if not isinstance(card, dict):
            continue
        hd = _as_dict(card.get("human_decision"))
        if hd.get("verdict") != "legitimate" and card.get("queue_state") != "legitimate":
            continue
        tgt, act, obs = _as_dict(card.get("target")), _as_dict(card.get("actor")), _as_dict(card.get("observed_facts"))
        samples.append(auth.redact({
            "card_id": card.get("card_id"), "attack": card.get("attack"), "dedup_key": card.get("dedup_key"),
            "actor": {"identity_id": act.get("identity_id"), "role": act.get("role"), "team": act.get("team")},
            "target": {"method": tgt.get("method"), "resource_family": tgt.get("resource_family"), "observed_urls": tgt.get("observed_urls") or []},
            "observed_summary": obs.get("summary") or "", "three_way_diff_summary": _as_dict(obs.get("three_way_diff")).get("diff_summary") or "",
            "counter_evidence": card.get("counter_evidence") or [], "evidence_refs": card.get("evidence_refs") or [],
            "human_note": hd.get("note") or "", "decided_at": hd.get("decided_at") or card.get("updated_at"), "expected_disposition": "legitimate_false_positive",
        }))
    payload = {
        "schema_version": SCHEMA_VERSION, "exported_at": state.now(), "target": normalize_target(str(meta.get("target") or "")),
        "scope_hash": scope_hash(meta.get("scope") if isinstance(meta.get("scope"), list) else []), "count": len(samples), "samples": samples,
    }
    if out_path:
        state._atomic_write(out_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        state.write(rundir, "fp_samples", payload)
    return payload

def render_cards_markdown(cards, *, max_cards=None):
    """将越权人工队列渲染为人工确认卡 Markdown（固定 6 要素，事实与规则分列）。"""
    rows = [c for c in (cards or []) if isinstance(c, dict)]
    if max_cards is not None and max_cards >= 0:
        rows = rows[:max_cards]
    if not rows:
        return "（当前没有待人工复核的越权卡片）\n"
    lines = []
    for idx, c in enumerate(rows, 1):
        act, tgt, obs, pol = _as_dict(c.get("actor")), _as_dict(c.get("target")), _as_dict(c.get("observed_facts")), _as_dict(c.get("pending_policy_question"))
        tw, refs = _as_dict(obs.get("three_way_diff")), _dedupe_str_list(c.get("evidence_refs") or [])
        ce_list = [x for x in (c.get("counter_evidence") or []) if isinstance(x, dict)]
        hd = c.get("human_decision") if isinstance(c.get("human_decision"), dict) else None
        method, fam = str(tgt.get("method") or "GET"), str(tgt.get("resource_family") or tgt.get("url") or "—")
        url, iid = str(tgt.get("url") or fam), str(act.get("identity_id") or "unknown")
        obs_urls = _dedupe_str_list(tgt.get("observed_urls") or [url])
        actor_line = f"`{iid}`（身份未知 / 待人工触发）" if (not act.get("identity_known") or iid == "unknown") else f"`{iid}`（角色：`{act.get('role') or '未知角色'}`；租户：`{act.get('team') or '未知租户'}`）"
        target_extra = f"（合并观测 {len(obs_urls)} 个具体目标：" + ", ".join(f"`{u}`" for u in obs_urls[:5]) + "）" if len(obs_urls) > 1 else ""
        lines.extend([
            f"#### C{idx}. [{c.get('attack') or 'authz'}] `{method} {fam}` · 卡号 `{c.get('card_id') or f'card-{idx}'}`（状态：`{c.get('queue_state') or 'needs_confirm'}` · 观察类型：`{c.get('observation_status') or 'suspected_authz'}`）",
            "", f"- **1. 实际执行身份**：{actor_line}", f"- **2. 目标资源与操作**：`{method} {url}` · 资源族 `{fam}`{target_extra}", f"- **3. 已观察事实**：{obs.get('summary') or '—'}",
        ])
        if tw.get("diff_summary"):
            lines.append(f"  - 三方响应 diff（A / B / 匿名）：{tw['diff_summary']}")
        lines.append(f"- **4. 待确认的业务权限规则（与事实分列）**：{pol.get('question') or '请人工确认该操作是否被业务权限规则禁止'}")
        if missing_rules := _dedupe_str_list(pol.get("missing_rules") or []):
            lines.append(f"  - 缺失权限依据：{'；'.join(missing_rules)}")
        if ce_list:
            lines.append("  - 候选反证提示（仅降序未硬排除）：" + "；".join(f"[{ce.get('kind')}] {ce.get('reason')}" for ce in ce_list))
        verdict_line = (f"- **人工裁决**：{hd.get('label') or hd.get('verdict')}" + (f"（备注：{hd['note']}）" if hd.get("note") else "")) if hd else "- **裁决选项**：`confirm`（成立）/ `legitimate`（合法）/ `insufficient`（证据不足）"
        lines.extend(["- **5. 原始日志指针**：" + (" -> ".join(f"`{r}`" for r in refs[:6]) if refs else "（尚未产生 HTTP 日志指针，属写门禁前置转交）"), f"- **6. 一键复现 curl**：`{c.get('repro_curl') or '—'}`", verdict_line, ""])
    return "\n".join(lines)
