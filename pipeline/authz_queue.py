#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""越权早转交队列、人工确认卡与人机回写契约。

约束：
- 按「主体 + 资源族 + 操作」幂等去重合并；
- 三类反例统一作为候选反证标注并降低优先级，仅存在显式 allow 规则或公开标记时自动排除；
- 所有输出（含 curl 复现命令与响应摘要）经 auth.redact() 脱敏，不落盘明文凭据。
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shlex
import sys
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MVP = os.path.join(_ROOT, "mvp")
for _p in (_HERE, _MVP):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import time             # noqa: E402
import auth             # noqa: E402
import contracts        # noqa: E402
import dedup            # noqa: E402
import evidence_assert  # noqa: E402
import slot_asserts     # noqa: E402
import state            # noqa: E402

DECISION_SCHEMA = 2
DEFAULT_SCOPE_HOSTS = ("127.0.0.1",)


def scope_hash(scope_hosts):
    """生成作用域稳定指纹；授权范围变更即失效。"""
    hs = sorted({str(h).strip().lower() for h in (scope_hosts or []) if str(h).strip()})
    if not hs:
        hs = sorted(DEFAULT_SCOPE_HOSTS)
    return "sh-" + hashlib.sha1("|".join(hs).encode()).hexdigest()[:12]


def normalize_target(target):
    """归一化目标 URL：去尾部斜杠，仅小写 scheme 与 host（保留路径大小写）。"""
    t = str(target or "").strip()
    if not t:
        return ""
    if "://" in t:
        p = urllib.parse.urlparse(t)
        t = "%s://%s%s" % (p.scheme.lower(), p.netloc.lower(), p.path or "")
        if p.query:
            t += "?" + p.query
    while t.endswith("/"):
        t = t[:-1]
    return t


def _record_human_decision_jsonl(card_id, decision, *, note="", card=None, decisions_file):
    """将人工裁决原子追加至当前 rundir 决策审计文件。"""
    os.makedirs(os.path.dirname(os.path.abspath(decisions_file)), exist_ok=True)
    rec = {
        "schema": DECISION_SCHEMA,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "card_id": card_id,
        "decision": decision,
        "note": note,
    }
    if isinstance(card, dict):
        for k in ("target", "scope_hash", "kind", "subject_key", "fingerprint"):
            if card.get(k):
                rec[k] = card[k]
    with open(decisions_file, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec

SCHEMA_VERSION = 1

A_TIER_ATTACKS = frozenset({
    "idor", "func_authz", "mass_assignment", "state_change", "stale_session",
})
_ADMIN_ROLES = frozenset(getattr(slot_asserts, "_ADMIN_ROLES", frozenset({
    "admin", "administrator", "superadmin", "superuser", "root", "owner", "ops",
})))

_STATE_CHANGE_GATE_CODES = frozenset({
    "state_change_disabled",
    "state_change_probe_disabled",
    "state_change_write_not_authorized",
    "state_change_fixture_not_resettable",
    "state_change_pre_snapshot_mismatch",
    "state_change_gate_skipped",
})

_VERDICT_ALIASES = {
    "human_confirmed": "human_confirmed",
    "confirm": "human_confirmed",
    "confirmed": "human_confirmed",
    "accept": "human_confirmed",
    "成立": "human_confirmed",
    "确认成立": "human_confirmed",
    "y": "human_confirmed",
    "yes": "human_confirmed",
    "legitimate": "legitimate",
    "reject": "legitimate",
    "fp": "legitimate",
    "false_positive": "legitimate",
    "合法": "legitimate",
    "误报": "legitimate",
    "正常": "legitimate",
    "n": "legitimate",
    "no": "legitimate",
    "insufficient": "insufficient",
    "insufficient_evidence": "insufficient",
    "needs_confirm": "insufficient",
    "证据不足": "insufficient",
    "待核": "insufficient",
    "s": "insufficient",
    "skip": "insufficient",
}

_VERDICT_LABELS = {
    "human_confirmed": "成立（human_confirmed）",
    "legitimate": "合法/误报（legitimate）",
    "insufficient": "证据不足（insufficient_evidence）",
}

_STATUS_BASE_PRIORITY = {
    "cross_actor_observed": 10,
    "write_probe_disabled": 15,
    "suspected_authz": 20,
    "identity_unknown": 28,
    "insufficient_evidence": 30,
}

_COUNTER_EVIDENCE_PENALTY = {
    "admin_self_access": 25,
    "same_as_anonymous": 30,
    "self_owner_row": 25,
    "non_business_shell": 40,
}

_SHELL_HINT_RE = re.compile(
    r"(?:登录|sign\s*in|log\s*in|<input[^>]*type=['\"]?password|spa\s*兜底|壳页|页面不含可核对记录)",
    re.I,
)


def normalize_human_verdict(raw):
    """归一化人工三选一裁决：human_confirmed / legitimate / insufficient（非法返回 None）。"""
    if not isinstance(raw, str):
        return None
    key = raw.strip().lower()
    if not key:
        return None
    if key in _VERDICT_ALIASES:
        return _VERDICT_ALIASES[key]
    if "成立" in key or "confirm" in key:
        return "human_confirmed"
    if "合法" in key or "误报" in key or "legit" in key or "reject" in key:
        return "legitimate"
    if "不足" in key or "insufficient" in key or "pending" in key:
        return "insufficient"
    return None


_dedupe_str_list = state.dedupe_str_list


def _as_dict(v):
    return v if isinstance(v, dict) else {}


def _has_200_vs_anon_deny(tw):
    ab, an = _as_dict(_as_dict(tw).get("actor_b")), _as_dict(_as_dict(tw).get("anonymous"))
    return bool(ab.get("status") == 200 and an.get("status") in (401, 403))


def _safe_int(value, default=None):
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _body_digest(text):
    raw = str(text or "").strip()
    if not raw:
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
    text = str(response_short or "").strip()
    return re.sub(r"^\d{3}\s*·\s*", "", text).strip()


def _strip_url_query(url):
    """剥除未执行写门禁任务 URL 中的 query/fragment，避免敏感查询参数落入确认卡与报告。"""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        sp = urllib.parse.urlsplit(raw)
        if sp.scheme and sp.netloc:
            return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", "", ""))
    except ValueError:
        pass
    return raw.split("?", 1)[0].split("#", 1)[0]


def resource_family_for_url(url):
    """单一真相源：复用 dedup 泛化规则提取资源族。"""
    raw = str(url or "").strip()
    if not raw:
        return ""
    return dedup.normalize_dedup_endpoint(
        raw, generalize_numeric_id=True, generalize_object_id=True,
    )


def card_dedup_key(principal, url, method):
    """按「主体 + 资源族 + 操作」生成稳定去重键。"""
    p = str(principal or "").strip() or "unknown"
    fam = resource_family_for_url(url) or str(url or "").strip()
    m = str(method or "GET").strip().upper() or "GET"
    return (p, fam, m)


def make_card_id(dedup_key, *, origin=""):
    """由规范去重键生成稳定幂等的确认卡 ID（az-<12hex>）。"""
    parts = [str(origin or "").strip().lower()] + [str(x or "") for x in (dedup_key or ())]
    raw = "|".join(parts)
    return "az-" + hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:12]


def build_repro_curl(method, url, *, actor_id="anonymous", auth_presented=None,
                     request_body=None, content_type=""):
    """构造脱敏占位符一键复现 curl 命令（绝不含明文令牌/Cookie/口令）。"""
    m = str(method or "GET").strip().upper() or "GET"
    clean_url = str(auth.redact(str(url or "").strip()) or "")
    if not clean_url:
        return ""
    actor = str(actor_id or "anonymous").strip() or "anonymous"
    safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", actor)[:32] or "actor"
    ap = auth_presented if isinstance(auth_presented, dict) else {}

    parts = ["curl", "-sk", "-X", shlex.quote(m), shlex.quote(clean_url)]
    if actor not in ("anonymous", "unknown"):
        scheme = str(ap.get("scheme") or "").strip().lower()
        if ap.get("has_cookie") and not ap.get("has_authorization"):
            parts.extend(["-H", shlex.quote(f"Cookie: <COOKIE_{safe_tag}>")])
        elif scheme == "basic":
            parts.extend(["-H", shlex.quote(f"Authorization: Basic <CRED_{safe_tag}>")])
        else:
            parts.extend(["-H", shlex.quote(f"Authorization: Bearer <TOKEN_{safe_tag}>")])
    ct = str(content_type or "").strip()
    if m in contracts.WRITE_METHODS:
        if request_body not in (None, ""):
            if isinstance(request_body, (dict, list)):
                body_str = json.dumps(auth.redact(request_body), ensure_ascii=False)
                if not ct:
                    ct = "application/json"
            else:
                body_str = str(auth.redact(str(request_body)))
            if ct:
                parts.extend(["-H", shlex.quote(f"Content-Type: {ct}")])
            parts.extend(["--data-raw", shlex.quote(body_str[:400])])
        elif ct:
            parts.extend(["-H", shlex.quote(f"Content-Type: {ct}")])
    return " ".join(parts)


def detect_counter_evidence(*, actor_role=None, actor_team=None, target_team=None,
                            is_write=False, obs_tag="", is_self_owner=False,
                            status=None, body_snippet="", same_as_anon=False,
                            is_shell=False):
    """三类反例统一作为「候选反证」标注与降序，绝不硬排除（防止误杀跨租户管理员与自审批）。"""
    out = []
    seen = set()

    def _add(kind, reason):
        if kind in seen:
            return
        seen.add(kind)
        out.append({
            "kind": kind,
            "reason": reason,
            "priority_penalty": _COUNTER_EVIDENCE_PENALTY.get(kind, 20),
        })

    role_l = str(actor_role or "").strip().lower()
    a_team = str(actor_team or "").strip().lower()
    t_team = str(target_team or "").strip().lower()
    cross_tenant = bool(a_team and t_team and a_team != t_team)

    # 1. 管理员自访：若已观察到跨租户迹象，则不标为良性管理员自访，避免误压跨租户管理员越权。
    if role_l in _ADMIN_ROLES and not cross_tenant:
        _add(
            "admin_self_access",
            f"执行主体为高权角色（{role_l}）且未见跨租户冲突，可能属正常管理访问（需人工确认权限边界）",
        )

    # 2. 匿名同响应：仅标反证降序，仍保留供人工确认是否属合法公开或双侧泄露。
    if same_as_anon or str(obs_tag or "") == "identical_to_anonymous":
        _add(
            "same_as_anonymous",
            "已认证 200 响应与匿名基线一致，可能属公开资源或双侧未鉴权暴露（已降序）",
        )

    # 3. 属主本人行：仅适用于只读访问；写操作/状态变更（如自审批）中“本人是属主”反而是风险信号，绝不标良性反证。
    if is_self_owner and not is_write:
        _add(
            "self_owner_row",
            "响应对象属主与执行主体一致，只读读取可能属正常自访（已降序）",
        )

    # 4. 登录壳页 / 空 200 / 401 / 403 非业务响应（仅在确实拿到了响应正文时才判空正文，避免 L0 元数据误标）
    st = _safe_int(status)
    has_body_sample = body_snippet is not None
    snip = str(body_snippet or "").strip()
    if is_shell or (has_body_sample and st == 200 and len(snip) < 4) or (st in (401, 403)) or (snip and _SHELL_HINT_RE.search(snip)):
        if st in (401, 403):
            why = f"响应为 HTTP {st} 拒绝页，缺少 2xx 业务数据（已降序）"
        elif has_body_sample and st == 200 and len(snip) < 4:
            why = "响应为 200 空正文，缺少可核验业务内容（已降序）"
        else:
            why = "响应疑似登录壳/前端空壳/非业务页（已降序）"
        _add("non_business_shell", why)

    return out


def compute_card_priority(observation_status, counter_evidence=None, *,
                          has_cross_actor_diff=False):
    """计算排序优先级（数值越小越优先）。"""
    base = _STATUS_BASE_PRIORITY.get(str(observation_status or ""), 25)
    if has_cross_actor_diff:
        base = max(1, base - 5)
    penalty = sum(
        _safe_int(item.get("priority_penalty"), 0) or 0
        for item in (counter_evidence or ())
        if isinstance(item, dict)
    )
    return base + penalty


def summarize_three_way_diff(actor_a=None, actor_b=None, anonymous=None):
    """构建 A / B / 匿名三方响应 diff 摘要结构（脱敏、纯确定性）。"""
    def _clean_side(side):
        if not isinstance(side, dict):
            return None
        ident = str(side.get("identity") or "").strip()
        if not ident:
            return None
        preview = str(auth.redact(str(side.get("body_preview") or "")) or "")[:160]
        blen = _safe_int(side.get("body_len"))
        if blen is None and preview:
            blen = len(preview)
        dig = str(side.get("body_digest") or "").strip() or (_body_digest(preview) if preview else "")
        out = {
            "identity": ident,
            "role": str(side.get("role") or "").strip() or None,
            "team": str(side.get("team") or "").strip() or None,
            "status": _safe_int(side.get("status")),
            "body_len": blen,
            "body_digest": dig,
            "body_preview": preview,
            "evidence_ref": str(side.get("evidence_ref") or "").strip(),
        }
        return out

    ca = _clean_side(actor_a)
    cb = _clean_side(actor_b)
    cn = _clean_side(anonymous)

    def _fmt(label, side):
        if not side:
            return f"{label}=未测"
        meta = []
        if side.get("role"):
            meta.append(side["role"])
        if side.get("team"):
            meta.append(side["team"])
        who = f"{side['identity']}({','.join(meta)})" if meta else side["identity"]
        st = side.get("status")
        st_s = str(st) if st is not None else "—"
        blen = side.get("body_len")
        len_s = f"/{blen}B" if isinstance(blen, int) and blen >= 0 else ""
        return f"{label}[{who}]=HTTP {st_s}{len_s}"

    bits = [_fmt("A", ca), _fmt("B", cb), _fmt("匿名", cn)]
    notes = []
    if ca and cb and ca.get("status") == 200 and cb.get("status") == 200:
        if ca.get("body_digest") and cb.get("body_digest"):
            if ca["body_digest"] == cb["body_digest"]:
                notes.append("A/B 响应正文摘要一致")
            else:
                notes.append("A/B 响应正文存在差异")
    if cb and cn and cb.get("status") == 200 and cn.get("status") in (401, 403):
        notes.append("匿名被拒而 B 身份返回 200")
    elif cb and cn and cb.get("status") == 200 and cn.get("status") == 200:
        if cb.get("body_digest") and cn.get("body_digest") and cb["body_digest"] == cn["body_digest"]:
            notes.append("B 身份与匿名响应一致")
    summary = " | ".join(bits) + (("（" + "；".join(notes) + "）") if notes else "")
    return {
        "actor_a": ca,
        "actor_b": cb,
        "anonymous": cn,
        "diff_summary": summary,
    }


def _identity_map(rundir):
    """读取 l0_auth.json 身份元数据映射（仅取 role/team，不透传秘密）。"""
    out = {}
    try:
        ctx = auth.load(rundir)
    except Exception:                                             # noqa: BLE001
        ctx = None
    if not isinstance(ctx, dict):
        return out
    for item in ctx.get("identities") or ():
        if not isinstance(item, dict):
            continue
        iid = str(item.get("identity_id") or "").strip()
        if not iid:
            continue
        res = auth.resolve_principal(item)
        out[iid] = {
            "identity_id": iid,
            "role": res.get("role"),
            "team": res.get("team"),
            "verified": bool(auth._is_verified_record(item.get("verified"))),
            "source": str(item.get("source") or ""),
        }
    return out


def _is_explicitly_allowed(expected, reason_text="", body_snippet=""):
    """仅在存在已知显式 allow 权限规则（带非真值 rule_ref）或显式 public=true 标记时才自动排除。"""
    if isinstance(expected, dict):
        dec = str(expected.get("decision") or "").strip().lower()
        rref = str(expected.get("rule_ref") or "").strip()
        bkind = str(expected.get("basis_kind") or "").strip().lower()
        if dec == "allow" and (rref or bkind == "delegation"):
            return True
    if "public=true" in str(reason_text or "").lower() or '"public": true' in str(body_snippet or "").lower():
        return True
    return False


def _merge_card(existing, incoming):
    """幂等合并两张同 dedup_key 的确认卡，保留人工裁决并累加观测目标与证据指针。"""
    if not isinstance(existing, dict):
        return copy.deepcopy(incoming)
    merged = copy.deepcopy(existing)
    prev_hd = merged.get("human_decision") if isinstance(merged.get("human_decision"), dict) else None
    inc_hd = incoming.get("human_decision") if isinstance(incoming.get("human_decision"), dict) else None
    if inc_hd and not prev_hd:
        merged["human_decision"] = dict(inc_hd)

    for list_k in ("task_ids", "finding_ids", "evidence_refs"):
        merged[list_k] = _dedupe_str_list(list(merged.get(list_k) or []) + list(incoming.get(list_k) or []))

    m_tgt, i_tgt = dict(_as_dict(merged.get("target"))), _as_dict(incoming.get("target"))
    m_tgt["observed_urls"] = _dedupe_str_list(
        list(m_tgt.get("observed_urls") or []) + ([m_tgt.get("url")] if m_tgt.get("url") else [])
        + list(i_tgt.get("observed_urls") or []) + ([i_tgt.get("url")] if i_tgt.get("url") else [])
    )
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
    side_a, side_b, side_n = (m_diff.get("actor_a") or i_diff.get("actor_a")), (m_diff.get("actor_b") or i_diff.get("actor_b")), (m_diff.get("anonymous") or i_diff.get("anonymous"))
    if side_a or side_b or side_n:
        m_obs["three_way_diff"] = summarize_three_way_diff(side_a, side_b, side_n)
    merged["observed_facts"] = m_obs

    m_pol, i_pol = dict(_as_dict(merged.get("pending_policy_question"))), _as_dict(incoming.get("pending_policy_question"))
    m_pol["missing_rules"] = _dedupe_str_list(list(m_pol.get("missing_rules") or []) + list(i_pol.get("missing_rules") or []))
    if not m_pol.get("question") and i_pol.get("question"):
        m_pol["question"] = i_pol["question"]
    merged["pending_policy_question"] = m_pol

    m_ce_kinds = {str(c.get("kind")) for c in (merged.get("counter_evidence") or []) if isinstance(c, dict) and c.get("kind")}
    i_ce_kinds = {str(c.get("kind")) for c in (incoming.get("counter_evidence") or []) if isinstance(c, dict) and c.get("kind")}
    ce_by_kind = {str(ce["kind"]): ce for ce in (merged.get("counter_evidence") or []) + (incoming.get("counter_evidence") or []) if isinstance(ce, dict) and ce.get("kind")}
    st_rank = {"cross_actor_observed": 0, "write_probe_disabled": 1, "suspected_authz": 2, "identity_unknown": 3, "insufficient_evidence": 4}
    m_os = str(merged.get("observation_status") or "insufficient_evidence")
    i_os = str(incoming.get("observation_status") or "insufficient_evidence")
    if st_rank.get(i_os, 9) < st_rank.get(m_os, 9):
        merged["observation_status"] = i_os
    for drop_k in ("self_owner_row", "non_business_shell"):
        if (m_os == "cross_actor_observed" and drop_k not in m_ce_kinds) or (i_os == "cross_actor_observed" and drop_k not in i_ce_kinds):
            ce_by_kind.pop(drop_k, None)
    merged["counter_evidence"] = list(ce_by_kind.values())

    if not merged.get("repro_curl") and incoming.get("repro_curl"):
        merged["repro_curl"] = incoming["repro_curl"]

    tw = _as_dict(m_obs.get("three_way_diff"))
    merged["priority"] = compute_card_priority(merged.get("observation_status"), merged["counter_evidence"], has_cross_actor_diff=_has_200_vs_anon_deny(tw))
    if not prev_hd:
        merged["queue_state"] = incoming.get("queue_state") or merged.get("queue_state") or "needs_confirm"
    merged["updated_at"] = state.now()
    return merged


def build_card(*, principal, url, method, attack, observation_status,
               observed_summary, missing_rules=None, actor_role=None, actor_team=None,
               target_team=None, identity_known=None, actor_source="l2_attempt",
               task_id=None, finding_id=None, evidence_refs=None,
               three_way_diff=None, auth_presented=None, request_body=None,
               content_type="", raw_details=None, counter_evidence=None,
               origin=""):
    """构造一张越权人工确认卡。"""
    p = str(principal or "").strip() or "unknown"
    m = str(method or "GET").strip().upper() or "GET"
    u = str(url or "").strip()
    fam = resource_family_for_url(u) or u
    dkey = card_dedup_key(p, u, m)
    org = origin or contracts.url_origin(u) or ""
    cid = make_card_id(dkey, origin=org)

    if identity_known is None:
        identity_known = p not in ("unknown", "")

    miss = _dedupe_str_list(missing_rules or [])
    if not miss:
        if observation_status == "write_probe_disabled":
            miss = ["主动写探针默认关闭（FX_ALLOW_STATE_CHANGE_PROBE=0），待人工评估业务状态变更/职责分离并决定是否触发验证"]
        elif observation_status == "identity_unknown":
            miss = ["缺少可核验的执行主体角色/归属声明与业务授权规则"]
        else:
            miss = ["缺少适用于该主体、资源和操作的业务权限规则依据"]

    role_txt = str(actor_role or "").strip() or None
    team_txt = str(actor_team or "").strip() or None
    who_desc = p
    if role_txt or team_txt:
        who_desc += "(" + "/".join(x for x in (role_txt, team_txt) if x) + ")"

    if observation_status == "write_probe_disabled":
        question = f"高风险写入口 {m} {fam} 是否存在越权状态流转、自审批或幂等缺陷？请人工确认业务规则并决定是否授权触发写验证。"
    else:
        question = f"业务权限规则是否禁止主体 {who_desc} 对 {m} {fam} 执行当前操作？"

    tw = three_way_diff if isinstance(three_way_diff, dict) else summarize_three_way_diff()
    ce_list = [dict(x) for x in (counter_evidence or ()) if isinstance(x, dict) and x.get("kind")]
    prio = compute_card_priority(observation_status, ce_list, has_cross_actor_diff=_has_200_vs_anon_deny(tw))

    curl_cmd = build_repro_curl(
        m, u, actor_id=p, auth_presented=auth_presented,
        request_body=request_body, content_type=content_type,
    )
    card = {
        "schema_version": SCHEMA_VERSION,
        "card_id": cid,
        "dedup_key": list(dkey),
        "authz_lane": evidence_assert.AUTHZ_LANE_A,
        "attack": str(attack or "idor").strip().lower() or "idor",
        "queue_state": "needs_confirm",
        "observation_status": str(observation_status or "suspected_authz"),
        "priority": prio,
        "task_ids": _dedupe_str_list([task_id] if isinstance(task_id, str) else []),
        "finding_ids": _dedupe_str_list([finding_id] if isinstance(finding_id, str) else []),
        "actor": {
            "identity_id": p,
            "role": role_txt,
            "team": team_txt,
            "identity_known": bool(identity_known),
            "source": str(actor_source or "l2_attempt"),
        },
        "target": {
            "method": m,
            "url": str(auth.redact(u) or u),
            "resource_family": str(auth.redact(fam) or fam),
            "observed_urls": _dedupe_str_list([str(auth.redact(u) or u)]),
        },
        "observed_facts": {
            "summary": str(auth.redact(str(observed_summary or "")) or ""),
            "three_way_diff": tw,
            "raw_details": _dedupe_str_list([str(auth.redact(str(x)) or "") for x in (raw_details or ())])[:6],
        },
        "pending_policy_question": {
            "missing_rules": miss,
            "question": question,
        },
        "counter_evidence": ce_list,
        "evidence_refs": _dedupe_str_list(evidence_refs or []),
        "repro_curl": curl_cmd,
        "human_decision": None,
        "updated_at": state.now(),
    }
    return card


def _extract_target_team_from_text(text):
    raw = str(text or "")
    m = re.search(r"响应(?:属于)?租户\s*([A-Za-z0-9_.-]+)", raw)
    if m:
        return m.group(1).strip().lower()
    if raw.strip().startswith("{"):
        try:
            obj = json.loads(raw)
        except (ValueError, TypeError):
            obj = None
        if isinstance(obj, dict):
            for k in ("team", "tenant", "tenant_id", "org", "organization"):
                v = obj.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip().lower()
    return None


def _build_family_actor_observations(attempts, id_meta):
    """按 (resource_family, method) 聚合不同身份的真实观测，用于拼装 A / B / 匿名三方 diff。"""
    grouped = {}
    for att in attempts or ():
        if not isinstance(att, dict):
            continue
        req = att.get("request") if isinstance(att.get("request"), dict) else {}
        url = str(req.get("url") or att.get("url") or "").strip()
        method = str(req.get("method") or att.get("method") or "GET").strip().upper()
        if not url:
            continue
        st = _safe_int(att.get("status"))
        if st is None:
            continue
        fam = resource_family_for_url(url) or url
        ident = str(att.get("identity_used") or "anonymous").strip() or "anonymous"
        snippet = _strip_status_prefix(att.get("response_short"))
        ref = str(att.get("evidence_ref") or "").strip()
        if not ref and isinstance(att.get("evidence_refs"), list) and att["evidence_refs"]:
            ref = str(att["evidence_refs"][0] or "").strip()
        meta = id_meta.get(ident) or {}
        rec = {
            "identity": ident,
            "role": meta.get("role"),
            "team": meta.get("team"),
            "status": st,
            "body_len": len(snippet),
            "body_digest": _body_digest(snippet),
            "body_preview": snippet[:160],
            "evidence_ref": ref,
            "url": url,
        }
        bucket = grouped.setdefault((fam, method), {})
        prev = bucket.get(ident)
        # 优先保留 2xx 且正文更长的观察
        if prev is None or (st == 200 and prev.get("status") != 200) or (
            st == prev.get("status") and rec["body_len"] > (prev.get("body_len") or 0)
        ):
            bucket[ident] = rec
    return grouped


def _pick_three_way_for(principal, fam, method, grouped, *, task=None, explicit_diff=None):
    """为指定主体与资源族组装 A / B / 匿名三方对比。"""
    if isinstance(explicit_diff, dict) and any(
        isinstance(explicit_diff.get(k), dict) for k in ("actor_a", "actor_b", "anonymous")
    ):
        return summarize_three_way_diff(
            explicit_diff.get("actor_a"),
            explicit_diff.get("actor_b"),
            explicit_diff.get("anonymous"),
        )
    by_actor = grouped.get((fam, method)) or {}
    anon = by_actor.get("anonymous")
    actor_b = by_actor.get(principal) if principal not in ("anonymous", "unknown") else None
    actor_a = None
    prov = task.get("l0_provenance") if isinstance(task, dict) and isinstance(task.get("l0_provenance"), dict) else {}
    obs_by = str(prov.get("observed_by") or "").strip()
    if obs_by and obs_by != principal and obs_by in by_actor:
        actor_a = by_actor[obs_by]
    if actor_a is None:
        for iid, rec in by_actor.items():
            if iid not in ("anonymous", principal):
                actor_a = rec
                break
    return summarize_three_way_diff(actor_a, actor_b, anon)


def build_write_gate_card(
    task,
    *,
    why: str,
    url: str | None = None,
    method: str | None = None,
    identity_used: str | None = None,
    actor_role: str | None = None,
    actor_team: str | None = None,
    actor_source: str = "state_change_gate",
    evidence_refs=None,
    auth_presented=None,
    request_body=None,
    origin: str = "",
) -> dict | None:
    """为被主动写门禁拦截的高风险写入口构造待人工确认卡（自动剥离 URL query）。"""
    t = task if isinstance(task, dict) else {}
    safe_url = _strip_url_query(url or t.get("endpoint") or "")
    if not safe_url:
        return None
    eff_method = str(method or t.get("method") or "POST").strip().upper()
    raw_ident = str(identity_used if identity_used is not None else (t.get("identity_id") or "")).strip()
    principal = raw_ident if raw_ident and raw_ident != "anonymous" else "unknown"
    return build_card(
        principal=principal,
        url=safe_url,
        method=eff_method,
        attack="state_change",
        observation_status="write_probe_disabled",
        observed_summary=f"高风险状态变更入口 {eff_method} {safe_url}：{why}",
        missing_rules=[
            str(why),
            "待人工确认该写操作的业务权限边界/职责分离规则并决定是否授权触发验证",
        ],
        actor_role=actor_role,
        actor_team=actor_team,
        identity_known=(principal not in ("unknown", "anonymous")),
        actor_source=actor_source,
        task_id=t.get("task_id"),
        evidence_refs=evidence_refs or [],
        auth_presented=auth_presented,
        request_body=request_body,
        raw_details=[str(t.get("reason") or "")] if t.get("reason") else [],
        counter_evidence=[],
        origin=origin,
    )


def _same_as_anon_flag(item: dict, tw: dict) -> bool:
    return bool(
        item.get("obs_tag") == "identical_to_anonymous"
        or (
            isinstance(tw.get("actor_b"), dict) and isinstance(tw.get("anonymous"), dict)
            and tw["actor_b"].get("status") == 200 and tw["anonymous"].get("status") == 200
            and tw["actor_b"].get("body_digest") and tw["actor_b"].get("body_digest") == tw["anonymous"].get("body_digest")
        )
    )


def upsert_observation(rundir, card):
    """向 <rundir>/authz_review_queue.json 跨进程安全地幂等写入或更新单张确认卡。"""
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
    for r in updated or ():
        if isinstance(r, dict) and r.get("card_id") == clean_card["card_id"]:
            return r
    return clean_card


def finding_polluted_by_error_task(f, error_task_ids):
    """检查 finding 是否由已标 error 的任务产生或经其去重合并/升级污染（与 L4 共用单一真相源）。"""
    if not isinstance(f, dict) or not error_task_ids:
        return False
    tid = f.get("task_id")
    if isinstance(tid, str) and tid in error_task_ids:
        return True
    merged = f.get("merged_task_ids")
    if isinstance(merged, (list, tuple)):
        for mtid in merged:
            if isinstance(mtid, str) and mtid in error_task_ids:
                return True
    uh = f.get("upgrade_history")
    if isinstance(uh, (list, tuple)):
        for entry in uh:
            if isinstance(entry, dict):
                btid = entry.get("by_task_id")
                if isinstance(btid, str) and btid in error_task_ids:
                    return True
    return False


def sync_queue(rundir):
    """从 L0/L1/L2 产物同步构建或幂等更新 <rundir>/authz_review_queue.json。

    不依赖 l2_findings.json 非空，综合消费 l2_findings（A 档 / T2）、
    l2_attempts 跨身份观察、被写门禁跳过的 state_change 接口与 l0_endpoints 多身份 2xx 差异。
    """
    if not rundir:
        return []
    meta = state.read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    target_origin = contracts.url_origin(str(meta.get("target") or "")) or ""

    l1_raw = state.read(rundir, "l1")
    tasks = [t for t in (l1_raw if isinstance(l1_raw, list) else []) if isinstance(t, dict) and isinstance(t.get("task_id"), str)]
    task_by_id = {t["task_id"]: t for t in tasks}
    error_task_ids = {t["task_id"] for t in tasks if t.get("status") == "error"}

    l2f_raw = state.read(rundir, "l2_findings")
    findings = [f for f in (l2f_raw if isinstance(l2f_raw, list) else []) if isinstance(f, dict)]

    l2a_raw = state.read(rundir, "l2_attempts")
    attempts = [a for a in (l2a_raw if isinstance(l2a_raw, list) else []) if isinstance(a, dict)]

    l0_raw = state.read(rundir, "l0")
    l0_eps = [e for e in (l0_raw if isinstance(l0_raw, list) else []) if isinstance(e, dict)]

    id_meta = _identity_map(rundir)
    grouped_obs = _build_family_actor_observations(attempts, id_meta)

    candidates = []
    auto_t3_fids = set()
    auto_t3_tids = set()
    force_human = evidence_assert.authz_force_human_enabled()
    for f in findings:
        if finding_polluted_by_error_task(f, error_task_ids):
            continue
        if str(f.get("tier") or "") == evidence_assert.TIER_T3 and f.get("assert_passed") is True:
            f_lane = str(f.get("authz_lane") or "").strip()
            if not f_lane and f.get("attack"):
                f_lane = evidence_assert.classify_authz_lane(
                    f.get("attack"),
                    verdict={"tier": f.get("tier"), "proposition": f.get("proposition"), "reason": f.get("assert_reason")},
                    evidence_body=str(f.get("response_short") or f.get("model_evidence") or ""),
                )
            if (not force_human) or (f_lane != evidence_assert.AUTHZ_LANE_A):
                if f.get("finding_id"):
                    auto_t3_fids.add(f["finding_id"])
                if f.get("task_id"):
                    auto_t3_tids.add(f["task_id"])

    # 1. l2_findings 中的 A 档 / T2 越权候选
    for f in findings:
        if finding_polluted_by_error_task(f, error_task_ids):
            continue
        tid = f.get("task_id")
        atk = str(f.get("attack") or "").strip().lower()
        tier = str(f.get("tier") or "")
        lane = str(f.get("authz_lane") or "")
        if not lane:
            prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
            lane = evidence_assert.classify_authz_lane(
                atk,
                verdict={"tier": tier, "proposition": prop, "reason": f.get("assert_reason")},
                context={"task": task_by_id.get(tid) or {}},
            )
        if lane != evidence_assert.AUTHZ_LANE_A and not (atk in A_TIER_ATTACKS and tier == evidence_assert.TIER_T2):
            continue
        if (
            not evidence_assert.authz_force_human_enabled()
            and tier == evidence_assert.TIER_T3
            and f.get("assert_passed") is True
        ):
            continue
        prop = f.get("proposition") if isinstance(f.get("proposition"), dict) else {}
        if _is_explicitly_allowed(prop.get("expected"), f.get("assert_reason"), f.get("response_short")):
            continue
        req = f.get("request") if isinstance(f.get("request"), dict) else {}
        method = str(req.get("method") or f.get("method") or "GET").strip().upper()
        url = str(req.get("url") or f.get("endpoint") or f.get("target") or "").strip()
        if not url:
            continue
        principal = str(prop.get("principal") or f.get("identity_used") or "unknown").strip() or "unknown"
        im = id_meta.get(principal) or {}
        fam = resource_family_for_url(url) or url
        tw = _pick_three_way_for(
            principal, fam, method, grouped_obs,
            task=task_by_id.get(tid),
            explicit_diff=f.get("three_way_diff"),
        )
        body_snip = _strip_status_prefix(f.get("response_short"))
        obs_text = str(prop.get("observed") or f.get("assert_reason") or f.get("model_evidence") or body_snip)
        t_team = _extract_target_team_from_text(obs_text) or _extract_target_team_from_text(body_snip)
        is_write = method in contracts.WRITE_METHODS or atk == "state_change"
        same_as_anon = _same_as_anon_flag(f, tw)
        ce = detect_counter_evidence(
            actor_role=im.get("role"),
            actor_team=im.get("team"),
            target_team=t_team,
            is_write=is_write,
            obs_tag=str(f.get("obs_tag") or ""),
            is_self_owner=("属主就是执行者本人" in obs_text),
            status=200 if body_snip else None,
            body_snippet=body_snip,
            same_as_anon=same_as_anon,
        )
        refs = _dedupe_str_list(
            list(f.get("evidence_refs") or [])
            + ([f.get("evidence_ref")] if isinstance(f.get("evidence_ref"), str) else [])
        )
        candidates.append(build_card(
            principal=principal,
            url=url,
            method=method,
            attack=atk or "idor",
            observation_status="cross_actor_observed",
            observed_summary=obs_text,
            missing_rules=f.get("missing") if isinstance(f.get("missing"), list) else [],
            actor_role=im.get("role"),
            actor_team=im.get("team"),
            target_team=t_team,
            actor_source="l2_finding",
            task_id=tid,
            finding_id=f.get("finding_id"),
            evidence_refs=refs,
            three_way_diff=tw,
            request_body=req.get("body"),
            raw_details=[f.get("response_short")] if f.get("response_short") else [],
            counter_evidence=ce,
            origin=target_origin,
        ))

    # 2. l2_attempts 中的跨身份/疑似越权观察及被写门禁跳过的 state_change
    seen_write_gate_tids = set()
    for att in attempts:
        tid = att.get("task_id")
        if isinstance(tid, str) and tid in error_task_ids:
            continue
        task = task_by_id.get(tid) if isinstance(tid, str) else {}
        task = task if isinstance(task, dict) else {}
        atk = str(task.get("attack") or att.get("attack") or "").strip().lower()
        req = att.get("request") if isinstance(att.get("request"), dict) else {}
        method = str(req.get("method") or att.get("method") or task.get("method") or "GET").strip().upper()
        url = str(req.get("url") or att.get("url") or task.get("endpoint") or "").strip()
        if not url:
            continue

        # 2a. 被默认写门禁跳过的高风险 state_change 入口
        skip_code = next(
            (str(att.get(k)) for k in ("skip_reason", "assert_error", "stop_reason", "primary_failure")
             if isinstance(att.get(k), str) and att.get(k) in _STATE_CHANGE_GATE_CODES),
            "",
        )
        if not skip_code and att.get("source") == "harness:state_change_gate_skipped":
            skip_code = "state_change_gate_skipped"
        if skip_code and (atk == "state_change" or method in contracts.WRITE_METHODS):
            if tid:
                seen_write_gate_tids.add(tid)
            raw_ident = str(att.get("identity_used") or task.get("identity_id") or "").strip()
            principal = raw_ident if raw_ident and raw_ident != "anonymous" else "unknown"
            im = id_meta.get(principal) or {}
            refs = _dedupe_str_list(
                list(att.get("evidence_refs") or [])
                + ([att.get("evidence_ref")] if isinstance(att.get("evidence_ref"), str) else [])
            )
            why_txt = str(att.get("assert_reason") or f"主动写探针拦截（{skip_code}）")
            wg_card = build_write_gate_card(
                task or {"task_id": tid},
                why=why_txt,
                url=url,
                method=method,
                identity_used=principal,
                actor_role=im.get("role"),
                actor_team=im.get("team"),
                actor_source="state_change_gate",
                evidence_refs=refs,
                auth_presented=att.get("auth_presented"),
                request_body=req.get("body"),
                origin=target_origin,
            )
            if wg_card is not None:
                candidates.append(wg_card)
            continue

        # 2b. A 档越权观察（不依赖 l2_findings，允许 parent_child / same_family）
        if isinstance(tid, str) and tid in auto_t3_tids:
            continue
        ec = att.get("endpoint_check") if isinstance(att.get("endpoint_check"), dict) else {}
        ec_rc = str(ec.get("reason_code") or "")
        if "authz_observation_in_scope" in att:
            in_authz_scope = bool(att.get("authz_observation_in_scope"))
        elif ec_rc:
            in_authz_scope = bool(att.get("endpoint_is_target")) or contracts.is_authz_observation_in_scope(
                task, ec, method=method,
            )
        else:
            in_authz_scope = True
        if not in_authz_scope:
            continue

        tier = str(att.get("assert_tier") or "")
        prop = att.get("assert_proposition") if isinstance(att.get("assert_proposition"), dict) else {}
        lane = str(att.get("authz_lane") or "")
        if not lane:
            lane = evidence_assert.classify_authz_lane(
                atk,
                verdict={"tier": tier, "proposition": prop, "reason": att.get("assert_reason")},
                context={"task": task},
            )
        if lane != evidence_assert.AUTHZ_LANE_A:
            continue

        st = _safe_int(att.get("status"))
        body_snip = _strip_status_prefix(att.get("response_short"))
        reason_txt = str(att.get("assert_reason") or prop.get("observed") or "")

        if _is_explicitly_allowed(prop.get("expected"), reason_txt, body_snip):
            continue

        principal = str(att.get("identity_used") or prop.get("principal") or "anonymous").strip() or "anonymous"
        im = id_meta.get(principal) or {}
        fam = resource_family_for_url(url) or url
        tw = _pick_three_way_for(
            principal, fam, method, grouped_obs,
            task=task,
            explicit_diff=att.get("three_way_diff"),
        )
        anon_denied = isinstance(tw.get("anonymous"), dict) and tw["anonymous"].get("status") in (401, 403)
        other_actor_200 = isinstance(tw.get("actor_a"), dict) and tw["actor_a"].get("status") == 200

        # 触发条件：T2 观察，或 A 档接口返回有效 2xx 业务正文且具备明确跨主体/对象标识信号
        is_t2 = tier == evidence_assert.TIER_T2
        is_self_owner = ("属主就是执行者本人" in reason_txt) or ("属于执行者自己的租户" in reason_txt)
        is_explained_summary = ("记录只含身份/归属摘要字段" in reason_txt) or ("集合里没有私有记录" in reason_txt)
        is_substantive_2xx = (
            st is not None and 200 <= st < 300
            and len(body_snip) >= 4
            and not _SHELL_HINT_RE.search(body_snip)
            and not body_snip.lstrip().lower().startswith(("<!doctype html", "<html"))
        )
        # 检查是否因“无属主/无租户/非 JSON 正文”而未出 T2，但实际已拿到跨主体/跨租户 200 业务内容
        prov = task.get("l0_provenance") if isinstance(task.get("l0_provenance"), dict) else {}
        obs_by = str(prov.get("observed_by") or "").strip()
        obs_team = str(prov.get("source_identity_team") or "").strip().lower()
        actor_team = str(im.get("team") or "").strip().lower()
        url_path = contracts.url_path(url) or "/"
        q_tenant_sel = evidence_assert._query_tenant_selector(json.dumps({"url": url}))
        is_own_tenant_query = bool(
            q_tenant_sel
            and actor_team
            and q_tenant_sel[1] == actor_team
            and "{id}" not in fam
            and (not obs_team or obs_team == actor_team)
        )
        has_obj_ref = ("{id}" in fam) or ("?" in url and "=" in url)
        has_cross_signal = bool(
            (obs_by and obs_by != principal)
            or (obs_team and actor_team and actor_team != obs_team)
        )
        is_cross_actor_200 = bool(
            is_substantive_2xx
            and principal != "anonymous"
            and url_path != "/"
            and not is_self_owner
            and not is_explained_summary
            and not is_own_tenant_query
            and (
                (has_cross_signal and (has_obj_ref or atk in ("func_authz", "mass_assignment", "stale_session")))
                or (has_obj_ref and (anon_denied or other_actor_200))
            )
        )
        if not (is_t2 or is_cross_actor_200):
            continue

        obs_status = "cross_actor_observed" if (is_t2 or is_cross_actor_200) else "suspected_authz"

        t_team = _extract_target_team_from_text(reason_txt) or _extract_target_team_from_text(body_snip) or obs_team or None
        is_write = method in contracts.WRITE_METHODS or atk == "state_change"
        same_as_anon = _same_as_anon_flag(att, tw)
        ce = detect_counter_evidence(
            actor_role=im.get("role"),
            actor_team=im.get("team"),
            target_team=t_team,
            is_write=is_write,
            obs_tag=str(att.get("obs_tag") or ""),
            is_self_owner=is_self_owner,
            status=st,
            body_snippet=body_snip,
            same_as_anon=same_as_anon,
        )
        refs = _dedupe_str_list(
            list(att.get("evidence_refs") or [])
            + ([att.get("evidence_ref")] if isinstance(att.get("evidence_ref"), str) else [])
            + ([att.get("audit_ref")] if isinstance(att.get("audit_ref"), str) else [])
        )
        obs_summary = str(prop.get("observed") or reason_txt or f"主体 {principal} {method} {url} 返回 HTTP {st}")
        if is_cross_actor_200 and obs_team and actor_team and obs_team != actor_team and obs_team not in obs_summary.lower():
            obs_summary += f"（发现源租户 {obs_team}，当前主体租户 {actor_team}）"
        miss = list(att.get("assert_missing") or [])
        if not miss:
            miss = ["缺少适用于该主体、资源和操作的业务权限规则依据"]
        candidates.append(build_card(
            principal=principal,
            url=url,
            method=method,
            attack=atk or "idor",
            observation_status=obs_status,
            observed_summary=obs_summary,
            missing_rules=miss,
            actor_role=im.get("role"),
            actor_team=im.get("team"),
            target_team=t_team,
            actor_source="l2_attempt",
            task_id=tid,
            evidence_refs=refs,
            three_way_diff=tw,
            auth_presented=att.get("auth_presented"),
            request_body=req.get("body"),
            raw_details=[att.get("response_short")] if att.get("response_short") else [],
            counter_evidence=ce,
            origin=target_origin,
        ))

    # 2c. L1 标了 state_change 跳过但无对应 attempt 的兜底
    for task in tasks:
        tid = task["task_id"]
        if tid in error_task_ids or tid in seen_write_gate_tids:
            continue
        pf = str(task.get("primary_failure") or task.get("error") or "")
        if pf in _STATE_CHANGE_GATE_CODES:
            raw_ident = str(task.get("identity_id") or "").strip()
            principal = raw_ident if raw_ident and raw_ident != "anonymous" else "unknown"
            im = id_meta.get(principal) or {}
            wg_card = build_write_gate_card(
                task,
                why=f"主动写探针拦截（{pf}）",
                identity_used=principal,
                actor_role=im.get("role"),
                actor_team=im.get("team"),
                actor_source="l1_task_gate",
                origin=target_origin,
            )
            if wg_card is not None:
                candidates.append(wg_card)

    # 3. L0 多身份对比早转交
    l0_by_fam = {}
    for ep in l0_eps:
        url = str(ep.get("url") or "").strip()
        method = str(ep.get("method") or "GET").strip().upper()
        st = _safe_int(ep.get("status"))
        obs_by = str(ep.get("observed_by") or "").strip()
        if not url or not obs_by or st is None:
            continue
        fam = resource_family_for_url(url) or url
        l0_by_fam.setdefault((fam, method), []).append({
            "identity": obs_by,
            "url": url,
            "status": st,
            "from_log": str(ep.get("from_log") or "").strip(),
            "note": str(ep.get("note") or ""),
        })

    for (fam, method), obs_list in l0_by_fam.items():
        if method != "GET":
            continue
        # 跳过纯登录/认证探测端点与无对象 ID 的普通静态资源
        if contracts.STATIC_EXT_RE.search(contracts.url_path(fam)):
            continue
        actors_200 = {}
        anon_rec = None
        for row in obs_list:
            ident = row["identity"]
            if ident == "anonymous":
                anon_rec = row
            elif 200 <= row["status"] < 300:
                actors_200.setdefault(ident, row)
        if len(actors_200) < 2:
            continue
        # 仅在多个不同身份（尤其跨租户）均对同一资源族返回 200 且含对象 ID 或参数隔离迹象时生成早转交观察
        has_obj_id = ("{id}" in fam) or any("=" in r["url"] for r in actors_200.values())
        if not has_obj_id:
            continue
        actor_ids = sorted(actors_200.keys())
        teams = {
            iid: str((id_meta.get(iid) or {}).get("team") or "").strip().lower()
            for iid in actor_ids
        }
        distinct_teams = {t for t in teams.values() if t}
        if len(distinct_teams) < 2 and not (anon_rec and anon_rec["status"] in (401, 403)):
            continue
        id_a, id_b = actor_ids[0], actor_ids[1]
        row_a, row_b = actors_200[id_a], actors_200[id_b]
        im_a, im_b = id_meta.get(id_a) or {}, id_meta.get(id_b) or {}
        tw = summarize_three_way_diff(
            {"identity": id_a, "role": im_a.get("role"), "team": im_a.get("team"),
             "status": row_a["status"], "evidence_ref": row_a["from_log"]},
            {"identity": id_b, "role": im_b.get("role"), "team": im_b.get("team"),
             "status": row_b["status"], "evidence_ref": row_b["from_log"]},
            {"identity": "anonymous", "status": anon_rec["status"], "evidence_ref": anon_rec["from_log"]}
            if anon_rec else None,
        )
        ce = detect_counter_evidence(
            actor_role=im_b.get("role"),
            actor_team=im_b.get("team"),
            target_team=im_a.get("team"),
            is_write=False,
            status=row_b["status"],
            body_snippet=None,
        )
        candidates.append(build_card(
            principal=id_b,
            url=row_b["url"],
            method=method,
            attack="idor",
            observation_status="cross_actor_observed",
            observed_summary=(
                f"L0 多身份观察：主体 {id_a}({im_a.get('team') or '未知租户'}) 与 "
                f"{id_b}({im_b.get('team') or '未知租户'}) 均在资源族 {fam} 返回 HTTP 200"
            ),
            missing_rules=["L0 多身份早转交观察：缺少该资源族跨主体/跨租户读取的业务权限规则"],
            actor_role=im_b.get("role"),
            actor_team=im_b.get("team"),
            target_team=im_a.get("team"),
            actor_source="l0_multi_actor",
            evidence_refs=_dedupe_str_list([row_a["from_log"], row_b["from_log"]]),
            three_way_diff=tw,
            counter_evidence=ce,
            origin=target_origin,
        ))

    def _sync_mutate(cur):
        existing_rows = [dict(r) for r in (cur or []) if isinstance(r, dict) and r.get("card_id")]
        by_id = {}
        for r in existing_rows:
            if not isinstance(r.get("human_decision"), dict):
                r_fids = set(r.get("finding_ids") or ())
                r_tids = set(r.get("task_ids") or ())
                if error_task_ids and (r_tids & error_task_ids):
                    continue
                if (auto_t3_fids or auto_t3_tids) and (
                    (r_fids and r_fids.issubset(auto_t3_fids))
                    or (r_tids and r_tids.issubset(auto_t3_tids))
                ):
                    continue
            by_id[r["card_id"]] = r
        for cand in candidates:
            cid = cand["card_id"]
            if cid in by_id:
                by_id[cid] = _merge_card(by_id[cid], cand)
            else:
                by_id[cid] = auth.redact(cand)
        merged_list = list(by_id.values())
        merged_list.sort(key=lambda c: (
            1 if isinstance(c.get("human_decision"), dict) else 0,
            _safe_int(c.get("priority"), 99) or 99,
            str(c.get("card_id") or ""),
        ))
        return merged_list

    queue = state.update(rundir, "authz_queue", _sync_mutate, default=[])
    try:
        state.write_authz_cards(rundir, render_cards_markdown(queue))
    except Exception:                                             # noqa: BLE001
        pass
    return queue


def apply_human_decision(rundir, card_id, verdict, *, note="", severity=None,
                         reviewer="human", sync_global_taskcard=False):
    """记录人工三选一裁决（成立 / 合法 / 证据不足），复用 taskcard.record_decision 并同步 L4 与队列。"""
    norm_v = normalize_human_verdict(verdict)
    if norm_v is None:
        raise ValueError(
            f"不支持的人工裁决值：{verdict!r}（仅支持 confirm/human_confirmed、legitimate/reject、insufficient）"
        )
    cid = str(card_id or "").strip()
    if not cid:
        raise ValueError("card_id 不能为空")

    queue = state.read(rundir, "authz_queue")
    if not isinstance(queue, list) or not any(isinstance(c, dict) and c.get("card_id") == cid for c in queue):
        queue = sync_queue(rundir)

    target_card = next((c for c in (queue or []) if isinstance(c, dict) and c.get("card_id") == cid), None)
    if target_card is None:
        raise KeyError(f"未在人工队列中找到复核卡：{cid}")

    meta = state.read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    target_url = str(meta.get("target") or (target_card.get("target") or {}).get("url") or "")
    scope_hosts = meta.get("scope") if isinstance(meta.get("scope"), list) else []

    dec_obj = {
        "verdict": norm_v,
        "label": _VERDICT_LABELS[norm_v],
        "note": str(note or "").strip(),
        "severity": (str(severity).strip().lower() if severity else ("high" if norm_v == "human_confirmed" else None)),
        "reviewer": str(reviewer or "human").strip() or "human",
        "decided_at": state.now(),
    }

    # 1. 在当前 rundir 落盘人工裁决 JSONL（不污染跨轮全局目录）
    tc_card = {
        "id": cid,
        "kind": "authz_handoff",
        "subject_key": "|".join(str(x) for x in (target_card.get("dedup_key") or [cid])),
        "fingerprint": hashlib.sha1(
            json.dumps(target_card.get("observed_facts") or {}, sort_keys=True, ensure_ascii=False).encode("utf-8", "replace")
        ).hexdigest()[:12],
        "target": normalize_target(target_url),
        "scope_hash": scope_hash(scope_hosts),
    }
    rundir_dec_file = os.path.join(rundir, "human_decisions.jsonl")
    _record_human_decision_jsonl(
        cid, dec_obj["label"], note=dec_obj["note"], card=tc_card,
        decisions_file=rundir_dec_file,
    )
    if sync_global_taskcard:
        _record_human_decision_jsonl(
            cid, dec_obj["label"], note=dec_obj["note"], card=tc_card,
            decisions_file=os.path.join(rundir, "taskcard_decisions.jsonl"),
        )

    # 2. 原子更新 authz_review_queue.json
    new_q_state = (
        "human_confirmed" if norm_v == "human_confirmed"
        else ("legitimate" if norm_v == "legitimate" else "insufficient_evidence")
    )

    def _upd_queue(cur):
        out = []
        for row in cur or []:
            if isinstance(row, dict) and row.get("card_id") == cid:
                cp = dict(row)
                cp["queue_state"] = new_q_state
                cp["human_decision"] = dict(dec_obj)
                cp["updated_at"] = state.now()
                out.append(cp)
            elif isinstance(row, dict):
                out.append(row)
        return out

    updated_queue = state.update(rundir, "authz_queue", _upd_queue, default=[])

    # 3. 原子同步 l4_decisions.json
    tgt, obs = _as_dict(target_card.get("target")), _as_dict(target_card.get("observed_facts"))
    pol, act = _as_dict(target_card.get("pending_policy_question")), _as_dict(target_card.get("actor"))
    task_ids = [x for x in (target_card.get("task_ids") or ()) if isinstance(x, str)]
    finding_ids = [x for x in (target_card.get("finding_ids") or ()) if isinstance(x, str)]
    ev_refs = [x for x in (target_card.get("evidence_refs") or ()) if isinstance(x, str)]

    l4_decision_val = (
        "human_confirmed" if norm_v == "human_confirmed"
        else ("legitimate" if norm_v == "legitimate" else "needs_confirm")
    )
    l4_entry = {
        "card_id": cid,
        "task_id": task_ids[0] if task_ids else None,
        "finding_id": finding_ids[0] if finding_ids else None,
        "attack": target_card.get("attack"),
        "authz_lane": evidence_assert.AUTHZ_LANE_A,
        "source": "authz_queue",
        "title": f"[{target_card.get('attack') or 'authz'}] {tgt.get('method') or 'GET'} {tgt.get('resource_family') or tgt.get('url') or cid}",
        "decision": l4_decision_val,
        "status": new_q_state,
        "review_state": new_q_state,
        "review_mode": "human",
        "severity": dec_obj["severity"],
        "reason": f"human_decision:{norm_v}",
        "note": dec_obj["note"] or dec_obj["label"],
        "actor": act,
        "target": tgt,
        "observed": obs.get("summary") or "",
        "missing": list(pol.get("missing_rules") or []),
        "evidence_ref": ev_refs[0] if ev_refs else "",
        "evidence_refs": ev_refs,
        "tier": evidence_assert.TIER_T2,
        "polarity": "present" if norm_v == "human_confirmed" else None,
        "decided_at": dec_obj["decided_at"],
    }

    def _upd_l4(cur):
        rows = [r for r in (cur or []) if isinstance(r, dict)]
        matched = False
        out = []
        for r in rows:
            same_card = r.get("card_id") == cid
            same_fid = bool(finding_ids) and r.get("finding_id") in finding_ids
            if same_card or same_fid:
                if not matched:
                    merged_r = dict(r)
                    merged_r.update(l4_entry)
                    if r.get("title"):
                        merged_r["title"] = r["title"]
                    out.append(merged_r)
                    matched = True
            else:
                out.append(r)
        if not matched:
            out.append(l4_entry)
        return out

    state.update(rundir, "l4", _upd_l4, default=[])
    try:
        state.write_authz_cards(rundir, render_cards_markdown(updated_queue))
    except Exception:                                             # noqa: BLE001
        pass
    return {
        "card_id": cid,
        "verdict": norm_v,
        "queue_state": new_q_state,
        "human_decision": dec_obj,
        "l4_entry": l4_entry,
    }


def export_false_positive_samples(rundir, out_path=None):
    """导出人工裁决为合法/误报的反例为脱敏回归样本。"""
    queue = state.read(rundir, "authz_queue")
    queue = queue if isinstance(queue, list) else []
    meta = state.read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    target_url = str(meta.get("target") or "")
    scope_hosts = meta.get("scope") if isinstance(meta.get("scope"), list) else []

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
            "observed_summary": obs.get("summary") or "",
            "three_way_diff_summary": (_as_dict(obs.get("three_way_diff")).get("diff_summary") or ""),
            "counter_evidence": card.get("counter_evidence") or [], "evidence_refs": card.get("evidence_refs") or [],
            "human_note": hd.get("note") or "", "decided_at": hd.get("decided_at") or card.get("updated_at"),
            "expected_disposition": "legitimate_false_positive",
        }))

    payload = {
        "schema_version": SCHEMA_VERSION,
        "exported_at": state.now(),
        "target": normalize_target(target_url),
        "scope_hash": scope_hash(scope_hosts),
        "count": len(samples),
        "samples": samples,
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
        tw = _as_dict(obs.get("three_way_diff"))
        ce_list = [x for x in (c.get("counter_evidence") or []) if isinstance(x, dict)]
        hd = c.get("human_decision") if isinstance(c.get("human_decision"), dict) else None
        refs = _dedupe_str_list(c.get("evidence_refs") or [])

        cid = str(c.get("card_id") or f"card-{idx}")
        atk = str(c.get("attack") or "authz")
        qstate = str(c.get("queue_state") or "needs_confirm")
        obs_st = str(c.get("observation_status") or "suspected_authz")
        method = str(tgt.get("method") or "GET")
        fam = str(tgt.get("resource_family") or tgt.get("url") or "—")
        url = str(tgt.get("url") or fam)
        obs_urls = _dedupe_str_list(tgt.get("observed_urls") or [url])

        iid = str(act.get("identity_id") or "unknown")
        role_s = act.get("role") or "未知角色"
        team_s = act.get("team") or "未知租户"
        if not act.get("identity_known") or iid == "unknown":
            actor_line = f"`{iid}`（身份未知 / 待人工触发）"
        else:
            actor_line = f"`{iid}`（角色：`{role_s}`；租户：`{team_s}`）"

        lines.append(f"#### C{idx}. [{atk}] `{method} {fam}` · 卡号 `{cid}`（状态：`{qstate}` · 观察类型：`{obs_st}`）")
        lines.append("")
        lines.append(f"- **1. 实际执行身份**：{actor_line}")
        target_extra = f"（合并观测 {len(obs_urls)} 个具体目标：" + ", ".join(f"`{u}`" for u in obs_urls[:5]) + "）" if len(obs_urls) > 1 else ""
        lines.append(f"- **2. 目标资源与操作**：`{method} {url}` · 资源族 `{fam}`{target_extra}")
        lines.append(f"- **3. 已观察事实**：{obs.get('summary') or '—'}")
        if tw.get("diff_summary"):
            lines.append(f"  - 三方响应 diff（A / B / 匿名）：{tw['diff_summary']}")
        missing_rules = _dedupe_str_list(pol.get("missing_rules") or [])
        lines.append(
            f"- **4. 待确认的业务权限规则（与事实分列）**：{pol.get('question') or '请人工确认该操作是否被业务权限规则禁止'}"
        )
        if missing_rules:
            lines.append(f"  - 缺失权限依据：{'；'.join(missing_rules)}")
        if ce_list:
            ce_txt = "；".join(f"[{ce.get('kind')}] {ce.get('reason')}" for ce in ce_list)
            lines.append(f"  - 候选反证提示（仅降序未硬排除）：{ce_txt}")
        lines.append(
            "- **5. 原始日志指针**：" + (" -> ".join(f"`{r}`" for r in refs[:6]) if refs else "（尚未产生 HTTP 日志指针，属写门禁前置转交）")
        )
        lines.append(f"- **6. 一键复现 curl**：`{c.get('repro_curl') or '—'}`")
        if hd:
            lines.append(f"- **人工裁决**：{hd.get('label') or hd.get('verdict')}" + (f"（备注：{hd['note']}）" if hd.get("note") else ""))
        else:
            lines.append(f"- **裁决选项**：`confirm`（成立）/ `legitimate`（合法）/ `insufficient`（证据不足）")
        lines.append("")
    return "\n".join(lines)
