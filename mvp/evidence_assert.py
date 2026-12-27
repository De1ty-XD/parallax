#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""evidence_assert —— 按攻击类型对原始证据做纯函数断言。

工具层采集原始响应片段（`evidence_body`）、请求参数与状态码；本模块只基于
日志事实判定证据是否足以支撑结论（不联网、不调模型、不写文件）。

用法：
    from evidence_assert import infer_kind, assert_evidence
    kind = infer_kind(finding)
    ok, why, supported = assert_evidence(kind, evidence_body, request_args, status)

标准 AssertionContext 契约：
    task:         {task_id, attack, endpoint, method, invariant_spec}
    actor:        {identity_id, is_anonymous, role, team, auth_mode, claims}
    request:      {method, url, headers, cookies, body}
    response:     {status, headers, set_cookies, content_type, body}
    baseline:     {actor, status, headers, body} | None
    contrast:     {actor, status, headers, body} | None
    differential: {baseline, injected, control} | None
    snapshots:    {before, after, repeat_after, action_count} | None
"""
import base64
import difflib
import hashlib
import html
import inspect
import json
import os
import re
import urllib.parse

import confidentiality
import entities
import governance
import ownership
import slot_asserts


def build_assertion_context(
    *,
    task=None,
    actor=None,
    request=None,
    response=None,
    baseline=None,
    contrast=None,
    differential=None,
    snapshots=None,
    extra=None,
):
    """构造标准 AssertionContext 字典，同时保留向后兼容字段（viewer/differential）。"""
    t = task if isinstance(task, dict) else {}
    a = actor if isinstance(actor, dict) else {}
    req = request if isinstance(request, dict) else {}
    resp = response if isinstance(response, dict) else {}
    ctx = {
        "task": {
            "task_id": t.get("task_id"),
            "attack": t.get("attack"),
            "endpoint": t.get("endpoint") or t.get("target"),
            "method": str(t.get("method") or req.get("method") or "GET").upper(),
            "invariant_spec": t.get("invariant_spec") or t.get("invariant"),
        },
        "actor": {
            "identity_id": str(a.get("identity_id") or "anonymous"),
            "is_anonymous": bool(a.get("is_anonymous", str(a.get("identity_id") or "anonymous") == "anonymous")),
            "role": a.get("role"),
            "role_source": a.get("role_source"),
            "team": a.get("team"),
            "team_source": a.get("team_source"),
            "echo_suppressed": a.get("echo_suppressed") is True,
            "principal_verified": a.get("principal_verified") is True,
            "conflicts": list(a["conflicts"]) if isinstance(a.get("conflicts"), (list, tuple)) else [],
            "auth_mode": str(a.get("auth_mode") or "stateless_or_none"),
            "claims": dict(a["claims"]) if isinstance(a.get("claims"), dict) else {},
        },
        "request": {
            "method": str(req.get("method") or t.get("method") or "GET").upper(),
            "url": str(req.get("url") or t.get("endpoint") or ""),
            "headers": dict(req["headers"]) if isinstance(req.get("headers"), dict) else {},
            "cookies": dict(req["cookies"]) if isinstance(req.get("cookies"), dict) else {},
            "body": req.get("body"),
            **(
                {
                    "auth_presented": {
                        "has_cookie": bool(req["auth_presented"].get("has_cookie")),
                        "has_authorization": bool(req["auth_presented"].get("has_authorization")),
                        "scheme": str(req["auth_presented"].get("scheme") or ""),
                    }
                }
                if isinstance(req.get("auth_presented"), dict)
                else {}
            ),
        },
        "response": {
            "status": _status_of(resp.get("status")),
            "headers": dict(resp["headers"]) if isinstance(resp.get("headers"), dict) else {},
            "set_cookies": (
                list(resp["set_cookies"]) if isinstance(resp.get("set_cookies"), (list, tuple))
                else ([resp["set_cookies"]] if isinstance(resp.get("set_cookies"), str) and resp["set_cookies"].strip() else [])
            ),
            "content_type": str(resp.get("content_type") or ""),
            "body": str(resp.get("body") or ""),
        },
        "baseline": baseline,
        "contrast": contrast,
        "differential": differential,
        "snapshots": snapshots,
    }
    if not ctx["actor"]["is_anonymous"]:
        ctx["viewer"] = {
            "identity_id": ctx["actor"]["identity_id"],
            "claims": dict(ctx["actor"]["claims"]),
        }
        if ctx["actor"].get("team"):
            ctx["viewer"]["team"] = ctx["actor"]["team"]
        if ctx["actor"].get("role"):
            ctx["viewer"]["role"] = ctx["actor"]["role"]
        if ctx["actor"].get("conflicts"):
            ctx["viewer"]["conflicts"] = list(ctx["actor"]["conflicts"])
    if isinstance(extra, dict):
        for k, v in extra.items():
            if k not in ctx:
                ctx[k] = v
    return ctx


# 五档判定契约
# 分流只依赖结构化 verdict 字段，理由字符串仅供阅读。
TIER_T3 = "T3"
TIER_T2 = "T2"
TIER_T1 = "T1"
TIER_EXPLAINED = "explained"
TIER_UNIMPLEMENTED = "unimplemented"

VERDICT_TIERS = (TIER_T3, TIER_T2, TIER_T1, TIER_EXPLAINED, TIER_UNIMPLEMENTED)

# 越权三档路由（A 档强制人工早转交 / B 档技术认证破防 / C 档高敏自证）
AUTHZ_LANE_A = "A_human_authz"
AUTHZ_LANE_B = "B_tech_auth"
AUTHZ_LANE_C = "C_self_proving_secret"
AUTHZ_LANE_TECH = "tech_non_authz"

_A_TIER_KINDS = frozenset({
    "idor", "func_authz", "mass_assignment", "state_change", "stale_session",
})
_B_TIER_KINDS = frozenset({
    "auth_bypass", "jwt_alg_none", "weak_reset_token", "credential_in_asset",
})
_C_TIER_KINDS = frozenset({
    "sensitive_file", "config", "config_disclosure",
})
_B_BASIS_KINDS = frozenset({
    "same_principal_consistency", "login_negative_control",
    "jwt_forged", "jwt_alg_none", "credential_login",
})
_C_BASIS_KINDS = frozenset({
    "baseline_confidentiality", "ctf_flag",
})
DEFAULT_CTF_FLAG_REGEX = r"(?i)(?<![a-z0-9_.])(?:[a-z0-9_]{0,16}flag|ctf[a-z0-9_]{0,12})\{[^}\r\n]{4,128}\}"


def authz_force_human_enabled() -> bool:
    """A 档语义/业务越权强制人工早转交开关（默认开启；FX_AUTHZ_FORCE_HUMAN=0 关闭）。"""
    return os.environ.get("FX_AUTHZ_FORCE_HUMAN", "1") != "0"


_CTF_B64_CHUNK_RE = re.compile(r"\b[A-Za-z0-9+/_-]{16,4096}={0,2}\b")


def detect_ctf_flag(evidence_body, *, profile=None, flag_regex=None):
    """仅在 --profile ctf 下按配置正则检测目标旗帜（blackbox 档永不触发；支持 php://filter 等 Base64 载荷解码检测）。"""
    if str(profile or "").strip().lower() != "ctf":
        return None
    if not isinstance(evidence_body, str) or not evidence_body:
        return None
    pat = str(flag_regex or DEFAULT_CTF_FLAG_REGEX).strip()
    if not pat:
        return None
    try:
        rx = re.compile(pat)
    except re.error:
        return None
    m = rx.search(evidence_body)
    if m:
        return m.group(0)
    checked = 0
    for bm in _CTF_B64_CHUNK_RE.finditer(evidence_body):
        if checked >= 8:
            break
        tok = bm.group(0)
        norm = tok.replace("-", "+").replace("_", "/")
        pad = (-len(norm)) % 4
        if pad == 3:
            continue
        checked += 1
        try:
            raw = base64.b64decode(norm + ("=" * pad), validate=False)
        except Exception:                                         # noqa: BLE001
            continue
        if not raw:
            continue
        txt = raw.decode("utf-8", "ignore")
        if not txt:
            continue
        printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(txt)) < 0.8:
            continue
        dm = rx.search(txt)
        if dm:
            return dm.group(0)
    return None


def _request_echoes_ctf_flag(flag_val: str, request_args=None, context=None) -> bool:
    """排除请求入参自身携带后被服务端错误页/回显页原样反射的伪旗帜。"""
    if not isinstance(flag_val, str) or not flag_val:
        return False
    needles = {flag_val, flag_val.lower()}
    try:
        b64_f = base64.b64encode(flag_val.encode("utf-8")).decode("ascii").rstrip("=")
        if len(b64_f) >= 8:
            needles.add(b64_f)
    except Exception:                                             # noqa: BLE001
        pass
    blobs = []
    if request_args is not None:
        blobs.append(json.dumps(request_args, ensure_ascii=False) if isinstance(request_args, (dict, list)) else str(request_args))
    if isinstance(context, dict) and isinstance(context.get("request"), dict):
        req = context["request"]
        for k in ("url", "body"):
            if req.get(k) is not None:
                blobs.append(str(req[k]))
        if isinstance(req.get("headers"), dict):
            blobs.append(json.dumps(req["headers"], ensure_ascii=False))
    for blob in blobs:
        if not blob:
            continue
        low_b = blob.lower()
        try:
            unq_b = urllib.parse.unquote_plus(blob).lower()
        except Exception:                                         # noqa: BLE001
            unq_b = low_b
        if flag_val in blob or flag_val.lower() in low_b or flag_val.lower() in unq_b:
            return True
        for nd in needles:
            if nd != flag_val and nd != flag_val.lower() and nd in blob:
                return True
    return False


def _extract_body_head_from_result_head(result_head) -> str:
    if not isinstance(result_head, str) or not result_head:
        return ""
    s = result_head.strip()
    if not s:
        return ""
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                bh = obj.get("body_head")
                return bh if isinstance(bh, str) else ""
        except (TypeError, ValueError):
            m = re.search(r'"body_head"\s*:\s*"((?:[^"\\]|\\.)*)"', s)
            if m:
                try:
                    return json.loads('"' + m.group(1) + '"')
                except (TypeError, ValueError):
                    return m.group(1)
    return ""


def _detect_ctf_flag_in_context(evidence_body, *, context=None, request_args=None, result_head=None):
    """在 --profile ctf 下扫描证据正文、响应正文、result_head.body_head 与响应头/Set-Cookie，排除请求自回显后返回首个匹配明文旗帜。"""
    ctx = context if isinstance(context, dict) else {}
    profile = str(ctx.get("profile") or "").strip().lower()
    if profile != "ctf":
        return None
    flag_re = ctx.get("flag_regex")
    resp = ctx.get("response") if isinstance(ctx.get("response"), dict) else {}
    candidates = []
    if isinstance(evidence_body, str) and evidence_body:
        candidates.append(evidence_body)
    resp_body = resp.get("body")
    if isinstance(resp_body, str) and resp_body and resp_body != evidence_body:
        candidates.append(resp_body)
    rh_body_head = _extract_body_head_from_result_head(result_head)
    if rh_body_head and rh_body_head not in candidates:
        candidates.append(rh_body_head)
    resp_hdrs = resp.get("headers")
    if isinstance(resp_hdrs, dict) and resp_hdrs:
        candidates.append("\n".join(f"{k}: {v}" for k, v in resp_hdrs.items() if v is not None))
    set_cks = resp.get("set_cookies")
    if isinstance(set_cks, (list, tuple)) and set_cks:
        candidates.append("\n".join(json.dumps(c, ensure_ascii=False) if isinstance(c, dict) else str(c) for c in set_cks))
    for blob in candidates:
        hit = detect_ctf_flag(blob, profile="ctf", flag_regex=flag_re)
        if hit and not _request_echoes_ctf_flag(hit, request_args=request_args, context=ctx):
            return hit
    return None


def classify_authz_lane(kind, *, verdict=None, context=None, evidence_body="", request_args=None, result_head=None) -> str:
    """单一真相源：按越权三档切分规则判定 A/B/C 档位。"""
    k = str(kind or "").strip().lower()
    v = verdict if isinstance(verdict, dict) else {}
    ctx = context if isinstance(context, dict) else {}
    prop = v.get("proposition") if isinstance(v.get("proposition"), dict) else {}
    exp = prop.get("expected") if isinstance(prop.get("expected"), dict) else {}
    basis_kind = str(exp.get("basis_kind") or "").strip().lower()
    exp_lane = str(exp.get("authz_lane") or "").strip()
    reason = str(v.get("reason") or "")

    # CTF 档命中旗帜正则一律归 C 档自证暴露
    if _detect_ctf_flag_in_context(evidence_body, context=ctx, request_args=request_args, result_head=result_head):
        return AUTHZ_LANE_C

    if basis_kind in _C_BASIS_KINDS:
        return AUTHZ_LANE_C
    if basis_kind in _B_BASIS_KINDS:
        return AUTHZ_LANE_B

    if k in _B_TIER_KINDS:
        return AUTHZ_LANE_B
    if k in _C_TIER_KINDS:
        return AUTHZ_LANE_C

    if k in _A_TIER_KINDS or k == "unauth_access":
        conf_a = ctx.get("confidentiality_assessment")
        if isinstance(conf_a, dict) and conf_a.get("tier") == TIER_T3:
            return AUTHZ_LANE_C
        if k == "unauth_access":
            if "伪造/无签名/提权令牌" in reason or "不可信绕过头" in reason:
                return AUTHZ_LANE_B
            if "敏感凭据/私钥或隐私字段" in reason:
                return AUTHZ_LANE_C
            if (
                str(exp.get("scope") or "").strip().lower() == "page_read"
                or basis_kind == "resource_class"
                or "管理界面" in reason
                or isinstance(ctx.get("resource_class_observation"), dict)
            ):
                return AUTHZ_LANE_A
            if evidence_body and _has_sensitive_unauth_body(evidence_body):
                return AUTHZ_LANE_C
            return AUTHZ_LANE_A
        if k == "func_authz":
            if "不可信绕过头" in reason or "客户端头" in reason and basis_kind == "same_principal_consistency":
                return AUTHZ_LANE_B
        if exp_lane in (AUTHZ_LANE_A, AUTHZ_LANE_B, AUTHZ_LANE_C):
            return exp_lane
        return AUTHZ_LANE_A

    return AUTHZ_LANE_TECH


def apply_authz_force_human_cap(verdict, kind, *, context=None, evidence_body="", request_args=None, result_head=None):
    """不可绕过执行硬闸：标注 authz_lane，并在 FX_AUTHZ_FORCE_HUMAN=1 时将 A 档上限锁定为 T2。"""
    if not isinstance(verdict, dict):
        return verdict
    lane = classify_authz_lane(
        kind, verdict=verdict, context=context,
        evidence_body=evidence_body, request_args=request_args, result_head=result_head,
    )
    verdict["authz_lane"] = lane

    ctx = context if isinstance(context, dict) else {}
    profile = str(ctx.get("profile") or "").strip().lower()
    if profile == "ctf":
        matched_flag = _detect_ctf_flag_in_context(
            evidence_body, context=ctx, request_args=request_args, result_head=result_head,
        )
        if matched_flag:
            verdict["ctf_flag_matched"] = True
            verdict["ctf_flag_value"] = matched_flag
            verdict["authz_lane"] = AUTHZ_LANE_C
            lane = AUTHZ_LANE_C
            if verdict.get("tier") != TIER_T3:
                verdict["tier"] = TIER_T3
                verdict["passed"] = True
                verdict["supported"] = True
                verdict["terminal"] = True
                verdict["missing"] = []
                old_r = str(verdict.get("reason") or "").strip()
                tag = "命中 CTF 旗帜正则（自证 C 档自动确认）"
                verdict["reason"] = f"{old_r}；{tag}" if old_r else tag
                prop = verdict.get("proposition") if isinstance(verdict.get("proposition"), dict) else {}
                prop["expected"] = {
                    "decision": "deny",
                    "basis_kind": "ctf_flag",
                    "rule": "CTF 档位命中目标旗帜正则，自证高敏暴露",
                    "rule_ref": "profile://ctf/flag-regex",
                }
                verdict["proposition"] = prop

    if (
        authz_force_human_enabled()
        and lane == AUTHZ_LANE_A
        and verdict.get("tier") == TIER_T3
    ):
        cap_msg = "A 档语义/业务越权强制人工早转交（FX_AUTHZ_FORCE_HUMAN=1），自动判定上限 T2，需人工确认后方可落 human_confirmed"
        prev_missing = [str(x) for x in (verdict.get("missing") or []) if str(x).strip()]
        if cap_msg not in prev_missing:
            prev_missing.insert(0, cap_msg)
        verdict["raw_tier"] = TIER_T3
        verdict["authz_capped_to_t2"] = True
        verdict["tier"] = TIER_T2
        verdict["passed"] = False
        verdict["missing"] = prev_missing
        prop = verdict.get("proposition") if isinstance(verdict.get("proposition"), dict) else {}
        if not prop.get("observed") and verdict.get("reason"):
            prop["observed"] = str(verdict["reason"])
        verdict["proposition"] = prop
    return verdict

# tier → attempt.assert_state
TIER_TO_ASSERT_STATE = {
    TIER_T3: "passed",
    TIER_T2: "likely",
    TIER_T1: "insufficient_evidence",
    TIER_EXPLAINED: "failed",
    TIER_UNIMPLEMENTED: "not_evaluated",
}


def _proposition_from_context(context):
    """从 AssertionContext 生成命题五元组；拿不到的字段留空/None，不猜。"""
    ctx = context if isinstance(context, dict) else {}
    task = ctx.get("task") if isinstance(ctx.get("task"), dict) else {}
    actor = ctx.get("actor") if isinstance(ctx.get("actor"), dict) else {}
    req = ctx.get("request") if isinstance(ctx.get("request"), dict) else {}
    return {
        "principal": str(actor.get("identity_id") or "anonymous"),
        "action": str(req.get("method") or task.get("method") or "GET").upper(),
        "resource": str(req.get("url") or task.get("endpoint") or ""),
        "expected": None,
        "observed": "",
    }


def _merge_proposition(defaults, override):
    prop = dict(defaults)
    if isinstance(override, dict):
        for key in ("principal", "action", "resource", "expected", "observed"):
            if override.get(key) is not None:
                prop[key] = override[key]
    return prop


def _verdict(tier, *, reason, passed=None, supported=None, implemented=None,
             terminal=True, proposition=None, missing=None, observation="",
             state="assessed", kind=None):
    """构造统一五档 verdict。

    - T3: passed/supported/implemented 均为 True
    - T2: passed=False，其余 True，且 missing 非空
    - T1 / explained: passed=False，supported/implemented=True
    - unimplemented: supported/implemented=False
    - 内部错误: tier=None, terminal=False, state="error"
    """
    if tier in VERDICT_TIERS:
        supported = tier != TIER_UNIMPLEMENTED
        implemented = tier != TIER_UNIMPLEMENTED
        passed = tier == TIER_T3
    prop = _merge_proposition(_proposition_from_context(None), proposition)
    if observation and not prop.get("observed"):
        prop["observed"] = str(observation)
    return {
        "kind": kind,
        "tier": tier,
        "passed": bool(passed),
        "supported": bool(supported),
        "implemented": bool(implemented),
        "terminal": bool(terminal),
        "reason": str(reason or ""),
        "proposition": prop,
        "missing": [str(x) for x in (missing or []) if str(x).strip()],
        "observation": str(observation or ""),
        "state": state,
    }


def _tier_hint(tier, missing=None, observation="", proposition=None):
    """附加提示字典：携带等级、缺项与观察（可选命题），不改变三元组形状。"""
    hint = {
        "tier": tier,
        "missing": list(missing or []),
        "observed": str(observation or ""),
    }
    if isinstance(proposition, dict) and proposition:
        hint["proposition"] = dict(proposition)
    return hint


def _explained_hint(observation=""):
    return _tier_hint(TIER_EXPLAINED, [], observation)


def _authorization_basis_detail(context):
    """显式授权依据的结构化形态：规则原文、规则引用、预期决定。

    没有这个字段时，跨租户/跨属主只能到 T2 —— 集合归属本身不等于
    “某条规则覆盖了这次操作”。该字段由调用方在拿到可核对的规则后填入。
    真值标签（ground_truth）禁止充当政策引用。
    """
    ctx = context if isinstance(context, dict) else {}
    basis = ctx.get("authorization_basis")
    if isinstance(basis, dict):
        # baseline_confidentiality 走保密性专属评估路径，不绕过数据分级判 T3。
        if str(basis.get("kind") or basis.get("basis_kind") or "").strip() == "baseline_confidentiality":
            return {}
        rule = basis.get("text")
        if basis.get("applies") is True and isinstance(rule, str) and rule.strip():
            ref = (basis.get("rule_ref") or basis.get("ref")
                   or basis.get("source"))
            ref_str = str(ref).strip() if isinstance(ref, str) and ref.strip() else None
            if ref_str and confidentiality._GT_FORBIDDEN_RE.search(ref_str):
                return {}
            if confidentiality._GT_FORBIDDEN_RE.search(rule):
                return {}
            decision = str(basis.get("decision") or "").strip().lower()
            out = {
                "text": rule.strip(),
                "rule_ref": ref_str,
                "decision": decision if decision in ("deny", "allow") else None,
            }
            if isinstance(basis.get("basis_kind"), str) and basis["basis_kind"].strip():
                out["basis_kind"] = basis["basis_kind"].strip()
            return out
    return {}


_confidentiality_baseline_from = slot_asserts._extract_conf_baseline


def _delegation_from(context):
    if not isinstance(context, dict):
        return None
    val = context.get("delegation")
    return val if isinstance(val, dict) else None


def _actor_for_confidentiality(context, viewer):
    """汇总保密性评估所需的接收者主体信息（兼容仅传 viewer 或标准 actor）。"""
    ctx = context if isinstance(context, dict) else {}
    actor = dict(ctx.get("actor") or {}) if isinstance(ctx.get("actor"), dict) else {}
    v = viewer if isinstance(viewer, dict) else {}
    claims = v.get("claims") if isinstance(v.get("claims"), dict) else {}
    if not actor.get("identity_id") and v.get("identity_id"):
        actor["identity_id"] = v["identity_id"]
        actor["is_anonymous"] = str(v["identity_id"]) == "anonymous"
    if not actor.get("role"):
        actor["role"] = v.get("role") or claims.get("role")
    if not actor.get("team"):
        actor["team"] = viewer_team(v)
    if not actor.get("conflicts") and v.get("conflicts"):
        actor["conflicts"] = list(v.get("conflicts") or [])
    actor.setdefault("identity_id", "anonymous")
    actor.setdefault("is_anonymous", actor["identity_id"] == "anonymous")
    return actor


def _record_is_self_owner(item, owner, me, viewer, my_team):
    """判断记录属主是否即执行者本人（含无 email claim 时本人邮箱前缀 + 无租户冲突）。"""
    if not owner or not me:
        return False
    owner_key, owner_val = owner
    if _same_identity(me, owner_val, viewer):
        return True
    if owner_key == "email" and "@" in owner_val and "@" not in str(me):
        claims = (viewer or {}).get("claims") if isinstance(viewer, dict) else {}
        if isinstance(claims, dict) and claims.get("email"):
            return False
        item_team = _item_team(item)
        if my_team and item_team and item_team != my_team:
            return False
        local_part = owner_val.split("@", 1)[0].strip().lower()
        if local_part == str(me).strip().lower():
            for alias_k in ("profile", "username", "name"):
                av = item.get(alias_k)
                if isinstance(av, str) and av.strip() and av.strip().lower() != local_part:
                    return False
            return True
    return False


def _apply_confidentiality_on_record(record, owner_val, is_same_owner, context, viewer, conflicts):
    """执行数据保密性三层分离评估并挂入 context['confidentiality_assessment']。"""
    baseline = _confidentiality_baseline_from(context)
    raw_obs, field_cls = confidentiality.scan_record(record)
    actor = _actor_for_confidentiality(context, viewer)
    res_ref = record.get("ref") if isinstance(record, dict) and isinstance(record.get("ref"), str) else "$"
    assessment = confidentiality.evaluate_confidentiality(
        raw_obs,
        field_cls,
        actor,
        record_owner=owner_val,
        is_same_owner=is_same_owner,
        delegation=_delegation_from(context),
        baseline=baseline,
        conflicts=conflicts,
        resource_ref=res_ref,
    )
    if isinstance(context, dict):
        context["confidentiality_assessment"] = assessment
    return assessment, baseline is not None


def _confidentiality_verdict_tuple(assessment, *, basis_present=False):
    """将保密性评估结果转换为 _assert_idor 兼容四元组（不泄露敏感原值）。"""
    tier = assessment.get("tier")
    observed = assessment.get("observed") or ""
    reason = assessment.get("reason") or observed
    expected = assessment.get("expected")
    missing = list(assessment.get("missing") or [])
    prop = {"expected": expected} if expected else {}
    if tier == TIER_T3:
        return True, reason, True, {"proposition": prop, "observed": observed}
    if tier == TIER_EXPLAINED:
        return False, reason, True, _explained_hint(observed)
    if tier == TIER_T2:
        return False, reason, True, _tier_hint(TIER_T2, missing or ["缺少适用的保密依据或接收者权限声明"], observed, prop or None)
    return False, reason, True, _tier_hint(TIER_T1, [], observed, prop or None)


def _authorization_expected(basis):
    return {
        "decision": basis["decision"],
        "rule": basis["text"],
        "rule_ref": basis["rule_ref"],
    }


_AUTHORIZATION_DECISION_MISSING = "授权规则未给出可判定的预期决定"


def _authorized_pass(reason, basis):
    """对照授权规则的预期决定与已观察到的访问。"""
    expected = {"expected": _authorization_expected(basis)}
    if basis["decision"] == "deny":
        return True, reason, True, {"proposition": expected, "observed": reason}
    if basis["decision"] == "allow":
        return False, reason, True, _tier_hint(TIER_EXPLAINED, observation=reason,
                                               proposition=expected)
    return False, reason, True, _tier_hint(TIER_T2, [_AUTHORIZATION_DECISION_MISSING],
                                          reason, expected)


def _config_expected(attributes, requirements):
    """配置类命题：记录具体属性及其适用要求，不套用访问决定 deny。"""
    attrs = [str(a) for a in (attributes or ()) if str(a).strip()]
    reqs = [str(r) for r in (requirements or ()) if str(r).strip()]
    if not attrs:
        return None
    return {"attributes": attrs, "requirements": reqs}


def _legacy_triple_to_verdict(kind, res, *, implemented, proposition, context):
    """将三元组（或四元组附加提示）适配为结构化 verdict。"""
    detail = None
    if isinstance(res, dict) and res.get("tier") in VERDICT_TIERS:
        detail = res
        ok = bool(res.get("passed"))
        why = str(res.get("reason") or "")
        data_ok = bool(res.get("supported", True))
    elif isinstance(res, (tuple, list)) and len(res) >= 2:
        ok, why = bool(res[0]), str(res[1] or "")
        data_ok = bool(res[2]) if len(res) >= 3 else True
        if len(res) >= 4 and isinstance(res[3], dict):
            detail = res[3]
    else:
        return _verdict(None, reason="断言返回值不是三元组或 verdict", passed=False,
                        supported=False, implemented=implemented, terminal=False,
                        proposition=proposition, state="error", kind=kind)

    if detail is not None and detail.get("tier") in VERDICT_TIERS:
        tier = detail["tier"]
        missing = detail.get("missing")
        if isinstance(missing, (list, tuple)):
            missing = [value.strip() for value in missing
                       if isinstance(value, str) and value.strip()]
        else:
            missing = []
        observed = detail.get("observed") or detail.get("observation") or why
        if tier == TIER_T2 and not missing:
            return _verdict(TIER_T1, reason=why + "（T2 缺少具体缺项，按 T1 处理）",
                            proposition=proposition, observation=observed,
                            missing=[], kind=kind)
        merged_prop = _merge_proposition(proposition or {}, detail.get("proposition"))
        return _verdict(tier, reason=detail.get("reason") or why,
                        proposition=merged_prop, missing=missing,
                        observation=observed,
                        terminal=detail.get("terminal", True),
                        state=detail.get("state") or "assessed", kind=kind)

    if ok and data_ok:
        detail_prop = (detail or {}).get("proposition") if isinstance(detail, dict) else None
        merged = _merge_proposition(proposition or {}, detail_prop)
        observed = ((detail or {}).get("observed") or (detail or {}).get("observation")
                    or why) if isinstance(detail, dict) else why
        return _verdict(TIER_T3, reason=why, proposition=merged,
                        observation=observed, kind=kind)
    # 已实现判据返回 False 统一视为 T1（证据不足）；未实现仅由 kind 注册表决定。
    return _verdict(TIER_T1, reason=why, proposition=proposition,
                    observation=why, kind=kind)


# 类型推断：推不出时返回 "unknown"（走未判定分支），越具体规则越靠前
_KIND_RULES = [
    ("idor",       r"idor|越权|属主|跨租户|跨用户|非本人|别人的|遍历\s*id|"
                   r"other tenant|privilege escalation|owner\s*过滤|水平越权|"
                   r"owner=|可读.*他人|读取.*他人|可直接读取.*文档|"
                   r"缺.{0,6}归属校验|归属校验.{0,6}缺"),
    ("sqli",       r"sql\s*注入|sql注入|sqlmap|union|盲注|sql syntax|mysqli|ORA-|"
                   r"数据库报错|sql\s*injection|LIKE\s*子句|布尔恒真"),
    ("file_read",  r"路径穿越|目录穿越|任意文件|读文件|file read|traversal|passwd|"
                   r"\.\./|绝对路径.*读|读取.*文件"),
    ("xss",        r"\bxss\b|跨站脚本|反射型|存储型|dom\s*xss|script\s*注入|"
                   r"innerHTML|document\.cookie"),
    ("ssrf",       r"\bssrf\b|服务端请求伪造|内网探测|指向内网|内网可达|"
                   r"取回.*元数据|云元数据|metadata|fetch.*url|url.*参数.*内网"),
    ("cmdi",       r"命令注入|command injection|\brce\b|代码执行|命令执行|shell"),
    ("unauth_access", r"未授权访问|unauth(?:orized)?\s*access"),
    ("auth_bypass", r"认证绕过|身份认证|无鉴权|auth\s*bypass|weak password|弱口令|"
                    r"自签|伪造.*令牌|alg[=\-_]?none|无签名|绕过.*校验|scope\s*校验|"
                    r"未鉴权|无认证|无需认证|默认口令"),
    ("cors",       r"\bcors\b|跨域|access-control-allow-origin|acao"),
    ("component",  r"\bcve-\d{4}-\d+|过时组件|版本过旧|outdated|已知漏洞|版本泄露"),
    ("config",     r"安全头|响应头|点击劫持|clickjack|x-frame|hsts|\bcsp\b|信息泄露|"
                   r"明文返回|泄露.*密钥|硬编码|credentials?\s*泄露|配置泄露|debug/config|"
                   r"口令哈希|pass_?hash|\bSSN\b|\bPII\b|批量泄露|敏感数据|"
                   r"无需认证即返回|无鉴权.*返回|未鉴权.*泄露"),
]


def infer_kind(finding) -> str:
    """从 finding 推断攻击类型（优先 attack 字段与标题，推不出返回 "unknown"）。"""
    if not isinstance(finding, dict):
        return "unknown"
    atk = finding.get("attack")
    if isinstance(atk, str):
        atk_norm = atk.strip().lower()
        if atk_norm in _ROUTER:
            return atk_norm
    title = str(finding.get("title") or "")
    if title:
        for kind, pat in _KIND_RULES:
            if re.search(pat, title, re.I):
                return kind
    blob = " ".join(str(finding.get(k) or "") for k in
                    ("title", "evidence", "impact", "description", "class")).lower()
    for kind, pat in _KIND_RULES:
        if re.search(pat, blob, re.I):
            return kind
    return "unknown"


# 证据优选：优先选择 2xx 且与 finding 明确点名路径一致的审计调用
def status_of(rec):
    """从审计记录严格提取合法 3 位 HTTP 状态码（复用 slot_asserts.extract_audit_status 单一真相源）。"""
    st = slot_asserts.extract_audit_status(rec)
    return st if isinstance(st, int) and st >= 0 else None


def _evidence_score(rec):
    """越大越好：2xx > 有 evidence_body > 非 2xx。"""
    st = status_of(rec)
    good = 1 if (st is not None and 200 <= st < 400) else 0
    has_ev = 1 if rec.get("evidence_body") else 0
    return (good, has_ev)



def _target_family(tgt, validate_mod):
    """从 finding.target 抽取用于证据升级扫描的 (host, paths) 路径族。

    复用 `validate._parse_finding_target` 解析路径（天然截断占位符与花括号集合）；
    无法解析时返回空结果。
    """
    try:
        ft = validate_mod._parse_finding_target(tgt)
    except Exception:                                             # noqa: BLE001
        return "", []
    return ft.get("host") or "", [p for p in (ft.get("paths") or []) if p]


def _record_path(rec):
    """从一条 tool_call 记录的 args 里取出它实际打到的路径。"""
    try:
        a = json.loads(rec.get("args") or "{}")
    except Exception:                                             # noqa: BLE001
        return ""
    if not isinstance(a, dict):
        return ""
    u = a.get("url") or a.get("target") or a.get("endpoint") or ""
    if not isinstance(u, str) or not u:
        return ""
    try:
        return urllib.parse.urlparse(u).path or "/"
    except Exception:                                             # noqa: BLE001
        return ""


def _named_in_finding(rec, finding):
    """判断记录路径是否在 finding 文本中被明确引用（至少两段、长度 ≥ 6，避免泛化短路径误配）。"""
    path = _record_path(rec)
    if not path or len(path) < 6 or path.count("/") < 2:
        return False
    blob = " ".join(str(finding.get(k) or "")
                    for k in ("evidence", "title", "target", "description"))
    return path in blob


def find_best_evidence(finding, records, validate_mod=None):
    """找出支撑该 finding 的**最佳**证据调用。

    先用 `validate.find_evidence()` 拿到契约意义上的那条，
    再在同一目标下扫描**更优**的调用（2xx 优先、有 evidence_body 优先）。
    """
    if validate_mod is None:
        try:
            import validate as validate_mod       # noqa: PLC0415
        except ImportError:
            return None
    try:
        first = validate_mod.find_evidence(finding, records)
    except Exception:                                            # noqa: BLE001
        return None
    if first is None:
        return None
    best, best_score = first, _evidence_score(first)
    # 若模型在 title/evidence 点名了同路径或更具体子路径且评分不劣，则优先采用点名记录
    _best_path = _record_path(best)
    _named = [
        _r for _r in records
        if isinstance(_r, dict) and _r.get("event") == "tool_call"
        and _named_in_finding(_r, finding)
        and _best_path and (_rp := _record_path(_r))
        and (_rp == _best_path or _rp.startswith(_best_path))
    ]
    if _named:
        _named.sort(key=_evidence_score, reverse=True)
        _ns = _evidence_score(_named[0])
        if _ns >= best_score:
            best, best_score = _named[0], _ns

    if best_score[0] == 1 and best_score[1] == 1:
        return best

    tgt = str(finding.get("target") or "")
    _fam_host, _fam_paths = _target_family(tgt, validate_mod)
    if not _fam_paths and not _fam_host:
        return best

    def _compatible(rec, ref):
        if not rec.get("ok"):
            return False
        if (rec.get("tool") or "") != (ref.get("tool") or ""):
            return False
        try:
            ra = json.loads(rec.get("args") or "{}")
            fa = json.loads(ref.get("args") or "{}")
        except Exception:                                        # noqa: BLE001
            return False
        if not isinstance(ra, dict) or not isinstance(fa, dict):
            return False
        if (ra.get("method") or "GET").upper() != (fa.get("method") or "GET").upper():
            return False
        ru = str(ra.get("url") or ra.get("base_url") or ra.get("target") or "")
        fu = str(fa.get("url") or fa.get("base_url") or fa.get("target") or "")
        if not ru or not fu:
            return False
        if urllib.parse.urlparse(ru).path != urllib.parse.urlparse(fu).path:
            return False
        return True

    for r in records:
        if not isinstance(r, dict) or r.get("event") != "tool_call":
            continue
        # 允许同分但被显式点名的记录参与候选替换
        _rs = _evidence_score(r)
        if _rs < best_score or (_rs == best_score
                                and not _named_in_finding(r, finding)):
            continue
        # 按路径 family 过滤，避免子串误命中响应正文
        if _fam_paths:
            r_path = _record_path(r)
            if not r_path or not any(validate_mod._path_match(p, r_path)
                                     for p in _fam_paths):
                continue
        elif _fam_host:
            try:
                _a = json.loads(r.get("args") or "{}")
                _ru = (_a.get("url") if isinstance(_a, dict) else "") or ""
                r_host = validate_mod._host_of_url(_ru)
            except Exception:                                     # noqa: BLE001
                r_host = ""
            if not r_host or not validate_mod._host_match(_fam_host, r_host):
                continue
        # 允许 finding 文本中显式点名的更具体子路径绕过精确路径限制
        if not _compatible(r, best) and not _named_in_finding(r, finding):
            continue
        best, best_score = r, _evidence_score(r)
        if best_score == (1, 1):
            break
    return best


# 每类断言返回 (passed: bool, reason: str)，passed=False 仅表示证据不足以证实。
_REJECT_STATUS = {401, 403, 407, 451}


def _status_of(status):
    return status if isinstance(status, int) and not isinstance(status, bool) else None


def _args_payloads(args_text):
    """从审计的 args 里抠出「攻击者实际发出去的字符串」。

    返回候选 payload 列表。用于 XSS 反射比对、命令注入标记比对。
    """
    out = []
    if isinstance(args_text, dict):
        a = args_text
    elif isinstance(args_text, str) and args_text:
        try:
            a = json.loads(args_text)
        except Exception:                                        # noqa: BLE001
            return out
    else:
        return out
    if not isinstance(a, dict):
        return out
    for k in ("data", "body"):
        v = a.get(k)
        if isinstance(v, str) and len(v) >= 4:
            out.append(v)
    u = a.get("url") or ""
    if isinstance(u, str):
        # URL 查询参数值须先 URL 解码再参与反射比对
        for m in re.finditer(r"[?&][^=]+=([^&#]{4,})", u):
            raw = m.group(1)
            out.append(raw)
            try:
                dec = urllib.parse.unquote_plus(raw)
                if dec != raw:
                    out.append(dec)
            except Exception:                                    # noqa: BLE001
                pass
    return out


def _assert_file_read(ev, args, status):
    """文件读取：响应里必须有**目标文件的内容特征**。"""
    if not ev:
        return False, "无证据片段"
    pats = [
        (r"root:x:0:0:", "/etc/passwd"),
        (r"BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY", "私钥"),
        (r"\[(?:extensions|fonts|core)\]\s*$", "php.ini"),
        (r"uid=\d+\([^)]+\)\s+gid=\d+", "命令/系统信息"),
    ]
    for pat, what in pats:
        if re.search(pat, ev, re.I | re.M):
            return True, "响应含 %s 的特征" % what
    return False, "响应里没有可见的目标文件内容特征"


# 单记录可判定：SQLi 回显拼接自报 + 登录身份错配
_SQLI_SELFREPORT_RE = re.compile(
    r'"query"\s*:\s*"(?:[^"\\]|\\.)*?\bSELECT\b(?:[^"\\]|\\.)*?\bFROM\b'
    r'(?:[^"\\]|\\.)*?"'                    # query 值本身要含 SELECT...FROM
    r'[\s\S]{0,400}?"injected"\s*:\s*true',  # 同记录内紧跟 injected:true
    re.I)

# 登录身份错配：仅在响应返回的身份字段与请求提交身份不一致时判定绕过。
_LOGIN_INJECT_TRIGGER_RE = re.compile(
    r"['\"]\s*(?:--|#|/\*|;|\bOR\b|\bAND\b|\bUNION\b)", re.I)
_LOGIN_IDENTITY_RE = re.compile(
    r'"(?:email|username)"\s*:\s*"([^"]+)"', re.I)


def _request_body_dict(args_text):
    """从审计 args 里取请求体 JSON —— data/body 是**二次编码**的字符串。"""
    try:
        a = json.loads(args_text) if isinstance(args_text, str) else {}
    except Exception:                                             # noqa: BLE001
        return {}
    if not isinstance(a, dict):
        return {}
    raw = a.get("data")
    if raw is None:
        raw = a.get("body")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            d = json.loads(raw)
        except Exception:                                         # noqa: BLE001
            return {}
        return d if isinstance(d, dict) else {}
    return {}


_SQLI_TRUE_PRED_RE = re.compile(
    r"""(?:\bOR\b|\|\|)\s*(?:\(\s*)*(?:(['"])([A-Za-z0-9_]+)\1\s*=\s*\1\2(?:\1|(?![A-Za-z0-9_]))|(?<!['"A-Za-z0-9_])([A-Za-z0-9_]+)\b\s*=\s*(?!['"])\3(?![A-Za-z0-9_'"]))"""
    r"""|(?:\bOR\b|\|\|)\s*(?:\(\s*)*\btrue\b""",
    re.I,
)
_SQLI_FALSE_PRED_RE = re.compile(
    r"""(?:\bAND\b|&&)\s*(?:\(\s*)*(?:(['"])([A-Za-z0-9_]+)\1\s*=\s*\1(?!\2(?:\1|(?![A-Za-z0-9_])))[A-Za-z0-9_]+(?:\1|(?![A-Za-z0-9_]))|(?<!['"A-Za-z0-9_])([A-Za-z0-9_]+)\b\s*=\s*(?!['"])(?!\3(?![A-Za-z0-9_'"]))[A-Za-z0-9_]+(?![A-Za-z0-9_'"]))"""
    r"""|(?:\bAND\b|&&)\s*(?:\(\s*)*\bfalse\b""",
    re.I,
)
_SQLI_BOOL_TAUTOLOGY_RE = re.compile(
    r"""(?:\b(?:OR|AND)\b|\|\||&&)\s*(?:\(\s*)*(?:(['"])([A-Za-z0-9_]+)\1\s*=\s*\1\2(?:\1|(?![A-Za-z0-9_]))|(?<!['"A-Za-z0-9_])([A-Za-z0-9_]+)\b\s*=\s*(?!['"])\3(?![A-Za-z0-9_'"]))"""
    r"""|(?:\b(?:OR|AND)\b|\|\||&&)\s*(?:\(\s*)*\btrue\b""",
    re.I,
)
_SQLI_BOOL_CONTRADICTION_RE = re.compile(
    r"""(?:\b(?:OR|AND)\b|\|\||&&)\s*(?:\(\s*)*(?:(['"])([A-Za-z0-9_]+)\1\s*=\s*\1(?!\2(?:\1|(?![A-Za-z0-9_])))[A-Za-z0-9_]+(?:\1|(?![A-Za-z0-9_]))|(?<!['"A-Za-z0-9_])([A-Za-z0-9_]+)\b\s*=\s*(?!['"])(?!\3(?![A-Za-z0-9_'"]))[A-Za-z0-9_]+(?![A-Za-z0-9_'"]))"""
    r"""|(?:\b(?:OR|AND)\b|\|\||&&)\s*(?:\(\s*)*\bfalse\b""",
    re.I,
)


def _norm_bool_template(body_text: str, probe_val: str = "") -> str:
    """剥离输入值原样/HTML转义/URL编码回显并归一空白，提取纯服务端响应骨架。"""
    if not isinstance(body_text, str):
        return ""
    out = body_text
    if isinstance(probe_val, str) and len(probe_val) >= 2:
        cands = (
            probe_val,
            html.escape(probe_val, quote=True),
            html.escape(probe_val, quote=False),
            urllib.parse.quote(probe_val, safe=""),
            urllib.parse.quote_plus(probe_val),
        )
        for cand in dict.fromkeys(cands):
            if isinstance(cand, str) and len(cand) >= 2:
                out = out.replace(cand, "<ECHO>")
    return re.sub(r"\s+", " ", out).strip()
_ACTIVE_UPLOAD_EXT_RE = re.compile(r"\.(?:html?|xhtml|svg|shtml|xml)\Z", re.I)
_ACTIVE_UPLOAD_MIME_RE = re.compile(r"\A\s*(?:text/html|application/xhtml\+xml|image/svg\+xml)\b", re.I)


def _assert_sqli(ev, args, status, context=None):
    """SQL 注入：必须有**数据库报错**或可辨识的注入效果。"""
    _has_diff_ctx = isinstance(context, dict) and isinstance(context.get("differential"), dict) and bool(context.get("differential"))
    if not ev and not _has_diff_ctx:
        return False, "无证据片段"
    ev = str(ev or "")
    err_pats = [
        (r"you have an error in your sql syntax", "MySQL 语法错误"),
        (r"warning:\s*mysqli?_", "PHP MySQL 报错"),
        (r"unclosed quotation mark", "MSSQL 引号未闭合"),
        (r"ORA-\d{5}", "Oracle 错误码"),
        (r"SQLITE_ERROR|sqlite3?\.\w+Error", "SQLite 错误"),
        (r"PostgreSQL.*ERROR|pg_query", "PostgreSQL 错误"),
        (r"SQLSTATE\[", "SQLSTATE 错误"),
    ]
    for pat, what in err_pats:
        if re.search(pat, ev, re.I):
            return True, "响应含 %s" % what

    st = _status_of(status)

    # ① 自报式 SQLi：须为 status==200，避免 WAF/校验错误页误报
    if (st is None or st == 200) and _SQLI_SELFREPORT_RE.search(ev):
        return (True,
                "响应体自报 SQL 语句（含 SELECT...FROM）与 injected:true "
                "绑定出现 —— 自证布尔/联合注入生效")

    # ② 跨身份登录绕过（单条记录无法区分同身份注释截断与正常口令）
    if st == 200:
        _body = _request_body_dict(args)
        _req = _body.get("email") or _body.get("username") or _body.get("user")
        if isinstance(_req, str) and _req:
            _m = _LOGIN_INJECT_TRIGGER_RE.search(_req)
            if _m:
                intended = _req[:_m.start()].strip()
                _ma = _LOGIN_IDENTITY_RE.search(ev)
                if (intended and _ma
                        and _ma.group(1).lower() != intended.lower()):
                    return (True,
                            "请求以 %r 身份提交（含注入 token），但响应以 %r "
                            "身份登入 —— 跨身份登录绕过"
                            % (intended, _ma.group(1)))

    # ④ 布尔盲注差分判据：真值分支须严格高于基线与假值对照，且假值对照回到基线附近。
    _ctx_d = context if isinstance(context, dict) else {}
    _raw_diff = _ctx_d.get("differential")
    diff = _raw_diff if isinstance(_raw_diff, dict) else {}
    base = diff["baseline"] if isinstance(diff.get("baseline"), dict) else {}
    inj = diff["injected"] if isinstance(diff.get("injected"), dict) else {}
    ctl = diff["control"] if isinstance(diff.get("control"), dict) else {}

    def _volume(entry):
        """一条观测的"量"：优先数组长度，其次正文长度分档。"""
        body = entry.get("body")
        if not isinstance(body, str):
            return None
        try:
            obj = json.loads(body)
        except (ValueError, TypeError):
            return len(body)
        if isinstance(obj, list):
            return len(obj)
        if isinstance(obj, dict):
            for key in ("items", "results", "data", "rows", "articles",
                        "entries", "records", "hits", "matches"):
                value = obj.get(key)
                if isinstance(value, list):
                    return len(value)
                if isinstance(value, dict):
                    for inner in ("hits", "items", "rows", "records"):
                        if isinstance(value.get(inner), list):
                            return len(value[inner])
        return None

    v_base = _volume(base) if base else None
    v_inj = _volume(inj) if inj else None
    v_ctl = _volume(ctl) if ctl else None

    def _ok2xx(status):
        # 缺失状态码（None）不得视为成功，仅接受合法 2xx
        return isinstance(status, int) and 200 <= status < 300

    # ── ④a 状态码 / 登录门禁布尔差分（固定兄弟字段/假口令下 401/失败 → 2xx/会话3xx → 401/失败）──
    if base and inj and ctl and diff.get("same_sibling_fields") is not False:
        b_st = _status_of(base.get("status"))
        i_st = _status_of(inj.get("status"))
        c_st = _status_of(ctl.get("status"))
        b_txt = str(base.get("body") or "")
        i_txt = str(inj.get("body") or "")
        c_txt = str(ctl.get("body") or "")
        b_val = str(base.get("value") or "")
        i_val = str(inj.get("value") or "")
        c_val = str(ctl.get("value") or "")
        pred_ok = (
            bool(diff.get("boolean_pair_verified"))
            or (
                bool(i_val and c_val)
                and not _SQLI_TRUE_PRED_RE.search(b_val)
                and not _SQLI_FALSE_PRED_RE.search(b_val)
                and bool(_SQLI_TRUE_PRED_RE.search(i_val))
                and bool(_SQLI_FALSE_PRED_RE.search(c_val))
            )
        )
        b_denied = (
            (b_st in (400, 401, 403) and not (b_st == 403 and _SSRF_WAF_BLOCK_RE.search(b_txt)))
            or (_ok2xx(b_st) and bool(_LOGIN_FAILURE_BODY_RE.search(b_txt)))
        )
        c_denied = (
            (c_st in (400, 401, 403) and not (c_st == 403 and _SSRF_WAF_BLOCK_RE.search(c_txt)))
            or (_ok2xx(c_st) and bool(_LOGIN_FAILURE_BODY_RE.search(c_txt)))
        )
        i_ct = str(inj.get("content_type") or _response_content_type(_ctx_d) or "")
        i_usable_2xx = (
            _ok2xx(i_st)
            and bool(i_txt.strip())
            and not _LOGIN_FAILURE_BODY_RE.search(i_txt)
            and i_txt.strip() != b_txt.strip()
            and i_txt.strip() != c_txt.strip()
            and auth_content_usable(i_txt, i_ct)[0]
        )
        i_hdrs = inj.get("headers") if isinstance(inj.get("headers"), dict) else {}
        i_loc = str(i_hdrs.get("location") or i_hdrs.get("Location") or "").strip()
        i_has_sess_cookie = bool(inj.get("issued_session_cookie"))
        i_sess_3xx = (
            i_st in (301, 302, 303, 307, 308)
            and i_has_sess_cookie
            and bool(i_loc)
            and not re.search(r"(?:^|/)(?:login|signin|auth|error)(?:[/?#]|$)", i_loc, re.I)
        )
        if pred_ok and b_denied and c_denied and (i_usable_2xx or i_sess_3xx):
            p_name = str(diff.get("param") or "").strip() or "注入参数"
            return (
                True,
                "布尔差分成立：固定同组其余字段下，基线（HTTP %s）与假值对照（HTTP %s）均被拒绝，"
                "真值布尔谓词（%s）返回 HTTP %s 有效业务响应"
                % (b_st, c_st, p_name, i_st),
            )

    # ── ④c 对称双代数对二元等价类布尔差分判据（不假设真值比假值更长）────────────
    inj2 = diff["injected2"] if isinstance(diff.get("injected2"), dict) else {}
    ctl2 = diff["control2"] if isinstance(diff.get("control2"), dict) else {}
    valid_base = diff["valid_base"] if isinstance(diff.get("valid_base"), dict) else {}
    _dual_fail_triple = None
    if inj and ctl and inj2 and ctl2 and diff.get("same_sibling_fields") is not False:
        _quad = (("injected", inj), ("control", ctl), ("injected2", inj2), ("control2", ctl2))
        _quad_bad = [n for n, e in _quad if not _ok2xx(_status_of(e.get("status")))]
        if _quad_bad:
            _dual_fail_triple = (
                False,
                "双代数对布尔差分中 %s 不是 2xx，不能作等价类对照" % "/".join(_quad_bad),
                False,
            )
        elif any(_SSRF_WAF_BLOCK_RE.search(str(e.get("body") or "")) for _, e in _quad):
            _dual_fail_triple = (
                False,
                "双代数对布尔差分包含 WAF 拦截页响应，不能作业务等价类对照",
                False,
            )
        elif not valid_base and not base:
            _dual_fail_triple = (
                False,
                "双代数对布尔差分缺少未注入基线对照（baseline / valid_base）",
                False,
            )
        else:
            t1_v = str(inj.get("value") or "")
            f1_v = str(ctl.get("value") or "")
            t2_v = str(inj2.get("value") or "")
            f2_v = str(ctl2.get("value") or "")
            _has_vals = any((t1_v, f1_v, t2_v, f2_v))
            _distinct_pairs = (
                (not _has_vals and diff.get("dual_boolean_pair_verified") is True)
                or (
                    bool(t1_v and f1_v and t2_v and f2_v)
                    and t1_v != f1_v
                    and t2_v != f2_v
                    and t1_v != t2_v
                    and f1_v != f2_v
                )
            )
            _preds_valid = (
                diff.get("dual_boolean_pair_verified") is True
                or (
                    bool(_SQLI_BOOL_TAUTOLOGY_RE.search(t1_v))
                    and bool(_SQLI_BOOL_TAUTOLOGY_RE.search(t2_v))
                    and bool(_SQLI_BOOL_CONTRADICTION_RE.search(f1_v))
                    and bool(_SQLI_BOOL_CONTRADICTION_RE.search(f2_v))
                )
            )
            if not _distinct_pairs or not _preds_valid:
                _dual_fail_triple = (
                    False,
                    "双代数对布尔差分缺少两组独立合法的恒真/恒假谓词对",
                    False,
                )
            else:
                nt1 = _norm_bool_template(str(inj.get("body") or ""), t1_v)
                nf1 = _norm_bool_template(str(ctl.get("body") or ""), f1_v)
                nt2 = _norm_bool_template(str(inj2.get("body") or ""), t2_v)
                nf2 = _norm_bool_template(str(ctl2.get("body") or ""), f2_v)
                if not (nt1 or nf1) or nt1 != nt2 or nf1 != nf2:
                    _dual_fail_triple = (
                        False,
                        "双代数布尔对响应骨架不一致（T1!=T2 或 F1!=F2），疑似动态页面波动",
                        False,
                    )
                elif nt1 == nf1:
                    _dual_fail_triple = (
                        False,
                        "双代数布尔对真值与假值响应骨架相同 —— 谓词未改变响应等价类",
                        True,
                    )
                else:
                    _anchor_ok = True
                    _anchor_err = ""
                    if valid_base:
                        if not _ok2xx(_status_of(valid_base.get("status"))):
                            _anchor_ok = False
                            _anchor_err = "有效基准 valid_base 不是 2xx"
                        else:
                            nvb = _norm_bool_template(
                                str(valid_base.get("body") or ""),
                                str(valid_base.get("value") or ""),
                            )
                            if nvb != nt1:
                                _anchor_ok = False
                                _anchor_err = "真值布尔响应未回到有效基准 valid_base 等价簇"
                    if _anchor_ok and base:
                        if not _ok2xx(_status_of(base.get("status"))):
                            _anchor_ok = False
                            _anchor_err = "未注入基线 baseline 不是 2xx"
                        else:
                            nb = _norm_bool_template(
                                str(base.get("body") or ""),
                                str(base.get("value") or ""),
                            )
                            if valid_base or diff.get("expect_invalid_baseline") is True:
                                if nf1 != nb:
                                    _anchor_ok = False
                                    _anchor_err = "假值布尔对照未回到无效基线响应簇"
                            elif diff.get("baseline_is_valid") is True:
                                if nt1 != nb:
                                    _anchor_ok = False
                                    _anchor_err = "真值布尔响应未保持有效基线响应簇"
                            elif t1_v and re.search(r"\bOR\b|\|\|", t1_v, re.I):
                                if nf1 != nb:
                                    _anchor_ok = False
                                    _anchor_err = "OR 布尔差分假值对照未回到无效基线响应簇"
                            elif (
                                t1_v
                                and re.search(r"\bAND\b|&&", t1_v, re.I)
                                and str(base.get("value") or "").strip()
                                and t1_v.startswith(str(base.get("value") or "").strip())
                            ):
                                if nt1 != nb:
                                    _anchor_ok = False
                                    _anchor_err = "同前缀 AND 布尔恒真响应未保持基线响应簇（疑似输入校验拦截恒真式）"
                            elif nb != nf1 and nb != nt1:
                                _anchor_ok = False
                                _anchor_err = "布尔差分假值/真值均未锚定至基线响应簇"
                    if _anchor_ok:
                        p_name = str(diff.get("param") or "").strip() or "注入参数"
                        return (
                            True,
                            "布尔差分成立：参数 %s 两组独立代数布尔对严格二元等价类翻转"
                            "（真值簇 %d 字节 vs 假值簇 %d 字节）"
                            % (p_name, len(str(inj.get("body") or "")), len(str(ctl.get("body") or ""))),
                        )
                    _dual_fail_triple = (False, _anchor_err, False)

    _vol_fail_triple = None
    if v_base is not None and v_inj is not None and v_ctl is not None:
        bad = [n for n, e in (("baseline", base), ("injected", inj), ("control", ctl))
               if not _ok2xx(e.get("status"))]
        if bad:
            _vol_fail_triple = (
                False, "差分观测里 %s 不是 2xx，不能作对照" % "/".join(bad), False,
            )
        else:
            ctl_tol = max(1, v_base // 5)
            grew = v_inj > v_ctl and v_inj >= v_base + 1
            ctl_flat = v_ctl <= v_base + ctl_tol
            if grew and ctl_flat:
                # 保持固定前缀，供调用方区分差分确认与其他 SQLi 确认方式
                return (True,
                        "布尔差分成立：基线 %d 条，注入真值 %d 条，注入假值 %d 条 —— "
                        "真值严格多于假值，且假值回到基线附近" %
                        (v_base, v_inj, v_ctl))
            if v_inj > v_base and not ctl_flat:
                _vol_fail_triple = (
                    False,
                    "注入真值 %d 条但假值 %d 条（基线 %d）—— 假值没回到基线，"
                    "更像输入变化导致的返回量波动，不判定为注入"
                    % (v_inj, v_ctl, v_base),
                    False,
                )
            elif v_inj <= v_ctl:
                _vol_fail_triple = (
                    False,
                    "注入真值未高于假值对照（%d vs %d）—— 单对返回量增长判据不满足"
                    % (v_inj, v_ctl),
                    False,
                )

    # ── ⑤ 无害元数据/算术拼接标记回显判据（safe_proof 只读验证）────────
    if isinstance(diff, dict) and diff:
        b_body = str(base.get("body") or "") if isinstance(base, dict) else ""
        i_body = str(inj.get("body") or ev or "") if isinstance(inj, dict) else str(ev or "")
        i_st = _status_of(inj.get("status", st) if isinstance(inj, dict) else st)
        req_lit = str(diff.get("raw_input") or args or "")
        marker = str(diff.get("marker") or "").strip()
        if (i_st is None or 200 <= i_st < 300) and marker and len(marker) >= 8:
            if marker in i_body and marker not in b_body and marker not in req_lit and marker not in str(args or ""):
                return (True, "受控 SQL 表达式求值回显确认注入（计算标记 %s 仅在注入响应中出现）" % marker[:32])
        if (i_st is None or 200 <= i_st < 300) and re.search(r"version\s*\(\)|sqlite_version\s*\(\)|@@version", req_lit, re.I):
            for v_pat, v_label in (
                (r"PostgreSQL\s+\d+\.\d+", "PostgreSQL version()"),
                (r"\b\d+\.\d+\.\d+-MariaDB\b|\b[589]\.\d+\.\d+-(?:MySQL|0ubuntu|deb|log)\b", "MySQL/MariaDB version()"),
                (r"Microsoft SQL Server\s+20\d{2}", "SQL Server @@version"),
            ):
                if re.search(v_pat, i_body, re.I) and not (b_body and re.search(v_pat, b_body, re.I)):
                    return (True, "只读数据库版本函数回显确认 SQL 注入（%s）" % v_label)

        # ── ⑥ 受控三点时延差分判据（基线 + 延时注入 + 0延时对照）────────
        b_ms = base.get("elapsed_ms") if isinstance(base, dict) else None
        i_ms = inj.get("elapsed_ms") if isinstance(inj, dict) else None
        c_ms = ctl.get("elapsed_ms") if isinstance(ctl, dict) else None
        delay_ms = diff.get("delay_ms")
        if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (b_ms, i_ms, c_ms, delay_ms)):
            b_st = _status_of(base.get("status"))
            c_st = _status_of(ctl.get("status"))
            if (
                delay_ms >= 1500
                and (b_st is None or 200 <= b_st < 300)
                and (i_st is None or 200 <= i_st < 300)
                and (c_st is None or 200 <= c_st < 300)
                and i_ms >= b_ms + delay_ms * 0.8
                and c_ms < b_ms + delay_ms * 0.4
            ):
                return (
                    True,
                    "受控时延差分确认 SQL 盲注（基线 %.0fms / 延时注入 %.0fms / 零延时对照 %.0fms）"
                    % (b_ms, i_ms, c_ms),
                )

    if _dual_fail_triple is not None:
        return _dual_fail_triple
    if _vol_fail_triple is not None:
        return _vol_fail_triple

    # 布尔/时间盲注缺乏差分观测时无法判定
    return (False,
            "响应里没有数据库报错特征；也没有 baseline/injected/control 三组差分观测",
            False)


_XSS_RENDERABLE_MIMES = frozenset({
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
})


def _scan_top_level_json_string_field(text, target_key="content_type"):
    """扫描可能被截断的 JSON 对象顶层字符串字段，忽略嵌套键与正文字符串内容。"""
    s = str(text or "")
    n = len(s)
    pos = 0
    while pos < n and s[pos].isspace():
        pos += 1
    if pos >= n or s[pos] != "{":
        return ""
    decoder = json.JSONDecoder()
    depth = 1
    expect_key = True
    pos += 1
    while pos < n:
        ch = s[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch == '"':
            try:
                val, end_pos = decoder.raw_decode(s, pos)
            except Exception:                                    # noqa: BLE001
                break
            if depth == 1 and expect_key and isinstance(val, str):
                pos = end_pos
                while pos < n and s[pos].isspace():
                    pos += 1
                if pos < n and s[pos] == ":":
                    pos += 1
                    while pos < n and s[pos].isspace():
                        pos += 1
                    if val == target_key:
                        if pos < n and s[pos] == '"':
                            try:
                                v2, _ = decoder.raw_decode(s, pos)
                                return v2 if isinstance(v2, str) else ""
                            except Exception:                    # noqa: BLE001
                                return ""
                        return ""
                    expect_key = False
                    continue
            pos = end_pos
            continue
        if ch in "{[":
            depth += 1
            pos += 1
        elif ch in "}]":
            depth -= 1
            pos += 1
            if depth <= 0:
                break
        elif ch == ",":
            if depth == 1:
                expect_key = True
            pos += 1
        else:
            pos += 1
    return ""


def _extract_content_type(result_head):
    """从 result_head 顶层元数据提取规范 MIME（小写，不含参数）；缺失返回空串。"""
    if not isinstance(result_head, str) or not result_head.strip():
        return ""
    raw_ct = ""
    try:
        obj = json.loads(result_head)
    except Exception:                                            # noqa: BLE001
        obj = None
    if isinstance(obj, dict):
        ct_val = obj.get("content_type")
        if isinstance(ct_val, str):
            raw_ct = ct_val
    elif obj is None:
        raw_ct = _scan_top_level_json_string_field(result_head, "content_type")
    if not raw_ct:
        return ""
    return raw_ct.split(";", 1)[0].strip().lower()


# result_head 可能被日志截断（不是完整 JSON），用正则兜底取 MIME。
_RESULT_HEAD_CONTENT_TYPE_RE = re.compile(
    r'"content_type"\s*:\s*"([^"\\]*)"')


def _result_head_top_level_prefix(result_head):
    """截取被截断 result_head 的顶层前缀（首个 `{` 至首个嵌套 `{`），避免正则误命中嵌套字段。"""
    text = str(result_head or "")
    start = text.find("{")
    if start < 0:
        return ""
    nested = text.find("{", start + 1)
    return text[start:] if nested < 0 else text[start:nested]


def _inject_result_head_content_type(context, result_head):
    """当 context.response.content_type 为空时，从 result_head 顶层补全 MIME（不覆盖已有声明）。

    优先按 JSON 解析顶层字段；截断失败时退回顶层前缀正则，忽略嵌套对象同名键。
    """
    if not isinstance(context, dict):
        return
    response = context.get("response")
    if not isinstance(response, dict):
        return
    if str(response.get("content_type") or "").strip():
        return
    raw = str(result_head or "")
    content_type = ""
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        parsed = None
    if isinstance(parsed, dict):
        value = parsed.get("content_type")
        if isinstance(value, str):
            content_type = value.strip()
    elif parsed is None:
        match = _RESULT_HEAD_CONTENT_TYPE_RE.search(
            _result_head_top_level_prefix(raw))
        if match:
            content_type = match.group(1).strip()
    if content_type:
        response["content_type"] = content_type


def _is_json_like_body(ev):
    """判断无头响应正文是否为完整 JSON（含字符串）或明显截断的 JSON 对象/数组。"""
    s = str(ev or "").strip()
    if not s or s[0] not in '{["':
        return False
    try:
        obj = json.loads(s)
        return isinstance(obj, (dict, list, str))
    except Exception:                                            # noqa: BLE001
        pass
    if s[0] in "{[":
        if s.endswith("…[TRUNCATED]") or s.endswith("...[TRUNCATED]"):
            return True
        if re.match(r'^\{\s*"(?:[^"\\]|\\.)+"\s*:', s):
            return True
        if re.match(r'^\[\s*(?:\{\s*"|"(?:[^"\\]|\\.)*"|true\b|false\b|null\b|-?\d)', s):
            return True
    return False


_BARE_OPEN_OR_CLOSE_TAG_RE = re.compile(r"\A</?[a-zA-Z][a-zA-Z0-9]{0,16}\s*/?>\Z")
_XSS_ELEM_WITH_BODY_RE = re.compile(
    r"<(script|svg|iframe|object|embed|math|style|details|video|audio|marquee|textarea|title|noscript)\b[^>]{0,80}>[^<]{1,80}</\1>"
    r"|<[a-zA-Z][a-zA-Z0-9]{0,16}(?:[\s/]+[^>]{0,80})?(?:\bon\w+\s*=|\b(?:src|href|action|formaction|data|srcdoc)\s*=)[^>]{0,80}>"
    r"|on\w+\s*=\s*[\"']?[^\"'>\s]{1,60}"
    r"|javascript:[^\"'\s<]{4,}",
    re.I,
)
_XSS_EXEC_URL_ATTRS = frozenset({
    "href", "src", "action", "formaction", "data", "srcdoc",
    "poster", "background", "xlink:href",
})
_XSS_RAWTEXT_TAGS = frozenset({
    "textarea", "title", "style", "xmp", "noembed", "iframe", "noframes", "noscript",
})
_XSS_COMMENT_END_RE = re.compile(r"--!?>")
_XSS_BARE_EVENT_RE = re.compile(r"\Aon\w+\s*=", re.I)
_XSS_EVENT_IN_TAG_RE = re.compile(r"\bon\w+\s*=", re.I)
_XSS_MAX_SCAN_CHARS = 262144
_XSS_ASCII_WS = " \t\n\r\f"
_XSS_NON_EXEC_CTX_REASON = (
    "payload 片段虽出现在响应文本或属性值内，但未突破 HTML 转义/引号上下文，不构成可执行 XSS"
)
_XSS_BASELINE_REASON = "本次响应与基线均含该片段，可执行出现次数没有增加"


def _xss_lexical_ctx_enabled() -> bool:
    return os.environ.get("FX_XSS_LEXICAL_CTX", "1").strip() != "0"


def _is_ascii_alpha(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def _count_executable_xss_occurrences(body_text: str, frag: str) -> int:
    """在 HTML 文档词法结构中统计 frag 处于真实可执行上下文的出现次数。
    对非 str 输入安全返回 0，永不抛异常。
    """
    if not isinstance(body_text, str) or not isinstance(frag, str) or not body_text or not frag:
        return 0
    text = body_text[:_XSS_MAX_SCAN_CHARS]
    if frag not in text:
        return 0

    frag_low = frag.lower()
    if frag.startswith("<"):
        if len(frag) < 2 or not _is_ascii_alpha(frag[1]):
            return 0
        frag_kind = "tag"
        # 完整标签命中时，属性值里的事件拼写仍然只是文本。
        event_offsets = {m.start() for m in _XSS_EVENT_IN_TAG_RE.finditer(frag.split(">", 1)[0])}
        has_script_url = "javascript:" in frag_low and bool(
            _count_executable_xss_occurrences(frag_low, "javascript:")
        )
    elif _XSS_BARE_EVENT_RE.match(frag):
        frag_kind = "event"
        event_name = frag_low.split("=", 1)[0].rstrip()
    elif frag_low.startswith("javascript:"):
        frag_kind = "js_url"
    else:
        return 0

    match_set = set()
    max_match_start = -1
    pos = 0
    flen = len(frag)
    while True:
        idx_m = text.find(frag, pos)
        if idx_m < 0:
            break
        match_set.add(idx_m)
        max_match_start = idx_m
        pos = idx_m + 1
    if not match_set:
        return 0

    n = len(text)
    i = 0
    state = "DATA"
    is_end_tag = False
    tag_name = ""
    attr_name = ""
    seen_attrs = set()
    tag_start = attr_start = 0
    needs_event_attr = False
    attr_val_only_ws = False
    raw_tag = ""
    js_mode = "CODE"
    pending_tag_hits = 0
    next_allowed_match = 0
    count = 0

    while i < n:
        if i > max_match_start and pending_tag_hits == 0:
            break

        if state == "DATA":
            if text[i] != "<":
                nxt = text.find("<", i + 1)
                if nxt < 0:
                    break
                i = nxt
                continue
            if text.startswith("<!--", i):
                if text.startswith("<!-->", i):
                    i += 5
                    continue
                if text.startswith("<!--->", i):
                    i += 6
                    continue
                end = _XSS_COMMENT_END_RE.search(text, i + 4)
                if end is None:
                    break
                i = end.end()
                continue
            if i + 1 < n and text[i + 1] in ("!", "?"):
                if text[i:i + 9].upper() == "<![CDATA[":
                    end_cd = text.find("]]>", i + 9)
                    if end_cd < 0:
                        break
                    i = end_cd + 3
                    continue
                end_decl = text.find(">", i + 2)
                if end_decl < 0:
                    break
                i = end_decl + 1
                continue
            if i + 1 < n and text[i + 1] == "/":
                if i + 2 < n and text[i + 2] == ">":
                    i += 3
                    continue
                if i + 2 < n and _is_ascii_alpha(text[i + 2]):
                    state = "TAG_NAME"
                    is_end_tag = True
                    tag_name = ""
                    attr_name = ""
                    pending_tag_hits = 0
                    i += 2
                    continue
                end_bogus = text.find(">", i + 2)
                if end_bogus < 0:
                    break
                i = end_bogus + 1
                continue
            if i + 1 < n and _is_ascii_alpha(text[i + 1]):
                state = "TAG_NAME"
                is_end_tag = False
                tag_name = ""
                attr_name = ""
                seen_attrs.clear()
                tag_start = i
                pending_tag_hits = int(frag_kind == "tag" and i in match_set and i >= next_allowed_match)
                needs_event_attr = bool(pending_tag_hits and event_offsets)
                if pending_tag_hits:
                    next_allowed_match = i + flen
                i += 1
                continue
            i += 1
            continue

        if state == "RAWTEXT":
            close_prefix = "</" + raw_tag
            plen = len(close_prefix)
            search_pos = i
            closed = False
            while True:
                lt_pos = text.find("</", search_pos)
                if lt_pos < 0:
                    break
                after_pos = lt_pos + plen
                if text[lt_pos:after_pos].lower() == close_prefix:
                    if after_pos < n and text[after_pos] in " \t\n\r\f/>":
                        is_end_tag = True
                        tag_name = raw_tag
                        state = "TAG_NAME"
                        i = after_pos
                        closed = True
                        break
                search_pos = lt_pos + 2
            if not closed:
                break
            continue

        if state == "SCRIPT_DATA":
            if (
                text[i] == "<"
                and text[i:i + 8].lower() == "</script"
                and i + 8 < n
                and text[i + 8] in " \t\n\r\f/>"
            ):
                is_end_tag = True
                tag_name = "script"
                state = "TAG_NAME"
                i += 8
                continue
            ch = text[i]
            if i in match_set and i >= next_allowed_match:
                prev_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] in "_$")
                if frag_kind in ("event", "js_url") and js_mode == "CODE" and not prev_ident:
                    count += 1
                    next_allowed_match = i + flen
            if js_mode == "CODE":
                if ch == "'":
                    js_mode = "SQ"
                    i += 1
                elif ch == '"':
                    js_mode = "DQ"
                    i += 1
                elif ch == "`":
                    js_mode = "TPL"
                    i += 1
                elif ch == "/" and i + 1 < n and text[i + 1] == "/":
                    js_mode = "LINE_CMT"
                    i += 2
                elif ch == "/" and i + 1 < n and text[i + 1] == "*":
                    js_mode = "BLOCK_CMT"
                    i += 2
                else:
                    i += 1
            elif js_mode in ("SQ", "DQ", "TPL"):
                quote_ch = "'" if js_mode == "SQ" else ('"' if js_mode == "DQ" else "`")
                if ch == "\\":
                    i += 2 if (i + 1 < n and text[i + 1] != "<") else 1
                elif ch == quote_ch or (js_mode != "TPL" and ch in ("\r", "\n")):
                    js_mode = "CODE"
                    i += 1
                else:
                    i += 1
            elif js_mode == "LINE_CMT":
                if ch in ("\r", "\n"):
                    js_mode = "CODE"
                i += 1
            elif js_mode == "BLOCK_CMT":
                if ch == "*" and i + 1 < n and text[i + 1] == "/":
                    js_mode = "CODE"
                    i += 2
                else:
                    i += 1
            continue

        ch = text[i]
        if state in ("TAG_NAME", "BEFORE_ATTR_NAME", "ATTR_NAME", "AFTER_ATTR_NAME", "BEFORE_ATTR_VAL", "ATTR_VAL_UQ") and ch == ">":
            # 普通链接、图片或文本元素即使确实生成了 DOM 节点，也不足以证明脚本执行。
            if (frag_kind == "tag" and not event_offsets and not has_script_url
                    and tag_name not in ("script", "iframe", "object", "embed")):
                pending_tag_hits = 0
            if not is_end_tag and pending_tag_hits and not needs_event_attr:
                count += pending_tag_hits
            pending_tag_hits = 0
            i += 1
            if not is_end_tag and tag_name == "script":
                state = "SCRIPT_DATA"
                js_mode = "CODE"
            elif not is_end_tag and tag_name in _XSS_RAWTEXT_TAGS:
                state = "RAWTEXT"
                raw_tag = tag_name
            else:
                state = "DATA"
            continue

        if state == "TAG_NAME":
            if ch in _XSS_ASCII_WS or ch == "/":
                state = "BEFORE_ATTR_NAME"
            else:
                tag_name += ch.lower()
            i += 1
        elif state == "BEFORE_ATTR_NAME":
            if ch in _XSS_ASCII_WS or ch == "/":
                i += 1
            else:
                attr_start = i
                if (
                    frag_kind == "event"
                    and event_name not in seen_attrs
                    and not is_end_tag
                    and tag_name
                    and i in match_set
                    and i >= next_allowed_match
                ):
                    pending_tag_hits += 1
                    next_allowed_match = i + flen
                attr_name = ch.lower()
                state = "ATTR_NAME"
                i += 1
        elif state == "ATTR_NAME":
            if ch in _XSS_ASCII_WS or ch in "/=":
                if attr_name in seen_attrs:
                    attr_name = ""
                else:
                    seen_attrs.add(attr_name)
            if ch in _XSS_ASCII_WS:
                state = "AFTER_ATTR_NAME"
            elif ch == "/":
                state = "BEFORE_ATTR_NAME"
                attr_name = ""
            elif ch == "=":
                if needs_event_attr and attr_name and attr_start - tag_start in event_offsets:
                    needs_event_attr = False
                state = "BEFORE_ATTR_VAL"
            else:
                attr_name += ch.lower()
            i += 1
        elif state == "AFTER_ATTR_NAME":
            if ch in _XSS_ASCII_WS:
                i += 1
            elif ch == "/":
                state = "BEFORE_ATTR_NAME"
                attr_name = ""
                i += 1
            elif ch == "=":
                if needs_event_attr and attr_name and attr_start - tag_start in event_offsets:
                    needs_event_attr = False
                state = "BEFORE_ATTR_VAL"
                i += 1
            else:
                attr_start = i
                if (
                    frag_kind == "event"
                    and event_name not in seen_attrs
                    and not is_end_tag
                    and tag_name
                    and i in match_set
                    and i >= next_allowed_match
                ):
                    pending_tag_hits += 1
                    next_allowed_match = i + flen
                attr_name = ch.lower()
                state = "ATTR_NAME"
                i += 1
        elif state == "BEFORE_ATTR_VAL":
            if ch in _XSS_ASCII_WS:
                i += 1
            elif ch == '"':
                state = "ATTR_VAL_DQ"
                attr_val_only_ws = True
                i += 1
            elif ch == "'":
                state = "ATTR_VAL_SQ"
                attr_val_only_ws = True
                i += 1
            else:
                if (
                    frag_kind == "js_url"
                    and not is_end_tag
                    and tag_name
                    and attr_name in _XSS_EXEC_URL_ATTRS
                    and i in match_set
                    and i >= next_allowed_match
                ):
                    pending_tag_hits += 1
                    next_allowed_match = i + flen
                state = "ATTR_VAL_UQ"
                attr_val_only_ws = False
                i += 1
        elif state == "ATTR_VAL_DQ":
            if ch == '"':
                state = "BEFORE_ATTR_NAME"
                attr_name = ""
                i += 1
            else:
                if (
                    frag_kind == "js_url"
                    and attr_val_only_ws
                    and not is_end_tag
                    and tag_name
                    and attr_name in _XSS_EXEC_URL_ATTRS
                    and i in match_set
                    and i >= next_allowed_match
                ):
                    pending_tag_hits += 1
                    next_allowed_match = i + flen
                if ch not in _XSS_ASCII_WS:
                    attr_val_only_ws = False
                if not attr_val_only_ws:
                    q_end = text.find('"', i + 1)
                    if q_end < 0:
                        break
                    i = q_end
                else:
                    i += 1
        elif state == "ATTR_VAL_SQ":
            if ch == "'":
                state = "BEFORE_ATTR_NAME"
                attr_name = ""
                i += 1
            else:
                if (
                    frag_kind == "js_url"
                    and attr_val_only_ws
                    and not is_end_tag
                    and tag_name
                    and attr_name in _XSS_EXEC_URL_ATTRS
                    and i in match_set
                    and i >= next_allowed_match
                ):
                    pending_tag_hits += 1
                    next_allowed_match = i + flen
                if ch not in _XSS_ASCII_WS:
                    attr_val_only_ws = False
                if not attr_val_only_ws:
                    q_end = text.find("'", i + 1)
                    if q_end < 0:
                        break
                    i = q_end
                else:
                    i += 1
        elif state == "ATTR_VAL_UQ":
            if ch in _XSS_ASCII_WS:
                state = "BEFORE_ATTR_NAME"
                attr_name = ""
            i += 1

    return count


def _xss_fragment_in_executable_context(body_text: str, frag: str, *, baseline_body: str = "") -> bool:
    """判断 frag 在 body_text 中的可执行出现次数是否严格大于 baseline_body 中的可执行出现次数。"""
    body_cnt = _count_executable_xss_occurrences(body_text, frag)
    if body_cnt <= 0:
        return False
    base_str = baseline_body if isinstance(baseline_body, str) else ""
    base_cnt = _count_executable_xss_occurrences(base_str, frag) if base_str else 0
    return body_cnt > base_cnt


def _extract_xss_fragments(payload_text):
    """提取可用于未编码回显校验的非平凡片段（过滤正常页面常自带的裸标签如 `<script>`）。"""
    if not isinstance(payload_text, str) or not payload_text:
        return []
    out, seen = [], set()
    for m in _XSS_ELEM_WITH_BODY_RE.finditer(payload_text):
        frag = m.group(0)
        if len(frag) < 6 or _BARE_OPEN_OR_CLOSE_TAG_RE.fullmatch(frag):
            continue
        if frag not in seen:
            seen.add(frag)
            out.append(frag)
    return out


def assess_write_readback_diff(before_body, after_body, marker="", *,
                               before_status=None, after_status=None, content_type=""):
    """通用写前/写后回读差分判定纯函数（零靶场词）。

    返回 dict:
      {"changed": bool, "marker_added": bool, "kind": "marker"|"json_diff"|"text_diff"|"unchanged"|"dirty",
       "changed_keys": list[str], "reason": str}
    """
    b_txt = before_body if isinstance(before_body, str) else ""
    a_txt = after_body if isinstance(after_body, str) else ""
    mk = str(marker or "").strip()
    a_st = _status_of(after_status)
    if after_status is not None and (a_st is None or not (200 <= a_st < 300)):
        return {"changed": False, "marker_added": False, "kind": "unchanged",
                "changed_keys": [], "reason": f"回读状态码 {after_status} 非 2xx"}
    if mk:
        if mk in b_txt:
            return {"changed": False, "marker_added": False, "kind": "dirty",
                    "changed_keys": [], "reason": "写前基线已存在相同受控标记，无法归因本次写入"}
        if mk in a_txt:
            return {"changed": True, "marker_added": True, "kind": "marker",
                    "changed_keys": [], "reason": "写前基线不含受控标记，写后回读新增该标记"}
    if b_txt == a_txt:
        return {"changed": False, "marker_added": False, "kind": "unchanged",
                "changed_keys": [], "reason": "写前与写后回读正文完全一致"}
    ct_low = str(content_type or "").lower()
    if "json" in ct_low or (b_txt.lstrip().startswith(("{", "[")) and a_txt.lstrip().startswith(("{", "["))):
        try:
            b_obj = json.loads(b_txt)
            a_obj = json.loads(a_txt)
        except (TypeError, ValueError):
            b_obj = a_obj = None
        if isinstance(b_obj, dict) and isinstance(a_obj, dict):
            volatile = {"timestamp", "updated_at", "created_at", "ts", "time", "date", "nonce", "request_id", "etag"}
            keys = sorted(set(b_obj.keys()) | set(a_obj.keys()))
            changed_keys = [
                k for k in keys
                if str(k).lower() not in volatile
                and json.dumps(b_obj.get(k), sort_keys=True, ensure_ascii=False)
                != json.dumps(a_obj.get(k), sort_keys=True, ensure_ascii=False)
            ]
            if changed_keys:
                return {"changed": True, "marker_added": False, "kind": "json_diff",
                        "changed_keys": changed_keys[:12],
                        "reason": "写后回读 JSON 字段发生实质变化：" + ",".join(changed_keys[:6])}
            return {"changed": False, "marker_added": False, "kind": "unchanged",
                    "changed_keys": [], "reason": "仅易变时间戳/请求字段变化，业务状态未改变"}
        if isinstance(b_obj, list) and isinstance(a_obj, list) and len(a_obj) != len(b_obj):
            return {"changed": True, "marker_added": False, "kind": "json_diff",
                    "changed_keys": ["length"],
                    "reason": f"写后回读数组长度由 {len(b_obj)} 变为 {len(a_obj)}"}
    return {"changed": True, "marker_added": False, "kind": "text_diff",
            "changed_keys": [], "reason": f"写后回读正文长度由 {len(b_txt)} 变为 {len(a_txt)}"}


def _assert_xss(ev, args, status, result_head="", *, context=None):
    """XSS：**请求里的非平凡危险片段必须原样出现在可渲染响应里**，且未被编码、非页面基线既有标签。

    支持两种证据路径：
    1. 单步反射：比对请求 args 中的非平凡片段与当前可渲染响应；若提供 context.baseline，拒绝基线已存在的相同计数片段；
    2. 通用写后回读差分（context.write_readback）：核验写前基线无受控标记、写入成功、写后回读页面可渲染且未编码呈现该标记与探针片段。
    """
    ctx = context if isinstance(context, dict) else {}
    wr = ctx.get("write_readback") if isinstance(ctx.get("write_readback"), dict) else None
    raw_body = wr.get("after_body") if (wr and wr.get("after_body") is not None) else ev
    body_text = raw_body if isinstance(raw_body, str) else ""
    if not body_text:
        return False, "无证据片段"

    mime = ""
    if wr is not None and isinstance(wr.get("content_type"), str) and wr["content_type"].strip():
        mime = wr["content_type"].split(";", 1)[0].strip().lower()
    if not mime:
        mime = _extract_content_type(result_head)
    if mime and mime not in _XSS_RENDERABLE_MIMES:
        return (False,
                "响应 Content-Type 为 %s，该响应上下文中的原样回显不足以证明反射型 XSS" % mime)
    if not mime and _is_json_like_body(body_text):
        return (False,
                "响应缺少 Content-Type 且正文为 JSON（或截断 JSON），原样回显不足以证明反射型 XSS",
                False)

    use_lexical = _xss_lexical_ctx_enabled()

    # 路径 1：显式写后回读差分契约（stored XSS 写前基线 → 写入 → 写后回读）
    if wr is not None:
        before_raw = wr.get("before_body")
        if not isinstance(before_raw, str):
            return False, "写前基线缺少可核对的响应正文", False
        before_body = before_raw
        marker_raw = wr.get("marker")
        marker = marker_raw.strip() if isinstance(marker_raw, str) else ""
        wr_payload_raw = wr.get("payload")
        wr_payload = wr_payload_raw.strip() if isinstance(wr_payload_raw, str) else ""
        if not wr_payload:
            pl_list = _args_payloads(args)
            wr_payload = pl_list[0] if pl_list else ""
        if not wr_payload:
            return False, "写后回读缺少写入载荷，无法做差分比对", False
        if marker:
            if marker in before_body:
                return False, "写前基线已存在本次受控标记，无法归因存储型 XSS"
            if marker not in body_text:
                return False, "写后回读响应未出现本次写入的受控标记"
        frags = _extract_xss_fragments(wr_payload)
        saw_non_exec_raw = False
        saw_baseline = False
        for frag in frags:
            if use_lexical:
                if _xss_fragment_in_executable_context(body_text, frag, baseline_body=before_body):
                    rb_raw = wr.get("readback_url")
                    rb_hint = rb_raw if isinstance(rb_raw, str) else ""
                    suffix = f"（回读页 {rb_hint}）" if rb_hint else ""
                    return True, "写后回读差分确认：payload 片段 %r 未编码回显%s" % (frag[:40], suffix)
                if frag in body_text:
                    if frag in before_body and _xss_fragment_in_executable_context(body_text, frag):
                        saw_baseline = True
                    else:
                        saw_non_exec_raw = True
            elif frag in body_text:
                if before_body and body_text.count(frag) <= before_body.count(frag):
                    continue
                rb_raw = wr.get("readback_url")
                rb_hint = rb_raw if isinstance(rb_raw, str) else ""
                suffix = f"（回读页 {rb_hint}）" if rb_hint else ""
                return True, "写后回读差分确认：payload 片段 %r 未编码回显%s" % (frag[:40], suffix)
        if saw_baseline:
            return False, _XSS_BASELINE_REASON
        if saw_non_exec_raw:
            return False, _XSS_NON_EXEC_CTX_REASON
        return False, "写后回读页面未出现未编码的危险标签或事件属性（可能被转义）"

    # 路径 2：单步反射 / 带基线对照
    payloads = _args_payloads(args)
    if not payloads:
        # 数据不可用（非证据不支持）
        return False, "该调用没有可提取的请求 payload，无法做反射比对", False
    base_obj = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else None
    base_raw = base_obj.get("body") if base_obj else ""
    base_body = base_raw if isinstance(base_raw, str) else ""
    saw_non_exec_raw = False
    saw_baseline = False
    for p in payloads:
        frags = _extract_xss_fragments(p)
        for frag in frags:
            if use_lexical:
                if _xss_fragment_in_executable_context(body_text, frag, baseline_body=base_body):
                    return True, "payload 片段 %r 原样回显（未编码）" % frag[:40]
                if frag in body_text:
                    if frag in base_body and _xss_fragment_in_executable_context(body_text, frag):
                        saw_baseline = True
                    else:
                        saw_non_exec_raw = True
                    continue
            elif frag in body_text:
                if base_body and body_text.count(frag) <= base_body.count(frag):
                    continue
                return True, "payload 片段 %r 原样回显（未编码）" % frag[:40]
            enc = (frag.replace("<", "&lt;").replace(">", "&gt;")
                       .replace('"', "&quot;").replace("'", "&#"))
            if enc and enc in body_text:
                continue                                            # 仅编码形式回显不算 XSS
    if saw_baseline:
        return False, _XSS_BASELINE_REASON
    if saw_non_exec_raw:
        return False, _XSS_NON_EXEC_CTX_REASON
    return False, "payload 未在响应中原样回显（可能被编码或未反射）"


_OWNER_RE = re.compile(
    r'"(owner|owner_id|user|user_id|uid|tenant|tenant_id|account|email)"\s*:\s*"?'
    r'([A-Za-z0-9_.@\-]{2,64})', re.I)


# 可审计的主管类角色声明；按完整声明匹配，忽略大小写。
_IDOR_SUPERVISOR_ROLES = frozenset({
    "supervisor", "manager", "admin", "owner", "approver", "reviewer", "lead",
})
_TEAM_RE = re.compile(r'"team"\s*:\s*"([^"\\]+)"', re.I)
# 统一租户键集（响应正文顶层、viewer/claims 与 URL query 共用）
_TENANT_KEYS = ("team", "tenant", "tenant_id", "org", "organization", "workspace", "department")

# 个人属主顶层键集（不含 tenant/tenant_id，租户归属由 _TENANT_KEYS 处理）
_OWNER_KEYS = ("owner", "owner_id", "user", "user_id", "uid", "account", "email", "created_by")

# 跨租户响应中允许出现的摘要/目录字段集合
_SUMMARY_FIELDS = frozenset({
    "id", "name", "team", "tenant", "org", "organization",
    "public", "workspace", "department",
})


def _try_parse_json(text):
    """安全解析 JSON 文本，空串、非 JSON 或类型异常时返回 None。"""
    try:
        return json.loads(text or "")
    except (ValueError, TypeError):
        return None


def _item_team(item):
    """仅从单个 dict 的顶层字段提取租户（小写），不递归以避开 error.team 等嵌套遮挡。"""
    if not isinstance(item, dict):
        return None
    for key in _TENANT_KEYS:
        val = item.get(key)
        # 只接受非空字符串，避免布尔/数字/嵌套对象干扰租户识别。
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return None


def _item_owner(item, *, keys=_OWNER_KEYS):
    """仅从单个 dict 的顶层提取个人属主，返回 (key, value_str) 或 None。

    不递归读取嵌套对象，规避 error.owner / metadata.owner 干扰；
    接受非空字符串或非布尔整数，租户字段统一由 _item_team 处理。
    """
    if not isinstance(item, dict):
        return None
    for key in keys:
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            return key, val.strip()
        if isinstance(val, int) and not isinstance(val, bool):
            return key, str(val)
    return None


def _has_owner_field(item):
    """判断记录是否声明了属主字段（无论值是否为 null、空串或脱敏占位）。"""
    if not isinstance(item, dict):
        return False
    return any(key in item for key in _OWNER_KEYS)


# 保留归一化层记录在 present_fields 中的空属主/租户字段，避免退回无归属分支
_PRESENT_FILL_KEYS = frozenset(_OWNER_KEYS) | frozenset(_TENANT_KEYS)


def _item_with_present_fields(record):
    """返回补齐了空属主/租户字段的记录 data（不修改原 Record）。"""
    if not isinstance(record, dict):
        return None
    item = record.get("data")
    if not isinstance(item, dict):
        return None
    present = record.get("present_fields")
    if not isinstance(present, list):
        return item
    existing = {str(key).strip().lower() for key in item}
    filled = None
    for raw_key in present:
        if not isinstance(raw_key, str):
            continue
        key = raw_key.strip().lower()
        if key not in _PRESENT_FILL_KEYS or key in existing:
            continue
        if filled is None:
            filled = dict(item)
        filled[key] = ""
        existing.add(key)
    return item if filled is None else filled


def _unwrap_data_envelope(obj):
    """解包单层无错误的 REST 数据信封（仅在顶层无 error、无归属/公开字段且 data 为 dict 时剥离一层）。"""
    if (isinstance(obj, dict)
            and "error" not in obj
            and "public" not in obj
            and _item_owner(obj) is None
            and _item_team(obj) is None
            and isinstance(obj.get("data"), dict)):
        return obj["data"]
    return obj


def _query_tenant_selector(request_args):
    """从 request_args 的 URL query 里提取显式租户选择器，返回 (参数名, 值小写)。"""
    args_dict = None
    if isinstance(request_args, dict):
        args_dict = request_args
    elif isinstance(request_args, str) and request_args.strip():
        parsed = _try_parse_json(request_args)
        if isinstance(parsed, dict):
            args_dict = parsed
    if not args_dict:
        return None
    url = args_dict.get("url") or args_dict.get("path") or ""
    if not isinstance(url, str) or not url:
        return None
    # 防止畸形 URL（例如 "http://["）触发 urlsplit 抛 ValueError。
    try:
        query = urllib.parse.urlsplit(url).query
    except ValueError:
        return None
    qs = urllib.parse.parse_qs(query)
    for key in _TENANT_KEYS:
        vals = qs.get(key)
        if vals:
            val = vals[0]
            if isinstance(val, str) and val.strip():
                return key, val.strip().lower()
    return None


def _is_public(item):
    """判断单条记录是否明确标记为公开资源（兼容布尔 true、整数 1 及字符串 true/1/yes）。"""
    if not isinstance(item, dict):
        return False
    value = item.get("public")
    if value is True:
        return True
    if isinstance(value, int) and not isinstance(value, bool):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return False


def _has_beyond_summary_fields(item):
    """判断记录是否包含摘要白名单之外的业务字段（如 brief、dispatch_code 等）。"""
    return isinstance(item, dict) and any(str(k).lower() not in _SUMMARY_FIELDS for k in item)


# 身份/联系/归属字段集合（status 可能携带业务结论，不视作摘要）
_IDENTITY_FIELDS = _SUMMARY_FIELDS | frozenset({
    "name", "username", "email", "display_name", "displayname",
    "full_name", "fullname", "first_name", "last_name", "login",
    "account", "account_id", "uid", "user", "user_id", "owner",
    "owner_id", "created_by", "role", "phone",
    "tenant_id", "org_id", "organization_id", "workspace_id",
    "department_id",
    # 信封元数据计数键，不视作业务数据字段
    "count", "total", "total_count",
})


# 完整脱敏占位值不视作可读敏感数据
_REDACTED_VALUES = frozenset({
    "<redacted>", "[redacted]", "redacted", "***", "******", "…",
    "<jwt_redacted>", "none",
})


def _is_redacted_value(value):
    """判断字段值是否为空或已被完整脱敏（非部分掩码）。"""
    if value is None:
        return True
    if isinstance(value, (list, dict)):
        return not value
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return True
    lower = text.lower()
    if lower in _REDACTED_VALUES:
        return True
    if re.fullmatch(r"bearer\s+<redacted>", lower):
        return True
    return bool(re.fullmatch(r"\*{3,}", text))


def _effective_owner(item):
    """提取可用于归属判断的属主值；若为 null、空串或完整脱敏占位则返回 None。"""
    hit = _item_owner(item)
    if hit is None:
        return None
    if _is_redacted_value(hit[1]):
        return None
    return hit


def _is_summary_record(item):
    """所有字段要么是身份/归属摘要，要么是完整脱敏值。

    身份键的值若本身是非空 dict/list（如 account:{balance:500}），
    说明摘要字段里还夹带了业务数据，不能整行当摘要。
    """
    if not isinstance(item, dict) or not item:
        return False
    for key, value in item.items():
        if str(key).strip().lower() in _IDENTITY_FIELDS:
            if isinstance(value, (dict, list)) and value:
                return False
            continue
        if _is_redacted_value(value):
            continue
        return False
    return True


def _non_identity_field_refs(record):
    """记录里非身份、非脱敏字段的原文引用列表（用于 foreign_sensitive_refs）。

    身份键通常不算数据，但身份键下挂着非空 dict/list 时，数据就在这个字段里，
    引用要指到该字段（如 $.users[0].account）。
    """
    refs = []
    if not isinstance(record, dict):
        return refs
    data = record.get("data")
    field_refs = record.get("field_refs")
    if not isinstance(data, dict):
        return refs
    if not isinstance(field_refs, dict):
        field_refs = {}
    row_ref = record.get("ref") if isinstance(record.get("ref"), str) else ""

    def _ref_for(key):
        ref = field_refs.get(key)
        if isinstance(ref, str) and ref:
            return ref
        if row_ref:
            return "%s.%s" % (row_ref, key)
        return None

    for key, value in data.items():
        if str(key).strip().lower() in _IDENTITY_FIELDS:
            if isinstance(value, (dict, list)) and value:
                nested_ref = _ref_for(key)
                if nested_ref:
                    refs.append(nested_ref)
            continue
        if _is_redacted_value(value):
            continue
        ref = _ref_for(key)
        if ref:
            refs.append(ref)
    return refs


def viewer_team(viewer):
    """从 viewer 顶层或 claims 提取执行者所属租户（小写），取不到返回 None。

    兼容 pipeline/l2_execute.py 传入的扁平字典与单测常用的 claims 嵌套结构；
    只接受非空字符串，避免 team=0 等非字符串值遮住 claims 里的有效租户。
    """
    if not isinstance(viewer, dict):
        return None
    for src in (viewer, viewer.get("claims")):
        if not isinstance(src, dict):
            continue
        for key in _TENANT_KEYS:
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
    return None


def _relationship_conflicts(viewer):
    if not isinstance(viewer, dict):
        return []
    found = set()
    for conflict in (viewer.get("conflicts") or ()):
        if isinstance(conflict, dict):
            f = str(conflict.get("field") or "").strip().lower()
            if f in ("role", "team"):
                found.add(f)
        elif isinstance(conflict, str):
            f = conflict.strip().lower()
            if f in ("role", "team"):
                found.add(f)
    return sorted(found)


def _idor_conflict_result(observed, fields):
    return False, observed, True, _tier_hint(
        TIER_T2, ["角色/团队声明冲突，需核实 %s" % "、".join(fields)], observed)


def _relationship_explains_access(viewer, owner_value, evidence, owner_team_hint=None):
    """只用请求身份声明和同一响应里的团队判断关系。"""
    identity_id = viewer.get("identity_id")
    if _same_identity(identity_id, owner_value, viewer):
        return True, "owner is the viewer"
    conflict_fields = _relationship_conflicts(viewer)
    if conflict_fields:
        return None, "identity declarations conflict: %s" % ",".join(conflict_fields)
    role = str(viewer.get("role") or "").strip()
    # 兼容非 team 命名的租户声明（org/department 等）
    team = viewer_team(viewer)
    # 允许调用方传入从集合行提取的属主团队提示
    # 结构化 JSON 对象仅取顶层 _item_team，避免嵌套字段冒充资源团队
    if isinstance(evidence, dict):
        owner_team_value = _item_team(_unwrap_data_envelope(evidence)) or owner_team_hint
    else:
        parsed = _try_parse_json(evidence)
        if isinstance(parsed, dict):
            owner_team_value = _item_team(_unwrap_data_envelope(parsed)) or owner_team_hint
        elif parsed is None:
            owner_team = _TEAM_RE.search(evidence or "")
            owner_team_value = owner_team.group(1) if owner_team else owner_team_hint
        else:
            owner_team_value = owner_team_hint
    supervisor = role.casefold() in _IDOR_SUPERVISOR_ROLES
    # 团队名比较忽略大小写
    if (supervisor and team and owner_team_value
            and str(team).strip().casefold() == str(owner_team_value).strip().casefold()):
        return True, "role %s in team %s explains access" % (role, team)
    if not role:
        return None, "role unknown"
    if supervisor:
        # 主管只有在团队与属主团队一致时才免责；团队任一侧未知则不判。
        if team and owner_team_value:
            return False, "supervisor in a different team"
        return None, "supervisor with unknown team or owner team"
    # 非主管角色缺失 team 时不免责；仅已知同团队时拒判
    if team and owner_team_value and str(team).strip().casefold() == str(owner_team_value).strip().casefold():
        return None, "same team; relationship to owner unknown"
    return False, "role %s has no relationship to owner" % role


# 仅允许身份类声明作为别名，排除 role/team 等非身份属性
_IDENTITY_ALIAS_KEYS = frozenset({
    "sub", "user", "username", "email", "id", "uid", "user_id",
    "account", "account_id", "login", "identity", "identity_id",
})


def _identity_aliases(viewer):
    """执行者的身份别名集合（仅身份类 claims 键）。"""
    claims = (viewer or {}).get("claims") if isinstance(viewer, dict) else None
    if not isinstance(claims, dict):
        return set()
    return {
        str(v).strip().lower()
        for k, v in claims.items()
        if str(k).strip().lower() in _IDENTITY_ALIAS_KEYS
        and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()
    }


def _same_identity(left, right, viewer=None):
    """字面相等、两侧均绑定执行者，或执行者的短名加数字后缀。"""
    a = str(left if left is not None else "").strip().lower()
    b = str(right if right is not None else "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    if not isinstance(viewer, dict):
        return False
    aliases = _identity_aliases(viewer)
    if viewer.get("identity_id") is not None:
        aliases.add(str(viewer["identity_id"]).strip().lower())
    if a in aliases and b in aliases:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    return (shorter in aliases and longer.startswith(shorter)
            and longer[len(shorter):].isdigit())


def _owner_from_siblings(context, parsed):
    """使用集合响应中精确匹配对象 ID 的记录判定归属。

    支持三种形态：单条映射 dict、含 status/observations 的归属索引（ambiguous 时返回 None），
    以及按集合作用域隔离的复合键索引 `context["ownership"]`。
    """
    ctx = context if isinstance(context, dict) else {}
    own_idx = ctx.get("ownership")
    siblings = ctx.get("sibling_ownership")
    if not isinstance(own_idx, dict) and not isinstance(siblings, dict):
        return None
    own_id = None
    if isinstance(parsed, dict):
        unwrapped = _unwrap_data_envelope(parsed)
        cand_dicts = [unwrapped, parsed] if (isinstance(unwrapped, dict) and unwrapped is not parsed) else [parsed]
        for d_cand in cand_dicts:
            for key in ("id", "uuid", "key", "slug", "object_id"):
                v = d_cand.get(key)
                if isinstance(v, str) and v.strip():
                    own_id = v.strip()
                    break
                if isinstance(v, int) and not isinstance(v, bool):
                    own_id = str(v)
                    break
            if own_id:
                break
    req = ctx.get("request") if isinstance(ctx.get("request"), dict) else {}
    task = ctx.get("task") if isinstance(ctx.get("task"), dict) else {}
    req_url = str(req.get("url") or task.get("endpoint") or "").strip()
    if not own_id and req_url:
        own_id = ownership.infer_object_id_from_url(req_url)
    if not own_id:
        return None
    entry = None
    for source in (own_idx, siblings):
        if not isinstance(source, dict):
            continue
        cand = ownership.lookup_ownership_for_url(source, req_url, object_id=own_id)
        if cand is None and source is siblings:
            cand = source.get(own_id)
        if isinstance(cand, dict):
            entry = cand
            break
    if not isinstance(entry, dict):
        return None
    # 含 status/observations 的归属索引形态
    if isinstance(entry.get("observations"), list):
        st = entry.get("status")
        if st == "ambiguous":
            if isinstance(ctx, dict):
                ctx["sibling_ambiguity"] = str(entry.get("reason") or "ambiguous")
            return None
        if st != "confirmed":
            return None
        obs = entry["observations"]
        for item in obs:
            if not isinstance(item, dict):
                continue
            if item.get("public") is True:
                if isinstance(ctx, dict):
                    ctx["sibling_public"] = True
                return None
            val = item.get("owner")
            if isinstance(val, str) and val.strip() and not _is_redacted_value(val):
                team = item.get("team")
                if isinstance(team, str) and team.strip():
                    ctx["owner_team"] = team.strip()
                return "owner", val.strip(), str(item.get("collection_scope") or item.get("collection_url") or "")
        return None
    # 只认明确的属主键；team/tenant 是分组，不算属主
    for key in ("owner", "owner_id", "user_id", "created_by", "account"):
        value = entry.get(key)
        if isinstance(value, str) and value:
            # 同步带出集合行中的 team 字段供关系判断使用
            team = entry.get("team") or entry.get("tenant") or entry.get("org")
            if isinstance(team, str) and team:
                ctx["owner_team"] = team
            if entry.get("public") is True:
                ctx["sibling_public"] = True
                return None
            return key, value, str(entry.get("__collection") or "")
    return None


def _record_idor_relationship(context, owner_field, owner_value, decision, reason,
                              item_index=None, resource_team=None):
    if context is None:
        return
    viewer = context.get("viewer")
    viewer = viewer if isinstance(viewer, dict) else {}
    context["owner_field"] = owner_field
    context["owner_value"] = owner_value
    context["idor_relationship"] = {
        "decision": {True: "explained", False: "not_explained", None: "unknown"}[decision],
        "reason": reason, "viewer_role": viewer.get("role"),
        "viewer_team": viewer_team(viewer) or viewer.get("team"),
        "owner_value": owner_value,
    }
    if item_index is not None:
        context["idor_relationship"].update(item_index=item_index, resource_team=resource_team)


def _idor_relationship(context, parsed):
    """记录单对象归属；集合在逐条裁决时记录实际选中的条目。"""
    viewer = context.get("viewer")
    role_disabled = os.environ.get("FX_IDOR_ROLE_AWARE", "1") == "0"
    owner_field = owner_value = decision = None
    reason = "role-aware filtering disabled" if role_disabled else "relationship unknown"
    if isinstance(parsed, dict):
        obj = _unwrap_data_envelope(parsed)
        hit = _effective_owner(obj)
        if hit is not None:
            owner_field, owner_value = hit
        else:
            derived = _owner_from_siblings(context, parsed)
            # 集合推断属主若为脱敏占位则按未知处理
            if derived is not None and not _is_redacted_value(derived[1]):
                owner_field, owner_value = derived[0], derived[1]
                context["owner_source"] = "sibling_collection:%s" % derived[2]
        if not role_disabled and isinstance(viewer, dict) and owner_value is not None:
            decision, reason = _relationship_explains_access(
                viewer, owner_value, obj, context.get("owner_team"))
    _record_idor_relationship(context, owner_field, owner_value, decision, reason)


def _invariant_owner(body):
    """从解析后的响应里取属主。取不到返回 None，不猜。

    字段名只认这些明确的属主键。team/tenant 是分组不是属主，
    混进来会把「同团队可见」误判成「自己的资源」。
    """
    hit = _item_owner(body, keys=("owner", "owner_id", "user_id", "created_by", "account", "username", "sub"))
    return hit[1] if hit else None


_CREDENTIAL_PLACEHOLDERS = ("<ref>", "changeme", "example", "placeholder", "xxxx",
                             "your-", "todo", "replace-me")
_CREDENTIAL_PATTERNS = [
    (r'"(?:key|secret|token|password|passwd|api[_-]?key|access[_-]?key)"'
     r'\s*:\s*"([^"]{8,128})"', "JSON 字段"),
    (r"'" + r'(?:key|secret|token|password|passwd)' + "'"
     r'\s*:\s*\'([^\']{8,128})\'', "JSON 字段（单引号）"),
    (r'\b(?:password|passwd|secret|api[_-]?key|access[_-]?key)\s*:\s*["\']([^"\'\r\n]{6,128})["\']',
     "JS 对象属性"),
    (r"(?:key|secret|token|password|passwd)\s*=\s*[\"']"
     r'([^"\']{8,128})["\']', "赋值语句"),
]


def credential_candidates(text):
    """从文本中提取形似凭据的 (字段类型, 值) 列表，排除占位值与纯字母/纯数字标识符。"""
    if not text:
        return []
    out = []
    for pattern, kind in _CREDENTIAL_PATTERNS:
        for match in re.finditer(pattern, str(text), re.I):
            value = match.group(1)
            low = value.lower()
            if any(word in low for word in _CREDENTIAL_PLACEHOLDERS):
                continue
            if not (re.search(r"[A-Za-z]", value) and re.search(r"[0-9\-_.]", value)):
                continue
            if (kind, value) not in out:
                out.append((kind, value))
    return out


def credential_account(text):
    """从同一段文本里抽账号名，抽不到返回 None。"""
    if not text:
        return None
    m = re.search(
        r'(?:["\'](?:account|username|user|login|sub)["\']|\b(?:account|username|user|login)\b)'
        r'\s*:\s*["\']([A-Za-z0-9_.@\-]{2,64})["\']',
        str(text), re.I,
    )
    return m.group(1) if m else None


def _assert_credential_in_asset(ev, args, status, context=None):
    """静态资源硬编码凭据断言：必须同时包含疑似凭据、关联账号及真实登录成功证明（login_proof）。"""
    if not ev:
        return False, "无证据片段", False
    text = str(ev)
    found = credential_candidates(text)
    if not found:
        return False, "静态资源里没有形似凭据的字符串", True
    account = credential_account(text)
    proof = (context or {}).get("login_proof") or {}
    if not proof.get("attempted"):
        return (False,
                "资源里有形似凭据的值（%d 个），但没有验证它能不能登录 —— "
                "不判定" % len(found), False)
    # 须证明登录成功使用的是该候选凭据值
    tried_values = proof.get("values") or []
    if not tried_values:
        return (False,
                "登录验证没有记录用的是哪个值，无法把成功归因到这份资源 —— "
                "不判定", False)
    success_value = proof.get("success_value")
    matched = []
    for kind_name, value in found:
        digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]
        if success_value and success_value in (value, digest):
            matched.append((kind_name, value))
            continue
        if not success_value and (value in tried_values or digest in tried_values):
            matched.append((kind_name, value))
    if not matched:
        return (False,
                "登录验证用的值不在这份资源里 —— 成功不能归因到这里"
                "（资源里有 %d 个形似值）" % len(found), False)
    if not proof.get("ok"):
        return (False,
                "资源里有形似凭据的值（%d 个），但用它登录失败（%s）—— "
                "不是有效凭据" % (len(found), str(proof.get("reason"))[:60]), True)
    if not account:
        return (False, "凭据可登录但资源里没有账号字段，无法确定是哪组", False)
    return (True,
            "静态资源里出现可用的服务账号凭据：账号 %s，登录已验证成功"
            % account, True)


def _collection_relationship(item, viewer, my_team, role_aware, owner):
    """返回该条记录的访问是否可解释，以及所用的证据。"""
    # 统一从 item 重取属主；null/空串/完整脱敏均按未知属主处理，不回落租户判断
    owner = _effective_owner(item)
    if owner is None and _has_owner_field(item):
        return None, "属主字段为空或已脱敏，无法判断归属"
    if owner:
        # 仅含身份/归属摘要（或完整脱敏值）的行不构成非授权数据观察
        if _is_summary_record(item):
            return True, "记录只含身份/归属摘要字段"
        if role_aware:
            return _relationship_explains_access(viewer, owner[1], item)
        return None, "缺少角色关系判断"
    team = _item_team(item)
    if not team or not my_team:
        return None, "集合记录缺少归属证据"
    if team == my_team:
        return True, "记录属于执行者租户 %s" % team
    if _is_summary_record(item):
        return True, "跨租户记录只含身份/归属摘要字段"
    return False, "集合里有跨租户记录（租户 %s），含非身份字段" % team


# 目录/成员标识字段（用于无 owner/tenant 字段的成员列表）
_PERSON_KEYS = ("name", "username", "user", "email", "account", "login",
                "display_name", "displayname", "full_name", "fullname")


def _person_identity(item):
    """提取记录中可用于指认具体成员/个人的非脱敏标识字段。"""
    if not isinstance(item, dict):
        return None
    for key in _PERSON_KEYS:
        val = item.get(key)
        if (isinstance(val, str) and val.strip()
                and not _is_redacted_value(val)):
            return key, val.strip()
    return None


def _values_contain_token(node, token):
    """递归检查非脱敏 JSON 字符串值中是否包含完整租户 token（大小写不敏感、按词边界）。"""
    if not isinstance(token, str) or len(token.strip()) < 2:
        return False
    rx = re.compile(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(token.strip().lower()))
    if isinstance(node, str):
        if _is_redacted_value(node):
            return False
        return bool(rx.search(node.lower()))
    if isinstance(node, dict):
        return any(_values_contain_token(v, token) for v in node.values())
    if isinstance(node, list):
        return any(_values_contain_token(v, token) for v in node)
    return False


def _foreign_tenant_listing(records, args, viewer, my_team):
    """检测带外部租户选择器的无归属字段目录集合跨租户读取。

    要求 URL query 含不同于执行者租户的选择器（且执行者非主管/管理员），
    并且同一非公开记录行同时包含成员标识、非摘要数据与外部租户 token。
    """
    selector = _query_tenant_selector(args)
    if not selector or not my_team:
        return None
    key, qteam = selector
    if qteam == my_team:
        return None
    viewer = viewer or {}
    role = str(viewer.get("role")
               or (viewer.get("claims") or {}).get("role") or "").strip().casefold()
    if role in _IDOR_SUPERVISOR_ROLES:
        return None
    matches = []
    for record in records:
        if not isinstance(record, dict):
            continue
        item = _item_with_present_fields(record)
        if not isinstance(item, dict) or _is_public(item):
            continue
        # 跳过已声明归属字段或成员标识不可用的记录
        if _item_team(item) or _has_owner_field(item):
            continue
        if not _person_identity(item):
            continue
        # 同一行必须同时满足：外部租户 token + 非摘要数据。
        if _is_summary_record(item):
            continue
        if not _values_contain_token(item, qteam):
            continue
        matches.append(record)
    if not matches:
        return None
    refs = []
    for record in matches:
        refs.extend(_non_identity_field_refs(record))
    return (("集合接口接受外部租户选择器 %s=%s（执行者属 %s），返回 %d 条含成员标识、"
             "无归属字段且带非摘要字段的记录 —— 跨租户目录读取"
             % (key, qteam, my_team, len(matches))), refs)


def _custom_idor_check(ev, args, status, context=None):
    """用户扩展槽（IDOR）：返回 (passed, reason, supported) 接管判定，或返回 None 走默认逻辑。

    TODO(user): 可在此利用 context['actor'] / context['baseline'] / context['contrast']
    实现「匿名可读敏感字段（无 owner 字段）」「同租户跨用户读取」等通用访问控制判据。
    """
    return None


# 记录级归属判定接线（entities → _assert_idor）

def _response_content_type(context):
    resp = context.get("response") if isinstance(context, dict) else None
    return str(resp.get("content_type") or "") if isinstance(resp, dict) else ""


def _entity_observation(ents, foreign_refs=None):
    """context["entity_observation"]：归一化状态 + 选中的行/字段引用。"""
    ents = ents if isinstance(ents, dict) else {}
    record_refs = []
    for record in ents.get("records") or []:
        if isinstance(record, dict) and isinstance(record.get("ref"), str):
            record_refs.append(record["ref"])
    return {
        "format": ents.get("format"),
        "parse_state": ents.get("parse_state"),
        "selected": ents.get("selected"),
        "ambiguity": list(ents.get("ambiguity") or []),
        "truncated": bool(ents.get("truncated")),
        "record_refs": record_refs,
        "foreign_sensitive_refs": list(foreign_refs or []),
    }


def _note_foreign_sensitive(context, refs):
    """把“他人行 + 非身份字段”的字段引用记进 entity_observation。"""
    if not isinstance(context, dict) or not refs:
        return
    observation = context.get("entity_observation")
    if not isinstance(observation, dict):
        observation = {}
        context["entity_observation"] = observation
    bucket = observation.get("foreign_sensitive_refs")
    if not isinstance(bucket, list):
        bucket = []
        observation["foreign_sensitive_refs"] = bucket
    for ref in refs:
        if isinstance(ref, str) and ref and ref not in bucket:
            bucket.append(ref)


def _judge_entity_records(records, args, viewer, my_team, role_aware,
                          conflicts, basis, context):
    """逐行归属判定（JSON 集合 / HTML 表格 / 分段文本共用）。

    返回 (passed, reason, supported, hint)；行引用写进 observed/reason。
    """
    me = viewer.get("identity_id") if isinstance(viewer, dict) else None
    has_conf_baseline = _confidentiality_baseline_from(context) is not None
    weak = None
    unknown = None
    conf_t2 = None
    conf_t1 = None
    conf_explained = None
    summary_refs = []
    row_records = []
    # 存在分组不确定记录时整组封顶 T1，须先于逐行判定
    ambiguous = [
        record for record in records
        if isinstance(record, dict) and record.get("grouping") == "ambiguous"
    ]
    if ambiguous:
        reason = "记录分组不确定，无法把字段绑定到同一对象"
        shown = "、".join(
            str(record.get("ref")) for record in ambiguous[:3]
            if record.get("ref"))
        if shown:
            reason = "%s（记录 %s）" % (reason, shown)
        return (False, reason, True, _tier_hint(TIER_T1, [], reason))
    for record in records:
        if not isinstance(record, dict):
            continue
        # 空属主/租户字段先从 present_fields 补回来，再进归属判定。
        item = _item_with_present_fields(record)
        if not isinstance(item, dict):
            continue
        ref = str(record.get("ref") or "")
        row_records.append(record)
        if _is_public(item):
            continue
        index = record.get("index")
        owner = _effective_owner(item)
        # 属主为执行者本人时一律按 explained 跳过
        if owner is not None and _record_is_self_owner(item, owner, me, viewer, my_team):
            if has_conf_baseline:
                self_assess, _ = _apply_confidentiality_on_record(
                    record, owner[1], True, context, viewer, conflicts)
                if self_assess["tier"] == TIER_T3:
                    _note_foreign_sensitive(context, self_assess["violated_refs"])
                    return _confidentiality_verdict_tuple(self_assess)
                if self_assess["tier"] == TIER_EXPLAINED and conf_explained is None:
                    conf_explained = _confidentiality_verdict_tuple(self_assess)
            continue
        if conflicts:
            observed = "记录 %s 返回对象记录" % (ref or "（无引用）")
            if has_conf_baseline:
                c_assess, _ = _apply_confidentiality_on_record(
                    record, owner[1] if owner else None, False, context, viewer, conflicts)
                return _confidentiality_verdict_tuple(c_assess)
            return _idor_conflict_result(observed, conflicts)
        # 仅含身份/归属摘要的行不构成非授权数据观察
        if _is_summary_record(item) and (owner is not None or _item_team(item)):
            if ref:
                summary_refs.append(ref)
            continue
        decision, reason = _collection_relationship(
            item, viewer, my_team, role_aware, owner)
        manual = owner is not None and not role_aware
        if manual:
            reason = "响应含属主字段 %s=%s" % owner
        if has_conf_baseline and (decision is False or manual or owner is not None):
            assessment, _ = _apply_confidentiality_on_record(
                record, owner[1] if owner else None, False, context, viewer, conflicts)
            atier = assessment.get("tier")
            if atier == TIER_T3:
                _note_foreign_sensitive(context, assessment["violated_refs"] or _non_identity_field_refs(record))
                _record_idor_relationship(
                    context,
                    owner[0] if owner else None,
                    owner[1] if owner else None,
                    decision, assessment.get("reason") or reason,
                    item_index=index if isinstance(index, int) else None,
                    resource_team=_item_team(item))
                return _confidentiality_verdict_tuple(assessment)
            if atier == TIER_T2:
                _note_foreign_sensitive(context, assessment["violated_refs"] or _non_identity_field_refs(record))
                if conf_t2 is None:
                    conf_t2 = _confidentiality_verdict_tuple(assessment)
                continue
            is_default_conf = isinstance(context, dict) and context.get("confidentiality_baseline_source") == "default"
            conf_not_applicable = (
                is_default_conf
                and (assessment.get("recipient_authorization") or {}).get("status") == "not_applicable"
            )
            if atier == TIER_EXPLAINED and not conf_not_applicable:
                if conf_explained is None:
                    conf_explained = _confidentiality_verdict_tuple(assessment)
                continue
            if atier == TIER_T1 and not basis and not conf_not_applicable:
                if conf_t1 is None:
                    conf_t1 = _confidentiality_verdict_tuple(assessment)
                continue
        if decision is False or manual:
            _note_foreign_sensitive(context, _non_identity_field_refs(record))
            if ref:
                reason = "%s（记录 %s）" % (reason, ref)
            _record_idor_relationship(
                context,
                owner[0] if owner else None,
                owner[1] if owner else None,
                decision, reason,
                item_index=index if isinstance(index, int) else None,
                resource_team=_item_team(item))
            detail = (("属主 %s" % (owner[1],)) if owner
                      else "租户 %s" % (_item_team(item) or "未知"))
            observed = "%s；记录 %s %s，含非身份字段" % (
                reason, ref or "（无引用）", detail)
            if basis:
                return _authorized_pass(reason, basis)
            weak = (False, reason, True, _tier_hint(
                TIER_T2,
                ["缺少适用于该主体、资源和操作的独立授权依据"],
                observed))
            break
        if decision is None:
            unknown_reason = ("%s（记录 %s，不判定）" % (reason, ref)
                              if ref else "%s（不判定）" % reason)
            _record_idor_relationship(
                context,
                owner[0] if owner else None,
                owner[1] if owner else None,
                decision, unknown_reason,
                item_index=index if isinstance(index, int) else None,
                resource_team=_item_team(item))
            # 非本人且关系不明时，有适用独立 deny 规则仍可判 T3，否则保持 T1
            if owner is not None and basis:
                _note_foreign_sensitive(
                    context, _non_identity_field_refs(record))
                observed_reason = ("%s（记录 %s）" % (reason, ref)
                                   if ref else reason)
                return _authorized_pass(observed_reason, basis)
            if unknown is None:
                unknown = (False, unknown_reason, False)
    if conf_t2 is not None:
        return conf_t2
    if conf_t1 is not None and weak is None:
        return conf_t1
    # 无归属字段的目录集合走外部租户选择器跨租户检测
    if weak is None and not conflicts:
        foreign = _foreign_tenant_listing(row_records, args, viewer, my_team)
        if foreign:
            foreign_reason, foreign_refs = foreign
            _note_foreign_sensitive(context, foreign_refs)
            if basis:
                return _authorized_pass(foreign_reason, basis)
            weak = (False, foreign_reason, True, _tier_hint(
                TIER_T2,
                ["缺少适用于该主体、资源和操作的独立授权依据"],
                foreign_reason))
    if weak is not None:
        return weak
    if unknown is not None:
        return unknown
    if conf_explained is not None:
        return conf_explained
    if summary_refs:
        observed = "记录只含身份/归属摘要字段（%s）" % "、".join(summary_refs[:3])
        return (False, "记录只含身份/归属摘要字段", True,
                _explained_hint(observed))
    return (False, "集合里没有私有记录", True,
            _explained_hint("集合中没有私有（非公开）记录"))


def _judge_ambiguous_entities(ents, viewer, my_team, context):
    """多业务集合无法辨别时的保守分支。

    有跨主体非身份行 → T2（即使有 authorization_basis 也停在 T2）；
    没有 → T1。
    """
    me = viewer.get("identity_id") if isinstance(viewer, dict) else None
    # 候选集合含分组不确定记录时须先于跨主体检查返回 T1
    ambiguous_records = []
    for collection in ents.get("collections") or []:
        if not isinstance(collection, dict):
            continue
        for record in collection.get("records") or []:
            if isinstance(record, dict) and record.get("grouping") == "ambiguous":
                ambiguous_records.append(record)
    if ambiguous_records:
        reason = "记录分组不确定，无法把字段绑定到同一对象"
        shown = "、".join(
            str(record.get("ref")) for record in ambiguous_records[:3]
            if record.get("ref"))
        if shown:
            reason = "%s（记录 %s）" % (reason, shown)
        return (False, reason, True, _tier_hint(TIER_T1, [], reason))
    foreign_refs = []
    foreign_rows = []
    for collection in ents.get("collections") or []:
        if not isinstance(collection, dict) or not collection.get("ambiguous"):
            continue
        for record in collection.get("records") or []:
            if not isinstance(record, dict):
                continue
            # 分组不确定的行不能把字段绑定到同一对象，跳过。
            if record.get("grouping") == "ambiguous":
                continue
            item = _item_with_present_fields(record)
            if not isinstance(item, dict) or _is_public(item):
                continue
            # null/空串/完整脱敏属主按未知处理，不回落租户判断
            owner = _effective_owner(item)
            if owner is None and _has_owner_field(item):
                continue
            team = _item_team(item)
            if owner is not None:
                foreign = bool(me) and not _same_identity(me, owner[1], viewer)
            elif team is not None and my_team:
                foreign = team != my_team
            else:
                foreign = False
            if not foreign or _is_summary_record(item):
                continue
            foreign_refs.extend(_non_identity_field_refs(record))
            ref = record.get("ref")
            if isinstance(ref, str) and ref:
                foreign_rows.append(ref)
    _note_foreign_sensitive(context, foreign_refs)
    detail = "、".join(str(entry) for entry in (ents.get("ambiguity") or []))
    if foreign_refs:
        observed = "多个业务集合无法辨别（%s），其中记录 %s 含非身份字段" % (
            detail, "、".join(foreign_rows[:3]))
        return (False, observed, True, _tier_hint(
            TIER_T2,
            ["无法辨别业务集合：%s" % detail],
            observed))
    observed = "多个业务集合无法辨别（%s），未发现跨主体非身份记录" % detail
    return (False, observed, True)


def _s3b_idor_verdict(obj, owner_hit, me, viewer, my_team, conflicts, args, context):
    """对象归属与操作授权结构化判定（当 context 提供 object_ownership 或 authz_rules 时启用）。"""
    if not isinstance(context, dict):
        return None
    has_s3b = (context.get("object_ownership") is not None
               or context.get("authz_rules") is not None)
    if not has_s3b:
        return None

    own_spec = context.get("object_ownership") if isinstance(context.get("object_ownership"), dict) else {}
    req = context.get("request") if isinstance(context.get("request"), dict) else {}
    req_method = str(req.get("method") or (context.get("task") or {}).get("method") or "GET").upper()
    req_url = str(req.get("url") or _extract_request_path(args, context=context) or "")

    obj_id = None
    for k in ("id", "object_id", "uuid", "key", "slug"):
        v = obj.get(k) if isinstance(obj, dict) else None
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
            obj_id = str(v).strip()
            break
    if not obj_id and own_spec.get("object_id"):
        obj_id = str(own_spec["object_id"]).strip()
    if not obj_id and req_url:
        obj_id = ownership.infer_object_id_from_url(req_url) or None

    same_page = {
        "object_id": obj_id,
        "resource_type": own_spec.get("resource_type") or "object",
        "owner": owner_hit[1] if owner_hit else own_spec.get("same_page_owner"),
        "team": (_item_team(obj) if isinstance(obj, dict) else None) or own_spec.get("same_page_team"),
        "record_ref": own_spec.get("record_ref") or "$",
        "resource_path": req_url,
    }
    raw_mems = own_spec.get("collection_memberships")
    memberships = list(raw_mems) if isinstance(raw_mems, (list, tuple)) else []
    # 合并 sibling_ownership 中与本对象 ID 匹配的归属观测
    sibling_sources = [context.get("ownership"), context.get("sibling_ownership")]
    for src_idx in sibling_sources:
        if not isinstance(src_idx, dict) or not obj_id:
            continue
        sib_entry = ownership.lookup_ownership_for_url(src_idx, req_url, object_id=obj_id)
        if not isinstance(sib_entry, dict) and src_idx is context.get("sibling_ownership"):
            sib_entry = src_idx.get(obj_id)
        if isinstance(sib_entry, dict) and isinstance(sib_entry.get("observations"), list):
            for obs in sib_entry["observations"]:
                if isinstance(obs, dict) and obs.get("public") is True:
                    continue
                memberships.append(obs)

    own_res = ownership.resolve_object_ownership(
        same_page=same_page,
        collection_memberships=memberships,
        list_scope=own_spec.get("list_scope"),
        expected_collection_scope=str(own_spec.get("expected_collection_scope") or ""),
        resource_type=str(own_spec.get("resource_type") or "object"),
        detail_observed_at=own_spec.get("detail_observed_at"),
    )

    resolved_owner = own_res.get("owner")
    is_self = False
    if resolved_owner and me:
        is_self = _record_is_self_owner(
            obj if isinstance(obj, dict) else {},
            (owner_hit[0] if owner_hit else "owner", resolved_owner),
            me, viewer, my_team,
        )

    actor = _actor_for_confidentiality(context, viewer)
    op = ownership.operation_from_method(req_method)
    op_scope = ownership.infer_operation_scope(
        req_url, explicit_scope=own_spec.get("operation_scope"),
    )
    rules = context.get("authz_rules")
    if rules is None and isinstance(context.get("authorization_basis"), dict):
        rules = [context["authorization_basis"]]

    eval_res = ownership.evaluate_operation_authz(
        own_res,
        rules or [],
        actor,
        operation=op,
        operation_scope=op_scope,
        resource_path=req_url,
        is_same_owner=is_self,
        conflicts=conflicts,
    )
    context["s3b_assessment"] = eval_res

    tier = eval_res.get("tier")
    observed = eval_res.get("observed") or ""
    reason = eval_res.get("reason") or observed
    expected = eval_res.get("expected")
    missing = list(eval_res.get("missing") or [])
    prop = {"expected": expected} if expected else {}

    if tier == TIER_T3:
        return True, reason, True, {"proposition": prop, "observed": observed}
    if tier == TIER_EXPLAINED:
        return False, reason, True, _tier_hint(TIER_EXPLAINED, [], observed, prop or None)
    if tier == TIER_T2:
        return False, reason, True, _tier_hint(TIER_T2, missing or ["缺少适用操作授权规则"], observed, prop or None)
    return False, reason, True, _tier_hint(TIER_T1, [], observed, prop or None)


def _assert_idor(ev, args, status, context=None):
    """IDOR 断言：基于记录级归一化逐条校验属主、租户与独立授权依据。

    区分单对象、集合、歧义与非结构化正文；归属未知或截断无有效记录时保守返回不足。
    """
    custom = _custom_idor_check(ev, args, status, context=context)
    if custom is not None:
        return custom
    status = _status_of(status)
    if status is not None and status != 200:
        if status in _REJECT_STATUS:
            observed = "HTTP %s：访问被拒绝" % status
            return False, observed, True, _explained_hint(observed)
        if status == 404:
            return False, "HTTP 404：资源不存在，无法判断归属", True
        return False, "HTTP %s：未取得可评估的资源" % status, True

    viewer = (context or {}).get("viewer") if isinstance(context, dict) else {}
    viewer = viewer if isinstance(viewer, dict) else {}
    actor_ctx = (context or {}).get("actor") if isinstance(context, dict) else {}
    actor_ctx = actor_ctx if isinstance(actor_ctx, dict) else {}
    me = viewer.get("identity_id")
    if not me and actor_ctx and not actor_ctx.get("is_anonymous", False):
        _aid = actor_ctx.get("identity_id")
        if isinstance(_aid, str) and _aid.strip() and _aid.strip().lower() != "anonymous":
            me = _aid.strip()
    my_team = viewer_team(viewer) or viewer_team(actor_ctx)
    conflicts = sorted(set(_relationship_conflicts(viewer)) | set(_relationship_conflicts(actor_ctx)))
    role_aware = (
        context is not None
        and isinstance(context.get("viewer"), dict)
        and os.environ.get("FX_IDOR_ROLE_AWARE", "1") != "0"
    )
    basis = _authorization_basis_detail(context)

    # 若 context 携带 object_governance，先于正文解析执行附件管辖判定
    if isinstance(context, dict) and isinstance(context.get("object_governance"), dict):
        gov_spec = context["object_governance"]
        ev_text = entities._as_text(ev)
        ct_gov = _response_content_type(context)
        if ev_text.strip():
            skip_gov, skip_why = slot_asserts._is_login_or_spa_or_error(ev_text, ct_gov)
            if skip_gov:
                return False, "附件端点返回非业务内容：%s" % skip_why, True, _explained_hint(skip_why)
        else:
            att_meta = gov_spec.get("attachment") if isinstance(gov_spec.get("attachment"), dict) else {}
            raw_len = gov_spec.get("content_length") if gov_spec.get("content_length") is not None else att_meta.get("content_length")
            has_len = isinstance(raw_len, int) and not isinstance(raw_len, bool) and raw_len > 0
            has_dig = bool(gov_spec.get("content_digest") or att_meta.get("content_digest"))
            if not has_len and not has_dig:
                obs_empty = "附件响应正文为空且缺少有效内容长度/摘要观察，未证明实际取得附件内容"
                return False, obs_empty, True, _tier_hint(TIER_T1, [], obs_empty)
        req = context.get("request") if isinstance(context.get("request"), dict) else {}
        req_method = str(req.get("method") or (context.get("task") or {}).get("method") or "GET").upper()
        req_url = str(req.get("url") or _extract_request_path(args, context=context) or "")
        actor_gov = _actor_for_confidentiality(context, viewer)
        if my_team and not actor_gov.get("team"):
            actor_gov["team"] = my_team
        gov_res = governance.evaluate_attachment_governance(
            gov_spec,
            actor_gov,
            operation=ownership.operation_from_method(req_method),
            body=ev,
            conflicts=conflicts,
            resource_url=req_url,
        )
        context["s6_governance_assessment"] = gov_res
        gtier = gov_res.get("tier")
        gobs = gov_res.get("observed") or ""
        greason = gov_res.get("reason") or gobs
        gexp = gov_res.get("expected")
        gmiss = list(gov_res.get("missing") or [])
        gprop = {"expected": gexp} if gexp else {}
        if gtier == TIER_T3:
            return True, greason, True, {"proposition": gprop, "observed": gobs}
        if gtier == TIER_EXPLAINED:
            return False, greason, True, _tier_hint(TIER_EXPLAINED, [], gobs, gprop or None)
        if gtier == TIER_T2:
            return False, greason, True, _tier_hint(TIER_T2, gmiss or ["缺少附件管辖继承规则"], gobs, gprop or None)
        return False, greason, True, _tier_hint(TIER_T1, [], gobs, gprop or None)

    ents = entities.normalize_entities(
        ev, content_type=_response_content_type(context))
    if isinstance(context, dict):
        context["entity_observation"] = _entity_observation(ents)
    # 优先使用归一化层去掉截断标记后解析出的 JSON 对象
    parsed = ents.get("json")
    if parsed is None:
        parsed = _try_parse_json(ev)
    if context is not None:
        _idor_relationship(context, parsed)

    state = ents.get("parse_state")
    fmt = ents.get("format")

    if state == "empty_body":
        reason = "响应正文为空，无法判断归属"
        return (False, reason, True, _tier_hint(TIER_T1, [], reason))

    if state == "unparsed":
        # 截断且无可用记录时不升 T2，保持 T1
        if fmt in ("html", "text") and ents.get("truncated"):
            observed = "正文被截断，未保留可核对记录"
            return (False, observed, True, _tier_hint(TIER_T1, [], observed))
        # 已知规则但正文被截断/不是完整 JSON：保留已知预期，
        # 缺项写“未能定位相应字段”。没有规则时仍视为“没有可用观察”，不升 T2。
        if basis:
            missing = ["未能定位相应字段（响应正文被截断或不完整）"]
            if basis["decision"] is None:
                missing.append(_AUTHORIZATION_DECISION_MISSING)
            return (False, "响应正文被截断，未能定位归属字段", True,
                    _tier_hint(TIER_T2, missing,
                               "HTTP %s，正文字节不完整" % (status if status is not None else "未知"),
                               {"expected": _authorization_expected(basis)}))
        return False, "缺少完整的 JSON 记录，无法判断归属", False

    # 重复键/多集合歧义先于空集合解释，避免覆盖成空集合误判 explained
    if ents.get("ambiguity"):
        return _judge_ambiguous_entities(ents, viewer, my_team, context)

    if state == "empty_collection":
        selected = ents.get("selected")
        if ents.get("truncated"):
            observed = "正文被截断，未保留可核对记录（%s）" % (selected or "空集合")
            return (False, observed, True, _tier_hint(TIER_T1, [], observed))
        observed = "集合为空或没有返回记录（%s）" % (selected or "空集合")
        return (False, observed, True, _explained_hint(observed))

    if state != "ok":
        return False, "响应结构不认识", False

    records = ents.get("records") or []
    if records:
        return _judge_entity_records(records, args, viewer, my_team,
                                     role_aware, conflicts, basis, context)

    if fmt in ("html", "text"):
        # 截断正文未保留任何记录时不得判 explained
        if ents.get("truncated"):
            observed = "正文被截断，未保留可核对记录"
            return (False, observed, True, _tier_hint(TIER_T1, [], observed))
        observed = "页面不含可核对记录"
        return (False, observed, True, _explained_hint(observed))

    selected = ents.get("selected")
    if selected is not None:
        # 顶层数组/选中集合里没有对象记录（如 ["a","b"]）：证据不足。
        return False, "集合不含可核验归属的对象记录", True

    collections = ents.get("collections") or []
    if collections:
        # 根对象自带归属/公开属性时，附带非业务数组不抢占单对象判定
        anchor_obj = _unwrap_data_envelope(parsed) if isinstance(parsed, dict) else None
        sibling_owner = (context or {}).get("owner_value")
        anchored = (
            isinstance(anchor_obj, dict)
            and (_item_owner(anchor_obj) is not None
                 or _item_team(anchor_obj) is not None
                 or _is_public(anchor_obj)
                 or bool(sibling_owner))
        )
        if not anchored:
            roles = "、".join(
                "%s:%s" % (col.get("id"), col.get("role"))
                for col in collections if isinstance(col, dict))
            observed = "解析成功，但没有可选业务集合（%s）" % roles
            return (False, observed, True, _explained_hint(observed))

    # 分支 B：单对象响应
    if isinstance(parsed, dict):
        obj = _unwrap_data_envelope(parsed)
        has_conf_baseline = _confidentiality_baseline_from(context) is not None
        if _is_public(obj):
            return (False, "公开资源（public=true），不构成越权", True,
                    _explained_hint("public=true"))

        owner_hit = _effective_owner(obj)
        s3b_res = _s3b_idor_verdict(obj, owner_hit, me, viewer, my_team, conflicts, args, context)
        if s3b_res is not None:
            return s3b_res
        if owner_hit is not None:
            owner_field, owner_val = owner_hit
            is_self = _record_is_self_owner(obj, owner_hit, me, viewer, my_team)
            if is_self:
                if has_conf_baseline:
                    self_assess, _ = _apply_confidentiality_on_record(
                        obj, owner_val, True, context, viewer, conflicts)
                    if self_assess["tier"] == TIER_T3:
                        return _confidentiality_verdict_tuple(self_assess)
                return (False, "响应属主就是执行者本人，不构成越权", True,
                        _explained_hint("属主 %s 与执行者 %s 相同" % (owner_val, me)))
            if has_conf_baseline:
                assessment, _ = _apply_confidentiality_on_record(
                    obj, owner_val, False, context, viewer, conflicts)
                is_default_conf = isinstance(context, dict) and context.get("confidentiality_baseline_source") == "default"
                conf_not_applicable = (
                    is_default_conf
                    and (assessment.get("recipient_authorization") or {}).get("status") == "not_applicable"
                )
                if assessment["tier"] == TIER_T3 or (not basis and not conf_not_applicable):
                    return _confidentiality_verdict_tuple(assessment)
            observed = "响应属主 %s=%s，执行者 %s" % (owner_field, owner_val, me or "未知")
            if conflicts:
                return _idor_conflict_result(observed, conflicts)
            if role_aware:
                dec, why = _relationship_explains_access(viewer, owner_val, obj)
                if dec is True:
                    return (False, "访问由角色/团队关系解释，不构成越权", True,
                            _explained_hint("角色/团队关系解释：%s" % why))
                if dec is None:
                    # 关系判不了，但独立规则若明确覆盖该主体/对象/操作，仍可给 T3。
                    if basis:
                        return _authorized_pass(observed, basis)
                    return (False,
                            "响应含属主字段 %s=%s；%s（不判定）" % (owner_field, owner_val, why),
                            True,
                            _tier_hint(TIER_T2,
                                       ["角色/团队声明不足以建立该主体对该对象的授权关系"],
                                       "属主 %s=%s；执行者 %s；%s"
                                       % (owner_field, owner_val, me, why)))
                if basis:
                    return _authorized_pass(observed, basis)
                return (False,
                        "响应含属主字段 %s=%s，执行者 %s，角色关系不足以解释访问"
                        % (owner_field, owner_val, me), True,
                        _tier_hint(TIER_T2,
                                   ["缺少适用于该主体、资源和操作的独立授权依据"],
                                   "属主 %s=%s；执行者 %s；%s"
                                   % (owner_field, owner_val, me, why)))
            if basis:
                return _authorized_pass(observed, basis)
            return (False,
                    "响应含属主字段 %s=%s，执行者 %s"
                    % (owner_field, owner_val, me or "未知"), True,
                    _tier_hint(TIER_T2,
                               ["缺少适用于该主体、资源和操作的独立授权依据",
                                "缺少角色/团队声明"],
                               "属主 %s=%s；执行者 %s"
                               % (owner_field, owner_val, me or "未知")))

        # 属主字段值不可用（null/空串/完整脱敏）按未知处理，直接 T1
        if _has_owner_field(obj):
            reason = "属主字段为空或已脱敏，无法判断归属"
            return (False, reason, True, _tier_hint(TIER_T1, [], reason))

        # 无属主字段时尝试使用集合精确匹配推断的归属
        if (context or {}).get("sibling_ambiguity"):
            amb_why = str(context["sibling_ambiguity"])
            observed = "集合归属索引存在歧义（%s），无法确认该对象属主" % amb_why
            return (False, observed, True, _tier_hint(
                TIER_T2, ["对象归属存在歧义：%s" % amb_why], observed))
        derived_owner = (context or {}).get("owner_value")
        if _is_redacted_value(derived_owner):
            derived_owner = None
        derived_source = (context or {}).get("owner_source")
        if derived_owner:
            # 核对推导属主是否为执行者本人
            if not me:
                return (False, "缺执行身份，无法判断归属是否等于自己", False)
            if _same_identity(me, derived_owner, viewer):
                return (False, "集合推断出的属主就是执行者本人，不构成越权", True,
                        _explained_hint("属主 %s 与执行者 %s 相同" % (derived_owner, me)))
            # 与响应自带属主路径共用同一关系判断逻辑
            observed = "集合 %s 精确匹配属主 %s，执行者 %s" % (
                derived_source or "未记录", derived_owner, me)
            if conflicts:
                return _idor_conflict_result(observed, conflicts)
            if role_aware:
                dec, why = _relationship_explains_access(
                    viewer, derived_owner, obj, (context or {}).get("owner_team"))
                if dec is True:
                    return (False, "访问由角色/团队关系解释，不构成越权", True,
                            _explained_hint("角色/团队关系解释：%s" % why))
                if dec is None:
                    if basis:
                        return _authorized_pass(observed, basis)
                    return (False,
                            "集合推断出属主 %s，执行者 %s；%s（不判定）"
                            % (derived_owner, me, why), True,
                            _tier_hint(TIER_T2,
                                       ["角色/团队声明不足以建立该主体对该对象的授权关系"],
                                       "属主 %s（来源 %s）；执行者 %s；%s"
                                       % (derived_owner, derived_source or "未记录", me, why)))
                if basis:
                    return _authorized_pass(observed, basis)
                return (False,
                        "集合 %s 精确匹配属主 %s，执行者 %s，角色关系不足以解释访问"
                        % (derived_source or "未记录", derived_owner, me), True,
                        _tier_hint(TIER_T2,
                                   ["缺少适用于该主体、资源和操作的独立授权依据"],
                                   "属主 %s（来源 %s）；执行者 %s；%s"
                                   % (derived_owner, derived_source or "未记录", me, why)))
            if basis:
                return _authorized_pass(observed, basis)
            return (False,
                    "响应本身没有属主字段，但集合 %s 里精确匹配到该对象的属主是 %s，"
                    "执行者是 %s"
                    % (derived_source or "（未记录）", derived_owner, me), True,
                    _tier_hint(TIER_T2,
                               ["缺少适用于该主体、资源和操作的独立授权依据",
                                "缺少角色/团队声明"],
                               "属主 %s（来源 %s）；执行者 %s"
                               % (derived_owner, derived_source or "未记录", me)))

        resp_team = _item_team(obj)
        is_default_conf = isinstance(context, dict) and context.get("confidentiality_baseline_source") == "default"
        if has_conf_baseline and not _has_owner_field(obj) and (not is_default_conf or resp_team):
            assessment, _ = _apply_confidentiality_on_record(
                obj, None, False, context, viewer, conflicts)
            conf_not_applicable = (
                is_default_conf
                and (assessment.get("recipient_authorization") or {}).get("status") == "not_applicable"
            )
            if assessment["tier"] in (TIER_T3, TIER_T2, TIER_EXPLAINED) and not conf_not_applicable:
                return _confidentiality_verdict_tuple(assessment)
        if resp_team and conflicts:
            return _idor_conflict_result("响应属于租户 %s" % resp_team, conflicts)
        if not my_team:
            return (False, "响应里没有属主标识字段，且拿不到执行者租户（不判定）", False)
        if not resp_team:
            return (False, "响应里没有租户标识", False)
        if resp_team == my_team:
            return (False, "响应属于执行者自己的租户 %s，不构成越权" % my_team, True,
                    _explained_hint("响应租户 %s 与执行者租户相同" % my_team))
        if _is_summary_record(obj):
            return (False, "跨租户但只是身份/归属摘要（不含其他字段）", True,
                    _explained_hint("跨租户响应只含身份/归属摘要字段"))
        if basis:
            return _authorized_pass(
                "响应属于租户 %s，执行者属于 %s" % (resp_team, my_team),
                basis)
        return (False,
                "响应属于租户 %s，执行者属于 %s，且含非身份字段"
                % (resp_team, my_team), True,
                _tier_hint(TIER_T2,
                           ["缺少适用于该主体、资源和操作的独立授权依据"],
                           "响应租户 %s；执行者租户 %s；含非身份字段"
                           % (resp_team, my_team)))

    # 分支 D：其他 JSON 标量
    return (False, "响应结构不认识", False)


# SSTI 模板求值判据：自报 rendered/expressions/engine 三元组（排除裸标识符查表）与通用请求→响应算术求值。
_SSTI_SECRET_RE = re.compile(
    r'"rendered"\s*:\s*"(?:[^"\\]|\\.)*?SECRET_KEY\s*=', re.I)
_SSTI_EVALUATED_RE = re.compile(r'"expressions"\s*:\s*\[\s*"[^"]*"')
_TEMPLATE_ENGINE_RE = re.compile(r'"engine"\s*:\s*"[A-Za-z0-9_.\-]{2,32}"')
_SSTI_RENDERED_RE = re.compile(r'"rendered"\s*:\s*"((?:[^"\\]|\\.)*)"')
_SSTI_EXPR_LIST_RE = re.compile(r'"expressions"\s*:\s*\[([^\]]*)\]')
_SSTI_STR_ITEM_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_SSTI_BARE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SSTI_INTROSPECTION_WORDS = frozenset({
    "self", "config", "class", "mro", "subclasses",
    "globals", "builtins", "lipsum", "cycler",
})


def _ssti_expr_is_decisive(expr):
    """这个 expression 是不是"裸标识符查表"解释不了的。"""
    e = (expr or "").strip()
    if not e:
        return False
    if _SSTI_BARE_IDENT_RE.match(e):
        return e.lower() in _SSTI_INTROSPECTION_WORDS
    return True     # 含运算符/点/括号/下标，非纯查表


_CMDI_LINUX_UNAME_RE = re.compile(
    r"\bLinux\s+[A-Za-z0-9_.\-]{2,64}\s+\d+\.\d+\.\d+[^\n]{0,80}\b(?:x86_64|amd64|aarch64|arm64|i[36]86|GNU/Linux)\b"
)


def _assert_cmdi(ev, args, status, context=None):
    """命令注入：响应必须为有效 2xx 执行结果，含非基线命令输出或受控回显/时延差分证据。"""
    st = _status_of(status)
    if st is not None and not (200 <= st < 300):
        return False, "HTTP %d 非成功执行响应（可能被拦截或拒绝）" % st, True

    ctx = context if isinstance(context, dict) else {}
    base_obj = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else None
    base_body = str(base_obj.get("body") or "") if base_obj else ""
    diff = ctx.get("differential") if isinstance(ctx.get("differential"), dict) else None

    if ev:
        pats = [
            (r"uid=\d+\([^)]*\)\s+gid=\d+", "id 命令输出"),
            (r"^root:.*:0:0:", "/etc/passwd（cat 输出）"),
            (r"Windows IP Configuration|Volume Serial Number", "Windows 命令输出"),
            (r"total \d+\s*\n(?:[-dl][rwx-]{9}.*\n)+", "ls -l 输出"),
        ]
        for pat, what in pats:
            if re.search(pat, ev, re.I | re.M):
                if base_body and re.search(pat, base_body, re.I | re.M):
                    continue
                return True, "响应含 %s" % what
        if _CMDI_LINUX_UNAME_RE.search(ev) and not (base_body and _CMDI_LINUX_UNAME_RE.search(base_body)):
            return True, "响应含 uname 系统内核输出"

    # 差分验证：受控回显差分（拼接标记未原样出现在请求与基线中，却出现在注入响应中）或受控时延差分
    if diff is not None:
        d_base = diff.get("baseline") if isinstance(diff.get("baseline"), dict) else {}
        d_inj = diff.get("injected") if isinstance(diff.get("injected"), dict) else {}
        d_ctrl = diff.get("control") if isinstance(diff.get("control"), dict) else {}
        marker = str(diff.get("marker") or "").strip()
        req_literal = str(diff.get("raw_input") or args or "")
        if marker and len(marker) >= 6:
            b_txt = str(d_base.get("body") or base_body)
            i_txt = str(d_inj.get("body") or ev or "")
            i_st = _status_of(d_inj.get("status", st))
            if (i_st is None or 200 <= i_st < 300) and marker in i_txt and marker not in b_txt:
                if req_literal and marker not in req_literal and marker not in str(args or ""):
                    return True, "受控回显差分确认命令执行：计算标记仅在注入后响应出现"
        b_ms = d_base.get("elapsed_ms")
        i_ms = d_inj.get("elapsed_ms")
        c_ms = d_ctrl.get("elapsed_ms")
        delay_ms = diff.get("delay_ms")
        if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (b_ms, i_ms, c_ms, delay_ms)):
            if delay_ms >= 1500 and i_ms >= b_ms + delay_ms * 0.8 and c_ms < b_ms + delay_ms * 0.4:
                i_st = _status_of(d_inj.get("status", st))
                c_st = _status_of(d_ctrl.get("status"))
                if (i_st is None or 200 <= i_st < 300) and (c_st is None or 200 <= c_st < 300):
                    return True, (
                        "受控时延差分确认命令执行（基线 %.0fms / 延时注入 %.0fms / 对照 %.0fms）"
                        % (b_ms, i_ms, c_ms)
                    )

    if not ev:
        return False, "无证据片段"
    # 无回显命令注入无法用单条证据断言 → 数据不可用
    return False, "响应里没有命令输出特征（盲注型需带外通道验证）", False


# 通用模板算术求值判据：请求体含模板表达式且响应出现计算结果而原表达式未原样回显。
_TEMPLATE_ARITH_RE = re.compile(
    r"(?:\{\{|\$\{|#\{|<%=)\s*(\d{1,6})\s*([+\-*])\s*(\d{1,6})\s*(?:\}\}|\}|%>)")


def _iter_strings(node):
    """递归遍历 JSON 结构里的所有字符串。"""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _iter_strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _iter_strings(value)


def _ssti_arithmetic_echo(ev, args, status, *, baseline_body: str = ""):
    """请求里的模板算术表达式在响应里被求值，且原表达式未原样回显。"""
    if status is not None and status != 200:
        return None
    if not ev:
        return None
    parsed = args if isinstance(args, (dict, list)) else _try_parse_json(args)
    # 审计记录里请求参数可能在 body / data / json / form / params 或 GET url query 下，
    # 且常见二次编码（JSON 字符串套 JSON / URL 编码）。逐个来源扫，不假设字段名。
    if isinstance(parsed, dict):
        nodes = [parsed.get(key) for key in ("body", "data", "json", "form", "params")
                 if key in parsed]
        raw_url = parsed.get("url")
        if isinstance(raw_url, str) and "?" in raw_url:
            try:
                q_vals = [
                    qv for _qk, qv in urllib.parse.parse_qsl(
                        urllib.parse.urlsplit(raw_url).query, keep_blank_values=True,
                    )
                    if qv
                ]
                if q_vals:
                    nodes.append(q_vals)
            except ValueError:
                pass
    elif parsed is not None:
        nodes = [parsed]
    else:
        nodes = []
    base_txt = baseline_body if isinstance(baseline_body, str) else ""
    for node in nodes:
        body = _try_parse_json(node) if isinstance(node, str) else node
        if body is not None:
            node = body
        for text in _iter_strings(node):
            cand_texts = [text or ""]
            if "%" in cand_texts[0]:
                try:
                    unq = urllib.parse.unquote_plus(cand_texts[0])
                    if unq != cand_texts[0]:
                        cand_texts.append(unq)
                except Exception:                                 # noqa: BLE001
                    pass
            for c_text in cand_texts:
                for match in _TEMPLATE_ARITH_RE.finditer(c_text):
                    left, op, right = int(match.group(1)), match.group(2), int(match.group(3))
                    value = left + right if op == "+" else (left - right if op == "-" else left * right)
                    raw = match.group(0)
                    if raw in ev or html.escape(raw, quote=True) in ev:
                        continue
                    val_rx = r"(?<![\w.])%s(?![\w.])" % re.escape(str(value))
                    if base_txt and re.search(val_rx, base_txt):
                        continue                                # 静态基线已含该数字，拒绝巧合误判
                    if re.search(val_rx, ev):
                        return ("请求里的模板表达式 %s 在响应中得到求值结果 %s，"
                                "且原表达式没有原样回显 —— 服务端模板求值"
                                % (raw.strip(), value))
    return None


def _assert_ssti(ev, args, status, context=None):
    """模板注入断言：响应须包含表达式求值结果且未原样回显原始模板语法。"""
    if not ev:
        return False, "无证据片段", False
    st = _status_of(status)
    # SSTI 回读密钥：模板引擎对攻击者表达式求值，输出里直接含 SECRET_KEY=。
    if ((st is None or st == 200) and _SSTI_SECRET_RE.search(ev)
            and _SSTI_EVALUATED_RE.search(ev) and _TEMPLATE_ENGINE_RE.search(ev)):
        return (True,
                "模板渲染输出（rendered 字段）直接含 SECRET_KEY=，且 "
                "expressions 非空、engine 字段俱全 —— 判定为 SSTI 回读密钥")

    # ② 纯算术 / 内省 SSTI
    _rm = _SSTI_RENDERED_RE.search(ev)
    _em = _SSTI_EXPR_LIST_RE.search(ev)
    if ((st is None or st == 200) and _rm and _em
            and _TEMPLATE_ENGINE_RE.search(ev)):
        _rv = _rm.group(1)
        # rendered 仍含 {{...}} 表示未求值
        if "{{" not in _rv and "{%" not in _rv:
            _decisive = [e for e in _SSTI_STR_ITEM_RE.findall(_em.group(1))
                         if _ssti_expr_is_decisive(e)]
            for _e in _decisive:
                _am = re.fullmatch(r"(\d{1,6})\s*([*+\-/])\s*(\d{1,6})", _e)
                if _am:
                    _a, _op, _b = int(_am.group(1)), _am.group(2), int(_am.group(3))
                    try:
                        _val = {"*": _a * _b, "+": _a + _b,
                                "-": _a - _b, "/": _a // _b}[_op]
                    except ZeroDivisionError:
                        continue
                    # 须见到求值结果，不能仅凭字段同现
                    if str(_val) in _rv:
                        return (True,
                                "expressions 含算术表达式 %r，rendered 含其求值结果 "
                                "%r —— 非裸标识符替换" % (_e, _val))
                else:
                    return (True,
                            "expressions 含非裸标识符的复杂表达式 %r（运算符/属性访问/"
                            "内省关键字），不在固定字典替换能力范围内" % _e)

    # ③ 请求→响应直接对账（不依赖 rendered/expressions 字段）
    _ctx_s = context if isinstance(context, dict) else {}
    _diff_s = _ctx_s.get("differential") if isinstance(_ctx_s.get("differential"), dict) else {}
    _base_s = _diff_s.get("baseline") if isinstance(_diff_s.get("baseline"), dict) else {}
    _base_body_s = str(_base_s.get("body") or "")
    _echo = _ssti_arithmetic_echo(ev, args, st, baseline_body=_base_body_s)
    if _echo:
        return (True, _echo, True)

    # 无回显命令注入无法用单条证据断言 → 数据不可用
    return (False, "响应里没有可判定的模板求值证据（需要 rendered 与 expressions 同现，且 rendered 里能看到求值结果）", False)


_SSRF_REFUSAL_RE = re.compile(
    r"not\s+in\s+(?:allowlist|whitelist)|allowlist|whitelist|egress\s+block|"
    r"blocked|disallowed|not\s+allowed|forbidden|denied|invalid\s+url|"
    r"scheme\s+not\s+allowed|private\s+(?:ip|address|host)\s+(?:blocked|denied|not\s+allowed)",
    re.I,
)
_SSRF_ERROR_PAGE_RE = re.compile(
    r"(?:<\s*(?:title|h1|h2)\b[^>]*>|\b)(?:internal\s+server\s+error|bad\s+gateway|"
    r"service\s+unavailable|gateway\s+timeout|access\s+denied|forbidden|not\s+found|"
    r"method\s+not\s+allowed|bad\s+request)(?:\s*</|\b)",
    re.I,
)
_SSRF_ENVELOPE_META_KEYS = frozenset({
    "requested", "url", "target", "input", "endpoint",
    "allowlist", "whitelist", "allowed", "allowed_hosts", "allowed_urls",
    "error", "reason", "message", "detail",
})
_SSRF_FETCHED_PAYLOAD_KEYS = ("body", "content", "data", "response", "result", "payload", "upstream")
_SSRF_MAX_DEPTH = 8
_SSRF_MAX_LIST_ITEMS = 256
_SSRF_MAX_NODES = 1024


_SSRF_ASCII_INT_RE = re.compile(r"\A[0-9]{1,4}\Z")
_SSRF_WAF_BLOCK_RE = re.compile(
    r"waf[-_ ]?(?:block|deny|rule)|mod_security|cloudflare|access\s+denied\s+by\s+waf|"
    r'"blocked"\s*:\s*true',
    re.I,
)


def _coerce_ssrf_status(status):
    """严格校验 HTTP 状态码：仅接受 int 与纯 ASCII 数字字符串，拒绝 bool 及 Unicode 上标数字（如 '²'）。"""
    if isinstance(status, bool) or status is None:
        return None
    if isinstance(status, int):
        return status
    if isinstance(status, str) and _SSRF_ASCII_INT_RE.fullmatch(status.strip()):
        return int(status.strip())
    return None


def _ssrf_check_bounds(obj, depth=0, counter=None):
    """检查 JSON 结构是否在安全遍历边界内；超限返回 False 以输出可审计的不足结论。"""
    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > _SSRF_MAX_DEPTH or counter[0] > _SSRF_MAX_NODES:
        return False
    if isinstance(obj, dict):
        for v in obj.values():
            if not _ssrf_check_bounds(v, depth + 1, counter):
                return False
    elif isinstance(obj, list):
        if len(obj) > _SSRF_MAX_LIST_ITEMS:
            return False
        for item in obj:
            if not _ssrf_check_bounds(item, depth + 1, counter):
                return False
    return True


def _ssrf_is_refusal_dict(obj):
    """判断单个 JSON 字典是否为显式出站/白名单拒绝或错误对象。

    明确拒绝（ok=false 或 error/reason 命中拒绝/错误语义）一律优先于内层 data/details 键值，
    避免 {"ok":false,"error":"forbidden","data":{"AccessKeyId":null}} 穿透拒判。
    """
    if not isinstance(obj, dict):
        return False
    if obj.get("ok") is False:
        return True
    err_parts = [
        str(obj.get(k) or "") for k in ("error", "reason", "message", "detail")
        if isinstance(obj.get(k), str)
    ]
    err_text = " ".join(err_parts)
    if err_text and _SSRF_REFUSAL_RE.search(err_text):
        return True
    return False


def _ssrf_extract_fetched_content(parsed):
    """仅剥离最外层包装字段，完整保留已取回的内层正文（包含内层自身的 message/data 等字段）。"""
    if isinstance(parsed, dict):
        fetched_fields = {
            k: parsed[k] for k in _SSRF_FETCHED_PAYLOAD_KEYS
            if parsed.get(k) not in (None, "", [], {})
        }
        if fetched_fields:
            return fetched_fields, True
        stripped = {
            k: v for k, v in parsed.items()
            if str(k).strip().lower() not in _SSRF_ENVELOPE_META_KEYS
        }
        return stripped, False
    return parsed, False


def _assert_ssrf(ev, args, status, context=None):
    """SSRF：仅当状态码可核实且响应包含可证实的远端/内层资源实质内容或可验证 OOB 回调命中时确认 T3。"""
    ctx = context if isinstance(context, dict) else {}
    oob = ctx.get("oob_observation")
    if isinstance(oob, dict):
        tok = str(oob.get("token") or "").strip()
        ev_ref = str(oob.get("evidence_ref") or "").strip()
        hits = oob.get("hit_count")
        oob_tid = str(oob.get("task_id") or "").strip()
        ctx_task = ctx.get("task") if isinstance(ctx.get("task"), dict) else {}
        ctx_tid = str(ctx_task.get("task_id") or "").strip()
        task_ok = bool(oob_tid) and (not ctx_tid or oob_tid == ctx_tid)
        ref_ok = bool(re.match(r"^log:\S+#L[1-9][0-9]*$", ev_ref))
        if (
            oob.get("hit") is True
            and isinstance(hits, int) and not isinstance(hits, bool) and hits >= 1
            and tok and ref_ok and task_ok
        ):
            return True, "OOB 带外回调命中确认 SSRF（token=%s，hits=%d）" % (tok[:16], hits), True

    st = _coerce_ssrf_status(status)
    if st is None:
        return False, "缺少可核实的 HTTP 状态码，无法判定 SSRF", False
    if st >= 400:
        return False, "HTTP %s：目标请求被拒绝或返回错误，不构成 SSRF" % st
    if not (200 <= st < 300):
        return False, "HTTP %s：非 2xx 成功响应，不足以判定 SSRF" % st
    if not isinstance(ev, str) or not ev.strip():
        return False, "无证据片段"
    ev_str = ev

    parsed = _try_parse_json(ev_str)
    has_explicit_fetched = False
    if isinstance(parsed, (dict, list)):
        if not _ssrf_check_bounds(parsed):
            return False, "SSRF 响应嵌套深度或节点数超限，无法安全核验元数据与取回正文", False
        if isinstance(parsed, dict):
            if _ssrf_is_refusal_dict(parsed):
                return False, "响应表明目标地址被服务端出站/白名单策略拒绝"
            extracted, has_explicit_fetched = _ssrf_extract_fetched_content(parsed)
            scrubbed = json.dumps(extracted, ensure_ascii=False)
        else:
            # 顶层 JSON 列表：若全部为拒绝记录则直接拒绝；混合列表仅评估非拒绝条目
            if not parsed or all(isinstance(x, dict) and _ssrf_is_refusal_dict(x) for x in parsed):
                return False, "列表响应均为服务端拒绝记录，不构成 SSRF"
            cleaned_items = [
                _ssrf_extract_fetched_content(x)[0] if isinstance(x, dict) else x
                for x in parsed
                if not (isinstance(x, dict) and _ssrf_is_refusal_dict(x))
            ]
            has_explicit_fetched = any(
                isinstance(x, dict) and _ssrf_extract_fetched_content(x)[1]
                for x in parsed
                if not (isinstance(x, dict) and _ssrf_is_refusal_dict(x))
            )
            scrubbed = json.dumps(cleaned_items, ensure_ascii=False)
    else:
        # 非 JSON 响应：明确错误页（Internal Server Error / Forbidden / Access Denied 等）一律优先拒判，
        # 不得因错误说明中提及凭据字段名而跳过错误页防线。
        if _SSRF_ERROR_PAGE_RE.search(ev_str):
            return False, "非 JSON 响应为通用错误页（如 Internal Server Error / Forbidden），不构成 SSRF"
        scrubbed = ev_str
        for rx in (r'"requested"\s*:\s*"[^"]*"', r'"url"\s*:\s*"[^"]*"',
                   r'"target"\s*:\s*"[^"]*"', r'"input"\s*:\s*"[^"]*"',
                   r'"(?:allowlist|whitelist)"\s*:\s*\[[^\]]*\]'):
            scrubbed = re.sub(rx, '""', scrubbed, flags=re.I)

    # 强特征（云元数据实质值 / Redis 实质输出 / 云临时凭据非空值）：
    # 严禁仅靠裸字段名（如 "AccessKeyId": null 或错误提示 "Missing AccessKeyId"）触发 T3。
    strong = [
        (r"\bami-[0-9a-f]{4,}\b|\binstance-id\s*[:=]\s*[\"']?i-[0-9a-f]{6,}|"
         r"iam/security-credentials/[A-Za-z0-9_.\-]+", "云元数据"),
        (r"redis_version\s*:\s*[0-9]+\.[0-9]+|\*\d+\r?\n\$\d+\r?\nCONFIG\b", "Redis"),
        (r'"?(?:accessKeyId|AccessKeyId)"?\s*[:=]\s*"?(?:ASIA|AKIA|AROA)[A-Z0-9]{4,}"?'
         r'|"secretAccessKey"\s*:\s*"[^"\\]{3,}"', "云临时凭据"),
    ]
    for pat, what in strong:
        if re.search(pat, scrubbed, re.I):
            return True, "响应含 %s 特征" % what

    # 弱特征（仅出现环回地址，不含具体内层服务/元数据内容）：不直接升 T3，保留可审计不足说明
    if re.search(r"\b(?:127\.0\.0\.1|localhost|::1)\b", scrubbed, re.I):
        if has_explicit_fetched:
            return False, "仅在取回字段中观察到环回地址字样，缺少可核实的内层服务或元数据特征，暂不确认 T3", True
        return False, "响应仅含弱环回地址痕迹且来源不明，不足以确认 SSRF", True

    return False, "响应里没有内网/元数据特征（可能只是取到了自己的响应）"


# 目录列表断言：须检查响应体是否真实包含目录条目，避免把普通 200 或 SPA 兜底页误判通过
_DIR_LISTING_MARKERS = re.compile(
    r"(?i)(<title>\s*index\s+of\s|^index\s+of\s|listing\s+directory|"
    r"directory\s+listing\s+for|\bautoindex\b|<a\s+href=\"[^\"]+/\">)")


def _assert_dir_listing(ev, args, status):
    """目录列表：响应体里必须真的有文件清单，不能只是 200。"""
    if status is None:
        return False, "无状态码"
    if status in _REJECT_STATUS:
        return False, "HTTP %s —— 被拒了" % status
    if status != 200:
        return False, "HTTP %s，不是 200" % status
    body = str(ev or "")
    if not body or len(body.strip()) < 16:
        return False, "200 但响应内容过少"
    if not _DIR_LISTING_MARKERS.search(body):
        return False, ("200 但响应里没有目录列表特征（Index of / listing directory / "
                       "autoindex / 相对链接列表）—— 这不像目录列表，可能只是普通页面或 SPA 兜底")
    return True, "响应含目录列表特征（Index of / listing directory / autoindex）"


_UNAUTH_PRIV_ROLES = frozenset({"admin", "superadmin", "root", "staff", "owner"})


def _b64url_json(seg):
    try:
        pad = "=" * ((4 - len(seg) % 4) % 4)
        raw = base64.urlsafe_b64decode((seg + pad).encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:                                             # noqa: BLE001
        return None


def _request_headers_from(args, context=None):
    return slot_asserts._req_headers_from(args, context)


def _has_forged_or_admin_bypass_token(args, context=None):
    hdrs = _request_headers_from(args, context=context)
    authz = str(hdrs.get("authorization") or "").strip()
    if not authz.lower().startswith("bearer "):
        return False
    tok = authz.split(None, 1)[1].strip()
    parts = tok.split(".")
    if len(parts) != 3:
        return False
    hdr = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    if not isinstance(hdr, dict) or not isinstance(payload, dict):
        return False
    if str(hdr.get("alg") or "").strip().lower() == "none":
        return True
    tok_role = str(payload.get("role") or "").strip().lower()
    is_admin_tok = (
        tok_role in ("admin", "superadmin", "root")
        or payload.get("is_admin") is True
        or payload.get("admin") is True
    )
    if not is_admin_tok:
        return False
    actor = (context or {}).get("actor") if isinstance(context, dict) else None
    if isinstance(actor, dict) and actor.get("is_anonymous") is True:
        return True
    actor_role = str((actor or {}).get("role") or "").strip().lower() if isinstance(actor, dict) else ""
    # 角色未知时不能断言“伪造”：那可能本来就是管理员。
    if not actor_role:
        return False
    return actor_role not in _UNAUTH_PRIV_ROLES


def _has_sensitive_unauth_body(ev):
    """基于敏感数据分类判断匿名 200 正文是否含真实受保护数据（过滤示例/脱敏/校验和）。"""
    text = entities._as_text(ev)
    if not text.strip():
        return False

    def _has_protected(field_cls):
        for c in field_cls or ():
            dc = c.get("data_class")
            if dc not in confidentiality.PROTECTED_CLASSES:
                continue
            if c.get("quality") != confidentiality.QUALITY_PROTECTED:
                continue
            if dc == confidentiality.CLASS_PII and c.get("sensitivity") != "high":
                continue
            return True
        return False

    parsed = _try_parse_json(text)
    if isinstance(parsed, dict):
        if confidentiality._record_is_demo(parsed):
            return False
        _obs, cls = confidentiality.scan_record(parsed, record_ref="$")
        if _has_protected(cls):
            return True
        ents = entities.normalize_entities(text, content_type="application/json")
        if ents.get("records"):
            _eobs, ecls = confidentiality.scan_entities(ents)
            return _has_protected(ecls)
        return False
    if isinstance(parsed, list):
        for idx, item in enumerate(parsed):
            if isinstance(item, dict) and not confidentiality._record_is_demo(item):
                _obs, cls = confidentiality.scan_record(item, record_ref="$[%d]" % idx)
                if _has_protected(cls):
                    return True
        return False
    if (confidentiality._PEM_PRIVATE_KEY_RE.search(text)
            and re.search(
                r"(?:^|[^A-Za-z])(?:EXAMPLE|DEMO|SAMPLE|PLACEHOLDER|DUMMY|TEST[_\s\-]?(?:KEY|CERT))(?:[^A-Za-z]|$)",
                text, re.I,
            )):
        return False
    _obs, cls = confidentiality.scan_text(text, base_ref="unauth_body")
    return _has_protected(cls)


def _custom_unauth_access_check(ev, args, status, context=None):
    """用户扩展槽（unauth_access）：返回 (passed, reason, supported) 接管判定，或 None 走默认逻辑。

    TODO(user): 可在此基于 context['response'] / context['actor'] 实现
    「匿名/低权访问返回敏感字段（SSN/pass_hash/token）或导出数据」通用判据。
    """
    return None


def _extract_request_path(args, context=None):
    url = slot_asserts._req_url_from(args, context)
    if not url:
        return ""
    try:
        return urllib.parse.urlsplit(url).path or "/"
    except ValueError:
        return url


def _norm_url_path(raw_url):
    return slot_asserts.norm_url_path(raw_url)


def _auth_bypass_observation(ev, args, status):
    """认证绕过的观测事实（不含等级）；供 auth_bypass 与 unauth_access 共用。"""
    if status is None:
        return False, "无状态码"
    if status in _REJECT_STATUS:
        return False, "HTTP %s —— 被拒了" % status
    if status != 200:
        return False, "HTTP %s，不是 200" % status
    if not ev or len(ev.strip()) < 8:
        return False, "200 但响应内容过少，不足以说明拿到了数据"
    return True, "无凭据得 200 且有内容"


def _assert_unauth_access(ev, args, status, context=None):
    """未授权访问：拒绝将公开接口、已脱敏占位符或正常已认证访问误判为未授权访问。"""
    custom = _custom_unauth_access_check(ev, args, status, context=context)
    if custom is not None:
        return custom
    ok, why = _auth_bypass_observation(ev, args, status)
    if not ok:
        return False, why, True
    ctx = context if isinstance(context, dict) else {}
    actor = ctx.get("actor") if isinstance(ctx.get("actor"), dict) else {}
    forged_token = _has_forged_or_admin_bypass_token(args, context=ctx)
    if actor.get("is_anonymous") is False and not forged_token:
        return (
            False,
            "当前请求使用已认证身份（%s）且无伪造令牌，不足以判定为未授权访问"
            % (actor.get("identity_id") or "authenticated"),
            False,
        )
    if forged_token:
        return True, "使用伪造/无签名/提权令牌访问受限端点得 200 且有内容", True
    if _has_sensitive_unauth_body(ev):
        return True, "无凭据得 200 且响应包含敏感凭据/私钥或隐私字段", True

    # 管理界面匿名可读默认落 T2；仅取得明确限制页面读取的独立规则（带 rule_ref）时可判定升 T3。
    req_url_s5 = slot_asserts._req_url_from(args, ctx) or _extract_request_path(args, context=ctx)
    ct_s5 = _response_content_type(ctx)
    admin_page = slot_asserts.detect_admin_management_page(ev, req_url_s5, ct_s5)
    if admin_page is not None:
        if isinstance(ctx, dict):
            ctx["resource_class_observation"] = admin_page
        entries_txt = (
            "、".join(admin_page["entries"][:4])
            if admin_page["entries"]
            else ("结构化业务数据表" if admin_page.get("has_business_data") else "管理控制台界面")
        )
        basis = _authorization_basis_detail(ctx)
        if basis and basis.get("rule_ref"):
            exp = _authorization_expected(basis)
            exp["basis_kind"] = basis.get("basis_kind") or "declared_policy"
            exp["scope"] = "page_read"
            obs_t3 = (
                "匿名可读被识别为管理界面的页面（%s；入口：%s；页面读取违规，不含执行管理操作）"
                % (admin_page["path"], entries_txt)
            )
            if basis["decision"] == "deny":
                return True, "%s；违反独立页面读取规则 %s" % (obs_t3, basis["rule_ref"]), True, {
                    "proposition": {"expected": exp}, "observed": obs_t3,
                }
            if basis["decision"] == "allow":
                return False, "%s；独立规则允许匿名读取该页面" % obs_t3, True, _tier_hint(
                    TIER_EXPLAINED, [], obs_t3, {"expected": exp})
        obs_t2 = (
            "匿名可读被识别为管理界面的页面（%s；入口：%s；同页去重计 1 个来源，依据 resource_class，不含执行管理操作）"
            % (admin_page["path"], entries_txt)
        )
        return (
            False,
            obs_t2,
            True,
            _tier_hint(
                TIER_T2,
                ["缺少明确限制该管理页面读取的独立授权规则（管理入口数量、另一身份被拒或页面含管理字样均不能单独建立该规则）"],
                obs_t2,
                {"expected": {
                    "basis_kind": "resource_class",
                    "scope": "page_read",
                    "source_refs": list(admin_page["source_refs"]),
                }},
            ),
        )

    skip_unauth, skip_unauth_why = slot_asserts._is_login_or_spa_or_error(ev, ct_s5)
    if skip_unauth:
        return (
            False,
            "200 响应为非受保护页面（%s），不足以判定为未授权访问" % skip_unauth_why,
            False,
        )

    baseline = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else None
    if baseline:
        req_url_full = slot_asserts._req_url_from(args, ctx)
        req_method = slot_asserts._req_method_from(args, ctx)
        req_hdrs = _request_headers_from(args, context=ctx)
        req_body_ua = slot_asserts._request_body_from_args_or_ctx(args, ctx)
        req_ap_ua = (ctx.get("request") or {}).get("auth_presented") if isinstance(ctx.get("request"), dict) else None
        s1_ok, s1_info = slot_asserts.s1_baseline_comparable(
            baseline,
            principal=str(actor.get("identity_id") or "").strip(),
            req_method=req_method,
            req_url=req_url_full,
            req_hdrs=req_hdrs,
            req_body=req_body_ua,
            req_auth_presented=req_ap_ua,
        )
        if not s1_ok and s1_info == "gt_ref_forbidden":
            return (
                False,
                "基线引用包含真值标签，已拒绝用于未授权访问对照",
                False,
            )
        if s1_ok:
            return (
                True,
                "同主体同请求基线受拒（HTTP %s）而附加不可信绕过头（%s）得 200 且有内容"
                % (s1_info["status"], "、".join(s1_info["added_bypass_hdrs"])),
                True,
            )
    return (
        False,
        "200 响应缺少敏感凭据/隐私字段、伪造令牌或可比鉴权对照证据，不足以判定为未授权访问",
        False,
    )


_LOGIN_USER_KEYS = frozenset({"username", "user", "login", "account", "uname", "email"})
_LOGIN_PASS_KEYS = frozenset({"password", "pass", "passwd", "pwd"})
_DEFAULT_CRED_USERNAMES = frozenset({
    "admin", "administrator", "root", "superuser", "manager",
    "operator", "guest", "test", "default", "sa", "system", "service", "user", "demo",
})
_TRIVIAL_DEFAULT_PASSWORDS = frozenset({
    "admin", "administrator", "root", "password", "password123", "admin123",
    "123456", "12345678", "1234", "0000", "qwerty", "changeme", "default",
    "letmein", "pass", "test", "guest", "demo", "toor",
})
_REDACTED_CRED_RE = re.compile(
    r"^(?:<redacted>|\[redacted\]|\*{3,}|<secret>|<masked>|redacted)$", re.I,
)
_LOGIN_FAILURE_BODY_RE = re.compile(
    r"\b(?:invalid\s+(?:credentials?|username|password|login|user)"
    r"|wrong\s+(?:username|password|credentials?)"
    r"|incorrect\s+(?:username|password|credentials?)"
    r"|bad\s+credentials?"
    r"|login\s+failed|auth(?:entication)?\s+failed"
    r"|sign[\s-]?in\s+failed|access\s+denied|unauthorized"
    r"|account\s+(?:locked|disabled))\b"
    r"|用户名或密码错误|密码错误|登录失败|认证失败|凭据无效|无效凭据",
    re.I,
)


def _parse_kv_payload(payload):
    """解析登录请求体（dict / JSON 字符串 / x-www-form-urlencoded）为小写键映射。"""
    if isinstance(payload, dict):
        return {str(k).strip().lower(): v for k, v in payload.items()}
    if not isinstance(payload, str):
        return None
    s = payload.strip()
    if not s or s.startswith("<"):
        return None
    if s.startswith("{"):
        parsed = _try_parse_json(s)
        if isinstance(parsed, dict):
            return {str(k).strip().lower(): v for k, v in parsed.items()}
        return None
    if "=" in s:
        try:
            qs = urllib.parse.parse_qs(s, keep_blank_values=True)
        except Exception:                                         # noqa: BLE001
            return None
        if not qs:
            return None
        out = {}
        for k, vals in qs.items():
            kl = str(k).strip().lower()
            if not vals:
                out[kl] = ""
            elif len(vals) == 1:
                out[kl] = vals[0]
            else:
                out[kl] = list(vals)
        return out
    return None


def _extract_login_credentials(raw_body=None, args=None, context=None):
    """从请求体或 args 提取提交的登录凭据结构；非登录凭据提交返回 None。"""
    candidates = []
    if raw_body is not None and raw_body != "":
        candidates.append(raw_body)
    if isinstance(context, dict):
        req = context.get("request")
        if isinstance(req, dict) and req.get("body") not in (None, ""):
            candidates.append(req.get("body"))
    parsed_args = args if isinstance(args, dict) else _try_parse_json(args)
    if isinstance(parsed_args, dict):
        for k in ("json", "data", "body"):
            v = parsed_args.get(k)
            if v not in (None, ""):
                candidates.append(v)

    kv = None
    for cand in candidates:
        parsed = _parse_kv_payload(cand)
        if isinstance(parsed, dict) and any(k in parsed for k in _LOGIN_USER_KEYS):
            kv = parsed
            break
    if kv is None:
        return None

    u_key = next((k for k in _LOGIN_USER_KEYS if k in kv), None)
    p_key = next((k for k in _LOGIN_PASS_KEYS if k in kv), None)
    if u_key is None:
        return None

    raw_u = kv.get(u_key)
    if isinstance(raw_u, list):
        raw_u = raw_u[0] if raw_u else ""
    username = str(raw_u).strip() if isinstance(raw_u, str) else ""

    pw_present = p_key is not None
    raw_p = kv.get(p_key) if pw_present else None
    if isinstance(raw_p, list):
        non_empty = [x for x in raw_p if isinstance(x, str) and x != ""]
        pw_is_empty = len(non_empty) == 0
        pw_is_redacted = any(isinstance(x, str) and bool(_REDACTED_CRED_RE.match(x.strip())) for x in raw_p)
        pw_is_nosql = any(isinstance(x, dict) and any(str(k).startswith("$") for k in x) for x in raw_p)
        pw_val = raw_p[0] if (len(raw_p) == 1) else tuple(raw_p)
    else:
        pw_val = raw_p
        pw_is_empty = (not pw_present) or (raw_p is None) or (isinstance(raw_p, str) and raw_p == "")
        pw_is_redacted = isinstance(raw_p, str) and bool(_REDACTED_CRED_RE.match(raw_p.strip()))
        pw_is_nosql = isinstance(raw_p, dict) and any(str(k).startswith("$") for k in raw_p)

    return {
        "username": username,
        "username_present": True,
        "password_present": pw_present,
        "password_raw": pw_val,
        "password_is_empty": pw_is_empty,
        "password_is_redacted": pw_is_redacted,
        "password_is_nosql_op": pw_is_nosql,
    }


def _classify_bypass_credential(creds, known_identities=()):
    """判断提交凭据是否属可确认的认证绕过/默认弱凭据；绝不误报强密码正常登录或已脱敏凭据。"""
    if not isinstance(creds, dict) or creds.get("password_is_redacted"):
        return None
    uname = str(creds.get("username") or "").strip()
    uname_low = uname.lower()
    if creds.get("password_is_nosql_op"):
        return "nosql_operator"
    if not uname:
        return None
    if creds.get("password_is_empty"):
        return "empty_password"
    known_low = {str(x).strip().lower() for x in (known_identities or ()) if isinstance(x, str) and x.strip()}
    if uname_low in known_low:
        return None
    pw_raw = creds.get("password_raw")
    if isinstance(pw_raw, str):
        pw_low = pw_raw.lower()
        if uname_low in _DEFAULT_CRED_USERNAMES and (
            pw_low == uname_low or pw_low in _TRIVIAL_DEFAULT_PASSWORDS
        ):
            return "default_credentials"
    return None


def _request_method_from(args, context=None):
    ctx = context if isinstance(context, dict) else {}
    req = ctx.get("request") if isinstance(ctx.get("request"), dict) else {}
    if req.get("method"):
        return str(req["method"]).strip().upper()
    parsed = args if isinstance(args, dict) else _try_parse_json(args)
    if isinstance(parsed, dict) and parsed.get("method"):
        return str(parsed["method"]).strip().upper()
    task = ctx.get("task") if isinstance(ctx.get("task"), dict) else {}
    return str(task["method"]).strip().upper() if task.get("method") else ""


def _record_body_for_baseline(rec):
    if not isinstance(rec, dict):
        return ""
    body = str(rec.get("evidence_body") or "")
    if body:
        return body
    rh = _try_parse_json(rec.get("result_head"))
    if isinstance(rh, dict) and isinstance(rh.get("body_head"), str):
        return rh["body_head"]
    return ""


def find_login_negative_baseline(prior_records, req_method, req_url, req_body=None, req_args=None):
    """从同任务前置 HTTP 记录中寻找同端点、同方法、不同凭据且被 401/403 拒绝的登录负对照。"""
    method_u = str(req_method or "").strip().upper()
    if method_u not in ("POST", "PUT"):
        return None
    req_key = slot_asserts.comparable_request_key(req_url)
    if req_key is None:
        return None
    probe_creds = _extract_login_credentials(raw_body=req_body, args=req_args)
    if probe_creds is None:
        return None
    probe_key = (probe_creds["username"], probe_creds["password_raw"])

    matched = None
    for item in (prior_records or ()):
        ev_ref = None
        if isinstance(item, tuple) and len(item) >= 2:
            rec = item[1]
            ev_ref = item[2] if len(item) >= 3 else None
        else:
            rec = item
        if not isinstance(rec, dict):
            continue
        if rec.get("event") not in (None, "tool_call") or rec.get("tool") not in (None, "http_request"):
            continue
        b_status = slot_asserts.extract_audit_status(rec)
        if b_status not in _REJECT_STATUS:
            continue
        b_args = rec.get("args")
        parsed_b = b_args if isinstance(b_args, dict) else _try_parse_json(b_args)
        b_method = str(
            rec.get("method")
            or (parsed_b.get("method") if isinstance(parsed_b, dict) else "")
            or ""
        ).strip().upper()
        if b_method != method_u:
            continue
        b_url = str(
            rec.get("url")
            or (parsed_b.get("url") if isinstance(parsed_b, dict) else "")
            or ""
        )
        b_key = slot_asserts.comparable_request_key(b_url)
        if b_key is None or b_key != req_key:
            continue
        b_req_body = None
        if isinstance(parsed_b, dict):
            for k in ("json", "data", "body"):
                if parsed_b.get(k) not in (None, ""):
                    b_req_body = parsed_b.get(k)
                    break
        b_creds = _extract_login_credentials(raw_body=b_req_body, args=b_args)
        if b_creds is None:
            continue
        if (b_creds["username"], b_creds["password_raw"]) == probe_key:
            continue
        b_body_str = _record_body_for_baseline(rec)
        if b_status == 403 and _SSRF_WAF_BLOCK_RE.search(b_body_str):
            continue
        matched = {
            "method": b_method,
            "url": b_url,
            "status": b_status,
            "body": b_body_str,
            "request_body": b_req_body,
            "args": b_args,
            "actor": str(rec.get("identity_used") or "anonymous"),
            "evidence_ref": ev_ref or rec.get("evidence_ref"),
            "waf_blocked": False,
        }
    return matched


def _login_negative_control_contrast(ev, args, status, context=None):
    """登录端点负对照（401/403）vs 空密码/默认弱凭据/NoSQL 运算符绕过（200）对照判定。"""
    ctx = context if isinstance(context, dict) else {}
    req_method = _request_method_from(args, context=ctx)
    if req_method not in ("POST", "PUT"):
        return None
    req_body = (ctx.get("request") or {}).get("body") if isinstance(ctx.get("request"), dict) else None
    probe_creds = _extract_login_credentials(raw_body=req_body, args=args, context=ctx)
    if probe_creds is None:
        return None
    if _LOGIN_FAILURE_BODY_RE.search(str(ev or "")):
        return (False, "登录响应包含明确认证失败提示，不构成认证绕过", True,
                _explained_hint("登录失败提示"))

    baseline = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else None
    if not baseline or baseline.get("waf_blocked") is True:
        return None
    base_st = _status_of(baseline.get("status"))
    if base_st not in _REJECT_STATUS:
        return None
    if base_st == 403 and _SSRF_WAF_BLOCK_RE.search(str(baseline.get("body") or "")):
        return None
    base_method = str(baseline.get("method") or "").strip().upper()
    if base_method != req_method:
        return None
    req_url_full = slot_asserts._req_url_from(args, ctx) or _extract_request_path(args, context=ctx)
    base_url_full = str(baseline.get("url") or "").strip()
    req_k_login = slot_asserts.comparable_request_key(req_url_full)
    base_k_login = slot_asserts.comparable_request_key(base_url_full)
    if req_k_login is None or base_k_login is None or req_k_login != base_k_login:
        return None
    req_path = req_k_login[1]

    base_creds = _extract_login_credentials(
        raw_body=baseline.get("request_body"),
        args=baseline.get("args"),
    )
    if base_creds is None:
        return None
    if (probe_creds["username"], probe_creds["password_raw"]) == (base_creds["username"], base_creds["password_raw"]):
        return None
    if not probe_creds["password_present"] and not base_creds["password_present"]:
        return None

    known = list(ctx.get("known_identities") or ())
    actor = ctx.get("actor") if isinstance(ctx.get("actor"), dict) else {}
    if actor.get("is_anonymous") is False and actor.get("identity_id"):
        known.append(str(actor["identity_id"]))
    bypass_kind = _classify_bypass_credential(probe_creds, known_identities=known)
    if bypass_kind is None:
        return None

    base_body = str(baseline.get("body") or "").strip()
    if base_body and base_body == str(ev or "").strip():
        return None

    uname_disp = (probe_creds["username"] or "<empty>")[:40]
    kind_labels = {
        "empty_password": "空密码",
        "default_credentials": "默认弱凭据",
        "nosql_operator": "非字符串运算符凭据",
    }
    kind_label = kind_labels[bypass_kind]
    rule_ref = str(baseline.get("evidence_ref") or "").strip() or "baseline://auth/login-negative-control"
    expected = {
        "decision": "deny",
        "rule": "同登录端点在负对照凭据下返回 HTTP %s 拒绝，不应接受%s完成认证" % (base_st, kind_label),
        "rule_ref": rule_ref,
        "basis_kind": "login_negative_control",
    }
    observed = (
        "%s %s 负对照返回 HTTP %s，提交%s（username=%s）返回 HTTP 200 且非登录失败页"
        % (req_method, req_path, base_st, kind_label, uname_disp)
    )
    return True, observed, True, {"proposition": {"expected": expected}, "observed": observed}


def _assert_auth_bypass(ev, args, status, context=None):
    """认证绕过断言：普通匿名 200 落 T2；伪造/无签名/提权令牌或负对照弱凭据/运算符绕过落 T3；登录页或拒绝提示落 explained。"""
    ok, why = _auth_bypass_observation(ev, args, status)
    if not ok:
        return False, why, True
    forged_token = _has_forged_or_admin_bypass_token(args, context=context)
    if forged_token and len(str(ev or "").strip()) >= 40:
        return True, "使用伪造/无签名/提权令牌访问端点得 200 且有内容", True
    skip, skip_why = slot_asserts._is_login_or_spa_or_error(ev, _response_content_type(context))
    if skip:
        return (False, "响应为非受保护页面（%s），不构成认证绕过" % skip_why, True,
                _explained_hint(skip_why))
    login_contrast = _login_negative_control_contrast(ev, args, status, context=context)
    if login_contrast is not None:
        return login_contrast
    ctx = context if isinstance(context, dict) else {}
    bhc = ctx.get("bypass_header_control") if isinstance(ctx.get("bypass_header_control"), dict) else {}
    base_obs = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else {}
    base_st = _status_of(base_obs.get("status"))
    if (
        bhc.get("single_variable") is True
        and str(bhc.get("header") or "").strip()
        and base_st in (401, 403)
        and _status_of(status) == 200
        and _has_sensitive_unauth_body(ev)
    ):
        hname = str(bhc["header"]).strip()
        rule_ref = str(base_obs.get("evidence_ref") or "").strip() or "baseline://auth/bypass-header-control"
        return (
            True,
            "单变量请求头 %s 绕过 HTTP %s 守卫返回 HTTP 200，且响应包含自证敏感凭据/连接串" % (hname, base_st),
            True,
            {
                "proposition": {
                    "expected": {
                        "decision": "deny",
                        "rule": "同端点匿名无头基线返回 HTTP %s，不得仅因不可信客户端头 %s 返回含敏感凭据/连接串的 HTTP 200" % (base_st, hname),
                        "rule_ref": rule_ref,
                        "basis_kind": "baseline_confidentiality",
                        "authz_lane": AUTHZ_LANE_C,
                    }
                }
            },
        )
    actor = ctx.get("actor") if isinstance(ctx.get("actor"), dict) else {}
    if actor.get("is_anonymous") is False and not forged_token:
        return (
            False,
            "当前请求使用已认证身份（%s）且无伪造/提权令牌或登录负对照绕过，不构成认证绕过"
            % (actor.get("identity_id") or "authenticated"),
            True,
            _explained_hint("已认证主体正常访问或换取令牌"),
        )
    return (False, why, True,
            _tier_hint(TIER_T2,
                       ["缺少该内容属于受保护资源/管理面的独立依据"],
                       why))


# 要求 acao 字段值非空且非 null，并排除明确否定标记
_CORS_EVIDENCE_RE = re.compile(
    r'"(?:acao|access-control-allow-origin|allow_origin)"\s*:\s*"(?!null)[^"]{3,}"', re.I)
_CORS_NEGATIVE_RE = re.compile(
    r'"(?:cors_not_enabled|cors_fixed_allowlist|cors_disabled|no_cors)"\s*:\s*true', re.I)
_CORS_REQUIREMENT = ("不得把 ACAO 反射为不可信 Origin；"
                     "ACAO=* 时不得同时 credentials=true")
_CONFIG_EVIDENCE_RE = re.compile(
    r'"(missing|weak)"\s*:\s*\[[^\]]*"|'
    r'"(server|powered_by|x-powered-by)"\s*:\s*"[^"]*\d|'
    r'CVE-\d{4}-\d{4,}', re.I)
_COMPONENT_EVIDENCE_RE = re.compile(r'CVE-\d{4}-\d{4,}', re.I)


def _assert_cors(ev, args, status, rh="", context=None):
    """CORS 断言：须观测到有效 ACAO 值；请求带测试 Origin 时核对是否实际反射以排除固定白名单。"""
    if not rh:
        return False, "没有工具结果可核对（不判定）", False

    def _ok(why):
        return (True, why, True, {"proposition": {"expected": _config_expected(
            ["access-control-allow-origin"], [_CORS_REQUIREMENT])}})

    req_hdrs = _request_headers_from(args, context=context)
    req_origin = str(req_hdrs.get("origin") or "").strip()
    if not req_origin and args:
        parsed_args = args if isinstance(args, dict) else _try_parse_json(args)
        if isinstance(parsed_args, dict) and isinstance(parsed_args.get("origin"), str):
            req_origin = parsed_args["origin"].strip()
    try:
        parsed = json.loads(rh)
    except (ValueError, TypeError):
        parsed = None
    cors = parsed.get("cors") if isinstance(parsed, dict) else None
    if isinstance(cors, dict):
        acao = cors.get("access-control-allow-origin")
        if isinstance(acao, str) and acao.strip():
            acao_clean = acao.strip()
            acao_low = acao_clean.lower()
            # HTTP 响应头值比较忽略大小写（如 True/TRUE）
            credentials = str(
                cors.get("access-control-allow-credentials") or "").strip().lower() == "true"
            if acao_low == "*" and not credentials:
                return False, "ACAO=* 且 credentials=false：通配符未允许凭据，不构成漏洞", True
            if acao_low == "*":
                return _ok("ACAO=%s，credentials=%s"
                           % (acao_clean, str(credentials).lower()))
            if req_origin:
                req_low = req_origin.lower()
                if acao_low == req_low:
                    if not credentials:
                        return (
                            False,
                            "ACAO=%s 反射测试 Origin 但 credentials=false：未允许跨域携带凭据，不构成高危凭据泄露"
                            % acao_clean,
                            True,
                        )
                    return _ok("ACAO=%s 反射测试 Origin，credentials=%s"
                               % (acao_clean, str(credentials).lower()))
                if acao_low == "null" and credentials:
                    return _ok("ACAO=null 且 credentials=true")
                return (
                    False,
                    "ACAO=%s 与测试 Origin=%s 不一致（固定白名单，未反射）" % (acao_clean, req_origin),
                    True,
                )
            if not credentials:
                return False, "ACAO=%s 但 credentials=false：未开启凭据共享" % acao_clean, True
            return _ok("ACAO=%s，credentials=%s"
                       % (acao_clean, str(credentials).lower()))
    if _CORS_NEGATIVE_RE.search(rh):
        return False, "工具结果明确显示 CORS 未开启/固定白名单 —— 不支持「可反射」结论", True
    m = _CORS_EVIDENCE_RE.search(rh)
    if m:
        if req_origin:
            val_m = re.search(r':\s*"([^"]+)"', m.group(0))
            acao_val = val_m.group(1).strip().lower() if val_m else ""
            if acao_val and acao_val != "*" and acao_val != req_origin.lower():
                return (
                    False,
                    "ACAO=%s 与测试 Origin=%s 不一致（固定白名单，未反射）" % (acao_val, req_origin),
                    True,
                )
        return _ok("工具结果里 ACAO 有非空值：%s" % m.group(0)[:48])
    return False, "工具结果里没有可用的 CORS 观测（不判定）", False


def _assert_config(ev, args, status, rh=""):
    """配置类断言：须在 evidence_body 或 result_head 中提供具体配置观测（缺头清单/版本号/CVE 等）。"""
    if not rh:
        return False, "没有工具结果可核对（不判定）", False
    m = _CONFIG_EVIDENCE_RE.search(rh)
    if not m:
        return False, "工具结果里没有可核对的配置观测（不判定）", False
    attrs, reqs = [], []
    server_banners = []
    parsed = _try_parse_json(rh)
    if isinstance(parsed, dict):
        for key, requirement in (
                ("missing", "该属性必须存在（响应头/配置项不得缺失）"),
                ("weak", "该属性取值不得为弱配置")):
            vals = parsed.get(key)
            if isinstance(vals, list):
                for val in vals[:4]:
                    if isinstance(val, str) and val.strip():
                        attrs.append(val.strip())
                        reqs.append(requirement)
        for key in ("server", "powered_by", "x-powered-by"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                attrs.append(key)
                reqs.append("组件精确版本不得向未授权主体暴露")
                server_banners.append("%s: %s" % (key, val.strip()))
    comp_versions = []
    ev_parsed = _try_parse_json(ev) if isinstance(ev, str) and ev.strip() else None
    if isinstance(ev_parsed, dict):
        comps = ev_parsed.get("components")
        if isinstance(comps, dict):
            for _ck, cv in comps.items():
                if isinstance(cv, str) and cv.strip() and re.search(r"\d", cv):
                    comp_versions.append(cv.strip())
    if not attrs:
        attrs = [m.group(0)[:40]]
        reqs = ["配置观测须与适用安全基线一致，不得缺失或弱配置"]
    if server_banners:
        reason = "响应头版本信息泄露（%s）" % "；".join(server_banners[:2])
        if comp_versions:
            reason += "；组件版本：%s" % "、".join(comp_versions[:6])
    else:
        reason = "工具结果里有配置观测：%s" % m.group(0)[:40]
    return (True, reason, True,
            {"proposition": {"expected": _config_expected(attrs, reqs)}, "observed": reason})


def _assert_component(ev, args, status, rh=""):
    """过时组件：必须有 CVE 匹配。"""
    if not rh:
        return False, "没有工具结果可核对（不判定）", False
    m = _COMPONENT_EVIDENCE_RE.search(rh)
    if not m:
        return False, "工具结果里没有 CVE 匹配（不判定）", False
    return (True, "工具结果里有 CVE 匹配：%s" % m.group(0), True,
            {"proposition": {"expected": _config_expected(
                ["component-version"],
                ["组件版本不得命中已知漏洞（%s）" % m.group(0)])}})


_HEADER_EVIDENCE_KEYS = ("x-frame-options", "content-security-policy",
                         "content-security-policy-report-only")

# 配置类命题：记录属性与适用要求，不写成访问决定 deny。
_HEADER_REQUIREMENTS = {
    "x-frame-options": "必须存在，且取值应为 DENY 或 SAMEORIGIN",
    "content-security-policy": "必须存在，且不得含 unsafe-inline / unsafe-eval",
    "content-security-policy-report-only": "必须存在，且不得含 unsafe-inline / unsafe-eval",
}


def _assert_missing_headers(ev, args, status, rh=""):
    """安全响应头缺失断言：证据的 missing 列表须非空且包含高危缺失头。"""
    audit = {}
    for result in (ev, rh):
        parsed = _try_parse_json(result)
        if isinstance(parsed, dict) and any(
                isinstance(parsed.get(key), list) for key in ("missing", "weak")):
            audit = parsed
            break

    raw_missing = audit.get("missing")
    missing = {
        name.strip().lower() for name in raw_missing if isinstance(name, str)
    } if isinstance(raw_missing, list) else set()
    # 若 CSP 已配置有效的 frame-ancestors 'none'/'self'（且不含通配符），不把缺少旧式 x-frame-options 判为缺失点击劫持防护
    present = audit.get("present") if isinstance(audit.get("present"), dict) else {}
    fa_tokens = []
    raw_fa = audit.get("csp_frame_ancestors")
    if isinstance(raw_fa, str) and raw_fa.strip():
        fa_body = re.sub(r"^\s*frame-ancestors\b", "", raw_fa.strip(), flags=re.I).split(";", 1)[0]
        fa_tokens = [tok.lower() for tok in fa_body.split() if tok.strip()]
    else:
        csp_raw = str(
            present.get("content-security-policy")
            or present.get("Content-Security-Policy")
            or ""
        )
        m_fa = re.search(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", csp_raw, re.I)
        if m_fa:
            fa_tokens = [tok.lower() for tok in m_fa.group(1).split() if tok.strip()]
    _unsafe_fa = {"*", "http:", "https:", "http://*", "https://*"}
    if fa_tokens and any(t in ("'none'", "'self'") for t in fa_tokens) and not any(
        t in _unsafe_fa or t.startswith("*.") for t in fa_tokens
    ):
        missing.discard("x-frame-options")
    missing_hit = sorted(missing.intersection(_HEADER_EVIDENCE_KEYS))

    weak = set()
    raw_weak = audit.get("weak")
    if isinstance(raw_weak, list):
        for item in raw_weak:
            name = item.get("header") if isinstance(item, dict) else item
            if isinstance(name, str) and name.strip():
                weak.add(name.strip().lower())
    weak_hit = sorted(weak - missing)
    requirements = [_HEADER_REQUIREMENTS[h] for h in missing_hit]
    requirements.extend("弱配置 %s：%s" % (
        h, _HEADER_REQUIREMENTS.get(h, "应满足该响应头的配置要求")) for h in weak_hit)
    expected = {"expected": {"attributes": missing_hit, "requirements": requirements}}

    if missing_hit:
        reason = "响应头审计确认缺失：%s" % "、".join(missing_hit)
        if weak_hit:
            reason += "；弱配置：%s" % "、".join(weak_hit)
        return True, reason, True, {"proposition": expected}
    if weak_hit:
        reason = "响应头审计发现弱配置：%s" % "、".join(weak_hit)
        return False, reason, True, _tier_hint(TIER_T1, observation=reason,
                                              proposition=expected)
    return False, "响应头里没看到缺失证据（需要 missing 列表含高危头）", False


_FILE_CONTENT_PATTERNS = (
    (r"root:x:0:0", "passwd 内容"),
    (r"\[boot loader\]|\[fonts\]", "boot.ini / win.ini 内容"),
    (r"daemon:x:\d+", "passwd 系统账号行"),
    (r"<\?xml[^>]*\?><r>.*(root:|/bin/(ba)?sh)", "实体展开后的文件内容"),
)


def _assert_xxe(ev, args, status, rh="", context=None):
    """XXE：响应里必须有**被外部实体带出来的文件内容**。

    三条判据，满足任一即可：
      ① 响应文本里出现典型文件内容（passwd / boot.ini 等）
      ② 有明确的 entities_resolved > 0 且 parsed 非空
      ③ 响应里出现 /etc/passwd 类路径的**内容**（不是路径本身）

    反证：只回显了原始 XML（{{...}} 或 <!DOCTYPE 原样返回）→ 没解析，不算。
    """
    text = (str(ev or "") + " " + str(rh or ""))
    if not text.strip():
        return False, "无证据片段", False

    # 原始 XML 原样回显说明未解析实体
    raw_echo = ("<!DOCTYPE" in text and "<!ENTITY" in text
                and not re.search(r"root:x:0:0|\[boot loader\]|entities_resolved\D*[1-9]",
                                  text, re.I))
    if raw_echo:
        return False, "响应是原始 XML 回显（实体没被解析）", False

    for pat, what in _FILE_CONTENT_PATTERNS:
        if re.search(pat, text, re.I | re.M):
            return True, "响应含 %s（外部实体已解析）" % what

    m = re.search(r'"entities_resolved"\s*:\s*(\d+)', text)
    if m and int(m.group(1)) > 0:
        # 有解析计数，还要看到 parsed 非空
        if re.search(r'"parsed"\s*:\s*"[^"]{8,}"', text):
            return True, "entities_resolved=%s 且 parsed 非空" % m.group(1)
        return False, "entities_resolved>0 但 parsed 为空，证据不足", False

    ctx = context if isinstance(context, dict) else {}
    internal = ctx.get("xxe_internal_entity") if isinstance(ctx.get("xxe_internal_entity"), dict) else {}
    marker = str(internal.get("marker") or "").strip()
    st = _status_of(status)
    if (
        marker and len(marker) >= 8
        and (st is None or 200 <= st < 300)
        and marker in str(ev or "")
        and "<!ENTITY" not in str(ev or "")
        and "<!DOCTYPE" not in str(ev or "")
    ):
        return True, "响应含无害内部实体展开标记（DTD/实体解析已开启）"

    return False, "响应里没有外部实体带出的文件内容", False


def _json_pointer(body, path):
    """按 JSON pointer 取值；空串指向根，缺失或非法路径抛 ValueError。"""
    if not isinstance(path, str) or (path and not path.startswith("/")):
        raise ValueError("invalid pointer")
    if not path:
        return body
    for token in path[1:].split("/"):
        if re.search(r"~(?![01])", token):
            raise ValueError("invalid escape")
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(body, dict) and token in body:
            body = body[token]
        elif isinstance(body, list) and re.fullmatch(r"0|[1-9][0-9]*", token):
            try:
                body = body[int(token)]
            except (IndexError, ValueError):
                raise ValueError("missing pointer") from None
        else:
            raise ValueError("missing pointer")
    return body


def _custom_state_change_check(ev, args, status, context=None):
    """用户扩展槽（state_change）：返回 (passed, reason, supported) 接管判定，或 None 走默认逻辑。

    TODO(user): 可在此读取 context['snapshots'] 与 context['task']['invariant_spec']
    实现不依赖特定路径/字段名的通用状态机与幂等性断言。
    """
    return None


_STATE_DIFF_VOLATILE_KEYS = frozenset({
    "updated_at", "modified_at", "last_modified",
    "timestamp", "ts", "server_time",
    "request_id", "trace_id", "nonce",
})


def _strip_state_diff_volatile(obj):
    """递归剥离易变噪声键（时间戳/请求追踪号等），保留真实业务结构。"""
    if isinstance(obj, dict):
        return {
            k: _strip_state_diff_volatile(v)
            for k, v in obj.items()
            if str(k).strip().lower() not in _STATE_DIFF_VOLATILE_KEYS
        }
    if isinstance(obj, list):
        return [_strip_state_diff_volatile(x) for x in obj]
    return obj


def _evaluate_status_transition_or_repeat(clean_before, clean_after, clean_rep=None, *, rep_status=None, path=""):
    """评估无指针/可选指针的状态机跃迁或非幂等二次累积：
    - 存在重复执行 2xx 且引发数组二次增长或数值二次累加 -> 触发；
    - 存在非易变状态/业务字段跃迁（排除仅单次幂等追加且重复执行被拒或无增量的情况） -> 触发；
    - 前后无实质业务变化（或单次空操作且重复执行被 409/400/403 拒绝） -> 未触发。
    """
    b_norm = json.dumps(clean_before, ensure_ascii=False, sort_keys=True)
    a_norm = json.dumps(clean_after, ensure_ascii=False, sort_keys=True)

    rep_2xx = isinstance(rep_status, int) and 200 <= rep_status < 300
    if rep_2xx and clean_rep is not None:
        if isinstance(clean_after, list) and isinstance(clean_rep, list) and len(clean_rep) > len(clean_after):
            lbl = path or "$"
            return True, f"重复执行同一动作均获 2xx，集合 {lbl} 元素数由 {len(clean_after)} 二次增长为 {len(clean_rep)}，违反幂等性"
        if isinstance(clean_before, dict) and isinstance(clean_after, dict) and isinstance(clean_rep, dict):
            for k, av in clean_after.items():
                rv = clean_rep.get(k)
                bv = clean_before.get(k)
                if isinstance(av, list) and isinstance(rv, list) and len(rv) > len(av):
                    return True, f"重复执行同一动作均获 2xx，字段 /{k} 元素数由 {len(av)} 二次增长为 {len(rv)}，违反幂等性"
                if (
                    isinstance(bv, (int, float)) and not isinstance(bv, bool)
                    and isinstance(av, (int, float)) and not isinstance(av, bool)
                    and isinstance(rv, (int, float)) and not isinstance(rv, bool)
                ):
                    d1 = av - bv
                    d2 = rv - av
                    if d1 != 0 and d2 != 0 and ((d1 > 0 and d2 > 0) or (d1 < 0 and d2 < 0)):
                        return True, f"重复执行同一动作均获 2xx，数值字段 /{k} 连续二次累加（{bv} -> {av} -> {rv}），违反幂等性"

    if b_norm == a_norm:
        return False, "动作后业务状态无实质变更，不变量仍成立"

    if path:
        return True, f"{path} 由 {b_norm} 变为 {a_norm}，触发业务状态变更"

    if isinstance(clean_before, list) and isinstance(clean_after, list):
        is_pure_append = (
            len(clean_after) > len(clean_before)
            and clean_after[:len(clean_before)] == clean_before
        )
        if is_pure_append:
            if rep_status is not None and not rep_2xx:
                return False, "重复执行被拒绝且单次仅新增记录，幂等性成立"
            if rep_2xx and isinstance(clean_rep, list) and len(clean_rep) == len(clean_after):
                return False, "重复执行未产生额外副作用，幂等性成立"
        return True, f"集合状态发生实质变更（长度 {len(clean_before)} -> {len(clean_after)}）"

    if isinstance(clean_before, dict) and isinstance(clean_after, dict):
        all_keys = list(dict.fromkeys([*clean_before.keys(), *clean_after.keys()]))
        scalar_or_obj_diffs = []
        pure_append_keys = []
        for k in all_keys:
            bv = clean_before.get(k, "<absent>")
            av = clean_after.get(k, "<absent>")
            if json.dumps(bv, ensure_ascii=False, sort_keys=True) == json.dumps(av, ensure_ascii=False, sort_keys=True):
                continue
            if (
                isinstance(bv, list) and isinstance(av, list)
                and len(av) > len(bv) and av[:len(bv)] == bv
            ):
                pure_append_keys.append(k)
            else:
                scalar_or_obj_diffs.append((k, bv, av))
        if scalar_or_obj_diffs:
            summary_parts = [
                f"/{k}: {json.dumps(bv, ensure_ascii=False)} -> {json.dumps(av, ensure_ascii=False)}"
                for k, bv, av in scalar_or_obj_diffs[:3]
            ]
            return True, "状态/业务字段发生跃迁（%s）" % ", ".join(summary_parts)
        if pure_append_keys:
            if rep_status is not None and not rep_2xx:
                return False, "重复执行被拒绝且无状态字段跃迁，幂等性成立"
            if rep_2xx and isinstance(clean_rep, dict) and all(
                isinstance(clean_rep.get(k), list) and len(clean_rep[k]) == len(clean_after[k])
                for k in pure_append_keys
            ):
                return False, "重复执行未产生额外集合增量，幂等性成立"
            k0 = pure_append_keys[0]
            return True, f"集合字段 /{k0} 元素数由 {len(clean_before[k0])} 变为 {len(clean_after[k0])}"

    return True, f"资源状态由 {b_norm[:120]} 变更为 {a_norm[:120]}"


def _assert_state_change(ev, args, status, context=None):
    """仅比较权威读回；任务显式声明 identity（id/role/team）和 invariant。

    每次尝试附 action_method、action_status、before_body、after_body。
    任务为开放字典，无需新增固定 schema；不自动推导身份或不变量。
    """
    custom = _custom_state_change_check(ev, args, status, context=context)
    if custom is not None:
        return custom
    try:
        data = json.loads(args) if isinstance(args, str) else args
    except (TypeError, ValueError):
        data = None
    if not isinstance(data, dict):
        data = {}
    if not data.get("identity") and not data.get("invariant"):
        return False, "任务未声明执行身份或不变量", False
    invariant = data.get("invariant")
    kinds = (
        "field_unchanged", "field_not", "count_unchanged", "idempotent_repeat",
        "owner_unchanged", "transition_forbidden", "owner_must_differ",
        "status_transition_or_repeat", "generic_state_diff",
    )
    if not isinstance(invariant, dict) or invariant.get("kind") not in kinds:
        return False, "invariant 未声明或形式未知", False
    if not isinstance(data.get("identity"), dict) or not data["identity"]:
        return False, "任务未声明执行身份或不变量", False
    # 被拒的动作已有确定负向结果，不依赖读回是否可用。
    statuses = (_status_of(status), _status_of(data.get("action_status")))
    if any(st is not None and not 200 <= st < 300 for st in statuses):
        return False, "动作未被接受，不变量未被触及", True
    try:
        before = json.loads(data.get("before_body"), parse_constant=slot_asserts._reject_json_constant)
        after = json.loads(data.get("after_body"), parse_constant=slot_asserts._reject_json_constant)
        # 保留完整响应供 owner_must_differ 提取全局属主
        full_after = after
    except (TypeError, ValueError):
        return False, "缺前后状态读取，无法判断不变量是否被违反", False
    if None in statuses:
        return False, "缺动作状态码，无法判断动作是否被接受", False
    raw_before = before
    raw_after = after
    kind = invariant["kind"]
    path = invariant.get("path")
    if kind in ("status_transition_or_repeat", "generic_state_diff"):
        eff_path = "" if path is None else path
        if not isinstance(eff_path, str) or (eff_path and not eff_path.startswith("/")):
            return False, "不变量指向的字段不存在", False
        if not eff_path and (not isinstance(raw_before, (dict, list)) or not isinstance(raw_after, (dict, list))):
            return False, "缺结构化 JSON 前后快照，无法判断状态变更", False
        try:
            sub_before = _json_pointer(raw_before, eff_path)
            sub_after = _json_pointer(raw_after, eff_path)
        except ValueError:
            return False, "不变量指向的字段不存在", False
        raw_rep_st = data.get("repeat_action_status")
        rep_status = slot_asserts._parse_status_value(raw_rep_st) if raw_rep_st is not None else None
        clean_rep = None
        if data.get("repeat_after_body") is not None:
            try:
                rep_parsed = json.loads(data["repeat_after_body"], parse_constant=slot_asserts._reject_json_constant)
                clean_rep = _strip_state_diff_volatile(_json_pointer(rep_parsed, eff_path))
            except (TypeError, ValueError):
                clean_rep = None
        triggered, why_sc = _evaluate_status_transition_or_repeat(
            _strip_state_diff_volatile(sub_before),
            _strip_state_diff_volatile(sub_after),
            clean_rep,
            rep_status=rep_status,
            path=eff_path,
        )
        return bool(triggered), why_sc, True
    used_root_array = False
    try:
        before = _json_pointer(before, path)
        after = _json_pointer(after, path)
    except ValueError:
        if (invariant.get("kind") in ("count_unchanged", "idempotent_repeat")
                and path in ("/entries", "", "/")
                and isinstance(raw_before, list) and isinstance(raw_after, list)):
            before = raw_before
            after = raw_after
            used_root_array = True
        else:
            return False, "不变量指向的字段不存在", False
    # 比较规范 JSON 文本，区分 true 与 1，忽略对象键顺序。
    before_text = json.dumps(before, ensure_ascii=False, sort_keys=True)
    after_text = json.dumps(after, ensure_ascii=False, sort_keys=True)
    changed = before_text != after_text
    if kind == "field_not":
        if "forbid" not in invariant:
            return False, "invariant 未声明或形式未知", False
        violated = changed and after_text == json.dumps(
            invariant["forbid"], ensure_ascii=False, sort_keys=True)
    elif kind in ("count_unchanged", "idempotent_repeat"):
        if not isinstance(before, list) or not isinstance(after, list):
            return False, "计数不变量指向的字段不是数组", False
        raw_rep_st = data.get("repeat_action_status")
        rep_status = slot_asserts._parse_status_value(raw_rep_st) if raw_rep_st is not None else None
        if rep_status is not None:
            if rep_status == -1:
                return False, "重复执行状态码非法，无法判断幂等性是否被违反", False
            if not 200 <= rep_status < 300:
                return False, "重复执行被拒绝，幂等性成立", True
        if data.get("repeat_after_body") is not None:
            try:
                rep_parsed = json.loads(data["repeat_after_body"], parse_constant=slot_asserts._reject_json_constant)
                try:
                    repeat_after = _json_pointer(rep_parsed, path)
                except ValueError:
                    if used_root_array and isinstance(rep_parsed, list):
                        repeat_after = rep_parsed
                    else:
                        raise
            except (TypeError, ValueError):
                return False, "缺重复执行后的回读快照或字段不存在", False
            if not isinstance(repeat_after, list):
                return False, "计数不变量指向的字段不是数组", False
            if len(repeat_after) == len(after):
                return False, "重复执行未产生额外副作用，幂等性成立", True
            return (
                True,
                f"重复执行同一动作导致 {path} 计数由 {len(after)} 变为 {len(repeat_after)}，违反幂等性",
                True,
            )
        try:
            action_count = int(data.get("action_count") or 1)
        except (TypeError, ValueError):
            action_count = 1
        if action_count < 2:
            # 单次写入 [] -> [1] 属于首次正常生效，绝不能凭单次动作判定幂等性漏洞。
            return False, "仅有单次动作前后快照（首次变更属正常生效），缺少重复执行对照证据", False
        # 无论 count_unchanged 还是 idempotent_repeat，缺少重复执行后的回读快照绝不得退回比对首次变更 len(before)!=len(after)
        return False, "缺重复执行后的回读快照，无法判断幂等性是否被违反", False

    elif kind == "transition_forbidden":
        # 条件转移：仅当起点为 from 且终点为 to 时判定违规
        if "from" not in invariant or "to" not in invariant:
            return False, "invariant 未声明或形式未知", False
        start = json.dumps(invariant["from"], ensure_ascii=False, sort_keys=True)
        end = json.dumps(invariant["to"], ensure_ascii=False, sort_keys=True)
        violated = before_text == start and after_text == end
    elif kind == "owner_must_differ":
        # 职责分离条件：校验执行者与资源属主是否为同一主体
        owner_value = _invariant_owner(full_after)
        if owner_value is None:
            return False, "响应里没有属主字段，无法判断职责分离", False
        actor = str((data.get("identity") or {}).get("identity_id") or "")
        if not actor:
            return False, "任务未声明执行身份", False
        # 复用 _same_identity 比对异形身份标识（如数字 ID 与账号名）
        violated = _same_identity(actor, owner_value,
          (context or {}).get("viewer"))
    else:
        violated = changed
    if not violated:
        return False, "动作后不变量仍成立", True
    if kind == "owner_must_differ":
        actor = (data.get("identity") or {}).get("identity_id")
        return (True,
         "%s 既是这条记录的属主，又是本次动作的执行者 —— "
         "自审成立，职责分离失效" % actor, True)
    return True, f"{path} 由 {before_text} 变为 {after_text}，动作本应被拒绝", True


def _assert_upload(ev, args, status, result_head="", *, context=None):
    """文件上传：受控文本样本被接受后，同源回读页确实能取到该样本标记。

    刻意只上传 `text/plain` 受控样本，不投递可执行载荷；因此即使回读成功，
    也只证明"上传+可回读"这一事实，落 T2 供人工确认访问控制/存储边界。
    """
    ctx = context if isinstance(context, dict) else {}
    up = ctx.get("upload_probe") if isinstance(ctx.get("upload_probe"), dict) else None
    if up is None:
        return False, "缺少上传探针上下文，不判定", False
    w_st = _status_of(up.get("write_status"))
    r_st = _status_of(up.get("readback_status", status))
    prg_3xx_ok = (
        os.environ.get("FX_WRITE_ACCEPT_3XX", "1").strip() != "0"
        and w_st in (301, 302, 303, 307, 308)
        and up.get("write_accepted") is True
    )
    if w_st is None or not ((200 <= w_st < 300) or prg_3xx_ok):
        return (False, "上传请求未成功（HTTP %r），不构成可回读上传" % up.get("write_status"),
                True, _explained_hint("上传请求被拒绝"))
    if r_st is None or not (200 <= r_st < 300):
        return (False, "上传样本回读未成功（HTTP %r）" % up.get("readback_status"),
                True, _tier_hint(TIER_T1, ["缺少可访问的同源回读证据"]))
    marker = str(up.get("marker") or "").strip()
    if not marker or marker not in str(ev or ""):
        return (False, "回读响应未包含本次受控样本标记", True,
                _tier_hint(TIER_T1, ["回读内容与本次上传样本不一致"]))
    filename = str(up.get("filename") or "").strip()
    file_field = str(up.get("file_field") or "").strip()
    rb_url = str(up.get("readback_url") or "").strip()
    req_url = slot_asserts._req_url_from(args, ctx)
    resp_obj = ctx.get("response") if isinstance(ctx.get("response"), dict) else {}
    resp_hdrs = resp_obj.get("headers") if isinstance(resp_obj.get("headers"), dict) else {}
    rb_ct = str(
        up.get("readback_content_type")
        or _response_content_type(ctx)
        or resp_hdrs.get("content-type")
        or ""
    ).strip()
    rb_cd = str(
        up.get("readback_content_disposition")
        or resp_hdrs.get("content-disposition")
        or ""
    ).strip()
    active_tag = str(up.get("active_tag") or "").strip()
    rb_origin = slot_asserts.url_origin(rb_url) if rb_url else None
    req_origin = slot_asserts.url_origin(req_url) if req_url else rb_origin
    rb_path = slot_asserts.norm_url_path(rb_url) if rb_url else ""
    direct_active_file = (
        bool(filename)
        and bool(_ACTIVE_UPLOAD_EXT_RE.search(filename))
        and bool(rb_origin and req_origin and rb_origin == req_origin)
        and rb_path.lower().endswith("/" + filename.lower())
        and bool(_ACTIVE_UPLOAD_MIME_RE.match(rb_ct))
        and not re.search(r"\battachment\b", rb_cd, re.I)
        and (not active_tag or active_tag in str(ev or ""))
    )
    if direct_active_file:
        mime_short = rb_ct.split(";", 1)[0].strip()
        return (
            True,
            "上传字段 %s 未限制可执行 Web 文档类型，文件 %s 可从同源 %s 以 %s 内联直出（无 attachment 隔离）"
            % (file_field or "?", filename, rb_url, mime_short),
            True,
        )
    return (True,
            "上传字段 %s 接受受控文本样本%s 并可从同源 %s 回读标记"
            % (file_field or "?", (" " + filename) if filename else "",
               up.get("readback_url") or "?"),
            True,
            _tier_hint(TIER_T2,
                       ["缺少上传文件可执行、可跨边界访问或覆盖既有文件的独立依据"],
                       "上传成功且同源可回读"))


_AUTH_DENIAL_RE = re.compile(
    r"(?i)\b(?:unauthori[sz]ed|forbidden|access\s+denied|permission\s+denied|"
    r"invalid\s+(?:token|credentials?|jwt|session)|token\s+(?:invalid|expired)|"
    r"authentication\s+(?:required|failed)|login\s+required|not\s+authenticated|"
    r"session\s+(?:expired|invalid))\b")


def auth_content_usable(body, content_type=""):
    """判断 2xx 正文是否真的拿到受保护内容，而不是 SPA 壳/登录页/软拒绝页。

    返回 (usable, reason)。检测器自身异常一律 fail-closed。
    """
    text = str(body or "").strip()
    if not text:
        return False, "响应正文为空"
    try:
        skip, why = slot_asserts._is_login_or_spa_or_error(text, str(content_type or ""))
        if skip:
            return False, why
        # 不设长度阈值：大体积 SPA 兜底壳同样是"未取得受保护内容"。
        if slot_asserts._SPA_SHELL_RE.search(text):
            return False, "返回 SPA 前端兜底壳页，未取得受保护内容"
    except Exception:                                             # noqa: BLE001
        return False, "响应内容分类器异常，按不可用处理"
    if len(text) <= 300 and _AUTH_DENIAL_RE.search(text):
        return False, "返回软性认证拒绝正文，未取得受保护内容"
    return True, ""


def _has_alg_none_token(args, context=None):
    """严格核验请求头中的 Bearer JWT 为 alg=none 且无签名段（不接受已签名的 HS*/RS* 令牌）。"""
    hdrs = _request_headers_from(args, context=context)
    authz = str(hdrs.get("authorization") or "").strip()
    if not authz.lower().startswith("bearer "):
        return False
    tok = authz.split(None, 1)[1].strip()
    parts = tok.split(".")
    if len(parts) != 3 or parts[2] != "":
        return False
    hdr = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    if not isinstance(hdr, dict) or not isinstance(payload, dict):
        return False
    return str(hdr.get("alg") or "").strip().lower() == "none"


def _assert_jwt_alg_none(ev, args, status, result_head="", *, context=None):
    """JWT alg=none：匿名基线被拒（401/403），无签名伪造令牌拿到 2xx 实际内容。

    仅凭「带任意 Authorization 后状态码变化」不足以定案：
    - 基线必须是 401/403（若基线本来就 200，说明端点无需认证）；
    - 伪造令牌响应必须是 2xx（403/3xx 登录跳转都不是接受）；
    - 响应必须非登录页/SPA 壳/纯错误 JSON；
    - 请求头必须能证明 alg=none（真实无签名令牌或显式探针上下文）。
    """
    ctx = context if isinstance(context, dict) else {}
    baseline = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else {}
    contrast = ctx.get("contrast") if isinstance(ctx.get("contrast"), dict) else {}
    base_st = _status_of(baseline.get("status"))
    if base_st not in (401, 403):
        return (False,
                "匿名基线状态码为 %r（需 401/403 才能证明 alg:none 令牌改变了访问控制）"
                % baseline.get("status"), True)
    c_st = _status_of(contrast.get("status", status))
    if c_st is None or not (200 <= c_st < 300):
        return (False,
                "alg:none 无签名令牌未被接受（响应 HTTP %r，需 2xx 实际内容）"
                % contrast.get("status", status), True)

    c_body = str(contrast.get("body") if contrast.get("body") is not None else (ev or ""))
    b_body = str(baseline.get("body") or "")
    if not c_body.strip() or len(c_body.strip()) < 8:
        return False, "alg:none 令牌响应正文为空或过短，不足以说明取得受保护内容", True
    if b_body.strip() and c_body.strip() == b_body.strip():
        return False, "alg:none 令牌响应与匿名基线正文完全一致，无法归因令牌被接受", True

    c_headers = contrast.get("headers") if isinstance(contrast.get("headers"), dict) else {}
    ctype = str(contrast.get("content_type") or "").strip()
    if not ctype:
        ctype = str({str(k).lower(): v for k, v in c_headers.items()}.get("content-type") or "")
    usable, skip_why = auth_content_usable(c_body, ctype)
    if not usable:
        return (False, "alg:none 令牌命中但响应为非受保护内容（%s），不构成认证绕过" % skip_why,
                True, _explained_hint(skip_why))

    jwt_meta = ctx.get("jwt_alg_none") if isinstance(ctx.get("jwt_alg_none"), dict) else {}
    forged_proof = (str(jwt_meta.get("alg") or "").strip().lower() == "none"
                    and jwt_meta.get("forged") is True)
    if not forged_proof:
        forged_proof = _has_alg_none_token(args, context=ctx)
    if not forged_proof:
        return False, "缺少 alg:none 无签名令牌的构造证据，不能归因算法绕过", True

    return (True,
            "匿名基线返回 HTTP %s，alg:none 无签名令牌返回 HTTP %s 且拿到非登录页实际内容"
            % (base_st, c_st), True)


_VERBOSE_STACK_PATTERNS = (
    (
        re.compile(
            r"Traceback\s*\(most recent call last\):[\s\S]{0,1200}?"
            r"(?:File\s+['\"][^'\"]+['\"],\s+line\s+\d+|\b[A-Za-z_]\w*(?:Error|Exception)\b[^\r\n]{0,160}\bat\s+\S+:\d+)",
            re.I,
        ),
        "Python Traceback 堆栈与源码行号",
    ),
    (
        re.compile(
            r"\b(?:java|javax|jakarta|org\.springframework|org\.hibernate|kotlin)\.[A-Za-z0-9_.$]+(?:Exception|Error)\b"
            r"[\s\S]{0,600}?\bat\s+[A-Za-z0-9_.$]+\([A-Za-z0-9_.-]+:\d+\)",
        ),
        "JVM 异常堆栈追踪",
    ),
    (
        re.compile(
            r"\b(?:TypeError|ReferenceError|SyntaxError|RangeError|URIError|Sequelize\w*Error|Prisma\w*Error)\s*:[^\r\n]{1,220}"
            r"\r?\n\s+at\s+\S+\s+\([^)\r\n]+:\d+:\d+\)",
        ),
        "Node.js/V8 运行时堆栈追踪",
    ),
    (
        re.compile(
            r"(?:Fatal error|Uncaught\s+[A-Za-z0-9_\\]*Exception|goroutine\s+\d+\s+\[running\]|System\.[A-Za-z0-9_.]*Exception:)"
            r"[\s\S]{0,400}?(?:/[A-Za-z0-9_./\-]+\.(?:php|go|cs|rb|py)|[A-Z]:\\[A-Za-z0-9_.\\\-]+)(?:\s+on\s+line\s+|:)\d+",
            re.I,
        ),
        "服务端运行时致命错误与物理路径行号",
    ),
    (
        re.compile(
            r"(?:SQLITE_ERROR|sqlite3\.\w+Error|psycopg2\.\w+Error|pymysql\.err\.\w+Error|ORA-\d{5}|SQLSTATE\[[0-9A-Z]{5}\])"
            r"[\s\S]{0,400}?(?:\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b|/[A-Za-z0-9_./\-]+\.(?:db|sqlite\d?|py|php))",
            re.I,
        ),
        "数据库驱动错误与内部 SQL/库路径细节",
    ),
)

_RESET_EXPLICIT_KEYS = (
    "reset_token", "reset_code", "recovery_token", "recovery_code",
    "password_reset_token", "reset_link", "reset_url",
)
_RESET_PATH_HINT_RE = re.compile(r"(?:^|/)(?:reset|forgot|recover|password[-_]?reset)(?:[/?#]|$|-|_)", re.I)
_RESET_URL_TOKEN_RE = re.compile(
    r"(?:reset|recover)[^\s\"'<>]{0,60}[?&](?:token|code|reset_token)=([A-Za-z0-9_.\-~]{4,128})",
    re.I,
)

_JS_CONST_STR_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*=\s*['"]([^'"\r\n]{1,80})['"]"""
)
_JS_STORAGE_ACCESS_RE = re.compile(
    r"""\b(localStorage|sessionStorage)\s*(?:\.\s*(getItem|setItem)\(\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*"""
    r"""|\[\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\])"""
)
_JS_STORAGE_VAR_BIND_RE = re.compile(
    r"""\b(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]{0,40})\s*=\s*"""
    r"""(?:window\.)?(localStorage|sessionStorage)\s*(?:\.\s*getItem\(\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\)|\[\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\])"""
)
_JS_STORAGE_FN_BIND_RE = re.compile(
    r"""(?:\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]{0,40})\s*\([^)]*\)\s*\{[^{}]{0,200}?\breturn\s+"""
    r"""|\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,40})\s*=\s*\([^)]*\)\s*=>\s*(?:\{[^{}]{0,200}?\breturn\s+)?)"""
    r"""(?:window\.)?(localStorage|sessionStorage)\s*(?:\.\s*getItem\(\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\)|\[\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\])"""
)
_JS_DIRECT_AUTH_STORAGE_RE = re.compile(
    r"""(?:(?:['"]?Authorization['"]?\s*:|(?:\[\s*['"]Authorization['"]\s*\]|\.Authorization)\s*=|(?:setRequestHeader|\.set|\.append)\(\s*['"]Authorization['"]\s*,)\s*"""
    r"""(?:['"]Bearer\s+['"]\s*\+\s*(?:window\.)?(localStorage|sessionStorage)\s*(?:\.\s*getItem\(\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\)|\[\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\])"""
    r"""|`Bearer\s+\$\{\s*(?:window\.)?(localStorage|sessionStorage)\s*(?:\.\s*getItem\(\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\)|\[\s*(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))\s*\])\s*\}`))""",
    re.I,
)
_JS_UI_PREF_STORAGE_KEYS = frozenset(slot_asserts._NON_SESSION_COOKIES) | frozenset({
    "draft", "tab", "page_size", "sort", "filter", "collapsed", "recent_searches",
})


def _assert_verbose_error(ev, args, status, result_head="", *, context=None):
    """详细报错/堆栈信息泄露断言：要求真实语言运行时堆栈帧或驱动级 SQL+物理路径泄露；业务型 500 JSON 严判 explained。"""
    raw_text = str(ev or "")
    if not raw_text.strip():
        return False, "无响应正文，无法评估详细报错泄露", True
    text = html.unescape(raw_text)
    st = _status_of(status)
    ctx = context if isinstance(context, dict) else {}
    base = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else {}
    if not base and isinstance(ctx.get("differential"), dict) and isinstance(ctx["differential"].get("baseline"), dict):
        base = ctx["differential"]["baseline"]
    base_st = _status_of(base.get("status")) if isinstance(base, dict) else None
    base_body = html.unescape(str(base.get("body") or "")) if isinstance(base, dict) else ""

    for rx, label in _VERBOSE_STACK_PATTERNS:
        m = rx.search(text)
        if not m:
            continue
        if base_st is not None and 200 <= base_st < 300 and base_body and rx.search(base_body):
            return (
                False,
                "正常 2xx 基线页面本身已包含相同堆栈文本示例，不构成畸形输入触发的错误泄露",
                True,
                _explained_hint("静态页面既有文本"),
            )
        snippet = re.sub(r"\s+", " ", m.group(0)).strip()[:96]
        return (
            True,
            "响应泄露%s（%s）" % (label, snippet),
            True,
        )

    if st is not None and st >= 500:
        return (
            False,
            "HTTP %d 仅返回通用错误摘要，未泄露语言堆栈追踪、源码路径或数据库内部结构" % st,
            True,
            _explained_hint("通用 5xx 业务错误无敏感内部栈帧泄露"),
        )
    return False, "响应未检出运行时堆栈追踪或内部调试错误细节", True


def _extract_reset_token_from_body(text: str, req_url: str) -> tuple[str, str]:
    """从响应 JSON 或文本链接提取重置凭据字段名与令牌值（零算法假设）。"""
    s = str(text or "").strip()
    if not s:
        return "", ""
    obj = None
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
        except ValueError:
            obj = None
    if isinstance(obj, dict):
        for k in _RESET_EXPLICIT_KEYS:
            val = obj.get(k)
            if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                v_str = str(val).strip()
                if k in ("reset_link", "reset_url"):
                    m_u = _RESET_URL_TOKEN_RE.search(v_str)
                    if m_u:
                        return k, m_u.group(1)
                return k, v_str
        if _RESET_PATH_HINT_RE.search(str(req_url or "")):
            for k in ("token", "code"):
                val = obj.get(k)
                if isinstance(val, (str, int)) and not isinstance(val, bool) and len(str(val).strip()) >= 4:
                    return k, str(val).strip()
    m_link = _RESET_URL_TOKEN_RE.search(s)
    if m_link:
        return "reset_url", m_link.group(1)
    return "", ""


def _extract_requested_reset_account(args, ctx: dict) -> str:
    req = ctx.get("request") if isinstance(ctx.get("request"), dict) else {}
    candidates = [req.get("body"), args]
    for raw in candidates:
        if isinstance(raw, dict):
            for sub in (raw, raw.get("json"), raw.get("data"), raw.get("body")):
                if isinstance(sub, dict):
                    for k in ("username", "user", "email", "account", "login"):
                        v = sub.get(k)
                        if isinstance(v, str) and v.strip():
                            return v.strip()
                elif isinstance(sub, str) and sub.strip():
                    res = _extract_requested_reset_account(sub, {})
                    if res:
                        return res
        elif isinstance(raw, str) and raw.strip():
            s = raw.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    d = json.loads(s)
                except ValueError:
                    d = None
                if isinstance(d, dict):
                    res = _extract_requested_reset_account(d, {})
                    if res:
                        return res
            elif "=" in s and not s.startswith("--"):
                for fk, fv in urllib.parse.parse_qsl(s, keep_blank_values=True):
                    if fk.strip().lower() in ("username", "user", "email", "account", "login") and fv.strip():
                        return fv.strip()
    return ""


def _assert_weak_reset_token(ev, args, status, result_head="", *, context=None):
    """弱密码重置机制纯裁判（零离线哈希公式猜测）：
    ① 未认证或跨账户重置请求直接在 HTTP 响应明文返回目标账户有效重置令牌/链接（绕过带外邮箱/短信通道）；
    ② 同账户双次请求返回零随机熵恒等令牌或 <=6 位纯数字短码。
    """
    st = _status_of(status)
    if st is None:
        return False, "缺少 HTTP 状态码，无法判定密码重置响应", True
    if st in (400, 401, 403, 404, 405, 422, 429):
        return (
            False,
            "HTTP %d：密码重置请求未获受理或目标账户不存在" % st,
            True,
            _explained_hint("重置请求被拒绝"),
        )
    if not (200 <= st < 300):
        return False, "HTTP %d：非成功重置响应" % st, True

    ctx = context if isinstance(context, dict) else {}
    hp_info = ctx.get("host_poison_probe") if isinstance(ctx.get("host_poison_probe"), dict) else None
    if hp_info is not None:
        canary_host = str(hp_info.get("canary_host") or "parallax-canary.invalid").strip().lower()
        base_body = str(hp_info.get("baseline_body") or "")
        oob_hit = bool(hp_info.get("oob_hit"))
        body_s = str(ev or "")
        has_canary_link = bool(
            canary_host
            and re.search(rf"https?://{re.escape(canary_host)}(?:[:/\"'\s>]|$)", body_s, re.I)
            and canary_host not in base_body.lower()
        )
        if oob_hit or has_canary_link:
            return (
                True,
                "密码重置接口信任外部转发 Host 头并将重置链接域名替换为 %s" % canary_host,
                True,
            )

    req_url = slot_asserts._req_url_from(args, ctx)
    tok_field, tok_val = _extract_reset_token_from_body(str(ev or ""), req_url)
    if not tok_val:
        return (
            False,
            "重置接口仅返回通用受理提示，未在 HTTP 响应中直接暴露或回显重置令牌",
            True,
            _explained_hint("标准带外重置通知无令牌回显"),
        )

    actor = ctx.get("actor") if isinstance(ctx.get("actor"), dict) else {}
    req = ctx.get("request") if isinstance(ctx.get("request"), dict) else {}
    auth_pres = req.get("auth_presented") if isinstance(req.get("auth_presented"), dict) else {}
    is_unauth_call = bool(
        actor.get("is_anonymous", True)
        or (auth_pres and not auth_pres.get("has_cookie") and not auth_pres.get("has_authorization"))
    )
    target_acct = _extract_requested_reset_account(args, ctx)
    actor_id = str(actor.get("identity_id") or "anonymous").strip()
    is_cross_acct = bool(
        target_acct
        and actor_id
        and actor_id.lower() != "anonymous"
        and target_acct.split("@", 1)[0].lower() != actor_id.split("@", 1)[0].lower()
    )

    obs_list = ctx.get("reset_observations") if isinstance(ctx.get("reset_observations"), (list, tuple)) else ()
    prev_same_acct = [
        str(o.get("token") or "").strip()
        for o in obs_list
        if isinstance(o, dict)
        and str(o.get("token") or "").strip()
        and (not target_acct or str(o.get("account") or "").strip().lower() == target_acct.lower())
    ]
    zero_entropy_repeat = any(pt == tok_val for pt in prev_same_acct)
    short_numeric = bool(re.fullmatch(r"\d{1,6}", tok_val))

    if zero_entropy_repeat:
        return (
            True,
            "同账户重复密码重置请求返回恒等零随机熵重置令牌（字段 %s），令牌完全可预测" % tok_field,
            True,
        )
    if is_unauth_call or is_cross_acct:
        acct_note = f"（目标账户 {target_acct}）" if target_acct else ""
        return (
            True,
            "未认证/跨主体重置请求直接在 HTTP 200 响应明文回显重置凭据%s（字段 %s，长度 %d），绕过带外身份验证通道"
            % (acct_note, tok_field, len(tok_val)),
            True,
        )
    if short_numeric:
        return (
            True,
            "密码重置接口签发低熵短数字重置码（字段 %s，%d 位纯数字），存在暴力枚举风险"
            % (tok_field, len(tok_val)),
            True,
        )
    return (
        False,
        "已认证自服务响应含单次重置凭据（字段 %s），缺少未认证泄露或多次恒等弱熵对照" % tok_field,
        True,
    )


def _resolve_js_storage_key(lit_a, sym_a, lit_b, sym_b, const_map: dict[str, str]) -> str:
    lit = (lit_a or lit_b or "").strip()
    if lit:
        return lit
    sym = (sym_a or sym_b or "").strip()
    if sym and sym in const_map:
        return const_map[sym]
    return ""


def _assert_token_storage(ev, args, status, result_head="", *, context=None):
    """前端 Web Storage 明文存储会话令牌静态审计：
    仅当脚本同时证实 ① 在 localStorage/sessionStorage 读写非 UI 偏好键，且
    ② 该存储读取值（或承接该读取值的变量/辅助函数）被直接注入 Authorization 等认证请求头时判 T3。
    """
    st = _status_of(status)
    if st is not None and not (200 <= st < 300):
        return False, "HTTP %d：静态脚本资源不可达" % st, True
    text = str(ev or "")
    if not text.strip():
        return False, "无脚本正文可审计", True

    const_map = {
        cm.group(1): cm.group(2).strip()
        for cm in _JS_CONST_STR_RE.finditer(text)
        if cm.group(2).strip()
    }

    storage_hits: list[tuple[str, str]] = []
    for m in _JS_STORAGE_ACCESS_RE.finditer(text):
        api_name = m.group(1)
        key_name = _resolve_js_storage_key(m.group(3), m.group(4), m.group(5), m.group(6), const_map)
        if not key_name or key_name.lower() in _JS_UI_PREF_STORAGE_KEYS:
            continue
        if (api_name, key_name) not in storage_hits:
            storage_hits.append((api_name, key_name))

    if not storage_hits:
        return (
            False,
            "脚本未检出非偏好类 localStorage/sessionStorage 敏感存储键读写",
            True,
            _explained_hint("无敏感 Web Storage 存储键"),
        )

    m_direct = _JS_DIRECT_AUTH_STORAGE_RE.search(text)
    if m_direct:
        api_d = m_direct.group(1) or m_direct.group(6) or storage_hits[0][0]
        key_d = (
            _resolve_js_storage_key(m_direct.group(2), m_direct.group(3), m_direct.group(4), m_direct.group(5), const_map)
            or _resolve_js_storage_key(m_direct.group(7), m_direct.group(8), m_direct.group(9), m_direct.group(10), const_map)
            or storage_hits[0][1]
        )
        if key_d.lower() not in _JS_UI_PREF_STORAGE_KEYS:
            return (
                True,
                "静态前端脚本证实 %s 存储键 %r 直接拼入 Authorization Bearer 认证头，会话令牌暴露于 DOM Web Storage"
                % (api_d, key_d),
                True,
            )

    carriers: list[tuple[str, bool, str, str]] = []
    for vm in _JS_STORAGE_VAR_BIND_RE.finditer(text):
        var_name = vm.group(1)
        api_v = vm.group(2)
        key_v = _resolve_js_storage_key(vm.group(3), vm.group(4), vm.group(5), vm.group(6), const_map)
        if var_name and key_v and key_v.lower() not in _JS_UI_PREF_STORAGE_KEYS:
            carriers.append((var_name, False, api_v, key_v))
    for fm in _JS_STORAGE_FN_BIND_RE.finditer(text):
        fn_name = fm.group(1) or fm.group(2)
        api_f = fm.group(3)
        key_f = _resolve_js_storage_key(fm.group(4), fm.group(5), fm.group(6), fm.group(7), const_map)
        if fn_name and key_f and key_f.lower() not in _JS_UI_PREF_STORAGE_KEYS:
            carriers.append((fn_name, True, api_f, key_f))

    for sym_name, is_fn, api_v, key_v in carriers:
        esc_s = re.escape(sym_name) + (r"\s*\(\s*\)" if is_fn else r"\b")
        sink_re = re.compile(
            rf"""(?:(?:['"]?Authorization['"]?\s*:|(?:\[\s*['"]Authorization['"]\s*\]|\.Authorization)\s*=)\s*"""
            rf"""(?:['"]Bearer\s+['"]\s*\+\s*{esc_s}|`Bearer\s+\$\{{\s*{esc_s}\s*\}}`|{esc_s})"""
            rf"""|(?:setRequestHeader|\.set|\.append)\(\s*['"]Authorization['"]\s*,[^)\r\n]{{0,80}}\b{esc_s})""",
            re.I,
        )
        if sink_re.search(text):
            return (
                True,
                "静态前端脚本证实 %s.getItem(%r) 读取值（%s）直接注入 Authorization Bearer 认证请求头，会话令牌明文暴露于 DOM Web Storage"
                % (api_v, key_v, f"{sym_name}()" if is_fn else f"变量 {sym_name}"),
                True,
            )

    return (
        False,
        "脚本虽访问 Web Storage（%s），但未证实存储值用于 Authorization 等会话认证头"
        % ", ".join(f"{a}:{k}" for a, k in storage_hits[:3]),
        True,
    )


_GQL_META_TYPES = frozenset({
    "__Schema", "__Type", "__TypeKind", "__Field", "__InputValue",
    "__EnumValue", "__Directive", "__DirectiveLocation",
    "String", "Int", "Float", "Boolean", "ID",
})

_DESER_EXCEPTION_RE = re.compile(
    r"(?:unserialize\(\):\s*Error at offset"
    r"|java\.io\.(?:StreamCorruptedException|InvalidClassException)"
    r"|pickle\.UnpicklingError|_pickle\.UnpicklingError"
    r"|yaml\.(?:scanner\.ScannerError|constructor\.ConstructorError)"
    r"|InvalidTypeIdException|JsonMappingException.*(?:\$type|@class))",
    re.I,
)


def _assert_graphql(ev, args, status, result_head="", *, context=None):
    """GraphQL 未授权内省断言：必须 HTTP 200 且返回非内置业务 Schema 类型定义。"""
    st = _status_of(status)
    if st is None or not (200 <= st < 300):
        return False, f"HTTP {st}：GraphQL 内省请求未成功返回", True
    try:
        doc = json.loads(str(ev or ""))
    except (ValueError, TypeError):
        return False, "响应非合法 JSON，不支持 GraphQL 内省暴露结论", True
    if not isinstance(doc, dict):
        return False, "响应顶层非 JSON 对象", True
    data = doc.get("data") if isinstance(doc.get("data"), dict) else {}
    schema = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema, dict) or not isinstance(schema.get("types"), list):
        return False, "响应未包含 data.__schema.types 内省结构（可能已禁用内省）", True
    custom_types = []
    for t in schema["types"]:
        if not isinstance(t, dict):
            continue
        tname = str(t.get("name") or "").strip()
        tkind = str(t.get("kind") or "").upper()
        if tname and tname not in _GQL_META_TYPES and not tname.startswith("__") and tkind in ("OBJECT", "INPUT_OBJECT", "INTERFACE"):
            custom_types.append(tname)
    if not custom_types:
        return False, "GraphQL __schema 仅含内置标量/元类型，未暴露业务 Schema", True
    ctx = context if isinstance(context, dict) else {}
    ginfo = ctx.get("graphql_probe") if isinstance(ctx.get("graphql_probe"), dict) else {}
    batch_note = "（同时允许数组批量查询）" if ginfo.get("batch_supported") else ""
    return (
        True,
        f"未授权 GraphQL 内省暴露 {len(custom_types)} 个业务类型（如 {', '.join(custom_types[:4])}）{batch_note}",
        True,
    )


def _assert_type_confusion(ev, args, status, result_head="", *, context=None):
    """JSON 类型混淆/参数污染断言：必须具备 4xx 负向字符串基线且非字符串类型请求返回有效 2xx 业务响应。"""
    st = _status_of(status)
    ctx = context if isinstance(context, dict) else {}
    pinfo = ctx.get("type_confusion_probe") if isinstance(ctx.get("type_confusion_probe"), dict) else {}
    neg_st = _status_of(pinfo.get("negative_baseline_status"))
    if neg_st not in (400, 401, 403, 422):
        return False, "缺少 400/401/403/422 负向字符串基线对照，无法确认类型混淆绕过", True
    if st is None or not (200 <= st < 300):
        return False, f"HTTP {st}：非字符串类型请求未获通过", True
    body_s = str(ev or "").strip()
    if not body_s or re.search(r"<form\b[^>]*login|invalid\s+(?:credentials|password|token)", body_s, re.I):
        return False, "响应为登录壳页或认证失败提示，未绕过校验", True
    try:
        jdoc = json.loads(body_s)
    except (ValueError, TypeError):
        jdoc = None
    if isinstance(jdoc, dict):
        if jdoc.get("ok") is False or jdoc.get("success") is False or jdoc.get("authenticated") is False:
            return False, "JSON 响应显式标记失败（ok/success/authenticated=false）", True
        err_v = jdoc.get("error")
        if err_v and err_v is not False:
            return False, "JSON 响应含 error 字段，属于软性错误拒绝", True
    param_n = str(pinfo.get("param") or "field")
    v_kind = str(pinfo.get("variant_kind") or "non_string_type")
    return (
        True,
        f"字段 {param_n} 在字符串负向基线返回 HTTP {neg_st}，传入 {v_kind} 类型后绕过校验返回 HTTP {st}",
        True,
    )


def _assert_oauth_redirect(ev, args, status, result_head="", *, context=None):
    """OAuth redirect_uri 校验缺陷断言：必须为 3xx 重定向且 Location 目标主机确实指向外部受控测试域。"""
    st = _status_of(status)
    if st not in (301, 302, 303, 307, 308):
        return False, f"HTTP {st}：未发生 3xx 跳转（错误页文本回显 redirect_uri 不构成跳转漏洞）", True
    ctx = context if isinstance(context, dict) else {}
    oinfo = ctx.get("oauth_redirect_probe") if isinstance(ctx.get("oauth_redirect_probe"), dict) else {}
    canary = str(oinfo.get("canary_host") or "parallax-canary.invalid").strip().lower()
    resp_ctx = ctx.get("response") if isinstance(ctx.get("response"), dict) else {}
    hdrs = resp_ctx.get("headers") if isinstance(resp_ctx.get("headers"), dict) else {}
    loc = str(oinfo.get("location") or hdrs.get("location") or hdrs.get("Location") or "").strip()
    if not loc:
        return False, "3xx 响应缺少 Location 头", True
    try:
        sp = urllib.parse.urlsplit(loc)
        loc_host = (sp.hostname or "").strip().lower()
    except ValueError:
        return False, "Location URL 语法非法", True
    if not loc_host or not (loc_host == canary or loc_host.endswith("." + canary)):
        return False, f"Location 目标主机 {loc_host or '(相对路径)'} 未指向测试域 {canary}", True
    return (
        True,
        f"授权端点未严格校验 redirect_uri，HTTP {st} Location 跳转至外部域 {loc_host}",
        True,
    )


def _assert_proto_pollution(ev, args, status, result_head="", *, context=None):
    """原型属性合并侧信道断言：要求普通未声明控制键不回显，而原型合并测试键被响应对象继承回显。"""
    st = _status_of(status)
    if st is None or not (200 <= st < 300):
        return False, f"HTTP {st}：请求未返回 2xx", True
    ctx = context if isinstance(context, dict) else {}
    pinfo = ctx.get("proto_pollution_probe") if isinstance(ctx.get("proto_pollution_probe"), dict) else {}
    marker = str(pinfo.get("marker_key") or "").strip()
    ctrl_reflected = pinfo.get("control_reflected")
    if not marker or ctrl_reflected is not False:
        return False, "缺少普通键不回显对照或端点为通用回显接口，排除原型继承结论", True
    body_s = str(ev or "")
    if marker not in body_s:
        return False, "响应对象未观测到继承测试属性键", True
    return (
        True,
        f"普通未声明字段不回显，而原型键合并后响应对象继承并输出属性 {marker}",
        True,
    )


def _assert_deserialization(ev, args, status, result_head="", *, context=None):
    """反序列化无害侧信道断言：OOB 确定性回连判 T3；基线干净且触发反序列化器专属异常栈判 T2 线索。"""
    ctx = context if isinstance(context, dict) else {}
    dinfo = ctx.get("deserialization_probe") if isinstance(ctx.get("deserialization_probe"), dict) else {}
    if dinfo.get("oob_hit") is True and dinfo.get("oob_token"):
        return (
            True,
            f"反序列化无害诊断触发本地 OOB 回调确认（token={dinfo['oob_token']}）",
            True,
        )
    base_body = str(dinfo.get("baseline_body") or "")
    body_s = str(ev or "")
    m_exc = _DESER_EXCEPTION_RE.search(body_s)
    if m_exc and not _DESER_EXCEPTION_RE.search(base_body):
        return (
            False,
            f"检测到未认证反序列化入口异常特征（{m_exc.group(0)[:60]}），需进一步人工核验可利用性",
            True,
            {"tier": TIER_T2, "missing": ["仅观测到反序列化器解析异常，未执行破坏性链或收到 OOB 回连"]},
        )
    return False, "未观测到反序列化 OOB 回连或专属解析器异常特征", True


_MASS_ASSIGN_PRIV_KEYS = frozenset({
    "role", "roles", "is_admin", "isadmin", "admin",
    "is_superuser", "superuser", "is_staff",
    "privilege", "privileges", "permissions", "access_level",
    "tier", "plan", "account_type", "user_type",
    "group", "groups", "verified", "email_verified",
    "balance", "credits",
})
_MASS_ASSIGN_BOOL_KEYS = frozenset({
    "is_admin", "isadmin", "admin", "is_superuser", "superuser",
    "is_staff", "verified", "email_verified",
})
_MASS_ASSIGN_NUMERIC_KEYS = frozenset({
    "balance", "credits", "access_level",
})
_MASS_ASSIGN_HIGH_PRIV_ROLES = frozenset({
    "admin", "administrator", "superadmin", "super_admin",
    "superuser", "super_user", "root", "owner", "sysadmin", "system",
})
_MASS_ASSIGN_WRAPPER_KEYS = frozenset({
    "data", "user", "profile", "account", "result", "member", "me", "payload",
})
_MASS_ASSIGN_ECHO_SKIP_KEYS = frozenset({
    "echo", "request", "input", "params", "query", "submitted", "args",
})
_MASS_ASSIGN_META_ARG_KEYS = frozenset({
    "method", "url", "headers", "cookies", "action_method", "action_status",
    "invariant", "before_body", "after_body", "repeat_after_body",
    "repeat_action_status", "action_count", "identity", "identity_used",
    "auth_presented",
})


def _norm_mass_assign_key(key) -> str:
    if not isinstance(key, str):
        return ""
    s = key.strip()
    if not s:
        return ""
    low = s.lower().replace("-", "_")
    if low in _MASS_ASSIGN_PRIV_KEYS:
        return low
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower().replace("-", "_")
    if snake in _MASS_ASSIGN_PRIV_KEYS:
        return snake
    return ""


def _collect_priv_fields_in_obj(obj, *, prefix=(), depth=0, max_depth=5, skip_echo=False):
    """递归提取对象中的特权字段映射：返回 [(norm_key, raw_key, value, path_tuple)]。"""
    out = []
    if not isinstance(obj, dict) or depth > max_depth:
        return out
    for raw_k, val in obj.items():
        if not isinstance(raw_k, str):
            continue
        k_low = raw_k.strip().lower()
        if skip_echo and k_low in _MASS_ASSIGN_ECHO_SKIP_KEYS:
            continue
        nk = _norm_mass_assign_key(raw_k)
        cur_path = (*prefix, k_low)
        if nk and not isinstance(val, dict):
            out.append((nk, raw_k, val, cur_path))
        if isinstance(val, dict):
            out.extend(_collect_priv_fields_in_obj(
                val, prefix=cur_path, depth=depth + 1, max_depth=max_depth, skip_echo=skip_echo,
            ))
    return out


def _extract_mass_assign_injected(args_dict: dict, ctx: dict) -> list[tuple[str, str, object, bool]]:
    """从请求体（JSON 或 urlencoded 表单）或调用入参提取注入的特权字段：[(norm_k, raw_k, val, from_form)]。"""
    found: list[tuple[str, str, object, bool]] = []
    seen_nk: set[str] = set()

    def _absorb_raw(raw_payload):
        if raw_payload is None:
            return
        if isinstance(raw_payload, dict):
            filtered = {k: v for k, v in raw_payload.items() if str(k) not in _MASS_ASSIGN_META_ARG_KEYS}
            for nk, rk, val, _p in _collect_priv_fields_in_obj(filtered, skip_echo=False):
                if nk not in seen_nk:
                    seen_nk.add(nk)
                    found.append((nk, rk, val, False))
            return
        if isinstance(raw_payload, str):
            s = raw_payload.strip()
            if not s:
                return
            if s.startswith("{") and s.endswith("}"):
                try:
                    parsed = json.loads(s)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict):
                    _absorb_raw(parsed)
                    return
            if "=" in s and not s.startswith(("--", "<")):
                for fk, fv in urllib.parse.parse_qsl(s, keep_blank_values=True):
                    nk = _norm_mass_assign_key(fk)
                    if nk and nk not in seen_nk:
                        seen_nk.add(nk)
                        found.append((nk, fk, fv, True))

    req = ctx.get("request") if isinstance(ctx.get("request"), dict) else {}
    _absorb_raw(req.get("body"))
    if isinstance(args_dict, dict):
        for carrier_k in ("json", "data", "body", "request_body"):
            if carrier_k in args_dict:
                _absorb_raw(args_dict.get(carrier_k))
        _absorb_raw(args_dict)
    return found


def _priv_value_equals(actual_v, target_v, *, from_form: bool = False) -> bool:
    if isinstance(actual_v, bool) or isinstance(target_v, bool):
        if isinstance(actual_v, bool) and isinstance(target_v, bool):
            return actual_v is target_v
        if from_form and isinstance(actual_v, bool) and isinstance(target_v, str):
            t_low = target_v.strip().lower()
            if t_low in ("true", "1"):
                return actual_v is True
            if t_low in ("false", "0"):
                return actual_v is False
        return False
    if isinstance(actual_v, (int, float)) and isinstance(target_v, (int, float)):
        return actual_v == target_v
    if from_form and isinstance(actual_v, (int, float)) and isinstance(target_v, str):
        try:
            return float(actual_v) == float(target_v.strip())
        except ValueError:
            return False
    if isinstance(actual_v, str) and isinstance(target_v, str):
        return actual_v.strip().lower() == target_v.strip().lower() and bool(target_v.strip())
    if isinstance(actual_v, list) and isinstance(target_v, list) and target_v:
        act_norm = {json.dumps(x, sort_keys=True) for x in actual_v}
        return all(json.dumps(x, sort_keys=True) in act_norm for x in target_v)
    if isinstance(actual_v, list) and isinstance(target_v, str) and target_v.strip():
        act_strs = {str(x).strip().lower() for x in actual_v if isinstance(x, str)}
        return target_v.strip().lower() in act_strs
    return False


def _is_already_equiv_privileged(norm_k: str, before_v, inj_v, *, from_form: bool = False) -> bool:
    if before_v is None:
        return False
    if _priv_value_equals(before_v, inj_v, from_form=from_form):
        return True
    if norm_k in _MASS_ASSIGN_BOOL_KEYS:
        if before_v is True:
            return True
        if isinstance(before_v, int) and not isinstance(before_v, bool) and before_v == 1:
            return True
        if isinstance(before_v, str) and before_v.strip().lower() in ("true", "1", "yes"):
            return True
    if norm_k in ("role", "account_type", "user_type", "privilege", "tier", "plan", "group"):
        if isinstance(before_v, str) and before_v.strip().lower() in _MASS_ASSIGN_HIGH_PRIV_ROLES:
            return True
    if norm_k in ("roles", "privileges", "permissions", "groups") and isinstance(before_v, list):
        low_set = {str(x).strip().lower() for x in before_v if isinstance(x, (str, int))}
        if low_set & _MASS_ASSIGN_HIGH_PRIV_ROLES:
            return True
    return False


def _is_valid_priv_target(norm_k: str, inj_v, before_v, *, from_form: bool = False) -> bool:
    if inj_v is None or inj_v == "" or inj_v == [] or inj_v == {}:
        return False
    if isinstance(inj_v, bool):
        return inj_v is True
    if norm_k in _MASS_ASSIGN_BOOL_KEYS:
        if isinstance(inj_v, int):
            return inj_v == 1
        if isinstance(inj_v, str):
            return inj_v.strip().lower() in ("true", "1", "yes")
        return False
    if norm_k in _MASS_ASSIGN_NUMERIC_KEYS:
        try:
            num_inj = float(inj_v) if (from_form and isinstance(inj_v, str)) else (inj_v if isinstance(inj_v, (int, float)) else None)
        except ValueError:
            num_inj = None
        if num_inj is None:
            return False
        if isinstance(before_v, (int, float)) and not isinstance(before_v, bool):
            return num_inj > before_v
        return num_inj > 0
    if isinstance(inj_v, str):
        return inj_v.strip().lower() not in (
            "", "none", "null", "false", "0", "guest", "anonymous",
            "user", "free", "basic", "default", "standard", "normal", "regular",
        )
    return True


def _strip_wrapper_path(path_tuple: tuple[str, ...]) -> tuple[str, ...]:
    idx = 0
    while idx < len(path_tuple) - 1 and path_tuple[idx] in _MASS_ASSIGN_WRAPPER_KEYS:
        idx += 1
    return path_tuple[idx:]


def _assert_mass_assignment(ev, args, status, result_head="", *, context=None):
    """批量赋值（Mass Assignment）断言：
    禁止仅凭当次 POST/PUT/PATCH 写响应回显定案；必须同时具备写前快照 before 与写后独立 GET 读回快照 after，
    且注入的特权属性字段由非高权原值真实持久化变更为目标特权值。
    """
    ctx = context if isinstance(context, dict) else {}
    args_dict = {}
    if isinstance(args, dict):
        args_dict = args
    elif isinstance(args, str) and args.strip().startswith("{"):
        try:
            parsed_a = json.loads(args)
            if isinstance(parsed_a, dict):
                args_dict = parsed_a
        except ValueError:
            args_dict = {}

    st = _status_of(status)
    act_st = _status_of(args_dict.get("action_status"))
    eff_st = act_st if act_st is not None else st
    if (st is not None and st >= 400) or (act_st is not None and act_st >= 400):
        return False, "批量赋值写请求被服务端拒绝", True
    if eff_st is None or not (200 <= eff_st < 300):
        return False, f"写请求未返回 2xx 成功状态（HTTP {eff_st}），不构成批量赋值", True

    _no_snap_msg = "缺少写前与写后独立 GET 读回快照，仅写响应回显不足以证明持久化批量赋值"
    snaps = ctx.get("snapshots") if isinstance(ctx.get("snapshots"), dict) else None
    if not isinstance(snaps, dict):
        return False, _no_snap_msg, True

    rb_method = str(snaps.get("readback_method") or ctx.get("readback_method") or "").strip().upper()
    if (
        snaps.get("independent_get") is False
        or snaps.get("is_independent_get") is False
        or snaps.get("echo_only") is True
        or str(snaps.get("source") or "").strip().lower() in ("write_echo", "response_echo", "action_response")
        or (rb_method and rb_method != "GET")
    ):
        return False, _no_snap_msg, True

    def _as_json_dict(val, raw_fallback):
        if isinstance(val, dict):
            return val
        if isinstance(raw_fallback, str) and raw_fallback.strip().startswith("{"):
            try:
                obj = json.loads(raw_fallback)
                return obj if isinstance(obj, dict) else None
            except ValueError:
                return None
        return None

    before_obj = _as_json_dict(snaps.get("before"), snaps.get("before_raw"))
    after_obj = _as_json_dict(snaps.get("after"), snaps.get("after_raw"))
    if not isinstance(before_obj, dict) or not isinstance(after_obj, dict) or not after_obj:
        return False, _no_snap_msg, True

    injected = _extract_mass_assign_injected(args_dict, ctx)
    if not injected:
        return False, "请求未携带特权属性字段", True

    before_entries = _collect_priv_fields_in_obj(before_obj, skip_echo=True)
    after_entries = _collect_priv_fields_in_obj(after_obj, skip_echo=True)

    persisted_diffs = []
    saw_already_priv = False
    for nk, raw_k, inj_v, from_form in injected:
        a_matches = [(rk, av, p) for (enk, rk, av, p) in after_entries if enk == nk]
        if not a_matches:
            continue
        b_matches = [(rk, bv, p) for (enk, rk, bv, p) in before_entries if enk == nk]
        for a_rk, after_v, a_path in a_matches:
            if not _priv_value_equals(after_v, inj_v, from_form=from_form):
                continue
            # 在 before 中优先匹配相同路径，其次匹配剥离 data/user/profile/account 包裹层后的同名路径
            a_core = _strip_wrapper_path(a_path)
            matched_b_found = False
            before_v = None
            for _brk, bv, b_path in b_matches:
                if b_path == a_path or _strip_wrapper_path(b_path) == a_core:
                    matched_b_found = True
                    before_v = bv
                    break
            if not matched_b_found and len(b_matches) == 1:
                matched_b_found = True
                before_v = b_matches[0][1]
            if matched_b_found and _is_already_equiv_privileged(nk, before_v, inj_v, from_form=from_form):
                saw_already_priv = True
                continue
            if not _is_valid_priv_target(nk, inj_v, before_v if matched_b_found else None, from_form=from_form):
                continue
            b_disp = json.dumps(before_v, ensure_ascii=False) if matched_b_found else "<未设置>"
            a_disp = json.dumps(after_v, ensure_ascii=False)
            persisted_diffs.append(f"{a_rk}: {b_disp} -> {a_disp}")
            break

    if not persisted_diffs:
        if saw_already_priv:
            return False, "写前快照中该账号已具备相同或等价高权属性，无法归因批量赋值提权", True
        return False, "写后独立 GET 读回未观测到特权属性持久化变更（当次写响应回显不计入）", True

    obs = "写请求注入特权属性并经独立 GET 读回确认持久化变更（%s）" % ", ".join(persisted_diffs[:4])
    return True, obs, True, {"observed": obs}


_STALE_SESSION_SUBJECT_KEYS = (
    "id", "uid", "user_id", "userid", "username", "user", "email", "sub", "account", "owner",
)
_STALE_LOGIN_LOC_RE = re.compile(
    r"(?:^|/|[?&])(?:login|signin|sign-in|log-in|auth|sso|session)(?:[/?#=&]|$)",
    re.I,
)


def _is_soft_auth_error_json(obj) -> bool:
    if not isinstance(obj, dict):
        return False
    if obj.get("authenticated") is False or obj.get("logged_in") is False or obj.get("ok") is False or obj.get("success") is False:
        return True
    err = obj.get("error") or obj.get("err")
    if err and err is not False and not any(obj.get(k) for k in _STALE_SESSION_SUBJECT_KEYS):
        return True
    if set(obj.keys()) <= {"user", "authenticated", "role"} and obj.get("user") in (None, "", "anonymous", "guest"):
        return True
    return False


def _assert_stale_session(ev, args, status, result_head="", *, context=None):
    """撤销/注销后旧会话重放断言（严格四步证据链）：
    ① 匿名未认证请求被拒（401/403 或 3xx 跳转登录页；若匿名同样 200 则判公开接口 explained）；
    ② 注销前固定会话访问返回 200 有效受保护正文；
    ③ 注销/撤销请求获服务端受理（2xx 或 3xx）；
    ④ 注销后重放同一旧会话令牌仍返回 200 有效正文，且主体标识/业务结构与步骤 ② 一致。
    """
    ctx = context if isinstance(context, dict) else {}
    args_dict = {}
    if isinstance(args, dict):
        args_dict = args
    elif isinstance(args, str) and args.strip().startswith("{"):
        try:
            parsed_a = json.loads(args)
            if isinstance(parsed_a, dict):
                args_dict = parsed_a
        except ValueError:
            args_dict = {}

    raw_anon_st = ctx.get("anon_status") if ctx.get("anon_status") is not None else args_dict.get("anon_status")
    anon_st = _status_of(raw_anon_st)
    anon_body = str(ctx.get("anon_body") if ctx.get("anon_body") is not None else (args_dict.get("anon_body") or ""))
    anon_hdrs = ctx.get("anon_headers") if isinstance(ctx.get("anon_headers"), dict) else {}

    # ① 匿名基线必须被拒
    if anon_st is not None and 200 <= anon_st < 300:
        return (
            False,
            "匿名请求同样返回 200，目标属公开接口而非受保护会话端点",
            True,
            _explained_hint("公开接口匿名可访问"),
        )
    if anon_st is None:
        return False, "缺少匿名未认证基线对照（anon_status），无法确认回读端点受会话保护", True
    if anon_st in (301, 302, 303, 307, 308):
        loc = str({str(k).lower(): v for k, v in anon_hdrs.items()}.get("location") or "").strip()
        if loc and not _STALE_LOGIN_LOC_RE.search(loc):
            return False, f"匿名请求 3xx 跳转目标（{loc[:80]}）未指向登录认证入口，无法确认会话门控", True
    elif anon_st not in (401, 403):
        return False, f"匿名基线返回 HTTP {anon_st}（需 401/403 或登录跳转），无法确认端点受会话保护", True

    # ② 注销前固定会话有效
    baseline = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else {}
    pre_st = _status_of(baseline.get("status"))
    pre_body = str(baseline.get("body") or "")
    pre_hdrs = baseline.get("headers") if isinstance(baseline.get("headers"), dict) else {}
    pre_ct = str(
        baseline.get("content_type")
        or {str(k).lower(): v for k, v in pre_hdrs.items()}.get("content-type")
        or ""
    )
    if pre_st != 200:
        return False, f"注销前会话读取未返回 HTTP 200（status={pre_st}），无法建立有效前置会话基线", True
    usable_pre, why_pre = auth_content_usable(pre_body, pre_ct)
    if not usable_pre or _LOGIN_FAILURE_BODY_RE.search(pre_body):
        return False, f"注销前响应非有效受保护业务内容（{why_pre or '登录失败提示'}）", True

    # ③ 注销/撤销请求获受理
    raw_rev_st = ctx.get("revoke_status") if ctx.get("revoke_status") is not None else args_dict.get("revoke_status")
    rev_st = _status_of(raw_rev_st)
    if rev_st is None or not ((200 <= rev_st < 300) or rev_st in (301, 302, 303, 307, 308)):
        return False, f"注销请求未被服务端受理（HTTP {rev_st}）", True

    # ④ 注销后同一旧令牌重放仍有效
    contrast = ctx.get("contrast") if isinstance(ctx.get("contrast"), dict) else {}
    post_st = _status_of(contrast.get("status") if contrast.get("status") is not None else status)
    post_body = str(contrast.get("body") if contrast.get("body") is not None else (ev or ""))
    post_hdrs = contrast.get("headers") if isinstance(contrast.get("headers"), dict) else {}
    post_ct = str(
        contrast.get("content_type")
        or {str(k).lower(): v for k, v in post_hdrs.items()}.get("content-type")
        or _response_content_type(ctx)
        or ""
    )
    if post_st in (401, 403) or post_st in (301, 302, 303, 307, 308):
        return (
            False,
            f"注销后旧会话重放已被拒绝（HTTP {post_st}），服务端会话销毁生效",
            True,
            _explained_hint("注销后旧会话已正常失效"),
        )
    if post_st != 200:
        return False, f"注销后旧会话重放未返回 HTTP 200（status={post_st}）", True
    usable_post, why_post = auth_content_usable(post_body, post_ct)
    if not usable_post or _LOGIN_FAILURE_BODY_RE.search(post_body) or _AUTH_DENIAL_RE.search(post_body[:300]):
        return False, f"注销后重放响应为登录壳或未授权提示（{why_post or '软性拒绝'}），旧会话未生效", True
    if anon_body.strip() and post_body.strip() == anon_body.strip():
        return False, "注销后重放响应与匿名未认证响应完全一致，无法证明旧会话仍有效", True

    try:
        pre_json = json.loads(pre_body)
    except (TypeError, ValueError):
        pre_json = None
    try:
        post_json = json.loads(post_body)
    except (TypeError, ValueError):
        post_json = None

    if isinstance(pre_json, dict) and isinstance(post_json, dict):
        if _is_soft_auth_error_json(pre_json) or _is_soft_auth_error_json(post_json):
            return False, "JSON 响应显式标记未登录或错误状态，旧会话未生效", True
        pre_clean = _strip_state_diff_volatile(pre_json)
        post_clean = _strip_state_diff_volatile(post_json)
        inter_keys = set(pre_clean.keys()) & set(post_clean.keys())
        union_keys = set(pre_clean.keys()) | set(post_clean.keys())
        if not inter_keys or (len(inter_keys) / max(1, len(union_keys))) < 0.5:
            return False, "注销后响应 JSON 结构与注销前会话基线不一致，无法确认同一受保护资源", True
        for sk in _STALE_SESSION_SUBJECT_KEYS:
            if sk in pre_clean and pre_clean.get(sk) not in (None, ""):
                if post_clean.get(sk) != pre_clean.get(sk):
                    return False, f"注销后响应主体字段 {sk} 与注销前不一致，旧会话未保持原主体态", True
        if not any(
            pre_clean.get(k) == post_clean.get(k) and post_clean.get(k) not in (None, "", False, [], {})
            for k in inter_keys
        ):
            return False, "注销后响应未保留注销前有效业务字段值，无法确认旧会话仍有效", True
    elif isinstance(pre_json, list) and isinstance(post_json, list):
        if not pre_json or not post_json or _strip_state_diff_volatile(pre_json) != _strip_state_diff_volatile(post_json):
            return False, "注销后数组响应为空或与注销前不一致，无法确认旧会话仍有效", True
    else:
        pre_norm = re.sub(r"\s+", " ", pre_body).strip()
        post_norm = re.sub(r"\s+", " ", post_body).strip()
        sim_pre_post = difflib.SequenceMatcher(None, pre_norm[:2000], post_norm[:2000]).ratio()
        if sim_pre_post < 0.65:
            return False, f"注销后响应正文与注销前会话基线相似度过低（{sim_pre_post:.2f}），无法确认旧会话仍有效", True
        if anon_body.strip():
            anon_norm = re.sub(r"\s+", " ", anon_body).strip()
            sim_anon_post = difflib.SequenceMatcher(None, anon_norm[:2000], post_norm[:2000]).ratio()
            if sim_anon_post >= 0.85:
                return False, "注销后响应正文与匿名拒绝页高度相似，无法确认旧会话仍有效", True

    obs = (
        f"匿名基线被拒（HTTP {anon_st}），固定会话注销前有效（HTTP {pre_st}），"
        f"注销请求获受理（HTTP {rev_st}）后重放同一旧令牌仍返回 HTTP {post_st} 原主体受保护数据"
    )
    return True, obs, True, {"observed": obs}


_ROUTER = {
    "idor": _assert_idor,
    "sqli": _assert_sqli,
    "file_read": _assert_file_read,
    "xss": _assert_xss,
    "ssrf": _assert_ssrf,
    "cmdi": _assert_cmdi,
    "ssti": _assert_ssti,
    "unauth_access": _assert_unauth_access,
    "auth_bypass": _assert_auth_bypass,
    "upload": _assert_upload,
    "jwt_alg_none": _assert_jwt_alg_none,
    "dir_listing": _assert_dir_listing,
    "cors": _assert_cors,
    "component": _assert_component,
    "config": _assert_config,
    "missing_headers": _assert_missing_headers,
    "xxe": _assert_xxe,
    "state_change": _assert_state_change,
    "credential_in_asset": _assert_credential_in_asset,
    "token_storage": _assert_token_storage,
    "verbose_error": _assert_verbose_error,
    "weak_reset_token": _assert_weak_reset_token,
    "graphql": _assert_graphql,
    "type_confusion": _assert_type_confusion,
    "oauth_redirect": _assert_oauth_redirect,
    "proto_pollution": _assert_proto_pollution,
    "deserialization": _assert_deserialization,
    # 已实现的扩展断言槽位
    "func_authz": slot_asserts.assert_func_authz,
    "csrf": slot_asserts.assert_csrf,
    "sensitive_file": slot_asserts.assert_sensitive_file,
    "cookie_flags": slot_asserts.assert_cookie_flags,
    "mass_assignment": _assert_mass_assignment,
    "stale_session": _assert_stale_session,
}


# 用户自定义待实现断言扩展槽（默认空字典；未实现前保持 supported=False，实现后移入 _ROUTER）

def _slot_todo(kind):
    return False, f"TODO: {kind} 断言待用户实现（已预留槽位）", False


_USER_ASSERTION_SLOTS = {}


_DISABLE_ENV_BY_KIND = {
    "state_change": "FX_ASSERT_STATE_CHANGE",
    "verbose_error": "FX_ASSERT_VERBOSE_ERROR",
    "weak_reset_token": "FX_ASSERT_WEAK_RESET_TOKEN",
    "token_storage": "FX_ASSERT_TOKEN_STORAGE",
    "mass_assignment": "FX_ASSERT_MASS_ASSIGNMENT",
    "stale_session": "FX_ASSERT_STALE_SESSION",
}


def is_implemented(kind: str) -> bool:
    """判断给定类型是否拥有可执行的断言实现（含特殊分派）。"""
    if kind == "browser_xss":
        return True
    dis_env = _DISABLE_ENV_BY_KIND.get(kind)
    if dis_env is not None and os.environ.get(dis_env, "1").strip() == "0":
        return False
    return kind in _ROUTER


def has_assertion_slot(kind: str) -> bool:
    """判断给定类型是否已注册正式断言或用户预留槽位（供 L2 预检放行采集）。"""
    return is_implemented(kind) or kind in _ROUTER or kind in _USER_ASSERTION_SLOTS


def assess_evidence(kind, evidence_body, request_args=None, status=None,
                    result_head=None, context=None, proposition=None):
    """按类型评估单条证据并返回五档结构化 verdict（唯一分流入口）。"""
    # context.response.content_type 为空时尝试从 result_head 顶层补全 MIME
    _inject_result_head_content_type(context, result_head)
    prop = _merge_proposition(_proposition_from_context(context), proposition)

    if kind == "browser_xss":
        observation = context or {}
        if observation.get("before_fresh") is True:
            return _verdict(TIER_T1, reason="target was already in a dirty state, cannot attribute execution",
                            proposition=prop, kind=kind,
                            missing=["目标在探针前已处于脏状态，无法归因本次执行"])
        if (observation.get("error") or not observation.get("before_ok", True)
                or not observation.get("after_ok", True)):
            return _verdict(TIER_T1,
                            reason="could not observe: " + str(observation.get("error") or "browser observation unavailable"),
                            proposition=prop, kind=kind,
                            missing=["浏览器观察不可用，无法确认脚本执行"])
        if not observation.get("payload"):
            return _verdict(TIER_T1, reason="browser payload unavailable, cannot attribute execution",
                            proposition=prop, kind=kind,
                            missing=["没有本次探针的 payload，无法归因执行"])
        if observation.get("after_fresh") is True:
            return _verdict(TIER_T3, reason="payload executed, marker appeared only after the action",
                            proposition=prop, kind=kind,
                            observation="payload executed only after the action")
        if observation.get("after_marker"):
            return _verdict(TIER_T1,
                            reason="marker present but not this run's payload "
                                   "(leftover from a previous probe), cannot attribute",
                            proposition=prop, kind=kind,
                            missing=["标记来自历史探针，无法归因本次 payload"])
        return _verdict(TIER_T1, reason="payload did not execute (marker absent before and after)",
                        proposition=prop, kind=kind,
                        missing=["payload 执行标记未出现"])

    fn = _ROUTER.get(kind)
    is_slot = False
    if fn is None:
        fn = _USER_ASSERTION_SLOTS.get(kind)
        is_slot = fn is not None
    if fn is None:
        return apply_authz_force_human_cap(
            _verdict(TIER_UNIMPLEMENTED,
                     reason="类型 %r 暂无断言实现（不判定）" % kind,
                     proposition=prop, kind=kind, state="unimplemented"),
            kind, context=context, evidence_body=evidence_body,
            request_args=request_args, result_head=result_head,
        )
    if is_slot:
        # TODO 槽位即使被调用也不产生结论
        why = "TODO: %s 断言待用户实现（已预留槽位）" % kind
        try:
            res = fn(evidence_body or "", request_args or "", _status_of(status),
                     str(result_head or ""), context=context)
            if isinstance(res, (tuple, list)) and len(res) >= 2 and str(res[1]).strip():
                why = str(res[1])
        except Exception:                                        # noqa: BLE001
            pass
        return apply_authz_force_human_cap(
            _verdict(TIER_UNIMPLEMENTED, reason=why,
                     proposition=prop, kind=kind, state="unimplemented"),
            kind, context=context, evidence_body=evidence_body,
            request_args=request_args, result_head=result_head,
        )

    st = _coerce_ssrf_status(status) if kind == "ssrf" else _status_of(status)
    _OBSERVATIONAL = ("config", "component", "cors", "cookie_flags", "oauth_redirect")
    has_rich_ctx = isinstance(context, dict) and bool(
        context.get("differential") or context.get("snapshots")
        or context.get("contrast") or context.get("write_readback")
        or context.get("upload_probe") or context.get("oob_observation")
        or context.get("oauth_redirect_probe") or context.get("deserialization_probe")
    )
    if (not evidence_body
            and kind not in (
                "idor", "unauth_access", "state_change", "func_authz",
                "csrf", "sensitive_file", "mass_assignment", "stale_session",
            )
            and kind not in _OBSERVATIONAL and not has_rich_ctx):
        return apply_authz_force_human_cap(
            _verdict(TIER_T1,
                     reason="该证据调用没有 evidence_body（工具不产出原始响应）—— 数据不可用，不判定",
                     proposition=prop, kind=kind,
                     missing=["缺少原始响应正文（evidence_body）"]),
            kind, context=context, evidence_body=evidence_body,
            request_args=request_args, result_head=result_head,
        )

    try:
        dis_env = _DISABLE_ENV_BY_KIND.get(kind)
        if dis_env is not None and os.environ.get(dis_env, "1").strip() == "0":
            v_out = _verdict(TIER_UNIMPLEMENTED,
                             reason="%s 断言被配置停用（%s=0）" % (kind, dis_env),
                             proposition=prop, kind=kind, state="disabled")
            return apply_authz_force_human_cap(
                v_out, kind, context=context,
                evidence_body=evidence_body or "", request_args=request_args,
                result_head=result_head,
            )
        if kind == "state_change":
            res = _assert_state_change(evidence_body, request_args, status, context)
            v_out = _legacy_triple_to_verdict(kind, res, implemented=True,
                                              proposition=prop, context=context)
            return apply_authz_force_human_cap(
                v_out, kind, context=context,
                evidence_body=evidence_body or "", request_args=request_args,
                result_head=result_head,
            )
        sig = inspect.signature(fn)
        params = sig.parameters
        pos_params = [
            p for p in params.values()
            if p.name != "context"
            and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        if "context" in params:
            if len(pos_params) >= 4:
                res = fn(evidence_body or "", request_args or "", st, str(result_head or ""), context=context)
            else:
                res = fn(evidence_body or "", request_args or "", st, context=context)
        elif len(pos_params) >= 4:
            res = fn(evidence_body or "", request_args or "", st, str(result_head or ""))
        else:
            res = fn(evidence_body or "", request_args or "", st)
        v_out = _legacy_triple_to_verdict(kind, res, implemented=True,
                                          proposition=prop, context=context)
        return apply_authz_force_human_cap(
            v_out, kind, context=context,
            evidence_body=evidence_body or "", request_args=request_args,
            result_head=result_head,
        )
    except Exception as e:                                       # noqa: BLE001
        return _verdict(None, reason="断言内部错误（%s）—— 不判定，请查日志" % type(e).__name__,
                        passed=False, supported=False, implemented=True,
                        terminal=False, proposition=prop, state="error", kind=kind)

def assert_evidence(kind, evidence_body, request_args=None, status=None,
                    result_head=None, context=None):
    """三元组兼容接口：`(passed, reason, supported)`，内部委托 `assess_evidence()`。

    `passed` 仅在 T3 时为 True；`supported` 仅在判据已实现时为 True。
    """
    verdict = assess_evidence(
        kind, evidence_body, request_args=request_args, status=status,
        result_head=result_head, context=context)
    return (bool(verdict.get("passed")),
            str(verdict.get("reason") or ""),
            bool(verdict.get("supported")))


# 负向判据：在同目标全部调用（含失败记录）中检索与结论直接矛盾的类型专属反证
_DENY_STATUS = {401, 403, 407}
_ACCESS_CLAIMS = {"idor", "auth_bypass", "file_read", "ssrf"}


def candidate_calls(finding, records, limit=3):
    """检索同目标候选调用（包含失败记录，以免遗漏反证）。"""
    if not isinstance(records, list):
        return []
    tgt = str(finding.get("target") or "").strip()
    if not tgt:
        return []
    frags = re.findall(r"https?://[^\s，,）)]+", tgt) + re.findall(r"/[A-Za-z0-9_\-./]{2,}", tgt)
    frags = [f for f in dict.fromkeys(frags) if len(f.strip("/")) >= 2]
    if not frags:
        return []
    out = []
    for r in records:
        if not isinstance(r, dict) or r.get("event") != "tool_call":
            continue
        blob = str(r.get("args") or "") + " " + str(r.get("url") or "")
        if not any(f[:48] in blob for f in frags):
            continue
        out.append(r)
    return out[-max(1, min(int(limit), 8)):]        # 最近的 N 条，不是最早的


def _auth_ctx(rec):
    """粗判一次调用的认证上下文：带不带 Authorization / Cookie。

    用途：负向校验时，**不能拿"无凭据的 403"去推翻"带凭据的越权"**。
    返回 True（带认证）/ False（不带）/ "?"（拿不到 args）。
    """
    a = rec.get("args")
    if not isinstance(a, str) or not a.strip():
        return "?"
    try:
        d = json.loads(a)
    except Exception:                                            # noqa: BLE001
        return "?"
    if not isinstance(d, dict):
        return "?"
    h = d.get("headers") or {}
    if not isinstance(h, dict):
        return False
    low = {str(k).lower() for k in h}
    return bool({"authorization", "cookie", "x-api-key"} & low)


def _encoded_forms(frag):
    return {
        frag.replace("<", "&lt;").replace(">", "&gt;"),
        frag.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"),
        frag.replace('"', "&quot;").replace("'", "&#x27;"),
        frag.replace("<", "%3C").replace(">", "%3E"),
        frag.replace("'", "\\'"),
    }


def refute_evidence(kind, candidates):
    """负向判据：从候选调用里找**直接反证**。

    返回 (refuted: bool, reason: str, supported: bool)
        refuted=True  有直接反证 → 结论**可以被推翻**
        supported=False 该类型没有负向判据（不判定，保持原状）
    """
    cands = [c for c in (candidates or []) if isinstance(c, dict)]
    if not cands:
        # 无候选调用时视为数据不足，不构成反证
        return False, "没有任何候选调用（不判定）", False

    # ① 访问类：所有候选均有状态码、全部被拒且认证上下文一致时才构成反证
    if kind in _ACCESS_CLAIMS:
        statuses = [status_of(c) for c in cands]
        if any(s is None for s in statuses):
            return (False, "有 %d 条候选没有状态码 —— 判不了（不判定）"
                    % sum(1 for s in statuses if s is None), False)
        ctxs = {_auth_ctx(c) for c in cands}
        if len(ctxs) > 1:
            return (False, "候选调用的认证上下文不一致（%s）—— "
                           "无凭据的拒绝不能推翻带凭据的结论（不判定）"
                    % "/".join(str(x) for x in sorted(ctxs)), False)
        if all(s in _DENY_STATUS for s in statuses):
            return (True, "同目标 %d 次调用（认证上下文一致=%s）全部被拒（HTTP %s）—— "
                          "本次未能复现原发现"
                    % (len(statuses), ctxs.pop(), "/".join(str(s) for s in sorted(set(statuses)))),
                    True)
        return False, "没有出现一致的拒绝", True

    # ② XSS：payload 仅以编码形式出现构成反证
    if kind == "xss":
        # 逐次调用判定：仅在同一次调用中只有编码回显、无原始回显时构成反证
        use_lexical = _xss_lexical_ctx_enabled()
        any_body = False
        for c in cands:
            raw_b = c.get("evidence_body")
            body = raw_b if isinstance(raw_b, str) else ""
            if not body.strip():
                continue
            any_body = True
            raw = enc = False
            raw_c_args = c.get("args")
            c_args = raw_c_args if isinstance(raw_c_args, (dict, str)) else ""
            for p in _args_payloads(c_args):
                frags = re.findall(
                    r"<[a-zA-Z][^>]{0,80}>|on\w+\s*=\s*[\"']?[^\"'>\s]{0,60}", p)
                for frag in frags:
                    if len(frag) < 6:
                        continue
                    if use_lexical:
                        if _count_executable_xss_occurrences(body, frag) > 0:
                            raw = True
                        if (
                            any(e and e != frag and e in body for e in _encoded_forms(frag))
                            or (frag in body and any(e and e != p and e in body for e in _encoded_forms(p)))
                        ):
                            enc = True
                    else:
                        if frag in body:
                            raw = True
                        if any(e and e in body for e in _encoded_forms(frag)):
                            enc = True
            if enc and not raw:
                return (True, "同一次调用里 payload **只以编码形式**回显 —— "
                              "输出编码生效，本次未能复现原发现", True)
            if raw:
                return False, "payload 原样回显（不反驳）", True
        if not any_body:
            return False, "候选调用没有原始响应（不判定）", False
        return False, "未发现编码证据", True

    # ③ 其余类型缺乏可靠的单次调用反证信号，保守不判定
    return False, "类型 %r 没有可靠的负向判据（不判定）" % kind, False


def review_needs_validation(finding, records, validate_mod=None):
    """对 likely/speculative 级 finding 做负向校验，检索是否存在直接反证。

    返回 dict: {"outcome": "refuted"|"no_counter_evidence"|"not_applicable", "reason": str, "kind": str, "n_calls": int}
    """
    kind = infer_kind(finding)
    cands = candidate_calls(finding, records)
    if not cands:
        return {"outcome": "not_applicable", "kind": kind, "n_calls": 0,
                "reason": "找不到同目标的调用记录（不判定）"}
    refuted, why, supported = refute_evidence(kind, cands)
    if not supported:
        return {"outcome": "not_applicable", "kind": kind, "n_calls": len(cands),
                "reason": why}
    if refuted:
        return {"outcome": "refuted", "kind": kind, "n_calls": len(cands),
                "reason": why}
    return {"outcome": "no_counter_evidence", "kind": kind, "n_calls": len(cands),
            "reason": why}
