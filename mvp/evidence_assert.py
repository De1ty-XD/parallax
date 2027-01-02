#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""evidence_assert —— 按攻击类型对原始证据做纯函数五档断言（不联网、不调模型、不写文件）。"""
import base64, difflib, hashlib, html, inspect, json, os, re, urllib.parse
import confidentiality, entities, ownership, slot_asserts
try:
    import js_analysis as _jsa
except ImportError:
    _jsa = None

TIER_T3, TIER_T2, TIER_T1, TIER_EXPLAINED, TIER_UNIMPLEMENTED = "T3", "T2", "T1", "explained", "unimplemented"
VERDICT_TIERS = (TIER_T3, TIER_T2, TIER_T1, TIER_EXPLAINED, TIER_UNIMPLEMENTED)
TIER_TO_ASSERT_STATE = {TIER_T3: "passed", TIER_T2: "likely", TIER_T1: "insufficient_evidence", TIER_EXPLAINED: "failed", TIER_UNIMPLEMENTED: "not_evaluated"}

AUTHZ_LANE_A, AUTHZ_LANE_B, AUTHZ_LANE_C, AUTHZ_LANE_TECH = "A_human_authz", "B_tech_auth", "C_self_proving_secret", "tech_non_authz"
_A_TIER_KINDS = frozenset({"idor", "func_authz", "mass_assignment", "state_change", "stale_session"})
_B_TIER_KINDS = frozenset({"auth_bypass", "jwt_alg_none", "weak_reset_token", "credential_in_asset"})
_C_TIER_KINDS = frozenset({"sensitive_file", "config", "config_disclosure"})
_B_BASIS_KINDS = frozenset({"same_principal_consistency", "login_negative_control", "jwt_forged", "jwt_alg_none", "credential_login"})
_C_BASIS_KINDS = frozenset({"baseline_confidentiality", "ctf_flag"})
DEFAULT_CTF_FLAG_REGEX = r"(?i)(?<![a-z0-9_.])(?:[a-z0-9_]{0,16}flag|ctf[a-z0-9_]{0,12})\{[^}\r\n]{4,128}\}"
_CTF_B64_CHUNK_RE = re.compile(r"\b[A-Za-z0-9+/_-]{16,4096}={0,2}\b")

def build_assertion_context(*, task=None, actor=None, request=None, response=None, baseline=None, contrast=None, differential=None, snapshots=None, extra=None):
    """构造标准 AssertionContext 字典，同时保留向后兼容字段（viewer/differential）。"""
    t = task if isinstance(task, dict) else {}
    a = actor if isinstance(actor, dict) else {}
    req = request if isinstance(request, dict) else {}
    resp = response if isinstance(response, dict) else {}
    iid = str(a.get("identity_id") or "anonymous")
    ap = req.get("auth_presented")
    sc = resp.get("set_cookies")
    clen = resp.get("content_length")
    ctx = {
        "task": {
            "task_id": t.get("task_id"), "attack": t.get("attack"), "endpoint": t.get("endpoint") or t.get("target"),
            "method": str(t.get("method") or req.get("method") or "GET").upper(),
            "invariant_spec": t.get("invariant_spec") or t.get("invariant"),
        },
        "actor": {
            "identity_id": iid, "is_anonymous": bool(a.get("is_anonymous", iid == "anonymous")),
            "role": a.get("role"), "role_source": a.get("role_source"), "team": a.get("team"), "team_source": a.get("team_source"),
            "echo_suppressed": a.get("echo_suppressed") is True, "principal_verified": a.get("principal_verified") is True,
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
            **({"auth_presented": {"has_cookie": bool(ap.get("has_cookie")), "has_authorization": bool(ap.get("has_authorization")), "scheme": str(ap.get("scheme") or "")}} if isinstance(ap, dict) else {}),
        },
        "response": {
            "status": _status_of(resp.get("status")),
            "headers": dict(resp["headers"]) if isinstance(resp.get("headers"), dict) else {},
            "set_cookies": list(sc) if isinstance(sc, (list, tuple)) else ([sc] if isinstance(sc, str) and sc.strip() else []),
            "content_type": str(resp.get("content_type") or ""),
            "body": str(resp.get("body") or ""),
            **({"content_length": clen} if isinstance(clen, int) and not isinstance(clen, bool) else {}),
        },
        "baseline": baseline, "contrast": contrast, "differential": differential, "snapshots": snapshots,
    }
    if not ctx["actor"]["is_anonymous"]:
        v_dict = {"identity_id": iid, "claims": dict(ctx["actor"]["claims"])}
        for fk in ("team", "role"):
            if ctx["actor"].get(fk):
                v_dict[fk] = ctx["actor"][fk]
        if ctx["actor"].get("conflicts"):
            v_dict["conflicts"] = list(ctx["actor"]["conflicts"])
        ctx["viewer"] = v_dict
    if isinstance(extra, dict):
        for k, v in extra.items():
            ctx.setdefault(k, v)
    return ctx

def authz_force_human_enabled() -> bool:
    return os.environ.get("FX_AUTHZ_FORCE_HUMAN", "1") != "0"

def detect_ctf_flag(evidence_body, *, profile=None, flag_regex=None):
    """仅在 --profile ctf 下按配置正则检测目标旗帜（支持 Base64 载荷解码检测）。"""
    if str(profile or "").strip().lower() != "ctf" or not isinstance(evidence_body, str) or not evidence_body:
        return None
    pat = str(flag_regex or DEFAULT_CTF_FLAG_REGEX).strip()
    if not pat:
        return None
    try:
        rx = re.compile(pat)
    except re.error:
        return None
    if m := rx.search(evidence_body):
        return m.group(0)
    checked = 0
    for bm in _CTF_B64_CHUNK_RE.finditer(evidence_body):
        if checked >= 8:
            break
        norm = bm.group(0).replace("-", "+").replace("_", "/")
        pad = (-len(norm)) % 4
        if pad == 3:
            continue
        checked += 1
        try:
            raw = base64.b64decode(norm + ("=" * pad), validate=False)
        except Exception:  # noqa: BLE001
            continue
        if raw and (txt := raw.decode("utf-8", "ignore")):
            if sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t") / max(1, len(txt)) >= 0.8 and (dm := rx.search(txt)):
                return dm.group(0)
    return None

def _request_echoes_ctf_flag(flag_val: str, request_args=None, context=None) -> bool:
    if not isinstance(flag_val, str) or not flag_val:
        return False
    needles = {flag_val, flag_val.lower()}
    try:
        if len(b64_f := base64.b64encode(flag_val.encode("utf-8")).decode("ascii").rstrip("=")) >= 8:
            needles.add(b64_f)
    except Exception:  # noqa: BLE001
        pass
    blobs = []
    if request_args is not None:
        blobs.append(json.dumps(request_args, ensure_ascii=False) if isinstance(request_args, (dict, list)) else str(request_args))
    if isinstance(context, dict) and isinstance(req := context.get("request"), dict):
        blobs.extend(str(req[k]) for k in ("url", "body") if req.get(k) is not None)
        if isinstance(req.get("headers"), dict):
            blobs.append(json.dumps(req["headers"], ensure_ascii=False))
    f_low = flag_val.lower()
    for blob in blobs:
        if not blob:
            continue
        low_b = blob.lower()
        try:
            unq_b = urllib.parse.unquote_plus(blob).lower()
        except Exception:  # noqa: BLE001
            unq_b = low_b
        if flag_val in blob or f_low in low_b or f_low in unq_b or any(nd in blob for nd in needles if nd not in (flag_val, f_low)):
            return True
    return False

def _extract_body_head_from_result_head(result_head) -> str:
    return slot_asserts.scan_result_head_str(result_head, "body_head", allow_unterminated=True)

def _detect_ctf_flag_in_context(evidence_body, *, context=None, request_args=None, result_head=None):
    ctx = context if isinstance(context, dict) else {}
    if str(ctx.get("profile") or "").strip().lower() != "ctf":
        return None
    resp = ctx.get("response") if isinstance(ctx.get("response"), dict) else {}
    candidates = [s for s in (evidence_body if isinstance(evidence_body, str) else "", resp.get("body") if isinstance(resp.get("body"), str) else "") if s]
    if (rh_bh := _extract_body_head_from_result_head(result_head)) and rh_bh not in candidates:
        candidates.append(rh_bh)
    if isinstance(resp_hdrs := resp.get("headers"), dict) and resp_hdrs:
        candidates.append("\n".join(f"{k}: {v}" for k, v in resp_hdrs.items() if v is not None))
    if isinstance(set_cks := resp.get("set_cookies"), (list, tuple)) and set_cks:
        candidates.append("\n".join(json.dumps(c, ensure_ascii=False) if isinstance(c, dict) else str(c) for c in set_cks))
    for blob in dict.fromkeys(candidates):
        if (hit := detect_ctf_flag(blob, profile="ctf", flag_regex=ctx.get("flag_regex"))) and not _request_echoes_ctf_flag(hit, request_args=request_args, context=ctx):
            return hit
    return None

def classify_authz_lane(kind, *, verdict=None, context=None, evidence_body="", request_args=None, result_head=None) -> str:
    """单一真相源：按越权三档切分规则判定 A/B/C 档位。"""
    k = str(kind or "").strip().lower()
    v = verdict if isinstance(verdict, dict) else {}
    ctx = context if isinstance(context, dict) else {}
    prop = v.get("proposition") if isinstance(v.get("proposition"), dict) else {}
    exp = prop.get("expected") if isinstance(prop.get("expected"), dict) else {}
    basis_kind, exp_lane, reason = str(exp.get("basis_kind") or "").strip().lower(), str(exp.get("authz_lane") or "").strip(), str(v.get("reason") or "")
    if _detect_ctf_flag_in_context(evidence_body, context=ctx, request_args=request_args, result_head=result_head) or basis_kind in _C_BASIS_KINDS:
        return AUTHZ_LANE_C
    if basis_kind in _B_BASIS_KINDS or k in _B_TIER_KINDS:
        return AUTHZ_LANE_B
    if k in _C_TIER_KINDS:
        return AUTHZ_LANE_C
    if k in _A_TIER_KINDS or k == "unauth_access":
        if isinstance(conf_a := ctx.get("confidentiality_assessment"), dict) and conf_a.get("tier") == TIER_T3:
            return AUTHZ_LANE_C
        if k == "unauth_access":
            if "伪造/无签名/提权令牌" in reason or "不可信绕过头" in reason:
                return AUTHZ_LANE_B
            if "敏感凭据/私钥或隐私字段" in reason:
                return AUTHZ_LANE_C
            if str(exp.get("scope") or "").strip().lower() == "page_read" or basis_kind == "resource_class" or "管理界面" in reason or isinstance(ctx.get("resource_class_observation"), dict):
                return AUTHZ_LANE_A
            return AUTHZ_LANE_C if (evidence_body and _has_sensitive_unauth_body(evidence_body, context=ctx)) else AUTHZ_LANE_A
        if k == "func_authz" and ("不可信绕过头" in reason or ("客户端头" in reason and basis_kind == "same_principal_consistency")):
            return AUTHZ_LANE_B
        return exp_lane if exp_lane in (AUTHZ_LANE_A, AUTHZ_LANE_B, AUTHZ_LANE_C) else AUTHZ_LANE_A
    return AUTHZ_LANE_TECH

def apply_authz_force_human_cap(verdict, kind, *, context=None, evidence_body="", request_args=None, result_head=None):
    """不可绕过执行硬闸：标注 authz_lane，并在 FX_AUTHZ_FORCE_HUMAN=1 时将 A 档上限锁定为 T2。"""
    if not isinstance(verdict, dict):
        return verdict
    lane = classify_authz_lane(kind, verdict=verdict, context=context, evidence_body=evidence_body, request_args=request_args, result_head=result_head)
    verdict["authz_lane"] = lane
    ctx = context if isinstance(context, dict) else {}
    if str(ctx.get("profile") or "").strip().lower() == "ctf":
        if matched_flag := _detect_ctf_flag_in_context(evidence_body, context=ctx, request_args=request_args, result_head=result_head):
            verdict["ctf_flag_matched"], verdict["ctf_flag_value"], verdict["authz_lane"] = True, matched_flag, AUTHZ_LANE_C
            lane = AUTHZ_LANE_C
            if verdict.get("tier") != TIER_T3:
                old_r, tag = str(verdict.get("reason") or "").strip(), "命中 CTF 旗帜正则（自证 C 档自动确认）"
                verdict.update(tier=TIER_T3, passed=True, supported=True, terminal=True, missing=[], reason=f"{old_r}；{tag}" if old_r else tag)
                prop = verdict.get("proposition") if isinstance(verdict.get("proposition"), dict) else {}
                prop["expected"] = {"decision": "deny", "basis_kind": "ctf_flag", "rule": "CTF 档位命中目标旗帜正则，自证高敏暴露", "rule_ref": "profile://ctf/flag-regex"}
                verdict["proposition"] = prop
    if authz_force_human_enabled() and lane == AUTHZ_LANE_A and verdict.get("tier") == TIER_T3:
        cap_msg = "A 档语义/业务越权强制人工早转交（FX_AUTHZ_FORCE_HUMAN=1），自动判定上限 T2，需人工确认后方可落 human_confirmed"
        prev_missing = [str(x) for x in (verdict.get("missing") or []) if str(x).strip()]
        if cap_msg not in prev_missing:
            prev_missing.insert(0, cap_msg)
        verdict.update(raw_tier=TIER_T3, authz_capped_to_t2=True, tier=TIER_T2, passed=False, missing=prev_missing)
        prop = verdict.get("proposition") if isinstance(verdict.get("proposition"), dict) else {}
        if not prop.get("observed") and verdict.get("reason"):
            prop["observed"] = str(verdict["reason"])
        verdict["proposition"] = prop
    return verdict

def _proposition_from_context(context):
    ctx = context if isinstance(context, dict) else {}
    task, actor, req = (ctx.get(k) if isinstance(ctx.get(k), dict) else {} for k in ("task", "actor", "request"))
    return {
        "principal": str(actor.get("identity_id") or "anonymous"),
        "action": str(req.get("method") or task.get("method") or "GET").upper(),
        "resource": str(req.get("url") or task.get("endpoint") or ""),
        "expected": None, "observed": "",
    }

def _merge_proposition(defaults, override):
    prop = dict(defaults)
    if isinstance(override, dict):
        for key in ("principal", "action", "resource", "expected", "observed"):
            if override.get(key) is not None:
                prop[key] = override[key]
    return prop

def _verdict(tier, *, reason, passed=None, supported=None, implemented=None, terminal=True, proposition=None, missing=None, observation="", state="assessed", kind=None):
    if tier in VERDICT_TIERS:
        supported = implemented = (tier != TIER_UNIMPLEMENTED)
        passed = (tier == TIER_T3)
    prop = _merge_proposition(_proposition_from_context(None), proposition)
    if observation and not prop.get("observed"):
        prop["observed"] = str(observation)
    return {
        "kind": kind, "tier": tier, "passed": bool(passed), "supported": bool(supported), "implemented": bool(implemented),
        "terminal": bool(terminal), "reason": str(reason or ""), "proposition": prop,
        "missing": [str(x) for x in (missing or []) if str(x).strip()], "observation": str(observation or ""), "state": state,
    }

_tier_hint = slot_asserts.tier_hint

def _explained_hint(observation=""):
    return _tier_hint(TIER_EXPLAINED, [], observation)

def _authorization_basis_detail(context):
    return slot_asserts._extract_explicit_basis(context, require_ref=False, allow_rule_key=False) or {}

_confidentiality_baseline_from = slot_asserts._extract_conf_baseline

def _delegation_from(context):
    return context["delegation"] if isinstance(context, dict) and isinstance(context.get("delegation"), dict) else None

def _actor_for_confidentiality(context, viewer):
    ctx = context if isinstance(context, dict) else {}
    actor = dict(ctx.get("actor") or {}) if isinstance(ctx.get("actor"), dict) else {}
    v = viewer if isinstance(viewer, dict) else {}
    claims = v.get("claims") if isinstance(v.get("claims"), dict) else {}
    if not actor.get("identity_id") and v.get("identity_id"):
        actor["identity_id"], actor["is_anonymous"] = v["identity_id"], (str(v["identity_id"]) == "anonymous")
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
    if not owner or not me:
        return False
    owner_key, owner_val = owner
    if _same_identity(me, owner_val, viewer):
        return True
    if owner_key == "email" and "@" in owner_val and "@" not in str(me):
        claims = (viewer or {}).get("claims") if isinstance(viewer, dict) else {}
        if isinstance(claims, dict) and claims.get("email"):
            return False
        if my_team and (item_team := _item_team(item)) and item_team != my_team:
            return False
        local_part = owner_val.split("@", 1)[0].strip().lower()
        if local_part == str(me).strip().lower():
            return not any(isinstance(av := item.get(ak), str) and av.strip() and av.strip().lower() != local_part for ak in ("profile", "username", "name"))
    return False

def _apply_confidentiality_on_record(record, owner_val, is_same_owner, context, viewer, conflicts):
    baseline = _confidentiality_baseline_from(context)
    res_ref = record.get("ref") if isinstance(record, dict) and isinstance(record.get("ref"), str) else "$"
    assessment = slot_asserts.eval_record_confidentiality(
        record, _actor_for_confidentiality(context, viewer), ctx=context, record_owner=owner_val,
        is_same_owner=is_same_owner, delegation=_delegation_from(context), baseline=baseline, conflicts=conflicts, resource_ref=res_ref,
    )
    return assessment, baseline is not None

def _confidentiality_verdict_tuple(assessment, *, basis_present=False):
    tier, observed = assessment.get("tier"), (assessment.get("observed") or "")
    reason, expected = (assessment.get("reason") or observed), assessment.get("expected")
    missing = list(assessment.get("missing") or []) or (["缺少适用的保密依据或接收者权限声明"] if tier == TIER_T2 else [])
    return slot_asserts._verdict_tuple(tier, reason=reason, observed=observed, missing=missing, expected=expected if (tier != TIER_EXPLAINED and expected) else None)

def _authorization_expected(basis):
    return {"decision": basis["decision"], "rule": basis["text"], "rule_ref": basis["rule_ref"]}

_AUTHORIZATION_DECISION_MISSING = "授权规则未给出可判定的预期决定"

def _authorized_pass(reason, basis):
    expected = {"expected": _authorization_expected(basis)}
    if basis["decision"] == "deny":
        return True, reason, True, {"proposition": expected, "observed": reason}
    if basis["decision"] == "allow":
        return False, reason, True, _tier_hint(TIER_EXPLAINED, observation=reason, proposition=expected)
    return False, reason, True, _tier_hint(TIER_T2, [_AUTHORIZATION_DECISION_MISSING], reason, expected)

def _config_expected(attributes, requirements):
    attrs = [str(a) for a in (attributes or ()) if str(a).strip()]
    return {"attributes": attrs, "requirements": [str(r) for r in (requirements or ()) if str(r).strip()]} if attrs else None

def _legacy_triple_to_verdict(kind, res, *, implemented, proposition, context):
    detail = None
    if isinstance(res, dict) and res.get("tier") in VERDICT_TIERS:
        detail, ok, why, data_ok = res, bool(res.get("passed")), str(res.get("reason") or ""), bool(res.get("supported", True))
    elif isinstance(res, (tuple, list)) and len(res) >= 2:
        ok, why = bool(res[0]), str(res[1] or "")
        data_ok = bool(res[2]) if len(res) >= 3 else True
        detail = res[3] if len(res) >= 4 and isinstance(res[3], dict) else None
    else:
        return _verdict(None, reason="断言返回值不是三元组或 verdict", passed=False, supported=False, implemented=implemented, terminal=False, proposition=proposition, state="error", kind=kind)
    if detail is not None and detail.get("tier") in VERDICT_TIERS:
        tier = detail["tier"]
        raw_m = detail.get("missing")
        missing = [v.strip() for v in raw_m if isinstance(v, str) and v.strip()] if isinstance(raw_m, (list, tuple)) else []
        observed = detail.get("observed") or detail.get("observation") or why
        if tier == TIER_T2 and not missing:
            return _verdict(TIER_T1, reason=why + "（T2 缺少具体缺项，按 T1 处理）", proposition=proposition, observation=observed, missing=[], kind=kind)
        return _verdict(tier, reason=detail.get("reason") or why, proposition=_merge_proposition(proposition or {}, detail.get("proposition")),
                        missing=missing, observation=observed, terminal=detail.get("terminal", True), state=detail.get("state") or "assessed", kind=kind)
    if ok and data_ok:
        d_dict = detail if isinstance(detail, dict) else {}
        return _verdict(TIER_T3, reason=why, proposition=_merge_proposition(proposition or {}, d_dict.get("proposition")),
                        observation=d_dict.get("observed") or d_dict.get("observation") or why, kind=kind)
    return _verdict(TIER_T1, reason=why, proposition=proposition, observation=why, kind=kind)

_KIND_RULES = [
    ("idor", r"idor|越权|属主|跨租户|跨用户|非本人|别人的|遍历\s*id|other tenant|privilege escalation|owner\s*过滤|水平越权|owner=|可读.*他人|读取.*他人|可直接读取.*文档|缺.{0,6}归属校验|归属校验.{0,6}缺"),
    ("sqli", r"sql\s*注入|sql注入|sqlmap|union|盲注|sql syntax|mysqli|ORA-|数据库报错|sql\s*injection|LIKE\s*子句|布尔恒真"),
    ("file_read", r"路径穿越|目录穿越|任意文件|读文件|file read|traversal|passwd|\.\./|绝对路径.*读|读取.*文件"),
    ("xss", r"\bxss\b|跨站脚本|反射型|存储型|dom\s*xss|script\s*注入|innerHTML|document\.cookie"),
    ("ssrf", r"\bssrf\b|服务端请求伪造|内网探测|指向内网|内网可达|取回.*元数据|云元数据|metadata|fetch.*url|url.*参数.*内网"),
    ("cmdi", r"命令注入|command injection|\brce\b|代码执行|命令执行|shell"),
    ("unauth_access", r"未授权访问|unauth(?:orized)?\s*access"),
    ("auth_bypass", r"认证绕过|身份认证|无鉴权|auth\s*bypass|weak password|弱口令|自签|伪造.*令牌|alg[=\-_]?none|无签名|绕过.*校验|scope\s*校验|未鉴权|无认证|无需认证|默认口令"),
    ("cors", r"\bcors\b|跨域|access-control-allow-origin|acao"),
    ("component", r"\bcve-\d{4}-\d+|过时组件|版本过旧|outdated|已知漏洞|版本泄露"),
    ("config", r"安全头|响应头|点击劫持|clickjack|x-frame|hsts|\bcsp\b|信息泄露|明文返回|泄露.*密钥|硬编码|credentials?\s*泄露|配置泄露|debug/config|口令哈希|pass_?hash|\bSSN\b|\bPII\b|批量泄露|敏感数据|无需认证即返回|无鉴权.*返回|未鉴权.*泄露"),
]

def infer_kind(finding) -> str:
    if not isinstance(finding, dict):
        return "unknown"
    if isinstance(atk := finding.get("attack"), str) and (atk_norm := atk.strip().lower()) in _ROUTER:
        return atk_norm
    title = str(finding.get("title") or "")
    for text in ([title] if title else []) + [" ".join(str(finding.get(k) or "") for k in ("title", "evidence", "impact", "description", "class")).lower()]:
        for kind, pat in _KIND_RULES:
            if re.search(pat, text, re.I):
                return kind
    return "unknown"

def status_of(rec):
    st = slot_asserts.extract_audit_status(rec)
    return st if isinstance(st, int) and st >= 0 else None

_REJECT_STATUS = {401, 403, 407, 451}

def _status_of(status):
    return status if isinstance(status, int) and not isinstance(status, bool) else None

def _ok2xx(st):
    return isinstance(st, int) and 200 <= st < 300

def _args_payloads(args_text):
    a = args_text if isinstance(args_text, dict) else slot_asserts._safe_json(args_text)
    if not isinstance(a, dict):
        return []
    out = [v for k in ("data", "body") if isinstance(v := a.get(k), str) and len(v) >= 4]
    if isinstance(u := a.get("url") or "", str):
        for m in re.finditer(r"[?&][^=]+=([^&#]{4,})", u):
            raw = m.group(1)
            out.append(raw)
            try:
                if (dec := urllib.parse.unquote_plus(raw)) != raw:
                    out.append(dec)
            except Exception:  # noqa: BLE001
                pass
    return out

# 共享文件内容与命令输出特征表（供 file_read / cmdi / xxe 共用匹配器）
_FILE_READ_PATTERNS = (
    (r"root:x:0:0:", "/etc/passwd"),
    (r"BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY", "私钥"),
    (r"\[(?:extensions|fonts|core)\]\s*$", "php.ini"),
    (r"uid=\d+\([^)]+\)\s+gid=\d+", "命令/系统信息"),
)
_CMDI_OUTPUT_PATTERNS = (
    (r"uid=\d+\([^)]*\)\s+gid=\d+", "id 命令输出"),
    (r"^root:.*:0:0:", "/etc/passwd（cat 输出）"),
    (r"Windows IP Configuration|Volume Serial Number", "Windows 命令输出"),
    (r"total \d+\s*\n(?:[-dl][rwx-]{9}.*\n)+", "ls -l 输出"),
)
_FILE_CONTENT_PATTERNS = (
    (r"root:x:0:0", "passwd 内容"),
    (r"\[boot loader\]|\[fonts\]", "boot.ini / win.ini 内容"),
    (r"daemon:x:\d+", "passwd 系统账号行"),
    (r"<\?xml[^>]*\?><r>.*(root:|/bin/(ba)?sh)", "实体展开后的文件内容"),
)

def _match_content_sig(text, patterns, *, base_body=""):
    for pat, what in patterns:
        if re.search(pat, text, re.I | re.M) and not (base_body and re.search(pat, base_body, re.I | re.M)):
            return what
    return None

def _assert_file_read(ev, args, status):
    if not ev:
        return False, "无证据片段"
    hit = _match_content_sig(ev, _FILE_READ_PATTERNS)
    return (True, "响应含 %s 的特征" % hit) if hit else (False, "响应里没有可见的目标文件内容特征")

# 共享注入差分核查（受控计算标记回显差分 + 受控三点时延差分）
def _check_computed_marker_diff(diff, ev, args, st, *, base_fallback="", min_len=8, require_input=False):
    if not isinstance(diff, dict) or not diff:
        return ""
    base = diff.get("baseline") if isinstance(diff.get("baseline"), dict) else {}
    inj = diff.get("injected") if isinstance(diff.get("injected"), dict) else {}
    marker = str(diff.get("marker") or "").strip()
    if len(marker) < min_len:
        return ""
    i_st = _status_of(inj.get("status", st))
    if i_st is not None and not (200 <= i_st < 300):
        return ""
    req_lit = str(diff.get("raw_input") or args or "")
    if require_input and not req_lit:
        return ""
    b_body, i_body = str(base.get("body") or base_fallback), str(inj.get("body") or ev or "")
    return marker if (marker in i_body and marker not in b_body and marker not in req_lit and marker not in str(args or "")) else ""

def _check_three_point_timing_diff(diff, st, *, check_base_2xx=True):
    if not isinstance(diff, dict) or not diff:
        return None
    base, inj, ctl = (diff.get(k) if isinstance(diff.get(k), dict) else {} for k in ("baseline", "injected", "control"))
    b_ms, i_ms, c_ms, delay_ms = base.get("elapsed_ms"), inj.get("elapsed_ms"), ctl.get("elapsed_ms"), diff.get("delay_ms")
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (b_ms, i_ms, c_ms, delay_ms)):
        return None
    b_st, i_st, c_st = _status_of(base.get("status")), _status_of(inj.get("status", st)), _status_of(ctl.get("status"))
    if delay_ms >= 1500 and i_ms >= b_ms + delay_ms * 0.8 and c_ms < b_ms + delay_ms * 0.4:
        if (not check_base_2xx or b_st is None or 200 <= b_st < 300) and (i_st is None or 200 <= i_st < 300) and (c_st is None or 200 <= c_st < 300):
            return b_ms, i_ms, c_ms
    return None

_LOGIN_INJECT_TRIGGER_RE = re.compile(r"['\"]\s*(?:--|#|/\*|;|\bOR\b|\bAND\b|\bUNION\b)", re.I)
_LOGIN_IDENTITY_RE = re.compile(r'"(?:email|username)"\s*:\s*"([^"]+)"', re.I)

def _request_body_dict(args_text):
    a = slot_asserts._safe_json(args_text) if isinstance(args_text, str) else {}
    if not isinstance(a, dict):
        return {}
    raw = a.get("data") if a.get("data") is not None else a.get("body")
    if isinstance(raw, dict):
        return raw
    d = slot_asserts._safe_json(raw) if isinstance(raw, str) else None
    return d if isinstance(d, dict) else {}

_SQLI_TRUE_EQ = r"""(?:(['"])([A-Za-z0-9_]+)\1\s*=\s*\1\2(?:\1|(?![A-Za-z0-9_]))|(?<!['"A-Za-z0-9_])([A-Za-z0-9_]+)\b\s*=\s*(?!['"])\3(?![A-Za-z0-9_'"]))"""
_SQLI_FALSE_EQ = r"""(?:(['"])([A-Za-z0-9_]+)\1\s*=\s*\1(?!\2(?:\1|(?![A-Za-z0-9_])))[A-Za-z0-9_]+(?:\1|(?![A-Za-z0-9_]))|(?<!['"A-Za-z0-9_])([A-Za-z0-9_]+)\b\s*=\s*(?!['"])(?!\3(?![A-Za-z0-9_'"]))[A-Za-z0-9_]+(?![A-Za-z0-9_'"]))"""
_SQLI_TRUE_PRED_RE = re.compile(rf"(?:\bOR\b|\|\|)\s*(?:\(\s*)*{_SQLI_TRUE_EQ}|(?:\bOR\b|\|\|)\s*(?:\(\s*)*\btrue\b", re.I)
_SQLI_FALSE_PRED_RE = re.compile(rf"(?:\bAND\b|&&)\s*(?:\(\s*)*{_SQLI_FALSE_EQ}|(?:\bAND\b|&&)\s*(?:\(\s*)*\bfalse\b", re.I)
_SQLI_BOOL_TAUTOLOGY_RE = re.compile(rf"(?:\b(?:OR|AND)\b|\|\||&&)\s*(?:\(\s*)*{_SQLI_TRUE_EQ}|(?:\b(?:OR|AND)\b|\|\||&&)\s*(?:\(\s*)*\btrue\b", re.I)
_SQLI_BOOL_CONTRADICTION_RE = re.compile(rf"(?:\b(?:OR|AND)\b|\|\||&&)\s*(?:\(\s*)*{_SQLI_FALSE_EQ}|(?:\b(?:OR|AND)\b|\|\||&&)\s*(?:\(\s*)*\bfalse\b", re.I)

def _norm_bool_template(body_text: str, probe_val: str = "") -> str:
    if not isinstance(body_text, str):
        return ""
    out = body_text
    if isinstance(probe_val, str) and len(probe_val) >= 2:
        for cand in dict.fromkeys((probe_val, html.escape(probe_val, quote=True), html.escape(probe_val, quote=False), urllib.parse.quote(probe_val, safe=""), urllib.parse.quote_plus(probe_val))):
            if isinstance(cand, str) and len(cand) >= 2:
                out = out.replace(cand, "<ECHO>")
    return re.sub(r"\s+", " ", out).strip()

def _dual_algebraic_preds_ok(t1_v, f1_v, t2_v, f2_v, *, verified=False, require_or=False):
    vals = (t1_v, f1_v, t2_v, f2_v)
    distinct = (not any(vals) and verified) if not require_or else False
    if not distinct:
        distinct = all(vals) and t1_v != f1_v and t2_v != f2_v and t1_v != t2_v and f1_v != f2_v and (not require_or or len(set(vals)) == 4)
    if not distinct or (require_or and not all(re.search(r"\bOR\b|\|\|", v, re.I) for v in vals)):
        return False
    return verified or (bool(_SQLI_BOOL_TAUTOLOGY_RE.search(t1_v)) and bool(_SQLI_BOOL_TAUTOLOGY_RE.search(t2_v))
                        and bool(_SQLI_BOOL_CONTRADICTION_RE.search(f1_v)) and bool(_SQLI_BOOL_CONTRADICTION_RE.search(f2_v)))

_ACTIVE_UPLOAD_EXT_RE = re.compile(r"\.(?:html?|xhtml|svg|shtml|xml)\Z", re.I)
_ACTIVE_UPLOAD_MIME_RE = re.compile(r"\A\s*(?:text/html|application/xhtml\+xml|image/svg\+xml)\b", re.I)
_SQL_ERR_PATTERNS = (
    (r"you have an error in your sql syntax", "MySQL 语法错误"),
    (r"warning:\s*mysqli?_", "PHP MySQL 报错"),
    (r"unclosed quotation mark", "MSSQL 引号未闭合"),
    (r"ORA-\d{5}", "Oracle 错误码"),
    (r"SQLITE_ERROR|sqlite3?\.\w+Error", "SQLite 错误"),
    (r"PostgreSQL.*ERROR|pg_query", "PostgreSQL 错误"),
    (r"SQLSTATE\[", "SQLSTATE 错误"),
)

def _sqli_volume(entry):
    body = entry.get("body") if isinstance(entry, dict) else None
    if not isinstance(body, str):
        return None
    try:
        obj = json.loads(body)
    except (ValueError, TypeError):
        return len(body)
    if isinstance(obj, list):
        return len(obj)
    if isinstance(obj, dict):
        for key in ("items", "results", "data", "rows", "articles", "entries", "records", "hits", "matches"):
            value = obj.get(key)
            if isinstance(value, list):
                return len(value)
            if isinstance(value, dict):
                for inner in ("hits", "items", "rows", "records"):
                    if isinstance(value.get(inner), list):
                        return len(value[inner])
    return None

def _assert_sqli(ev, args, status, context=None):
    """SQL 注入：必须有数据库报错或可辨识的注入差分效果。"""
    ctx_d = context if isinstance(context, dict) else {}
    diff = ctx_d.get("differential") if isinstance(ctx_d.get("differential"), dict) else {}
    if not ev and not diff:
        return False, "无证据片段"
    ev = str(ev or "")
    for pat, what in _SQL_ERR_PATTERNS:
        if re.search(pat, ev, re.I):
            return True, "响应含 %s" % what
    st = _status_of(status)
    if st == 200:
        body_d = _request_body_dict(args)
        req_id = body_d.get("email") or body_d.get("username") or body_d.get("user")
        if isinstance(req_id, str) and req_id and (m_trig := _LOGIN_INJECT_TRIGGER_RE.search(req_id)):
            intended = req_id[:m_trig.start()].strip()
            if intended and (ma := _LOGIN_IDENTITY_RE.search(ev)) and ma.group(1).lower() != intended.lower():
                return True, "请求以 %r 身份提交（含注入 token），但响应以 %r 身份登入 —— 跨身份登录绕过" % (intended, ma.group(1))

    base, inj, ctl = (diff[k] if isinstance(diff.get(k), dict) else {} for k in ("baseline", "injected", "control"))
    p_name = str(diff.get("param") or "").strip() or "注入参数"

    if base and inj and ctl and diff.get("same_sibling_fields") is not False:
        b_st, i_st, c_st = _status_of(base.get("status")), _status_of(inj.get("status")), _status_of(ctl.get("status"))
        b_txt, i_txt, c_txt = str(base.get("body") or ""), str(inj.get("body") or ""), str(ctl.get("body") or "")
        b_val, i_val, c_val = str(base.get("value") or ""), str(inj.get("value") or ""), str(ctl.get("value") or "")
        pred_ok = bool(diff.get("boolean_pair_verified")) or (
            bool(i_val and c_val) and not _SQLI_TRUE_PRED_RE.search(b_val) and not _SQLI_FALSE_PRED_RE.search(b_val)
            and bool(_SQLI_TRUE_PRED_RE.search(i_val)) and bool(_SQLI_FALSE_PRED_RE.search(c_val))
        )
        b_denied = (b_st in (400, 401, 403) and not (b_st == 403 and _SSRF_WAF_BLOCK_RE.search(b_txt))) or (_ok2xx(b_st) and bool(_LOGIN_FAILURE_BODY_RE.search(b_txt)))
        c_denied = (c_st in (400, 401, 403) and not (c_st == 403 and _SSRF_WAF_BLOCK_RE.search(c_txt))) or (_ok2xx(c_st) and bool(_LOGIN_FAILURE_BODY_RE.search(c_txt)))
        i_ct = str(inj.get("content_type") or _response_content_type(ctx_d) or "")
        i_usable_2xx = _ok2xx(i_st) and bool(i_txt.strip()) and not _LOGIN_FAILURE_BODY_RE.search(i_txt) and i_txt.strip() not in (b_txt.strip(), c_txt.strip()) and auth_content_usable(i_txt, i_ct)[0]
        i_hdrs = inj.get("headers") if isinstance(inj.get("headers"), dict) else {}
        i_loc = str(i_hdrs.get("location") or i_hdrs.get("Location") or "").strip()
        i_sess_3xx = i_st in (301, 302, 303, 307, 308) and bool(inj.get("issued_session_cookie")) and bool(i_loc) and not re.search(r"(?:^|/)(?:login|signin|auth|error)(?:[/?#]|$)", i_loc, re.I)
        if pred_ok and b_denied and c_denied and (i_usable_2xx or i_sess_3xx):
            return True, "布尔差分成立：固定同组其余字段下，基线（HTTP %s）与假值对照（HTTP %s）均被拒绝，真值布尔谓词（%s）返回 HTTP %s 有效业务响应" % (b_st, c_st, p_name, i_st)

    inj2, ctl2, valid_base = (diff[k] if isinstance(diff.get(k), dict) else {} for k in ("injected2", "control2", "valid_base"))
    dual_fail = None
    if inj and ctl and inj2 and ctl2 and diff.get("same_sibling_fields") is not False:
        quad = (("injected", inj), ("control", ctl), ("injected2", inj2), ("control2", ctl2))
        if quad_bad := [n for n, e in quad if not _ok2xx(_status_of(e.get("status")))]:
            dual_fail = (False, "双代数对布尔差分中 %s 不是 2xx，不能作等价类对照" % "/".join(quad_bad), False)
        elif any(_SSRF_WAF_BLOCK_RE.search(str(e.get("body") or "")) for _, e in quad):
            dual_fail = (False, "双代数对布尔差分包含 WAF 拦截页响应，不能作业务等价类对照", False)
        elif not valid_base and not base:
            dual_fail = (False, "双代数对布尔差分缺少未注入基线对照（baseline / valid_base）", False)
        else:
            t1_v, f1_v, t2_v, f2_v = (str(e.get("value") or "") for _, e in quad)
            if not _dual_algebraic_preds_ok(t1_v, f1_v, t2_v, f2_v, verified=diff.get("dual_boolean_pair_verified") is True):
                dual_fail = (False, "双代数对布尔差分缺少两组独立合法的恒真/恒假谓词对", False)
            else:
                nt1, nf1, nt2, nf2 = (_norm_bool_template(str(e.get("body") or ""), v) for (_, e), v in zip(quad, (t1_v, f1_v, t2_v, f2_v)))
                if not (nt1 or nf1) or nt1 != nt2 or nf1 != nf2:
                    dual_fail = (False, "双代数布尔对响应骨架不一致（T1!=T2 或 F1!=F2），疑似动态页面波动", False)
                elif nt1 == nf1:
                    dual_fail = (False, "双代数布尔对真值与假值响应骨架相同 —— 谓词未改变响应等价类", True)
                else:
                    anchor_err = ""
                    if valid_base:
                        if not _ok2xx(_status_of(valid_base.get("status"))):
                            anchor_err = "有效基准 valid_base 不是 2xx"
                        elif _norm_bool_template(str(valid_base.get("body") or ""), str(valid_base.get("value") or "")) != nt1:
                            anchor_err = "真值布尔响应未回到有效基准 valid_base 等价簇"
                    if not anchor_err and base:
                        if not _ok2xx(_status_of(base.get("status"))):
                            anchor_err = "未注入基线 baseline 不是 2xx"
                        else:
                            nb = _norm_bool_template(str(base.get("body") or ""), str(base.get("value") or ""))
                            b_v_s = str(base.get("value") or "").strip()
                            if valid_base or diff.get("expect_invalid_baseline") is True:
                                anchor_err = "" if nf1 == nb else "假值布尔对照未回到无效基线响应簇"
                            elif diff.get("baseline_is_valid") is True:
                                anchor_err = "" if nt1 == nb else "真值布尔响应未保持有效基线响应簇"
                            elif t1_v and re.search(r"\bOR\b|\|\|", t1_v, re.I):
                                anchor_err = "" if nf1 == nb else "OR 布尔差分假值对照未回到无效基线响应簇"
                            elif t1_v and re.search(r"\bAND\b|&&", t1_v, re.I) and b_v_s and t1_v.startswith(b_v_s):
                                anchor_err = "" if nt1 == nb else "同前缀 AND 布尔恒真响应未保持基线响应簇（疑似输入校验拦截恒真式）"
                            elif nb not in (nf1, nt1):
                                anchor_err = "布尔差分假值/真值均未锚定至基线响应簇"
                    if not anchor_err:
                        return True, "布尔差分成立：参数 %s 两组独立代数布尔对严格二元等价类翻转（真值簇 %d 字节 vs 假值簇 %d 字节）" % (p_name, len(str(inj.get("body") or "")), len(str(ctl.get("body") or "")))
                    dual_fail = (False, anchor_err, False)

    qt1, qf1, qt2, qf2 = (diff[k] if isinstance(diff.get(k), dict) else {} for k in ("quad_t1", "quad_f1", "quad_t2", "quad_f2"))
    if base and qt1 and qf1 and qt2 and qf2 and diff.get("same_sibling_fields") is not False:
        q_entries = (base, qt1, qf1, qt2, qf2)
        q_st_ok = (all(_status_of(e.get("status")) not in (None, 405, 406, 429, 501, 502, 503, 504) for e in q_entries)
                   and _status_of(qt1.get("status")) not in (400, 403, 404, 422) and _status_of(qt2.get("status")) not in (400, 403, 404, 422))
        if q_st_ok and all(not _SSRF_WAF_BLOCK_RE.search(str(e.get("body") or "")) for e in q_entries):
            t1_qv, f1_qv, t2_qv, f2_qv = (str(e.get("value") or "") for e in (qt1, qf1, qt2, qf2))
            if _dual_algebraic_preds_ok(t1_qv, f1_qv, t2_qv, f2_qv, require_or=True):
                sigs = [(_status_of(e.get("status")) or 0, _norm_bool_template(str(e.get("body") or ""), str(e.get("value") or ""))) for e in q_entries]
                if sigs[1] == sigs[3] and sigs[2] == sigs[4] == sigs[0] and sigs[1] != sigs[2]:
                    return True, "布尔差分成立：参数 %s 同关键字双代数 OR 对严格等价类翻转（真值 HTTP %s vs 假值/基线 HTTP %s）" % (p_name, _status_of(qt1.get("status")), _status_of(qf1.get("status")))

    vol_fail = None
    v_base, v_inj, v_ctl = (_sqli_volume(e) if e else None for e in (base, inj, ctl))
    if v_base is not None and v_inj is not None and v_ctl is not None:
        if bad := [n for n, e in (("baseline", base), ("injected", inj), ("control", ctl)) if not _ok2xx(e.get("status"))]:
            vol_fail = (False, "差分观测里 %s 不是 2xx，不能作对照" % "/".join(bad), False)
        else:
            grew, ctl_flat = (v_inj > v_ctl and v_inj >= v_base + 1), (v_ctl <= v_base + max(1, v_base // 5))
            if grew and ctl_flat:
                return True, "布尔差分成立：基线 %d 条，注入真值 %d 条，注入假值 %d 条 —— 真值严格多于假值，且假值回到基线附近" % (v_base, v_inj, v_ctl)
            if v_inj > v_base and not ctl_flat:
                vol_fail = (False, "注入真值 %d 条但假值 %d 条（基线 %d）—— 假值没回到基线，更像输入变化导致的返回量波动，不判定为注入" % (v_inj, v_ctl, v_base), False)
            elif v_inj <= v_ctl:
                vol_fail = (False, "注入真值未高于假值对照（%d vs %d）—— 单对返回量增长判据不满足" % (v_inj, v_ctl), False)

    if diff:
        if mk := _check_computed_marker_diff(diff, ev, args, st, min_len=8):
            return True, "受控 SQL 表达式求值回显确认注入（计算标记 %s 仅在注入响应中出现）" % mk[:32]
        b_body, i_body = str(base.get("body") or ""), str(inj.get("body") or ev or "")
        i_st, req_lit = _status_of(inj.get("status", st)), str(diff.get("raw_input") or args or "")
        if (i_st is None or 200 <= i_st < 300) and re.search(r"version\s*\(\)|sqlite_version\s*\(\)|@@version", req_lit, re.I):
            for v_pat, v_label in ((r"PostgreSQL\s+\d+\.\d+", "PostgreSQL version()"), (r"\b\d+\.\d+\.\d+-MariaDB\b|\b[589]\.\d+\.\d+-(?:MySQL|0ubuntu|deb|log)\b", "MySQL/MariaDB version()"), (r"Microsoft SQL Server\s+20\d{2}", "SQL Server @@version")):
                if re.search(v_pat, i_body, re.I) and not (b_body and re.search(v_pat, b_body, re.I)):
                    return True, "只读数据库版本函数回显确认 SQL 注入（%s）" % v_label
        if t_hit := _check_three_point_timing_diff(diff, st, check_base_2xx=True):
            return True, "受控时延差分确认 SQL 盲注（基线 %.0fms / 延时注入 %.0fms / 零延时对照 %.0fms）" % t_hit

    if dual_fail is not None:
        return dual_fail
    if vol_fail is not None:
        return vol_fail
    return False, "响应里没有数据库报错特征；也没有 baseline/injected/control 三组差分观测", False

_XSS_RENDERABLE_MIMES = frozenset({"text/html", "application/xhtml+xml", "image/svg+xml"})

def _extract_content_type(result_head):
    raw_ct = slot_asserts.scan_result_head_str(result_head, "content_type")
    return raw_ct.split(";", 1)[0].strip().lower() if raw_ct else ""

def _inject_result_head_content_type(context, result_head):
    if isinstance(context, dict) and isinstance(resp := context.get("response"), dict) and not str(resp.get("content_type") or "").strip():
        if ct := slot_asserts.scan_result_head_str(result_head, "content_type").strip():
            resp["content_type"] = ct

def _is_json_like_body(ev):
    s = str(ev or "").strip()
    if not s or s[0] not in '{["':
        return False
    try:
        return isinstance(json.loads(s), (dict, list, str))
    except Exception:  # noqa: BLE001
        pass
    return s[0] in "{[" and (
        s.endswith(("…[TRUNCATED]", "...[TRUNCATED]"))
        or bool(re.match(r'^\{\s*"(?:[^"\\]|\\.)+"\s*:', s))
        or bool(re.match(r'^\[\s*(?:\{\s*"|"(?:[^"\\]|\\.)*"|true\b|false\b|null\b|-?\d)', s))
    )

_BARE_OPEN_OR_CLOSE_TAG_RE = re.compile(r"\A</?[a-zA-Z][a-zA-Z0-9]{0,16}\s*/?>\Z")
_XSS_ELEM_WITH_BODY_RE = re.compile(
    r"<(script|svg|iframe|object|embed|math|style|details|video|audio|marquee|textarea|title|noscript)\b[^>]{0,80}>[^<]{1,80}</\1>"
    r"|<[a-zA-Z][a-zA-Z0-9]{0,16}(?:[\s/]+[^>]{0,80})?(?:\bon\w+\s*=|\b(?:src|href|action|formaction|data|srcdoc)\s*=)[^>]{0,80}>"
    r"|on\w+\s*=\s*[\"']?[^\"'>\s]{1,60}|javascript:[^\"'\s<]{4,}", re.I,
)
_XSS_EXEC_URL_ATTRS = frozenset({"href", "src", "action", "formaction", "data", "srcdoc", "poster", "background", "xlink:href"})
_XSS_RAWTEXT_TAGS = frozenset({"textarea", "title", "style", "xmp", "noembed", "iframe", "noframes", "noscript"})
_XSS_COMMENT_END_RE = re.compile(r"--!?>")
_XSS_BARE_EVENT_RE = re.compile(r"\Aon\w+\s*=", re.I)
_XSS_EVENT_IN_TAG_RE = re.compile(r"\bon\w+\s*=", re.I)
_XSS_MAX_SCAN_CHARS = 262144
_XSS_ASCII_WS = " \t\n\r\f"
_XSS_NON_EXEC_CTX_REASON = "payload 片段虽出现在响应文本或属性值内，但未突破 HTML 转义/引号上下文，不构成可执行 XSS"
_XSS_BASELINE_REASON = "本次响应与基线均含该片段，可执行出现次数没有增加"

def _is_ascii_alpha(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z")

def _count_executable_xss_occurrences(body_text: str, frag: str) -> int:
    """在 HTML 文档词法结构中统计 frag 处于真实可执行上下文的出现次数（非 str 安全返回 0）。"""
    if not isinstance(body_text, str) or not isinstance(frag, str) or not body_text or not frag:
        return 0
    text = body_text[:_XSS_MAX_SCAN_CHARS]
    if frag not in text:
        return 0
    frag_low = frag.lower()
    event_offsets, has_script_url, event_name = set(), False, ""
    if frag.startswith("<"):
        if len(frag) < 2 or not _is_ascii_alpha(frag[1]):
            return 0
        frag_kind = "tag"
        event_offsets = {m.start() for m in _XSS_EVENT_IN_TAG_RE.finditer(frag.split(">", 1)[0])}
        has_script_url = "javascript:" in frag_low and bool(_count_executable_xss_occurrences(frag_low, "javascript:"))
    elif _XSS_BARE_EVENT_RE.match(frag):
        frag_kind, event_name = "event", frag_low.split("=", 1)[0].rstrip()
    elif frag_low.startswith("javascript:"):
        frag_kind = "js_url"
    else:
        return 0

    match_set, max_match_start, pos, flen = set(), -1, 0, len(frag)
    while (idx_m := text.find(frag, pos)) >= 0:
        match_set.add(idx_m)
        max_match_start, pos = idx_m, idx_m + 1
    if not match_set:
        return 0

    n, i, state = len(text), 0, "DATA"
    is_end_tag = needs_event_attr = attr_val_only_ws = False
    tag_name = attr_name = raw_tag = attr_quote = ""
    seen_attrs = set()
    tag_start = attr_start = pending_tag_hits = next_allowed_match = count = 0
    js_mode = "CODE"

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
                if text.startswith(("<!-->", "<!--->"), i):
                    i += 5 if text.startswith("<!-->", i) else 6
                    continue
                if (end := _XSS_COMMENT_END_RE.search(text, i + 4)) is None:
                    break
                i = end.end()
                continue
            if i + 1 < n and text[i + 1] in ("!", "?"):
                is_cd = text[i:i + 9].upper() == "<![CDATA["
                end_pos = text.find("]]>" if is_cd else ">", i + (9 if is_cd else 2))
                if end_pos < 0:
                    break
                i = end_pos + (3 if is_cd else 1)
                continue
            if i + 1 < n and text[i + 1] == "/":
                if i + 2 < n and text[i + 2] == ">":
                    i += 3
                elif i + 2 < n and _is_ascii_alpha(text[i + 2]):
                    state, is_end_tag, tag_name, attr_name, pending_tag_hits, i = "TAG_NAME", True, "", "", 0, i + 2
                else:
                    end_bogus = text.find(">", i + 2)
                    if end_bogus < 0:
                        break
                    i = end_bogus + 1
                continue
            if i + 1 < n and _is_ascii_alpha(text[i + 1]):
                state, is_end_tag, tag_name, attr_name, tag_start = "TAG_NAME", False, "", "", i
                seen_attrs.clear()
                pending_tag_hits = int(frag_kind == "tag" and i in match_set and i >= next_allowed_match)
                needs_event_attr = bool(pending_tag_hits and event_offsets)
                if pending_tag_hits:
                    next_allowed_match = i + flen
            i += 1
            continue

        if state == "RAWTEXT":
            close_prefix, search_pos, closed = "</" + raw_tag, i, False
            plen = len(close_prefix)
            while (lt_pos := text.find("</", search_pos)) >= 0:
                after_pos = lt_pos + plen
                if text[lt_pos:after_pos].lower() == close_prefix and after_pos < n and text[after_pos] in " \t\n\r\f/>":
                    is_end_tag, tag_name, state, i, closed = True, raw_tag, "TAG_NAME", after_pos, True
                    break
                search_pos = lt_pos + 2
            if not closed:
                break
            continue

        if state == "SCRIPT_DATA":
            if text[i] == "<" and text[i:i + 8].lower() == "</script" and i + 8 < n and text[i + 8] in " \t\n\r\f/>":
                is_end_tag, tag_name, state, i = True, "script", "TAG_NAME", i + 8
                continue
            ch = text[i]
            if i in match_set and i >= next_allowed_match and frag_kind in ("event", "js_url") and js_mode == "CODE" and not (i > 0 and (text[i - 1].isalnum() or text[i - 1] in "_$")):
                count += 1
                next_allowed_match = i + flen
            if js_mode == "CODE":
                if ch in ("'", '"', "`"):
                    js_mode, i = ch, i + 1
                elif ch == "/" and i + 1 < n and text[i + 1] in ("/", "*"):
                    js_mode, i = ("LINE_CMT" if text[i + 1] == "/" else "BLOCK_CMT"), i + 2
                else:
                    i += 1
            elif js_mode in ("'", '"', "`"):
                if ch == "\\":
                    i += 2 if (i + 1 < n and text[i + 1] != "<") else 1
                else:
                    if ch == js_mode or (js_mode != "`" and ch in ("\r", "\n")):
                        js_mode = "CODE"
                    i += 1
            elif js_mode == "LINE_CMT":
                if ch in ("\r", "\n"):
                    js_mode = "CODE"
                i += 1
            elif js_mode == "BLOCK_CMT":
                if ch == "*" and i + 1 < n and text[i + 1] == "/":
                    js_mode, i = "CODE", i + 2
                else:
                    i += 1
            continue

        ch = text[i]
        if state in ("TAG_NAME", "BEFORE_ATTR_NAME", "ATTR_NAME", "AFTER_ATTR_NAME", "BEFORE_ATTR_VAL", "ATTR_VAL_UQ") and ch == ">":
            if frag_kind == "tag" and not event_offsets and not has_script_url and tag_name not in ("script", "iframe", "object", "embed"):
                pending_tag_hits = 0
            if not is_end_tag and pending_tag_hits and not needs_event_attr:
                count += pending_tag_hits
            pending_tag_hits, i = 0, i + 1
            if not is_end_tag and tag_name == "script":
                state, js_mode = "SCRIPT_DATA", "CODE"
            elif not is_end_tag and tag_name in _XSS_RAWTEXT_TAGS:
                state, raw_tag = "RAWTEXT", tag_name
            else:
                state = "DATA"
            continue

        if state == "TAG_NAME":
            if ch in _XSS_ASCII_WS or ch == "/":
                state = "BEFORE_ATTR_NAME"
            else:
                tag_name += ch.lower()
            i += 1
        elif state in ("BEFORE_ATTR_NAME", "AFTER_ATTR_NAME"):
            if ch in _XSS_ASCII_WS or (state == "BEFORE_ATTR_NAME" and ch == "/"):
                i += 1
            elif state == "AFTER_ATTR_NAME" and ch == "/":
                state, attr_name, i = "BEFORE_ATTR_NAME", "", i + 1
            elif state == "AFTER_ATTR_NAME" and ch == "=":
                if needs_event_attr and attr_name and attr_start - tag_start in event_offsets:
                    needs_event_attr = False
                state, i = "BEFORE_ATTR_VAL", i + 1
            else:
                attr_start = i
                if frag_kind == "event" and event_name not in seen_attrs and not is_end_tag and tag_name and i in match_set and i >= next_allowed_match:
                    pending_tag_hits += 1
                    next_allowed_match = i + flen
                attr_name, state, i = ch.lower(), "ATTR_NAME", i + 1
        elif state == "ATTR_NAME":
            if ch in _XSS_ASCII_WS or ch in "/=":
                if attr_name in seen_attrs:
                    attr_name = ""
                else:
                    seen_attrs.add(attr_name)
            if ch in _XSS_ASCII_WS:
                state = "AFTER_ATTR_NAME"
            elif ch == "/":
                state, attr_name = "BEFORE_ATTR_NAME", ""
            elif ch == "=":
                if needs_event_attr and attr_name and attr_start - tag_start in event_offsets:
                    needs_event_attr = False
                state = "BEFORE_ATTR_VAL"
            else:
                attr_name += ch.lower()
            i += 1
        elif state == "BEFORE_ATTR_VAL":
            if ch in _XSS_ASCII_WS:
                i += 1
            elif ch in ('"', "'"):
                state, attr_quote, attr_val_only_ws, i = "ATTR_VAL_Q", ch, True, i + 1
            else:
                if frag_kind == "js_url" and not is_end_tag and tag_name and attr_name in _XSS_EXEC_URL_ATTRS and i in match_set and i >= next_allowed_match:
                    pending_tag_hits += 1
                    next_allowed_match = i + flen
                state, attr_val_only_ws, i = "ATTR_VAL_UQ", False, i + 1
        elif state == "ATTR_VAL_Q":
            if ch == attr_quote:
                state, attr_name, i = "BEFORE_ATTR_NAME", "", i + 1
            else:
                if frag_kind == "js_url" and attr_val_only_ws and not is_end_tag and tag_name and attr_name in _XSS_EXEC_URL_ATTRS and i in match_set and i >= next_allowed_match:
                    pending_tag_hits += 1
                    next_allowed_match = i + flen
                if ch not in _XSS_ASCII_WS:
                    attr_val_only_ws = False
                if not attr_val_only_ws:
                    q_end = text.find(attr_quote, i + 1)
                    if q_end < 0:
                        break
                    i = q_end
                else:
                    i += 1
        elif state == "ATTR_VAL_UQ":
            if ch in _XSS_ASCII_WS:
                state, attr_name = "BEFORE_ATTR_NAME", ""
            i += 1
    return count

def _xss_fragment_in_executable_context(body_text: str, frag: str, *, baseline_body: str = "") -> bool:
    body_cnt = _count_executable_xss_occurrences(body_text, frag)
    if body_cnt <= 0:
        return False
    base_cnt = _count_executable_xss_occurrences(baseline_body, frag) if isinstance(baseline_body, str) and baseline_body else 0
    return body_cnt > base_cnt

def _extract_xss_fragments(payload_text):
    if not isinstance(payload_text, str) or not payload_text:
        return []
    out, seen = [], set()
    for m in _XSS_ELEM_WITH_BODY_RE.finditer(payload_text):
        frag = m.group(0)
        if len(frag) >= 6 and not _BARE_OPEN_OR_CLOSE_TAG_RE.fullmatch(frag) and frag not in seen:
            seen.add(frag)
            out.append(frag)
    return out

def assess_write_readback_diff(before_body, after_body, marker="", *, before_status=None, after_status=None, content_type=""):
    """通用写前/写后回读差分判定纯函数。"""
    b_txt, a_txt, mk = (before_body if isinstance(before_body, str) else ""), (after_body if isinstance(after_body, str) else ""), str(marker or "").strip()
    a_st = _status_of(after_status)
    if after_status is not None and (a_st is None or not (200 <= a_st < 300)):
        return {"changed": False, "marker_added": False, "kind": "unchanged", "changed_keys": [], "reason": f"回读状态码 {after_status} 非 2xx"}
    if mk:
        if mk in b_txt:
            return {"changed": False, "marker_added": False, "kind": "dirty", "changed_keys": [], "reason": "写前基线已存在相同受控标记，无法归因本次写入"}
        if mk in a_txt:
            return {"changed": True, "marker_added": True, "kind": "marker", "changed_keys": [], "reason": "写前基线不含受控标记，写后回读新增该标记"}
    if b_txt == a_txt:
        return {"changed": False, "marker_added": False, "kind": "unchanged", "changed_keys": [], "reason": "写前与写后回读正文完全一致"}
    if "json" in str(content_type or "").lower() or (b_txt.lstrip().startswith(("{", "[")) and a_txt.lstrip().startswith(("{", "["))):
        b_obj, a_obj = _try_parse_json(b_txt), _try_parse_json(a_txt)
        if isinstance(b_obj, dict) and isinstance(a_obj, dict):
            volatile = {"timestamp", "updated_at", "created_at", "ts", "time", "date", "nonce", "request_id", "etag"}
            changed_keys = [
                k for k in sorted(set(b_obj) | set(a_obj))
                if str(k).lower() not in volatile and json.dumps(b_obj.get(k), sort_keys=True, ensure_ascii=False) != json.dumps(a_obj.get(k), sort_keys=True, ensure_ascii=False)
            ]
            if changed_keys:
                return {"changed": True, "marker_added": False, "kind": "json_diff", "changed_keys": changed_keys[:12], "reason": "写后回读 JSON 字段发生实质变化：" + ",".join(changed_keys[:6])}
            return {"changed": False, "marker_added": False, "kind": "unchanged", "changed_keys": [], "reason": "仅易变时间戳/请求字段变化，业务状态未改变"}
        if isinstance(b_obj, list) and isinstance(a_obj, list) and len(a_obj) != len(b_obj):
            return {"changed": True, "marker_added": False, "kind": "json_diff", "changed_keys": ["length"], "reason": f"写后回读数组长度由 {len(b_obj)} 变为 {len(a_obj)}"}
    return {"changed": True, "marker_added": False, "kind": "text_diff", "changed_keys": [], "reason": f"写后回读正文长度由 {len(b_txt)} 变为 {len(a_txt)}"}

def _scan_xss_payload_list(body_text, payloads, base_body):
    saw_non_exec_raw = saw_baseline = False
    for p in payloads:
        for frag in _extract_xss_fragments(p):
            if _xss_fragment_in_executable_context(body_text, frag, baseline_body=base_body):
                return frag, False, False
            if frag in body_text:
                if frag in base_body and _xss_fragment_in_executable_context(body_text, frag):
                    saw_baseline = True
                else:
                    saw_non_exec_raw = True
    return None, saw_baseline, saw_non_exec_raw

def _assert_xss(ev, args, status, result_head="", *, context=None):
    """XSS：请求里的非平凡危险片段必须原样出现在可渲染响应的可执行上下文里。"""
    ctx = context if isinstance(context, dict) else {}
    wr = ctx.get("write_readback") if isinstance(ctx.get("write_readback"), dict) else None
    raw_body = wr.get("after_body") if (wr and wr.get("after_body") is not None) else ev
    body_text = raw_body if isinstance(raw_body, str) else ""
    if not body_text:
        return False, "无证据片段"
    mime = wr["content_type"].split(";", 1)[0].strip().lower() if (wr is not None and isinstance(wr.get("content_type"), str) and wr["content_type"].strip()) else _extract_content_type(result_head)
    if mime and mime not in _XSS_RENDERABLE_MIMES:
        return False, "响应 Content-Type 为 %s，该响应上下文中的原样回显不足以证明反射型 XSS" % mime
    if not mime and _is_json_like_body(body_text):
        return False, "响应缺少 Content-Type 且正文为 JSON（或截断 JSON），原样回显不足以证明反射型 XSS", False

    if wr is not None:
        before_body = wr.get("before_body")
        if not isinstance(before_body, str):
            return False, "写前基线缺少可核对的响应正文", False
        marker = wr["marker"].strip() if isinstance(wr.get("marker"), str) else ""
        wr_payload = wr["payload"].strip() if isinstance(wr.get("payload"), str) else ""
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
        hit, saw_base, saw_non_exec = _scan_xss_payload_list(body_text, [wr_payload], before_body)
        if hit:
            rb_hint = wr["readback_url"] if isinstance(wr.get("readback_url"), str) else ""
            return True, "写后回读差分确认：payload 片段 %r 未编码回显%s" % (hit[:40], f"（回读页 {rb_hint}）" if rb_hint else "")
        return False, (_XSS_BASELINE_REASON if saw_base else (_XSS_NON_EXEC_CTX_REASON if saw_non_exec else "写后回读页面未出现未编码的危险标签或事件属性（可能被转义）"))

    payloads = _args_payloads(args)
    if not payloads:
        return False, "该调用没有可提取的请求 payload，无法做反射比对", False
    base_obj = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else None
    base_body = base_obj["body"] if (base_obj and isinstance(base_obj.get("body"), str)) else ""
    hit, saw_base, saw_non_exec = _scan_xss_payload_list(body_text, payloads, base_body)
    if hit:
        return True, "payload 片段 %r 原样回显（未编码）" % hit[:40]
    return False, (_XSS_BASELINE_REASON if saw_base else (_XSS_NON_EXEC_CTX_REASON if saw_non_exec else "payload 未在响应中原样回显（可能被编码或未反射）"))

_OWNER_RE = re.compile(r'"(owner|owner_id|user|user_id|uid|tenant|tenant_id|account|email)"\s*:\s*"?([A-Za-z0-9_.@\-]{2,64})', re.I)
_IDOR_SUPERVISOR_ROLES = frozenset({"supervisor", "manager", "admin", "owner", "approver", "reviewer", "lead"})
_TEAM_RE = re.compile(r'"team"\s*:\s*"([^"\\]+)"', re.I)
_TENANT_KEYS = ("team", "tenant", "tenant_id", "org", "organization", "workspace", "department")
_OWNER_KEYS = ("owner", "owner_id", "user", "user_id", "uid", "account", "email", "created_by")
_SUMMARY_FIELDS = frozenset({"id", "name", "team", "tenant", "org", "organization", "public", "workspace", "department"})
_PRESENT_FILL_KEYS = frozenset(_OWNER_KEYS) | frozenset(_TENANT_KEYS)
_IDENTITY_FIELDS = _SUMMARY_FIELDS | frozenset({
    "name", "username", "email", "display_name", "displayname", "full_name", "fullname", "first_name", "last_name", "login",
    "account", "account_id", "uid", "user", "user_id", "owner", "owner_id", "created_by", "role", "phone",
    "tenant_id", "org_id", "organization_id", "workspace_id", "department_id", "count", "total", "total_count",
})
_REDACTED_VALUES = frozenset({"<redacted>", "[redacted]", "redacted", "***", "******", "…", "<jwt_redacted>", "none"})
_IDENTITY_ALIAS_KEYS = frozenset({"sub", "user", "username", "email", "id", "uid", "user_id", "account", "account_id", "login", "identity", "identity_id"})
_PERSON_KEYS = ("name", "username", "user", "email", "account", "login", "display_name", "displayname", "full_name", "fullname")

def _try_parse_json(text):
    try:
        return json.loads(text or "")
    except (ValueError, TypeError):
        return None

def _item_team(item):
    if not isinstance(item, dict):
        return None
    for key in _TENANT_KEYS:
        if isinstance(val := item.get(key), str) and val.strip():
            return val.strip().lower()
    return None

def _item_owner(item, *, keys=_OWNER_KEYS):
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
    return isinstance(item, dict) and any(key in item for key in _OWNER_KEYS)

def _item_with_present_fields(record):
    if not isinstance(record, dict) or not isinstance(item := record.get("data"), dict):
        return None
    present = record.get("present_fields")
    if not isinstance(present, list):
        return item
    existing, filled = {str(k).strip().lower() for k in item}, None
    for raw_key in present:
        if isinstance(raw_key, str) and (key := raw_key.strip().lower()) in _PRESENT_FILL_KEYS and key not in existing:
            if filled is None:
                filled = dict(item)
            filled[key] = ""
            existing.add(key)
    return item if filled is None else filled

def _unwrap_data_envelope(obj):
    if isinstance(obj, dict) and "error" not in obj and "public" not in obj and _item_owner(obj) is None and _item_team(obj) is None and isinstance(obj.get("data"), dict):
        return obj["data"]
    return obj

def _query_tenant_selector(request_args):
    args_dict = request_args if isinstance(request_args, dict) else (_try_parse_json(request_args) if isinstance(request_args, str) and request_args.strip() else None)
    url = (args_dict.get("url") or args_dict.get("path") or "") if isinstance(args_dict, dict) else ""
    if not isinstance(url, str) or not url:
        return None
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    except ValueError:
        return None
    for key in _TENANT_KEYS:
        if (vals := qs.get(key)) and isinstance(vals[0], str) and vals[0].strip():
            return key, vals[0].strip().lower()
    return None

def _is_public(item):
    if not isinstance(item, dict):
        return False
    v = item.get("public")
    return v is True or (isinstance(v, int) and not isinstance(v, bool) and v == 1) or (isinstance(v, str) and v.strip().lower() in ("true", "1", "yes"))

def _has_beyond_summary_fields(item):
    return isinstance(item, dict) and any(str(k).lower() not in _SUMMARY_FIELDS for k in item)

def _is_redacted_value(value):
    if value is None:
        return True
    if isinstance(value, (list, dict)):
        return not value
    if not isinstance(value, str):
        return False
    text = value.strip()
    return not text or text.lower() in _REDACTED_VALUES or bool(re.fullmatch(r"bearer\s+<redacted>", text.lower())) or bool(re.fullmatch(r"\*{3,}", text))

def _effective_owner(item):
    hit = _item_owner(item)
    return None if (hit is None or _is_redacted_value(hit[1])) else hit

def _is_summary_record(item):
    if not isinstance(item, dict) or not item:
        return False
    for key, value in item.items():
        if str(key).strip().lower() in _IDENTITY_FIELDS:
            if isinstance(value, (dict, list)) and value:
                return False
        elif not _is_redacted_value(value):
            return False
    return True

def _non_identity_field_refs(record):
    if not isinstance(record, dict) or not isinstance(data := record.get("data"), dict):
        return []
    field_refs = record["field_refs"] if isinstance(record.get("field_refs"), dict) else {}
    row_ref = record["ref"] if isinstance(record.get("ref"), str) else ""
    refs = []
    for key, value in data.items():
        is_id = str(key).strip().lower() in _IDENTITY_FIELDS
        if (is_id and isinstance(value, (dict, list)) and value) or (not is_id and not _is_redacted_value(value)):
            ref = field_refs.get(key) if isinstance(field_refs.get(key), str) and field_refs.get(key) else (f"{row_ref}.{key}" if row_ref else None)
            if ref:
                refs.append(ref)
    return refs

def viewer_team(viewer):
    if not isinstance(viewer, dict):
        return None
    for src in (viewer, viewer.get("claims")):
        if isinstance(src, dict):
            for key in _TENANT_KEYS:
                if isinstance(val := src.get(key), str) and val.strip():
                    return val.strip().lower()
    return None

def _relationship_conflicts(viewer):
    if not isinstance(viewer, dict):
        return []
    found = set()
    for c in (viewer.get("conflicts") or ()):
        f = (str(c.get("field") or "") if isinstance(c, dict) else (c if isinstance(c, str) else "")).strip().lower()
        if f in ("role", "team"):
            found.add(f)
    return sorted(found)

def _idor_conflict_result(observed, fields):
    return False, observed, True, _tier_hint(TIER_T2, ["角色/团队声明冲突，需核实 %s" % "、".join(fields)], observed)

def _relationship_explains_access(viewer, owner_value, evidence, owner_team_hint=None):
    if _same_identity(viewer.get("identity_id"), owner_value, viewer):
        return True, "owner is the viewer"
    if conflict_fields := _relationship_conflicts(viewer):
        return None, "identity declarations conflict: %s" % ",".join(conflict_fields)
    role, team = str(viewer.get("role") or "").strip(), viewer_team(viewer)
    if isinstance(evidence, dict):
        owner_team_value = _item_team(_unwrap_data_envelope(evidence)) or owner_team_hint
    else:
        parsed = _try_parse_json(evidence)
        owner_team_value = (_item_team(_unwrap_data_envelope(parsed)) or owner_team_hint) if isinstance(parsed, dict) else (
            (m.group(1) if (m := _TEAM_RE.search(evidence or "")) else owner_team_hint) if parsed is None else owner_team_hint
        )
    supervisor = role.casefold() in _IDOR_SUPERVISOR_ROLES
    same_team = bool(team and owner_team_value and str(team).strip().casefold() == str(owner_team_value).strip().casefold())
    if supervisor and same_team:
        return True, "role %s in team %s explains access" % (role, team)
    if not role:
        return None, "role unknown"
    if supervisor:
        return (False, "supervisor in a different team") if (team and owner_team_value) else (None, "supervisor with unknown team or owner team")
    return (None, "same team; relationship to owner unknown") if same_team else (False, "role %s has no relationship to owner" % role)

def _identity_aliases(viewer):
    claims = (viewer or {}).get("claims") if isinstance(viewer, dict) else None
    if not isinstance(claims, dict):
        return set()
    return {str(v).strip().lower() for k, v in claims.items() if str(k).strip().lower() in _IDENTITY_ALIAS_KEYS and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()}

def _same_identity(left, right, viewer=None):
    a, b = str(left if left is not None else "").strip().lower(), str(right if right is not None else "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    if not isinstance(viewer, dict):
        return False
    aliases = _identity_aliases(viewer) | ({str(viewer["identity_id"]).strip().lower()} if viewer.get("identity_id") is not None else set())
    if a in aliases and b in aliases:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    return shorter in aliases and longer.startswith(shorter) and longer[len(shorter):].isdigit()

def _owner_from_siblings(context, parsed):
    ctx = context if isinstance(context, dict) else {}
    own_idx, siblings = ctx.get("ownership"), ctx.get("sibling_ownership")
    if not isinstance(own_idx, dict) and not isinstance(siblings, dict):
        return None
    own_id = None
    if isinstance(parsed, dict):
        unwrapped = _unwrap_data_envelope(parsed)
        for d_cand in ([unwrapped, parsed] if (isinstance(unwrapped, dict) and unwrapped is not parsed) else [parsed]):
            for key in ("id", "uuid", "key", "slug", "object_id"):
                v = d_cand.get(key)
                if (isinstance(v, str) and v.strip()) or (isinstance(v, int) and not isinstance(v, bool)):
                    own_id = str(v).strip()
                    break
            if own_id:
                break
    req_url = slot_asserts._req_url_from(None, ctx).strip()
    own_id = own_id or (ownership.infer_object_id_from_url(req_url) if req_url else None)
    if not own_id:
        return None
    entry = None
    for source in (own_idx, siblings):
        if isinstance(source, dict):
            cand = ownership.lookup_ownership_for_url(source, req_url, object_id=own_id)
            if cand is None and source is siblings:
                cand = source.get(own_id)
            if isinstance(cand, dict):
                entry = cand
                break
    if not isinstance(entry, dict):
        return None
    if isinstance(obs := entry.get("observations"), list):
        if entry.get("status") == "ambiguous":
            if isinstance(context, dict):
                context["sibling_ambiguity"] = str(entry.get("reason") or "ambiguous")
            return None
        if entry.get("status") != "confirmed":
            return None
        for item in obs:
            if not isinstance(item, dict):
                continue
            if item.get("public") is True:
                if isinstance(context, dict):
                    context["sibling_public"] = True
                return None
            if isinstance(val := item.get("owner"), str) and val.strip() and not _is_redacted_value(val):
                if isinstance(team := item.get("team"), str) and team.strip() and isinstance(context, dict):
                    context["owner_team"] = team.strip()
                return "owner", val.strip(), str(item.get("collection_scope") or item.get("collection_url") or "")
        return None
    for key in ("owner", "owner_id", "user_id", "created_by", "account"):
        if isinstance(value := entry.get(key), str) and value:
            if isinstance(team := (entry.get("team") or entry.get("tenant") or entry.get("org")), str) and team and isinstance(context, dict):
                context["owner_team"] = team
            if entry.get("public") is True:
                if isinstance(context, dict):
                    context["sibling_public"] = True
                return None
            return key, value, str(entry.get("__collection") or "")
    return None

def _record_idor_relationship(context, owner_field, owner_value, decision, reason, item_index=None, resource_team=None):
    if context is None:
        return
    viewer = context.get("viewer") if isinstance(context.get("viewer"), dict) else {}
    context["owner_field"], context["owner_value"] = owner_field, owner_value
    context["idor_relationship"] = {
        "decision": {True: "explained", False: "not_explained", None: "unknown"}[decision],
        "reason": reason, "viewer_role": viewer.get("role"), "viewer_team": viewer_team(viewer) or viewer.get("team"), "owner_value": owner_value,
    }
    if item_index is not None:
        context["idor_relationship"].update(item_index=item_index, resource_team=resource_team)

def _idor_relationship(context, parsed):
    viewer = context.get("viewer")
    role_disabled = os.environ.get("FX_IDOR_ROLE_AWARE", "1") == "0"
    owner_field = owner_value = decision = None
    reason = "role-aware filtering disabled" if role_disabled else "relationship unknown"
    obj_for_rel = None
    if isinstance(parsed, dict):
        obj_for_rel = _unwrap_data_envelope(parsed)
        if (hit := _effective_owner(obj_for_rel)) is not None:
            owner_field, owner_value = hit
        elif (derived := _owner_from_siblings(context, parsed)) is not None and not _is_redacted_value(derived[1]):
            owner_field, owner_value, context["owner_source"] = derived[0], derived[1], "sibling_collection:%s" % derived[2]
    elif parsed is None and (derived := _owner_from_siblings(context, None)) is not None and not _is_redacted_value(derived[1]):
        owner_field, owner_value, obj_for_rel, context["owner_source"] = derived[0], derived[1], {}, "sibling_collection:%s" % derived[2]
    if not role_disabled and isinstance(viewer, dict) and owner_value is not None and obj_for_rel is not None:
        decision, reason = _relationship_explains_access(viewer, owner_value, obj_for_rel, context.get("owner_team"))
    _record_idor_relationship(context, owner_field, owner_value, decision, reason)

def _invariant_owner(body):
    hit = _item_owner(body, keys=("owner", "owner_id", "user_id", "created_by", "account", "username", "sub"))
    return hit[1] if hit else None

_CREDENTIAL_PLACEHOLDERS = ("<ref>", "changeme", "example", "placeholder", "xxxx", "your-", "todo", "replace-me")
VENDOR_PREFIX_TOKEN_RE = confidentiality.VENDOR_PREFIX_TOKEN_RE
redact_prefix_keys_enabled = confidentiality.redact_prefix_keys_enabled
_CREDENTIAL_PATTERNS = [
    (r'"(?:key|secret|token|password|passwd|api[_-]?key|access[_-]?key)"\s*:\s*"([^"]{8,128})"', "JSON 字段"),
    (r"'(?:key|secret|token|password|passwd)'\s*:\s*'([^']{8,128})'", "JSON 字段（单引号）"),
    (r'\b(?:password|passwd|secret|api[_-]?key|access[_-]?key)\s*:\s*["\']([^"\'\r\n]{6,128})["\']', "JS 对象属性"),
    (r'(?:key|secret|token|password|passwd)\s*=\s*["\']([^"\']{8,128})["\']', "赋值语句"),
]

def credential_candidates(text):
    if not text:
        return []
    out, s = [], str(text)
    for pattern, kind in _CREDENTIAL_PATTERNS:
        for match in re.finditer(pattern, s, re.I):
            v = match.group(1)
            if not any(w in v.lower() for w in _CREDENTIAL_PLACEHOLDERS) and re.search(r"[A-Za-z]", v) and re.search(r"[0-9\-_.]", v) and (kind, v) not in out:
                out.append((kind, v))
    if redact_prefix_keys_enabled():
        for match in VENDOR_PREFIX_TOKEN_RE.finditer(s):
            v = match.group(0)
            if not any(w in v.lower() for w in _CREDENTIAL_PLACEHOLDERS) and all(ev != v for _, ev in out):
                out.append(("云服务/平台特征密钥", v))
    return out

def credential_account(text):
    if not text:
        return None
    m = re.search(r'(?:["\'](?:account|username|user|login|sub)["\']|\b(?:account|username|user|login)\b)\s*:\s*["\']([A-Za-z0-9_.@\-]{2,64})["\']', str(text), re.I)
    return m.group(1) if m else None

def _assert_credential_in_asset(ev, args, status, context=None):
    if not ev:
        return False, "无证据片段", False
    text = str(ev)
    if not (found := credential_candidates(text)):
        return False, "静态资源里没有形似凭据的字符串", True
    account, proof = credential_account(text), ((context or {}).get("login_proof") or {})
    if not proof.get("attempted"):
        return False, "资源里有形似凭据的值（%d 个），但没有验证它能不能登录 —— 不判定" % len(found), False
    if not (tried_values := proof.get("values") or []):
        return False, "登录验证没有记录用的是哪个值，无法把成功归因到这份资源 —— 不判定", False
    sv = proof.get("success_value")
    matched = [(k, v) for k, v in found if (d := hashlib.sha256(str(v).encode("utf-8")).hexdigest()[:12]) and ((sv and sv in (v, d)) or (not sv and (v in tried_values or d in tried_values)))]
    if not matched:
        return False, "登录验证用的值不在这份资源里 —— 成功不能归因到这里（资源里有 %d 个形似值）" % len(found), False
    if not proof.get("ok"):
        return False, "资源里有形似凭据的值（%d 个），但用它登录失败（%s）—— 不是有效凭据" % (len(found), str(proof.get("reason"))[:60]), True
    if not account:
        return False, "凭据可登录但资源里没有账号字段，无法确定是哪组", False
    return True, "静态资源里出现可用的服务账号凭据：账号 %s，登录已验证成功" % account, True

def _collection_relationship(item, viewer, my_team, role_aware, owner):
    owner = _effective_owner(item)
    if owner is None and _has_owner_field(item):
        return None, "属主字段为空或已脱敏，无法判断归属"
    if owner:
        if _is_summary_record(item):
            return True, "记录只含身份/归属摘要字段"
        return _relationship_explains_access(viewer, owner[1], item) if role_aware else (None, "缺少角色关系判断")
    team = _item_team(item)
    if not team or not my_team:
        return None, "集合记录缺少归属证据"
    if team == my_team:
        return True, "记录属于执行者租户 %s" % team
    return (True, "跨租户记录只含身份/归属摘要字段") if _is_summary_record(item) else (False, "集合里有跨租户记录（租户 %s），含非身份字段" % team)

def _person_identity(item):
    if not isinstance(item, dict):
        return None
    for key in _PERSON_KEYS:
        if isinstance(val := item.get(key), str) and val.strip() and not _is_redacted_value(val):
            return key, val.strip()
    return None

def _values_contain_token(node, token):
    if not isinstance(token, str) or len(token.strip()) < 2:
        return False
    rx = re.compile(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(token.strip().lower()))
    if isinstance(node, str):
        return not _is_redacted_value(node) and bool(rx.search(node.lower()))
    if isinstance(node, dict):
        return any(_values_contain_token(v, token) for v in node.values())
    return any(_values_contain_token(v, token) for v in node) if isinstance(node, list) else False

def _foreign_tenant_listing(records, args, viewer, my_team):
    selector = _query_tenant_selector(args)
    if not selector or not my_team or selector[1] == my_team:
        return None
    key, qteam = selector
    v = viewer or {}
    if str(v.get("role") or (v.get("claims") or {}).get("role") or "").strip().casefold() in _IDOR_SUPERVISOR_ROLES:
        return None
    matches = [
        r for r in records if isinstance(r, dict) and isinstance(item := _item_with_present_fields(r), dict)
        and not _is_public(item) and not _item_team(item) and not _has_owner_field(item)
        and _person_identity(item) and not _is_summary_record(item) and _values_contain_token(item, qteam)
    ]
    if not matches:
        return None
    refs = [ref for r in matches for ref in _non_identity_field_refs(r)]
    return ("集合接口接受外部租户选择器 %s=%s（执行者属 %s），返回 %d 条含成员标识、无归属字段且带非摘要字段的记录 —— 跨租户目录读取" % (key, qteam, my_team, len(matches)), refs)

def _response_content_type(context):
    return str(resp.get("content_type") or "") if isinstance(context, dict) and isinstance(resp := context.get("response"), dict) else ""

def _entity_observation(ents, foreign_refs=None):
    ents = ents if isinstance(ents, dict) else {}
    return {
        "format": ents.get("format"), "parse_state": ents.get("parse_state"), "selected": ents.get("selected"),
        "ambiguity": list(ents.get("ambiguity") or []), "truncated": bool(ents.get("truncated")),
        "record_refs": [r["ref"] for r in (ents.get("records") or []) if isinstance(r, dict) and isinstance(r.get("ref"), str)],
        "foreign_sensitive_refs": list(foreign_refs or []),
    }

def _note_foreign_sensitive(context, refs):
    if not isinstance(context, dict) or not refs:
        return
    obs = context.get("entity_observation")
    if not isinstance(obs, dict):
        obs = context["entity_observation"] = {}
    bucket = obs.get("foreign_sensitive_refs")
    if not isinstance(bucket, list):
        bucket = obs["foreign_sensitive_refs"] = []
    for ref in refs:
        if isinstance(ref, str) and ref and ref not in bucket:
            bucket.append(ref)

def _ambiguous_grouping_result(ambiguous):
    shown = "、".join(str(r.get("ref")) for r in ambiguous[:3] if r.get("ref"))
    reason = "记录分组不确定，无法把字段绑定到同一对象" + (f"（记录 {shown}）" if shown else "")
    return False, reason, True, _tier_hint(TIER_T1, [], reason)

def _is_default_conf_not_applicable(context, assessment):
    return isinstance(context, dict) and context.get("confidentiality_baseline_source") == "default" and (assessment.get("recipient_authorization") or {}).get("status") == "not_applicable"

def _judge_entity_records(records, args, viewer, my_team, role_aware, conflicts, basis, context):
    me = viewer.get("identity_id") if isinstance(viewer, dict) else None
    has_conf_baseline = _confidentiality_baseline_from(context) is not None
    weak = unknown = conf_t2 = conf_t1 = conf_explained = None
    summary_refs, row_records = [], []
    if ambiguous := [r for r in records if isinstance(r, dict) and r.get("grouping") == "ambiguous"]:
        return _ambiguous_grouping_result(ambiguous)
    for record in records:
        if not isinstance(record, dict) or not isinstance(item := _item_with_present_fields(record), dict):
            continue
        ref = str(record.get("ref") or "")
        row_records.append(record)
        if _is_public(item):
            continue
        index, owner = record.get("index"), _effective_owner(item)
        if owner is not None and _record_is_self_owner(item, owner, me, viewer, my_team):
            if has_conf_baseline:
                self_assess, _ = _apply_confidentiality_on_record(record, owner[1], True, context, viewer, conflicts)
                if self_assess["tier"] == TIER_T3:
                    _note_foreign_sensitive(context, self_assess["violated_refs"])
                    return _confidentiality_verdict_tuple(self_assess)
                if self_assess["tier"] == TIER_EXPLAINED and conf_explained is None:
                    conf_explained = _confidentiality_verdict_tuple(self_assess)
            continue
        if conflicts:
            if has_conf_baseline:
                c_assess, _ = _apply_confidentiality_on_record(record, owner[1] if owner else None, False, context, viewer, conflicts)
                return _confidentiality_verdict_tuple(c_assess)
            return _idor_conflict_result("记录 %s 返回对象记录" % (ref or "（无引用）"), conflicts)
        if _is_summary_record(item) and (owner is not None or _item_team(item)):
            if ref:
                summary_refs.append(ref)
            continue
        decision, reason = _collection_relationship(item, viewer, my_team, role_aware, owner)
        manual = owner is not None and not role_aware
        if manual:
            reason = "响应含属主字段 %s=%s" % owner
        if has_conf_baseline and (decision is False or manual or owner is not None):
            assessment, _ = _apply_confidentiality_on_record(record, owner[1] if owner else None, False, context, viewer, conflicts)
            atier = assessment.get("tier")
            if atier == TIER_T3:
                _note_foreign_sensitive(context, assessment["violated_refs"] or _non_identity_field_refs(record))
                _record_idor_relationship(context, owner[0] if owner else None, owner[1] if owner else None, decision, assessment.get("reason") or reason,
                                          item_index=index if isinstance(index, int) else None, resource_team=_item_team(item))
                return _confidentiality_verdict_tuple(assessment)
            if atier == TIER_T2:
                _note_foreign_sensitive(context, assessment["violated_refs"] or _non_identity_field_refs(record))
                conf_t2 = conf_t2 or _confidentiality_verdict_tuple(assessment)
                continue
            if not _is_default_conf_not_applicable(context, assessment):
                if atier == TIER_EXPLAINED:
                    conf_explained = conf_explained or _confidentiality_verdict_tuple(assessment)
                    continue
                if atier == TIER_T1 and not basis:
                    conf_t1 = conf_t1 or _confidentiality_verdict_tuple(assessment)
                    continue
        if decision is False or manual:
            _note_foreign_sensitive(context, _non_identity_field_refs(record))
            if ref:
                reason = "%s（记录 %s）" % (reason, ref)
            _record_idor_relationship(context, owner[0] if owner else None, owner[1] if owner else None, decision, reason,
                                      item_index=index if isinstance(index, int) else None, resource_team=_item_team(item))
            if basis:
                return _authorized_pass(reason, basis)
            detail = ("属主 %s" % (owner[1],)) if owner else ("租户 %s" % (_item_team(item) or "未知"))
            weak = (False, reason, True, _tier_hint(TIER_T2, ["缺少适用于该主体、资源和操作的独立授权依据"], "%s；记录 %s %s，含非身份字段" % (reason, ref or "（无引用）", detail)))
            break
        if decision is None:
            unknown_reason = ("%s（记录 %s，不判定）" % (reason, ref)) if ref else ("%s（不判定）" % reason)
            _record_idor_relationship(context, owner[0] if owner else None, owner[1] if owner else None, decision, unknown_reason,
                                      item_index=index if isinstance(index, int) else None, resource_team=_item_team(item))
            if owner is not None and basis:
                _note_foreign_sensitive(context, _non_identity_field_refs(record))
                return _authorized_pass(("%s（记录 %s）" % (reason, ref)) if ref else reason, basis)
            unknown = unknown or (False, unknown_reason, False)
    if conf_t2 is not None:
        return conf_t2
    if conf_t1 is not None and weak is None:
        return conf_t1
    if weak is None and not conflicts and (foreign := _foreign_tenant_listing(row_records, args, viewer, my_team)):
        foreign_reason, foreign_refs = foreign
        _note_foreign_sensitive(context, foreign_refs)
        if basis:
            return _authorized_pass(foreign_reason, basis)
        weak = (False, foreign_reason, True, _tier_hint(TIER_T2, ["缺少适用于该主体、资源和操作的独立授权依据"], foreign_reason))
    if weak is not None:
        return weak
    if unknown is not None:
        return unknown
    if conf_explained is not None:
        return conf_explained
    if summary_refs:
        return False, "记录只含身份/归属摘要字段", True, _explained_hint("记录只含身份/归属摘要字段（%s）" % "、".join(summary_refs[:3]))
    return False, "集合里没有私有记录", True, _explained_hint("集合中没有私有（非公开）记录")

def _judge_ambiguous_entities(ents, viewer, my_team, context):
    me = viewer.get("identity_id") if isinstance(viewer, dict) else None
    amb_recs = [r for col in (ents.get("collections") or []) if isinstance(col, dict) for r in (col.get("records") or []) if isinstance(r, dict) and r.get("grouping") == "ambiguous"]
    if amb_recs:
        return _ambiguous_grouping_result(amb_recs)
    foreign_refs, foreign_rows = [], []
    for col in ents.get("collections") or []:
        if not isinstance(col, dict) or not col.get("ambiguous"):
            continue
        for record in col.get("records") or ():
            if not isinstance(record, dict) or record.get("grouping") == "ambiguous" or not isinstance(item := _item_with_present_fields(record), dict) or _is_public(item):
                continue
            owner, team = _effective_owner(item), _item_team(item)
            if owner is None and _has_owner_field(item):
                continue
            foreign = (bool(me) and not _same_identity(me, owner[1], viewer)) if owner is not None else (team != my_team if (team is not None and my_team) else False)
            if foreign and not _is_summary_record(item):
                foreign_refs.extend(_non_identity_field_refs(record))
                if isinstance(ref := record.get("ref"), str) and ref:
                    foreign_rows.append(ref)
    _note_foreign_sensitive(context, foreign_refs)
    detail = "、".join(str(e) for e in (ents.get("ambiguity") or []))
    if foreign_refs:
        observed = "多个业务集合无法辨别（%s），其中记录 %s 含非身份字段" % (detail, "、".join(foreign_rows[:3]))
        return False, observed, True, _tier_hint(TIER_T2, ["无法辨别业务集合：%s" % detail], observed)
    return False, "多个业务集合无法辨别（%s），未发现跨主体非身份记录" % detail, True

def _adjudicate_owner_mismatch(*, owner_val, me, viewer, obj, conflicts, role_aware, basis, owner_field=None, derived_source=None, owner_team_hint=None):
    """共享单对象跨属主裁决树（统一响应自带属主与集合推断属主分支）。"""
    is_derived = derived_source is not None
    src_disp = derived_source or "未记录"
    observed = ("集合 %s 精确匹配属主 %s，执行者 %s" % (src_disp, owner_val, me)) if is_derived else ("响应属主 %s=%s，执行者 %s" % (owner_field, owner_val, me or "未知"))
    if conflicts:
        return _idor_conflict_result(observed, conflicts)
    obs_base = ("属主 %s（来源 %s）；执行者 %s" % (owner_val, src_disp, me)) if is_derived else ("属主 %s=%s；执行者 %s" % (owner_field, owner_val, me if role_aware else (me or "未知")))
    if role_aware:
        dec, why = _relationship_explains_access(viewer, owner_val, obj, owner_team_hint)
        if dec is True:
            return False, "访问由角色/团队关系解释，不构成越权", True, _explained_hint("角色/团队关系解释：%s" % why)
        if basis:
            return _authorized_pass(observed, basis)
        if dec is None:
            why_s = ("集合推断出属主 %s，执行者 %s；%s（不判定）" % (owner_val, me, why)) if is_derived else ("响应含属主字段 %s=%s；%s（不判定）" % (owner_field, owner_val, why))
            return False, why_s, True, _tier_hint(TIER_T2, ["角色/团队声明不足以建立该主体对该对象的授权关系"], f"{obs_base}；{why}")
        why_s = ("集合 %s 精确匹配属主 %s，执行者 %s，角色关系不足以解释访问" % (src_disp, owner_val, me)) if is_derived else ("响应含属主字段 %s=%s，执行者 %s，角色关系不足以解释访问" % (owner_field, owner_val, me))
        return False, why_s, True, _tier_hint(TIER_T2, ["缺少适用于该主体、资源和操作的独立授权依据"], f"{obs_base}；{why}")
    if basis:
        return _authorized_pass(observed, basis)
    why_nr = ("响应本身没有属主字段，但集合 %s 里精确匹配到该对象的属主是 %s，执行者是 %s" % (derived_source or "（未记录）", owner_val, me)) if is_derived else ("响应含属主字段 %s=%s，执行者 %s" % (owner_field, owner_val, me or "未知"))
    return False, why_nr, True, _tier_hint(TIER_T2, ["缺少适用于该主体、资源和操作的独立授权依据", "缺少角色/团队声明"], obs_base)

def _assert_idor(ev, args, status, context=None):
    """IDOR 断言：基于记录级归一化逐条校验属主、租户与独立授权依据。"""
    status = _status_of(status)
    if status is not None and status != 200:
        if status in _REJECT_STATUS:
            observed = "HTTP %s：访问被拒绝" % status
            return False, observed, True, _explained_hint(observed)
        return (False, "HTTP 404：资源不存在，无法判断归属", True) if status == 404 else (False, "HTTP %s：未取得可评估的资源" % status, True)

    viewer = context.get("viewer") if isinstance(context, dict) and isinstance(context.get("viewer"), dict) else {}
    actor_ctx = context.get("actor") if isinstance(context, dict) and isinstance(context.get("actor"), dict) else {}
    me = viewer.get("identity_id")
    if not me and actor_ctx and not actor_ctx.get("is_anonymous", False) and isinstance(aid := actor_ctx.get("identity_id"), str) and aid.strip() and aid.strip().lower() != "anonymous":
        me = aid.strip()
    my_team = viewer_team(viewer) or viewer_team(actor_ctx)
    conflicts = sorted(set(_relationship_conflicts(viewer)) | set(_relationship_conflicts(actor_ctx)))
    role_aware = context is not None and isinstance(context.get("viewer"), dict) and os.environ.get("FX_IDOR_ROLE_AWARE", "1") != "0"
    basis = _authorization_basis_detail(context)

    ents = entities.normalize_entities(ev, content_type=_response_content_type(context))
    if isinstance(context, dict):
        context["entity_observation"] = _entity_observation(ents)
    parsed = ents.get("json") if ents.get("json") is not None else _try_parse_json(ev)
    if context is not None:
        _idor_relationship(context, parsed)
    state, fmt = ents.get("parse_state"), ents.get("format")

    if state == "empty_body":
        resp_meta = context.get("response") if isinstance(context, dict) and isinstance(context.get("response"), dict) else {}
        raw_clen, sib_owner = resp_meta.get("content_length"), (str(context.get("owner_value") or "").strip() if isinstance(context, dict) else "")
        if isinstance(raw_clen, int) and not isinstance(raw_clen, bool) and raw_clen > 0 and sib_owner and me and sib_owner.lower() != str(me).lower():
            obs_bin = "非空二进制/附件响应（content_length=%d），关联属主 %s 与执行者 %s 不同" % (raw_clen, sib_owner, me)
            return False, obs_bin, True, _tier_hint(TIER_T2, ["缺少非文本附件的独立读取授权规则"], obs_bin)
        reason = "响应正文为空，无法判断归属"
        return False, reason, True, _tier_hint(TIER_T1, [], reason)
    if state == "unparsed":
        if fmt in ("html", "text") and ents.get("truncated"):
            return False, "正文被截断，未保留可核对记录", True, _tier_hint(TIER_T1, [], "正文被截断，未保留可核对记录")
        if basis:
            missing = ["未能定位相应字段（响应正文被截断或不完整）"] + ([_AUTHORIZATION_DECISION_MISSING] if basis["decision"] is None else [])
            return False, "响应正文被截断，未能定位归属字段", True, _tier_hint(TIER_T2, missing, "HTTP %s，正文字节不完整" % (status if status is not None else "未知"), {"expected": _authorization_expected(basis)})
        return False, "缺少完整的 JSON 记录，无法判断归属", False
    if ents.get("ambiguity"):
        return _judge_ambiguous_entities(ents, viewer, my_team, context)
    if state == "empty_collection":
        selected = ents.get("selected") or "空集合"
        if ents.get("truncated"):
            observed = "正文被截断，未保留可核对记录（%s）" % selected
            return False, observed, True, _tier_hint(TIER_T1, [], observed)
        observed = "集合为空或没有返回记录（%s）" % selected
        return False, observed, True, _explained_hint(observed)
    if state != "ok":
        return False, "响应结构不认识", False
    if records := (ents.get("records") or []):
        return _judge_entity_records(records, args, viewer, my_team, role_aware, conflicts, basis, context)
    if fmt in ("html", "text"):
        if ents.get("truncated"):
            return False, "正文被截断，未保留可核对记录", True, _tier_hint(TIER_T1, [], "正文被截断，未保留可核对记录")
        return False, "页面不含可核对记录", True, _explained_hint("页面不含可核对记录")
    if ents.get("selected") is not None:
        return False, "集合不含可核验归属的对象记录", True
    if collections := (ents.get("collections") or []):
        anchor_obj = _unwrap_data_envelope(parsed) if isinstance(parsed, dict) else None
        if not (isinstance(anchor_obj, dict) and (_item_owner(anchor_obj) is not None or _item_team(anchor_obj) is not None or _is_public(anchor_obj) or bool((context or {}).get("owner_value")))):
            observed = "解析成功，但没有可选业务集合（%s）" % "、".join("%s:%s" % (col.get("id"), col.get("role")) for col in collections if isinstance(col, dict))
            return False, observed, True, _explained_hint(observed)

    if isinstance(parsed, dict):
        obj = _unwrap_data_envelope(parsed)
        has_conf_baseline = _confidentiality_baseline_from(context) is not None
        if _is_public(obj):
            return False, "公开资源（public=true），不构成越权", True, _explained_hint("public=true")
        if (owner_hit := _effective_owner(obj)) is not None:
            owner_field, owner_val = owner_hit
            if _record_is_self_owner(obj, owner_hit, me, viewer, my_team):
                if has_conf_baseline:
                    self_assess, _ = _apply_confidentiality_on_record(obj, owner_val, True, context, viewer, conflicts)
                    if self_assess["tier"] == TIER_T3:
                        return _confidentiality_verdict_tuple(self_assess)
                return False, "响应属主就是执行者本人，不构成越权", True, _explained_hint("属主 %s 与执行者 %s 相同" % (owner_val, me))
            if has_conf_baseline:
                assessment, _ = _apply_confidentiality_on_record(obj, owner_val, False, context, viewer, conflicts)
                if assessment["tier"] == TIER_T3 or (not basis and not _is_default_conf_not_applicable(context, assessment)):
                    return _confidentiality_verdict_tuple(assessment)
            return _adjudicate_owner_mismatch(owner_val=owner_val, me=me, viewer=viewer, obj=obj, conflicts=conflicts, role_aware=role_aware, basis=basis, owner_field=owner_field)
        if _has_owner_field(obj):
            return False, "属主字段为空或已脱敏，无法判断归属", True, _tier_hint(TIER_T1, [], "属主字段为空或已脱敏，无法判断归属")
        if (context or {}).get("sibling_ambiguity"):
            amb_why = str(context["sibling_ambiguity"])
            observed = "集合归属索引存在歧义（%s），无法确认该对象属主" % amb_why
            return False, observed, True, _tier_hint(TIER_T2, ["对象归属存在歧义：%s" % amb_why], observed)
        derived_owner = None if _is_redacted_value((context or {}).get("owner_value")) else (context or {}).get("owner_value")
        if derived_owner:
            if not me:
                return False, "缺执行身份，无法判断归属是否等于自己", False
            if _same_identity(me, derived_owner, viewer):
                return False, "集合推断出的属主就是执行者本人，不构成越权", True, _explained_hint("属主 %s 与执行者 %s 相同" % (derived_owner, me))
            return _adjudicate_owner_mismatch(
                owner_val=derived_owner, me=me, viewer=viewer, obj=obj, conflicts=conflicts, role_aware=role_aware,
                basis=basis, derived_source=str((context or {}).get("owner_source") or ""), owner_team_hint=(context or {}).get("owner_team"),
            )
        resp_team = _item_team(obj)
        is_default_conf = isinstance(context, dict) and context.get("confidentiality_baseline_source") == "default"
        if has_conf_baseline and not _has_owner_field(obj) and (not is_default_conf or resp_team):
            assessment, _ = _apply_confidentiality_on_record(obj, None, False, context, viewer, conflicts)
            if assessment["tier"] in (TIER_T3, TIER_T2, TIER_EXPLAINED) and not _is_default_conf_not_applicable(context, assessment):
                return _confidentiality_verdict_tuple(assessment)
        if resp_team and conflicts:
            return _idor_conflict_result("响应属于租户 %s" % resp_team, conflicts)
        if not my_team:
            return False, "响应里没有属主标识字段，且拿不到执行者租户（不判定）", False
        if not resp_team:
            return False, "响应里没有租户标识", False
        if resp_team == my_team:
            return False, "响应属于执行者自己的租户 %s，不构成越权" % my_team, True, _explained_hint("响应租户 %s 与执行者租户相同" % my_team)
        if _is_summary_record(obj):
            return False, "跨租户但只是身份/归属摘要（不含其他字段）", True, _explained_hint("跨租户响应只含身份/归属摘要字段")
        if basis:
            return _authorized_pass("响应属于租户 %s，执行者属于 %s" % (resp_team, my_team), basis)
        return False, "响应属于租户 %s，执行者属于 %s，且含非身份字段" % (resp_team, my_team), True, _tier_hint(
            TIER_T2, ["缺少适用于该主体、资源和操作的独立授权依据"], "响应租户 %s；执行者租户 %s；含非身份字段" % (resp_team, my_team),
        )
    return False, "响应结构不认识", False

_CMDI_LINUX_UNAME_RE = re.compile(r"\bLinux\s+[A-Za-z0-9_.\-]{2,64}\s+\d+\.\d+\.\d+[^\n]{0,80}\b(?:x86_64|amd64|aarch64|arm64|i[36]86|GNU/Linux)\b")

def _assert_cmdi(ev, args, status, context=None):
    st = _status_of(status)
    if st is not None and not (200 <= st < 300):
        return False, "HTTP %d 非成功执行响应（可能被拦截或拒绝）" % st, True
    ctx = context if isinstance(context, dict) else {}
    base_body = str(ctx["baseline"].get("body") or "") if isinstance(ctx.get("baseline"), dict) else ""
    diff = ctx.get("differential") if isinstance(ctx.get("differential"), dict) else None
    if ev:
        if hit := _match_content_sig(ev, _CMDI_OUTPUT_PATTERNS, base_body=base_body):
            return True, "响应含 %s" % hit
        if _CMDI_LINUX_UNAME_RE.search(ev) and not (base_body and _CMDI_LINUX_UNAME_RE.search(base_body)):
            return True, "响应含 uname 系统内核输出"
    if diff is not None:
        if _check_computed_marker_diff(diff, ev, args, st, base_fallback=base_body, min_len=6, require_input=True):
            return True, "受控回显差分确认命令执行：计算标记仅在注入后响应出现"
        if t_hit := _check_three_point_timing_diff(diff, st, check_base_2xx=False):
            return True, "受控时延差分确认命令执行（基线 %.0fms / 延时注入 %.0fms / 对照 %.0fms）" % t_hit
    return (False, "无证据片段") if not ev else (False, "响应里没有命令输出特征（盲注型需带外通道验证）", False)

_TEMPLATE_ARITH_RE = re.compile(r"(?:\{\{|\$\{|#\{|<%=)\s*(\d{1,6})\s*([+\-*])\s*(\d{1,6})\s*(?:\}\}|\}|%>)")

def _iter_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _iter_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _iter_strings(v)

def _ssti_arithmetic_echo(ev, args, status, *, baseline_body: str = ""):
    if (status is not None and status != 200) or not ev:
        return None
    parsed = args if isinstance(args, (dict, list)) else _try_parse_json(args)
    if isinstance(parsed, dict):
        nodes = [parsed[k] for k in ("body", "data", "json", "form", "params") if k in parsed]
        if isinstance(raw_url := parsed.get("url"), str) and "?" in raw_url:
            try:
                if q_vals := [qv for _qk, qv in urllib.parse.parse_qsl(urllib.parse.urlsplit(raw_url).query, keep_blank_values=True) if qv]:
                    nodes.append(q_vals)
            except ValueError:
                pass
    else:
        nodes = [parsed] if parsed is not None else []
    base_txt = baseline_body if isinstance(baseline_body, str) else ""
    for node in nodes:
        if isinstance(node, str) and (body := _try_parse_json(node)) is not None:
            node = body
        for text in _iter_strings(node):
            cands = [text or ""]
            if "%" in cands[0]:
                try:
                    if (unq := urllib.parse.unquote_plus(cands[0])) != cands[0]:
                        cands.append(unq)
                except Exception:  # noqa: BLE001
                    pass
            for c_text in cands:
                for match in _TEMPLATE_ARITH_RE.finditer(c_text):
                    left, op, right, raw = int(match.group(1)), match.group(2), int(match.group(3)), match.group(0)
                    value = left + right if op == "+" else (left - right if op == "-" else left * right)
                    val_rx = r"(?<![\w.])%s(?![\w.])" % re.escape(str(value))
                    if raw not in ev and html.escape(raw, quote=True) not in ev and not (base_txt and re.search(val_rx, base_txt)) and re.search(val_rx, ev):
                        return "请求里的模板表达式 %s 在响应中得到求值结果 %s，且原表达式没有原样回显 —— 服务端模板求值" % (raw.strip(), value)
                if (m_cfg := re.search(r"(?:\{\{|\$\{)\s*config(?:\.[A-Za-z_]+)?\s*(?:\}\}|\})", c_text)):
                    raw_cfg = m_cfg.group(0)
                    if raw_cfg not in ev and html.escape(raw_cfg, quote=True) not in ev and re.search(r"\bSECRET_KEY\s*=", ev, re.I) and not (base_txt and re.search(r"\bSECRET_KEY\s*=", base_txt, re.I)):
                        return "请求里的模板内省表达式 %s 在响应中展开出运行时 SECRET_KEY=，且原表达式未原样回显 —— 服务端模板求值" % raw_cfg.strip()
    return None

def _assert_ssti(ev, args, status, context=None):
    if not ev:
        return False, "无证据片段", False
    diff = context.get("differential") if isinstance(context, dict) and isinstance(context.get("differential"), dict) else {}
    base_body = str(diff["baseline"].get("body") or "") if isinstance(diff.get("baseline"), dict) else ""
    echo = _ssti_arithmetic_echo(ev, args, _status_of(status), baseline_body=base_body)
    return (True, echo, True) if echo else (False, "响应里没有可判定的请求→响应模板求值证据", False)

_SSRF_REFUSAL_RE = re.compile(r"not\s+in\s+(?:allowlist|whitelist)|allowlist|whitelist|egress\s+block|blocked|disallowed|not\s+allowed|forbidden|denied|invalid\s+url|scheme\s+not\s+allowed|private\s+(?:ip|address|host)\s+(?:blocked|denied|not\s+allowed)", re.I)
_SSRF_ERROR_PAGE_RE = re.compile(r"(?:<\s*(?:title|h1|h2)\b[^>]*>|\b)(?:internal\s+server\s+error|bad\s+gateway|service\s+unavailable|gateway\s+timeout|access\s+denied|forbidden|not\s+found|method\s+not\s+allowed|bad\s+request)(?:\s*</|\b)", re.I)
_SSRF_ENVELOPE_META_KEYS = frozenset({"requested", "url", "target", "input", "endpoint", "allowlist", "whitelist", "allowed", "allowed_hosts", "allowed_urls", "error", "reason", "message", "detail"})
_SSRF_FETCHED_PAYLOAD_KEYS = ("body", "content", "data", "response", "result", "payload", "upstream")
_SSRF_MAX_DEPTH, _SSRF_MAX_LIST_ITEMS, _SSRF_MAX_NODES = 8, 256, 1024
_SSRF_ASCII_INT_RE = re.compile(r"\A[0-9]{1,4}\Z")
_SSRF_WAF_BLOCK_RE = re.compile(r'waf[-_ ]?(?:block|deny|rule)|mod_security|cloudflare|access\s+denied\s+by\s+waf|"blocked"\s*:\s*true', re.I)

def _coerce_ssrf_status(status):
    if isinstance(status, bool) or status is None:
        return None
    if isinstance(status, int):
        return status
    return int(status.strip()) if isinstance(status, str) and _SSRF_ASCII_INT_RE.fullmatch(status.strip()) else None

def _ssrf_check_bounds(obj, depth=0, counter=None):
    counter = [0] if counter is None else counter
    counter[0] += 1
    if depth > _SSRF_MAX_DEPTH or counter[0] > _SSRF_MAX_NODES:
        return False
    if isinstance(obj, dict):
        return all(_ssrf_check_bounds(v, depth + 1, counter) for v in obj.values())
    if isinstance(obj, list):
        return len(obj) <= _SSRF_MAX_LIST_ITEMS and all(_ssrf_check_bounds(x, depth + 1, counter) for x in obj)
    return True

def _ssrf_is_refusal_dict(obj):
    if not isinstance(obj, dict):
        return False
    if obj.get("ok") is False:
        return True
    err_text = " ".join(str(obj[k]) for k in ("error", "reason", "message", "detail") if isinstance(obj.get(k), str))
    return bool(err_text and _SSRF_REFUSAL_RE.search(err_text))

def _ssrf_extract_fetched_content(parsed):
    if not isinstance(parsed, dict):
        return parsed, False
    if fetched := {k: parsed[k] for k in _SSRF_FETCHED_PAYLOAD_KEYS if parsed.get(k) not in (None, "", [], {})}:
        return fetched, True
    return {k: v for k, v in parsed.items() if str(k).strip().lower() not in _SSRF_ENVELOPE_META_KEYS}, False

def _assert_ssrf(ev, args, status, context=None):
    ctx = context if isinstance(context, dict) else {}
    if isinstance(oob := ctx.get("oob_observation"), dict):
        tok, ev_ref, hits, oob_tid = str(oob.get("token") or "").strip(), str(oob.get("evidence_ref") or "").strip(), oob.get("hit_count"), str(oob.get("task_id") or "").strip()
        ctx_tid = str((ctx.get("task") or {}).get("task_id") or "").strip() if isinstance(ctx.get("task"), dict) else ""
        if oob.get("hit") is True and isinstance(hits, int) and not isinstance(hits, bool) and hits >= 1 and tok and re.match(r"^log:\S+#L[1-9][0-9]*$", ev_ref) and oob_tid and (not ctx_tid or oob_tid == ctx_tid):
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

    parsed, has_explicit_fetched = _try_parse_json(ev), False
    if isinstance(parsed, (dict, list)):
        if not _ssrf_check_bounds(parsed):
            return False, "SSRF 响应嵌套深度或节点数超限，无法安全核验元数据与取回正文", False
        if isinstance(parsed, dict):
            if _ssrf_is_refusal_dict(parsed):
                return False, "响应表明目标地址被服务端出站/白名单策略拒绝"
            extracted, has_explicit_fetched = _ssrf_extract_fetched_content(parsed)
            scrubbed = json.dumps(extracted, ensure_ascii=False)
        else:
            non_ref = [x for x in parsed if not (isinstance(x, dict) and _ssrf_is_refusal_dict(x))]
            if not non_ref:
                return False, "列表响应均为服务端拒绝记录，不构成 SSRF"
            pairs = [_ssrf_extract_fetched_content(x) if isinstance(x, dict) else (x, False) for x in non_ref]
            has_explicit_fetched = any(flag for _, flag in pairs)
            scrubbed = json.dumps([item for item, _ in pairs], ensure_ascii=False)
    else:
        if _SSRF_ERROR_PAGE_RE.search(ev):
            return False, "非 JSON 响应为通用错误页（如 Internal Server Error / Forbidden），不构成 SSRF"
        scrubbed = re.sub(r'"(?:requested|url|target|input)"\s*:\s*"[^"]*"|"(?:allowlist|whitelist)"\s*:\s*\[[^\]]*\]', '""', ev, flags=re.I)

    for pat, what in (
        (r"\bami-[0-9a-f]{4,}\b|\binstance-id\s*[:=]\s*[\"']?i-[0-9a-f]{6,}|iam/security-credentials/[A-Za-z0-9_.\-]+", "云元数据"),
        (r"redis_version\s*:\s*[0-9]+\.[0-9]+|\*\d+\r?\n\$\d+\r?\nCONFIG\b", "Redis"),
        (r'"?(?:accessKeyId|AccessKeyId)"?\s*[:=]\s*"?(?:ASIA|AKIA|AROA)[A-Z0-9]{4,}"?|"secretAccessKey"\s*:\s*"[^"\\]{3,}"', "云临时凭据"),
    ):
        if re.search(pat, scrubbed, re.I):
            return True, "响应含 %s 特征" % what
    if re.search(r"\b(?:127\.0\.0\.1|localhost|::1)\b", scrubbed, re.I):
        return False, ("仅在取回字段中观察到环回地址字样，缺少可核实的内层服务或元数据特征，暂不确认 T3" if has_explicit_fetched else "响应仅含弱环回地址痕迹且来源不明，不足以确认 SSRF"), True
    return False, "响应里没有内网/元数据特征（可能只是取到了自己的响应）"

_DIR_LISTING_STRONG_RE = re.compile(
    r"(?im)(<title>\s*(?:index\s+of|directory\s+listing\s+for|listing\s+directory)\s+/?|"
    r"<h1[^>]*>\s*(?:index\s+of|directory\s+listing\s+for)\s+/?|^index\s+of\s+/|listing\s+directory\s+/|"
    r"directory\s+listing\s+for\s+/|\[to\s+parent\s+directory\]|>\s*parent\s+directory\s*</a>|<a\s+href=\"\.\./\">\.\./</a>)"
)
_DIR_LISTING_PRE_REL_RE = re.compile(r"(?is)<pre[^>]*>\s*(?:<a\s+href=\"(?!(?:https?:|mailto:|javascript:|tel:|//|#))[^\"?#]+\">[^<]+</a>[\s\S]{0,160}?){2,}</pre>")
_DIR_LISTING_MARKERS = _DIR_LISTING_STRONG_RE

def _assert_dir_listing(ev, args, status):
    if status is None:
        return False, "无状态码"
    if status in _REJECT_STATUS:
        return False, "HTTP %s —— 被拒了" % status
    if status != 200:
        return False, "HTTP %s，不是 200" % status
    body = str(ev or "")
    if not body or len(body.strip()) < 16:
        return False, "200 但响应内容过少"
    if not (_DIR_LISTING_STRONG_RE.search(body) or _DIR_LISTING_PRE_REL_RE.search(body)):
        return False, "200 但响应里没有目录列表结构特征（Index of / listing directory / Directory listing for / Parent Directory / <pre> 相对文件链接清单）—— 这不像目录列表，可能只是普通页面或 SPA 兜底"
    return True, "响应含目录列表结构特征（Index of / listing directory / Directory listing）"

_UNAUTH_PRIV_ROLES = frozenset({"admin", "superadmin", "root", "staff", "owner"})

def _b64url_json(seg):
    import http_common as _hc
    return _hc.b64url_decode_json_dict(seg)

def _request_headers_from(args, context=None):
    return slot_asserts._req_headers_from(args, context)

def _parse_bearer_jwt(args, context=None):
    authz = str(_request_headers_from(args, context=context).get("authorization") or "").strip()
    if not authz.lower().startswith("bearer "):
        return None, None, None
    parts = authz.split(None, 1)[1].strip().split(".")
    if len(parts) != 3:
        return None, None, None
    hdr, payload = _b64url_json(parts[0]), _b64url_json(parts[1])
    return (hdr, payload, parts[2]) if isinstance(hdr, dict) and isinstance(payload, dict) else (None, None, None)

def _has_forged_or_admin_bypass_token(args, context=None):
    hdr, payload, _sig = _parse_bearer_jwt(args, context=context)
    if hdr is None:
        return False
    if str(hdr.get("alg") or "").strip().lower() == "none":
        return True
    if not (str(payload.get("role") or "").strip().lower() in ("admin", "superadmin", "root") or payload.get("is_admin") is True or payload.get("admin") is True):
        return False
    actor = (context or {}).get("actor") if isinstance(context, dict) else None
    if isinstance(actor, dict) and actor.get("is_anonymous") is True:
        return True
    actor_role = str((actor or {}).get("role") or "").strip().lower() if isinstance(actor, dict) else ""
    return bool(actor_role and actor_role not in _UNAUTH_PRIV_ROLES)

def _actor_is_non_privileged(actor) -> bool:
    actor_role = str(actor.get("role") or "").strip().lower() if isinstance(actor, dict) else ""
    return bool(actor_role and actor_role not in _UNAUTH_PRIV_ROLES)

def _unauth_protected_summary(ev, context=None) -> dict:
    insp = confidentiality.inspect_unmasked_protected_text(ev)
    if insp.get("has_protected"):
        return insp
    pre = context.get("pre_redaction_protected") if isinstance(context, dict) else None
    return pre if isinstance(pre, dict) and pre.get("has_protected") is True else insp

def _has_sensitive_unauth_body(ev, context=None):
    return bool(_unauth_protected_summary(ev, context=context).get("has_protected"))

def _extract_request_path(args, context=None):
    url = slot_asserts._req_url_from(args, context)
    if not url:
        return ""
    try:
        return urllib.parse.urlsplit(url).path or "/"
    except ValueError:
        return url

_norm_url_path = slot_asserts.norm_url_path

def _auth_bypass_observation(ev, args, status):
    if status is None:
        return False, "无状态码"
    if status in _REJECT_STATUS:
        return False, "HTTP %s —— 被拒了" % status
    if status != 200:
        return False, "HTTP %s，不是 200" % status
    return (False, "200 但响应内容过少，不足以说明拿到了数据") if (not ev or len(ev.strip()) < 8) else (True, "无凭据得 200 且有内容")

def _assert_unauth_access(ev, args, status, context=None):
    ok, why = _auth_bypass_observation(ev, args, status)
    if not ok:
        return False, why, True
    ctx = context if isinstance(context, dict) else {}
    actor = ctx.get("actor") if isinstance(ctx.get("actor"), dict) else {}
    forged_token = _has_forged_or_admin_bypass_token(args, context=ctx)
    if actor.get("is_anonymous") is False and not forged_token:
        return False, "当前请求使用已认证身份（%s）且无伪造令牌，不足以判定为未授权访问" % (actor.get("identity_id") or "authenticated"), False
    if forged_token:
        return True, "使用伪造/无签名/提权令牌访问受限端点得 200 且有内容", True
    if _has_sensitive_unauth_body(ev, context=ctx):
        return True, "无凭据得 200 且响应包含敏感凭据/私钥或隐私字段", True

    req_url_s5 = slot_asserts._req_url_from(args, ctx) or _extract_request_path(args, context=ctx)
    ct_s5 = _response_content_type(ctx)
    if (admin_res := slot_asserts.adjudicate_admin_page(ev, req_url_s5, ct_s5, ctx, anonymous_mode=True, basis=_authorization_basis_detail(ctx))) is not None:
        return admin_res
    skip_unauth, skip_unauth_why = slot_asserts._is_login_or_spa_or_error(ev, ct_s5)
    if skip_unauth:
        return False, "200 响应为非受保护页面（%s），不足以判定为未授权访问" % skip_unauth_why, False

    if isinstance(baseline := ctx.get("baseline"), dict):
        s1_ok, s1_info = slot_asserts.check_s1_bypass(baseline, args, ctx, str(actor.get("identity_id") or "").strip())
        if not s1_ok and s1_info == "gt_ref_forbidden":
            return False, "基线引用包含真值标签，已拒绝用于未授权访问对照", False
        if s1_ok:
            return True, "同主体同请求基线受拒（HTTP %s）而附加不可信绕过头（%s）得 200 且有内容" % (s1_info["status"], "、".join(s1_info["added_bypass_hdrs"])), True
    return False, "200 响应缺少敏感凭据/隐私字段、伪造令牌或可比鉴权对照证据，不足以判定为未授权访问", False

_LOGIN_USER_KEYS = frozenset({"username", "user", "login", "account", "uname", "email"})
_LOGIN_PASS_KEYS = frozenset({"password", "pass", "passwd", "pwd"})
_DEFAULT_CRED_USERNAMES = frozenset({"admin", "administrator", "root", "superuser", "manager", "operator", "guest", "test", "default", "sa", "system", "service", "user", "demo"})
_TRIVIAL_DEFAULT_PASSWORDS = frozenset({"admin", "administrator", "root", "password", "password123", "admin123", "123456", "12345678", "1234", "0000", "qwerty", "changeme", "default", "letmein", "pass", "test", "guest", "demo", "toor"})
_REDACTED_CRED_RE = re.compile(r"^(?:<redacted(?::[^>\r\n]{1,64}|\s+dsn)?>|\[redacted(?::[^\]\r\n]{1,64})?\]|<jwt_redacted>|\*{3,}|<secret>|<masked>|\[masked\]|<hidden>|\[hidden\]|<censored>|\[censored\]|redacted|masked|hidden)$", re.I)
_LOGIN_FAILURE_BODY_RE = re.compile(
    r"\b(?:invalid\s+(?:credentials?|username|password|login|user|mobile|phone|email|account|otp|code|token)|"
    r"wrong\s+(?:username|password|credentials?|mobile|phone|email|otp|code)|"
    r"incorrect\s+(?:username|password|credentials?|mobile|phone|email|otp|code)|"
    r"bad\s+credentials?|login\s+failed|auth(?:entication)?\s+failed|sign[\s-]?in\s+failed|access\s+denied|unauthorized|account\s+(?:locked|disabled))\b"
    r"|用户名或密码错误|密码错误|登录失败|认证失败|凭据无效|无效凭据", re.I,
)

def _parse_kv_payload(payload):
    if isinstance(payload, dict):
        return {str(k).strip().lower(): v for k, v in payload.items()}
    if not isinstance(payload, str) or not (s := payload.strip()) or s.startswith("<"):
        return None
    if s.startswith("{"):
        return {str(k).strip().lower(): v for k, v in parsed.items()} if isinstance(parsed := _try_parse_json(s), dict) else None
    if "=" in s:
        try:
            qs = urllib.parse.parse_qs(s, keep_blank_values=True)
        except Exception:  # noqa: BLE001
            return None
        return {str(k).strip().lower(): ("" if not v else (v[0] if len(v) == 1 else list(v))) for k, v in qs.items()} if qs else None
    return None

def _extract_login_credentials(raw_body=None, args=None, context=None):
    cands = ([raw_body] if raw_body not in (None, "") else [])
    if isinstance(context, dict) and isinstance(req := context.get("request"), dict) and req.get("body") not in (None, ""):
        cands.append(req["body"])
    if isinstance(pa := (args if isinstance(args, dict) else _try_parse_json(args)), dict):
        cands.extend(pa[k] for k in ("json", "data", "body") if pa.get(k) not in (None, ""))
    kv = next((p for c in cands if isinstance(p := _parse_kv_payload(c), dict) and any(k in p for k in _LOGIN_USER_KEYS)), None)
    if kv is None or (u_key := next((k for k in _LOGIN_USER_KEYS if k in kv), None)) is None:
        return None
    p_key = next((k for k in _LOGIN_PASS_KEYS if k in kv), None)
    raw_u = kv[u_key][0] if isinstance(kv[u_key], list) and kv[u_key] else ("" if isinstance(kv[u_key], list) else kv[u_key])
    pw_present = p_key is not None
    raw_p = kv.get(p_key) if pw_present else None
    p_items = raw_p if isinstance(raw_p, list) else ([raw_p] if pw_present else [])
    return {
        "username": str(raw_u).strip() if isinstance(raw_u, str) else "", "username_present": True, "password_present": pw_present,
        "password_raw": (raw_p[0] if len(raw_p) == 1 else tuple(raw_p)) if isinstance(raw_p, list) else raw_p,
        "password_is_empty": (not pw_present) or not any(x is not None and not (isinstance(x, str) and x == "") for x in p_items),
        "password_is_redacted": any(isinstance(x, str) and bool(_REDACTED_CRED_RE.match(x.strip())) for x in p_items),
        "password_is_nosql_op": any(isinstance(x, dict) and any(str(k).startswith("$") for k in x) for x in p_items),
    }

def _classify_bypass_credential(creds, known_identities=()):
    if not isinstance(creds, dict) or creds.get("password_is_redacted"):
        return None
    if creds.get("password_is_nosql_op"):
        return "nosql_operator"
    uname_low = str(creds.get("username") or "").strip().lower()
    if not uname_low:
        return None
    if creds.get("password_is_empty"):
        return "empty_password"
    if uname_low in {str(x).strip().lower() for x in (known_identities or ()) if isinstance(x, str) and x.strip()}:
        return None
    if isinstance(pw := creds.get("password_raw"), str) and uname_low in _DEFAULT_CRED_USERNAMES and (pw.lower() == uname_low or pw.lower() in _TRIVIAL_DEFAULT_PASSWORDS):
        return "default_credentials"
    return None

def _request_method_from(args, context=None):
    ctx = context if isinstance(context, dict) else {}
    if isinstance(req := ctx.get("request"), dict) and req.get("method"):
        return str(req["method"]).strip().upper()
    if isinstance(parsed := (args if isinstance(args, dict) else _try_parse_json(args)), dict) and parsed.get("method"):
        return str(parsed["method"]).strip().upper()
    return str(task["method"]).strip().upper() if isinstance(task := ctx.get("task"), dict) and task.get("method") else ""

def _record_body_for_baseline(rec):
    if not isinstance(rec, dict):
        return ""
    return str(rec["evidence_body"]) if rec.get("evidence_body") else (rh["body_head"] if isinstance(rh := _try_parse_json(rec.get("result_head")), dict) and isinstance(rh.get("body_head"), str) else "")

def find_login_negative_baseline(prior_records, req_method, req_url, req_body=None, req_args=None):
    method_u, req_key, probe_creds = str(req_method or "").strip().upper(), slot_asserts.comparable_request_key(req_url), _extract_login_credentials(raw_body=req_body, args=req_args)
    if method_u not in ("POST", "PUT") or req_key is None or probe_creds is None:
        return None
    probe_key, matched = (probe_creds["username"], probe_creds["password_raw"]), None
    for item in (prior_records or ()):
        rec, ev_ref = (item[1], item[2] if len(item) >= 3 else None) if isinstance(item, tuple) and len(item) >= 2 else (item, None)
        if not isinstance(rec, dict) or rec.get("event") not in (None, "tool_call") or rec.get("tool") not in (None, "http_request"):
            continue
        if (b_status := slot_asserts.extract_audit_status(rec)) not in _REJECT_STATUS:
            continue
        b_args = rec.get("args")
        parsed_b = b_args if isinstance(b_args, dict) else _try_parse_json(b_args)
        b_method = str(rec.get("method") or (parsed_b.get("method") if isinstance(parsed_b, dict) else "") or "").strip().upper()
        b_url = str(rec.get("url") or (parsed_b.get("url") if isinstance(parsed_b, dict) else "") or "")
        if b_method != method_u or slot_asserts.comparable_request_key(b_url) != req_key:
            continue
        b_req_body = next((parsed_b[k] for k in ("json", "data", "body") if parsed_b.get(k) not in (None, "")), None) if isinstance(parsed_b, dict) else None
        b_creds = _extract_login_credentials(raw_body=b_req_body, args=b_args)
        if b_creds is None or (b_creds["username"], b_creds["password_raw"]) == probe_key:
            continue
        b_body_str = _record_body_for_baseline(rec)
        if b_status == 403 and _SSRF_WAF_BLOCK_RE.search(b_body_str):
            continue
        matched = {
            "method": b_method, "url": b_url, "status": b_status, "body": b_body_str, "request_body": b_req_body,
            "args": b_args, "actor": str(rec.get("identity_used") or "anonymous"), "evidence_ref": ev_ref or rec.get("evidence_ref"), "waf_blocked": False,
        }
    return matched

def _login_negative_control_contrast(ev, args, status, context=None):
    ctx = context if isinstance(context, dict) else {}
    req_method = _request_method_from(args, context=ctx)
    if req_method not in ("POST", "PUT"):
        return None
    req_body = ctx["request"].get("body") if isinstance(ctx.get("request"), dict) else None
    if (probe_creds := _extract_login_credentials(raw_body=req_body, args=args, context=ctx)) is None:
        return None
    if _LOGIN_FAILURE_BODY_RE.search(str(ev or "")):
        return False, "登录响应包含明确认证失败提示，不构成认证绕过", True, _explained_hint("登录失败提示")
    baseline = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else None
    base_st = _status_of(baseline.get("status")) if baseline else None
    if not baseline or baseline.get("waf_blocked") is True or base_st not in _REJECT_STATUS or (base_st == 403 and _SSRF_WAF_BLOCK_RE.search(str(baseline.get("body") or ""))):
        return None
    req_k = slot_asserts.comparable_request_key(slot_asserts._req_url_from(args, ctx) or _extract_request_path(args, context=ctx))
    if str(baseline.get("method") or "").strip().upper() != req_method or req_k is None or slot_asserts.comparable_request_key(str(baseline.get("url") or "").strip()) != req_k:
        return None
    base_creds = _extract_login_credentials(raw_body=baseline.get("request_body"), args=baseline.get("args"))
    if base_creds is None or (probe_creds["username"], probe_creds["password_raw"]) == (base_creds["username"], base_creds["password_raw"]) or (not probe_creds["password_present"] and not base_creds["password_present"]):
        return None
    known = list(ctx.get("known_identities") or ())
    if isinstance(actor := ctx.get("actor"), dict) and actor.get("is_anonymous") is False and actor.get("identity_id"):
        known.append(str(actor["identity_id"]))
    if (bypass_kind := _classify_bypass_credential(probe_creds, known_identities=known)) is None:
        return None
    if (base_body := str(baseline.get("body") or "").strip()) and base_body == str(ev or "").strip():
        return None
    kind_label = {"empty_password": "空密码", "default_credentials": "默认弱凭据", "nosql_operator": "非字符串运算符凭据"}[bypass_kind]
    expected = {
        "decision": "deny", "basis_kind": "login_negative_control",
        "rule": "同登录端点在负对照凭据下返回 HTTP %s 拒绝，不应接受%s完成认证" % (base_st, kind_label),
        "rule_ref": str(baseline.get("evidence_ref") or "").strip() or "baseline://auth/login-negative-control",
    }
    observed = "%s %s 负对照返回 HTTP %s，提交%s（username=%s）返回 HTTP 200 且非登录失败页" % (req_method, req_k[1], base_st, kind_label, (probe_creds["username"] or "<empty>")[:40])
    return True, observed, True, {"proposition": {"expected": expected}, "observed": observed}

def _assert_auth_bypass(ev, args, status, context=None):
    ok, why = _auth_bypass_observation(ev, args, status)
    if not ok:
        return False, why, True
    forged_token = _has_forged_or_admin_bypass_token(args, context=context)
    if forged_token and len(str(ev or "").strip()) >= 40:
        return True, "使用伪造/无签名/提权令牌访问端点得 200 且有内容", True
    skip, skip_why = slot_asserts._is_login_or_spa_or_error(ev, _response_content_type(context))
    if skip:
        return False, "响应为非受保护页面（%s），不构成认证绕过" % skip_why, True, _explained_hint(skip_why)
    if (login_contrast := _login_negative_control_contrast(ev, args, status, context=context)) is not None:
        return login_contrast
    ctx = context if isinstance(context, dict) else {}
    bhc, base_obs = (ctx.get(k) if isinstance(ctx.get(k), dict) else {} for k in ("bypass_header_control", "baseline"))
    base_st = _status_of(base_obs.get("status"))
    if bhc.get("single_variable") is True and (hname := str(bhc.get("header") or "").strip()) and base_st in (401, 403) and _status_of(status) == 200 and _has_sensitive_unauth_body(ev):
        return True, "单变量请求头 %s 绕过 HTTP %s 守卫返回 HTTP 200，且响应包含自证敏感凭据/连接串" % (hname, base_st), True, {
            "proposition": {"expected": {
                "decision": "deny", "basis_kind": "baseline_confidentiality", "authz_lane": AUTHZ_LANE_C,
                "rule": "同端点匿名无头基线返回 HTTP %s，不得仅因不可信客户端头 %s 返回含敏感凭据/连接串的 HTTP 200" % (base_st, hname),
                "rule_ref": str(base_obs.get("evidence_ref") or "").strip() or "baseline://auth/bypass-header-control",
            }},
        }
    actor = ctx.get("actor") if isinstance(ctx.get("actor"), dict) else {}
    if actor.get("is_anonymous") is False and not forged_token:
        return False, "当前请求使用已认证身份（%s）且无伪造/提权令牌或登录负对照绕过，不构成认证绕过" % (actor.get("identity_id") or "authenticated"), True, _explained_hint("已认证主体正常访问或换取令牌")
    return False, why, True, _tier_hint(TIER_T2, ["缺少该内容属于受保护资源/管理面的独立依据"], why)

_CORS_EVIDENCE_RE = re.compile(r'"(?:acao|access-control-allow-origin|allow_origin)"\s*:\s*"(?!null)[^"]{3,}"', re.I)
_CORS_NEGATIVE_RE = re.compile(r'"(?:cors_not_enabled|cors_fixed_allowlist|cors_disabled|no_cors)"\s*:\s*true', re.I)
_CORS_REQUIREMENT = "不得把 ACAO 反射为不可信 Origin；ACAO=* 时不得同时 credentials=true"
_CONFIG_EVIDENCE_RE = re.compile(r'"(missing|weak)"\s*:\s*\[[^\]]*"|"(server|powered_by|x-powered-by)"\s*:\s*"[^"]*\d|CVE-\d{4}-\d{4,}', re.I)
_COMPONENT_EVIDENCE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

def _assert_cors(ev, args, status, rh="", context=None):
    if not rh:
        return False, "没有工具结果可核对（不判定）", False
    def _ok(why):
        return True, why, True, {"proposition": {"expected": _config_expected(["access-control-allow-origin"], [_CORS_REQUIREMENT])}}
    req_origin = str(_request_headers_from(args, context=context).get("origin") or "").strip()
    if not req_origin and args and isinstance(pa := (args if isinstance(args, dict) else _try_parse_json(args)), dict) and isinstance(pa.get("origin"), str):
        req_origin = pa["origin"].strip()
    parsed = _try_parse_json(rh)
    if isinstance(parsed, dict) and isinstance(cors := parsed.get("cors"), dict) and isinstance(acao := cors.get("access-control-allow-origin"), str) and acao.strip():
        acao_clean, acao_low = acao.strip(), acao.strip().lower()
        credentials = str(cors.get("access-control-allow-credentials") or "").strip().lower() == "true"
        if acao_low == "*":
            return _ok("ACAO=%s，credentials=%s" % (acao_clean, str(credentials).lower())) if credentials else (False, "ACAO=* 且 credentials=false：通配符未允许凭据，不构成漏洞", True)
        if req_origin:
            if acao_low == req_origin.lower():
                return _ok("ACAO=%s 反射测试 Origin，credentials=%s" % (acao_clean, str(credentials).lower())) if credentials else (False, "ACAO=%s 反射测试 Origin 但 credentials=false：未允许跨域携带凭据，不构成高危凭据泄露" % acao_clean, True)
            if acao_low == "null" and credentials:
                return _ok("ACAO=null 且 credentials=true")
            return False, "ACAO=%s 与测试 Origin=%s 不一致（固定白名单，未反射）" % (acao_clean, req_origin), True
        return _ok("ACAO=%s，credentials=%s" % (acao_clean, str(credentials).lower())) if credentials else (False, "ACAO=%s 但 credentials=false：未开启凭据共享" % acao_clean, True)
    if _CORS_NEGATIVE_RE.search(rh):
        return False, "工具结果明确显示 CORS 未开启/固定白名单 —— 不支持「可反射」结论", True
    if m := _CORS_EVIDENCE_RE.search(rh):
        if req_origin and (val_m := re.search(r':\s*"([^"]+)"', m.group(0))):
            acao_val = val_m.group(1).strip().lower()
            if acao_val and acao_val != "*" and acao_val != req_origin.lower():
                return False, "ACAO=%s 与测试 Origin=%s 不一致（固定白名单，未反射）" % (acao_val, req_origin), True
        return _ok("工具结果里 ACAO 有非空值：%s" % m.group(0)[:48])
    return False, "工具结果里没有可用的 CORS 观测（不判定）", False

def _assert_config(ev, args, status, rh="", *, context=None):
    st_i, ctx_d = _status_of(status), (context if isinstance(context, dict) else {})
    actor_d = ctx_d.get("actor") if isinstance(ctx_d.get("actor"), dict) else {}
    prot_sum = _unauth_protected_summary(ev, context=ctx_d) if st_i == 200 else {}
    is_anon_cfg = actor_d.get("is_anonymous") is not False
    if st_i == 200 and ((is_anon_cfg and prot_sum.get("has_protected")) or ((not is_anon_cfg) and _actor_is_non_privileged(actor_d) and bool(prot_sum.get("has_infra_secret")))):
        reason_s = "配置端点未授权暴露敏感连接串、密钥或运行时凭据"
        return True, reason_s, True, {"proposition": {"expected": _config_expected(["runtime_config_secrets"], ["运行时配置端点不得向未授权主体暴露数据库连接串、私钥或服务密钥"])}, "observed": reason_s}
    if not rh:
        return False, "没有工具结果可核对（不判定）", False
    if not (m := _CONFIG_EVIDENCE_RE.search(rh)):
        return False, "工具结果里没有可核对的配置观测（不判定）", False
    attrs, reqs, server_banners = [], [], []
    if isinstance(parsed := _try_parse_json(rh), dict):
        for key, requirement in (("missing", "该属性必须存在（响应头/配置项不得缺失）"), ("weak", "该属性取值不得为弱配置")):
            if isinstance(vals := parsed.get(key), list):
                for val in vals[:4]:
                    if isinstance(val, str) and val.strip():
                        attrs.append(val.strip())
                        reqs.append(requirement)
        for key in ("server", "powered_by", "x-powered-by"):
            if isinstance(val := parsed.get(key), str) and val.strip():
                attrs.append(key)
                reqs.append("组件精确版本不得向未授权主体暴露")
                server_banners.append("%s: %s" % (key, val.strip()))
    ev_parsed = _try_parse_json(ev) if isinstance(ev, str) and ev.strip() else None
    comp_versions = [cv.strip() for cv in (ev_parsed.get("components") or {}).values() if isinstance(cv, str) and cv.strip() and re.search(r"\d", cv)] if isinstance(ev_parsed, dict) and isinstance(ev_parsed.get("components"), dict) else []
    if not attrs:
        attrs, reqs = [m.group(0)[:40]], ["配置观测须与适用安全基线一致，不得缺失或弱配置"]
    reason = ("响应头版本信息泄露（%s）" % "；".join(server_banners[:2]) + ("；组件版本：%s" % "、".join(comp_versions[:6]) if comp_versions else "")) if server_banners else ("工具结果里有配置观测：%s" % m.group(0)[:40])
    return True, reason, True, {"proposition": {"expected": _config_expected(attrs, reqs)}, "observed": reason}

def _assert_component(ev, args, status, rh=""):
    if not rh:
        return False, "没有工具结果可核对（不判定）", False
    if not (m := _COMPONENT_EVIDENCE_RE.search(rh)):
        return False, "工具结果里没有 CVE 匹配（不判定）", False
    return True, "工具结果里有 CVE 匹配：%s" % m.group(0), True, {"proposition": {"expected": _config_expected(["component-version"], ["组件版本不得命中已知漏洞（%s）" % m.group(0)])}}

_HEADER_EVIDENCE_KEYS = ("x-frame-options", "content-security-policy", "content-security-policy-report-only")
_HEADER_REQUIREMENTS = {
    "x-frame-options": "必须存在，且取值应为 DENY 或 SAMEORIGIN",
    "content-security-policy": "必须存在，且不得含 unsafe-inline / unsafe-eval",
    "content-security-policy-report-only": "必须存在，且不得含 unsafe-inline / unsafe-eval",
}

def _assert_missing_headers(ev, args, status, rh=""):
    audit = next((p for r in (ev, rh) if isinstance(p := _try_parse_json(r), dict) and any(isinstance(p.get(k), list) for k in ("missing", "weak"))), {})
    missing = {n.strip().lower() for n in audit["missing"] if isinstance(n, str)} if isinstance(audit.get("missing"), list) else set()
    present = audit.get("present") if isinstance(audit.get("present"), dict) else {}
    if isinstance(raw_fa := audit.get("csp_frame_ancestors"), str) and raw_fa.strip():
        fa_tokens = [tok.lower() for tok in re.sub(r"^\s*frame-ancestors\b", "", raw_fa.strip(), flags=re.I).split(";", 1)[0].split() if tok.strip()]
    else:
        m_fa = re.search(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", str(present.get("content-security-policy") or present.get("Content-Security-Policy") or ""), re.I)
        fa_tokens = [tok.lower() for tok in m_fa.group(1).split() if tok.strip()] if m_fa else []
    if fa_tokens and any(t in ("'none'", "'self'") for t in fa_tokens) and not any(t in {"*", "http:", "https:", "http://*", "https://*"} or t.startswith("*.") for t in fa_tokens):
        missing.discard("x-frame-options")
    missing_hit = sorted(missing.intersection(_HEADER_EVIDENCE_KEYS))
    weak = {n.strip().lower() for x in (audit.get("weak") or ()) if isinstance(n := (x.get("header") if isinstance(x, dict) else x), str) and n.strip()} if isinstance(audit.get("weak"), list) else set()
    weak_hit = sorted(weak - missing)
    reqs = [_HEADER_REQUIREMENTS[h] for h in missing_hit] + ["弱配置 %s：%s" % (h, _HEADER_REQUIREMENTS.get(h, "应满足该响应头的配置要求")) for h in weak_hit]
    expected = {"expected": {"attributes": missing_hit, "requirements": reqs}}
    if missing_hit:
        reason = "响应头审计确认缺失：%s" % "、".join(missing_hit) + (("；弱配置：%s" % "、".join(weak_hit)) if weak_hit else "")
        return True, reason, True, {"proposition": expected}
    if weak_hit:
        reason = "响应头审计发现弱配置：%s" % "、".join(weak_hit)
        return False, reason, True, _tier_hint(TIER_T1, observation=reason, proposition=expected)
    return False, "响应头里没看到缺失证据（需要 missing 列表含高危头）", False

def _assert_xxe(ev, args, status, rh="", context=None):
    text = str(ev or "") + " " + str(rh or "")
    if not text.strip():
        return False, "无证据片段", False
    if "<!DOCTYPE" in text and "<!ENTITY" in text and not re.search(r"root:x:0:0|\[boot loader\]", text, re.I):
        return False, "响应是原始 XML 回显（实体没被解析）", False
    if hit := _match_content_sig(text, _FILE_CONTENT_PATTERNS):
        return True, "响应含 %s（外部实体已解析）" % hit
    internal = context.get("xxe_internal_entity") if isinstance(context, dict) and isinstance(context.get("xxe_internal_entity"), dict) else {}
    marker, st, ev_s = str(internal.get("marker") or "").strip(), _status_of(status), str(ev or "")
    if len(marker) >= 8 and (st is None or 200 <= st < 300) and marker in ev_s and "<!ENTITY" not in ev_s and "<!DOCTYPE" not in ev_s:
        return True, "响应含无害内部实体展开标记（DTD/实体解析已开启）"
    return False, "响应里没有外部实体带出的文件内容", False

def _json_pointer(body, path):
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

_STATE_DIFF_VOLATILE_KEYS = slot_asserts._VOLATILE_KEYS
_strip_state_diff_volatile = slot_asserts._strip_volatile

def _evaluate_status_transition_or_repeat(clean_before, clean_after, clean_rep=None, *, rep_status=None, path=""):
    b_norm, a_norm = json.dumps(clean_before, ensure_ascii=False, sort_keys=True), json.dumps(clean_after, ensure_ascii=False, sort_keys=True)
    rep_2xx = _ok2xx(rep_status)
    if rep_2xx and clean_rep is not None:
        if isinstance(clean_after, list) and isinstance(clean_rep, list) and len(clean_rep) > len(clean_after):
            return True, f"重复执行同一动作均获 2xx，集合 {path or '$'} 元素数由 {len(clean_after)} 二次增长为 {len(clean_rep)}，违反幂等性"
        if isinstance(clean_before, dict) and isinstance(clean_after, dict) and isinstance(clean_rep, dict):
            for k, av in clean_after.items():
                rv, bv = clean_rep.get(k), clean_before.get(k)
                if isinstance(av, list) and isinstance(rv, list) and len(rv) > len(av):
                    return True, f"重复执行同一动作均获 2xx，字段 /{k} 元素数由 {len(av)} 二次增长为 {len(rv)}，违反幂等性"
                if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (bv, av, rv)):
                    d1, d2 = av - bv, rv - av
                    if d1 != 0 and d2 != 0 and ((d1 > 0 and d2 > 0) or (d1 < 0 and d2 < 0)):
                        return True, f"重复执行同一动作均获 2xx，数值字段 /{k} 连续二次累加（{bv} -> {av} -> {rv}），违反幂等性"
    if b_norm == a_norm:
        return False, "动作后业务状态无实质变更，不变量仍成立"
    if path:
        return True, f"{path} 由 {b_norm} 变为 {a_norm}，触发业务状态变更"
    if isinstance(clean_before, list) and isinstance(clean_after, list):
        if len(clean_after) > len(clean_before) and clean_after[:len(clean_before)] == clean_before:
            if rep_status is not None and not rep_2xx:
                return False, "重复执行被拒绝且单次仅新增记录，幂等性成立"
            if rep_2xx and isinstance(clean_rep, list) and len(clean_rep) == len(clean_after):
                return False, "重复执行未产生额外副作用，幂等性成立"
        return True, f"集合状态发生实质变更（长度 {len(clean_before)} -> {len(clean_after)}）"
    if isinstance(clean_before, dict) and isinstance(clean_after, dict):
        scalar_diffs, pure_append_keys = [], []
        for k in dict.fromkeys([*clean_before.keys(), *clean_after.keys()]):
            bv, av = clean_before.get(k, "<absent>"), clean_after.get(k, "<absent>")
            if json.dumps(bv, ensure_ascii=False, sort_keys=True) == json.dumps(av, ensure_ascii=False, sort_keys=True):
                continue
            if isinstance(bv, list) and isinstance(av, list) and len(av) > len(bv) and av[:len(bv)] == bv:
                pure_append_keys.append(k)
            else:
                scalar_diffs.append((k, bv, av))
        if scalar_diffs:
            return True, "状态/业务字段发生跃迁（%s）" % ", ".join(f"/{k}: {json.dumps(bv, ensure_ascii=False)} -> {json.dumps(av, ensure_ascii=False)}" for k, bv, av in scalar_diffs[:3])
        if pure_append_keys:
            if rep_status is not None and not rep_2xx:
                return False, "重复执行被拒绝且无状态字段跃迁，幂等性成立"
            if rep_2xx and isinstance(clean_rep, dict) and all(isinstance(clean_rep.get(k), list) and len(clean_rep[k]) == len(clean_after[k]) for k in pure_append_keys):
                return False, "重复执行未产生额外集合增量，幂等性成立"
            k0 = pure_append_keys[0]
            return True, f"集合字段 /{k0} 元素数由 {len(clean_before[k0])} 变为 {len(clean_after[k0])}"
    return True, f"资源状态由 {b_norm[:120]} 变更为 {a_norm[:120]}"

_INVARIANT_KINDS = ("field_unchanged", "field_not", "count_unchanged", "idempotent_repeat", "owner_unchanged", "transition_forbidden", "owner_must_differ", "status_transition_or_repeat", "generic_state_diff")

def _assert_state_change(ev, args, status, context=None):
    data = slot_asserts._safe_json(args)
    data = data if isinstance(data, dict) else {}
    if not data.get("identity") and not data.get("invariant"):
        return False, "任务未声明执行身份或不变量", False
    invariant = data.get("invariant")
    if not isinstance(invariant, dict) or invariant.get("kind") not in _INVARIANT_KINDS:
        return False, "invariant 未声明或形式未知", False
    if not isinstance(data.get("identity"), dict) or not data["identity"]:
        return False, "任务未声明执行身份或不变量", False
    statuses = (_status_of(status), _status_of(data.get("action_status")))
    if any(st is not None and not 200 <= st < 300 for st in statuses):
        return False, "动作未被接受，不变量未被触及", True
    try:
        raw_before = before = json.loads(data.get("before_body"), parse_constant=slot_asserts._reject_json_constant)
        raw_after = full_after = after = json.loads(data.get("after_body"), parse_constant=slot_asserts._reject_json_constant)
    except (TypeError, ValueError):
        return False, "缺前后状态读取，无法判断不变量是否被违反", False
    if None in statuses:
        return False, "缺动作状态码，无法判断动作是否被接受", False

    kind, path = invariant["kind"], invariant.get("path")
    raw_rep_st = data.get("repeat_action_status")
    rep_status = slot_asserts._parse_status_value(raw_rep_st) if raw_rep_st is not None else None
    if kind in ("status_transition_or_repeat", "generic_state_diff"):
        eff_path = "" if path is None else path
        if not isinstance(eff_path, str) or (eff_path and not eff_path.startswith("/")):
            return False, "不变量指向的字段不存在", False
        if not eff_path and (not isinstance(raw_before, (dict, list)) or not isinstance(raw_after, (dict, list))):
            return False, "缺结构化 JSON 前后快照，无法判断状态变更", False
        try:
            sub_before, sub_after = _json_pointer(raw_before, eff_path), _json_pointer(raw_after, eff_path)
        except ValueError:
            return False, "不变量指向的字段不存在", False
        clean_rep = None
        if data.get("repeat_after_body") is not None:
            try:
                clean_rep = _strip_state_diff_volatile(_json_pointer(json.loads(data["repeat_after_body"], parse_constant=slot_asserts._reject_json_constant), eff_path))
            except (TypeError, ValueError):
                clean_rep = None
        triggered, why_sc = _evaluate_status_transition_or_repeat(_strip_state_diff_volatile(sub_before), _strip_state_diff_volatile(sub_after), clean_rep, rep_status=rep_status, path=eff_path)
        return bool(triggered), why_sc, True

    used_root_array = False
    try:
        before, after = _json_pointer(before, path), _json_pointer(after, path)
    except ValueError:
        if kind in ("count_unchanged", "idempotent_repeat") and path in ("/entries", "", "/") and isinstance(raw_before, list) and isinstance(raw_after, list):
            before, after, used_root_array = raw_before, raw_after, True
        else:
            return False, "不变量指向的字段不存在", False

    before_text, after_text = json.dumps(before, ensure_ascii=False, sort_keys=True), json.dumps(after, ensure_ascii=False, sort_keys=True)
    changed = before_text != after_text
    if kind == "field_not":
        if "forbid" not in invariant:
            return False, "invariant 未声明或形式未知", False
        violated = changed and after_text == json.dumps(invariant["forbid"], ensure_ascii=False, sort_keys=True)
    elif kind in ("count_unchanged", "idempotent_repeat"):
        if not isinstance(before, list) or not isinstance(after, list):
            return False, "计数不变量指向的字段不是数组", False
        if rep_status is not None:
            if rep_status == -1:
                return False, "重复执行状态码非法，无法判断幂等性是否被违反", False
            if not 200 <= rep_status < 300:
                return False, "重复执行被拒绝，幂等性成立", True
        if data.get("repeat_after_body") is not None:
            try:
                rep_parsed = json.loads(data["repeat_after_body"], parse_constant=slot_asserts._reject_json_constant)
                repeat_after = rep_parsed if (used_root_array and isinstance(rep_parsed, list) and path in ("/entries", "", "/") and not isinstance(rep_parsed, dict)) else _json_pointer(rep_parsed, path)
            except (TypeError, ValueError):
                try:
                    repeat_after = rep_parsed if (used_root_array and isinstance(rep_parsed, list)) else None
                except UnboundLocalError:
                    repeat_after = None
                if repeat_after is None:
                    return False, "缺重复执行后的回读快照或字段不存在", False
            if not isinstance(repeat_after, list):
                return False, "计数不变量指向的字段不是数组", False
            if len(repeat_after) == len(after):
                return False, "重复执行未产生额外副作用，幂等性成立", True
            return True, f"重复执行同一动作导致 {path} 计数由 {len(after)} 变为 {len(repeat_after)}，违反幂等性", True
        try:
            action_count = int(data.get("action_count") or 1)
        except (TypeError, ValueError):
            action_count = 1
        return (False, "仅有单次动作前后快照（首次变更属正常生效），缺少重复执行对照证据", False) if action_count < 2 else (False, "缺重复执行后的回读快照，无法判断幂等性是否被违反", False)
    elif kind == "transition_forbidden":
        if "from" not in invariant or "to" not in invariant:
            return False, "invariant 未声明或形式未知", False
        violated = before_text == json.dumps(invariant["from"], ensure_ascii=False, sort_keys=True) and after_text == json.dumps(invariant["to"], ensure_ascii=False, sort_keys=True)
    elif kind == "owner_must_differ":
        if (owner_value := _invariant_owner(full_after)) is None:
            return False, "响应里没有属主字段，无法判断职责分离", False
        if not (actor := str((data.get("identity") or {}).get("identity_id") or "")):
            return False, "任务未声明执行身份", False
        violated = _same_identity(actor, owner_value, (context or {}).get("viewer"))
    else:
        violated = changed

    if not violated:
        return False, "动作后不变量仍成立", True
    if kind == "owner_must_differ":
        return True, "%s 既是这条记录的属主，又是本次动作的执行者 —— 自审成立，职责分离失效" % (data.get("identity") or {}).get("identity_id"), True
    return True, f"{path} 由 {before_text} 变为 {after_text}，动作本应被拒绝", True

def _assert_upload(ev, args, status, result_head="", *, context=None):
    ctx = context if isinstance(context, dict) else {}
    if not isinstance(up := ctx.get("upload_probe"), dict):
        return False, "缺少上传探针上下文，不判定", False
    w_st, r_st = _status_of(up.get("write_status")), _status_of(up.get("readback_status", status))
    prg_3xx_ok = os.environ.get("FX_WRITE_ACCEPT_3XX", "1").strip() != "0" and w_st in (301, 302, 303, 307, 308) and up.get("write_accepted") is True
    if w_st is None or not (_ok2xx(w_st) or prg_3xx_ok):
        return False, "上传请求未成功（HTTP %r），不构成可回读上传" % up.get("write_status"), True, _explained_hint("上传请求被拒绝")
    if not _ok2xx(r_st):
        return False, "上传样本回读未成功（HTTP %r）" % up.get("readback_status"), True, _tier_hint(TIER_T1, ["缺少可访问的同源回读证据"])
    if not (marker := str(up.get("marker") or "").strip()) or marker not in str(ev or ""):
        return False, "回读响应未包含本次受控样本标记", True, _tier_hint(TIER_T1, ["回读内容与本次上传样本不一致"])
    filename, file_field, rb_url, req_url = str(up.get("filename") or "").strip(), str(up.get("file_field") or "").strip(), str(up.get("readback_url") or "").strip(), slot_asserts._req_url_from(args, ctx)
    resp_hdrs = ctx["response"]["headers"] if isinstance(ctx.get("response"), dict) and isinstance(ctx["response"].get("headers"), dict) else {}
    rb_ct = str(up.get("readback_content_type") or _response_content_type(ctx) or resp_hdrs.get("content-type") or "").strip()
    rb_cd = str(up.get("readback_content_disposition") or resp_hdrs.get("content-disposition") or "").strip()
    active_tag = str(up.get("active_tag") or "").strip()
    rb_origin = slot_asserts.url_origin(rb_url) if rb_url else None
    req_origin = slot_asserts.url_origin(req_url) if req_url else rb_origin
    if (filename and _ACTIVE_UPLOAD_EXT_RE.search(filename) and rb_origin and req_origin and rb_origin == req_origin
            and (slot_asserts.norm_url_path(rb_url) if rb_url else "").lower().endswith("/" + filename.lower())
            and _ACTIVE_UPLOAD_MIME_RE.match(rb_ct) and not re.search(r"\battachment\b", rb_cd, re.I) and (not active_tag or active_tag in str(ev or ""))):
        return True, "上传字段 %s 未限制可执行 Web 文档类型，文件 %s 可从同源 %s 以 %s 内联直出（无 attachment 隔离）" % (file_field or "?", filename, rb_url, rb_ct.split(";", 1)[0].strip()), True
    return (True, "上传字段 %s 接受受控文本样本%s 并可从同源 %s 回读标记" % (file_field or "?", (" " + filename) if filename else "", up.get("readback_url") or "?"),
            True, _tier_hint(TIER_T2, ["缺少上传文件可执行、可跨边界访问或覆盖既有文件的独立依据"], "上传成功且同源可回读"))

_AUTH_DENIAL_RE = re.compile(
    r"(?i)\b(?:unauthori[sz]ed|forbidden|access\s+denied|permission\s+denied|invalid\s+(?:token|credentials?|jwt|session)|"
    r"token\s+(?:invalid|expired)|authentication\s+(?:required|failed)|login\s+required|not\s+authenticated|session\s+(?:expired|invalid))\b"
)

def auth_content_usable(body, content_type=""):
    text = str(body or "").strip()
    if not text:
        return False, "响应正文为空"
    try:
        skip, why = slot_asserts._is_login_or_spa_or_error(text, str(content_type or ""))
        if skip:
            return False, why
        if slot_asserts._SPA_SHELL_RE.search(text):
            return False, "返回 SPA 前端兜底壳页，未取得受保护内容"
    except Exception:  # noqa: BLE001
        return False, "响应内容分类器异常，按不可用处理"
    if len(text) <= 300 and _AUTH_DENIAL_RE.search(text):
        return False, "返回软性认证拒绝正文，未取得受保护内容"
    return True, ""

def _has_alg_none_token(args, context=None):
    hdr, _payload, sig = _parse_bearer_jwt(args, context=context)
    return hdr is not None and sig == "" and str(hdr.get("alg") or "").strip().lower() == "none"

def _assert_jwt_alg_none(ev, args, status, result_head="", *, context=None):
    ctx = context if isinstance(context, dict) else {}
    baseline, contrast = (ctx.get(k) if isinstance(ctx.get(k), dict) else {} for k in ("baseline", "contrast"))
    base_st, c_st = _status_of(baseline.get("status")), _status_of(contrast.get("status", status))
    if base_st not in (401, 403):
        return False, "匿名基线状态码为 %r（需 401/403 才能证明 alg:none 令牌改变了访问控制）" % baseline.get("status"), True
    if not _ok2xx(c_st):
        return False, "alg:none 无签名令牌未被接受（响应 HTTP %r，需 2xx 实际内容）" % contrast.get("status", status), True
    c_body, b_body = str(contrast.get("body") if contrast.get("body") is not None else (ev or "")), str(baseline.get("body") or "")
    if len(c_body.strip()) < 8:
        return False, "alg:none 令牌响应正文为空或过短，不足以说明取得受保护内容", True
    if b_body.strip() and c_body.strip() == b_body.strip():
        return False, "alg:none 令牌响应与匿名基线正文完全一致，无法归因令牌被接受", True
    c_headers = contrast.get("headers") if isinstance(contrast.get("headers"), dict) else {}
    ctype = str(contrast.get("content_type") or "").strip() or str({str(k).lower(): v for k, v in c_headers.items()}.get("content-type") or "")
    usable, skip_why = auth_content_usable(c_body, ctype)
    if not usable:
        return False, "alg:none 令牌命中但响应为非受保护内容（%s），不构成认证绕过" % skip_why, True, _explained_hint(skip_why)

    if isinstance(jwt_kc := ctx.get("jwt_keychain"), dict):
        vec, bad_sig_st = str(jwt_kc.get("vector") or "").strip().lower(), _status_of(jwt_kc.get("bad_sig_status"))
        if bad_sig_st not in (401, 403):
            return False, f"篡改签名对照响应 HTTP {bad_sig_st!r}（需 401/403 确认服务端启用了签名校验）", True
        if jwt_kc.get("forged") is not True or not vec:
            return False, "缺少 JWT 高级密钥链伪造证据", True
        if vec == "jku_oob" and jwt_kc.get("oob_hit") is not True:
            return False, "jku_oob 向量未收到本地 OOB JWKS 拉取回连确认", True
        return True, f"匿名 HTTP {base_st}、篡改签名 HTTP {bad_sig_st}，JWT 密钥链向量 {vec} 返回 HTTP {c_st} 且取得受保护内容", True

    jwt_meta = ctx.get("jwt_alg_none") if isinstance(ctx.get("jwt_alg_none"), dict) else {}
    if not ((str(jwt_meta.get("alg") or "").strip().lower() == "none" and jwt_meta.get("forged") is True) or _has_alg_none_token(args, context=ctx)):
        return False, "缺少 alg:none 无签名令牌的构造证据，不能归因算法绕过", True
    return True, "匿名基线返回 HTTP %s，alg:none 无签名令牌返回 HTTP %s 且拿到非登录页实际内容" % (base_st, c_st), True

_VERBOSE_STACK_PATTERNS = (
    (re.compile(r"Traceback\s*\(most recent call last\):[\s\S]{0,1200}?(?:File\s+['\"][^'\"]+['\"],\s+line\s+\d+|\b[A-Za-z_]\w*(?:Error|Exception)\b[^\r\n]{0,160}\bat\s+\S+:\d+)", re.I), "Python Traceback 堆栈与源码行号"),
    (re.compile(r"\b(?:java|javax|jakarta|org\.springframework|org\.hibernate|kotlin)\.[A-Za-z0-9_.$]+(?:Exception|Error)\b[\s\S]{0,600}?\bat\s+[A-Za-z0-9_.$]+\([A-Za-z0-9_.-]+:\d+\)"), "JVM 异常堆栈追踪"),
    (re.compile(r"\b(?:TypeError|ReferenceError|SyntaxError|RangeError|URIError|Sequelize\w*Error|Prisma\w*Error)\s*:[^\r\n]{1,220}\r?\n\s+at\s+\S+\s+\([^)\r\n]+:\d+:\d+\)"), "Node.js/V8 运行时堆栈追踪"),
    (re.compile(r"(?:Fatal error|Uncaught\s+[A-Za-z0-9_\\]*Exception|goroutine\s+\d+\s+\[running\]|System\.[A-Za-z0-9_.]*Exception:)[\s\S]{0,400}?(?:/[A-Za-z0-9_./\-]+\.(?:php|go|cs|rb|py)|[A-Z]:\\[A-Za-z0-9_.\\\-]+)(?:\s+on\s+line\s+|:)\d+", re.I), "服务端运行时致命错误与物理路径行号"),
    (re.compile(r"(?:SQLITE_ERROR|sqlite3\.\w+Error|psycopg2\.\w+Error|pymysql\.err\.\w+Error|ORA-\d{5}|SQLSTATE\[[0-9A-Z]{5}\])[\s\S]{0,400}?(?:\b(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b|/[A-Za-z0-9_./\-]+\.(?:db|sqlite\d?|py|php))", re.I), "数据库驱动错误与内部 SQL/库路径细节"),
)
_VERBOSE_SQL_DML_PATTERNS = (
    (re.compile(r"\binsert\s+into\s+[\"'`\[]?[A-Za-z_][\w.]*[\"'`\]]?\s*\([^)\r\n]{1,300}\)", re.I), "5xx 响应回显内部 SQL INSERT 语句与表列结构"),
    (re.compile(r"\bupdate\s+[\"'`\[]?[A-Za-z_][\w.]*[\"'`\]]?\s+set\s+[\"'`\[]?[A-Za-z_][\w.]*[\"'`\]]?\s*=", re.I), "5xx 响应回显内部 SQL UPDATE 语句与字段结构"),
    (re.compile(r"\bdelete\s+from\s+[\"'`\[]?[A-Za-z_][\w.]*[\"'`\]]?\s+where\s+", re.I), "5xx 响应回显内部 SQL DELETE 语句与条件结构"),
    (re.compile(r"\bselect\s+(?:\*|[\"'`\[]?[A-Za-z_][\w.,\s\"'`\[\]]{1,200})\s+from\s+[\"'`\[]?[A-Za-z_][\w.]*[\"'`\]]?\s+(?:where|join|limit|order\s+by|group\s+by)\b", re.I), "5xx 响应回显内部 SQL SELECT 语句与表结构"),
)
_VERBOSE_JSON_PHYS_PATH_RE = re.compile(
    r"""["'](?:location|file|filepath|filename|script|source|path)["']\s*:\s*["']((?:/(?:var|usr|opt|app|srv|home|root|etc|www|mnt|workspace)/|[A-Za-z]:\\)[^"'\r\n]{2,220}\.(?:js|mjs|cjs|ts|tsx|py|php|go|rb|java|kt|cs|rs|sql))["']""", re.I,
)

def _assert_verbose_error(ev, args, status, result_head="", *, context=None):
    raw_text = str(ev or "")
    if not raw_text.strip():
        return False, "无响应正文，无法评估详细报错泄露", True
    text, st, ctx = html.unescape(raw_text), _status_of(status), (context if isinstance(context, dict) else {})
    base = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else (ctx["differential"]["baseline"] if isinstance(ctx.get("differential"), dict) and isinstance(ctx["differential"].get("baseline"), dict) else {})
    base_2xx = _ok2xx(_status_of(base.get("status")))
    base_body = html.unescape(str(base.get("body") or "")) if base_2xx else ""

    for rx, label in _VERBOSE_STACK_PATTERNS:
        if m := rx.search(text):
            if base_body and rx.search(base_body):
                return False, "正常 2xx 基线页面本身已包含相同堆栈文本示例，不构成畸形输入触发的错误泄露", True, _explained_hint("静态页面既有文本")
            return True, "响应泄露%s（%s）" % (label, re.sub(r"\s+", " ", m.group(0)).strip()[:96]), True
    if st is not None and st >= 500:
        dml_text, base_dml = text.replace('\\"', '"'), base_body.replace('\\"', '"')
        for rx, label in _VERBOSE_SQL_DML_PATTERNS:
            if (m := rx.search(dml_text)) and not (base_dml and rx.search(base_dml)):
                return True, "响应泄露%s（%s）" % (label, re.sub(r"\s+", " ", m.group(0)).strip()[:96]), True
    if st is not None and st >= 400 and (m_path := _VERBOSE_JSON_PHYS_PATH_RE.search(text)) and not (base_body and _VERBOSE_JSON_PHYS_PATH_RE.search(base_body)):
        return True, "HTTP %d JSON 错误响应泄露服务端物理源码路径（%s）" % (st, re.sub(r"\s+", " ", m_path.group(1)).strip()[:96]), True
    if st is not None and st >= 500:
        return False, "HTTP %d 仅返回通用错误摘要，未泄露语言堆栈追踪、源码路径或数据库内部结构" % st, True, _explained_hint("通用 5xx 业务错误无敏感内部栈帧泄露")
    return False, "响应未检出运行时堆栈追踪或内部调试错误细节", True

_RESET_EXPLICIT_KEYS = ("reset_token", "reset_code", "recovery_token", "recovery_code", "password_reset_token", "reset_link", "reset_url")
_RESET_PATH_HINT_RE = re.compile(r"(?:^|/)(?:reset|forgot|recover|password[-_]?reset)(?:[/?#]|$|-|_)", re.I)
_RESET_URL_TOKEN_RE = re.compile(r"(?:reset|recover)[^\s\"'<>]{0,60}[?&](?:token|code|reset_token)=([A-Za-z0-9_.\-~]{4,128})", re.I)

def _extract_reset_token_from_body(text: str, req_url: str) -> tuple[str, str]:
    s = str(text or "").strip()
    if not s:
        return "", ""
    obj = _try_parse_json(s) if (s.startswith("{") and s.endswith("}")) else None
    if isinstance(obj, dict):
        for k in _RESET_EXPLICIT_KEYS:
            if isinstance(val := obj.get(k), (str, int)) and not isinstance(val, bool) and (v_str := str(val).strip()):
                if k in ("reset_link", "reset_url") and (m_u := _RESET_URL_TOKEN_RE.search(v_str)):
                    return k, m_u.group(1)
                return k, v_str
        if _RESET_PATH_HINT_RE.search(str(req_url or "")):
            for k in ("token", "code"):
                if isinstance(val := obj.get(k), (str, int)) and not isinstance(val, bool) and len(v_str := str(val).strip()) >= 4:
                    return k, v_str
    return ("reset_url", m_link.group(1)) if (m_link := _RESET_URL_TOKEN_RE.search(s)) else ("", "")

def _extract_requested_reset_account(args, ctx: dict) -> str:
    req = ctx.get("request") if isinstance(ctx, dict) and isinstance(ctx.get("request"), dict) else {}
    for raw in (req.get("body"), args):
        if isinstance(raw, dict):
            for sub in (raw, raw.get("json"), raw.get("data"), raw.get("body")):
                if isinstance(sub, dict):
                    for k in ("username", "user", "email", "account", "login"):
                        if isinstance(v := sub.get(k), str) and v.strip():
                            return v.strip()
                elif isinstance(sub, str) and sub.strip() and (res := _extract_requested_reset_account(sub, {})):
                    return res
        elif isinstance(raw, str) and (s := raw.strip()):
            if s.startswith("{") and s.endswith("}") and isinstance(d := _try_parse_json(s), dict) and (res := _extract_requested_reset_account(d, {})):
                return res
            if "=" in s and not s.startswith("--"):
                for fk, fv in urllib.parse.parse_qsl(s, keep_blank_values=True):
                    if fk.strip().lower() in ("username", "user", "email", "account", "login") and fv.strip():
                        return fv.strip()
    return ""

def _assert_weak_reset_token(ev, args, status, result_head="", *, context=None):
    st = _status_of(status)
    if st is None:
        return False, "缺少 HTTP 状态码，无法判定密码重置响应", True
    if st in (400, 401, 403, 404, 405, 422, 429):
        return False, "HTTP %d：密码重置请求未获受理或目标账户不存在" % st, True, _explained_hint("重置请求被拒绝")
    if not (200 <= st < 300):
        return False, "HTTP %d：非成功重置响应" % st, True

    ctx = context if isinstance(context, dict) else {}
    if isinstance(hp_info := ctx.get("host_poison_probe"), dict):
        canary_host = str(hp_info.get("canary_host") or "parallax-canary.invalid").strip().lower()
        has_canary_link = bool(canary_host and re.search(rf"https?://{re.escape(canary_host)}(?:[:/\"'\s>]|$)", str(ev or ""), re.I) and canary_host not in str(hp_info.get("baseline_body") or "").lower())
        if hp_info.get("oob_hit") or has_canary_link:
            return True, "密码重置接口信任外部转发 Host 头并将重置链接域名替换为 %s" % canary_host, True

    tok_field, tok_val = _extract_reset_token_from_body(str(ev or ""), slot_asserts._req_url_from(args, ctx))
    if not tok_val:
        return False, "重置接口仅返回通用受理提示，未在 HTTP 响应中直接暴露或回显重置令牌", True, _explained_hint("标准带外重置通知无令牌回显")

    actor, req = (ctx.get(k) if isinstance(ctx.get(k), dict) else {} for k in ("actor", "request"))
    auth_pres = req.get("auth_presented") if isinstance(req.get("auth_presented"), dict) else {}
    is_unauth_call = bool(actor.get("is_anonymous", True) or (auth_pres and not auth_pres.get("has_cookie") and not auth_pres.get("has_authorization")))
    target_acct, actor_id = _extract_requested_reset_account(args, ctx), str(actor.get("identity_id") or "anonymous").strip()
    is_cross_acct = bool(target_acct and actor_id and actor_id.lower() != "anonymous" and target_acct.split("@", 1)[0].lower() != actor_id.split("@", 1)[0].lower())
    obs_list = ctx.get("reset_observations") if isinstance(ctx.get("reset_observations"), (list, tuple)) else ()
    if any(isinstance(o, dict) and str(o.get("token") or "").strip() == tok_val and (not target_acct or str(o.get("account") or "").strip().lower() == target_acct.lower()) for o in obs_list):
        return True, "同账户重复密码重置请求返回恒等零随机熵重置令牌（字段 %s），令牌完全可预测" % tok_field, True
    if is_unauth_call or is_cross_acct:
        return True, "未认证/跨主体重置请求直接在 HTTP 200 响应明文回显重置凭据%s（字段 %s，长度 %d），绕过带外身份验证通道" % (f"（目标账户 {target_acct}）" if target_acct else "", tok_field, len(tok_val)), True
    if re.fullmatch(r"\d{1,6}", tok_val):
        return True, "密码重置接口签发低熵短数字重置码（字段 %s，%d 位纯数字），存在暴力枚举风险" % (tok_field, len(tok_val)), True
    return False, "已认证自服务响应含单次重置凭据（字段 %s），缺少未认证泄露或多次恒等弱熵对照" % tok_field, True

# 共享 Web Storage 读取子模式片段（消除 4 条巨型正则重复）
_JS_KEY_ARG_FRAG = r"""(?:['"]([^'"\r\n]{1,80})['"]|([A-Za-z_$][A-Za-z0-9_$]{0,48}))"""
_JS_STORAGE_GET_FRAG = rf"""(?:window\.)?(localStorage|sessionStorage)\s*(?:\.\s*getItem\(\s*{_JS_KEY_ARG_FRAG}\s*\)|\[\s*{_JS_KEY_ARG_FRAG}\s*\])"""
_JS_CONST_STR_RE = re.compile(r"""\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,48})\s*=\s*['"]([^'"\r\n]{1,80})['"]""")
_JS_STORAGE_ACCESS_RE = re.compile(rf"""\b(localStorage|sessionStorage)\s*(?:\.\s*(getItem|setItem)\(\s*{_JS_KEY_ARG_FRAG}\s*|\[\s*{_JS_KEY_ARG_FRAG}\s*\])""")
_JS_STORAGE_VAR_BIND_RE = re.compile(rf"""\b(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]{{0,40}})\s*=\s*{_JS_STORAGE_GET_FRAG}""")
_JS_STORAGE_FN_BIND_RE = re.compile(rf"""(?:\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]{{0,40}})\s*\([^)]*\)\s*\{{[^{{}}]{{0,200}}?\breturn\s+|\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{{0,40}})\s*=\s*\([^)]*\)\s*=>\s*(?:\{{[^{{}}]{{0,200}}?\breturn\s+)?){_JS_STORAGE_GET_FRAG}""")
_JS_DIRECT_AUTH_STORAGE_RE = re.compile(
    rf"""(?:(?:['"]?Authorization['"]?\s*:|(?:\[\s*['"]Authorization['"]\s*\]|\.Authorization)\s*=|(?:setRequestHeader|\.set|\.append)\(\s*['"]Authorization['"]\s*,)\s*"""
    rf"""(?:['"]Bearer\s+['"]\s*\+\s*{_JS_STORAGE_GET_FRAG}|`Bearer\s+\$\{{\s*{_JS_STORAGE_GET_FRAG}\s*\}}`))""", re.I,
)
_JS_UI_PREF_STORAGE_KEYS = frozenset(slot_asserts._NON_SESSION_COOKIES) | frozenset({"draft", "tab", "page_size", "sort", "filter", "collapsed", "recent_searches"})

def _resolve_js_storage_key(lit_a, sym_a, lit_b, sym_b, const_map: dict[str, str]) -> str:
    if lit := (lit_a or lit_b or "").strip():
        return lit
    sym = (sym_a or sym_b or "").strip()
    return const_map.get(sym, "") if sym else ""

def _assert_token_storage(ev, args, status, result_head="", *, context=None):
    st, text = _status_of(status), str(ev or "")
    if st is not None and not (200 <= st < 300):
        return False, "HTTP %d：静态脚本资源不可达" % st, True
    if not text.strip():
        return False, "无脚本正文可审计", True
    req_url = slot_asserts._req_url_from(args, context) or _extract_request_path(args, context=context)
    if _jsa is not None and _jsa.is_vendor_js_asset(req_url, text[:2048]):
        return False, "目标脚本为第三方框架或 API 文档 UI 库，排除站点业务会话存储误报", True, _explained_hint("第三方 UI 库自带存储逻辑")

    const_map = {cm.group(1): cm.group(2).strip() for cm in _JS_CONST_STR_RE.finditer(text) if cm.group(2).strip()}
    storage_hits = []
    for m in _JS_STORAGE_ACCESS_RE.finditer(text):
        key_name = _resolve_js_storage_key(m.group(3), m.group(4), m.group(5), m.group(6), const_map)
        if key_name and key_name.lower() not in _JS_UI_PREF_STORAGE_KEYS and (m.group(1), key_name) not in storage_hits:
            storage_hits.append((m.group(1), key_name))
    if not storage_hits:
        return False, "脚本未检出非偏好类 localStorage/sessionStorage 敏感存储键读写", True, _explained_hint("无敏感 Web Storage 存储键")

    if m_direct := _JS_DIRECT_AUTH_STORAGE_RE.search(text):
        api_d = m_direct.group(1) or m_direct.group(6) or storage_hits[0][0]
        key_d = (_resolve_js_storage_key(m_direct.group(2), m_direct.group(3), m_direct.group(4), m_direct.group(5), const_map)
                 or _resolve_js_storage_key(m_direct.group(7), m_direct.group(8), m_direct.group(9), m_direct.group(10), const_map) or storage_hits[0][1])
        if key_d.lower() not in _JS_UI_PREF_STORAGE_KEYS:
            return True, "静态前端脚本证实 %s 存储键 %r 直接拼入 Authorization Bearer 认证头，会话令牌暴露于 DOM Web Storage" % (api_d, key_d), True

    carriers = [
        *((vm.group(1), False, vm.group(2), kv) for vm in _JS_STORAGE_VAR_BIND_RE.finditer(text) if vm.group(1) and (kv := _resolve_js_storage_key(vm.group(3), vm.group(4), vm.group(5), vm.group(6), const_map)) and kv.lower() not in _JS_UI_PREF_STORAGE_KEYS),
        *(((fm.group(1) or fm.group(2)), True, fm.group(3), kf) for fm in _JS_STORAGE_FN_BIND_RE.finditer(text) if (fm.group(1) or fm.group(2)) and (kf := _resolve_js_storage_key(fm.group(4), fm.group(5), fm.group(6), fm.group(7), const_map)) and kf.lower() not in _JS_UI_PREF_STORAGE_KEYS),
    ]
    for sym_name, is_fn, api_v, key_v in carriers:
        esc_s = re.escape(sym_name) + (r"\s*\(\s*\)" if is_fn else r"\b")
        sink_re = re.compile(
            rf"""(?:(?:['"]?Authorization['"]?\s*:|(?:\[\s*['"]Authorization['"]\s*\]|\.Authorization)\s*=)\s*(?:['"]Bearer\s+['"]\s*\+\s*{esc_s}|`Bearer\s+\$\{{\s*{esc_s}\s*\}}`|{esc_s})|(?:setRequestHeader|\.set|\.append)\(\s*['"]Authorization['"]\s*,[^)\r\n]{{0,80}}\b{esc_s})""", re.I,
        )
        if sink_re.search(text):
            return True, "静态前端脚本证实 %s.getItem(%r) 读取值（%s）直接注入 Authorization Bearer 认证请求头，会话令牌明文暴露于 DOM Web Storage" % (api_v, key_v, f"{sym_name}()" if is_fn else f"变量 {sym_name}"), True
    return False, "脚本虽访问 Web Storage（%s），但未证实存储值用于 Authorization 等会话认证头" % ", ".join(f"{a}:{k}" for a, k in storage_hits[:3]), True

_GQL_META_TYPES = frozenset({"__Schema", "__Type", "__TypeKind", "__Field", "__InputValue", "__EnumValue", "__Directive", "__DirectiveLocation", "String", "Int", "Float", "Boolean", "ID"})
_DESER_EXCEPTION_RE = re.compile(r"(?:unserialize\(\):\s*Error at offset|java\.io\.(?:StreamCorruptedException|InvalidClassException)|pickle\.UnpicklingError|_pickle\.UnpicklingError|yaml\.(?:scanner\.ScannerError|constructor\.ConstructorError)|InvalidTypeIdException|JsonMappingException.*(?:\$type|@class))", re.I)

def _assert_graphql(ev, args, status, result_head="", *, context=None):
    st, ctx = _status_of(status), (context if isinstance(context, dict) else {})
    ginfo = ctx.get("graphql_probe") if isinstance(ctx.get("graphql_probe"), dict) else {}
    if str(ginfo.get("probe_kind") or "introspection").strip().lower() == "field_suggestions":
        if st is None or not (200 <= st < 500):
            return False, f"HTTP {st}：GraphQL 建议探针响应异常", True
        doc = _try_parse_json(str(ev or ""))
        if doc is None:
            return False, "响应非合法 JSON，排除 GraphQL 字段建议泄露结论", True
        if not isinstance(doc, dict) or not isinstance(doc.get("errors"), list):
            return False, "响应不含 GraphQL errors 数组，不构成字段建议泄露", True
        joined_msgs = " ".join(str(e.get("message") or "") for e in doc["errors"] if isinstance(e, dict))
        sugs_ctx = ginfo["suggested_fields"] if isinstance(ginfo.get("suggested_fields"), list) else []
        verified_sugs = [str(s).strip() for s in dict.fromkeys(sugs_ctx) if isinstance(s, str) and s.strip() and not s.startswith("__") and f'"{s.strip()}"' in joined_msgs]
        if len(verified_sugs) < 2 or "did you mean" not in joined_msgs.lower():
            return False, "GraphQL errors 未证实泄露 >=2 个 Did you mean 业务字段建议", True
        return True, f"GraphQL 字段建议未关闭，Did you mean 泄露 {len(verified_sugs)} 个业务字段（如 {', '.join(verified_sugs[:4])}）{'（同时允许 Alias 批量查询）' if ginfo.get('alias_batch_supported') else ''}", True

    if not _ok2xx(st):
        return False, f"HTTP {st}：GraphQL 内省请求未成功返回", True
    doc = _try_parse_json(str(ev or ""))
    if doc is None:
        return False, "响应非合法 JSON，不支持 GraphQL 内省暴露结论", True
    if not isinstance(doc, dict):
        return False, "响应顶层非 JSON 对象", True
    schema = doc["data"].get("__schema") if isinstance(doc.get("data"), dict) else None
    if not isinstance(schema, dict) or not isinstance(schema.get("types"), list):
        return False, "响应未包含 data.__schema.types 内省结构（可能已禁用内省）", True
    custom_types = [tname for t in schema["types"] if isinstance(t, dict) and (tname := str(t.get("name") or "").strip()) and tname not in _GQL_META_TYPES and not tname.startswith("__") and str(t.get("kind") or "").upper() in ("OBJECT", "INPUT_OBJECT", "INTERFACE")]
    if not custom_types:
        return False, "GraphQL __schema 仅含内置标量/元类型，未暴露业务 Schema", True
    return True, f"未授权 GraphQL 内省暴露 {len(custom_types)} 个业务类型（如 {', '.join(custom_types[:4])}）{'（同时允许数组批量查询）' if ginfo.get('batch_supported') else ''}", True

def _type_confusion_soft_reject(body_s, *, nosql=False):
    if not body_s or re.search(r"<form\b[^>]*login|invalid\s+(?:credentials|password|token)", body_s, re.I):
        return "NoSQL 恒真运算符响应为登录壳页或认证失败提示" if nosql else "响应为登录壳页或认证失败提示，未绕过校验"
    if isinstance(jdoc := _try_parse_json(body_s), dict):
        if jdoc.get("ok") is False or jdoc.get("success") is False or jdoc.get("authenticated") is False:
            return "NoSQL 恒真运算符响应 JSON 显式标记失败" if nosql else "JSON 响应显式标记失败（ok/success/authenticated=false）"
        if (err_v := jdoc.get("error")) and err_v is not False:
            return "NoSQL 恒真运算符响应含 error 字段" if nosql else "JSON 响应含 error 字段，属于软性错误拒绝"
    return ""

def _assert_type_confusion(ev, args, status, result_head="", *, context=None):
    st, ctx = _status_of(status), (context if isinstance(context, dict) else {})
    pinfo = ctx.get("type_confusion_probe") if isinstance(ctx.get("type_confusion_probe"), dict) else {}
    body_s = str(ev or "").strip()
    if str(pinfo.get("probe_kind") or "").strip().lower() == "nosql_operator_diff":
        true_st, false_st = _status_of(pinfo.get("true_status") if pinfo.get("true_status") is not None else st), _status_of(pinfo.get("false_status"))
        if not _ok2xx(true_st):
            return False, f"NoSQL 恒真运算符未返回 2xx（HTTP {true_st}）", True
        if soft_err := _type_confusion_soft_reject(body_s, nosql=True):
            return False, soft_err, True
        if (diff_mode := str(pinfo.get("diff_mode") or "").strip().lower()) not in ("auth_flip", "cardinality_flip"):
            return False, "NoSQL 三向对照未观测到确定性认证或集合基数翻转", True
        if pinfo.get("orthogonal_verified") is not True:
            return False, "缺少 NoSQL 正交第二验证（非法运算符报错对照或 $regex 前缀翻转），排除忽略未知对象假阳性", True
        if false_st is None:
            return False, "缺少 NoSQL 恒假运算符对照状态", True
        return True, f"NoSQL 运算符注入（字段 {pinfo.get('param') or 'field'}，{pinfo.get('true_operator') or '$ne'} 恒真 HTTP {true_st} vs 恒假 HTTP {false_st}，{diff_mode}，正交第二证 {pinfo.get('orthogonal_kind') or 'orthogonal'} 通过）", True

    if (neg_st := _status_of(pinfo.get("negative_baseline_status"))) not in (400, 401, 403, 422):
        return False, "缺少 400/401/403/422 负向字符串基线对照，无法确认类型混淆绕过", True
    if not _ok2xx(st):
        return False, f"HTTP {st}：非字符串类型请求未获通过", True
    if soft_err := _type_confusion_soft_reject(body_s, nosql=False):
        return False, soft_err, True
    return True, f"字段 {pinfo.get('param') or 'field'} 在字符串负向基线返回 HTTP {neg_st}，传入 {pinfo.get('variant_kind') or 'non_string_type'} 类型后绕过校验返回 HTTP {st}", True

def _assert_oauth_redirect(ev, args, status, result_head="", *, context=None):
    st = _status_of(status)
    if st not in (301, 302, 303, 307, 308):
        return False, f"HTTP {st}：未发生 3xx 跳转（错误页文本回显 redirect_uri 或登录页 HTML 不构成漏洞）", True
    ctx = context if isinstance(context, dict) else {}
    oinfo = ctx.get("oauth_redirect_probe") if isinstance(ctx.get("oauth_redirect_probe"), dict) else {}
    hdrs = ctx["response"]["headers"] if isinstance(ctx.get("response"), dict) and isinstance(ctx["response"].get("headers"), dict) else {}
    if not (loc := str(oinfo.get("location") or hdrs.get("location") or hdrs.get("Location") or "").strip()):
        return False, "3xx 响应缺少 Location 头", True
    try:
        sp = urllib.parse.urlsplit(loc)
    except ValueError:
        return False, "Location URL 语法非法", True
    probe_kind = str(oinfo.get("probe_kind") or "redirect_uri_bypass").strip().lower()
    if probe_kind in ("missing_state_code_issued", "pkce_downgrade"):
        q_map, f_map = urllib.parse.parse_qs(sp.query), urllib.parse.parse_qs(sp.fragment)
        if (q_map.get("code") or f_map.get("code")) and not (q_map.get("error") or f_map.get("error")):
            lbl = "缺失 state 参数" if probe_kind == "missing_state_code_issued" else "缺失/降级 PKCE code_challenge"
            return True, f"OAuth2/OIDC 授权端点在{lbl}时仍通过 HTTP {st} 直接签发授权码 code（CSRF/拦截风险）", True
        return False, f"HTTP {st} 跳转未在无 error 条件下签发授权码 code", True
    canary, loc_host = str(oinfo.get("canary_host") or "parallax-canary.invalid").strip().lower(), (sp.hostname or "").strip().lower()
    if not loc_host or not (loc_host == canary or loc_host.endswith("." + canary)):
        return False, f"Location 目标主机 {loc_host or '(相对路径)'} 未指向测试域 {canary}", True
    return True, f"授权端点未严格校验 redirect_uri，HTTP {st} Location 跳转至外部域 {loc_host}", True

def _assert_proto_pollution(ev, args, status, result_head="", *, context=None):
    st = _status_of(status)
    if not _ok2xx(st):
        return False, f"HTTP {st}：请求未返回 2xx", True
    pinfo = context.get("proto_pollution_probe") if isinstance(context, dict) and isinstance(context.get("proto_pollution_probe"), dict) else {}
    marker = str(pinfo.get("marker_key") or "").strip()
    if not marker or pinfo.get("control_reflected") is not False:
        return False, "缺少普通键不回显对照或端点为通用回显接口，排除原型继承结论", True
    return (True, f"普通未声明字段不回显，而原型键合并后响应对象继承并输出属性 {marker}", True) if marker in str(ev or "") else (False, "响应对象未观测到继承测试属性键", True)

def _assert_deserialization(ev, args, status, result_head="", *, context=None):
    dinfo = context.get("deserialization_probe") if isinstance(context, dict) and isinstance(context.get("deserialization_probe"), dict) else {}
    if dinfo.get("oob_hit") is True and dinfo.get("oob_token"):
        return True, f"反序列化无害诊断触发本地 OOB 回调确认（token={dinfo['oob_token']}）", True
    if (m_exc := _DESER_EXCEPTION_RE.search(str(ev or ""))) and not _DESER_EXCEPTION_RE.search(str(dinfo.get("baseline_body") or "")):
        return False, f"检测到未认证反序列化入口异常特征（{m_exc.group(0)[:60]}），需进一步人工核验可利用性", True, {"tier": TIER_T2, "missing": ["仅观测到反序列化器解析异常，未执行破坏性链或收到 OOB 回连"]}
    return False, "未观测到反序列化 OOB 回连或专属解析器异常特征", True

_MASS_ASSIGN_PRIV_KEYS = frozenset({"role", "roles", "is_admin", "isadmin", "admin", "is_superuser", "superuser", "is_staff", "privilege", "privileges", "permissions", "access_level", "tier", "plan", "account_type", "user_type", "group", "groups", "verified", "email_verified", "balance", "credits"})
_MASS_ASSIGN_BOOL_KEYS = frozenset({"is_admin", "isadmin", "admin", "is_superuser", "superuser", "is_staff", "verified", "email_verified"})
_MASS_ASSIGN_NUMERIC_KEYS = frozenset({"balance", "credits", "access_level"})
_MASS_ASSIGN_HIGH_PRIV_ROLES = frozenset({"admin", "administrator", "superadmin", "super_admin", "superuser", "super_user", "root", "owner", "sysadmin", "system"})
_MASS_ASSIGN_WRAPPER_KEYS = frozenset({"data", "user", "profile", "account", "result", "member", "me", "payload"})
_MASS_ASSIGN_ECHO_SKIP_KEYS = frozenset({"echo", "request", "input", "params", "query", "submitted", "args"})
_MASS_ASSIGN_META_ARG_KEYS = frozenset({"method", "url", "headers", "cookies", "action_method", "action_status", "invariant", "before_body", "after_body", "repeat_after_body", "repeat_action_status", "action_count", "identity", "identity_used", "auth_presented"})

def _norm_mass_assign_key(key) -> str:
    if not isinstance(key, str) or not (s := key.strip()):
        return ""
    low = s.lower().replace("-", "_")
    if low in _MASS_ASSIGN_PRIV_KEYS:
        return low
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower().replace("-", "_")
    return snake if snake in _MASS_ASSIGN_PRIV_KEYS else ""

def _collect_priv_fields_in_obj(obj, *, prefix=(), depth=0, max_depth=5, skip_echo=False):
    if not isinstance(obj, dict) or depth > max_depth:
        return []
    out = []
    for raw_k, val in obj.items():
        if not isinstance(raw_k, str):
            continue
        k_low = raw_k.strip().lower()
        if skip_echo and k_low in _MASS_ASSIGN_ECHO_SKIP_KEYS:
            continue
        cur_path = (*prefix, k_low)
        if (nk := _norm_mass_assign_key(raw_k)) and not isinstance(val, dict):
            out.append((nk, raw_k, val, cur_path))
        if isinstance(val, dict):
            out.extend(_collect_priv_fields_in_obj(val, prefix=cur_path, depth=depth + 1, max_depth=max_depth, skip_echo=skip_echo))
    return out

def _extract_mass_assign_injected(args_dict: dict, ctx: dict) -> list[tuple[str, str, object, bool]]:
    found, seen_nk = [], set()
    def _absorb(raw):
        if isinstance(raw, dict):
            for nk, rk, val, _p in _collect_priv_fields_in_obj({k: v for k, v in raw.items() if str(k) not in _MASS_ASSIGN_META_ARG_KEYS}, skip_echo=False):
                if nk not in seen_nk:
                    seen_nk.add(nk)
                    found.append((nk, rk, val, False))
        elif isinstance(raw, str) and (s := raw.strip()):
            if s.startswith("{") and s.endswith("}") and isinstance(parsed := _try_parse_json(s), dict):
                _absorb(parsed)
            elif "=" in s and not s.startswith(("--", "<")):
                for fk, fv in urllib.parse.parse_qsl(s, keep_blank_values=True):
                    if (nk := _norm_mass_assign_key(fk)) and nk not in seen_nk:
                        seen_nk.add(nk)
                        found.append((nk, fk, fv, True))
    if isinstance(req := ctx.get("request"), dict):
        _absorb(req.get("body"))
    if isinstance(args_dict, dict):
        for ck in ("json", "data", "body", "request_body"):
            if ck in args_dict:
                _absorb(args_dict.get(ck))
        _absorb(args_dict)
    return found

def _priv_value_equals(actual_v, target_v, *, from_form: bool = False) -> bool:
    if isinstance(actual_v, bool) or isinstance(target_v, bool):
        if isinstance(actual_v, bool) and isinstance(target_v, bool):
            return actual_v is target_v
        if from_form and isinstance(actual_v, bool) and isinstance(target_v, str) and (t_low := target_v.strip().lower()) in ("true", "1", "false", "0"):
            return actual_v is (t_low in ("true", "1"))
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
        return target_v.strip().lower() in {str(x).strip().lower() for x in actual_v if isinstance(x, str)}
    return False

def _is_already_equiv_privileged(norm_k: str, before_v, inj_v, *, from_form: bool = False) -> bool:
    if before_v is None:
        return False
    if _priv_value_equals(before_v, inj_v, from_form=from_form):
        return True
    if norm_k in _MASS_ASSIGN_BOOL_KEYS and (before_v is True or (isinstance(before_v, int) and not isinstance(before_v, bool) and before_v == 1) or (isinstance(before_v, str) and before_v.strip().lower() in ("true", "1", "yes"))):
        return True
    if norm_k in ("role", "account_type", "user_type", "privilege", "tier", "plan", "group") and isinstance(before_v, str) and before_v.strip().lower() in _MASS_ASSIGN_HIGH_PRIV_ROLES:
        return True
    if norm_k in ("roles", "privileges", "permissions", "groups") and isinstance(before_v, list) and ({str(x).strip().lower() for x in before_v if isinstance(x, (str, int))} & _MASS_ASSIGN_HIGH_PRIV_ROLES):
        return True
    return False

def _is_valid_priv_target(norm_k: str, inj_v, before_v, *, from_form: bool = False) -> bool:
    if inj_v in (None, "", [], {}):
        return False
    if isinstance(inj_v, bool):
        return inj_v is True
    if norm_k in _MASS_ASSIGN_BOOL_KEYS:
        return (inj_v == 1) if isinstance(inj_v, int) else (isinstance(inj_v, str) and inj_v.strip().lower() in ("true", "1", "yes"))
    if norm_k in _MASS_ASSIGN_NUMERIC_KEYS:
        try:
            num_inj = float(inj_v) if (from_form and isinstance(inj_v, str)) else (inj_v if isinstance(inj_v, (int, float)) else None)
        except ValueError:
            num_inj = None
        return False if num_inj is None else (num_inj > (before_v if isinstance(before_v, (int, float)) and not isinstance(before_v, bool) else 0))
    if isinstance(inj_v, str):
        return inj_v.strip().lower() not in ("", "none", "null", "false", "0", "guest", "anonymous", "user", "free", "basic", "default", "standard", "normal", "regular")
    return True

def _strip_wrapper_path(path_tuple: tuple[str, ...]) -> tuple[str, ...]:
    idx = 0
    while idx < len(path_tuple) - 1 and path_tuple[idx] in _MASS_ASSIGN_WRAPPER_KEYS:
        idx += 1
    return path_tuple[idx:]

def _parse_args_dict(args) -> dict:
    if isinstance(args, dict):
        return args
    if isinstance(args, str) and args.strip().startswith("{"):
        p = _try_parse_json(args)
        return p if isinstance(p, dict) else {}
    return {}

def _assert_mass_assignment(ev, args, status, result_head="", *, context=None):
    ctx, args_dict = (context if isinstance(context, dict) else {}), _parse_args_dict(args)
    st, act_st = _status_of(status), _status_of(args_dict.get("action_status"))
    eff_st = act_st if act_st is not None else st
    if (st is not None and st >= 400) or (act_st is not None and act_st >= 400):
        return False, "批量赋值写请求被服务端拒绝", True
    if not _ok2xx(eff_st):
        return False, f"写请求未返回 2xx 成功状态（HTTP {eff_st}），不构成批量赋值", True

    no_snap_msg = "缺少写前与写后独立 GET 读回快照，仅写响应回显不足以证明持久化批量赋值"
    if not isinstance(snaps := ctx.get("snapshots"), dict):
        return False, no_snap_msg, True
    rb_method = str(snaps.get("readback_method") or ctx.get("readback_method") or "").strip().upper()
    if snaps.get("independent_get") is False or snaps.get("is_independent_get") is False or snaps.get("echo_only") is True or str(snaps.get("source") or "").strip().lower() in ("write_echo", "response_echo", "action_response") or (rb_method and rb_method != "GET"):
        return False, no_snap_msg, True
    def _as_jdict(val, raw_fb):
        if isinstance(val, dict):
            return val
        return p if (isinstance(raw_fb, str) and raw_fb.strip().startswith("{") and isinstance(p := _try_parse_json(raw_fb), dict)) else None
    before_obj, after_obj = _as_jdict(snaps.get("before"), snaps.get("before_raw")), _as_jdict(snaps.get("after"), snaps.get("after_raw"))
    if not isinstance(before_obj, dict) or not isinstance(after_obj, dict) or not after_obj:
        return False, no_snap_msg, True
    if not (injected := _extract_mass_assign_injected(args_dict, ctx)):
        return False, "请求未携带特权属性字段", True

    before_entries, after_entries = _collect_priv_fields_in_obj(before_obj, skip_echo=True), _collect_priv_fields_in_obj(after_obj, skip_echo=True)
    persisted_diffs, saw_already_priv = [], False
    for nk, _raw_k, inj_v, from_form in injected:
        a_matches = [(rk, av, p) for (enk, rk, av, p) in after_entries if enk == nk]
        b_matches = [(rk, bv, p) for (enk, rk, bv, p) in before_entries if enk == nk]
        for a_rk, after_v, a_path in a_matches:
            if not _priv_value_equals(after_v, inj_v, from_form=from_form):
                continue
            a_core = _strip_wrapper_path(a_path)
            b_hit = next(((True, bv) for _brk, bv, bp in b_matches if bp == a_path or _strip_wrapper_path(bp) == a_core), (True, b_matches[0][1]) if len(b_matches) == 1 else (False, None))
            if b_hit[0] and _is_already_equiv_privileged(nk, b_hit[1], inj_v, from_form=from_form):
                saw_already_priv = True
                continue
            if not _is_valid_priv_target(nk, inj_v, b_hit[1] if b_hit[0] else None, from_form=from_form):
                continue
            persisted_diffs.append(f"{a_rk}: {json.dumps(b_hit[1], ensure_ascii=False) if b_hit[0] else '<未设置>'} -> {json.dumps(after_v, ensure_ascii=False)}")
            break
    if not persisted_diffs:
        return False, ("写前快照中该账号已具备相同或等价高权属性，无法归因批量赋值提权" if saw_already_priv else "写后独立 GET 读回未观测到特权属性持久化变更（当次写响应回显不计入）"), True
    obs = "写请求注入特权属性并经独立 GET 读回确认持久化变更（%s）" % ", ".join(persisted_diffs[:4])
    return True, obs, True, {"observed": obs}

_STALE_SESSION_SUBJECT_KEYS = ("id", "uid", "user_id", "userid", "username", "user", "email", "sub", "account", "owner")
_STALE_LOGIN_LOC_RE = re.compile(r"(?:^|/|[?&])(?:login|signin|sign-in|log-in|auth|sso|session)(?:[/?#=&]|$)", re.I)

def _is_soft_auth_error_json(obj) -> bool:
    if not isinstance(obj, dict):
        return False
    if any(obj.get(k) is False for k in ("authenticated", "logged_in", "ok", "success")):
        return True
    err = obj.get("error") or obj.get("err")
    if err and err is not False and not any(obj.get(k) for k in _STALE_SESSION_SUBJECT_KEYS):
        return True
    return set(obj.keys()) <= {"user", "authenticated", "role"} and obj.get("user") in (None, "", "anonymous", "guest")

def _assert_stale_session(ev, args, status, result_head="", *, context=None):
    ctx, args_dict = (context if isinstance(context, dict) else {}), _parse_args_dict(args)
    anon_st = _status_of(ctx.get("anon_status") if ctx.get("anon_status") is not None else args_dict.get("anon_status"))
    anon_body = str(ctx.get("anon_body") if ctx.get("anon_body") is not None else (args_dict.get("anon_body") or ""))
    anon_hdrs = ctx.get("anon_headers") if isinstance(ctx.get("anon_headers"), dict) else {}
    if _ok2xx(anon_st):
        return False, "匿名请求同样返回 200，目标属公开接口而非受保护会话端点", True, _explained_hint("公开接口匿名可访问")
    if anon_st is None:
        return False, "缺少匿名未认证基线对照（anon_status），无法确认回读端点受会话保护", True
    if anon_st in (301, 302, 303, 307, 308):
        if (loc := str({str(k).lower(): v for k, v in anon_hdrs.items()}.get("location") or "").strip()) and not _STALE_LOGIN_LOC_RE.search(loc):
            return False, f"匿名请求 3xx 跳转目标（{loc[:80]}）未指向登录认证入口，无法确认会话门控", True
    elif anon_st not in (401, 403):
        return False, f"匿名基线返回 HTTP {anon_st}（需 401/403 或登录跳转），无法确认端点受会话保护", True

    baseline = ctx.get("baseline") if isinstance(ctx.get("baseline"), dict) else {}
    pre_st, pre_body = _status_of(baseline.get("status")), str(baseline.get("body") or "")
    pre_hdrs = baseline.get("headers") if isinstance(baseline.get("headers"), dict) else {}
    pre_ct = str(baseline.get("content_type") or {str(k).lower(): v for k, v in pre_hdrs.items()}.get("content-type") or "")
    if pre_st != 200:
        return False, f"注销前会话读取未返回 HTTP 200（status={pre_st}），无法建立有效前置会话基线", True
    usable_pre, why_pre = auth_content_usable(pre_body, pre_ct)
    if not usable_pre or _LOGIN_FAILURE_BODY_RE.search(pre_body):
        return False, f"注销前响应非有效受保护业务内容（{why_pre or '登录失败提示'}）", True

    rev_st = _status_of(ctx.get("revoke_status") if ctx.get("revoke_status") is not None else args_dict.get("revoke_status"))
    if rev_st is None or not (_ok2xx(rev_st) or rev_st in (301, 302, 303, 307, 308)):
        return False, f"注销请求未被服务端受理（HTTP {rev_st}）", True

    contrast = ctx.get("contrast") if isinstance(ctx.get("contrast"), dict) else {}
    post_st = _status_of(contrast.get("status") if contrast.get("status") is not None else status)
    post_body = str(contrast.get("body") if contrast.get("body") is not None else (ev or ""))
    post_hdrs = contrast.get("headers") if isinstance(contrast.get("headers"), dict) else {}
    post_ct = str(contrast.get("content_type") or {str(k).lower(): v for k, v in post_hdrs.items()}.get("content-type") or _response_content_type(ctx) or "")
    if post_st in (401, 403, 301, 302, 303, 307, 308):
        return False, f"注销后旧会话重放已被拒绝（HTTP {post_st}），服务端会话销毁生效", True, _explained_hint("注销后旧会话已正常失效")
    if post_st != 200:
        return False, f"注销后旧会话重放未返回 HTTP 200（status={post_st}）", True
    usable_post, why_post = auth_content_usable(post_body, post_ct)
    if not usable_post or _LOGIN_FAILURE_BODY_RE.search(post_body) or _AUTH_DENIAL_RE.search(post_body[:300]):
        return False, f"注销后重放响应为登录壳或未授权提示（{why_post or '软性拒绝'}），旧会话未生效", True
    if anon_body.strip() and post_body.strip() == anon_body.strip():
        return False, "注销后重放响应与匿名未认证响应完全一致，无法证明旧会话仍有效", True

    pre_json, post_json = _try_parse_json(pre_body), _try_parse_json(post_body)
    if isinstance(pre_json, dict) and isinstance(post_json, dict):
        if _is_soft_auth_error_json(pre_json) or _is_soft_auth_error_json(post_json):
            return False, "JSON 响应显式标记未登录或错误状态，旧会话未生效", True
        pre_clean, post_clean = _strip_state_diff_volatile(pre_json), _strip_state_diff_volatile(post_json)
        inter_keys, union_keys = (set(pre_clean) & set(post_clean)), (set(pre_clean) | set(post_clean))
        if not inter_keys or (len(inter_keys) / max(1, len(union_keys))) < 0.5:
            return False, "注销后响应 JSON 结构与注销前会话基线不一致，无法确认同一受保护资源", True
        for sk in _STALE_SESSION_SUBJECT_KEYS:
            if sk in pre_clean and pre_clean.get(sk) not in (None, "") and post_clean.get(sk) != pre_clean.get(sk):
                return False, f"注销后响应主体字段 {sk} 与注销前不一致，旧会话未保持原主体态", True
        if not any(pre_clean.get(k) == post_clean.get(k) and post_clean.get(k) not in (None, "", False, [], {}) for k in inter_keys):
            return False, "注销后响应未保留注销前有效业务字段值，无法确认旧会话仍有效", True
    elif isinstance(pre_json, list) and isinstance(post_json, list):
        if not pre_json or not post_json or _strip_state_diff_volatile(pre_json) != _strip_state_diff_volatile(post_json):
            return False, "注销后数组响应为空或与注销前不一致，无法确认旧会话仍有效", True
    else:
        pre_norm, post_norm = re.sub(r"\s+", " ", pre_body).strip(), re.sub(r"\s+", " ", post_body).strip()
        if (sim_pre_post := difflib.SequenceMatcher(None, pre_norm[:2000], post_norm[:2000]).ratio()) < 0.65:
            return False, f"注销后响应正文与注销前会话基线相似度过低（{sim_pre_post:.2f}），无法确认旧会话仍有效", True
        if anon_body.strip() and difflib.SequenceMatcher(None, re.sub(r"\s+", " ", anon_body).strip()[:2000], post_norm[:2000]).ratio() >= 0.85:
            return False, "注销后响应正文与匿名拒绝页高度相似，无法确认旧会话仍有效", True
    obs = f"匿名基线被拒（HTTP {anon_st}），固定会话注销前有效（HTTP {pre_st}），注销请求获受理（HTTP {rev_st}）后重放同一旧令牌仍返回 HTTP {post_st} 原主体受保护数据"
    return True, obs, True, {"observed": obs}

_ROUTER = {
    "idor": _assert_idor, "sqli": _assert_sqli, "file_read": _assert_file_read, "xss": _assert_xss, "ssrf": _assert_ssrf,
    "cmdi": _assert_cmdi, "ssti": _assert_ssti, "unauth_access": _assert_unauth_access, "auth_bypass": _assert_auth_bypass,
    "upload": _assert_upload, "jwt_alg_none": _assert_jwt_alg_none, "dir_listing": _assert_dir_listing, "cors": _assert_cors,
    "component": _assert_component, "config": _assert_config, "missing_headers": _assert_missing_headers, "xxe": _assert_xxe,
    "state_change": _assert_state_change, "credential_in_asset": _assert_credential_in_asset, "token_storage": _assert_token_storage,
    "verbose_error": _assert_verbose_error, "weak_reset_token": _assert_weak_reset_token, "graphql": _assert_graphql,
    "type_confusion": _assert_type_confusion, "oauth_redirect": _assert_oauth_redirect, "proto_pollution": _assert_proto_pollution,
    "deserialization": _assert_deserialization, "func_authz": slot_asserts.assert_func_authz, "csrf": slot_asserts.assert_csrf,
    "sensitive_file": slot_asserts.assert_sensitive_file, "cookie_flags": slot_asserts.assert_cookie_flags,
    "mass_assignment": _assert_mass_assignment, "stale_session": _assert_stale_session,
}

def _compile_dispatch_meta(fn):
    params = inspect.signature(fn).parameters
    pos = [p for p in params.values() if p.name != "context" and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)]
    return len(pos) >= 4, "context" in params

_ROUTER_DISPATCH_META = {k: _compile_dispatch_meta(fn) for k, fn in _ROUTER.items()}
_DISABLE_ENV_BY_KIND = {
    "state_change": "FX_ASSERT_STATE_CHANGE", "verbose_error": "FX_ASSERT_VERBOSE_ERROR", "weak_reset_token": "FX_ASSERT_WEAK_RESET_TOKEN",
    "token_storage": "FX_ASSERT_TOKEN_STORAGE", "mass_assignment": "FX_ASSERT_MASS_ASSIGNMENT", "stale_session": "FX_ASSERT_STALE_SESSION",
}

def is_implemented(kind: str) -> bool:
    if kind == "browser_xss":
        return True
    dis_env = _DISABLE_ENV_BY_KIND.get(kind)
    return False if (dis_env is not None and os.environ.get(dis_env, "1").strip() == "0") else (kind in _ROUTER)

def has_assertion_slot(kind: str) -> bool:
    return is_implemented(kind) or kind in _ROUTER

def assess_evidence(kind, evidence_body, request_args=None, status=None, result_head=None, context=None, proposition=None):
    """按类型评估单条证据并返回五档结构化 verdict（唯一分流入口）。"""
    _inject_result_head_content_type(context, result_head)
    prop = _merge_proposition(_proposition_from_context(context), proposition)
    def _cap(v, eb=evidence_body):
        return apply_authz_force_human_cap(v, kind, context=context, evidence_body=eb, request_args=request_args, result_head=result_head)

    if kind == "browser_xss":
        obs = context or {}
        if obs.get("before_fresh") is True:
            return _verdict(TIER_T1, reason="target was already in a dirty state, cannot attribute execution", proposition=prop, kind=kind, missing=["目标在探针前已处于脏状态，无法归因本次执行"])
        if obs.get("error") or not obs.get("before_ok", True) or not obs.get("after_ok", True):
            return _verdict(TIER_T1, reason="could not observe: " + str(obs.get("error") or "browser observation unavailable"), proposition=prop, kind=kind, missing=["浏览器观察不可用，无法确认脚本执行"])
        if not obs.get("payload"):
            return _verdict(TIER_T1, reason="browser payload unavailable, cannot attribute execution", proposition=prop, kind=kind, missing=["没有本次探针的 payload，无法归因执行"])
        if obs.get("after_fresh") is True:
            return _verdict(TIER_T3, reason="payload executed, marker appeared only after the action", proposition=prop, kind=kind, observation="payload executed only after the action")
        if obs.get("after_marker"):
            return _verdict(TIER_T1, reason="marker present but not this run's payload (leftover from a previous probe), cannot attribute", proposition=prop, kind=kind, missing=["标记来自历史探针，无法归因本次 payload"])
        return _verdict(TIER_T1, reason="payload did not execute (marker absent before and after)", proposition=prop, kind=kind, missing=["payload 执行标记未出现"])

    fn = _ROUTER.get(kind)
    if fn is None:
        return _cap(_verdict(TIER_UNIMPLEMENTED, reason="类型 %r 暂无断言实现（不判定）" % kind, proposition=prop, kind=kind, state="unimplemented"))

    st = _coerce_ssrf_status(status) if kind == "ssrf" else _status_of(status)
    has_rich_ctx = isinstance(context, dict) and any(context.get(k) for k in ("differential", "snapshots", "contrast", "write_readback", "upload_probe", "oob_observation", "oauth_redirect_probe", "deserialization_probe"))
    if not evidence_body and kind not in ("idor", "unauth_access", "state_change", "func_authz", "csrf", "sensitive_file", "mass_assignment", "stale_session", "config", "component", "cors", "cookie_flags", "oauth_redirect", "missing_headers") and not has_rich_ctx:
        return _cap(_verdict(TIER_T1, reason="该证据调用没有 evidence_body（工具不产出原始响应）—— 数据不可用，不判定", proposition=prop, kind=kind, missing=["缺少原始响应正文（evidence_body）"]))

    try:
        dis_env = _DISABLE_ENV_BY_KIND.get(kind)
        if dis_env is not None and os.environ.get(dis_env, "1").strip() == "0":
            return _cap(_verdict(TIER_UNIMPLEMENTED, reason="%s 断言被配置停用（%s=0）" % (kind, dis_env), proposition=prop, kind=kind, state="disabled"), eb=evidence_body or "")
        if kind == "state_change":
            res = _assert_state_change(evidence_body, request_args, status, context)
            return _cap(_legacy_triple_to_verdict(kind, res, implemented=True, proposition=prop, context=context), eb=evidence_body or "")
        meta = _ROUTER_DISPATCH_META.get(kind)
        takes_head, takes_ctx = _compile_dispatch_meta(fn) if (meta is None or _ROUTER.get(kind) is not fn) else meta
        call_args = (evidence_body or "", request_args or "", st) + ((str(result_head or ""),) if takes_head else ())
        res = fn(*call_args, context=context) if takes_ctx else fn(*call_args)
        return _cap(_legacy_triple_to_verdict(kind, res, implemented=True, proposition=prop, context=context), eb=evidence_body or "")
    except Exception as e:  # noqa: BLE001
        return _verdict(None, reason="断言内部错误（%s）—— 不判定，请查日志" % type(e).__name__, passed=False, supported=False, implemented=True, terminal=False, proposition=prop, state="error", kind=kind)

def assert_evidence(kind, evidence_body, request_args=None, status=None, result_head=None, context=None):
    """三元组兼容接口：`(passed, reason, supported)`，内部委托 `assess_evidence()`。"""
    v = assess_evidence(kind, evidence_body, request_args=request_args, status=status, result_head=result_head, context=context)
    return bool(v.get("passed")), str(v.get("reason") or ""), bool(v.get("supported"))
