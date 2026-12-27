#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D0 确定性载体行为预画像（无 LLM 测绘层）。

对同源可控参数执行轻量匿名测绘：参数回显与转义状态、稳定二元响应簇、
无害算术求值线索与报错类别、非会话状态 Cookie 编码结构摘要。
安全边界：全程匿名（trust_env=False、禁重定向）、逐跳同源与 scope 校验、
严守 deep_verify.write_probe_allowed 写门禁；FX_D0_FINGERPRINT=0 可关闭。
"""
from __future__ import annotations

import html
import json
import os
import re
import sys
import urllib.parse

import requests

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MVP_DIR = os.path.join(_REPO_ROOT, "mvp")
if _MVP_DIR not in sys.path:
    sys.path.insert(0, _MVP_DIR)

import audit as _audit  # noqa: E402
import guard as _guard  # noqa: E402
import parsers as _parsers  # noqa: E402
import rate_breaker as _rate_breaker  # noqa: E402
import tools as _tools  # noqa: E402

try:
    from . import auth, contracts, deep_verify, state
except ImportError:
    import auth  # type: ignore[no-redef]
    import contracts  # type: ignore[no-redef]
    import deep_verify  # type: ignore[no-redef]
    import state  # type: ignore[no-redef]

MAX_D0_ENDPOINTS = 10
MAX_D0_PARAMS_PER_EP = 4
MAX_D0_TOTAL_REQUESTS = 48
D0_TIMEOUT_SEC = 4.0

_MARKER_CTRL_1 = "parallaxd0z9q"
_MARKER_CTRL_2 = "parallaxd0x8k"
_MARKER_SYNTAX_PREFIX = "parallaxd0s7"
_MARKER_SYNTAX_SUFFIX = "z7e"
_MARKER_SYNTAX = f"{_MARKER_SYNTAX_PREFIX}'\"<>{_MARKER_SYNTAX_SUFFIX}"
_MARKER_ARITH = "parallaxd0a{{137*191}}${139*193}<%=149*197%>"
_ARITH_PROBES = (
    ("26167", "137*191"),
    ("26827", "139*193"),
    ("29353", "149*197"),
)

_D0_ALLOWED_TASK_ATTACKS = frozenset({
    "sqli", "ssti", "xss", "cmdi", "lfi", "path_traversal", "ssrf", "auth_bypass", "verbose_error",
})
_STATE_MUTATING_POST_PATH_RE = re.compile(
    r"(?:^|[/\-_.])(?:delete|remove|destroy|drop|reset|revoke|log[-_]?out|sign[-_]?out|cancel|"
    r"transfer|pay|checkout|purchase|orders?|password|passwd|forgot|register|sign[-_]?up|"
    r"create|add|update|edit|uploads?|comments?|messages?|save|submit|feedback|"
    r"reviews?|posts?|reply|replies|restore|import|impersonate|invite|send|write|"
    r"deactivate|purge|clear|wipe|ban|disable|approve|reject)(?:$|[/\-_.])",
    re.I,
)
_DYNAMIC_TOKEN_STRIP_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{24,64}|[0-9]{10,14})\b"
)
_SQL_ERR_RE = re.compile(
    r"(?:you have an error in your sql syntax|warning:\s*mysqli?_|unclosed quotation mark|"
    r"ora-\d{5}|sqlite3?[\._]|postgresql.*error|pg_query|sqlstate\[|odbc.*driver|syntax error.*near)",
    re.I,
)
_TPL_ERR_RE = re.compile(
    r"(?:jinja2\.exceptions|TemplateSyntaxError| Twig_Error|freemarker\.core\.ParseException|"
    r"mako\.exceptions|erb.*syntax error|UndefinedError)",
    re.I,
)
_XML_ERR_RE = re.compile(
    r"(?:DOMDocument::loadXML|simplexml_load_string|SAXParseException|XMLSyntaxError|parser error\s*:)",
    re.I,
)
_PATH_ERR_RE = re.compile(
    r"(?:failed to open stream:\s*No such file|FileNotFoundError|ENOENT:\s*no such file)",
    re.I,
)


def d0_fingerprint_enabled() -> bool:
    return (
        os.environ.get("FX_D0_FINGERPRINT", "1").strip() != "0"
        and state.site_blackboard_enabled()
    )


def _norm_template_for_cluster(body: str, injected_vals: tuple[str, ...]) -> str:
    if not isinstance(body, str) or not body:
        return ""
    out = body[:16384]
    for v in injected_vals:
        if not isinstance(v, str) or len(v) < 2:
            continue
        for cand in (v, html.escape(v, quote=True), urllib.parse.quote(v, safe="")):
            if cand:
                out = out.replace(cand, "<D0_ECHO>")
    out = _DYNAMIC_TOKEN_STRIP_RE.sub("<D0_DYN>", out)
    return re.sub(r"\s+", " ", out).strip()


def _detect_error_kinds(body: str) -> list[str]:
    if not isinstance(body, str) or not body:
        return []
    sample = body[:16384]
    kinds: list[str] = []
    if _SQL_ERR_RE.search(sample):
        kinds.append("sql_error")
    if _TPL_ERR_RE.search(sample):
        kinds.append("template_error")
    if _XML_ERR_RE.search(sample):
        kinds.append("xml_error")
    if _PATH_ERR_RE.search(sample):
        kinds.append("path_error")
    return kinds


def _extract_unescaped_special_chars(body: str) -> list[str]:
    """检查 _MARKER_SYNTAX 前后缀哨兵之间的特殊字符是否未被 HTML 实体或反斜杠转义（彻底隔离外部 HTML 标签）。"""
    if not isinstance(body, str) or _MARKER_SYNTAX_PREFIX not in body:
        return []
    m = re.search(
        re.escape(_MARKER_SYNTAX_PREFIX) + r"(.{0,48}?)" + re.escape(_MARKER_SYNTAX_SUFFIX),
        body,
        flags=re.S,
    )
    if not m:
        return []
    inner = m.group(1)
    stripped_entities = re.sub(
        r"&(?:lt|gt|quot|apos|amp|#0*34|#0*39|#0*60|#0*62|#x0*22|#x0*27|#x0*3c|#x0*3e);",
        " ",
        inner,
        flags=re.I,
    )
    survived: list[str] = []
    for ch in ("'", '"', "<", ">"):
        if ch in stripped_entities and f"\\{ch}" not in stripped_entities:
            survived.append(ch)
    return survived


def _check_d0_endpoint_gate(item: dict, target_origin: str, scope_kw: dict) -> tuple[bool, str]:
    if not isinstance(item, dict):
        return False, "invalid_item"
    raw_url = str(item.get("endpoint") or item.get("url") or "").strip()
    if not raw_url:
        return False, "missing_url"
    if contracts.has_ambiguous_url_syntax(raw_url) or contracts.has_placeholders(raw_url):
        return False, "placeholder_or_ambiguous_url"
    if contracts.url_origin(raw_url) != target_origin:
        return False, "cross_origin_rejected"
    ok_scope, scope_reason = _guard.check_scope_url(raw_url, **scope_kw)
    if not ok_scope:
        return False, f"out_of_scope:{scope_reason}"

    method = str(item.get("method") or "GET").strip().upper()
    if method not in ("GET", "POST"):
        return False, f"unsafe_method:{method}"

    atk = str(item.get("attack") or "").strip().lower()
    if atk == "state_change" or item.get("requires_state_mutation") is True:
        return False, "state_mutation_blocked"
    if atk and atk not in _D0_ALLOWED_TASK_ATTACKS:
        return False, f"non_carrier_attack:{atk}"

    allowed, dv_reason = deep_verify.write_probe_allowed(
        {"method": method, "attack": atk or "sqli", "requires_state_mutation": bool(item.get("requires_state_mutation"))},
        "safe_proof",
        allow_probe=False,
    )
    if not allowed:
        return False, f"write_gate:{dv_reason}"

    path = contracts.url_path(raw_url)
    if contracts.STATIC_EXT_RE.search(path):
        return False, "static_asset_skipped"

    if method == "POST":
        if _STATE_MUTATING_POST_PATH_RE.search(path):
            return False, "state_mutating_post_path"
        rc = item.get("request_contract") if isinstance(item.get("request_contract"), dict) else {}
        file_fields = item.get("file_fields") or rc.get("file_fields")
        if (
            (isinstance(file_fields, list) and file_fields)
            or item.get("has_file_input") is True
            or rc.get("has_file_input") is True
        ):
            return False, "multipart_upload_skipped"
        ct = str(item.get("request_content_type") or rc.get("content_type") or "").lower()
        if (
            "multipart" in ct
            or "xml" in ct
            or item.get("accepts_xml") is True
            or rc.get("accepts_xml") is True
        ):
            return False, "multipart_or_xml_post_skipped"
    return True, "ok"


def _extract_candidate_params(item: dict) -> tuple[list[str], dict[str, str], str]:
    """提取端点可控参数名、默认值字典与编码形态（query / form / json），严格过滤敏感表单默认值且不串混 GET/POST 参数池。"""
    raw_url = str(item.get("endpoint") or item.get("url") or "").strip()
    method = str(item.get("method") or "GET").strip().upper()
    rc = item.get("request_contract") if isinstance(item.get("request_contract"), dict) else {}

    defaults: dict[str, str] = {}
    for src_d in (contracts._sanitize_contract_form_defaults(item.get("form_defaults")), contracts._sanitize_contract_form_defaults(rc.get("form_defaults"))):
        if isinstance(src_d, dict):
            for k, v in src_d.items():
                if isinstance(k, str) and isinstance(v, str):
                    ks = k.strip()
                    if ks and ks not in defaults:
                        defaults[ks] = v.strip()[:64] or "1"

    q_params: list[str] = []
    try:
        sp = urllib.parse.urlsplit(raw_url)
        if sp.query:
            for k, v in urllib.parse.parse_qsl(sp.query, keep_blank_values=True):
                if k:
                    q_params.append(k)
                    if method == "GET" and v and k not in defaults and not contracts._FORM_DEFAULT_SENSITIVE_RE.search(k):
                        defaults[k] = v[:64]
    except Exception:                                             # noqa: BLE001
        pass

    if method == "GET":
        raw_candidates: list[str] = list(q_params)
        for key in ("query_params", "params", "focus_params", "need_params"):
            vals = item.get(key) if isinstance(item.get(key), list) else rc.get(key)
            if isinstance(vals, list):
                raw_candidates.extend(str(x) for x in vals if isinstance(x, str))
        encoding = "query"
    else:
        raw_candidates = []
        for key in ("body_params", "params", "focus_params", "need_params"):
            vals = item.get(key) if isinstance(item.get(key), list) else rc.get(key)
            if isinstance(vals, list):
                raw_candidates.extend(str(x) for x in vals if isinstance(x, str))
        raw_candidates.extend(defaults.keys())
        ct = str(item.get("request_content_type") or rc.get("content_type") or "").lower()
        encoding = "json" if ("json" in ct or (item.get("json_like") is True and not item.get("form_page"))) else "form"

    clean_params = contracts.sanitize_param_names(raw_candidates, max_items=MAX_D0_PARAMS_PER_EP)
    return clean_params, defaults, encoding


def _send_anonymous_d0_probe(
    sess: requests.Session,
    *,
    rundir: str,
    log_path: str,
    target_origin: str,
    scope_kw: dict,
    method: str,
    base_url: str,
    encoding: str,
    params_map: dict[str, str],
    phase: str,
) -> dict | None:
    sp = urllib.parse.urlsplit(base_url)
    bare_url = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", "", ""))
    req_headers = {"User-Agent": "PARALLAX/1.1 (+d0-carrier-fingerprint)"}
    req_body_str = ""
    if method == "GET" or encoding == "query":
        q_enc = urllib.parse.urlencode(params_map, doseq=False)
        probe_url = f"{bare_url}?{q_enc}" if q_enc else bare_url
        data_kw = None
    elif encoding == "json":
        probe_url = base_url
        req_body_str = json.dumps(params_map, ensure_ascii=False)
        req_headers["Content-Type"] = "application/json"
        data_kw = req_body_str.encode("utf-8")
    else:
        probe_url = base_url
        req_body_str = urllib.parse.urlencode(params_map, doseq=False)
        req_headers["Content-Type"] = "application/x-www-form-urlencoded"
        data_kw = req_body_str.encode("utf-8")

    if contracts.url_origin(probe_url) != target_origin:
        return None
    ok_scope, _ = _guard.check_scope_url(probe_url, **scope_kw)
    if not ok_scope:
        return None

    # 每次探测前清空会话 Cookie，防止首次访问 Set-Cookie 造成“无Cookie vs 有Cookie”伪二元簇及跨端点状态串染
    sess.cookies.clear()
    act_px = _tools.get_active_proxy()
    if act_px:
        sess.proxies = {"http": act_px, "https": act_px}
    elif sess.proxies:
        sess.proxies = {}
    surv_guard = _rate_breaker.current_run_guard()
    try:
        if surv_guard is not None:
            with surv_guard.acquire_slot(probe_url):
                resp = sess.request(
                    method, probe_url, headers=req_headers, data=data_kw,
                    timeout=D0_TIMEOUT_SEC, allow_redirects=False, verify=False,
                )
            sample1 = (resp.text or "")[:8192]
            act = surv_guard.record_response(probe_url, resp.status_code, resp.headers, sample1)
            if method == "GET" and resp.status_code == 200 and act is None:
                surv_guard.register_clean_baseline(probe_url, resp.status_code, resp.headers, sample1)
            if act == "rate_limit" and not surv_guard.is_exhausted(probe_url):
                sess.cookies.clear()
                act_px2 = _tools.get_active_proxy()
                if act_px2:
                    sess.proxies = {"http": act_px2, "https": act_px2}
                elif sess.proxies:
                    sess.proxies = {}
                with surv_guard.acquire_slot(probe_url):
                    resp = sess.request(
                        method, probe_url, headers=req_headers, data=data_kw,
                        timeout=D0_TIMEOUT_SEC, allow_redirects=False, verify=False,
                    )
                sample2 = (resp.text or "")[:8192]
                act2 = surv_guard.record_response(probe_url, resp.status_code, resp.headers, sample2)
                if method == "GET" and resp.status_code == 200 and act2 is None:
                    surv_guard.register_clean_baseline(probe_url, resp.status_code, resp.headers, sample2)
        else:
            resp = sess.request(
                method,
                probe_url,
                headers=req_headers,
                data=data_kw,
                timeout=D0_TIMEOUT_SEC,
                allow_redirects=False,
                verify=False,
            )
    except _rate_breaker.RateLimitCircuitOpen:
        return None
    except requests.RequestException as exc:
        if surv_guard is not None:
            surv_guard.record_error(probe_url, exc)
        return None
    finally:
        sess.cookies.clear()

    body_text = resp.text or ""
    ctype = str(resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()

    raw_set_cookies: list[str] = []
    raw_obj = getattr(resp, "raw", None)
    raw_hdrs = getattr(raw_obj, "headers", None) if raw_obj is not None else None
    if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
        for sc in (raw_hdrs.getlist("Set-Cookie") or ()):
            raw_set_cookies.extend(auth._split_set_cookie_values(sc))
    elif resp.headers.get("Set-Cookie"):
        raw_set_cookies.extend(auth._split_set_cookie_values(resp.headers.get("Set-Cookie")))

    sanitized_resp_headers: dict[str, str] = {}
    for hk, hv in list(resp.headers.items())[:20]:
        hkl = str(hk).lower()
        if hkl == "set-cookie":
            sanitized_resp_headers[hkl] = auth.sanitize_set_cookie_header(str(hv))
        elif hkl in ("authorization", "www-authenticate", "x-api-key", "x-auth-token"):
            sanitized_resp_headers[hkl] = "<redacted>"
        else:
            sanitized_resp_headers[hkl] = str(hv)[:200]

    audit_rec = auth.redact({
        "event": "tool_call",
        "tool": "http_request",
        "source": "d0_fingerprint",
        "phase": phase,
        "identity_used": "anonymous",
        "method": method,
        "url": probe_url,
        "args": json.dumps(
            {"method": method, "url": probe_url, **({"data": req_body_str} if req_body_str else {})},
            ensure_ascii=False,
        ),
        "result_head": json.dumps(
            {"status": int(resp.status_code), "content_type": ctype, "length": len(body_text)},
            ensure_ascii=False,
        ),
        "resp_headers": sanitized_resp_headers,
        "evidence_body": _parsers.evidence_slice(body_text, budget=4096),
    })
    ev_ref = ""
    try:
        ev_ref, _ = _audit.append_jsonl_atomic(log_path, audit_rec, rundir=rundir, set_evidence_ref=True)
    except Exception:                                             # noqa: BLE001
        ev_ref = ""

    cookie_shapes: list[dict] = []
    for sc_item in raw_set_cookies:
        first_kv = str(sc_item).split(";", 1)[0].strip()
        if "=" in first_kv:
            cn, cv = [x.strip() for x in first_kv.split("=", 1)]
            cshape = state.classify_state_cookie_shape(cn, cv, source_ref=ev_ref)
            if cshape is not None:
                cookie_shapes.append(cshape)

    return {
        "status": int(resp.status_code),
        "body": body_text,
        "content_type": ctype,
        "evidence_ref": ev_ref,
        "cookie_shapes": cookie_shapes,
    }


def _load_scope_context(rundir: str) -> tuple[str, dict]:
    raw_meta = None
    try:
        raw_meta = state.read(rundir, "meta")
    except Exception:                                             # noqa: BLE001
        raw_meta = None
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    target_origin = contracts.url_origin(str(meta.get("target") or "")) or ""
    raw_scope = meta.get("scope")
    scope_hosts = [str(h).strip() for h in (raw_scope if isinstance(raw_scope, list) else ()) if str(h).strip()]
    cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    raw_ports = meta.get("scope_ports") if meta.get("scope_ports") is not None else cfg.get("scope_ports")
    scope_ports = list(raw_ports) if isinstance(raw_ports, list) else ([] if raw_ports is None else [raw_ports])
    scope_ports = scope_ports if raw_ports is not None else None
    scope_wildcard = bool(meta.get("scope_wildcard") or cfg.get("scope_wildcard"))
    return target_origin, {
        "scope_hosts": scope_hosts,
        "scope_ports": scope_ports,
        "wildcard": scope_wildcard,
    }


def run_d0_fingerprint(rundir: str, endpoints_or_tasks: list[dict] | None = None) -> dict:
    """对同源可控参数端点执行有界 D0 行为测绘并写入 site_blackboard.json；永不抛未捕获异常。"""
    summary = {
        "enabled": d0_fingerprint_enabled(),
        "fingerprinted_endpoints": 0,
        "requests_sent": 0,
        "skipped_reasons": {},
    }
    if not summary["enabled"] or not rundir or not isinstance(rundir, str):
        return summary
    with _rate_breaker.open_rundir_guard(rundir, on_proxy_rotate=_tools.set_active_proxy):
        return _run_d0_fingerprint_inner(rundir, endpoints_or_tasks, summary)


def _run_d0_fingerprint_inner(
    rundir: str,
    endpoints_or_tasks: list[dict] | None,
    summary: dict,
) -> dict:

    def _bump_skip(reason: str) -> None:
        key = str(reason or "unknown")
        summary["skipped_reasons"][key] = summary["skipped_reasons"].get(key, 0) + 1

    target_origin, scope_kw = _load_scope_context(rundir)
    if not target_origin or not scope_kw.get("scope_hosts"):
        _bump_skip("missing_target_or_scope")
        return summary

    items = endpoints_or_tasks
    if items is None:
        try:
            raw_l0 = state.read(rundir, "l0")
            items = raw_l0 if isinstance(raw_l0, list) else []
        except Exception:                                         # noqa: BLE001
            items = []
    if not isinstance(items, list):
        _bump_skip("invalid_endpoints_list")
        return summary

    existing_bb = state.get_origin_blackboard(rundir, target_origin)
    existing_cf = existing_bb.get("carrier_fingerprints") if isinstance(existing_bb.get("carrier_fingerprints"), dict) else {}

    log_path = os.path.join(rundir, "logs", "d0_fingerprint.jsonl")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)

    seen_ep_keys: set[str] = set()
    cf_patch: dict[str, dict] = {}
    cookie_patch: list[dict] = []

    sess = requests.Session()
    sess.trust_env = False
    try:
        for item in items:
            if summary["fingerprinted_endpoints"] >= MAX_D0_ENDPOINTS or summary["requests_sent"] >= MAX_D0_TOTAL_REQUESTS:
                _bump_skip("d0_budget_cap_reached")
                break
            try:
                ok_gate, gate_reason = _check_d0_endpoint_gate(item, target_origin, scope_kw)
            except Exception as exc:                              # noqa: BLE001
                _bump_skip(f"gate_error:{type(exc).__name__}")
                continue
            if not ok_gate:
                _bump_skip(gate_reason)
                continue

            raw_url = str(item.get("endpoint") or item.get("url") or "").strip()
            method = str(item.get("method") or "GET").strip().upper()
            path = contracts.url_path(raw_url).rstrip("/") or "/"
            ep_key = f"{method}|{path}"
            if ep_key in seen_ep_keys or ep_key in existing_cf:
                _bump_skip("already_fingerprinted")
                continue

            params, defaults, encoding = _extract_candidate_params(item)
            if not params:
                _bump_skip("no_controllable_params")
                continue
            seen_ep_keys.add(ep_key)

            rc_item = item.get("request_contract") if isinstance(item.get("request_contract"), dict) else {}
            ptypes = item.get("param_types") if isinstance(item.get("param_types"), dict) else (
                rc_item.get("param_types") if isinstance(rc_item.get("param_types"), dict) else {}
            )
            base_map = {
                p: contracts.typed_default_value(
                    p, param_types=ptypes, form_defaults=defaults, as_json=(encoding == "json"),
                )
                for p in params
            }
            base_resp = _send_anonymous_d0_probe(
                sess, rundir=rundir, log_path=log_path, target_origin=target_origin, scope_kw=scope_kw,
                method=method, base_url=raw_url, encoding=encoding, params_map=base_map, phase="baseline",
            )
            if base_resp is None:
                _bump_skip("network_unreachable")
                continue
            summary["requests_sent"] += 1
            cookie_patch.extend(base_resp["cookie_shapes"])
            if base_resp["status"] in (404, 405) or base_resp["status"] >= 502:
                _bump_skip(f"baseline_http_{base_resp['status']}")
                continue

            actually_tested: list[str] = []
            reflects: list[str] = []
            unescaped_map: dict[str, list[str]] = {}
            bimodal_params: list[str] = []
            arith_params: list[str] = []
            error_kinds: list[str] = _detect_error_kinds(base_resp["body"])
            last_ref = base_resp["evidence_ref"]

            for p in params:
                if summary["requests_sent"] >= MAX_D0_TOTAL_REQUESTS:
                    break
                base_val = base_map.get(p, "1")
                m1 = dict(base_map, **{p: _MARKER_CTRL_1})
                r1 = _send_anonymous_d0_probe(
                    sess, rundir=rundir, log_path=log_path, target_origin=target_origin, scope_kw=scope_kw,
                    method=method, base_url=raw_url, encoding=encoding, params_map=m1, phase=f"ctrl1:{p}",
                )
                if r1 is None:
                    continue
                summary["requests_sent"] += 1
                actually_tested.append(p)
                cookie_patch.extend(r1["cookie_shapes"])
                last_ref = r1["evidence_ref"] or last_ref

                is_reflected = _MARKER_CTRL_1 in r1["body"]
                if is_reflected:
                    reflects.append(p)

                # 精确置换检验：将 ctrl1 响应中的标记替换为 base_val 后再比对，彻底消除单字符默认值纯回显假阳性
                reconstructed_from_c1 = r1["body"]
                for enc_m1, enc_bv in (
                    (_MARKER_CTRL_1, str(base_val)),
                    (html.escape(_MARKER_CTRL_1, quote=True), html.escape(str(base_val), quote=True)),
                    (urllib.parse.quote(_MARKER_CTRL_1, safe=""), urllib.parse.quote(str(base_val), safe="")),
                ):
                    reconstructed_from_c1 = reconstructed_from_c1.replace(enc_m1, enc_bv)
                norm_actual_base = _norm_template_for_cluster(base_resp["body"], ())
                norm_expected_echo = _norm_template_for_cluster(reconstructed_from_c1, ())
                if (norm_actual_base != norm_expected_echo or base_resp["status"] != r1["status"]) and summary["requests_sent"] < MAX_D0_TOTAL_REQUESTS:
                    m2 = dict(base_map, **{p: _MARKER_CTRL_2})
                    r2 = _send_anonymous_d0_probe(
                        sess, rundir=rundir, log_path=log_path, target_origin=target_origin, scope_kw=scope_kw,
                        method=method, base_url=raw_url, encoding=encoding, params_map=m2, phase=f"ctrl2:{p}",
                    )
                    if r2 is not None:
                        summary["requests_sent"] += 1
                        cookie_patch.extend(r2["cookie_shapes"])
                        norm_c1 = _norm_template_for_cluster(r1["body"], (_MARKER_CTRL_1,))
                        norm_c2 = _norm_template_for_cluster(r2["body"], (_MARKER_CTRL_2,))
                        if r1["status"] == r2["status"] and norm_c1 == norm_c2:
                            bimodal_params.append(p)

                if summary["requests_sent"] < MAX_D0_TOTAL_REQUESTS:
                    ms = dict(base_map, **{p: _MARKER_SYNTAX})
                    rs = _send_anonymous_d0_probe(
                        sess, rundir=rundir, log_path=log_path, target_origin=target_origin, scope_kw=scope_kw,
                        method=method, base_url=raw_url, encoding=encoding, params_map=ms, phase=f"syntax:{p}",
                    )
                    if rs is not None:
                        summary["requests_sent"] += 1
                        cookie_patch.extend(rs["cookie_shapes"])
                        for ek in _detect_error_kinds(rs["body"]):
                            if ek not in error_kinds:
                                error_kinds.append(ek)
                        if is_reflected:
                            ue = _extract_unescaped_special_chars(rs["body"])
                            if ue:
                                unescaped_map[p] = ue

                if is_reflected and summary["requests_sent"] < MAX_D0_TOTAL_REQUESTS:
                    ma = dict(base_map, **{p: _MARKER_ARITH})
                    ra = _send_anonymous_d0_probe(
                        sess, rundir=rundir, log_path=log_path, target_origin=target_origin, scope_kw=scope_kw,
                        method=method, base_url=raw_url, encoding=encoding, params_map=ma, phase=f"arith:{p}",
                    )
                    if ra is not None:
                        summary["requests_sent"] += 1
                        if any(
                            prod in ra["body"] and expr not in ra["body"] and prod not in r1["body"]
                            for prod, expr in _ARITH_PROBES
                        ):
                            arith_params.append(p)

            if not actually_tested:
                _bump_skip("d0_budget_cap_reached" if summary["requests_sent"] >= MAX_D0_TOTAL_REQUESTS else "probe_failed")
                continue

            cf_patch[ep_key] = {
                "method": method,
                "path": path,
                "tested_params": actually_tested,
                "reflects": reflects,
                "unescaped_chars": unescaped_map,
                "bimodal_params": bimodal_params,
                "arithmetic_eval_params": arith_params,
                "error_kinds": error_kinds,
                "source_ref": last_ref,
            }
            summary["fingerprinted_endpoints"] += 1
    finally:
        sess.close()

    if cf_patch or cookie_patch:
        state.update_site_blackboard(
            rundir,
            target_origin,
            {
                "carrier_fingerprints": cf_patch,
                "state_cookies": cookie_patch,
            },
        )
    return summary


run_d0_recon = run_d0_fingerprint
