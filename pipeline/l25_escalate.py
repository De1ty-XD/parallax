#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L2.5 分析进阶层：汇总单个任务的全部尝试，判定停止或升阶并回填后续任务交给 L2。"""
import json, os, re, sys, urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "mvp")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import agent as _agent, auth, authz_queue, checks, contracts, deep_verify  # noqa: E402
import evidence_assert, guard, l1_plan, parsers as _parsers, sec_tools, state, tools  # noqa: E402

STRONG_SIGNAL_KINDS = ("db_error", "template_error", "os_cli_output", "xml_parser_error", "status_length_diff", "waf_reachable", "derived_material", "d0_bimodal_carrier", "d0_reflected_carrier", "blackboard_xml_skeleton", "blackboard_state_auth")
_OS_CLI_OUTPUT_RE = re.compile(
    r"(?:(?:^|[\r\n>])\s*[dlcbps-][rwxstST-]{9}\s+\d+\s+[A-Za-z0-9_.-]+\s+[A-Za-z0-9_.-]+\s+\d+\s+|(?:^|[\r\n>])\s*(?:ls|stat|cat|ping|nslookup|dig|whois|grep|tar|chmod|chown|sh|bash|/bin/sh):\s+(?:cannot access|cannot stat|No such file|not found|syntax error|unexpected|invalid option|unknown host|Name or service not known)|(?:^|[\r\n>])\s*(?:/bin/)?(?:ba|da|z)?sh:\s+[^\r\n]{0,80}(?:command not found|not found|syntax error)|\bPING\s+\S+\s+\([^)]+\)\s+\d+(?:\(\d+\))?\s+bytes of data\b|\b\d+\s+packets transmitted,\s+\d+\s+(?:packets\s+)?received\b|is not recognized as an internal or external command|The system cannot find the (?:file|path) specified)",
    re.I,
)
_XML_PARSER_ERROR_RE = re.compile(r"(?:DOMDocument::loadXML|SimpleXMLElement::__construct|simplexml_load_(?:string|file)|SAXParseException|XMLStreamException|XmlException|System\.Xml\.|xml\.etree\.ElementTree\.ParseError|lxml\.etree\.XMLSyntaxError|ExpatError|Start tag expected,\s*'<' not found|Premature end of data in tag|EntityRef:\s*expecting ';'|xmlParseEntityRef)", re.I)
_OS_CLI_PIVOT_SOURCE_ATTACKS = frozenset({"path_traversal", "lfi", "sqli", "xss", "verbose_error", "ssti", "ssrf"})
_XML_ERR_PIVOT_SOURCE_ATTACKS = frozenset({"upload", "verbose_error", "sqli", "path_traversal", "lfi", "ssti", "xss"})
_DB_ERROR_RE = re.compile(r"(?:you have an error in your sql syntax|warning:\s*mysqli?_|unclosed quotation mark|ORA-\d{5}|SQLITE_ERROR|sqlite3?\.\w+Error|PostgreSQL.*ERROR|pg_query|SQLSTATE\[|ODBC SQL Server Driver|JDBC.*Exception)", re.I)
_TEMPLATE_ERROR_RE = re.compile(r"(?:jinja2\.(?:exceptions|Template)|TemplateNotFound|TemplateSyntaxError|UndefinedError|Twig_Error|mako\.exceptions|freemarker\.|thymeleaf|VelocityException|SyntaxError:\s*unexpected.*<%|\bERB::Util\b|\bActionView::Template::Error\b|\berb\b(?:[^\w\r\n]{1,24}|[^\r\n]{0,24}\b(?:template|syntax|compile|render|parse)\s+)\berror\b)", re.I)
_NON_FOCUS_DETERMINISTIC_ATTACKS = frozenset({"jwt_alg_none", "missing_headers", "cookie_flags", "cors", "dir_listing", "credential_in_asset", "token_storage", "sensitive_file", "verbose_error"})
_DERIVED_MATERIAL_AUTH_FAILURES = frozenset({"auth_enforced", "session_not_attached", "auth_setup_failed", "forbidden", "authentication_required"})
_JWT_TOKEN_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")

_PIVOT_XXE_REQ_RE = re.compile(r"<!doctype\b[^>]*<!entity\b|<!entity\b[^>]*system\b", re.I | re.S)
_PIVOT_CMDI_REQ_RE = re.compile(r"(?:;|\|\||\|&&|&&|\||`|\$\(|\r|\n|%0[ad]|%3b|%7c|%60)", re.I)
_PIVOT_SSTI_REQ_RE = re.compile(r"(?:\{\{|\$\{|#\{|<%=)\s*\d{1,6}\s*[+\-*]\s*\d{1,6}\s*(?:\}\}|\}|%>)", re.I)
_PIVOT_SQLI_REQ_RE = re.compile(r"(?:['\"]\s*(?:or|and|union)\b|\bunion\s+(?:all\s+)?select\b|\b(?:sqlite_version|@@version)\s*\(|['\"](?:\s*--|\s*#))", re.I)
_PIVOT_SSRF_REQ_RE = re.compile(r"(?:(?:https?|file|gopher|dict)://|169\.254\.169\.254|metadata\.google\.internal)", re.I)
_PIVOT_TRAV_REQ_RE = re.compile(r"(?:\.\./|\.\.\\|%2e%2e|file://|php://|/etc/passwd|/etc/hosts|win\.ini)", re.I)
_PIVOT_STATIC_ASSET_SKIP_RE = re.compile(r"\.(?:css|png|jpg|jpeg|gif|ico|svg|webp|woff2?|ttf|eot|js|mjs|map)\Z", re.I)
_PIVOT_SPEC_LIST = (("xxe", "xxe", _PIVOT_XXE_REQ_RE), ("cmdi", "cmdi", _PIVOT_CMDI_REQ_RE), ("ssti", "ssti", _PIVOT_SSTI_REQ_RE), ("sqli", "sqli", _PIVOT_SQLI_REQ_RE), ("ssrf", "ssrf", _PIVOT_SSRF_REQ_RE), ("path_traversal", "file_read", _PIVOT_TRAV_REQ_RE))
_PIVOT_INHERIT_KEYS = ("anonymous", "identity_id", "pin_session", "requires_auth", "identity_requirement", "auth_requirement", "requirements", "focus_params", "support_endpoints", "request_contract", "target_affinity")
_PARTIAL_FLAG_PREFIX_RE = re.compile(r"\b(?:flag|ctf|key)\{[A-Za-z0-9_@!?.:\-]{4,64}", re.I)

MAX_ESCALATIONS = int(os.environ.get("FX_L25_MAX_ESCALATIONS", "8"))
MAX_DISCOVERED_ROUTE_TASKS = int(os.environ.get("FX_L25_MAX_DISCOVERED_TASKS", "12"))
_ESCALATE_PRIORITY = {"auth_bypass": 0, "jwt_alg_none": 1, "func_authz": 2, "config_disclosure": 3, "sensitive_file": 3, "dir_listing": 4, "unauth_access": 5, "idor": 6, "stale_session": 6, "sqli": 7, "ssrf": 8, "path_traversal": 9, "lfi": 9, "cmdi": 10, "xss": 11, "csrf": 11, "mass_assignment": 11, "ssti": 12, "xxe": 12, "weak_reset_token": 13, "cookie_flags": 14, "verbose_error": 14, "token_storage": 14}
_CTF_EXTRACT_ATTACKS = frozenset({"lfi", "path_traversal", "sqli", "ssti", "cmdi", "xxe", "ssrf", "auth_bypass"})
_P1_SPECIALIST_GRACE_ATTACKS = frozenset({"sqli", "ssti", "cmdi", "xxe", "auth_bypass"})
_ESCALATE_INHERIT_KEYS = ("anonymous", "identity_id", "pin_session", "requires_auth", "identity_requirement", "auth_requirement", "requirements", "identity_contrast", "requires_contrast", "invariant", "invariant_spec", "readback_url", "primitive", "focus_params", "support_endpoints", "required_controls", "request_contract", "target_affinity", "_confirmed_vector", "_confirmed_param", "_confirmed_sep")
_SERVER_STATUS_NOISE_PATHS = frozenset({"/server-status", "/server-info", "/nginx_status", "/stub_status"})
_DOTFILE_403_NOISE_NAMES = frozenset({".hta", ".htaccess", ".htpasswd"})
_LOG_RECORDS_CACHE: dict[str, tuple[tuple[int, int], list[tuple[int, dict]]]] = {}
_dedupe_refs = state.dedupe_str_list
_safe_nonneg_int = state.safe_nonneg_int


def _quiet_call(fn, *args, **kw):
    try:
        return fn(*args, **kw)
    except Exception:  # noqa: BLE001
        return None


def _safe_qsl(qs: str) -> list[tuple[str, str]]:
    try:
        return urllib.parse.parse_qsl(qs, keep_blank_values=True) if qs else []
    except ValueError:
        return []


def _env_flag(name: str, default: str = "1") -> bool:
    return os.environ.get(name, default).strip() != "0"


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        raw = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        raw = default
    return max(lo, min(hi, raw))


def _norm_method(m) -> str:
    mu = str(m or "GET").strip().upper()
    return "GET" if mu == "VIEW" else mu


_norm_path = lambda u: (contracts.url_path(u) or "/").rstrip("/") or "/"
_allow_verify_script = lambda p: os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() != "0" and (p == "ctf" or os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() == "1")
focus_escalation_enabled = lambda: _env_flag("FX_FOCUS_ESCALATION")
cross_attack_pivot_enabled = lambda: _env_flag("FX_L25_CROSS_ATTACK_PIVOT")
os_cli_signal_enabled = lambda: _env_flag("FX_L25_OS_CLI_SIGNAL")
xml_err_signal_enabled = lambda: _env_flag("FX_L25_XML_ERR_SIGNAL")
adaptive_blind_extract_enabled = lambda: _env_flag("FX_ADAPTIVE_BLIND_EXTRACT")
carrier_focus_enabled = lambda: _env_flag("FX_L25_CARRIER_FOCUS")
_max_cross_attack_pivots = lambda: _env_int("FX_L25_MAX_PIVOTS", 2, 0, 4)
_focus_round_budget = lambda: _env_int("FX_FOCUS_ROUNDS", 16, 4, 25)
_max_esc_subrounds = lambda: _env_int("FX_L25_MAX_ROUNDS", 3, 1, 5)


def _copy_inherit_keys(src: dict, dst: dict, keys: tuple[str, ...], *, skip: tuple[str, ...] = ()) -> None:
    for key in keys:
        if key not in skip and key in src and src[key] is not None:
            val = src[key]
            dst[key] = list(val) if isinstance(val, list) else (dict(val) if isinstance(val, dict) else val)


def _cached_jsonl_records(abs_p: str) -> list[tuple[int, dict]]:
    try:
        st = os.stat(abs_p)
    except OSError:
        return []
    sig = (st.st_mtime_ns, st.st_size)
    hit = _LOG_RECORDS_CACHE.get(abs_p)
    if hit is not None and hit[0] == sig:
        return hit[1]
    rows = state.read_jsonl_with_lineno(abs_p)
    if len(_LOG_RECORDS_CACHE) >= 32:
        _LOG_RECORDS_CACHE.clear()
    _LOG_RECORDS_CACHE[abs_p] = (sig, rows)
    return rows


def _l0_page_matches_re(rundir: str, origin: str, path: str, rx) -> bool:
    if not rundir or not origin or not path:
        return False
    logs_dir = os.path.abspath(os.path.join(rundir, "logs"))
    if not os.path.isdir(logs_dir):
        return False
    norm_p = (path or "/").rstrip("/") or "/"
    try:
        l0_files = sorted(fn for fn in os.listdir(logs_dir) if fn.startswith("l0-") and fn.endswith(".jsonl"))[:2]
    except OSError:
        return False
    for fn in l0_files:
        abs_p = os.path.abspath(os.path.join(logs_dir, fn))
        if not abs_p.startswith(logs_dir + os.sep):
            continue
        for _ln, rec in _cached_jsonl_records(abs_p):
            if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            rec_m = _norm_method(rec.get("method") or _rec_request_parts(rec)[0].get("method") or "GET")
            rec_u = str(rec.get("url") or "").strip()
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            if (
                rec_m == "GET" and rec_u and contracts.url_origin(rec_u) == origin
                and _norm_path(rec_u) == norm_p and not urllib.parse.urlsplit(rec_u).query
                and ev_body and rx.search(ev_body)
            ):
                return True
    return False


def _collect_task_l2_logs(rundir: str, task_id: str, attempts=None) -> list[tuple[str, str]]:
    if not rundir or not task_id:
        return []
    logs_dir = os.path.abspath(os.path.join(rundir, "logs"))
    if not os.path.isdir(logs_dir):
        return []
    found, seen = [], set()

    def _add(rel_fn: str):
        base = os.path.basename(str(rel_fn or "").strip())
        abs_p = os.path.abspath(os.path.join(logs_dir, base)) if (base and base.endswith(".jsonl")) else ""
        if abs_p and abs_p.startswith(logs_dir + os.sep) and os.path.isfile(abs_p) and abs_p not in seen:
            seen.add(abs_p)
            found.append((base, abs_p))

    prefix = f"l2-{task_id}-"
    try:
        matched = [fn for fn in os.listdir(logs_dir) if fn.startswith(prefix) and fn.endswith(".jsonl") and len(fn) > len(prefix) and fn[len(prefix)].isdigit()]
        matched.sort(key=lambda fn: os.path.getmtime(os.path.join(logs_dir, fn)), reverse=True)
        for fn in matched[:3]:
            _add(fn)
    except OSError:
        pass
    for a in (attempts or ()):
        ref = _attempt_ref(a) if isinstance(a, dict) else ""
        if not ref:
            continue
        parsed_ref = state.parse_evidence_ref(ref)
        raw_p = parsed_ref[0] if parsed_ref else ref.split("#", 1)[0].strip()
        if raw_p.startswith(f"logs/{prefix}") and raw_p[5 + len(prefix):][:1].isdigit():
            _add(raw_p[5:])
    return found[:4]


def _extract_observed_known_paths(rundir: str, task: dict, attempts=None) -> list[str]:
    if not rundir or not isinstance(task, dict):
        return []
    tid, ep = str(task.get("task_id") or "").strip(), str(task.get("endpoint") or "").strip()
    task_origin, task_path = contracts.url_origin(ep), _norm_path(ep)
    if not tid or not task_origin:
        return []
    out: list[str] = []
    for _fn, abs_p in _collect_task_l2_logs(rundir, tid, attempts):
        for _ln, rec in _cached_jsonl_records(abs_p):
            if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            rec_m = _norm_method(rec.get("method") or _rec_request_parts(rec)[0].get("method") or "GET")
            rec_u = str(rec.get("url") or "").strip()
            st = contracts.extract_audit_status(rec)
            if rec_m != "GET" or not rec_u or contracts.url_origin(rec_u) != task_origin or not (isinstance(st, int) and 200 <= st < 300):
                continue
            rp = _norm_path(rec_u)
            if rp == task_path or _PIVOT_STATIC_ASSET_SKIP_RE.search(rp):
                continue
            rh = _parse_json_dict_head(rec.get("result_head"))
            ct = str(rh.get("content_type") or "").split(";", 1)[0].strip().lower()
            is_useful = "xml" in ct or "json" in ct or ct.startswith("text/plain") or rp.lower().endswith((".xml", ".xsd", ".wsdl", ".json", ".txt", ".yaml", ".yml"))
            if is_useful and not ("html" in ct and not ct.startswith("text/plain")) and rp not in out:
                out.append(rp)
                if len(out) >= 6:
                    return out
    return out


def _strip_multipart_framing(text: str) -> str:
    if not isinstance(text, str) or "Content-Disposition:" not in text:
        return text
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].lstrip().startswith("--") or len(lines[0].strip()) < 4:
        return text
    boundary_prefix, body_vals, in_headers = lines[0].strip(), [], False
    for ln in lines:
        s = ln.strip()
        if s.startswith(boundary_prefix):
            in_headers = True
        elif in_headers:
            if s == "":
                in_headers = False
        elif ln:
            body_vals.append(ln)
    return " ".join(body_vals)


def _rec_request_parts(rec: dict) -> tuple[dict, list[str], list[str], str]:
    rec_u, raw_args = str(rec.get("url") or ""), rec.get("args")
    args_d = raw_args if isinstance(raw_args, dict) else _parse_json_dict_head(raw_args)
    raw_parts, clean_parts = [], []
    if rec_u:
        raw_parts.append(rec_u)
        clean_parts.append(rec_u)
        dec_u = _quiet_call(urllib.parse.unquote_plus, rec_u)
        if isinstance(dec_u, str) and dec_u != rec_u:
            raw_parts.append(dec_u)
            clean_parts.append(dec_u)
    for k in ("data", "body", "json", "params", "files"):
        v = args_d.get(k)
        if isinstance(v, str) and v:
            raw_parts.append(v)
            clean_parts.append(_strip_multipart_framing(v))
        elif isinstance(v, (dict, list)) and v:
            s_v = _quiet_call(json.dumps, v, ensure_ascii=False)
            if isinstance(s_v, str):
                raw_parts.append(s_v)
                clean_parts.append(s_v)
    return args_d, raw_parts, clean_parts, json.dumps(args_d or {"url": rec_u}, ensure_ascii=False)


def _extract_param_value_parts(rec_u: str, args_d: dict) -> list[str]:
    vals = [qv for _qk, qv in _safe_qsl(_quiet_call(lambda: urllib.parse.urlsplit(rec_u).query) or "") if isinstance(qv, str) and qv] if (isinstance(rec_u, str) and "?" in rec_u) else []

    def _collect(node, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            vals.append(str(node))
        elif isinstance(node, str) and node:
            cleaned = _strip_multipart_framing(node)
            s_clean = cleaned.strip()
            if (s_clean.startswith("{") and s_clean.endswith("}")) or (s_clean.startswith("[") and s_clean.endswith("]")):
                parsed_j = _quiet_call(json.loads, s_clean)
                if isinstance(parsed_j, (dict, list)):
                    return _collect(parsed_j, depth + 1)
            if "=" in s_clean and not s_clean.lstrip().startswith("<") and "\n" not in s_clean and ("&" in s_clean or re.match(r"\A[A-Za-z0-9_.\-\[\]]+=", s_clean)):
                f_pairs = _safe_qsl(s_clean)
                if f_pairs:
                    vals.extend(fv for _fk, fv in f_pairs if isinstance(fv, str) and fv)
                    return
            vals.append(cleaned)
            if "%" in cleaned:
                unq = _quiet_call(urllib.parse.unquote_plus, cleaned)
                if isinstance(unq, str) and unq != cleaned:
                    vals.append(unq)
        elif isinstance(node, dict):
            for vv in node.values():
                _collect(vv, depth + 1)
        elif isinstance(node, list):
            for vv in node[:16]:
                _collect(vv, depth + 1)

    if isinstance(args_d, dict):
        for k in ("data", "body", "json", "params", "files"):
            if k in args_d:
                _collect(args_d.get(k))
    return vals


def _parts_match_pivot_spec(alt_atk: str, req_rx, raw_parts: list[str], clean_parts: list[str], param_vals: list[str] | None = None) -> bool:
    targets = raw_parts if alt_atk == "xxe" else ((param_vals if param_vals is not None else clean_parts[1:]) if alt_atk in ("ssrf", "sqli", "ssti") else clean_parts)
    return any(bool(req_rx.search(p)) for p in targets if isinstance(p, str) and p)


def _rec_has_body_or_truncated(rec: dict, args_d: dict) -> bool:
    if rec.get("args_truncated") is True or any(bool(args_d.get(bk)) for bk in ("data", "body", "json", "files")):
        return True
    raw_args = rec.get("args")
    if isinstance(raw_args, str) and raw_args.strip() and not args_d:
        try:
            return not isinstance(json.loads(raw_args), dict)
        except ValueError:
            return True
    return False


def _detect_dynamic_log_signal(
    rundir: str, task: dict, attempts, rx, *, enabled: bool, extra_statuses: tuple[int, ...] = (),
) -> tuple[str, str] | None:
    if not enabled or not rundir or not isinstance(task, dict):
        return None
    tid, ep = str(task.get("task_id") or "").strip(), str(task.get("endpoint") or "").strip()
    task_method, task_origin, task_path = _norm_method(task.get("method")), contracts.url_origin(ep), _norm_path(ep)
    logs = _collect_task_l2_logs(rundir, tid, attempts) if (tid and ep and task_origin) else []
    if not logs:
        return None
    baseline_hit, candidate_hit = False, None
    for rel_fn, abs_p in logs:
        for lineno, rec in _cached_jsonl_records(abs_p):
            if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            args_d, _rp, _cp, _aj = _rec_request_parts(rec)
            rec_m = str(rec.get("method") or args_d.get("method") or "GET").strip().upper()
            rec_u = str(rec.get("url") or args_d.get("url") or "").strip()
            st = contracts.extract_audit_status(rec)
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            if (
                not rec_u or rec_m != task_method or contracts.url_origin(rec_u) != task_origin
                or _norm_path(rec_u) != task_path or not ev_body
                or not (isinstance(st, int) and (200 <= st < 300 or st in extra_statuses))
            ):
                continue
            q_pairs = _safe_qsl(_quiet_call(lambda: urllib.parse.urlsplit(rec_u).query) or "")
            has_input = any(str(v or "").strip() for _k, v in q_pairs) or _rec_has_body_or_truncated(rec, args_d)
            m = rx.search(ev_body)
            if not has_input:
                if m:
                    baseline_hit = True
            elif m and candidate_hit is None:
                candidate_hit = (re.sub(r"\s+", " ", m.group(0)).strip()[:80], f"log:logs/{rel_fn}#L{lineno}")
    if baseline_hit or candidate_hit is None or _l0_page_matches_re(rundir, task_origin, task_path, rx):
        return None
    return candidate_hit


_detect_dynamic_os_cli_output = lambda rundir, task, attempts=None: _detect_dynamic_log_signal(rundir, task, attempts, _OS_CLI_OUTPUT_RE, enabled=os_cli_signal_enabled())
_detect_dynamic_xml_parser_error = lambda rundir, task, attempts=None: _detect_dynamic_log_signal(rundir, task, attempts, _XML_PARSER_ERROR_RE, enabled=xml_err_signal_enabled(), extra_statuses=(400, 415, 422, 500))


def _parse_json_dict_head(raw_val) -> dict:
    if isinstance(raw_val, dict):
        return raw_val
    if not isinstance(raw_val, str) or not raw_val.lstrip().startswith("{"):
        return {}
    s = raw_val.strip()
    s = s[: -len("…[TRUNCATED]")] if s.endswith("…[TRUNCATED]") else s
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def _extract_ssti_eval_pairs_from_record(args_json: str, ev_body: str, baseline_body: str, rundir: str, origin: str, path: str) -> list[tuple[str, int]]:
    if not isinstance(ev_body, str) or not ev_body:
        return []
    parsed = _parse_json_dict_head(args_json)
    if not parsed:
        return []
    out: list[tuple[str, int]] = []
    for txt in _extract_param_value_parts(str(parsed.get("url") or ""), parsed):
        for m in evidence_assert._TEMPLATE_ARITH_RE.finditer(txt):
            left, op, right = int(m.group(1)), m.group(2), int(m.group(3))
            val = left + right if op == "+" else (left - right if op == "-" else left * right)
            raw_expr = m.group(0)
            if raw_expr in ev_body:
                continue
            val_rx = re.compile(r"(?<![\w.])%s(?![\w.])" % re.escape(str(val)))
            if val_rx.search(ev_body) and not (baseline_body and val_rx.search(baseline_body)) and not _l0_page_matches_re(rundir, origin, path, val_rx):
                pair = (raw_expr.strip(), val)
                if pair not in out:
                    out.append(pair)
    return out


def _build_t3_hit(
    attack: str, method: str, reason: str, sref: str, url: str, resp_short: str,
    ident: str, verdict: dict | None, *, body=None, direct_t3: bool = True, confirmed_param: str = "",
) -> dict:
    v = verdict if isinstance(verdict, dict) else {}
    hit = {
        "attack": attack, "method": method, "reason": reason, "source_ref": sref,
        "direct_t3_finding": direct_t3, "request": {"method": method, "url": url, "body": body},
        "response_short": resp_short, "identity_used": ident, "proposition": dict(v.get("proposition") or {}),
    }
    if confirmed_param:
        hit["confirmed_param"] = confirmed_param
    if v.get("ctf_flag_matched"):
        hit["ctf_flag_matched"] = True
        hit["ctf_flag_value"] = str(v.get("ctf_flag_value") or "")
    return hit


def _scan_check_tool_cross_t3(
    rundir: str, task: dict, check_records: list[tuple[str, int, dict, dict, dict, str]],
    *, allow_same_attack: bool = False, profile: str = "blackbox", flag_regex: str | None = None,
) -> dict | None:
    cur_atk, ep = str(task.get("attack") or "").strip().lower(), str(task.get("endpoint") or "").strip()
    task_origin, task_path = contracts.url_origin(ep), _norm_path(ep)
    if not ep or not task_origin:
        return None
    base_ctx = {"profile": profile, **({"flag_regex": flag_regex} if flag_regex else {})}

    for rel_fn, lineno, rec, args_d, rh_d, rh_str in check_records:
        tname = str(rec.get("tool") or "").strip()
        sref, ident = f"log:logs/{rel_fn}#L{lineno}", str(rec.get("identity_used") or "anonymous")
        tool_u = str(rh_d.get("url") or rec.get("url") or args_d.get("url") or "").strip()

        if tname in ("check_ssti", "check_cors"):
            tgt_atk = "ssti" if tname == "check_ssti" else "cors"
            if (cur_atk == tgt_atk) != allow_same_attack:
                continue
            if not tool_u or contracts.url_origin(tool_u) != task_origin or _norm_path(tool_u) != task_path:
                continue
            if tname == "check_ssti":
                vuln_list = rh_d.get("vulnerable") if rh_d.get("verdict") == "bad" else None
                h0 = next((x for x in (vuln_list or ()) if isinstance(x, dict)), None) if isinstance(vuln_list, list) else None
                if not isinstance(h0, dict):
                    continue
                p_name = str(h0.get("param") or "").strip()
                payloads = h0.get("payloads") if isinstance(h0.get("payloads"), list) else []
                expected = h0.get("expected") if isinstance(h0.get("expected"), list) else []
                if not p_name or len(payloads) < 2 or len(expected) < 2:
                    continue
                exp0, exp1, pl0 = str(expected[0] or "").strip(), str(expected[1] or "").strip(), str(payloads[0] or "").strip()
                if not exp0 or not exp1 or exp0 == exp1 or not pl0:
                    continue
                if any(_l0_page_matches_re(rundir, task_origin, task_path, re.compile(r"(?<![\w.])%s(?![\w.])" % re.escape(ev_n))) for ev_n in (exp0, exp1)):
                    continue
                synth_args = json.dumps({"method": "GET", "url": tool_u, "params": {p_name: pl0}}, ensure_ascii=False)
                v = evidence_assert.assess_evidence("ssti", f"ssti_dual_eval:{exp0}/{exp1}", synth_args, 200, rh_str, context=dict(base_ctx))
                if not (isinstance(v, dict) and v.get("passed") is True and v.get("tier") == evidence_assert.TIER_T3):
                    continue
                reason = f"check_ssti 双组独立乘积求值确认：参数 {p_name}（{str(h0.get('engine') or 'template').strip()}，{exp0}/{exp1}）"[:180]
                q_url = f"{tool_u}{'&' if '?' in tool_u else '?'}{urllib.parse.urlencode({p_name: pl0})}"
                return _build_t3_hit("ssti", "GET", reason, sref, q_url, f"200 · {str(rh_d.get('conclusion') or reason)[:180]}", ident, v, confirmed_param=p_name)

            if rh_d.get("verdict") not in ("cors_reflected_with_credentials", "cors_wildcard_with_credentials"):
                continue
            acac_v = "true" if rh_d.get("credentials_allowed") is True else str(rh_d.get("access_control_allow_credentials") or "")
            cors_rh = json.dumps({"cors": {"access-control-allow-origin": str(rh_d.get("acao") or ""), "access-control-allow-credentials": acac_v}}, ensure_ascii=False)
            v = evidence_assert.assess_evidence("cors", "", json.dumps({"method": "GET", "url": tool_u}), 200, cors_rh, context=dict(base_ctx))
            if not (isinstance(v, dict) and v.get("passed") is True and v.get("tier") == evidence_assert.TIER_T3):
                continue
            reason = str(rh_d.get("conclusion") or v.get("reason") or "check_cors 双源反射带凭据确认")[:180]
            return _build_t3_hit("cors", "GET", reason, sref, tool_u, f"200 · {reason[:180]}", ident, v)

        elif tname == "check_jwt" and not allow_same_attack:
            if (tool_u and contracts.url_origin(tool_u) != task_origin) or rh_d.get("verdict") != "bad":
                continue
            issues = rh_d.get("issues") if isinstance(rh_d.get("issues"), list) else []
            crit_items = {str(it.get("item") or "") for it in issues if isinstance(it, dict) and it.get("severity") in ("critical", "high")}
            if not crit_items:
                continue
            ws = rh_d.get("weak_secret")
            if isinstance(ws, str) and ws.strip() and not ws.strip().startswith("<"):
                try:
                    state.record_derived_artifact(rundir, {"kind": "jwt_secret", "name": "jwt_hs_secret", "value": ws.strip(), "origin": ep, "source_ref": sref})
                except Exception:  # noqa: BLE001
                    pass
            if "alg_none" in crit_items and cur_atk != "jwt_alg_none":
                return {"attack": "jwt_alg_none", "reason": str(rh_d.get("conclusion") or "check_jwt 检出 alg=none 令牌支持候选")[:180], "source_ref": sref, "direct_t3_finding": False}
            if (crit_items & {"weak_hs_secret", "leaked_hs_secret"}) and cur_atk not in ("auth_bypass", "jwt_alg_none"):
                return {"attack": "auth_bypass", "reason": str(rh_d.get("conclusion") or "check_jwt 离线爆破命中 HS 签名密钥")[:180], "source_ref": sref, "direct_t3_finding": False}
    return None


def _scan_task_cross_attack_t3(
    rundir: str, task: dict, attempts=None, *, profile: str = "blackbox", flag_regex: str | None = None,
) -> dict | None:
    if not rundir or not isinstance(task, dict):
        return None
    tid, cur_atk = str(task.get("task_id") or "").strip(), str(task.get("attack") or "").strip().lower()
    ep, task_method = str(task.get("endpoint") or "").strip(), _norm_method(task.get("method"))
    task_origin, task_path = contracts.url_origin(ep), _norm_path(ep)
    logs = _collect_task_l2_logs(rundir, tid, attempts) if (tid and ep and task_origin) else []
    if not logs:
        return None

    records, check_records, baseline_rec = [], [], None
    for rel_fn, abs_p in logs:
        for lineno, rec in _cached_jsonl_records(abs_p):
            if rec.get("event") != "tool_call":
                continue
            tname = rec.get("tool")
            if tname in ("check_ssti", "check_jwt", "check_cors"):
                if rec.get("ok") is True:
                    args_d, _rp, _cp, _aj = _rec_request_parts(rec)
                    rh_raw = rec.get("result_head")
                    rh_d = _parse_json_dict_head(rh_raw)
                    if rh_d:
                        check_records.append((rel_fn, lineno, rec, args_d, rh_d, rh_raw if isinstance(rh_raw, str) else json.dumps(rh_d, ensure_ascii=False)))
                continue
            if tname != "http_request":
                continue
            args_d, raw_parts, clean_parts, args_json = _rec_request_parts(rec)
            rec_m = str(rec.get("method") or args_d.get("method") or "GET").strip().upper()
            rec_u = str(rec.get("url") or args_d.get("url") or "").strip()
            st = contracts.extract_audit_status(rec)
            if not rec_u or rec_m != task_method or contracts.url_origin(rec_u) != task_origin or _norm_path(rec_u) != task_path or not (isinstance(st, int) and 200 <= st < 300):
                continue
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            rh_raw = rec.get("result_head")
            rh_str = rh_raw if isinstance(rh_raw, str) else (json.dumps(rh_raw, ensure_ascii=False) if isinstance(rh_raw, dict) else "{}")
            if not ev_body and isinstance(rh_raw, str) and rh_raw.lstrip().startswith("{"):
                rh_d = _parse_json_dict_head(rh_raw)
                if isinstance(rh_d.get("body_head"), str):
                    ev_body = rh_d["body_head"]
            if not ev_body:
                continue
            param_vals = _extract_param_value_parts(rec_u, args_d)
            entry = (rel_fn, lineno, rec, st, ev_body, raw_parts, clean_parts, param_vals, args_json, rh_str)
            records.append(entry)
            if baseline_rec is None and not any(_parts_match_pivot_spec(a_k, rx, raw_parts, clean_parts, param_vals) for a_k, _ak, rx in _PIVOT_SPEC_LIST):
                baseline_rec = entry

    if check_records:
        chk_hit = _scan_check_tool_cross_t3(rundir, task, check_records, allow_same_attack=False, profile=profile, flag_regex=flag_regex)
        if chk_hit is not None and chk_hit.get("direct_t3_finding") is True:
            return chk_hit

    baseline_t3_cache: dict[str, bool] = {}
    base_body_str = baseline_rec[4] if baseline_rec is not None else ""
    base_eval_ctx = {"profile": profile, **({"flag_regex": flag_regex} if flag_regex else {})}

    def _is_baseline_t3(assess_kind: str) -> bool:
        if baseline_rec is None:
            return False
        if assess_kind not in baseline_t3_cache:
            try:
                bv = evidence_assert.assess_evidence(assess_kind, baseline_rec[4], baseline_rec[8], baseline_rec[3], baseline_rec[9], context=dict(base_eval_ctx))
                baseline_t3_cache[assess_kind] = bool(isinstance(bv, dict) and bv.get("passed") is True and bv.get("supported") is True and bv.get("tier") == evidence_assert.TIER_T3)
            except Exception:  # noqa: BLE001
                baseline_t3_cache[assess_kind] = False
        return baseline_t3_cache[assess_kind]

    distinct_ssti_evals: list[tuple[str, int]] = []
    for _rfn, _lno, _rc, _st, ev_b, _rp, _cp, p_vals, a_json, _rhs in records:
        if _parts_match_pivot_spec("ssti", _PIVOT_SSTI_REQ_RE, _rp, _cp, p_vals):
            for pair in _extract_ssti_eval_pairs_from_record(a_json, ev_b, base_body_str, rundir, task_origin, task_path):
                if all(pair[0] != ex and pair[1] != ev_v for ex, ev_v in distinct_ssti_evals):
                    distinct_ssti_evals.append(pair)

    for rel_fn, lineno, rec, st, ev_body, raw_parts, clean_parts, param_vals, args_json, rh_str in records:
        primary_atk, primary_reason, primary_verdict, direct_t3 = None, "", None, True
        for cand_atk, assess_kind, req_rx in _PIVOT_SPEC_LIST:
            if not _parts_match_pivot_spec(cand_atk, req_rx, raw_parts, clean_parts, param_vals) or _is_baseline_t3(assess_kind):
                continue
            ctx_eval = dict(base_eval_ctx, **({"differential": {"baseline": {"status": 200, "body": base_body_str}}} if base_body_str else {}))
            try:
                v = evidence_assert.assess_evidence(assess_kind, ev_body, args_json, st, rh_str, context=ctx_eval)
            except Exception:  # noqa: BLE001
                continue
            if isinstance(v, dict) and v.get("passed") is True and v.get("supported") is True and v.get("tier") == evidence_assert.TIER_T3:
                if cand_atk == "ssti":
                    rec_pairs = _extract_ssti_eval_pairs_from_record(args_json, ev_body, base_body_str, rundir, task_origin, task_path)
                    has_cfg_secret = bool(re.search(r"(?:\{\{|\$\{)\s*config", str(args_json or "")) and re.search(r"\bSECRET_KEY\s*=", ev_body, re.I))
                    if not has_cfg_secret:
                        if len(distinct_ssti_evals) >= 2 and rec_pairs:
                            direct_t3 = True
                        elif len(rec_pairs) == 1 and abs(rec_pairs[0][1]) >= 100:
                            direct_t3 = False
                        else:
                            continue
                primary_atk, primary_verdict = cand_atk, v
                primary_reason = str(v.get("reason") or f"审计日志命中 {cand_atk} 严格 T3 证据")[:180]
                break
        if primary_atk is None or primary_atk == cur_atk or (primary_atk == "path_traversal" and cur_atk in ("lfi", "path_traversal")):
            continue
        a_obj = _parse_json_dict_head(args_json)
        req_body = next((a_obj.get(bk) for bk in ("data", "body", "json") if a_obj.get(bk) is not None), None)
        return _build_t3_hit(
            primary_atk, task_method, primary_reason, f"log:logs/{rel_fn}#L{lineno}",
            str(rec.get("url") or "").strip() or ep, f"{st} · {re.sub(r'\\s+', ' ', ev_body).strip()[:180]}",
            str(rec.get("identity_used") or "anonymous"), primary_verdict, body=req_body, direct_t3=direct_t3,
        )

    if check_records:
        chk_sig = _scan_check_tool_cross_t3(rundir, task, check_records, allow_same_attack=False, profile=profile, flag_regex=flag_regex)
        if chk_sig is not None:
            return chk_sig

    if cur_atk in _OS_CLI_PIVOT_SOURCE_ATTACKS and os_cli_signal_enabled():
        cli_hit = _detect_dynamic_os_cli_output(rundir, task, attempts)
        if cli_hit is not None:
            return {"attack": "cmdi", "reason": f"带参响应动态出现非基线 OS CLI 输出/报错（{cli_hit[0][:60]}）", "source_ref": cli_hit[1], "direct_t3_finding": False}
    if cur_atk in _XML_ERR_PIVOT_SOURCE_ATTACKS and xml_err_signal_enabled():
        rc_t = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        if task_method in ("POST", "PUT", "PATCH") or rc_t.get("query_params") or rc_t.get("body_params") or rc_t.get("has_file_input") or urllib.parse.urlsplit(ep).query:
            xml_hit = _detect_dynamic_xml_parser_error(rundir, task, attempts)
            if xml_hit is not None:
                return {"attack": "xxe", "reason": f"带载响应动态出现非基线 XML 解析器报错（{xml_hit[0][:60]}）", "source_ref": xml_hit[1], "direct_t3_finding": False}
    return None


def _commit_cross_attack_t3_finding(rundir: str, parent_task: dict, hit: dict, target_task_id: str) -> tuple[bool, str]:
    if not rundir or not isinstance(parent_task, dict) or not isinstance(hit, dict):
        return False, "invalid_cross_t3_input"
    if hit.get("direct_t3_finding") is not True:
        return False, "not_direct_t3"
    alt_atk, sref = str(hit.get("attack") or "").strip().lower(), str(hit.get("source_ref") or "").strip()
    ep, eff_method = str(parent_task.get("endpoint") or "").strip(), _norm_method(hit.get("method") or parent_task.get("method"))
    if not alt_atk or not sref or not ep or not target_task_id:
        return False, "missing_cross_t3_fields"

    dedup_ep = l1_plan._query_dedup_key(ep, attack=alt_atk)
    for ef in (state.read(rundir, "l2_findings") or ()):
        if not isinstance(ef, dict):
            continue
        if ef.get("evidence_ref") == sref:
            return False, "evidence_ref_already_recorded"
        ef_atk = str(ef.get("attack") or "").strip().lower()
        if ef_atk == alt_atk and l1_plan._query_dedup_key(str(ef.get("endpoint") or ""), attack=ef_atk) == dedup_ep and (
            ef.get("tier") == evidence_assert.TIER_T3 or ef.get("assert_passed") is True
        ):
            return False, "attack_endpoint_already_confirmed"

    reason = str(hit.get("reason") or f"审计日志命中 {alt_atk} 严格 T3 证据").strip()[:220]
    ident = str(hit.get("identity_used") or "anonymous").strip() or "anonymous"
    req_d = hit.get("request") if isinstance(hit.get("request"), dict) else {}
    req_obj = {"method": str(req_d.get("method") or eff_method).upper(), "url": str(req_d.get("url") or ep), "body": req_d.get("body")}
    resp_short = str(hit.get("response_short") or f"200 · {reason}")[:220]
    prop = dict(hit.get("proposition") or {}) if isinstance(hit.get("proposition"), dict) else {}
    prop.update({"principal": ident, "action": eff_method, "resource": ep, "observed": str(prop.get("observed") or reason)})
    flag_val = str(hit.get("ctf_flag_value") or "").strip()
    flag_extra = {**({"ctf_flag_matched": True} if hit.get("ctf_flag_matched") else {}), **({"ctf_flag_value": flag_val} if flag_val else {})}
    ev_text = f"[跨类严格 T3 复审] {reason}" + (f"\n[CTF Flag] {flag_val}" if (flag_val and flag_val not in reason) else "")
    finding = {
        "task_id": str(target_task_id), "endpoint": ep, "attack": alt_atk,
        "source_task_id": str(parent_task.get("task_id") or ""), "source_task_attack": str(parent_task.get("attack") or ""),
        "title": f"{l1_plan.ATTACK_LABELS.get(alt_atk, alt_atk)}：{ep}（{reason[:80]}）"[:220],
        "model_evidence": ev_text[:600], "request": req_obj, "identity_used": ident, "response_short": resp_short,
        "evidence_ref": sref, "assert_passed": True, "assert_supported": True, "assert_reason": reason,
        "tier": evidence_assert.TIER_T3, "confidence": "confirmed", "proposition": prop, "missing": [], "outputs": {}, **flag_extra,
    }
    attempt = {
        "task_id": str(target_task_id), "attempt_no": 1, "identity_used": ident,
        "auth_presented": {"kind": "none", "header": None, "cookie_names": []}, "auth_signal": "unknown",
        "request": req_obj, "response_short": resp_short, "status": 200,
        "assert_passed": True, "assert_supported": True, "assert_tier": evidence_assert.TIER_T3,
        "assert_terminal": True, "assert_missing": [], "assert_proposition": prop, "assert_reason": reason,
        "endpoint_is_target": True, "authz_observation_in_scope": False, "waf_decision": "none",
        "endpoint_check": {"matched": True, "reason_code": "match"}, "waf_evidence": None,
        "assert_state": "passed", "primary_failure": "none", "counts_as_target_check": True,
        "evidence_ref": sref, "outputs": {}, "used_derived_token": False, "used_alg_none": False,
        "need_params": [hit["confirmed_param"]] if isinstance(hit.get("confirmed_param"), str) and hit.get("confirmed_param") else [],
        **flag_extra,
    }
    try:
        import l2_execute as _l2_exec
        ok_p, err_p = _l2_exec._persist_task_artifacts(rundir, finding, [attempt])
        return bool(ok_p), str(err_p or ("committed" if ok_p else "persist_failed"))
    except Exception as exc:  # noqa: BLE001
        return False, f"persist_exception:{type(exc).__name__}"


def _make_cross_attack_pivot_task(
    parent_task: dict, pivot_hit: dict, attempts=None, *, focus_rounds: int = 12, allow_verify_script: bool = False,
) -> tuple[dict, str]:
    alt_atk = str(pivot_hit["attack"]).strip().lower()
    method, endpoint = _norm_method(pivot_hit.get("method") or parent_task.get("method")), str(parent_task.get("endpoint") or "").strip()
    new_root = l1_plan._stable_id(method, endpoint, alt_atk)
    merged_need = list(_merge_need_params(attempts or []))
    for sp_k in (pivot_hit.get("discovered_params") or ()):
        if isinstance(sp_k, str) and sp_k and sp_k not in merged_need:
            merged_need.append(sp_k)
    c_param = str(pivot_hit.get("confirmed_param") or "").strip()
    if c_param and c_param not in merged_need:
        merged_need.insert(0, c_param)
    is_soft = bool(pivot_hit.get("soft_carrier_pivot"))
    out = {
        "task_id": f"{new_root}-piv1", "root_task_id": new_root, "parent_task_id": str(parent_task.get("task_id") or ""),
        "endpoint": endpoint, "method": method, "attack": alt_atk,
        "primitive": l1_plan.ATTACK_SPECS.get(alt_atk, {}).get("primitive") or "param_differential",
        "priority": 1, "tier": 0, "source": "cross_attack_pivot", "escalation_round": 1,
        "focus_escalation": True, "focus_rounds": max(1, min(15, int(focus_rounds or 12))),
        "allow_verify_script": bool(allow_verify_script),
        "reason": (f"L2.5 {'动态回显参数联动' if is_soft else '跨类严格 T3 证据'}派生（源自 {parent_task.get('attack')}）：{pivot_hit['reason']}")[:180],
        "escalation_hint": (
            f"上一轮同端点探测（{pivot_hit['source_ref']}）发现动态响应参数 {','.join(merged_need[:4])}（{pivot_hit['reason']}）。请直接对这些参数核验 {alt_atk}（优先调 check_ssti 或模板算术探针）。"
            if is_soft else f"上一轮同端点审计日志（{pivot_hit['source_ref']}）已命中 {alt_atk} 严格 T3 证据（{pivot_hit['reason']}）。请直接围绕 {alt_atk} 完成独立复现与深度验证，复用已知同源关联路径。"
        ),
        "need_params": merged_need, **({"focus_params": list(merged_need[:4])} if is_soft and merged_need else {}), "status": "pending",
    }
    _copy_inherit_keys(parent_task, out, _PIVOT_INHERIT_KEYS, skip=(("focus_params",) if (is_soft and merged_need) else ()))
    if c_param:
        cur_fp = list(out.get("focus_params") or [])
        if c_param not in cur_fp:
            out["focus_params"] = [c_param] + cur_fp
        out["_confirmed_param"] = c_param
    return out, new_root


def has_cross_attack_pivot_candidates(rundir: str, batch_tasks) -> bool:
    if not cross_attack_pivot_enabled() or _max_cross_attack_pivots() <= 0 or not rundir:
        return False
    existing_keys = {
        (str(t.get("method") or "GET").strip().upper(), l1_plan._query_dedup_key(t.get("endpoint"), attack=t.get("attack")), str(t.get("attack") or "").strip().lower())
        for t in (state.read(rundir, "l1") or ()) if isinstance(t, dict) and t.get("endpoint")
    }
    for t in (batch_tasks or ()):
        hit = _scan_task_cross_attack_t3(rundir, t) if isinstance(t, dict) else None
        if not hit or hit["attack"] in _NON_FOCUS_DETERMINISTIC_ATTACKS:
            continue
        m, ep, alt = _norm_method(hit.get("method") or t.get("method")), str(t.get("endpoint") or ""), hit["attack"]
        if (m, l1_plan._query_dedup_key(ep, attack=alt), alt) not in existing_keys:
            return True
    return False


def _detect_partial_blind_extract_progress(rundir: str, task: dict, attempts_for_task=()) -> str:
    if (
        not adaptive_blind_extract_enabled() or not isinstance(task, dict)
        or not bool(task.get("focus_extraction")) or bool(task.get("adaptive_extract_continued"))
        or str(task.get("attack") or "").strip().lower() not in _CTF_EXTRACT_ATTACKS
    ):
        return ""
    atts = list(attempts_for_task or ())
    if not atts and rundir and task.get("task_id"):
        atts = [a for a in (_quiet_call(state.read, rundir, "l2_attempts") or ()) if isinstance(a, dict) and a.get("task_id") == str(task["task_id"])]
    blobs = [_attempt_body_blob(a) for a in atts if isinstance(a, dict)]
    wm = _quiet_call(state.get_task_working_memory, rundir, state.root_task_id_of(task)) if rundir else None
    if isinstance(wm, dict):
        blobs.extend(wm[wk] for wk in ("notes", "summary", "last_output", "partial_extract_hint") if isinstance(wm.get(wk), str) and wm[wk].strip())

    script_progress, log_p = "", str(task.get("log_path") or "").strip()
    if log_p and os.path.isfile(log_p):
        try:
            with open(log_p, encoding="utf-8", errors="replace") as lfh:
                for raw_ln in lfh:
                    rec = _parse_json_dict_head(raw_ln) if raw_ln.strip() else {}
                    if not rec:
                        continue
                    ev_b, rh_raw = rec.get("evidence_body"), rec.get("result_head")
                    if isinstance(ev_b, str) and ev_b:
                        blobs.append(ev_b)
                    if isinstance(rh_raw, str) and rh_raw.strip():
                        blobs.append(rh_raw)
                    rh_d = _parse_json_dict_head(rh_raw)
                    if rec.get("tool") == "run_verify_script" and rh_d:
                        rc_val, out_s = rh_d.get("request_count"), str(rh_d.get("stdout") or ev_b or "").strip()
                        if (
                            isinstance(rc_val, int) and not isinstance(rc_val, bool) and rc_val >= 28
                            and sum(1 for ch in out_s if ch.isprintable() and not ch.isspace()) >= 6
                            and not evidence_assert.detect_ctf_flag(out_s, profile="ctf")
                        ):
                            script_progress = out_s.replace("\n", " ")[:64]
        except OSError:
            pass

    for blob in blobs:
        if blob and not evidence_assert.detect_ctf_flag(blob, profile="ctf"):
            m = _PARTIAL_FLAG_PREFIX_RE.search(blob)
            if m:
                return m.group(0)[:64]
    return script_progress


def _match_ctf_extract_task(
    rundir: str, task: dict, findings_by_tid: dict, task_ids_now: set[str],
    extracted_roots: set[str], continued_roots: set[str], max_r: int,
    *, allow_ab_t2_r0: bool = False, attempts_for_task=(),
) -> tuple[bool, str]:
    tid, rid = str(task.get("task_id") or ""), state.root_task_id_of(task)
    if not tid:
        return False, ""
    cur_r = _safe_nonneg_int(task.get("escalation_round"), 0)
    prog_hint = ""
    if bool(task.get("focus_extraction")) and rid not in continued_roots and cur_r <= 2 and cur_r < max_r:
        prog_hint = _detect_partial_blind_extract_progress(rundir, task, attempts_for_task)
    if not prog_hint:
        is_piv = str(task.get("source") or "").strip().lower() == "cross_attack_pivot"
        if rid in extracted_roots or bool(task.get("focus_extraction")) or (not is_piv and task.get("focus_escalation") is True) or cur_r > 1 or cur_r >= max_r:
            return False, ""
    atk_l = str(task.get("attack") or "").strip().lower()
    fnd = findings_by_tid.get(tid)
    if atk_l not in _CTF_EXTRACT_ATTACKS or not isinstance(fnd, dict) or fnd.get("authz_lane") == evidence_assert.AUTHZ_LANE_A:
        return False, ""
    if fnd.get("ctf_flag_matched") is True or fnd.get("ctf_flag_value"):
        return False, ""
    f_tier = str(fnd.get("tier") or "")
    is_t3 = bool(f_tier == evidence_assert.TIER_T3 or fnd.get("assert_passed") is True)
    if allow_ab_t2_r0:
        if f_tier == evidence_assert.TIER_T2 and (atk_l != "auth_bypass" or cur_r != 0):
            return False, ""
        if not (is_t3 or (atk_l == "auth_bypass" and f_tier == evidence_assert.TIER_T2 and cur_r == 0)):
            return False, ""
    elif not is_t3:
        return False, ""
    if f"{rid}-esc{cur_r + 1}" in task_ids_now:
        return False, ""
    wm = state.get_task_working_memory(rundir, rid)
    if isinstance(wm, dict):
        if wm.get("status") in ("stopped_ctf_flag", "exhausted"):
            return False, ""
        rb_w = _safe_nonneg_int(wm.get("round_budget"), _focus_round_budget()) or _focus_round_budget()
        if _safe_nonneg_int(wm.get("rounds_used"), 0) >= rb_w:
            return False, ""
    return True, prog_hint


def has_ctf_extract_candidates(rundir: str, batch_tasks, *, profile: str | None = None) -> bool:
    if not rundir or not deep_verify.ctf_continue_on_safe_t3():
        return False
    eff_prof = str(profile or "").strip().lower()
    if not eff_prof:
        meta = state.read(rundir, "meta")
        meta_cfg = (meta.get("config") or {}) if isinstance(meta, dict) else {}
        eff_prof = str((meta_cfg.get("profile") if isinstance(meta_cfg, dict) else "") or "blackbox").strip().lower()
    if eff_prof != "ctf":
        return False
    all_tasks = state.read(rundir, "l1") or []
    findings = state.read(rundir, "l2_findings") or []
    attempts = state.read(rundir, "l2_attempts") or []
    if any(isinstance(x, dict) and bool(x.get("ctf_flag_matched")) for x in (*findings, *attempts)):
        return False
    findings_by_tid = {str(f.get("task_id") or ""): f for f in findings if isinstance(f, dict) and f.get("task_id")}
    task_ids_now = {str(t.get("task_id") or "") for t in all_tasks if isinstance(t, dict)}
    extracted_roots = {state.root_task_id_of(t) for t in all_tasks if isinstance(t, dict) and t.get("focus_extraction") is True}
    continued_roots = {state.root_task_id_of(t) for t in all_tasks if isinstance(t, dict) and t.get("adaptive_extract_continued") is True}
    max_r = _max_esc_subrounds()
    return any(
        isinstance(t, dict) and _match_ctf_extract_task(rundir, t, findings_by_tid, task_ids_now, extracted_roots, continued_roots, max_r)[0]
        for t in (batch_tasks or ())
    )


_attempt_body_blob = lambda att: "\n".join(att[k] for k in ("evidence_body", "response_short", "assert_reason", "error", "result_head") if isinstance(att.get(k), str) and att[k])
_merge_need_params = lambda attempts: list(dict.fromkeys(n for a in (attempts or ()) for n in (a.get("need_params") or ())))


def _attempt_ref(att: dict) -> str:
    for k in ("evidence_ref", "audit_ref"):
        v = att.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    for r in (att.get("evidence_refs") if isinstance(att.get("evidence_refs"), list) else ()):
        if isinstance(r, str) and r.strip():
            return r.strip()
    return ""


def extract_strong_signals(task: dict, attempts: list[dict], *, rundir: str | None = None) -> list[dict]:
    """从已完成 attempts 与同源 derived_artifacts_summary 中确定性提取强异常信号。"""
    t = task if isinstance(task, dict) else {}
    atts = [a for a in (attempts or ()) if isinstance(a, dict)]
    signals, seen_kinds = [], set()

    def _add(kind: str, detail: str, ref: str = ""):
        if kind not in seen_kinds:
            seen_kinds.add(kind)
            signals.append({"kind": kind, "detail": str(auth.redact(detail) or "")[:220], "source_ref": str(ref or "")[:160]})

    task_ep = str(t.get("endpoint") or "").strip()
    task_origin, task_path = contracts.url_origin(task_ep), _norm_path(task_ep)
    is_static_task_path = bool(_PIVOT_STATIC_ASSET_SKIP_RE.search(task_path))

    non_404_statuses, ok2xx_lens = [], []
    ok2xx_by_variant: dict[tuple[str, str, str], set[int]] = {}
    ok2xx_variant_ref: dict[tuple[str, str, str], str] = {}
    saw_waf_block, waf_ref, non_404_ref = False, "", ""

    for idx_a, a in enumerate(atts):
        blob, ref, st = _attempt_body_blob(a), _attempt_ref(a), a.get("status")
        req_d = a.get("request") if isinstance(a.get("request"), dict) else {}
        att_url = str(req_d.get("url") or a.get("url") or "").strip()
        if att_url and task_origin:
            att_path = _norm_path(att_url)
            same_origin = (contracts.url_origin(att_url) == task_origin)
            same_target_path = same_origin and att_path == task_path and not _PIVOT_STATIC_ASSET_SKIP_RE.search(att_path)
            var_key = (str(req_d.get("method") or a.get("method") or t.get("method") or "GET").upper(), att_url, str(req_d.get("body") or ""))
        else:
            same_origin = (a.get("endpoint_is_target") is not False)
            same_target_path = same_origin and not is_static_task_path
            var_key = ("SYNTH", f"attempt:{idx_a}", "")

        if isinstance(st, int) and not isinstance(st, bool) and same_origin:
            if st != 404:
                non_404_statuses.append(st)
                non_404_ref = non_404_ref or ref
            if 200 <= st < 300 and same_target_path:
                blen = a.get("response_length")
                if not isinstance(blen, int) or isinstance(blen, bool):
                    raw_ev = a.get("evidence_body") or a.get("response_short") or ""
                    blen = len(raw_ev) if isinstance(raw_ev, str) else 0
                if blen > 0:
                    ok2xx_lens.append((blen, ref))
                    ok2xx_by_variant.setdefault(var_key, set()).add(blen)
                    if ref:
                        ok2xx_variant_ref[var_key] = ref
            if st in (403, 406, 429):
                saw_waf_block = True
                waf_ref = waf_ref or ref
        if same_origin and a.get("primary_failure") == "waf_blocked":
            saw_waf_block = True
            waf_ref = waf_ref or ref
        if blob and (not att_url or not task_origin or contracts.url_origin(att_url) == task_origin):
            m_db = _DB_ERROR_RE.search(blob)
            if m_db:
                _add("db_error", f"db error marker: {m_db.group(0)[:60]}", ref)
            m_tpl = _TEMPLATE_ERROR_RE.search(blob)
            if m_tpl:
                _add("template_error", f"template error marker: {m_tpl.group(0)[:60]}", ref)

    families = {st // 100 for st in non_404_statuses}
    if (2 in families and 5 in families) or (len(families) >= 2 and any(st in non_404_statuses for st in (200, 500, 502, 503))):
        _add("status_length_diff", f"status jump across non-404 responses: {sorted(set(non_404_statuses))[:6]}", non_404_ref)
    elif len(ok2xx_lens) >= 2:
        lens_only = [x[0] for x in ok2xx_lens]
        min_l, max_l = min(lens_only), max(lens_only)
        if max_l - min_l >= max(80, int(min_l * 0.35)):
            _add("status_length_diff", f"2xx response length divergence: {min_l} vs {max_l} bytes", ok2xx_lens[-1][1])
        elif len(ok2xx_by_variant) >= 3 and all(len(v_set) == 1 for v_set in ok2xx_by_variant.values()):
            var_lens = [next(iter(v_set)) for v_set in ok2xx_by_variant.values()]
            uniq_clusters = sorted(set(var_lens))
            if len(uniq_clusters) == 2:
                last_ref = next((r for r in reversed(list(ok2xx_variant_ref.values())) if r), ok2xx_lens[-1][1])
                _add("status_length_diff", f"same-path discrete bimodal 2xx clusters: {uniq_clusters[0]} vs {uniq_clusters[1]} bytes across {len(var_lens)} variants", last_ref)

    if saw_waf_block and non_404_statuses and any(st not in (403, 406, 429) for st in non_404_statuses):
        _add("waf_reachable", "endpoint reachable with selective WAF/filter 403/406/429", waf_ref or non_404_ref)
    if rundir and os_cli_signal_enabled():
        cli_sig = _detect_dynamic_os_cli_output(rundir, t, atts)
        if cli_sig is not None:
            _add("os_cli_output", f"dynamic OS CLI output/stderr: {cli_sig[0]}", cli_sig[1])
    if rundir and xml_err_signal_enabled():
        xml_sig = _detect_dynamic_xml_parser_error(rundir, t, atts)
        if xml_sig is not None:
            _add("xml_parser_error", f"dynamic XML parser error: {xml_sig[0]}", xml_sig[1])

    if rundir and t.get("endpoint"):
        atk_t = str(t.get("attack") or "").strip().lower()
        t_pf = str(t.get("primary_failure") or t.get("error") or "").strip().lower()
        consumes_derived = bool(
            atk_t in ("auth_bypass", "unauth_access")
            or t.get("derived_identity_bound") is True
            or t.get("requires_auth") is True
            or t_pf in _DERIVED_MATERIAL_AUTH_FAILURES
            or any(a.get("status") in (401, 403) or str(a.get("primary_failure") or a.get("error") or "").strip().lower() in _DERIVED_MATERIAL_AUTH_FAILURES for a in atts)
        )
        if consumes_derived:
            try:
                origin = contracts.url_origin(str(t.get("endpoint") or ""))
                arts = state.derived_artifacts_summary(rundir, origin=origin) if origin else []
                if arts:
                    first_art = arts[0] if isinstance(arts[0], dict) else {}
                    _add("derived_material", f"same-origin derived material available ({len(arts)} items: {first_art.get('kind', '')})", str(first_art.get("source_ref") or ""))
            except Exception:  # noqa: BLE001
                pass

    if (
        rundir and t.get("endpoint") and carrier_focus_enabled() and state.site_blackboard_enabled()
        and _safe_nonneg_int(t.get("escalation_round"), 0) == 0 and not bool(t.get("focus_escalation"))
    ):
        atk_bb = str(t.get("attack") or "").strip().lower()
        if atk_bb not in _NON_FOCUS_DETERMINISTIC_ATTACKS and not is_static_task_path:
            try:
                bb = state.get_origin_blackboard(rundir, str(t.get("endpoint") or "").strip())
                t_meth = str(t.get("method") or "GET").strip().upper()
                rc_bb = t.get("request_contract") if isinstance(t.get("request_contract"), dict) else {}
                has_file_bb = bool(t.get("has_file_input") or rc_bb.get("has_file_input") or rc_bb.get("file_fields"))
                llm_post_xxe = bool(t_meth == "POST" and str(t.get("source") or "") == "llm_plan")
                cf_map = bb.get("carrier_fingerprints") if isinstance(bb.get("carrier_fingerprints"), dict) else {}
                cf = cf_map.get(f"{t_meth}|{task_path}")
                if isinstance(cf, dict):
                    bimod = [str(x) for x in (cf.get("bimodal_params") or ()) if isinstance(x, str) and x]
                    arith = [str(x) for x in (cf.get("arithmetic_eval_params") or ()) if isinstance(x, str) and x]
                    refl = [str(x) for x in (cf.get("reflects") or ()) if isinstance(x, str) and x]
                    sref = str(cf.get("source_ref") or "")
                    if atk_bb == "sqli" and bimod:
                        _add("d0_bimodal_carrier", f"D0 verified bimodal params: {','.join(bimod[:3])}", sref)
                    elif atk_bb == "ssti" and (arith or refl):
                        _add("d0_reflected_carrier", f"D0 verified reflected/eval params: {','.join((arith or refl)[:3])}", sref)
                if atk_bb == "xxe" and t_meth == "POST" and (not has_file_bb or llm_post_xxe) and bb.get("xml_skeletons"):
                    sk0 = bb["xml_skeletons"][0] if isinstance(bb["xml_skeletons"][0], dict) else {}
                    _add("blackboard_xml_skeleton", f"same-origin XML skeleton <{sk0.get('root', 'xml')}>", str(sk0.get("source_ref") or ""))
                elif atk_bb == "auth_bypass":
                    non_sess_bb = auth._non_session_cookie_names()
                    cks = [c for c in (bb.get("state_cookies") or ()) if isinstance(c, dict) and c.get("name") and str(c.get("name") or "").strip().lower() not in non_sess_bb]
                    clues = [c for c in (bb.get("structural_clues") or ()) if isinstance(c, dict) and c.get("kind") in ("xor_crypto", "loose_compare")]
                    if cks:
                        _add("blackboard_state_auth", f"state cookie observed: {cks[0].get('name')}", str(cks[0].get("source_ref") or ""))
                    elif clues:
                        _add("blackboard_state_auth", f"auth clue observed: {clues[0].get('kind')}", str(clues[0].get("source_ref") or ""))
            except Exception:  # noqa: BLE001
                pass
    return signals


def _task_has_controllable_carrier(task: dict) -> bool:
    if not isinstance(task, dict):
        return False
    if task.get("focus_params") or task.get("need_params"):
        return True
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    file_fields_low = {str(ff).strip().lower() for ff in (rc.get("file_fields") or ()) if isinstance(ff, str) and str(ff).strip()}
    scalar_body = [bp for bp in (rc.get("body_params") or ()) if isinstance(bp, str) and bp.strip().lower() not in file_fields_low]
    if rc.get("query_params") or scalar_body or rc.get("accepts_xml") is True or "xml" in str(rc.get("content_type") or "").lower():
        return True
    ep = str(task.get("endpoint") or "").strip()
    try:
        return bool(ep and urllib.parse.urlsplit(ep).query)
    except ValueError:
        return False


def _has_same_origin_xml_skeleton(rundir: str | None, endpoint: str) -> bool:
    if not (rundir and endpoint and state.site_blackboard_enabled()):
        return False
    try:
        bb = state.get_origin_blackboard(rundir, endpoint)
        return bool(isinstance(bb, dict) and bb.get("xml_skeletons"))
    except Exception:  # noqa: BLE001
        return False


def _is_p1_specialist_unfocused(task, attack, *, profile: str | None = None, rundir: str | None = None) -> bool:
    if not carrier_focus_enabled() or not isinstance(task, dict) or _safe_nonneg_int(task.get("escalation_round"), 0) != 0 or bool(task.get("focus_escalation")):
        return False
    ep_s = str(task.get("endpoint") or "").strip()
    tpath = contracts.url_path(ep_s) if ep_s else ""
    if tpath and (contracts.STATIC_EXT_RE.search(tpath) or _PIVOT_STATIC_ASSET_SKIP_RE.search(tpath)):
        return False
    atk = str(attack or task.get("attack") or "").strip().lower()
    pr = task.get("priority")
    is_valid_int = isinstance(pr, int) and not isinstance(pr, bool)
    ctf_ab_ok = bool(atk == "auth_bypass" and str(profile or "").strip().lower() == "ctf" and is_valid_int and pr in (1, 2))
    if atk not in _P1_SPECIALIST_GRACE_ATTACKS or not (ctf_ab_ok or (is_valid_int and pr == 1)):
        return False
    if atk == "xxe":
        rc_t = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        has_file_t = bool(task.get("has_file_input") or rc_t.get("has_file_input") or rc_t.get("file_fields"))
        xml_decl_t = bool(rc_t.get("accepts_xml") is True or "xml" in str(rc_t.get("content_type") or "").lower())
        if has_file_t and not xml_decl_t:
            return bool(str(task.get("method") or "GET").strip().upper() == "POST" and str(task.get("source") or "") == "llm_plan" and _has_same_origin_xml_skeleton(rundir, ep_s))
    return (atk == "auth_bypass") or _task_has_controllable_carrier(task)


def _distinct(attempts):
    seen, out = set(), []
    for a in attempts:
        req = a.get("request")
        if not isinstance(req, dict):
            out.append(a)
            continue
        body = req.get("body")
        if isinstance(body, (dict, list)):
            try:
                body = json.dumps(body, sort_keys=True, separators=(",", ":"))
            except Exception:  # noqa: BLE001
                body = str(body)
        key = (req.get("method"), req.get("url"), body)
        if key not in seen:
            seen.add(key)
            out.append(a)
    return out


def _classify(attempts, finding=None, *, attack=None, task=None, profile=None, rundir=None):
    """返回 dict(level, verdict, recommendation, why, signals)；规则顺序即优先级。"""
    mk = lambda lvl, vrd, rec, why, sig: {"level": lvl, "verdict": vrd, "recommendation": rec, "why": why, "signals": sig}
    if finding is not None:
        tier = str(finding.get("tier") or "")
        if tier == evidence_assert.TIER_T2:
            missing = [str(x) for x in (finding.get("missing") or []) if str(x).strip()]
            return mk(1, "likely", "stop", "T2 线索：已观察到具体记录，仍缺 %s" % ("；".join(missing[:2]) or "可改变结论的事实"),
                      {"has_finding": True, "evidence_tier": tier, "missing": missing, "terminal": True})
        return mk(1, "proven", "stop", "已有 finding（T3/旧版断言已通过），不再根据尝试记录推断",
                  {"has_finding": True, "evidence_tier": tier or None, "terminal": True})

    task_negative = isinstance(task, dict) and task.get("negative_claim") is True
    if not attempts:
        if task_negative:
            return mk(1, "negative_claim", "stop", "模型明确给出了否定结论（未发现可利用漏洞），停止升阶", {"negative_claim": True})
        return mk(0, "no_data", "stop", "该任务没有留下任何请求记录（可能执行失败或模型未发出请求）", {})

    uniq = _distinct(attempts)
    statuses = [a.get("status") for a in attempts if isinstance(a.get("status"), int)]
    n_unknown = sum(1 for a in attempts if not isinstance(a.get("status"), int))
    supported = [a for a in attempts if a.get("assert_supported")]
    passed = [i for i, a in enumerate(attempts, 1) if a.get("assert_passed") and not a.get("negative_claim")]
    has_negative = task_negative or any(a.get("negative_claim") is True for a in attempts)
    all_unsupported = bool(attempts) and not supported

    improved = False
    if len(statuses) >= 2:
        order = {"404": 0, "400": 1, "403": 2, "401": 3, "200": 4}
        seq = [order.get(str(s), -1) for s in statuses]
        improved = any(b > a for a, b in zip(seq, seq[1:]) if a >= 0 and b >= 0)
    denied = [s for s in statuses if s in (401, 403)]
    n_uniq = len(uniq)
    signals = {
        "attempts": len(attempts), "distinct_variants": n_uniq, "statuses": statuses,
        "denied_count": len(denied), "supported_count": len(supported),
        "status_improved": improved, "all_unsupported": all_unsupported,
    }
    if passed:
        return mk(2, "proven", "stop", "第 %d 次尝试断言通过，已经能证明，继续试没有增量" % passed[0],
                  dict(signals, evidence_tier=evidence_assert.TIER_T3, terminal=True))

    tier_set = {str(a.get("assert_tier")) for a in attempts if a.get("assert_tier") in evidence_assert.VERDICT_TIERS}
    signals["assert_tiers"] = sorted(tier_set)
    if evidence_assert.TIER_T2 in tier_set:
        missing = list(dict.fromkeys(str(it) for a in attempts for it in (a.get("assert_missing") or []) if str(it).strip()))
        return mk(1, "likely", "stop", "T2 线索：已观察到具体记录，仍缺 %s" % ("；".join(missing[:2]) or "可改变结论的事实"),
                  dict(signals, evidence_tier=evidence_assert.TIER_T2, missing=missing, terminal=True))
    if tier_set and evidence_assert.TIER_EXPLAINED in tier_set and not (tier_set & {evidence_assert.TIER_T1, evidence_assert.TIER_T3}):
        return mk(0, "explained", "stop", "现有证据能被公开/本人/角色关系解释，不构成越权",
                  dict(signals, evidence_tier=evidence_assert.TIER_EXPLAINED, terminal=True))

    p1_unfocused = _is_p1_specialist_unfocused(task, attack, profile=profile, rundir=rundir) and n_uniq <= 8
    if tier_set and not (tier_set & {evidence_assert.TIER_T3, evidence_assert.TIER_T2}):
        signals["evidence_tier"] = evidence_assert.TIER_T1
        atk_norm = str(attack or "").strip().lower()
        all_passive = bool(attempts) and all(str(a.get("source") or "").startswith("passive:") for a in attempts)
        has_5xx = any(isinstance(s, int) and 500 <= s < 600 for s in statuses)
        all_404 = bool(statuses and not n_unknown and all(s == 404 for s in statuses))
        if not (
            not has_negative and not all_404 and not all_passive
            and atk_norm not in _NON_FOCUS_DETERMINISTIC_ATTACKS
            and bool(denied or improved or has_5xx or n_uniq <= 2 or p1_unfocused)
        ):
            return mk(0, "insufficient_evidence", "stop", "断言已执行但没有可确认证据（T1/explained），再跑同一判据没有增量", dict(signals, terminal=True))

    if has_negative:
        signals["negative_claim"] = True
        return mk(1, "negative_claim", "stop", "模型明确给出了否定结论（未发现可利用漏洞），不再按通过或升阶处理", signals)

    preflight_blockers = set(getattr(checks, "PREFLIGHT_BLOCKERS", ()))
    if all_unsupported:
        if all(a.get("source") == "harness:preflight" or a.get("primary_failure") in preflight_blockers for a in attempts):
            reasons = sorted({str(a.get("primary_failure") or "preflight") for a in attempts})
            return mk(0, "preflight_blocked", "stop", "任务被预检拦截（%s），未进入有效利用阶段" % ",".join(reasons), signals)
        mapped_kind = l1_plan.ATTACK_TO_KIND.get(attack) if attack else None
        if mapped_kind == "state_change" and os.environ.get("FX_ASSERT_STATE_CHANGE", "1") == "0":
            mapped_kind = "unknown"
        if mapped_kind and evidence_assert.is_implemented(mapped_kind):
            return mk(0, "insufficient_evidence", "stop", "攻击类型 %s 已注册断言（%s），但本次尝试证据不足/未命中目标" % (attack, mapped_kind), signals)
        return mk(0, "needs_assertion", "stop", "这个攻击类型在 evidence_assert 里还没有断言实现（SOP 缺口），再跑也判不出来 —— 该补断言，不是该重试",
                  dict(signals, evidence_tier=evidence_assert.TIER_UNIMPLEMENTED, terminal=True))

    if denied:
        why_d = (
            "%d/%d 次被 401/403 拒，但只试了 %d 种不同变体 —— 明显还有空间" if n_uniq <= 2
            else "%d/%d 次被 401/403 拒（已试 %d 种变体），端点存在但当前输入过不去"
        ) % (len(denied), len(statuses), n_uniq)
        return mk(1, "blocked", "escalate_encode", why_d, signals)
    if statuses and not n_unknown and all(s == 404 for s in statuses):
        return mk(0, "absent", "stop", "全部尝试都是 404，这个组合大概率不存在，停", signals)
    if improved:
        return mk(1, "improving", "escalate_encode", "状态码有改善（%s），说明方向对了但还没打透" % " → ".join(str(s) for s in statuses[-4:]), signals)
    if any(isinstance(s, int) and 500 <= s < 600 for s in statuses):
        return mk(1, "error", "escalate_different", "出现 5xx，服务端处理这个输入时出错，值得换个角度再试", signals)
    if n_uniq <= 2:
        return mk(1, "inconclusive", "escalate_encode", "只试了 %d 种变体，还不足以判断，值得再试一轮" % n_uniq, signals)
    if p1_unfocused:
        return mk(1, "inconclusive", "escalate_different", "高优带载体任务首轮 %d 种变体尚未进入深挖分支，允许升阶深挖一次" % n_uniq, dict(signals, p1_specialist_grace=True))
    return mk(1, "inconclusive", "stop", "试了 %d 种变体仍不足以判定，继续试的边际收益低" % n_uniq, signals)


def _escalation_hint(attack, attempts):
    sigs_set = set()
    for a in attempts:
        req = a.get("request") or {}
        if isinstance(req, dict) and req.get("url"):
            u = str(req["url"]).replace("https://", "").replace("http://", "")[:56]
            m, b = str(req.get("method") or "GET").upper(), req.get("body")
            sigs_set.add(f"{m} {u}  body={str(b).strip()[:40]}" if b else f"{m} {u}")
    sigs = sorted(sigs_set)
    shown, more = sigs[:8], len(sigs) - len(sigs[:8])
    body = ("；".join(shown) if shown else "（无记录）") + (("；…还有 %d 条未列出" % more) if more > 0 else "")
    return "上一轮已经发过下面这些，**不要重复**：%s" % body


def _infer_confirmed_vector_from_attempts(task: dict, attempts: list[dict]) -> dict:
    if not isinstance(task, dict):
        return {}
    if isinstance(task.get("_confirmed_vector"), dict) and task["_confirmed_vector"]:
        return dict(task["_confirmed_vector"])
    atk = str(task.get("attack") or "").strip().lower()
    if atk not in ("cmdi", "sqli"):
        return {}
    for a in reversed([x for x in (attempts or ()) if isinstance(x, dict) and x.get("assert_passed") is True]):
        req = a.get("request") if isinstance(a.get("request"), dict) else {}
        raw_u, raw_b = str(req.get("url") or a.get("url") or ""), req.get("body")
        kv_pairs: list[tuple[str, str]] = []
        if "?" in raw_u:
            kv_pairs.extend(_safe_qsl(_quiet_call(lambda: urllib.parse.urlsplit(raw_u).query) or ""))
        if isinstance(raw_b, dict):
            kv_pairs.extend((str(bk), str(bv)) for bk, bv in raw_b.items() if isinstance(bv, (str, int, float)))
        elif isinstance(raw_b, str) and raw_b.strip():
            s_b = raw_b.strip()
            if s_b.startswith("{"):
                kv_pairs.extend((str(bk), str(bv)) for bk, bv in _parse_json_dict_head(s_b).items() if isinstance(bv, (str, int, float)))
            elif "=" in s_b:
                kv_pairs.extend(_safe_qsl(s_b))
        for pk, pv in kv_pairs:
            if not pk or not pv:
                continue
            if atk == "cmdi":
                sep = next((cs for cs in ("\n", "\r", "||", "&&", ";", "|") if cs in pv), None)
                if sep is not None:
                    sp_byp = "${IFS}" if "${IFS}" in pv else ("$IFS$9" if "$IFS$9" in pv else " ")
                    return {"attack": "cmdi", "param": pk, "separator": sep, "space_bypass": sp_byp, "payload_sample": pv[:80], "source_ref": _attempt_ref(a)}
            elif "'" in pv or '"' in pv or re.search(r"\b(?:OR|AND|UNION)\b", pv, re.I):
                pref, suff = deep_verify._infer_sqli_close_style(pv)
                return {"attack": "sqli", "param": pk, "close_prefix": pref, "close_suffix": suff, "payload_sample": pv[:80], "source_ref": _attempt_ref(a)}
    return {}


def _ctf_extraction_hint(attack, attempts, confirmed_vector: dict | None = None):
    base, vec_note = _escalation_hint(attack, attempts), ""
    if isinstance(confirmed_vector, dict) and confirmed_vector:
        sqli_h = deep_verify.format_sqli_close_hint(confirmed_vector.get("close_prefix"), confirmed_vector.get("close_suffix"))
        psamp = confirmed_vector.get("payload_sample")
        v_bits = [b for b in (
            f"参数={confirmed_vector['param'].strip()}" if isinstance(confirmed_vector.get("param"), str) and confirmed_vector["param"].strip() else "",
            f"分隔符={repr(confirmed_vector['separator'])}" if isinstance(confirmed_vector.get("separator"), str) and confirmed_vector["separator"] else "",
            f"空白绕过={confirmed_vector['space_bypass']}" if isinstance(confirmed_vector.get("space_bypass"), str) and confirmed_vector["space_bypass"] and confirmed_vector["space_bypass"] != " " else "",
            f"注入形态={sqli_h}" if sqli_h else "",
            f"已证样例={psamp.strip()[:48]}" if str(attack or "").strip().lower() == "sqli" and isinstance(psamp, str) and psamp.strip() else "",
        ) if b]
        if v_bits:
            is_cmdi = bool(confirmed_vector.get("separator") or (confirmed_vector.get("space_bypass") and confirmed_vector.get("space_bypass") != " "))
            tip = "请直接沿用，勿退回被过滤的默认分号/空格" if is_cmdi else "请直接沿用相同参数与闭合形态，勿擅自改加/去掉引号"
            vec_note = f"已证实生效通道（{tip}）：{', '.join(v_bits)}。"
    return (
        "【已确认无旗 T3：继续受控提取】该端点的 %s 漏洞已确认但尚未命中目标旗帜/敏感数据，"
        "%s请在既有确认参数与请求上继续只读提取（读取配置/源码/元数据或可读文件），"
        "不要重复已确认基线请求，严禁状态变更或破坏性操作。%s"
        % (str(attack or "unknown"), vec_note, base)
    )


def _extract_dynamic_attempt_params(task: dict, attempts: list[dict]) -> list[str]:
    if not isinstance(task, dict):
        return []
    ep = str(task.get("endpoint") or "").strip()
    t_orig, t_path = contracts.url_origin(ep), _norm_path(ep)
    if not t_orig:
        return []
    bare_lens: set[int] = set()
    by_param: dict[str, set[int]] = {}
    param_order: list[str] = []
    for a in (attempts or ()):
        if not isinstance(a, dict):
            continue
        st, rlen = a.get("status"), a.get("response_length")
        if not (isinstance(st, int) and not isinstance(st, bool) and 200 <= st < 300 and isinstance(rlen, int) and not isinstance(rlen, bool) and rlen >= 0):
            continue
        req = a.get("request") if isinstance(a.get("request"), dict) else {}
        u = str(req.get("url") or a.get("url") or "").strip()
        if not u or contracts.url_origin(u) != t_orig or _norm_path(u) != t_path:
            continue
        q_str = _quiet_call(lambda: urllib.parse.urlsplit(u).query) or ""
        p_keys = list(dict.fromkeys(k for k, _v in _safe_qsl(q_str) if k)) if q_str else []
        clean_keys = contracts.sanitize_param_names(p_keys)
        if not clean_keys:
            if not q_str and not req.get("body"):
                bare_lens.add(rlen)
            continue
        for ck in clean_keys:
            if ck not in by_param:
                by_param[ck] = set()
                param_order.append(ck)
            by_param[ck].add(rlen)
    return [ck for ck in param_order if len(by_param[ck]) >= 2 or (bare_lens and any(x not in bare_lens for x in by_param[ck]))]


def _decision_provenance(finding, attempts):
    f = finding if isinstance(finding, dict) else {}
    prop = dict(f.get("proposition") or {}) if isinstance(f.get("proposition"), dict) else {}
    refs = _dedupe_refs(list(f.get("evidence_refs") or []) + ([f["evidence_ref"]] if isinstance(f.get("evidence_ref"), str) else []) + list(f.get("merged_evidence_refs") or []))
    if prop and refs:
        return {"proposition": prop, "evidence_ref": refs[0], "evidence_refs": refs}
    ranked = sorted(
        [a for a in (attempts or ()) if isinstance(a, dict)],
        key=lambda a: (1 if a.get("assert_passed") else 0, 1 if a.get("assert_tier") == evidence_assert.TIER_T3 else 0, 1 if a.get("assert_tier") == evidence_assert.TIER_T2 else 0, a.get("attempt_no") or 0),
        reverse=True,
    )
    for att in ranked:
        if not prop and isinstance(att.get("assert_proposition"), dict) and att["assert_proposition"]:
            prop = dict(att["assert_proposition"])
        att_refs = _dedupe_refs(list(att.get("evidence_refs") or []) + [att[k] for k in ("evidence_ref", "audit_ref") if isinstance(att.get(k), str)])
        if att_refs:
            refs = _dedupe_refs(refs + att_refs)
        if prop and refs:
            break
    return {"proposition": prop, "evidence_ref": refs[0] if refs else "", "evidence_refs": refs}


def _make_escalation_task(
    task, decision, attempts=None, *, next_round: int = 1, focus_escalation: bool = False,
    focus_rounds: int | None = None, allow_verify_script: bool = False,
    extra_need_params: list[str] | None = None, root_id: str | None = None, extraction_focus: bool = False,
):
    eff_round = max(1, int(next_round or 1))
    eff_root = root_id or state.root_task_id_of(task)
    tid = f"{eff_root}-esc{eff_round}" if (focus_escalation or eff_round > 1) else ("%s-esc1" % task["task_id"])
    merged_need = list(dict.fromkeys([*_merge_need_params(attempts or []), *(np for np in (extra_need_params or ()) if isinstance(np, str) and np)]))
    eff_tier = 0 if (focus_escalation or extraction_focus) else min(_safe_nonneg_int(task.get("tier"), 1), 1)
    out = {
        "task_id": tid, "endpoint": task.get("endpoint"), "method": task.get("method") or "GET", "attack": task.get("attack"),
        "priority": 1, "tier": eff_tier, "reason": "L2.5 升级（%s）：%s" % (decision["verdict"], decision["why"]),
        "source": "focus_escalation" if focus_escalation else "escalation", "escalation_round": eff_round,
        "escalation_hint": _escalation_hint(task.get("attack"), attempts or []), "need_params": merged_need, "status": "pending",
    }
    if focus_escalation:
        out.update({"root_task_id": eff_root, "focus_escalation": True, "focus_rounds": max(1, min(15, int(focus_rounds or 12))), "allow_verify_script": bool(allow_verify_script)})
    if extraction_focus:
        out["focus_extraction"] = True
        cvec_hint = task.get("_confirmed_vector") if isinstance(task, dict) and isinstance(task.get("_confirmed_vector"), dict) else None
        out["escalation_hint"] = _ctf_extraction_hint(task.get("attack"), attempts or [], confirmed_vector=cvec_hint)
    _copy_inherit_keys(task, out, _ESCALATE_INHERIT_KEYS)
    return out


def _extract_jwt_from_attempts(attempts: list[dict]) -> str | None:
    for a in attempts or ():
        if isinstance(a, dict):
            m = _JWT_TOKEN_RE.search(_attempt_body_blob(a))
            if m:
                return m.group(0)
    return None


def _run_optional_l25_probes(rundir, root_id, task, task_attempts, *, meta, meta_cfg, sigs=None):
    if not _env_flag("FX_L25_EXT_TOOLS"):
        return []
    endpoint, attack = str(task.get("endpoint") or "").strip(), str(task.get("attack") or "").strip().lower()
    if not endpoint:
        return []
    scope = meta.get("scope") if isinstance(meta.get("scope"), list) else []
    scope_ports = meta_cfg.get("scope_ports") if isinstance(meta_cfg.get("scope_ports"), list) else None
    scope_wild = bool(meta_cfg.get("scope_wildcard"))

    def _abort_probe(reason_code: str):
        state.update_task_working_memory(rundir, root_id, {"tool_runs": [{"tool": "l25_probe", "status": "blocked", "reason": str(reason_code), "summary": ""}]})
        return []

    if not scope:
        return _abort_probe("scope_unavailable")
    scope_ok, scope_reason = guard.check_scope_url(endpoint, scope_hosts=scope, scope_ports=scope_ports, wildcard=scope_wild)
    if not scope_ok:
        return _abort_probe(str(scope_reason))

    prev_hosts = list(getattr(tools, "SCOPE_HOSTS", []) or [])
    prev_ports = list(getattr(tools, "SCOPE_PORTS", []) or [])
    prev_wild = bool(getattr(tools, "SCOPE_WILDCARD", False))
    try:
        tools.set_scope(scope, ports=scope_ports, wildcard=scope_wild)
    except Exception as exc:  # noqa: BLE001
        return _abort_probe(f"scope_setup_failed:{type(exc).__name__}")

    tool_runs, discovered_params = [], []

    def _probe(probe_kind: str, url: str, default_tool: str, **kw):
        try:
            res = sec_tools.run_l25_tool_probe(probe_kind, url, **kw)
            tool_runs.append({
                "tool": res.get("tool", default_tool), "status": res.get("status", "error"),
                "reason": "" if res.get("status") == "ok" else str(res.get("reason") or "failed"),
                "summary": str(res.get("summary") or ""),
            })
            return res
        except Exception as exc:  # noqa: BLE001
            tool_runs.append({"tool": default_tool, "status": "error", "reason": type(exc).__name__, "summary": ""})
            return {}

    try:
        jwt_tok = _extract_jwt_from_attempts(task_attempts)
        if jwt_tok:
            secrets = [str(it["value"]) for it in state.list_derived_artifacts(rundir, origin=contracts.url_origin(endpoint)) if isinstance(it, dict) and it.get("value")]
            _probe("jwt_offline", endpoint, "check_jwt", token=jwt_tok, extra_secrets=secrets)

        wm = state.get_task_working_memory(rundir, root_id) or {}
        sig_kinds = {str(s.get("kind") or "") for s in ((sigs if sigs is not None else wm.get("strong_signals")) or ()) if isinstance(s, dict)}
        has_params = bool(wm.get("known_params") or _merge_need_params(task_attempts) or urllib.parse.urlsplit(endpoint).query)
        l25_probe_log = os.path.join(str(rundir), "logs", "l25_probes.jsonl")
        meth_up = str(task.get("method") or "GET").upper()
        if attack in ("sqli", "ssti", "lfi", "path_traversal", "ssrf") and not has_params:
            p_res = _probe("param_discovery", endpoint, "arjun", method=meth_up, log_path=l25_probe_log, timeout=10)
            for p in p_res.get("discovered_params") or ():
                if isinstance(p, str) and p and p not in discovered_params:
                    discovered_params.append(p)
        eff_params = list(dict.fromkeys([*(wm.get("known_params") or ()), *_merge_need_params(task_attempts), *discovered_params]))
        if attack == "sqli" and (has_params or eff_params) and (sig_kinds & {"db_error", "status_length_diff", "waf_reachable"}):
            sp_ep = urllib.parse.urlsplit(endpoint)
            sqli_url = (
                urllib.parse.urlunsplit((sp_ep.scheme, sp_ep.netloc, sp_ep.path or "/", urllib.parse.urlencode({str(eff_params[0]): "1"}), ""))
                if (not sp_ep.query and eff_params and meth_up == "GET") else endpoint
            )
            _probe("sqli_verify", sqli_url, "sqlmap", method=meth_up, log_path=l25_probe_log, timeout=15)
        if attack in ("config_disclosure", "sensitive_file", "dir_listing", "auth_bypass") and "waf_reachable" in sig_kinds:
            _probe("path_probe", endpoint, "ffuf", log_path=l25_probe_log, timeout=10)
    finally:
        try:
            if prev_hosts:
                tools.set_scope(prev_hosts, ports=prev_ports or None, wildcard=prev_wild)
            else:
                tools.SCOPE_HOSTS, tools.SCOPE_PORTS, tools.SCOPE_WILDCARD = [], [], False
        except Exception:  # noqa: BLE001
            pass

    if tool_runs or discovered_params:
        state.update_task_working_memory(rundir, root_id, {
            **({"tool_runs": tool_runs} if tool_runs else {}),
            **({"known_params": discovered_params} if discovered_params else {}),
        })
    return discovered_params


def _strict_blackbox_redact(text: str, *, custom_flag_regex: str | None = None) -> str:
    s = str(text or "")
    if not s:
        return ""
    s = re.sub(evidence_assert.DEFAULT_CTF_FLAG_REGEX, "<REDACTED_FLAG>", str(_parsers._redact(str(auth.redact(s, profile="blackbox") or ""), profile="blackbox") or ""))
    if isinstance(custom_flag_regex, str) and custom_flag_regex.strip():
        try:
            s = re.sub(custom_flag_regex.strip(), "<REDACTED_FLAG>", s)
        except re.error:
            pass
    return s


def is_stalled_for_relay(task: dict, attempts: list[dict], decision: dict, wm: dict | None, *, a_tier_ids: set[str] | None = None) -> bool:
    if not isinstance(task, dict) or not isinstance(decision, dict):
        return False
    tid, rid, atk = str(task.get("task_id") or ""), state.root_task_id_of(task), str(task.get("attack") or "").strip().lower()
    if atk in authz_queue.A_TIER_ATTACKS or atk in _NON_FOCUS_DETERMINISTIC_ATTACKS or (a_tier_ids and (tid in a_tier_ids or rid in a_tier_ids)):
        return False
    verdict = str(decision.get("verdict") or "")
    if verdict == "proven" and not (isinstance(wm, dict) and wm.get("profile") == "ctf" and wm.get("status") != "stopped_ctf_flag"):
        return False
    return verdict == "blocked" or (verdict in ("inconclusive", "insufficient_evidence", "likely", "error") and len(attempts or ()) >= 1)


def build_sanitized_stall_summary(
    rundir: str, task: dict, attempts: list[dict], decision: dict,
    wm: dict | None = None, blackboard: dict | None = None, *, custom_flag_regex: str | None = None,
) -> dict:
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    statuses = sorted({int(a["status"]) for a in (attempts or ()) if isinstance(a, dict) and isinstance(a.get("status"), int) and not isinstance(a.get("status"), bool)})
    wm_d, bb_d = (wm if isinstance(wm, dict) else {}), (blackboard if isinstance(blackboard, dict) else {})
    return {
        "task_id": str(task.get("task_id") or ""), "root_task_id": state.root_task_id_of(task),
        "method": str(task.get("method") or "GET").upper(),
        "endpoint_path": _strict_blackbox_redact(contracts.url_path(str(task.get("endpoint") or "")), custom_flag_regex=custom_flag_regex),
        "attack": str(task.get("attack") or "").lower(), "verdict": str((decision or {}).get("verdict") or ""),
        "attempt_count": len(attempts or ()), "observed_statuses": statuses[:8],
        "query_params": contracts.sanitize_param_names(rc.get("query_params") or ()),
        "body_params": contracts.sanitize_param_names(rc.get("body_params") or ()),
        "content_type": str(rc.get("content_type") or "")[:64],
        "known_params": contracts.sanitize_param_names(wm_d.get("known_params") or ()),
        "filtered_chars": [_strict_blackbox_redact(c, custom_flag_regex=custom_flag_regex)[:48] for c in (wm_d.get("filtered_chars") or ()) if isinstance(c, str)][:12],
        "strong_signals": [_strict_blackbox_redact(f"{s.get('kind','')}:{s.get('detail','')}", custom_flag_regex=custom_flag_regex)[:120] for s in (wm_d.get("strong_signals") or ()) if isinstance(s, dict)][:6],
        "xml_roots": [str(x.get("root") or "")[:40] for x in (bb_d.get("xml_skeletons") or ()) if isinstance(x, dict) and x.get("root")][:4],
        "cookie_shapes": [f"{c.get('name')}[{c.get('encoding')}]" for c in (bb_d.get("state_cookies") or ()) if isinstance(c, dict) and c.get("name")][:4],
    }


def ingest_raw_http_hint(rundir: str, raw_http_text: str, *, custom_flag_regex: str | None = None) -> dict:
    log_p = os.path.join(rundir, "logs", "l25-escalate.jsonl")
    raw_meta = state.read(rundir, "meta")
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    target_url = str(meta.get("target") or "").strip()
    target_origin = contracts.url_origin(target_url)
    scope_hosts = [str(x).strip() for x in (meta.get("scope") or ()) if str(x).strip()]
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}

    import l0_dynamic
    rec = l0_dynamic._extract_raw_http_block(str(raw_http_text or ""), base_url=target_origin or target_url)
    if rec is None or not rec.url:
        ref, _ = state.append_jsonl_with_ref(rundir, log_p, {"event": "interactive_hint_relay", "kind": "raw_http", "ok": False, "reason": "invalid_raw_http"})
        return {"ok": False, "reason": "invalid_raw_http", "evidence_ref": ref}

    for line in str(raw_http_text or "").splitlines()[:60]:
        if ":" not in line:
            continue
        hk, hv = line.split(":", 1)
        hkl, hvs = hk.strip().lower(), hv.strip()
        if hkl == "authorization" and hvs:
            tok = hvs.split(None, 1)[-1].strip()
            if len(tok) >= 6:
                auth._remember({"bearer": tok})
        elif hkl == "cookie" and "=" in hvs:
            cks = [{"name": seg.split("=", 1)[0].strip(), "value": seg.split("=", 1)[1].strip()} for seg in hvs.split(";") if "=" in seg and seg.split("=", 1)[0].strip() and seg.split("=", 1)[1].strip()]
            if cks:
                auth._remember({"cookies": cks})

    rec_origin = contracts.url_origin(rec.url)
    ok_scope, scope_why = guard.check_scope_url(rec.url, scope_hosts=scope_hosts, scope_ports=meta_cfg.get("scope_ports") or None, wildcard=bool(meta_cfg.get("scope_wildcard")))
    if not target_origin or rec_origin != target_origin or not ok_scope:
        reason = "cross_origin_hint_rejected" if rec_origin != target_origin else f"out_of_scope_hint_rejected:{scope_why}"
        ref, _ = state.append_jsonl_with_ref(rundir, log_p, {"event": "interactive_hint_relay", "kind": "raw_http", "ok": False, "reason": reason, "url": _strict_blackbox_redact(rec.url, custom_flag_regex=custom_flag_regex)})
        return {"ok": False, "reason": reason, "evidence_ref": ref}

    parts_split = re.split(r"\r?\n\r?\n", str(raw_http_text or ""), maxsplit=1)
    body_part = parts_split[1].strip() if len(parts_split) == 2 else ""
    sk = state.extract_xml_skeleton(body_part, source_ref="hint:raw_http") if body_part.startswith("<") else None
    xml_skels = [sk] if sk is not None else []
    all_params = contracts.sanitize_param_names(list(rec.query_params or ()) + list(rec.body_params or ()), max_items=24)
    state.update_site_blackboard(rundir, target_origin, {
        "observed_params": all_params, "auth_headers": list(rec.header_params or ()), "xml_skeletons": xml_skels,
        "discovered_routes": [{"url": rec.url, "method": rec.method, "request_content_type": rec.request_content_type, "query_params": list(rec.query_params or ()), "body_params": list(rec.body_params or ()), "param_types": dict(rec.param_types or {}), "source_ref": "hint:raw_http"}],
    })
    contract_built = contracts.build_request_contract({
        "url": rec.url, "method": rec.method, "query_params": rec.query_params, "body_params": rec.body_params,
        "request_content_type": rec.request_content_type, "param_types": rec.param_types, "header_params": rec.header_params,
        "file_fields": rec.file_fields, "has_file_input": rec.has_file_input, "json_like": rec.json_like,
        "accepts_xml": bool(xml_skels or "xml" in str(rec.request_content_type or "").lower()),
    }, method=rec.method)
    hint_summary = _strict_blackbox_redact(
        f"人工抓包契约({rec.method} {contracts.url_path(rec.url)} ct={rec.request_content_type or 'auto'} q={','.join(rec.query_params[:6])} body={','.join(rec.body_params[:6])})",
        custom_flag_regex=custom_flag_regex,
    )
    ref, _ = state.append_jsonl_with_ref(rundir, log_p, {"event": "interactive_hint_relay", "kind": "raw_http", "ok": True, "method": rec.method, "path": contracts.url_path(rec.url), "contract": contract_built, "summary": hint_summary})
    return {"ok": True, "url": rec.url, "method": rec.method, "contract": contract_built, "params": all_params, "summary": hint_summary, "evidence_ref": ref}


def _load_attempt_and_finding_index(rundir: str, eff_profile: str):
    attempts_all = state.read(rundir, "l2_attempts") or []
    by_task: dict = {}
    for a in attempts_all:
        if isinstance(a, dict):
            by_task.setdefault(a.get("task_id"), []).append(a)
    findings_by_task = {f.get("task_id"): f for f in (state.read(rundir, "l2_findings") or []) if isinstance(f, dict)}
    flag_hit = eff_profile == "ctf" and (
        any(bool(f.get("ctf_flag_matched")) for f in findings_by_task.values() if isinstance(f, dict))
        or any(bool(a.get("ctf_flag_matched")) for a in attempts_all if isinstance(a, dict))
    )
    return attempts_all, by_task, findings_by_task, flag_hit


def run(rundir, *, interactive_hint=None, hint_file=None, escalate_model=None, escalate_model_name=None, auto=False):
    tasks = [t for t in (state.read(rundir, "l1") or []) if isinstance(t, dict) and isinstance(t.get("task_id"), str) and t.get("task_id")]
    task_by_id = {t["task_id"]: t for t in tasks}
    raw_meta, raw_ckpt = state.read(rundir, "meta"), state.read(rundir, "checkpoint")
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    checkpoint = raw_ckpt if isinstance(raw_ckpt, dict) else {}
    eff_profile = _parsers.normalize_profile(meta_cfg.get("profile") or checkpoint.get("profile") or "blackbox")
    eff_flag_re = meta_cfg.get("flag_regex") if isinstance(meta_cfg.get("flag_regex"), str) else None
    focus_on, max_esc_rounds = focus_escalation_enabled(), _max_esc_subrounds()

    attempts_all, by_task, findings_by_task, ctf_flag_already_hit = _load_attempt_and_finding_index(rundir, eff_profile)
    _a_tier_task_ids = {
        _tid for _card in ((state.read(rundir, "authz_queue") or ()) if evidence_assert.authz_force_human_enabled() else ())
        if isinstance(_card, dict) for _tid in (_card.get("task_ids") or ()) if isinstance(_tid, str) and _tid
    }

    cross_hits_by_rid: dict[str, dict] = {}
    if not ctf_flag_already_hit and cross_attack_pivot_enabled():
        pre_latest: dict[str, dict] = {}
        for _t in tasks:
            if _t.get("status") != "pending":
                _rid = state.root_task_id_of(_t)
                if _rid not in pre_latest or _safe_nonneg_int(_t.get("escalation_round"), 0) >= _safe_nonneg_int(pre_latest[_rid].get("escalation_round"), 0):
                    pre_latest[_rid] = _t
        l1_dirty = direct_t3_committed = False
        for _rid, _ptask in sorted(pre_latest.items()):
            _ptid = str(_ptask.get("task_id") or "")
            if _ptid in _a_tier_task_ids or _rid in _a_tier_task_ids:
                continue
            _hit = _scan_task_cross_attack_t3(rundir, _ptask, by_task.get(_ptid, []), profile=eff_profile, flag_regex=eff_flag_re)
            if not _hit:
                continue
            cross_hits_by_rid[_rid] = _hit
            if _hit.get("direct_t3_finding") is not True:
                continue
            _alt, _m, _ep = _hit["attack"], _norm_method(_hit.get("method") or _ptask.get("method")), str(_ptask.get("endpoint") or "").strip()
            _dk_ep, _cand_root = l1_plan._query_dedup_key(_ep, attack=_alt), l1_plan._stable_id(_m, _ep, _alt)
            _existing_done = next((
                et for et in tasks if isinstance(et, dict) and et.get("status") not in ("pending", "error")
                and str(et.get("attack") or "").strip().lower() == _alt and _norm_method(et.get("method")) == _m
                and l1_plan._query_dedup_key(et.get("endpoint"), attack=_alt) == _dk_ep
            ), None)
            _target_tid = str(_existing_done["task_id"]) if isinstance(_existing_done, dict) else f"{_cand_root}-xt3"
            if _commit_cross_attack_t3_finding(rundir, _ptask, _hit, _target_tid)[0]:
                direct_t3_committed = True
                if isinstance(_existing_done, dict):
                    if _existing_done.get("status") != "proven":
                        _existing_done["status"] = "proven"
                        l1_dirty = True
                    if isinstance(_hit.get("confirmed_param"), str) and _hit.get("confirmed_param"):
                        _existing_done["_confirmed_param"] = _hit["confirmed_param"]
        if l1_dirty:
            state.write(rundir, "l1", tasks)
        if direct_t3_committed:
            attempts_all, by_task, findings_by_task, ctf_flag_already_hit = _load_attempt_and_finding_index(rundir, eff_profile)

    decisions, strong_signals_by_task = [], {}
    for task_id, task in task_by_id.items():
        if task.get("status") == "pending":
            continue
        task_attempts, finding = by_task.get(task_id, []), findings_by_task.get(task_id)
        d = _classify(task_attempts, finding, attack=task.get("attack"), task=task, profile=eff_profile, rundir=rundir)
        sigs = extract_strong_signals(task, task_attempts, rundir=rundir) if focus_on else []
        strong_signals_by_task[task_id] = sigs
        if sigs:
            d["signals"]["strong_signals"] = [s["kind"] for s in sigs]
        mapped_kind = l1_plan.ATTACK_TO_KIND.get(task.get("attack"))
        prov = _decision_provenance(finding, task_attempts)
        decisions.append({
            "task_id": task_id, "endpoint": task.get("endpoint"), "attack": task.get("attack"),
            "level_reached": d["level"], "verdict": d["verdict"], "recommendation": d["recommendation"], "why": d["why"],
            "signals": d["signals"], "proposition": prov["proposition"], "evidence_ref": prov["evidence_ref"],
            "evidence_refs": prov["evidence_refs"], "evidence_tier": d["signals"].get("evidence_tier"),
            "kind_implemented": bool(mapped_kind and evidence_assert.is_implemented(mapped_kind)),
            "terminal": bool(d["signals"].get("terminal", False)), "escalation_round": _safe_nonneg_int(task.get("escalation_round"), 0),
        })
    decisions.sort(key=lambda x: x["task_id"])

    pending_roots = {state.root_task_id_of(t) for t in tasks if t.get("status") == "pending"}
    latest_by_root = {}
    for x in decisions:
        t = task_by_id[x["task_id"]]
        rid = state.root_task_id_of(t)
        if rid not in latest_by_root or _safe_nonneg_int(t.get("escalation_round"), 0) >= _safe_nonneg_int(latest_by_root[rid][0].get("escalation_round"), 0):
            latest_by_root[rid] = (t, x)

    _STOP_VERDICTS = frozenset({"proven", "likely", "absent", "preflight_blocked", "needs_assertion", "negative_claim", "explained", "no_data"})
    _task_ids_now = {t["task_id"] for t in tasks}
    ctf_extract_candidates, adaptive_hints_by_tid = [], {}
    if eff_profile == "ctf" and deep_verify.ctf_continue_on_safe_t3() and not ctf_flag_already_hit:
        extracted_roots = {state.root_task_id_of(tp) for tp in tasks if isinstance(tp, dict) and tp.get("focus_extraction") is True}
        continued_roots = {state.root_task_id_of(tp) for tp in tasks if isinstance(tp, dict) and tp.get("adaptive_extract_continued") is True}
        for rid, (task, x) in latest_by_root.items():
            if rid in pending_roots or task["task_id"] in _a_tier_task_ids or rid in _a_tier_task_ids:
                continue
            ok_ce, prog_hint = _match_ctf_extract_task(
                rundir, task, findings_by_task, _task_ids_now, extracted_roots, continued_roots, max_esc_rounds,
                allow_ab_t2_r0=True, attempts_for_task=by_task.get(task["task_id"], ()),
            )
            if ok_ce:
                if prog_hint:
                    adaptive_hints_by_tid[task["task_id"]] = prog_hint
                ctf_extract_candidates.append((task, x, [], True, "ctf_extract"))

    candidates = list(ctf_extract_candidates)
    if not ctf_flag_already_hit:
        skip_noise = _env_flag("FX_L25_SKIP_STATUS_NOISE")
        for rid, (task, x) in latest_by_root.items():
            atk_l, tid = str(task.get("attack") or "").strip().lower(), task["task_id"]
            if (
                rid in pending_roots or atk_l in authz_queue.A_TIER_ATTACKS or tid in _a_tier_task_ids or rid in _a_tier_task_ids
                or task.get("negative_claim") is True or x["verdict"] in _STOP_VERDICTS or tid in findings_by_task
            ):
                continue
            _st_list = (x.get("signals") or {}).get("statuses") if isinstance(x.get("signals"), dict) else None
            _ep_norm = contracts.url_path(task.get("endpoint") or "").rstrip("/").lower()
            if skip_noise:
                if x.get("verdict") == "blocked" and isinstance(_st_list, list) and _st_list and all(s == 403 for s in _st_list) and _ep_norm in _SERVER_STATUS_NOISE_PATHS:
                    continue
                if os.path.basename(_ep_norm) in _DOTFILE_403_NOISE_NAMES:
                    _df_st = [
                        a.get("status") for a in by_task.get(tid, [])
                        if isinstance(a, dict) and isinstance(a.get("status"), int) and not isinstance(a.get("status"), bool)
                        and contracts.url_path((a["request"].get("url") if isinstance(a.get("request"), dict) else a.get("url")) or "").rstrip("/").lower() == _ep_norm
                    ]
                    if _df_st and all(s in (403, 404) for s in _df_st):
                        continue

            cur_round, sigs = _safe_nonneg_int(task.get("escalation_round"), 0), (strong_signals_by_task.get(tid) or [])
            wm = state.get_task_working_memory(rundir, rid) if focus_on else None
            if isinstance(wm, dict):
                if wm.get("status") in ("stopped_t3", "stopped_ctf_flag", "exhausted"):
                    continue
                if _safe_nonneg_int(wm.get("rounds_used"), 0) >= (_safe_nonneg_int(wm.get("round_budget"), _focus_round_budget()) or _focus_round_budget()):
                    continue

            is_esc_rec = x["recommendation"] in ("escalate_encode", "escalate_different")
            ctf_ab_focus = bool(eff_profile == "ctf" and atk_l == "auth_bypass" and cur_round < 1 and is_esc_rec)
            p1_carrier_focus = bool(_is_p1_specialist_unfocused(task, atk_l, profile=eff_profile, rundir=rundir) and cur_round < 1 and is_esc_rec and (sigs or eff_profile == "ctf"))
            is_static_skip = bool(_ep_norm and (contracts.STATIC_EXT_RE.search(_ep_norm) or _PIVOT_STATIC_ASSET_SKIP_RE.search(_ep_norm)))
            if focus_on and not is_static_skip and (sigs or ctf_ab_focus or p1_carrier_focus) and atk_l not in _NON_FOCUS_DETERMINISTIC_ATTACKS:
                if cur_round >= max_esc_rounds:
                    if isinstance(wm, dict):
                        state.update_task_working_memory(rundir, rid, {"status": "exhausted"})
                    continue
                candidates.append((task, x, sigs, True, "focus"))
            elif (is_esc_rec or (atk_l in ("sensitive_file", "verbose_error") and any(s.get("kind") == "waf_reachable" for s in sigs))) and cur_round < 1:
                candidates.append((task, x, [], False, "shallow"))

    candidates.sort(key=lambda it: (0 if it[4] == "ctf_extract" else (1 if it[3] else 2), 1 if it[0].get("target_affinity") == "sibling" else 0, _ESCALATE_PRIORITY.get(it[0].get("attack"), 99), it[0]["task_id"]))
    existing, new_tasks, allow_vs = set(_task_ids_now), [], _allow_verify_script(eff_profile)

    for task, decision, sigs, is_focus, tag in candidates[:MAX_ESCALATIONS]:
        tid, rid, t_atts = task["task_id"], state.root_task_id_of(task), by_task.get(task["task_id"], [])
        if tag == "ctf_extract" or is_focus:
            wm = state.get_task_working_memory(rundir, rid)
            rb = _safe_nonneg_int((wm or {}).get("round_budget"), 0) or _focus_round_budget()
            rem = max(0, rb - _safe_nonneg_int((wm or {}).get("rounds_used"), 0))
            if rem <= 0:
                state.update_task_working_memory(rundir, rid, {"status": "exhausted"})
                continue
            f_rounds, next_r = min(12, rem), _safe_nonneg_int(task.get("escalation_round"), 0) + 1
            obs_paths = _extract_observed_known_paths(rundir, task, t_atts)
            wm_base = {
                "endpoint": str(task.get("endpoint") or ""), "method": str(task.get("method") or "GET").upper(),
                "attack": str(task.get("attack") or "").lower(), "profile": eff_profile,
                "status": "active", "round_budget": rb, "known_params": _merge_need_params(t_atts),
                **({"known_paths": obs_paths} if obs_paths else {}),
            }
            if tag == "ctf_extract":
                inferred_cv = (
                    dict((wm or {})["confirmed_vector"])
                    if isinstance((wm or {}).get("confirmed_vector"), dict) and (wm or {}).get("confirmed_vector")
                    else _infer_confirmed_vector_from_attempts(task, t_atts)
                )
                if inferred_cv:
                    task["_confirmed_vector"] = dict(inferred_cv)
                    if inferred_cv.get("param"):
                        task["_confirmed_param"] = inferred_cv["param"]
                    if inferred_cv.get("separator"):
                        task["_confirmed_sep"] = inferred_cv["separator"]
                    wm_base["confirmed_vector"] = inferred_cv
                state.update_task_working_memory(rundir, rid, wm_base)
                f_ce = findings_by_task.get(tid)
                is_t3_ce = bool(isinstance(f_ce, dict) and (str(f_ce.get("tier") or "") == evidence_assert.TIER_T3 or f_ce.get("assert_passed") is True))
                adap_hint = adaptive_hints_by_tid.get(tid, "")
                nt = _make_escalation_task(task, decision, t_atts, next_round=next_r, focus_escalation=True, focus_rounds=f_rounds, allow_verify_script=allow_vs, root_id=rid, extraction_focus=(is_t3_ce or bool(adap_hint)))
                if adap_hint:
                    nt.update({"adaptive_extract_continued": True, "partial_extract_hint": adap_hint[:80]})
                    nt["escalation_hint"] = f"{nt.get('escalation_hint') or ''}\n已提取部分进展（勿从头重跑，请从末尾继续）：{adap_hint[:80]}".strip()
            else:
                origin_u = contracts.url_origin(str(task.get("endpoint") or ""))
                wm_base.update({"strong_signals": sigs, "derived_artifacts": state.derived_artifacts_summary(rundir, origin=origin_u) if origin_u else []})
                state.update_task_working_memory(rundir, rid, wm_base)
                probe_params = _run_optional_l25_probes(rundir, rid, task, t_atts, meta=meta, meta_cfg=meta_cfg, sigs=sigs)
                nt = _make_escalation_task(task, decision, t_atts, next_round=next_r, focus_escalation=True, focus_rounds=f_rounds, allow_verify_script=allow_vs, extra_need_params=probe_params, root_id=rid)
        else:
            nt = _make_escalation_task(task, decision, t_atts)
        if nt["task_id"] not in existing:
            new_tasks.append(nt)
            existing.add(nt["task_id"])

    pivot_skip_counts: dict[str, int] = {}
    pivot_tasks: list[dict] = []
    existing_atk_keys = {
        (str(t.get("method") or "GET").strip().upper(), l1_plan._query_dedup_key(t.get("endpoint"), attack=t.get("attack")), str(t.get("attack") or "").strip().lower())
        for t in (*tasks, *new_tasks) if isinstance(t, dict) and t.get("endpoint")
    }
    if not ctf_flag_already_hit and cross_attack_pivot_enabled():
        pivot_cap, pivots_added = _max_cross_attack_pivots(), 0
        for _rid, (task, _dec) in sorted(latest_by_root.items()):
            tid = str(task.get("task_id") or "")
            if tid in _a_tier_task_ids or _rid in _a_tier_task_ids:
                pivot_skip_counts["pivot_a_tier_blocked"] = pivot_skip_counts.get("pivot_a_tier_blocked", 0) + 1
                continue
            t_atts = by_task.get(tid, [])
            hit = cross_hits_by_rid.get(_rid) or _scan_task_cross_attack_t3(rundir, task, t_atts, profile=eff_profile, flag_regex=eff_flag_re)
            if hit is None and carrier_focus_enabled() and str(task.get("attack") or "").strip().lower() == "xss" and _safe_nonneg_int(task.get("escalation_round"), 0) == 0 and tid not in findings_by_task:
                _tp_soft = contracts.url_path(str(task.get("endpoint") or ""))
                if not (_tp_soft and (contracts.STATIC_EXT_RE.search(_tp_soft) or _PIVOT_STATIC_ASSET_SKIP_RE.search(_tp_soft))):
                    _sld_soft = next((s for s in (strong_signals_by_task.get(tid) or ()) if isinstance(s, dict) and s.get("kind") == "status_length_diff"), None)
                    _disc_p = list(dict.fromkeys([*_extract_dynamic_attempt_params(task, t_atts), *(n for n in _merge_need_params(t_atts) if isinstance(n, str) and n)]))
                    if _sld_soft is not None and _disc_p:
                        hit = {
                            "attack": "ssti", "method": str(task.get("method") or "GET").strip().upper(),
                            "reason": f"同端点 XSS 探测发现动态响应参数 {','.join(_disc_p[:3])} 且标签受转义，联动核验模板注入",
                            "source_ref": str(_sld_soft.get("source_ref") or ""), "confirmed_param": _disc_p[0],
                            "discovered_params": list(_disc_p[:4]), "soft_carrier_pivot": True,
                        }
            if not hit:
                continue
            alt_atk = hit["attack"]
            if alt_atk in _NON_FOCUS_DETERMINISTIC_ATTACKS:
                pivot_skip_counts["pivot_deterministic_non_focus"] = pivot_skip_counts.get("pivot_deterministic_non_focus", 0) + 1
                continue
            m, ep = _norm_method(hit.get("method") or task.get("method")), str(task.get("endpoint") or "").strip()
            dedup_k = (m, l1_plan._query_dedup_key(ep, attack=alt_atk), alt_atk)
            if dedup_k in existing_atk_keys:
                pivot_skip_counts["pivot_already_exists"] = pivot_skip_counts.get("pivot_already_exists", 0) + 1
                continue
            if pivots_added >= pivot_cap:
                pivot_skip_counts["pivot_cap_reached"] = pivot_skip_counts.get("pivot_cap_reached", 0) + 1
                continue
            piv_task, piv_root = _make_cross_attack_pivot_task(task, hit, t_atts, focus_rounds=min(12, _focus_round_budget()), allow_verify_script=allow_vs)
            if piv_task["task_id"] in existing:
                pivot_skip_counts["pivot_already_exists"] = pivot_skip_counts.get("pivot_already_exists", 0) + 1
                continue
            obs_paths = _extract_observed_known_paths(rundir, task, t_atts)
            parent_wm = state.get_task_working_memory(rundir, _rid)
            if isinstance(parent_wm, dict):
                for kp in (parent_wm.get("known_paths") or ()):
                    if isinstance(kp, str) and kp.strip() and kp.strip() not in obs_paths and len(obs_paths) < 6:
                        obs_paths.append(kp.strip())
            state.update_task_working_memory(rundir, piv_root, {
                "endpoint": ep, "method": m, "attack": alt_atk, "profile": eff_profile,
                "status": "active", "round_budget": _focus_round_budget(),
                "strong_signals": [{"kind": f"dynamic_carrier_pivot:{alt_atk}" if hit.get("soft_carrier_pivot") else f"cross_attack_t3:{alt_atk}", "detail": str(auth.redact(hit["reason"]) or "")[:220], "source_ref": str(hit["source_ref"])[:160]}],
                "known_params": list(piv_task.get("need_params") or _merge_need_params(t_atts)),
                **({"known_paths": obs_paths} if obs_paths else {}),
            })
            pivot_tasks.append(piv_task)
            existing.add(piv_task["task_id"])
            existing_atk_keys.add(dedup_k)
            pivots_added += 1
        if pivot_tasks:
            new_tasks = pivot_tasks + new_tasks
        if pivot_skip_counts:
            print("  · 跨类派生跳过统计：%s" % ", ".join(f"{k}={v}" for k, v in sorted(pivot_skip_counts.items())))

    if not ctf_flag_already_hit:
        eff_interactive = bool(interactive_hint) if interactive_hint is not None else bool(meta_cfg.get("interactive_hint"))
        eff_esc_url = str(escalate_model if escalate_model is not None else (meta_cfg.get("escalate_model") or os.environ.get("FX_ESCALATE_MODEL_URL") or "")).strip()
        eff_esc_name = str(escalate_model_name if escalate_model_name is not None else (meta_cfg.get("escalate_model_name") or os.environ.get("FX_ESCALATE_MODEL_NAME") or "")).strip() or None
        if isinstance(hint_file, str) and hint_file.strip() and os.path.isfile(hint_file.strip()):
            try:
                hf_txt = open(hint_file.strip(), encoding="utf-8", errors="replace").read().strip()
                if hf_txt:
                    is_raw = bool(re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/\d", hf_txt, re.I))
                    state.record_hot_hint(rundir, {"kind": "raw_http" if is_raw else "direction", "raw_http": hf_txt if is_raw else "", "text": "" if is_raw else hf_txt})
            except Exception:  # noqa: BLE001
                pass

        pending_hot_hints = state.consume_hot_hints(rundir)
        esc_log_p = os.path.join(rundir, "logs", "l25-escalate.jsonl")
        max_esc_calls, esc_calls_used = _env_int("FX_ESCALATE_MAX_CALLS", 3, 0, 10), 0
        new_by_root = {state.root_task_id_of(nt): nt for nt in new_tasks if isinstance(nt, dict)}
        target_orig_c16 = contracts.url_origin(str(meta.get("target") or ""))
        bb_c16 = state.get_origin_blackboard(rundir, target_orig_c16) if target_orig_c16 else {}

        def _apply_relay(fam_task, fam_dec, fam_atts, relay_text: str, *, extra_params=(), updated_contract=None):
            rid_f = state.root_task_id_of(fam_task)
            clean_hint = _strict_blackbox_redact(relay_text, custom_flag_regex=eff_flag_re)[:240]
            if not clean_hint and not updated_contract:
                return
            wm_patch_r = {
                "endpoint": str(fam_task.get("endpoint") or ""), "method": str(fam_task.get("method") or "GET").upper(),
                "attack": str(fam_task.get("attack") or "").lower(), "profile": eff_profile, "status": "active", "reopen_for_relay": True,
                **({"relay_hints": [clean_hint]} if clean_hint else {}),
                **({"known_params": contracts.sanitize_param_names(extra_params)} if extra_params else {}),
            }
            wm_after = state.update_task_working_memory(rundir, rid_f, wm_patch_r)
            ex_nt = new_by_root.get(rid_f)
            if ex_nt is not None:
                if clean_hint:
                    prev_h = str(ex_nt.get("escalation_hint") or "").strip()
                    ex_nt["escalation_hint"] = (f"{prev_h}；接力指引：{clean_hint}" if prev_h else f"接力指引：{clean_hint}")[:420]
                if isinstance(updated_contract, dict):
                    ex_nt["request_contract"] = dict(updated_contract)
                if extra_params:
                    ex_nt["need_params"] = contracts.sanitize_param_names(list(ex_nt.get("need_params") or ()) + list(extra_params))
            elif len(new_tasks) < MAX_ESCALATIONS:
                nxt_r = _safe_nonneg_int(fam_task.get("escalation_round"), 0) + 1
                rem_r = max(4, _safe_nonneg_int(wm_after.get("round_budget"), 16) - _safe_nonneg_int(wm_after.get("rounds_used"), 0))
                base_for_esc = dict(fam_task, **({"request_contract": dict(updated_contract)} if isinstance(updated_contract, dict) else {}))
                nt_r = _make_escalation_task(base_for_esc, fam_dec, fam_atts, next_round=nxt_r, focus_escalation=True, focus_rounds=min(8, rem_r), allow_verify_script=allow_vs, extra_need_params=list(extra_params or ()), root_id=rid_f)
                if clean_hint:
                    prev_h = str(nt_r.get("escalation_hint") or "").strip()
                    nt_r["escalation_hint"] = (f"{prev_h}；接力指引：{clean_hint}" if prev_h else f"接力指引：{clean_hint}")[:420]
                if nt_r["task_id"] not in existing:
                    new_tasks.append(nt_r)
                    existing.add(nt_r["task_id"])
                    new_by_root[rid_f] = nt_r

        for hh in pending_hot_hints:
            req_tid = str(hh.get("task_id") or "").strip()
            req_rid = state.root_task_id_of(req_tid) if req_tid else ""
            if hh.get("kind") == "raw_http" and hh.get("raw_http"):
                parsed_hh = ingest_raw_http_hint(rundir, hh["raw_http"], custom_flag_regex=eff_flag_re)
                if not parsed_hh.get("ok"):
                    continue
                p_path = contracts.url_path(parsed_hh["url"])
                matched_pair = (latest_by_root.get(req_rid) if req_rid else None) or next(
                    (pair for _r, pair in sorted(latest_by_root.items()) if contracts.url_path(str(pair[0].get("endpoint") or "")) == p_path and str(pair[0].get("attack") or "").lower() not in authz_queue.A_TIER_ATTACKS),
                    None,
                )
                if matched_pair is not None:
                    ft, fd = matched_pair
                    _apply_relay(ft, fd, by_task.get(ft["task_id"], []), parsed_hh["summary"], extra_params=parsed_hh.get("params") or (), updated_contract=parsed_hh.get("contract"))
            elif hh.get("text"):
                clean_dir = _strict_blackbox_redact(hh["text"], custom_flag_regex=eff_flag_re)[:240]
                state.append_jsonl_with_ref(rundir, esc_log_p, {"event": "interactive_hint_relay", "kind": "direction", "ok": True, "task_id": req_tid, "hint": clean_dir})
                cands_hh = [latest_by_root[req_rid]] if (req_rid and req_rid in latest_by_root) else [
                    pair for _r, pair in sorted(latest_by_root.items())
                    if is_stalled_for_relay(pair[0], by_task.get(pair[0]["task_id"], []), pair[1], state.get_task_working_memory(rundir, _r), a_tier_ids=_a_tier_task_ids)
                ][:1]
                for ft, fd in cands_hh:
                    _apply_relay(ft, fd, by_task.get(ft["task_id"], []), clean_dir)

        if eff_interactive or eff_esc_url:
            for _rid_s, (st_task, st_dec) in sorted(latest_by_root.items()):
                st_atts = by_task.get(st_task["task_id"], [])
                st_wm = state.get_task_working_memory(rundir, _rid_s)
                if not is_stalled_for_relay(st_task, st_atts, st_dec, st_wm, a_tier_ids=_a_tier_task_ids):
                    continue
                stall_sum = build_sanitized_stall_summary(rundir, st_task, st_atts, st_dec, st_wm, bb_c16, custom_flag_regex=eff_flag_re)
                if eff_interactive:
                    if auto or not (hasattr(sys.stdin, "isatty") and sys.stdin.isatty()):
                        state.append_jsonl_with_ref(rundir, esc_log_p, {"event": "interactive_hint_relay", "kind": "tty_skipped", "ok": False, "reason": "non_interactive_tty", "task_id": st_task["task_id"]})
                    else:
                        print(f"\n  💡 [卡点观察摘要] {json.dumps(stall_sum, ensure_ascii=False)}")
                        try:
                            user_in = input("  请输入 1 句测试方向（或原始 HTTP 报文文件路径，直接回车跳过）：").strip()
                        except EOFError:
                            user_in = ""
                        if user_in:
                            if os.path.isfile(user_in):
                                ph = ingest_raw_http_hint(rundir, open(user_in, encoding="utf-8", errors="replace").read(), custom_flag_regex=eff_flag_re)
                                if ph.get("ok"):
                                    _apply_relay(st_task, st_dec, st_atts, ph["summary"], extra_params=ph.get("params") or (), updated_contract=ph.get("contract"))
                            else:
                                clean_u = _strict_blackbox_redact(user_in, custom_flag_regex=eff_flag_re)[:240]
                                state.append_jsonl_with_ref(rundir, esc_log_p, {"event": "interactive_hint_relay", "kind": "direction", "ok": True, "task_id": st_task["task_id"], "hint": clean_u})
                                _apply_relay(st_task, st_dec, st_atts, clean_u)
                if eff_esc_url and esc_calls_used < max_esc_calls:
                    esc_calls_used += 1
                    msgs = [
                        {"role": "system", "content": "You are a blackbox web security hypothesis advisor. Given a redacted endpoint observation summary, reply with ONE concise JSON object: {\"hypothesis\": \"<1-sentence next protocol/parameter check>\", \"candidate_params\": [\"param1\"]}."},
                        {"role": "user", "content": json.dumps(stall_sum, ensure_ascii=False)},
                    ]
                    esc_res = _agent.call_escalation_model(eff_esc_url, msgs, model=eff_esc_name, audit_log_path=esc_log_p, rundir=rundir, audit_meta={"task_id": st_task["task_id"], "root_task_id": _rid_s})
                    if esc_res.get("ok") and esc_res.get("content"):
                        raw_c = str(esc_res["content"]).strip()
                        hyp_txt, cand_ps = raw_c, []
                        try:
                            j_adv = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_c, flags=re.I).strip())
                            if isinstance(j_adv, dict):
                                hyp_txt = str(j_adv.get("hypothesis") or raw_c)
                                if isinstance(j_adv.get("candidate_params"), list):
                                    cand_ps = contracts.sanitize_param_names(j_adv["candidate_params"], max_items=6)
                        except ValueError:
                            pass
                        _apply_relay(st_task, st_dec, st_atts, f"[分流假设] {hyp_txt}", extra_params=cand_ps)

    disc_cap = max(0, int(MAX_DISCOVERED_ROUTE_TASKS))
    if not ctf_flag_already_hit and disc_cap > 0:
        try:
            raw_meta_disc = state.read(rundir, "meta")
            target_orig_disc = contracts.url_origin(str((raw_meta_disc or {}).get("target") or "") if isinstance(raw_meta_disc, dict) else "")
        except Exception:  # noqa: BLE001
            target_orig_disc = None
        if target_orig_disc:
            cand_routes = list(state.get_origin_blackboard(rundir, target_orig_disc).get("discovered_routes") or ())
            cand_routes.extend({"url": raw_du.strip(), "method": "GET"} for raw_du in (state.read(rundir, "l2_discovered") or ()) if isinstance(raw_du, str) and raw_du.strip())
            existing_ep_methods = set()
            for t in (*tasks, *new_tasks):
                if isinstance(t, dict) and t.get("endpoint"):
                    ep_p = contracts.url_path(str(t.get("endpoint") or ""))
                    existing_ep_methods.add((str(t.get("method") or "GET").upper(), ep_p))
                    if t.get("discovered_method"):
                        existing_ep_methods.add((str(t["discovered_method"]).upper(), ep_p))
            disc_unsafe_re = re.compile(r"(?:^|/)(?:delete|remove|destroy|drop|purge|truncate|logout|signout|revoke|cancel|reset)(?:/|$)", re.I)
            sens_ext_re = getattr(l1_plan, "_SENSITIVE_EXT_RE", re.compile(r"\.(?:env|bak|sql|git|conf|ini|yml|yaml)\Z", re.I))
            disc_added = 0
            for dr in cand_routes:
                if disc_added >= disc_cap:
                    break
                if not isinstance(dr, dict):
                    continue
                d_url, d_meth = str(dr.get("url") or "").strip(), str(dr.get("method") or "GET").strip().upper()
                if not d_url or contracts.url_origin(d_url) != target_orig_disc or contracts.has_placeholders(d_url) or d_meth not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    continue
                d_path = contracts.url_path(d_url)
                if contracts.STATIC_EXT_RE.search(d_path) or (d_meth != "GET" and disc_unsafe_re.search(d_path)) or (d_meth, d_path) in existing_ep_methods:
                    continue
                is_ro_bound = d_meth in ("PUT", "PATCH", "DELETE")
                eff_meth = "GET" if is_ro_bound else d_meth
                all_dr_params = list(dr.get("query_params") or ()) + list(dr.get("body_params") or ())
                if is_ro_bound:
                    d_atk = "unauth_access"
                elif sens_ext_re.search(d_path):
                    d_atk = "sensitive_file"
                elif d_meth == "POST" and any(w in d_path.lower() for w in ("login", "auth", "token")):
                    d_atk = "auth_bypass"
                elif all_dr_params and any(k in ("q", "id", "search", "query", "filter", "user", "username") for k in all_dr_params):
                    d_atk = "sqli"
                else:
                    d_atk = "unauth_access"
                if d_atk not in l1_plan.ATTACK_SPECS or d_atk in authz_queue.A_TIER_ATTACKS:
                    d_atk = "unauth_access"
                dedup_dk = (d_meth if is_ro_bound else eff_meth, l1_plan._query_dedup_key(d_url, attack=d_atk), d_atk)
                base_tid = l1_plan._stable_id(d_meth, d_url, d_atk)
                piv_tid = f"{base_tid}-piv1"
                if dedup_dk in existing_atk_keys or piv_tid in existing or base_tid in existing:
                    continue
                rc_disc = contracts.build_request_contract({
                    "url": d_url, "method": eff_meth, "query_params": dr.get("query_params") or [],
                    "body_params": [] if is_ro_bound else (dr.get("body_params") or []),
                    "request_content_type": "" if is_ro_bound else (dr.get("request_content_type") or ""),
                    "param_types": {} if is_ro_bound else (dr.get("param_types") or {}),
                    "json_like": False if is_ro_bound else ("json" in str(dr.get("request_content_type") or "").lower()),
                }, method=eff_meth)
                need_ps = list(dict.fromkeys([*(rc_disc.get("query_params") or ()), *(rc_disc.get("body_params") or ())]))[:6]
                new_t = {
                    "task_id": piv_tid, "root_task_id": base_tid, "endpoint": d_url, "method": eff_meth,
                    "attack": d_atk, "primitive": l1_plan.ATTACK_SPECS[d_atk]["primitive"], "priority": 1,
                    "reason": f"黑盒泄露产物/目录新发现隐藏同源路由（声明方法 {d_meth}）安全只读边界核验" if is_ro_bound else "黑盒泄露产物/目录新发现隐藏同源路由跟进核验",
                    "source": "discovered_route", "status": "pending", "escalation_round": 1, "request_contract": rc_disc,
                    **({"discovered_method": d_meth, "note": f"discovered_method={d_meth}; safe_methods=GET,OPTIONS"} if is_ro_bound else {}),
                    **({"need_params": need_ps} if need_ps else {}),
                }
                new_tasks.append(new_t)
                existing.add(piv_tid)
                existing_atk_keys.add(dedup_dk)
                existing_ep_methods.add((d_meth, d_path))
                disc_added += 1

    if new_tasks:
        state.write(rundir, "l1", tasks + new_tasks)
        print("  + 生成了 %d 条升级/新发现路由任务（常规上限 %d + 发现路由上限 %d）" % (len(new_tasks), MAX_ESCALATIONS, disc_cap))
        for t in new_tasks:
            print("    ↻ %-18s %s" % (t["attack"], _format_endpoint_brief(str(t["endpoint"]))))

    state.write(rundir, "l25", decisions)
    return decisions


def _format_endpoint_brief(url: str, max_len: int = 76) -> str:
    u = str(url or "").strip()
    if len(u) <= max_len:
        return u
    try:
        sp = urllib.parse.urlsplit(u)
        if sp.scheme and sp.netloc:
            prefix = f"{sp.scheme}://{sp.netloc}"
            rem = max_len - len(prefix) - 3
            if rem >= 12:
                return f"{prefix}/…/{u[-rem:].lstrip('/')}"
    except ValueError:
        pass
    return u[: max(8, max_len - 1)] + "…"
