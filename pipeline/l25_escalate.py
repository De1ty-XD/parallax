#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L2.5 分析进阶层：汇总单个任务的全部尝试，判定停止或升阶并回填后续任务交给 L2。

L2 各任务在独立执行上下文中运行（无法互见）；L2.5 统一聚合 l2_attempts，
仅做确定性聚合（不调模型、不生成 payload、不重判已 proven 发现，每轮最多升阶 8 条）。
"""
import json
import os
import re
import sys
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_MVP = os.path.join(_ROOT, "mvp")
for _p in (_HERE, _MVP):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import agent as _agent  # noqa: E402
import auth             # noqa: E402
import authz_queue      # noqa: E402
import checks           # noqa: E402
import contracts        # noqa: E402
import parsers as _parsers  # noqa: E402
import deep_verify      # noqa: E402
import evidence_assert  # noqa: E402
import guard            # noqa: E402
import l1_plan          # noqa: E402
import sec_tools        # noqa: E402
import state            # noqa: E402
import tools            # noqa: E402

STRONG_SIGNAL_KINDS = (
    "db_error",
    "template_error",
    "os_cli_output",
    "xml_parser_error",
    "status_length_diff",
    "waf_reachable",
    "derived_material",
    "d0_bimodal_carrier",
    "d0_reflected_carrier",
    "blackboard_xml_skeleton",
    "blackboard_state_auth",
)

_OS_CLI_OUTPUT_RE = re.compile(
    r"(?:(?:^|[\r\n>])\s*[dlcbps-][rwxstST-]{9}\s+\d+\s+[A-Za-z0-9_.-]+\s+[A-Za-z0-9_.-]+\s+\d+\s+"
    r"|(?:^|[\r\n>])\s*(?:ls|stat|cat|ping|nslookup|dig|whois|grep|tar|chmod|chown|sh|bash|/bin/sh):\s+"
    r"(?:cannot access|cannot stat|No such file|not found|syntax error|unexpected|invalid option|unknown host|Name or service not known)"
    r"|(?:^|[\r\n>])\s*(?:/bin/)?(?:ba|da|z)?sh:\s+[^\r\n]{0,80}(?:command not found|not found|syntax error)"
    r"|\bPING\s+\S+\s+\([^)]+\)\s+\d+(?:\(\d+\))?\s+bytes of data\b"
    r"|\b\d+\s+packets transmitted,\s+\d+\s+(?:packets\s+)?received\b"
    r"|is not recognized as an internal or external command"
    r"|The system cannot find the (?:file|path) specified)",
    re.I,
)
_XML_PARSER_ERROR_RE = re.compile(
    r"(?:DOMDocument::loadXML|SimpleXMLElement::__construct|simplexml_load_(?:string|file)"
    r"|SAXParseException|XMLStreamException|XmlException|System\.Xml\."
    r"|xml\.etree\.ElementTree\.ParseError|lxml\.etree\.XMLSyntaxError|ExpatError"
    r"|Start tag expected,\s*'<' not found|Premature end of data in tag"
    r"|EntityRef:\s*expecting ';'|xmlParseEntityRef)",
    re.I,
)
_OS_CLI_PIVOT_SOURCE_ATTACKS = frozenset({
    "path_traversal", "lfi", "sqli", "xss", "verbose_error", "ssti", "ssrf",
})
_XML_ERR_PIVOT_SOURCE_ATTACKS = frozenset({
    "upload", "verbose_error", "sqli", "path_traversal", "lfi", "ssti", "xss",
})

_DB_ERROR_RE = re.compile(
    r"(?:you have an error in your sql syntax|warning:\s*mysqli?_|unclosed quotation mark|"
    r"ORA-\d{5}|SQLITE_ERROR|sqlite3?\.\w+Error|PostgreSQL.*ERROR|pg_query|"
    r"SQLSTATE\[|ODBC SQL Server Driver|JDBC.*Exception)",
    re.I,
)
_TEMPLATE_ERROR_RE = re.compile(
    r"(?:jinja2\.(?:exceptions|Template)|TemplateNotFound|TemplateSyntaxError|UndefinedError|"
    r"Twig_Error|mako\.exceptions|freemarker\.|thymeleaf|VelocityException|"
    r"SyntaxError:\s*unexpected.*<%|\bERB::Util\b|\bActionView::Template::Error\b|"
    r"\berb\b(?:[^\w\r\n]{1,24}|[^\r\n]{0,24}\b(?:template|syntax|compile|render|parse)\s+)\berror\b)",
    re.I,
)
_NON_FOCUS_DETERMINISTIC_ATTACKS = frozenset({
    "jwt_alg_none", "missing_headers", "cookie_flags", "cors", "dir_listing",
    "credential_in_asset", "token_storage", "sensitive_file", "verbose_error",
})
_DERIVED_MATERIAL_AUTH_FAILURES = frozenset({
    "auth_enforced", "session_not_attached", "auth_setup_failed", "forbidden", "authentication_required",
})
_JWT_TOKEN_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")


def focus_escalation_enabled() -> bool:
    """焦点深挖总开关：FX_FOCUS_ESCALATION=0 时退回单轮 -esc1 逻辑。"""
    return os.environ.get("FX_FOCUS_ESCALATION", "1").strip() != "0"


def cross_attack_pivot_enabled() -> bool:
    """回滚开关：是否启用 L2.5 跨类严格 T3 证据派生（FX_L25_CROSS_ATTACK_PIVOT=0 关闭）。"""
    return os.environ.get("FX_L25_CROSS_ATTACK_PIVOT", "1").strip() != "0"


def os_cli_signal_enabled() -> bool:
    """回滚开关：是否启用非基线动态 OS CLI 输出/报错强信号识别（FX_L25_OS_CLI_SIGNAL=0 关闭）。"""
    return os.environ.get("FX_L25_OS_CLI_SIGNAL", "1").strip() != "0"


def xml_err_signal_enabled() -> bool:
    """回滚开关：是否启用非基线动态 XML 解析报错强信号识别（FX_L25_XML_ERR_SIGNAL=0 关闭）。"""
    return os.environ.get("FX_L25_XML_ERR_SIGNAL", "1").strip() != "0"


_LOG_RECORDS_CACHE: dict[str, tuple[tuple[int, int], list[tuple[int, dict]]]] = {}


def _cached_jsonl_records(abs_p: str) -> list[tuple[int, dict]]:
    """按 (mtime_ns, size) 缓存单个 JSONL 审计日志的解析结果，消除单任务 4 次重复逐行 json.loads。"""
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
    """只读核查同源 L0 GET 基线页是否已静态包含某特征，防止 POST/静态教学页误报。"""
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
            rec_m = str(rec.get("method") or "").strip().upper()
            if not rec_m:
                args_d, _, _, _ = _rec_request_parts(rec)
                rec_m = str(args_d.get("method") or "GET").strip().upper()
            if rec_m == "VIEW":
                rec_m = "GET"
            if rec_m != "GET":
                continue
            rec_u = str(rec.get("url") or "").strip()
            if not rec_u or contracts.url_origin(rec_u) != origin:
                continue
            if ((contracts.url_path(rec_u) or "/").rstrip("/") or "/") != norm_p:
                continue
            if urllib.parse.urlsplit(rec_u).query:
                continue
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            if ev_body and rx.search(ev_body):
                return True
    return False


def _max_cross_attack_pivots() -> int:
    try:
        raw = int(os.environ.get("FX_L25_MAX_PIVOTS", "2"))
    except (TypeError, ValueError):
        raw = 2
    return max(0, min(4, raw))


_PIVOT_XXE_REQ_RE = re.compile(r"<!doctype\b[^>]*<!entity\b|<!entity\b[^>]*system\b", re.I | re.S)
_PIVOT_CMDI_REQ_RE = re.compile(r"(?:;|\|\||\|&&|&&|\||`|\$\(|\r|\n|%0[ad]|%3b|%7c|%60)", re.I)
_PIVOT_SSTI_REQ_RE = re.compile(
    r"(?:\{\{|\$\{|#\{|<%=)\s*\d{1,6}\s*[+\-*]\s*\d{1,6}\s*(?:\}\}|\}|%>)",
    re.I,
)
_PIVOT_SQLI_REQ_RE = re.compile(
    r"(?:['\"]\s*(?:or|and|union)\b|\bunion\s+(?:all\s+)?select\b"
    r"|\b(?:sqlite_version|@@version)\s*\(|['\"](?:\s*--|\s*#))",
    re.I,
)
_PIVOT_SSRF_REQ_RE = re.compile(
    r"(?:(?:https?|file|gopher|dict)://|169\.254\.169\.254|metadata\.google\.internal)",
    re.I,
)
_PIVOT_TRAV_REQ_RE = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e|file://|php://|/etc/passwd|/etc/hosts|win\.ini)",
    re.I,
)
_PIVOT_STATIC_ASSET_SKIP_RE = re.compile(
    r"\.(?:css|png|jpg|jpeg|gif|ico|svg|webp|woff2?|ttf|eot|js|mjs|map)\Z",
    re.I,
)
_PIVOT_SPEC_LIST = (
    ("xxe", "xxe", _PIVOT_XXE_REQ_RE),
    ("cmdi", "cmdi", _PIVOT_CMDI_REQ_RE),
    ("ssti", "ssti", _PIVOT_SSTI_REQ_RE),
    ("sqli", "sqli", _PIVOT_SQLI_REQ_RE),
    ("ssrf", "ssrf", _PIVOT_SSRF_REQ_RE),
    ("path_traversal", "file_read", _PIVOT_TRAV_REQ_RE),
)


def _collect_task_l2_logs(rundir: str, task_id: str, attempts=None) -> list[tuple[str, str]]:
    """安全收集任务关联的 L2 审计日志文件（严格限定在 rundir/logs 目录内，返回 [(rel_name, abs_path)]）。"""
    if not rundir or not task_id:
        return []
    logs_dir = os.path.abspath(os.path.join(rundir, "logs"))
    if not os.path.isdir(logs_dir):
        return []
    found: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(rel_fn: str):
        base = os.path.basename(str(rel_fn or "").strip())
        if not base or not base.endswith(".jsonl"):
            return
        abs_p = os.path.abspath(os.path.join(logs_dir, base))
        if not abs_p.startswith(logs_dir + os.sep) or not os.path.isfile(abs_p):
            return
        if abs_p not in seen:
            seen.add(abs_p)
            found.append((base, abs_p))

    prefix = f"l2-{task_id}-"
    try:
        matched = [
            fn for fn in os.listdir(logs_dir)
            if fn.startswith(prefix)
            and fn.endswith(".jsonl")
            and len(fn) > len(prefix)
            and fn[len(prefix)].isdigit()
        ]
        matched.sort(key=lambda fn: os.path.getmtime(os.path.join(logs_dir, fn)), reverse=True)
        for fn in matched[:3]:
            _add(fn)
    except OSError:
        pass

    for a in (attempts or ()):
        if not isinstance(a, dict):
            continue
        ref = _attempt_ref(a)
        if not ref:
            continue
        parsed_ref = state.parse_evidence_ref(ref)
        raw_p = parsed_ref[0] if parsed_ref else ref.split("#", 1)[0].strip()
        if raw_p.startswith(f"logs/{prefix}"):
            tail = raw_p[5 + len(prefix):]
            if tail and tail[0].isdigit():
                _add(raw_p[5:])
    return found[:4]


def _extract_observed_known_paths(rundir: str, task: dict, attempts=None) -> list[str]:
    """从任务自身 L2 日志提取同源 2xx 非 HTML 结构/文本资源路径，供跨轮工作记忆保真。"""
    if not rundir or not isinstance(task, dict):
        return []
    tid = str(task.get("task_id") or "").strip()
    ep = str(task.get("endpoint") or "").strip()
    task_origin = contracts.url_origin(ep)
    task_path = (contracts.url_path(ep) or "/").rstrip("/") or "/"
    if not tid or not task_origin:
        return []
    out: list[str] = []
    for _fn, abs_p in _collect_task_l2_logs(rundir, tid, attempts):
        for _ln, rec in _cached_jsonl_records(abs_p):
            if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            rec_m = str(rec.get("method") or "").strip().upper()
            if not rec_m:
                args_d, _, _, _ = _rec_request_parts(rec)
                rec_m = str(args_d.get("method") or "GET").strip().upper()
            if rec_m == "VIEW":
                rec_m = "GET"
            if rec_m != "GET":
                continue
            rec_u = str(rec.get("url") or "").strip()
            if not rec_u or contracts.url_origin(rec_u) != task_origin:
                continue
            st = contracts.extract_audit_status(rec)
            if not (isinstance(st, int) and 200 <= st < 300):
                continue
            rp = (contracts.url_path(rec_u) or "/").rstrip("/") or "/"
            if rp == task_path or _PIVOT_STATIC_ASSET_SKIP_RE.search(rp):
                continue
            rh_raw = rec.get("result_head")
            rh = {}
            if isinstance(rh_raw, dict):
                rh = rh_raw
            elif isinstance(rh_raw, str) and rh_raw.lstrip().startswith("{"):
                try:
                    parsed = json.loads(rh_raw)
                    if isinstance(parsed, dict):
                        rh = parsed
                except ValueError:
                    rh = {}
            ct = str(rh.get("content_type") or "").split(";", 1)[0].strip().lower()
            is_useful = (
                "xml" in ct or "json" in ct or ct.startswith("text/plain")
                or rp.lower().endswith((".xml", ".xsd", ".wsdl", ".json", ".txt", ".yaml", ".yml"))
            )
            if not is_useful or ("html" in ct and not ct.startswith("text/plain")):
                continue
            if rp not in out:
                out.append(rp)
                if len(out) >= 6:
                    return out
    return out


_PIVOT_INHERIT_KEYS = (
    "anonymous", "identity_id", "pin_session", "requires_auth",
    "identity_requirement", "auth_requirement", "requirements",
    "focus_params", "support_endpoints", "request_contract", "target_affinity",
)


def _strip_multipart_framing(text: str) -> str:
    """仅保留 multipart/form-data 的表单值载荷体，剥离 boundary 与 MIME 头避免 ';'/'\\r\\n' 触发伪命令特征。"""
    if not isinstance(text, str) or "Content-Disposition:" not in text:
        return text
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or not lines[0].lstrip().startswith("--"):
        return text
    boundary_prefix = lines[0].strip()
    if len(boundary_prefix) < 4:
        return text
    body_vals: list[str] = []
    in_headers = False
    for ln in lines:
        s = ln.strip()
        if s.startswith(boundary_prefix):
            in_headers = True
            continue
        if in_headers:
            if s == "":
                in_headers = False
            continue
        if ln:
            body_vals.append(ln)
    return " ".join(body_vals)


def _rec_request_parts(rec: dict) -> tuple[dict, list[str], list[str], str]:
    """解析审计记录为 (args_dict, raw_parts, clean_parts, args_json)，不引入人工 '\\n' 拼接噪声。"""
    rec_u = str(rec.get("url") or "")
    raw_args = rec.get("args")
    args_d = {}
    if isinstance(raw_args, dict):
        args_d = raw_args
    elif isinstance(raw_args, str) and raw_args.strip():
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                args_d = parsed
        except ValueError:
            args_d = {}
    raw_parts: list[str] = []
    clean_parts: list[str] = []
    if rec_u:
        raw_parts.append(rec_u)
        clean_parts.append(rec_u)
        try:
            dec_u = urllib.parse.unquote_plus(rec_u)
            if dec_u != rec_u:
                raw_parts.append(dec_u)
                clean_parts.append(dec_u)
        except Exception:                                         # noqa: BLE001
            pass
    for k in ("data", "body", "json", "params", "files"):
        v = args_d.get(k)
        if isinstance(v, str) and v:
            raw_parts.append(v)
            clean_parts.append(_strip_multipart_framing(v))
        elif isinstance(v, (dict, list)) and v:
            try:
                s_v = json.dumps(v, ensure_ascii=False)
                raw_parts.append(s_v)
                clean_parts.append(s_v)
            except (TypeError, ValueError):
                pass
    args_json = json.dumps(args_d, ensure_ascii=False) if args_d else json.dumps({"url": rec_u}, ensure_ascii=False)
    return args_d, raw_parts, clean_parts, args_json


def _extract_param_value_parts(rec_u: str, args_d: dict) -> list[str]:
    """提取请求查询参数值与请求体标量字段值（不含目标 URL 自身的 http:// 前缀与 JSON 键名引号）。"""
    vals: list[str] = []
    if isinstance(rec_u, str) and "?" in rec_u:
        try:
            for _qk, qv in urllib.parse.parse_qsl(urllib.parse.urlsplit(rec_u).query, keep_blank_values=True):
                if isinstance(qv, str) and qv:
                    vals.append(qv)
        except ValueError:
            pass

    def _collect(node, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            vals.append(str(node))
            return
        if isinstance(node, str) and node:
            cleaned = _strip_multipart_framing(node)
            s_clean = cleaned.strip()
            if (s_clean.startswith("{") and s_clean.endswith("}")) or (s_clean.startswith("[") and s_clean.endswith("]")):
                try:
                    parsed_j = json.loads(s_clean)
                except ValueError:
                    parsed_j = None
                if isinstance(parsed_j, (dict, list)):
                    _collect(parsed_j, depth + 1)
                    return
            if (
                "=" in s_clean
                and not s_clean.lstrip().startswith("<")
                and ("\n" not in s_clean)
                and ("&" in s_clean or re.match(r"\A[A-Za-z0-9_.\-\[\]]+=", s_clean))
            ):
                try:
                    f_pairs = urllib.parse.parse_qsl(s_clean, keep_blank_values=True)
                except ValueError:
                    f_pairs = []
                if f_pairs:
                    for _fk, fv in f_pairs:
                        if isinstance(fv, str) and fv:
                            vals.append(fv)
                    return
            vals.append(cleaned)
            if "%" in cleaned:
                try:
                    unq = urllib.parse.unquote_plus(cleaned)
                    if unq != cleaned:
                        vals.append(unq)
                except Exception:                                 # noqa: BLE001
                    pass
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


def _parts_match_pivot_spec(
    alt_atk: str,
    req_rx,
    raw_parts: list[str],
    clean_parts: list[str],
    param_vals: list[str] | None = None,
) -> bool:
    if alt_atk == "xxe":
        targets = raw_parts
    elif alt_atk in ("ssrf", "sqli", "ssti"):
        targets = param_vals if param_vals is not None else clean_parts[1:]
    else:
        targets = clean_parts
    return any(bool(req_rx.search(p)) for p in targets if isinstance(p, str) and p)


def _rec_has_body_or_truncated(rec: dict, args_d: dict) -> bool:
    """判断请求是否带正文或因长度截断无法按空基线处理（防止截断的大 POST 污染空基线）。"""
    if rec.get("args_truncated") is True:
        return True
    if any(bool(args_d.get(bk)) for bk in ("data", "body", "json", "files")):
        return True
    raw_args = rec.get("args")
    if isinstance(raw_args, str) and raw_args.strip() and not args_d:
        try:
            parsed = json.loads(raw_args)
            if not isinstance(parsed, dict):
                return True
        except ValueError:
            return True
    return False


def _detect_dynamic_os_cli_output(rundir: str, task: dict, attempts=None) -> tuple[str, str] | None:
    """只读扫描任务自身同源 L2 审计日志，检出基线不含但带参响应动态出现的 OS CLI 输出/报错。"""
    if not os_cli_signal_enabled() or not rundir or not isinstance(task, dict):
        return None
    tid = str(task.get("task_id") or "").strip()
    ep = str(task.get("endpoint") or "").strip()
    task_method = str(task.get("method") or "GET").strip().upper()
    if task_method == "VIEW":
        task_method = "GET"
    task_origin = contracts.url_origin(ep)
    task_path = (contracts.url_path(ep) or "/").rstrip("/") or "/"
    if not tid or not ep or not task_origin:
        return None
    logs = _collect_task_l2_logs(rundir, tid, attempts)
    if not logs:
        return None

    baseline_has_cli = False
    candidate_hit: tuple[str, str] | None = None
    for rel_fn, abs_p in logs:
        for lineno, rec in _cached_jsonl_records(abs_p):
            if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            args_d, _raw_p, _clean_p, _aj = _rec_request_parts(rec)
            rec_m = str(rec.get("method") or args_d.get("method") or "GET").strip().upper()
            rec_u = str(rec.get("url") or args_d.get("url") or "").strip()
            if not rec_u or rec_m != task_method:
                continue
            if contracts.url_origin(rec_u) != task_origin:
                continue
            if ((contracts.url_path(rec_u) or "/").rstrip("/") or "/") != task_path:
                continue
            st = contracts.extract_audit_status(rec)
            if not (isinstance(st, int) and 200 <= st < 300):
                continue
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            if not ev_body:
                continue
            try:
                q_pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(rec_u).query, keep_blank_values=True)
            except ValueError:
                q_pairs = []
            has_nonempty_q = any(str(v or "").strip() for _k, v in q_pairs)
            has_body = _rec_has_body_or_truncated(rec, args_d)
            m_cli = _OS_CLI_OUTPUT_RE.search(ev_body)
            if not has_nonempty_q and not has_body:
                if m_cli:
                    baseline_has_cli = True
                continue
            if m_cli and candidate_hit is None:
                snip = re.sub(r"\s+", " ", m_cli.group(0)).strip()[:80]
                candidate_hit = (snip, f"log:logs/{rel_fn}#L{lineno}")
    if baseline_has_cli or candidate_hit is None:
        return None
    if _l0_page_matches_re(rundir, task_origin, task_path, _OS_CLI_OUTPUT_RE):
        return None
    return candidate_hit


def _detect_dynamic_xml_parser_error(rundir: str, task: dict, attempts=None) -> tuple[str, str] | None:
    """只读扫描任务自身同源 L2 审计日志，检出基线不含但带载响应动态出现的 XML 解析器报错。"""
    if not xml_err_signal_enabled() or not rundir or not isinstance(task, dict):
        return None
    tid = str(task.get("task_id") or "").strip()
    ep = str(task.get("endpoint") or "").strip()
    task_method = str(task.get("method") or "GET").strip().upper()
    if task_method == "VIEW":
        task_method = "GET"
    task_origin = contracts.url_origin(ep)
    task_path = (contracts.url_path(ep) or "/").rstrip("/") or "/"
    if not tid or not ep or not task_origin:
        return None
    logs = _collect_task_l2_logs(rundir, tid, attempts)
    if not logs:
        return None

    baseline_has_xml_err = False
    candidate_hit: tuple[str, str] | None = None
    for rel_fn, abs_p in logs:
        for lineno, rec in _cached_jsonl_records(abs_p):
            if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
                continue
            args_d, _raw_p, _clean_p, _aj = _rec_request_parts(rec)
            rec_m = str(rec.get("method") or args_d.get("method") or "GET").strip().upper()
            rec_u = str(rec.get("url") or args_d.get("url") or "").strip()
            if not rec_u or rec_m != task_method:
                continue
            if contracts.url_origin(rec_u) != task_origin:
                continue
            if ((contracts.url_path(rec_u) or "/").rstrip("/") or "/") != task_path:
                continue
            st = contracts.extract_audit_status(rec)
            if not (isinstance(st, int) and (200 <= st < 300 or st in (400, 415, 422, 500))):
                continue
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            if not ev_body:
                continue
            try:
                q_pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(rec_u).query, keep_blank_values=True)
            except ValueError:
                q_pairs = []
            has_nonempty_q = any(str(v or "").strip() for _k, v in q_pairs)
            has_body = _rec_has_body_or_truncated(rec, args_d)
            m_xml = _XML_PARSER_ERROR_RE.search(ev_body)
            if not has_nonempty_q and not has_body:
                if m_xml:
                    baseline_has_xml_err = True
                continue
            if m_xml and candidate_hit is None:
                snip = re.sub(r"\s+", " ", m_xml.group(0)).strip()[:80]
                candidate_hit = (snip, f"log:logs/{rel_fn}#L{lineno}")
    if baseline_has_xml_err or candidate_hit is None:
        return None
    if _l0_page_matches_re(rundir, task_origin, task_path, _XML_PARSER_ERROR_RE):
        return None
    return candidate_hit


def _parse_json_dict_head(raw_val) -> dict:
    if isinstance(raw_val, dict):
        return raw_val
    if not isinstance(raw_val, str) or not raw_val.lstrip().startswith("{"):
        return {}
    s = raw_val.strip()
    if s.endswith("…[TRUNCATED]"):
        s = s[: -len("…[TRUNCATED]")]
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        return {}


def _extract_ssti_eval_pairs_from_record(
    args_json: str, ev_body: str, baseline_body: str, rundir: str, origin: str, path: str,
) -> list[tuple[str, int]]:
    """提取单条 HTTP 记录中非原样回显且非基线静态数字的模板算术求值对 [(expr, val)]。"""
    if not isinstance(ev_body, str) or not ev_body:
        return []
    try:
        parsed = json.loads(args_json) if isinstance(args_json, str) else {}
    except ValueError:
        parsed = {}
    if not isinstance(parsed, dict):
        return []
    p_vals = _extract_param_value_parts(str(parsed.get("url") or ""), parsed)
    out: list[tuple[str, int]] = []
    for txt in p_vals:
        for m in evidence_assert._TEMPLATE_ARITH_RE.finditer(txt):
            left, op, right = int(m.group(1)), m.group(2), int(m.group(3))
            val = left + right if op == "+" else (left - right if op == "-" else left * right)
            raw_expr = m.group(0)
            if raw_expr in ev_body:
                continue
            val_rx = re.compile(r"(?<![\w.])%s(?![\w.])" % re.escape(str(val)))
            if not val_rx.search(ev_body):
                continue
            if baseline_body and val_rx.search(baseline_body):
                continue
            if _l0_page_matches_re(rundir, origin, path, val_rx):
                continue
            pair = (raw_expr.strip(), val)
            if pair not in out:
                out.append(pair)
    return out


def _scan_check_tool_cross_t3(
    rundir: str,
    task: dict,
    check_records: list[tuple[str, int, dict, dict, dict, str]],
    *,
    allow_same_attack: bool = False,
    profile: str = "blackbox",
    flag_regex: str | None = None,
) -> dict | None:
    """解析 L2 审计日志中 check_ssti / check_cors / check_jwt 的确定性阳性结果。"""
    cur_atk = str(task.get("attack") or "").strip().lower()
    ep = str(task.get("endpoint") or "").strip()
    task_origin = contracts.url_origin(ep)
    task_path = (contracts.url_path(ep) or "/").rstrip("/") or "/"
    if not ep or not task_origin:
        return None
    base_ctx = {"profile": profile, **({"flag_regex": flag_regex} if flag_regex else {})}

    for rel_fn, lineno, rec, args_d, rh_d, rh_str in check_records:
        tname = str(rec.get("tool") or "").strip()
        sref = f"log:logs/{rel_fn}#L{lineno}"
        ident = str(rec.get("identity_used") or "anonymous")
        tool_u = str(rh_d.get("url") or rec.get("url") or args_d.get("url") or "").strip()

        if tname == "check_ssti":
            if not allow_same_attack and cur_atk == "ssti":
                continue
            if allow_same_attack and cur_atk != "ssti":
                continue
            if not tool_u or contracts.url_origin(tool_u) != task_origin:
                continue
            if ((contracts.url_path(tool_u) or "/").rstrip("/") or "/") != task_path:
                continue
            if rh_d.get("verdict") != "bad":
                continue
            vuln_list = rh_d.get("vulnerable")
            if not isinstance(vuln_list, list) or not vuln_list:
                continue
            h0 = next((x for x in vuln_list if isinstance(x, dict)), None)
            if not isinstance(h0, dict):
                continue
            p_name = str(h0.get("param") or "").strip()
            payloads = h0.get("payloads") if isinstance(h0.get("payloads"), list) else []
            expected = h0.get("expected") if isinstance(h0.get("expected"), list) else []
            if not p_name or len(payloads) < 2 or len(expected) < 2:
                continue
            exp0, exp1 = str(expected[0] or "").strip(), str(expected[1] or "").strip()
            pl0 = str(payloads[0] or "").strip()
            if not exp0 or not exp1 or exp0 == exp1 or not pl0:
                continue
            if any(
                _l0_page_matches_re(rundir, task_origin, task_path, re.compile(r"(?<![\w.])%s(?![\w.])" % re.escape(ev_n)))
                for ev_n in (exp0, exp1)
            ):
                continue
            synth_args = json.dumps({"method": "GET", "url": tool_u, "params": {p_name: pl0}}, ensure_ascii=False)
            synth_ev = f"ssti_dual_eval:{exp0}/{exp1}"
            v = evidence_assert.assess_evidence("ssti", synth_ev, synth_args, 200, rh_str, context=dict(base_ctx))
            if not (isinstance(v, dict) and v.get("passed") is True and v.get("tier") == evidence_assert.TIER_T3):
                continue
            eng = str(h0.get("engine") or "template").strip()
            reason = f"check_ssti 双组独立乘积求值确认：参数 {p_name}（{eng}，{exp0}/{exp1}）"[:180]
            q_url = f"{tool_u}{'&' if '?' in tool_u else '?'}{urllib.parse.urlencode({p_name: pl0})}"
            return {
                "attack": "ssti",
                "method": "GET",
                "reason": reason,
                "source_ref": sref,
                "confirmed_param": p_name,
                "direct_t3_finding": True,
                "request": {"method": "GET", "url": q_url, "body": None},
                "response_short": f"200 · {str(rh_d.get('conclusion') or reason)[:180]}",
                "identity_used": ident,
                "proposition": dict(v.get("proposition") or {}),
                **({"ctf_flag_matched": True, "ctf_flag_value": str(v.get("ctf_flag_value") or "")}
                   if v.get("ctf_flag_matched") else {}),
            }

        elif tname == "check_cors":
            if not allow_same_attack and cur_atk == "cors":
                continue
            if allow_same_attack and cur_atk != "cors":
                continue
            if not tool_u or contracts.url_origin(tool_u) != task_origin:
                continue
            if ((contracts.url_path(tool_u) or "/").rstrip("/") or "/") != task_path:
                continue
            if rh_d.get("verdict") not in ("cors_reflected_with_credentials", "cors_wildcard_with_credentials"):
                continue
            acao_v = str(rh_d.get("acao") or "")
            acac_v = "true" if rh_d.get("credentials_allowed") is True else str(rh_d.get("access_control_allow_credentials") or "")
            cors_rh = json.dumps({
                "cors": {
                    "access-control-allow-origin": acao_v,
                    "access-control-allow-credentials": acac_v,
                }
            }, ensure_ascii=False)
            v = evidence_assert.assess_evidence(
                "cors", "", json.dumps({"method": "GET", "url": tool_u}), 200, cors_rh,
                context=dict(base_ctx),
            )
            if not (isinstance(v, dict) and v.get("passed") is True and v.get("tier") == evidence_assert.TIER_T3):
                continue
            reason = str(rh_d.get("conclusion") or v.get("reason") or "check_cors 双源反射带凭据确认")[:180]
            return {
                "attack": "cors",
                "method": "GET",
                "reason": reason,
                "source_ref": sref,
                "direct_t3_finding": True,
                "request": {"method": "GET", "url": tool_u, "body": None},
                "response_short": f"200 · {reason[:180]}",
                "identity_used": ident,
                "proposition": dict(v.get("proposition") or {}),
            }

        elif tname == "check_jwt" and not allow_same_attack:
            if tool_u and contracts.url_origin(tool_u) != task_origin:
                continue
            if rh_d.get("verdict") != "bad":
                continue
            issues = rh_d.get("issues") if isinstance(rh_d.get("issues"), list) else []
            crit_items = {
                str(it.get("item") or "")
                for it in issues
                if isinstance(it, dict) and it.get("severity") in ("critical", "high")
            }
            if not crit_items:
                continue
            ws = rh_d.get("weak_secret")
            if isinstance(ws, str) and ws.strip() and not ws.strip().startswith("<"):
                try:
                    state.record_derived_artifact(rundir, {
                        "kind": "jwt_secret",
                        "name": "jwt_hs_secret",
                        "value": ws.strip(),
                        "origin": ep,
                        "source_ref": sref,
                    })
                except Exception:                                 # noqa: BLE001
                    pass
            if "alg_none" in crit_items and cur_atk != "jwt_alg_none":
                return {
                    "attack": "jwt_alg_none",
                    "reason": str(rh_d.get("conclusion") or "check_jwt 检出 alg=none 令牌支持候选")[:180],
                    "source_ref": sref,
                    "direct_t3_finding": False,
                }
            if (crit_items & {"weak_hs_secret", "leaked_hs_secret"}) and cur_atk not in ("auth_bypass", "jwt_alg_none"):
                return {
                    "attack": "auth_bypass",
                    "reason": str(rh_d.get("conclusion") or "check_jwt 离线爆破命中 HS 签名密钥")[:180],
                    "source_ref": sref,
                    "direct_t3_finding": False,
                }
    return None


def _scan_task_cross_attack_t3(
    rundir: str,
    task: dict,
    attempts=None,
    *,
    profile: str = "blackbox",
    flag_regex: str | None = None,
) -> dict | None:
    """对单任务自身同源 L2 审计日志（HTTP + check_* 专职工具）做高精确度跨类严格 T3 核验。"""
    if not rundir or not isinstance(task, dict):
        return None
    tid = str(task.get("task_id") or "").strip()
    cur_atk = str(task.get("attack") or "").strip().lower()
    ep = str(task.get("endpoint") or "").strip()
    task_method = str(task.get("method") or "GET").strip().upper()
    if task_method == "VIEW":
        task_method = "GET"
    task_origin = contracts.url_origin(ep)
    task_path = (contracts.url_path(ep) or "/").rstrip("/") or "/"
    if not tid or not ep or not task_origin:
        return None

    logs = _collect_task_l2_logs(rundir, tid, attempts)
    if not logs:
        return None

    records: list[tuple[str, int, dict, int, str, list[str], list[str], list[str], str, str]] = []
    check_records: list[tuple[str, int, dict, dict, dict, str]] = []
    baseline_rec = None
    for rel_fn, abs_p in logs:
        for lineno, rec in _cached_jsonl_records(abs_p):
            if rec.get("event") != "tool_call":
                continue
            tname = rec.get("tool")
            if tname in ("check_ssti", "check_jwt", "check_cors"):
                if rec.get("ok") is not True:
                    continue
                args_d, _rp, _cp, _aj = _rec_request_parts(rec)
                rh_raw = rec.get("result_head")
                rh_d = _parse_json_dict_head(rh_raw)
                rh_str = rh_raw if isinstance(rh_raw, str) else json.dumps(rh_d, ensure_ascii=False)
                if rh_d:
                    check_records.append((rel_fn, lineno, rec, args_d, rh_d, rh_str))
                continue
            if tname != "http_request":
                continue
            args_d, raw_parts, clean_parts, args_json = _rec_request_parts(rec)
            rec_m = str(rec.get("method") or args_d.get("method") or "GET").strip().upper()
            rec_u = str(rec.get("url") or args_d.get("url") or "").strip()
            if not rec_u or rec_m != task_method:
                continue
            if contracts.url_origin(rec_u) != task_origin:
                continue
            if ((contracts.url_path(rec_u) or "/").rstrip("/") or "/") != task_path:
                continue
            st = contracts.extract_audit_status(rec)
            if not (isinstance(st, int) and 200 <= st < 300):
                continue
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            rh_raw = rec.get("result_head")
            rh_str = rh_raw if isinstance(rh_raw, str) else (
                json.dumps(rh_raw, ensure_ascii=False) if isinstance(rh_raw, dict) else "{}"
            )
            if not ev_body and isinstance(rh_raw, str) and rh_raw.lstrip().startswith("{"):
                rh_d = _parse_json_dict_head(rh_raw)
                if isinstance(rh_d.get("body_head"), str):
                    ev_body = rh_d["body_head"]
            if not ev_body:
                continue
            param_vals = _extract_param_value_parts(rec_u, args_d)
            entry = (rel_fn, lineno, rec, st, ev_body, raw_parts, clean_parts, param_vals, args_json, rh_str)
            records.append(entry)
            if baseline_rec is None and not any(
                _parts_match_pivot_spec(a_k, rx, raw_parts, clean_parts, param_vals)
                for a_k, _ak, rx in _PIVOT_SPEC_LIST
            ):
                baseline_rec = entry

    # 优先检查 check_ssti / check_cors 确定性双探针工具阳性
    if check_records:
        chk_hit = _scan_check_tool_cross_t3(
            rundir, task, check_records, allow_same_attack=False,
            profile=profile, flag_regex=flag_regex,
        )
        if chk_hit is not None and chk_hit.get("direct_t3_finding") is True:
            return chk_hit

    baseline_t3_cache: dict[str, bool] = {}
    base_body_str = baseline_rec[4] if baseline_rec is not None else ""
    base_eval_ctx = {"profile": profile, **({"flag_regex": flag_regex} if flag_regex else {})}

    def _is_baseline_t3(assess_kind: str) -> bool:
        if baseline_rec is None:
            return False
        if assess_kind in baseline_t3_cache:
            return baseline_t3_cache[assess_kind]
        try:
            bv = evidence_assert.assess_evidence(
                assess_kind, baseline_rec[4], baseline_rec[8], baseline_rec[3], baseline_rec[9],
                context=dict(base_eval_ctx),
            )
            res = bool(
                isinstance(bv, dict)
                and bv.get("passed") is True
                and bv.get("supported") is True
                and bv.get("tier") == evidence_assert.TIER_T3
            )
        except Exception:                                         # noqa: BLE001
            res = False
        baseline_t3_cache[assess_kind] = res
        return res

    distinct_ssti_evals: list[tuple[str, int]] = []
    for _rfn, _lno, _rc, _st, ev_b, _rp, _cp, p_vals, a_json, _rhs in records:
        if _parts_match_pivot_spec("ssti", _PIVOT_SSTI_REQ_RE, _rp, _cp, p_vals):
            for pair in _extract_ssti_eval_pairs_from_record(
                a_json, ev_b, base_body_str, rundir, task_origin, task_path,
            ):
                if all(pair[0] != ex and pair[1] != ev_v for ex, ev_v in distinct_ssti_evals):
                    distinct_ssti_evals.append(pair)

    # 单条记录按特异性顺序 (xxe -> cmdi -> ssti -> sqli -> ssrf -> path_traversal) 归因至唯一主类别
    for rel_fn, lineno, rec, st, ev_body, raw_parts, clean_parts, param_vals, args_json, rh_str in records:
        primary_atk = None
        primary_reason = ""
        primary_verdict = None
        direct_t3 = True
        for cand_atk, assess_kind, req_rx in _PIVOT_SPEC_LIST:
            if not _parts_match_pivot_spec(cand_atk, req_rx, raw_parts, clean_parts, param_vals):
                continue
            if _is_baseline_t3(assess_kind):
                continue
            ctx_eval: dict = dict(base_eval_ctx)
            if base_body_str:
                ctx_eval["differential"] = {"baseline": {"status": 200, "body": base_body_str}}
            try:
                v = evidence_assert.assess_evidence(
                    assess_kind, ev_body, args_json, st, rh_str,
                    context=ctx_eval,
                )
            except Exception:                                     # noqa: BLE001
                continue
            if (
                isinstance(v, dict)
                and v.get("passed") is True
                and v.get("supported") is True
                and v.get("tier") == evidence_assert.TIER_T3
            ):
                if cand_atk == "ssti":
                    rec_pairs = _extract_ssti_eval_pairs_from_record(
                        args_json, ev_body, base_body_str, rundir, task_origin, task_path,
                    )
                    has_engine_secret = bool(
                        evidence_assert._SSTI_SECRET_RE.search(ev_body)
                        and evidence_assert._TEMPLATE_ENGINE_RE.search(ev_body)
                    )
                    if not has_engine_secret:
                        if len(distinct_ssti_evals) >= 2 and rec_pairs:
                            direct_t3 = True
                        elif len(rec_pairs) == 1 and abs(rec_pairs[0][1]) >= 100:
                            direct_t3 = False
                        else:
                            continue
                primary_atk = cand_atk
                primary_reason = str(v.get("reason") or f"审计日志命中 {cand_atk} 严格 T3 证据")[:180]
                primary_verdict = v
                break
        if primary_atk is None:
            continue
        if primary_atk == cur_atk:
            continue
        if primary_atk == "path_traversal" and cur_atk in ("lfi", "path_traversal"):
            continue
        rec_u = str(rec.get("url") or "").strip()
        try:
            a_obj = json.loads(args_json) if isinstance(args_json, str) else {}
        except ValueError:
            a_obj = {}
        req_body = None
        if isinstance(a_obj, dict):
            for bk in ("data", "body", "json"):
                if a_obj.get(bk) is not None:
                    req_body = a_obj.get(bk)
                    break
        return {
            "attack": primary_atk,
            "method": task_method,
            "reason": primary_reason,
            "source_ref": f"log:logs/{rel_fn}#L{lineno}",
            "direct_t3_finding": direct_t3,
            "request": {"method": task_method, "url": rec_u or ep, "body": req_body},
            "response_short": f"{st} · {re.sub(r'\\s+', ' ', ev_body).strip()[:180]}",
            "identity_used": str(rec.get("identity_used") or "anonymous"),
            "proposition": dict((primary_verdict or {}).get("proposition") or {}),
            **({"ctf_flag_matched": True, "ctf_flag_value": str((primary_verdict or {}).get("ctf_flag_value") or "")}
               if (primary_verdict or {}).get("ctf_flag_matched") else {}),
        }

    if check_records:
        chk_sig = _scan_check_tool_cross_t3(
            rundir, task, check_records, allow_same_attack=False,
            profile=profile, flag_regex=flag_regex,
        )
        if chk_sig is not None:
            return chk_sig

    if cur_atk in _OS_CLI_PIVOT_SOURCE_ATTACKS and os_cli_signal_enabled():
        cli_hit = _detect_dynamic_os_cli_output(rundir, task, attempts)
        if cli_hit is not None:
            snip, sref = cli_hit
            return {
                "attack": "cmdi",
                "reason": f"带参响应动态出现非基线 OS CLI 输出/报错（{snip[:60]}）",
                "source_ref": sref,
                "direct_t3_finding": False,
            }
    if cur_atk in _XML_ERR_PIVOT_SOURCE_ATTACKS and xml_err_signal_enabled():
        rc_t = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        has_xml_carrier = bool(
            task_method in ("POST", "PUT", "PATCH")
            or rc_t.get("query_params")
            or rc_t.get("body_params")
            or rc_t.get("has_file_input")
            or urllib.parse.urlsplit(ep).query
        )
        if has_xml_carrier:
            xml_hit = _detect_dynamic_xml_parser_error(rundir, task, attempts)
            if xml_hit is not None:
                snip, sref = xml_hit
                return {
                    "attack": "xxe",
                    "reason": f"带载响应动态出现非基线 XML 解析器报错（{snip[:60]}）",
                    "source_ref": sref,
                    "direct_t3_finding": False,
                }
    return None


def _commit_cross_attack_t3_finding(
    rundir: str,
    parent_task: dict,
    hit: dict,
    target_task_id: str,
) -> tuple[bool, str]:
    """将已达严格 T3 标准的异类/专职工具证据落盘至 l2_findings.json 与 l2_attempts.json。
    先在内存完整构造并校验 finding，再调用 _persist_task_artifacts 按 finding -> attempt 顺序原子落盘。
    """
    if not rundir or not isinstance(parent_task, dict) or not isinstance(hit, dict):
        return False, "invalid_cross_t3_input"
    if hit.get("direct_t3_finding") is not True:
        return False, "not_direct_t3"
    alt_atk = str(hit.get("attack") or "").strip().lower()
    sref = str(hit.get("source_ref") or "").strip()
    ep = str(parent_task.get("endpoint") or "").strip()
    eff_method = str(hit.get("method") or parent_task.get("method") or "GET").strip().upper()
    if eff_method == "VIEW":
        eff_method = "GET"
    if not alt_atk or not sref or not ep or not target_task_id:
        return False, "missing_cross_t3_fields"

    dedup_ep = l1_plan._query_dedup_key(ep, attack=alt_atk)
    existing_findings = state.read(rundir, "l2_findings") or []
    for ef in existing_findings:
        if not isinstance(ef, dict):
            continue
        if ef.get("evidence_ref") == sref:
            return False, "evidence_ref_already_recorded"
        ef_atk = str(ef.get("attack") or "").strip().lower()
        ef_ep = l1_plan._query_dedup_key(str(ef.get("endpoint") or ""), attack=ef_atk)
        if ef_atk == alt_atk and ef_ep == dedup_ep and (
            ef.get("tier") == evidence_assert.TIER_T3 or ef.get("assert_passed") is True
        ):
            return False, "attack_endpoint_already_confirmed"

    reason = str(hit.get("reason") or f"审计日志命中 {alt_atk} 严格 T3 证据").strip()[:220]
    ident = str(hit.get("identity_used") or "anonymous").strip() or "anonymous"
    req_d = hit.get("request") if isinstance(hit.get("request"), dict) else {}
    req_obj = {
        "method": str(req_d.get("method") or eff_method).upper(),
        "url": str(req_d.get("url") or ep),
        "body": req_d.get("body"),
    }
    resp_short = str(hit.get("response_short") or f"200 · {reason}")[:220]
    prop = dict(hit.get("proposition") or {}) if isinstance(hit.get("proposition"), dict) else {}
    prop["principal"] = ident
    prop["action"] = eff_method
    prop["resource"] = ep
    prop["observed"] = str(prop.get("observed") or reason)
    flag_matched = bool(hit.get("ctf_flag_matched"))
    flag_val = str(hit.get("ctf_flag_value") or "").strip()
    label = l1_plan.ATTACK_LABELS.get(alt_atk, alt_atk)
    ev_text = f"[跨类严格 T3 复审] {reason}"
    if flag_val and flag_val not in ev_text:
        ev_text = f"{ev_text}\n[CTF Flag] {flag_val}"
    finding = {
        "task_id": str(target_task_id),
        "endpoint": ep,
        "attack": alt_atk,
        "source_task_id": str(parent_task.get("task_id") or ""),
        "source_task_attack": str(parent_task.get("attack") or ""),
        "title": f"{label}：{ep}（{reason[:80]}）"[:220],
        "model_evidence": ev_text[:600],
        "request": req_obj,
        "identity_used": ident,
        "response_short": resp_short,
        "evidence_ref": sref,
        "assert_passed": True,
        "assert_supported": True,
        "assert_reason": reason,
        "tier": evidence_assert.TIER_T3,
        **({"ctf_flag_matched": True} if flag_matched else {}),
        **({"ctf_flag_value": flag_val} if flag_val else {}),
        "confidence": "confirmed",
        "proposition": prop,
        "missing": [],
        "outputs": {},
    }
    attempt = {
        "task_id": str(target_task_id),
        "attempt_no": 1,
        "identity_used": ident,
        "auth_presented": {"kind": "none", "header": None, "cookie_names": []},
        "auth_signal": "unknown",
        "request": req_obj,
        "response_short": resp_short,
        "status": 200,
        "assert_passed": True,
        "assert_supported": True,
        "assert_tier": evidence_assert.TIER_T3,
        **({"ctf_flag_matched": True} if flag_matched else {}),
        **({"ctf_flag_value": flag_val} if flag_val else {}),
        "assert_terminal": True,
        "assert_missing": [],
        "assert_proposition": prop,
        "assert_reason": reason,
        "endpoint_is_target": True,
        "authz_observation_in_scope": False,
        "waf_decision": "none",
        "endpoint_check": {"matched": True, "reason_code": "match"},
        "waf_evidence": None,
        "assert_state": "passed",
        "primary_failure": "none",
        "counts_as_target_check": True,
        "evidence_ref": sref,
        "outputs": {},
        "used_derived_token": False,
        "used_alg_none": False,
        "need_params": [hit["confirmed_param"]] if isinstance(hit.get("confirmed_param"), str) and hit.get("confirmed_param") else [],
    }
    try:
        import l2_execute as _l2_exec
        ok_p, err_p = _l2_exec._persist_task_artifacts(rundir, finding, [attempt])
        return bool(ok_p), str(err_p or ("committed" if ok_p else "persist_failed"))
    except Exception as exc:                                      # noqa: BLE001
        return False, f"persist_exception:{type(exc).__name__}"


def _make_cross_attack_pivot_task(
    parent_task: dict,
    pivot_hit: dict,
    attempts=None,
    *,
    focus_rounds: int = 12,
    allow_verify_script: bool = False,
) -> tuple[dict, str]:
    """构造严格继承父任务方法与认证约束的跨类核验派生任务（不覆写 primitive 或泄漏异类断言约束）。"""
    alt_atk = str(pivot_hit["attack"]).strip().lower()
    method = str(pivot_hit.get("method") or parent_task.get("method") or "GET").strip().upper()
    if method == "VIEW":
        method = "GET"
    endpoint = str(parent_task.get("endpoint") or "").strip()
    new_root = l1_plan._stable_id(method, endpoint, alt_atk)
    tid = f"{new_root}-piv1"
    spec = l1_plan.ATTACK_SPECS.get(alt_atk, {})
    merged_need = list(_merge_need_params(attempts or []))
    for sp_k in (pivot_hit.get("discovered_params") or ()):
        if isinstance(sp_k, str) and sp_k and sp_k not in merged_need:
            merged_need.append(sp_k)
    c_param = str(pivot_hit.get("confirmed_param") or "").strip()
    if c_param and c_param not in merged_need:
        merged_need.insert(0, c_param)
    is_soft = bool(pivot_hit.get("soft_carrier_pivot"))
    out = {
        "task_id": tid,
        "root_task_id": new_root,
        "parent_task_id": str(parent_task.get("task_id") or ""),
        "endpoint": endpoint,
        "method": method,
        "attack": alt_atk,
        "primitive": spec.get("primitive") or "param_differential",
        "priority": 1,
        "tier": 0,
        "reason": (
            f"L2.5 动态回显参数联动派生（源自 {parent_task.get('attack')}）：{pivot_hit['reason']}"[:180]
            if is_soft
            else f"L2.5 跨类严格 T3 证据派生（源自 {parent_task.get('attack')}）：{pivot_hit['reason']}"[:180]
        ),
        "source": "cross_attack_pivot",
        "escalation_round": 1,
        "focus_escalation": True,
        "focus_rounds": max(1, min(15, int(focus_rounds or 12))),
        "allow_verify_script": bool(allow_verify_script),
        "escalation_hint": (
            f"上一轮同端点探测（{pivot_hit['source_ref']}）发现动态响应参数 {','.join(merged_need[:4])}（{pivot_hit['reason']}）。"
            f"请直接对这些参数核验 {alt_atk}（优先调 check_ssti 或模板算术探针）。"
            if is_soft
            else (
                f"上一轮同端点审计日志（{pivot_hit['source_ref']}）已命中 {alt_atk} 严格 T3 证据"
                f"（{pivot_hit['reason']}）。请直接围绕 {alt_atk} 完成独立复现与深度验证，复用已知同源关联路径。"
            )
        ),
        "need_params": merged_need,
        **({"focus_params": list(merged_need[:4])} if is_soft and merged_need else {}),
        "status": "pending",
    }
    for key in _PIVOT_INHERIT_KEYS:
        if is_soft and merged_need and key == "focus_params":
            continue
        if key in parent_task and parent_task[key] is not None:
            val = parent_task[key]
            out[key] = list(val) if isinstance(val, list) else (dict(val) if isinstance(val, dict) else val)
    if c_param:
        cur_fp = list(out.get("focus_params") or [])
        if c_param not in cur_fp:
            out["focus_params"] = [c_param] + cur_fp
        out["_confirmed_param"] = c_param
    return out, new_root


def has_cross_attack_pivot_candidates(rundir: str, batch_tasks) -> bool:
    """供 run.py 判定是否需要再触发一次 L2.5 以消费跨类严格 T3 派生候选（零副作用、只读）。"""
    if not cross_attack_pivot_enabled() or _max_cross_attack_pivots() <= 0 or not rundir:
        return False
    all_tasks = state.read(rundir, "l1") or []
    existing_keys = {
        (
            str(t.get("method") or "GET").strip().upper(),
            l1_plan._query_dedup_key(t.get("endpoint"), attack=t.get("attack")),
            str(t.get("attack") or "").strip().lower(),
        )
        for t in all_tasks
        if isinstance(t, dict) and t.get("endpoint")
    }
    for t in (batch_tasks or ()):
        if not isinstance(t, dict):
            continue
        hit = _scan_task_cross_attack_t3(rundir, t)
        if not hit:
            continue
        m = str(hit.get("method") or t.get("method") or "GET").strip().upper()
        if m == "VIEW":
            m = "GET"
        ep = str(t.get("endpoint") or "")
        alt = hit["attack"]
        if alt in _NON_FOCUS_DETERMINISTIC_ATTACKS:
            continue
        if (m, l1_plan._query_dedup_key(ep, attack=alt), alt) not in existing_keys:
            return True
    return False


_PARTIAL_FLAG_PREFIX_RE = re.compile(r"\b(?:flag|ctf|key)\{[A-Za-z0-9_@!?.:\-]{4,64}", re.I)


def adaptive_blind_extract_enabled() -> bool:
    """回滚开关：FX_ADAPTIVE_BLIND_EXTRACT=0 时停用已确认盲注部分进展的单次自适应续提。"""
    return os.environ.get("FX_ADAPTIVE_BLIND_EXTRACT", "1").strip() != "0"


def _detect_partial_blind_extract_progress(rundir: str, task: dict, attempts_for_task=()) -> str:
    """检测已进入 focus_extraction 的盲注任务是否产出了未闭合旗标前缀或脚本长输出，以决定是否允许单次续提。"""
    if not adaptive_blind_extract_enabled() or not isinstance(task, dict):
        return ""
    if not bool(task.get("focus_extraction")) or bool(task.get("adaptive_extract_continued")):
        return ""
    atk_l = str(task.get("attack") or "").strip().lower()
    if atk_l not in _CTF_EXTRACT_ATTACKS:
        return ""

    blobs: list[str] = []
    atts = list(attempts_for_task or ())
    if not atts and rundir:
        tid = str(task.get("task_id") or "")
        if tid:
            try:
                atts = [a for a in (state.read(rundir, "l2_attempts") or ()) if isinstance(a, dict) and a.get("task_id") == tid]
            except Exception:                                     # noqa: BLE001
                atts = []
    for a in atts:
        if isinstance(a, dict):
            blobs.append(_attempt_body_blob(a))

    if rundir:
        try:
            wm = state.get_task_working_memory(rundir, state.root_task_id_of(task))
            if isinstance(wm, dict):
                for wk in ("notes", "summary", "last_output", "partial_extract_hint"):
                    wv = wm.get(wk)
                    if isinstance(wv, str) and wv.strip():
                        blobs.append(wv)
        except Exception:                                         # noqa: BLE001
            pass

    script_progress = ""
    log_p = str(task.get("log_path") or "").strip()
    if log_p and os.path.isfile(log_p):
        try:
            with open(log_p, encoding="utf-8", errors="replace") as _lfh:
                for raw_ln in _lfh:
                    raw_ln = raw_ln.strip()
                    if not raw_ln:
                        continue
                    try:
                        rec = json.loads(raw_ln)
                    except ValueError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    ev_b = rec.get("evidence_body")
                    if isinstance(ev_b, str) and ev_b:
                        blobs.append(ev_b)
                    rh_raw = rec.get("result_head")
                    rh_d = None
                    if isinstance(rh_raw, dict):
                        rh_d = rh_raw
                    elif isinstance(rh_raw, str) and rh_raw.strip():
                        blobs.append(rh_raw)
                        try:
                            parsed = json.loads(rh_raw)
                            if isinstance(parsed, dict):
                                rh_d = parsed
                        except ValueError:
                            rh_d = None
                    if rec.get("tool") == "run_verify_script" and isinstance(rh_d, dict):
                        rc_val = rh_d.get("request_count")
                        out_s = str(rh_d.get("stdout") or ev_b or "").strip()
                        if isinstance(rc_val, int) and not isinstance(rc_val, bool) and rc_val >= 28:
                            if len([ch for ch in out_s if ch.isprintable() and not ch.isspace()]) >= 6:
                                if not evidence_assert.detect_ctf_flag(out_s, profile="ctf"):
                                    script_progress = out_s.replace("\n", " ")[:64]
        except OSError:
            pass

    for blob in blobs:
        if not blob or evidence_assert.detect_ctf_flag(blob, profile="ctf"):
            continue
        m = _PARTIAL_FLAG_PREFIX_RE.search(blob)
        if m:
            return m.group(0)[:64]
    return script_progress


def has_ctf_extract_candidates(rundir: str, batch_tasks, *, profile: str | None = None) -> bool:
    """供 run.py 判定升阶批次跑完后是否新产出无旗 T3 finding 需触发 1 轮受控提取（只读、零副作用）。"""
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
    if any(isinstance(f, dict) and bool(f.get("ctf_flag_matched")) for f in findings):
        return False
    if any(isinstance(a, dict) and bool(a.get("ctf_flag_matched")) for a in attempts):
        return False
    findings_by_tid = {
        str(f.get("task_id") or ""): f
        for f in findings
        if isinstance(f, dict) and f.get("task_id")
    }
    task_ids_now = {str(t.get("task_id") or "") for t in all_tasks if isinstance(t, dict)}
    extracted_roots = {
        state.root_task_id_of(t)
        for t in all_tasks
        if isinstance(t, dict) and t.get("focus_extraction") is True
    }
    continued_roots = {
        state.root_task_id_of(t)
        for t in all_tasks
        if isinstance(t, dict) and t.get("adaptive_extract_continued") is True
    }
    max_r = _max_esc_subrounds()
    for t in (batch_tasks or ()):
        if not isinstance(t, dict):
            continue
        tid = str(t.get("task_id") or "")
        rid = state.root_task_id_of(t)
        if not tid:
            continue
        cur_r = _safe_nonneg_int(t.get("escalation_round"), 0)
        is_adaptive = (
            bool(t.get("focus_extraction"))
            and rid not in continued_roots
            and cur_r <= 2
            and cur_r < max_r
            and bool(_detect_partial_blind_extract_progress(rundir, t))
        )
        if not is_adaptive:
            if rid in extracted_roots or bool(t.get("focus_extraction")):
                continue
            is_piv = str(t.get("source") or "").strip().lower() == "cross_attack_pivot"
            if not is_piv and t.get("focus_escalation") is True:
                continue
            if cur_r > 1 or cur_r >= max_r:
                continue
        atk_l = str(t.get("attack") or "").strip().lower()
        if atk_l not in _CTF_EXTRACT_ATTACKS:
            continue
        fnd = findings_by_tid.get(tid)
        if not isinstance(fnd, dict) or fnd.get("authz_lane") == evidence_assert.AUTHZ_LANE_A:
            continue
        if fnd.get("ctf_flag_matched") is True or fnd.get("ctf_flag_value"):
            continue
        f_tier = str(fnd.get("tier") or "")
        if not (f_tier == evidence_assert.TIER_T3 or fnd.get("assert_passed") is True):
            continue
        if f"{rid}-esc{cur_r + 1}" in task_ids_now:
            continue
        wm = state.get_task_working_memory(rundir, rid)
        if isinstance(wm, dict):
            if wm.get("status") in ("stopped_ctf_flag", "exhausted"):
                continue
            rb_w = _safe_nonneg_int(wm.get("round_budget"), _focus_round_budget()) or _focus_round_budget()
            if _safe_nonneg_int(wm.get("rounds_used"), 0) >= rb_w:
                continue
        return True
    return False


def _focus_round_budget() -> int:
    try:
        raw = int(os.environ.get("FX_FOCUS_ROUNDS", "16"))
    except (TypeError, ValueError):
        raw = 16
    return max(4, min(25, raw))


def _max_esc_subrounds() -> int:
    try:
        raw = int(os.environ.get("FX_L25_MAX_ROUNDS", "3"))
    except (TypeError, ValueError):
        raw = 3
    return max(1, min(5, raw))


def _attempt_body_blob(att: dict) -> str:
    parts = []
    for k in ("evidence_body", "response_short", "assert_reason", "error", "result_head"):
        v = att.get(k)
        if isinstance(v, str) and v:
            parts.append(v)
    return "\n".join(parts)


def _attempt_ref(att: dict) -> str:
    for k in ("evidence_ref", "audit_ref"):
        v = att.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    refs = att.get("evidence_refs")
    if isinstance(refs, list):
        for r in refs:
            if isinstance(r, str) and r.strip():
                return r.strip()
    return ""


def extract_strong_signals(task: dict, attempts: list[dict], *, rundir: str | None = None) -> list[dict]:
    """从已完成 attempts 与同源 derived_artifacts_summary 中确定性提取强异常信号。"""
    t = task if isinstance(task, dict) else {}
    atts = [a for a in (attempts or ()) if isinstance(a, dict)]
    signals = []
    seen_kinds = set()

    def _add(kind: str, detail: str, ref: str = ""):
        if kind in seen_kinds:
            return
        seen_kinds.add(kind)
        signals.append({
            "kind": kind,
            "detail": str(auth.redact(detail) or "")[:220],
            "source_ref": str(ref or "")[:160],
        })

    task_ep = str(t.get("endpoint") or "").strip()
    task_origin = contracts.url_origin(task_ep)
    task_path = (contracts.url_path(task_ep) or "/").rstrip("/") or "/"
    is_static_task_path = bool(_PIVOT_STATIC_ASSET_SKIP_RE.search(task_path))

    non_404_statuses = []
    ok2xx_lens = []
    ok2xx_by_variant: dict[tuple[str, str, str], set[int]] = {}
    ok2xx_variant_ref: dict[tuple[str, str, str], str] = {}
    saw_waf_block = False
    waf_ref = ""
    non_404_ref = ""

    for idx_a, a in enumerate(atts):
        blob = _attempt_body_blob(a)
        ref = _attempt_ref(a)
        st = a.get("status")
        req_d = a.get("request") if isinstance(a.get("request"), dict) else {}
        att_url = str(req_d.get("url") or a.get("url") or "").strip()
        if att_url and task_origin:
            att_origin = contracts.url_origin(att_url)
            att_path = (contracts.url_path(att_url) or "/").rstrip("/") or "/"
            same_origin = (att_origin == task_origin)
            same_target_path = (
                same_origin
                and att_path == task_path
                and not _PIVOT_STATIC_ASSET_SKIP_RE.search(att_path)
            )
            var_key = (
                str(req_d.get("method") or a.get("method") or t.get("method") or "GET").upper(),
                att_url,
                str(req_d.get("body") or ""),
            )
        else:
            same_origin = (a.get("endpoint_is_target") is not False)
            same_target_path = same_origin and not is_static_task_path
            var_key = ("SYNTH", f"attempt:{idx_a}", "")

        if isinstance(st, int) and not isinstance(st, bool) and same_origin:
            if st != 404:
                non_404_statuses.append(st)
                if not non_404_ref and ref:
                    non_404_ref = ref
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
                if not waf_ref and ref:
                    waf_ref = ref
        if same_origin and a.get("primary_failure") == "waf_blocked":
            saw_waf_block = True
            if not waf_ref and ref:
                waf_ref = ref

        if blob and (not att_url or not task_origin or contracts.url_origin(att_url) == task_origin):
            m_db = _DB_ERROR_RE.search(blob)
            if m_db:
                _add("db_error", f"db error marker: {m_db.group(0)[:60]}", ref)
            m_tpl = _TEMPLATE_ERROR_RE.search(blob)
            if m_tpl:
                _add("template_error", f"template error marker: {m_tpl.group(0)[:60]}", ref)

    families = {st // 100 for st in non_404_statuses}
    if (2 in families and 5 in families) or len(families) >= 2 and any(st in non_404_statuses for st in (200, 500, 502, 503)):
        _add(
            "status_length_diff",
            f"status jump across non-404 responses: {sorted(set(non_404_statuses))[:6]}",
            non_404_ref,
        )
    elif len(ok2xx_lens) >= 2:
        lens_only = [x[0] for x in ok2xx_lens]
        min_l, max_l = min(lens_only), max(lens_only)
        if max_l - min_l >= max(80, int(min_l * 0.35)):
            _add(
                "status_length_diff",
                f"2xx response length divergence: {min_l} vs {max_l} bytes",
                ok2xx_lens[-1][1],
            )
        elif (
            len(ok2xx_by_variant) >= 3
            and all(len(v_set) == 1 for v_set in ok2xx_by_variant.values())
        ):
            var_lens = [next(iter(v_set)) for v_set in ok2xx_by_variant.values()]
            uniq_clusters = sorted(set(var_lens))
            if len(uniq_clusters) == 2:
                la, lb = uniq_clusters[0], uniq_clusters[1]
                last_ref = next(
                    (r for r in reversed(list(ok2xx_variant_ref.values())) if r),
                    ok2xx_lens[-1][1],
                )
                _add(
                    "status_length_diff",
                    f"same-path discrete bimodal 2xx clusters: {la} vs {lb} bytes across {len(var_lens)} variants",
                    last_ref,
                )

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
            or any(
                a.get("status") in (401, 403)
                or str(a.get("primary_failure") or a.get("error") or "").strip().lower() in _DERIVED_MATERIAL_AUTH_FAILURES
                for a in atts
            )
        )
        if consumes_derived:
            try:
                origin = contracts.url_origin(str(t.get("endpoint") or ""))
                if origin:
                    arts = state.derived_artifacts_summary(rundir, origin=origin)
                    if arts:
                        first_art = arts[0] if isinstance(arts[0], dict) else {}
                        _add(
                            "derived_material",
                            f"same-origin derived material available ({len(arts)} items: {first_art.get('kind', '')})",
                            str(first_art.get("source_ref") or ""),
                        )
            except Exception:                                     # noqa: BLE001
                pass

    if (
        rundir
        and t.get("endpoint")
        and carrier_focus_enabled()
        and state.site_blackboard_enabled()
        and _safe_nonneg_int(t.get("escalation_round"), 0) == 0
        and not bool(t.get("focus_escalation"))
    ):
        atk_bb = str(t.get("attack") or "").strip().lower()
        if atk_bb not in _NON_FOCUS_DETERMINISTIC_ATTACKS and not is_static_task_path:
            try:
                ep_u = str(t.get("endpoint") or "").strip()
                bb = state.get_origin_blackboard(rundir, ep_u)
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
                    cks = [
                        c for c in (bb.get("state_cookies") or ())
                        if isinstance(c, dict)
                        and c.get("name")
                        and str(c.get("name") or "").strip().lower() not in non_sess_bb
                    ]
                    clues = [c for c in (bb.get("structural_clues") or ()) if isinstance(c, dict) and c.get("kind") in ("xor_crypto", "loose_compare")]
                    if cks:
                        _add("blackboard_state_auth", f"state cookie observed: {cks[0].get('name')}", str(cks[0].get("source_ref") or ""))
                    elif clues:
                        _add("blackboard_state_auth", f"auth clue observed: {clues[0].get('kind')}", str(clues[0].get("source_ref") or ""))
            except Exception:                                     # noqa: BLE001
                pass

    return signals

# 整轮最多升几条 —— 防止一整面 401 墙 spawning 五十次重跑
MAX_ESCALATIONS = int(os.environ.get("FX_L25_MAX_ESCALATIONS", "8"))
# 黑盒泄露产物/黑板新发现隐藏路由独立回流配额（与常规 MAX_ESCALATIONS 解耦计数）
MAX_DISCOVERED_ROUTE_TASKS = int(os.environ.get("FX_L25_MAX_DISCOVERED_TASKS", "12"))

# 按攻击类型排升阶级别：认证/配置/越权类最值得再试
_ESCALATE_PRIORITY = {
    "auth_bypass": 0, "jwt_alg_none": 1, "func_authz": 2,
    "config_disclosure": 3, "sensitive_file": 3, "dir_listing": 4,
    "unauth_access": 5, "idor": 6, "stale_session": 6,
    "sqli": 7, "ssrf": 8, "path_traversal": 9, "lfi": 9,
    "cmdi": 10, "xss": 11, "csrf": 11, "mass_assignment": 11,
    "ssti": 12, "xxe": 12, "weak_reset_token": 13,
    "cookie_flags": 14, "verbose_error": 14, "token_storage": 14,
}

_CTF_EXTRACT_ATTACKS = frozenset({
    "lfi", "path_traversal", "sqli", "ssti", "cmdi", "xxe", "ssrf", "auth_bypass",
})
_P1_SPECIALIST_GRACE_ATTACKS = frozenset({
    "sqli", "ssti", "cmdi", "xxe", "auth_bypass",
})


def carrier_focus_enabled() -> bool:
    """回滚开关：是否启用 D0/黑板载体强信号与高优带参任务防过早终止（FX_L25_CARRIER_FOCUS=0 关闭）。"""
    return os.environ.get("FX_L25_CARRIER_FOCUS", "1").strip() != "0"


def _task_has_controllable_carrier(task: dict) -> bool:
    if not isinstance(task, dict):
        return False
    if task.get("focus_params") or task.get("need_params"):
        return True
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    file_fields_low = {
        str(ff).strip().lower()
        for ff in (rc.get("file_fields") or ())
        if isinstance(ff, str) and str(ff).strip()
    }
    scalar_body_params = [
        bp for bp in (rc.get("body_params") or ())
        if isinstance(bp, str) and bp.strip().lower() not in file_fields_low
    ]
    if (
        rc.get("query_params")
        or scalar_body_params
        or rc.get("accepts_xml") is True
        or "xml" in str(rc.get("content_type") or "").lower()
    ):
        return True
    ep = str(task.get("endpoint") or "").strip()
    if ep:
        try:
            if urllib.parse.urlsplit(ep).query:
                return True
        except ValueError:
            pass
    return False


def _has_same_origin_xml_skeleton(rundir: str | None, endpoint: str) -> bool:
    if not (rundir and endpoint and state.site_blackboard_enabled()):
        return False
    try:
        bb = state.get_origin_blackboard(rundir, endpoint)
        return bool(isinstance(bb, dict) and bb.get("xml_skeletons"))
    except Exception:                                             # noqa: BLE001
        return False


def _is_p1_specialist_unfocused(task, attack, *, profile: str | None = None, rundir: str | None = None) -> bool:
    if not carrier_focus_enabled() or not isinstance(task, dict):
        return False
    if _safe_nonneg_int(task.get("escalation_round"), 0) != 0 or bool(task.get("focus_escalation")):
        return False
    ep_s = str(task.get("endpoint") or "").strip()
    tpath = contracts.url_path(ep_s) if ep_s else ""
    if tpath and (contracts.STATIC_EXT_RE.search(tpath) or _PIVOT_STATIC_ASSET_SKIP_RE.search(tpath)):
        return False
    atk = str(attack or task.get("attack") or "").strip().lower()
    if atk not in _P1_SPECIALIST_GRACE_ATTACKS:
        return False
    pr = task.get("priority")
    ctf_ab_ok = bool(
        atk == "auth_bypass"
        and str(profile or "").strip().lower() == "ctf"
        and isinstance(pr, int) and not isinstance(pr, bool) and pr in (1, 2)
    )
    if not (ctf_ab_ok or (isinstance(pr, int) and not isinstance(pr, bool) and pr == 1)):
        return False
    if atk == "xxe":
        rc_t = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
        has_file_t = bool(task.get("has_file_input") or rc_t.get("has_file_input") or rc_t.get("file_fields"))
        xml_decl_t = bool(rc_t.get("accepts_xml") is True or "xml" in str(rc_t.get("content_type") or "").lower())
        llm_post_t = bool(str(task.get("method") or "GET").strip().upper() == "POST" and str(task.get("source") or "") == "llm_plan")
        if has_file_t and not xml_decl_t:
            return bool(llm_post_t and _has_same_origin_xml_skeleton(rundir, ep_s))
    return (atk == "auth_bypass") or _task_has_controllable_carrier(task)


def _distinct(attempts):
    """按 (method, url, body) 去重；缺 request 的畸形记录原样保留不折叠。"""
    seen, out = set(), []
    for a in attempts:
        req = a.get("request")
        if not isinstance(req, dict):
            out.append(a)
            continue
        body = req.get("body")
        # body 可能是 dict/list —— 不能直接进 set，序列化后当 key
        if isinstance(body, (dict, list)):
            try:
                body = json.dumps(body, sort_keys=True, separators=(",", ":"))
            except Exception:                                     # noqa: BLE001
                body = str(body)
        key = (req.get("method"), req.get("url"), body)
        if key in seen:
            continue
        seen.add(key)
        out.append(a)
    return out


def _classify(attempts, finding=None, *, attack=None, task=None, profile=None, rundir=None):
    """返回 dict(level, verdict, recommendation, why, signals)；规则顺序即优先级。"""
    if finding is not None:
        tier = str(finding.get("tier") or "")
        if tier == evidence_assert.TIER_T2:
            missing = [str(x) for x in (finding.get("missing") or []) if str(x).strip()]
            return {"level": 1, "verdict": "likely", "recommendation": "stop",
                    "why": "T2 线索：已观察到具体记录，仍缺 %s"
                           % ("；".join(missing[:2]) or "可改变结论的事实"),
                    "signals": {"has_finding": True, "evidence_tier": tier,
                                "missing": missing, "terminal": True}}
        return {"level": 1, "verdict": "proven", "recommendation": "stop",
                "why": "已有 finding（T3/旧版断言已通过），不再根据尝试记录推断",
                "signals": {"has_finding": True, "evidence_tier": tier or None,
                            "terminal": True}}

    task_negative = isinstance(task, dict) and task.get("negative_claim") is True
    if not attempts:
        if task_negative:
            return {"level": 1, "verdict": "negative_claim", "recommendation": "stop",
                    "why": "模型明确给出了否定结论（未发现可利用漏洞），停止升阶",
                    "signals": {"negative_claim": True}}
        return {"level": 0, "verdict": "no_data", "recommendation": "stop",
                "why": "该任务没有留下任何请求记录（可能执行失败或模型未发出请求）",
                "signals": {}}

    uniq = _distinct(attempts)
    statuses = [a.get("status") for a in attempts if isinstance(a.get("status"), int)]
    # 记录传输异常（status=None）导致的未知结果尝试，避免误判 absent。
    n_unknown = sum(1 for a in attempts
                    if not isinstance(a.get("status"), int))
    supported = [a for a in attempts if a.get("assert_supported")]
    passed = [i for i, a in enumerate(attempts, 1)
              if a.get("assert_passed") and not a.get("negative_claim")]
    has_negative = task_negative or any(a.get("negative_claim") is True for a in attempts)

    # 信号 1：assert_supported 分流（ssti/xxe 无断言实现时避免空转升阶）
    all_unsupported = bool(attempts) and not supported

    # 信号 2：状态迁移（如 404→401 或 401→200）
    improved = False
    if len(statuses) >= 2:
        order = {"404": 0, "400": 1, "403": 2, "401": 3, "200": 4}
        seq = [order.get(str(s), -1) for s in statuses]
        improved = any(b > a for a, b in zip(seq, seq[1:]) if a >= 0 and b >= 0)

    denied = [s for s in statuses if s in (401, 403)]

    # 信号 3：去重后的变体数
    n_uniq = len(uniq)

    signals = {
        "attempts": len(attempts),
        "distinct_variants": n_uniq,
        "statuses": statuses,
        "denied_count": len(denied),
        "supported_count": len(supported),
        "status_improved": improved,
        "all_unsupported": all_unsupported,
    }

    if passed:
        return {"level": 2, "verdict": "proven", "recommendation": "stop",
                "why": "第 %d 次尝试断言通过，已经能证明，继续试没有增量" % passed[0],
                "signals": dict(signals, evidence_tier=evidence_assert.TIER_T3,
                                terminal=True)}

    # 信号 0：结构化等级
    tier_set = {str(a.get("assert_tier")) for a in attempts
                if a.get("assert_tier") in evidence_assert.VERDICT_TIERS}
    signals["assert_tiers"] = sorted(tier_set)
    if evidence_assert.TIER_T2 in tier_set:
        missing = []
        for a in attempts:
            for item in (a.get("assert_missing") or []):
                if str(item).strip() and item not in missing:
                    missing.append(str(item))
        return {"level": 1, "verdict": "likely", "recommendation": "stop",
                "why": "T2 线索：已观察到具体记录，仍缺 %s"
                       % ("；".join(missing[:2]) or "可改变结论的事实"),
                "signals": dict(signals, evidence_tier=evidence_assert.TIER_T2,
                                missing=missing, terminal=True)}
    if tier_set and evidence_assert.TIER_EXPLAINED in tier_set and not (
            tier_set & {evidence_assert.TIER_T1, evidence_assert.TIER_T3}):
        return {"level": 0, "verdict": "explained", "recommendation": "stop",
                "why": "现有证据能被公开/本人/角色关系解释，不构成越权",
                "signals": dict(signals, evidence_tier=evidence_assert.TIER_EXPLAINED,
                                terminal=True)}
    p1_unfocused = _is_p1_specialist_unfocused(task, attack, profile=profile, rundir=rundir) and n_uniq <= 8
    if tier_set and not (tier_set & {evidence_assert.TIER_T3, evidence_assert.TIER_T2}):
        signals["evidence_tier"] = evidence_assert.TIER_T1
        atk_norm = str(attack or "").strip().lower()
        all_passive = bool(attempts) and all(str(a.get("source") or "").startswith("passive:") for a in attempts)
        has_5xx = any(isinstance(s, int) and 500 <= s < 600 for s in statuses)
        all_404 = bool(statuses and not n_unknown and all(s == 404 for s in statuses))
        can_shallow_retry = (
            not has_negative
            and not all_404
            and not all_passive
            and atk_norm not in _NON_FOCUS_DETERMINISTIC_ATTACKS
            and atk_norm not in ("sensitive_file", "verbose_error")
            and bool(denied or improved or has_5xx or n_uniq <= 2 or p1_unfocused)
        )
        if not can_shallow_retry:
            return {"level": 0, "verdict": "insufficient_evidence", "recommendation": "stop",
                    "why": "断言已执行但没有可确认证据（T1/explained），再跑同一判据没有增量",
                    "signals": dict(signals, terminal=True)}

    if has_negative:
        signals["negative_claim"] = True
        return {"level": 1, "verdict": "negative_claim", "recommendation": "stop",
                "why": "模型明确给出了否定结论（未发现可利用漏洞），不再按通过或升阶处理",
                "signals": signals}

    preflight_blockers = set(getattr(checks, "PREFLIGHT_BLOCKERS", ()))
    if all_unsupported:
        if all(
            a.get("source") == "harness:preflight"
            or a.get("primary_failure") in preflight_blockers
            for a in attempts
        ):
            reasons = sorted({str(a.get("primary_failure") or "preflight") for a in attempts})
            return {
                "level": 0,
                "verdict": "preflight_blocked",
                "recommendation": "stop",
                "why": "任务被预检拦截（%s），未进入有效利用阶段" % ",".join(reasons),
                "signals": signals,
            }
        mapped_kind = l1_plan.ATTACK_TO_KIND.get(attack) if attack else None
        if mapped_kind == "state_change" and os.environ.get("FX_ASSERT_STATE_CHANGE", "1") == "0":
            mapped_kind = "unknown"
        if mapped_kind and evidence_assert.is_implemented(mapped_kind):
            return {
                "level": 0,
                "verdict": "insufficient_evidence",
                "recommendation": "stop",
                "why": "攻击类型 %s 已注册断言（%s），但本次尝试证据不足/未命中目标" % (attack, mapped_kind),
                "signals": signals,
            }
        return {"level": 0, "verdict": "needs_assertion", "recommendation": "stop",
                "why": "这个攻击类型在 evidence_assert 里还没有断言实现（SOP 缺口），"
                       "再跑也判不出来 —— 该补断言，不是该重试",
                "signals": dict(signals, evidence_tier=evidence_assert.TIER_UNIMPLEMENTED,
                                terminal=True)}

    if denied:
        # 变体太少时，即使被拒也值得再试一轮（模型可能只试了一两种形态）
        if n_uniq <= 2:
            return {"level": 1, "verdict": "blocked", "recommendation": "escalate_encode",
                    "why": "%d/%d 次被 401/403 拒，但只试了 %d 种不同变体 —— 明显还有空间"
                           % (len(denied), len(statuses), n_uniq),
                    "signals": signals}
        return {"level": 1, "verdict": "blocked", "recommendation": "escalate_encode",
                "why": "%d/%d 次被 401/403 拒（已试 %d 种变体），端点存在但当前输入过不去"
                       % (len(denied), len(statuses), n_uniq),
                "signals": signals}

    # 存在未知结果尝试时不判 absent。
    if statuses and not n_unknown and all(s == 404 for s in statuses):
        return {"level": 0, "verdict": "absent", "recommendation": "stop",
                "why": "全部尝试都是 404，这个组合大概率不存在，停",
                "signals": signals}

    if improved:
        return {"level": 1, "verdict": "improving", "recommendation": "escalate_encode",
                "why": "状态码有改善（%s），说明方向对了但还没打透"
                       % " → ".join(str(s) for s in statuses[-4:]),
                "signals": signals}

    if any(isinstance(s, int) and 500 <= s < 600 for s in statuses):
        return {"level": 1, "verdict": "error", "recommendation": "escalate_different",
                "why": "出现 5xx，服务端处理这个输入时出错，值得换个角度再试",
                "signals": signals}

    if n_uniq <= 2:
        return {"level": 1, "verdict": "inconclusive", "recommendation": "escalate_encode",
                "why": "只试了 %d 种变体，还不足以判断，值得再试一轮" % n_uniq,
                "signals": signals}

    if p1_unfocused:
        return {
            "level": 1,
            "verdict": "inconclusive",
            "recommendation": "escalate_different",
            "why": "高优带载体任务首轮 %d 种变体尚未进入深挖分支，允许升阶深挖一次" % n_uniq,
            "signals": dict(signals, p1_specialist_grace=True),
        }

    return {"level": 1, "verdict": "inconclusive", "recommendation": "stop",
            "why": "试了 %d 种变体仍不足以判定，继续试的边际收益低" % n_uniq,
            "signals": signals}


def _escalation_hint(attack, attempts):
    """生成已尝试记录摘要（method + url + body 前 40 字符）；超量时注明未列出条数。"""
    def _sig(a):
        req = a.get("request") or {}
        if not isinstance(req, dict):
            return None
        url = str(req.get("url") or "")
        if not url:
            return None
        u = url.replace("https://", "").replace("http://", "")
        m = str(req.get("method") or "GET").upper()
        b = req.get("body")
        if b:
            bs = str(b).strip()
            return "%s %s  body=%s" % (m, u[:56], bs[:40])
        return "%s %s" % (m, u[:56])

    sigs = sorted({x for x in (_sig(a) for a in attempts) if x})
    shown = sigs[:8]
    more = len(sigs) - len(shown)
    body = "；".join(shown) if shown else "（无记录）"
    if more > 0:
        body += "；…还有 %d 条未列出" % more
    return "上一轮已经发过下面这些，**不要重复**：%s" % body


def _infer_confirmed_vector_from_attempts(task: dict, attempts: list[dict]) -> dict:
    """从已通过断言的 cmdi / sqli 尝试记录中确定性提取已证实的分隔符、空白绕过或闭合前缀。"""
    if not isinstance(task, dict):
        return {}
    if isinstance(task.get("_confirmed_vector"), dict) and task["_confirmed_vector"]:
        return dict(task["_confirmed_vector"])
    atk = str(task.get("attack") or "").strip().lower()
    if atk not in ("cmdi", "sqli"):
        return {}
    for a in reversed([x for x in (attempts or ()) if isinstance(x, dict) and x.get("assert_passed") is True]):
        req = a.get("request") if isinstance(a.get("request"), dict) else {}
        raw_u = str(req.get("url") or a.get("url") or "")
        raw_b = req.get("body")
        kv_pairs: list[tuple[str, str]] = []
        if "?" in raw_u:
            try:
                kv_pairs.extend(urllib.parse.parse_qsl(urllib.parse.urlsplit(raw_u).query, keep_blank_values=True))
            except ValueError:
                pass
        if isinstance(raw_b, dict):
            for bk, bv in raw_b.items():
                if isinstance(bv, (str, int, float)):
                    kv_pairs.append((str(bk), str(bv)))
        elif isinstance(raw_b, str) and raw_b.strip():
            s_b = raw_b.strip()
            if s_b.startswith("{"):
                try:
                    b_obj = json.loads(s_b)
                    if isinstance(b_obj, dict):
                        for bk, bv in b_obj.items():
                            if isinstance(bv, (str, int, float)):
                                kv_pairs.append((str(bk), str(bv)))
                except ValueError:
                    pass
            elif "=" in s_b:
                kv_pairs.extend(urllib.parse.parse_qsl(s_b, keep_blank_values=True))
        for pk, pv in kv_pairs:
            if not pk or not pv:
                continue
            if atk == "cmdi":
                sep = None
                for cand_sep in ("\n", "\r", "||", "&&", ";", "|"):
                    if cand_sep in pv:
                        sep = cand_sep
                        break
                if sep is not None:
                    sp_byp = "${IFS}" if "${IFS}" in pv else ("$IFS$9" if "$IFS$9" in pv else " ")
                    return {
                        "attack": "cmdi",
                        "param": pk,
                        "separator": sep,
                        "space_bypass": sp_byp,
                        "payload_sample": pv[:80],
                        "source_ref": _attempt_ref(a),
                    }
            elif atk == "sqli":
                if "'" in pv or '"' in pv or re.search(r"\b(?:OR|AND|UNION)\b", pv, re.I):
                    pref, suff = deep_verify._infer_sqli_close_style(pv)
                    return {
                        "attack": "sqli",
                        "param": pk,
                        "close_prefix": pref,
                        "close_suffix": suff,
                        "payload_sample": pv[:80],
                        "source_ref": _attempt_ref(a),
                    }
    return {}


def _ctf_extraction_hint(attack, attempts, confirmed_vector: dict | None = None):
    """为已确认但未命中目标的无旗 T3 任务生成通用受控提取提示（透传已证实通道）。"""
    base = _escalation_hint(attack, attempts)
    vec_note = ""
    if isinstance(confirmed_vector, dict) and confirmed_vector:
        v_bits = []
        if isinstance(confirmed_vector.get("param"), str) and confirmed_vector["param"].strip():
            v_bits.append(f"参数={confirmed_vector['param'].strip()}")
        if isinstance(confirmed_vector.get("separator"), str) and confirmed_vector["separator"]:
            v_bits.append(f"分隔符={repr(confirmed_vector['separator'])}")
        if isinstance(confirmed_vector.get("space_bypass"), str) and confirmed_vector["space_bypass"] and confirmed_vector["space_bypass"] != " ":
            v_bits.append(f"空白绕过={confirmed_vector['space_bypass']}")
        _sqli_hint = deep_verify.format_sqli_close_hint(
            confirmed_vector.get("close_prefix"),
            confirmed_vector.get("close_suffix"),
        )
        if _sqli_hint:
            v_bits.append(f"注入形态={_sqli_hint}")
        _psamp = confirmed_vector.get("payload_sample")
        if str(attack or "").strip().lower() == "sqli" and isinstance(_psamp, str) and _psamp.strip():
            v_bits.append(f"已证样例={_psamp.strip()[:48]}")
        if v_bits:
            _is_cmdi_vec = bool(confirmed_vector.get("separator") or (
                confirmed_vector.get("space_bypass") and confirmed_vector.get("space_bypass") != " "
            ))
            _rule_tip = (
                "请直接沿用，勿退回被过滤的默认分号/空格"
                if _is_cmdi_vec
                else "请直接沿用相同参数与闭合形态，勿擅自改加/去掉引号"
            )
            vec_note = f"已证实生效通道（{_rule_tip}）：{', '.join(v_bits)}。"
    return (
        "【已确认无旗 T3：继续受控提取】该端点的 %s 漏洞已确认但尚未命中目标旗帜/敏感数据，"
        "%s请在既有确认参数与请求上继续只读提取（读取配置/源码/元数据或可读文件），"
        "不要重复已确认基线请求，严禁状态变更或破坏性操作。%s"
        % (str(attack or "unknown"), vec_note, base)
    )



def _merge_need_params(attempts):
    """从尝试记录里汇总"端点缺哪个参数"。"""
    out = []
    for a in attempts or []:
        for n in (a.get("need_params") or []):
            if n not in out:
                out.append(n)
    return out


def _extract_dynamic_attempt_params(task: dict, attempts: list[dict]) -> list[str]:
    """提取同源同路径 2xx 尝试中实际引发响应长度偏离无参基线（或自身多值长度变化）的参数名。"""
    if not isinstance(task, dict):
        return []
    ep = str(task.get("endpoint") or "").strip()
    t_orig = contracts.url_origin(ep)
    t_path = (contracts.url_path(ep) or "/").rstrip("/") or "/"
    if not t_orig:
        return []
    bare_lens: set[int] = set()
    by_param: dict[str, set[int]] = {}
    param_order: list[str] = []
    for a in (attempts or ()):
        if not isinstance(a, dict):
            continue
        st = a.get("status")
        rlen = a.get("response_length")
        if not (isinstance(st, int) and not isinstance(st, bool) and 200 <= st < 300):
            continue
        if not (isinstance(rlen, int) and not isinstance(rlen, bool) and rlen >= 0):
            continue
        req = a.get("request") if isinstance(a.get("request"), dict) else {}
        u = str(req.get("url") or a.get("url") or "").strip()
        if not u or contracts.url_origin(u) != t_orig:
            continue
        ap = (contracts.url_path(u) or "/").rstrip("/") or "/"
        if ap != t_path:
            continue
        p_keys: list[str] = []
        q_str = ""
        try:
            q_str = urllib.parse.urlsplit(u).query
            if q_str:
                for k, _v in urllib.parse.parse_qsl(q_str, keep_blank_values=True):
                    if k and k not in p_keys:
                        p_keys.append(k)
        except ValueError:
            pass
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
    dyn: list[str] = []
    for ck in param_order:
        ls = by_param[ck]
        if len(ls) >= 2 or (bare_lens and any(x not in bare_lens for x in ls)):
            dyn.append(ck)
    return dyn


_dedupe_refs = state.dedupe_str_list


def _decision_provenance(finding, attempts):
    """L2.5 决策随附的命题与证据指针：finding 优先，再用 attempt 补齐。"""
    f = finding if isinstance(finding, dict) else {}
    prop = dict(f.get("proposition") or {}) if isinstance(f.get("proposition"), dict) else {}
    refs = _dedupe_refs(
        list(f.get("evidence_refs") or [])
        + ([f.get("evidence_ref")] if isinstance(f.get("evidence_ref"), str) else [])
        + list(f.get("merged_evidence_refs") or [])
    )
    if prop and refs:
        return {"proposition": prop, "evidence_ref": refs[0], "evidence_refs": refs}

    ranked = sorted(
        [a for a in (attempts or ()) if isinstance(a, dict)],
        key=lambda a: (
            1 if a.get("assert_passed") else 0,
            1 if a.get("assert_tier") == evidence_assert.TIER_T3 else 0,
            1 if a.get("assert_tier") == evidence_assert.TIER_T2 else 0,
            a.get("attempt_no") or 0,
        ),
        reverse=True,
    )
    for att in ranked:
        if not prop and isinstance(att.get("assert_proposition"), dict) and att["assert_proposition"]:
            prop = dict(att["assert_proposition"])
        att_refs = _dedupe_refs(
            list(att.get("evidence_refs") or [])
            + ([att.get("evidence_ref")] if isinstance(att.get("evidence_ref"), str) else [])
            + ([att.get("audit_ref")] if isinstance(att.get("audit_ref"), str) else [])
        )
        if att_refs:
            refs = _dedupe_refs(refs + att_refs)
        if prop and refs:
            break
    return {
        "proposition": prop,
        "evidence_ref": refs[0] if refs else "",
        "evidence_refs": refs,
    }


_ESCALATE_INHERIT_KEYS = (
    "anonymous", "identity_id", "pin_session", "requires_auth",
    "identity_requirement", "auth_requirement", "requirements",
    "identity_contrast", "requires_contrast",
    "invariant", "invariant_spec", "readback_url", "primitive",
    "focus_params", "support_endpoints", "required_controls",
    "request_contract", "target_affinity",
    "_confirmed_vector", "_confirmed_param", "_confirmed_sep",
)

_SERVER_STATUS_NOISE_PATHS = frozenset({
    "/server-status", "/server-info", "/nginx_status", "/stub_status",
})
_DOTFILE_403_NOISE_NAMES = frozenset({
    ".hta", ".htaccess", ".htpasswd",
})


def _make_escalation_task(
    task,
    decision,
    attempts=None,
    *,
    next_round: int = 1,
    focus_escalation: bool = False,
    focus_rounds: int | None = None,
    allow_verify_script: bool = False,
    extra_need_params: list[str] | None = None,
    root_id: str | None = None,
    extraction_focus: bool = False,
):
    """把一条 blocked 或命中强异常信号的任务变成待跑的新任务（兼容 3 参位置调用）。"""
    eff_round = max(1, int(next_round or 1))
    eff_root = root_id or state.root_task_id_of(task)
    tid = f"{eff_root}-esc{eff_round}" if (focus_escalation or eff_round > 1) else ("%s-esc1" % task["task_id"])
    merged_need = list(_merge_need_params(attempts or []))
    for np in (extra_need_params or ()):
        if isinstance(np, str) and np and np not in merged_need:
            merged_need.append(np)
    parent_tier = _safe_nonneg_int(task.get("tier"), 1)
    eff_tier = 0 if (focus_escalation or extraction_focus) else min(parent_tier, 1)
    out = {
        "task_id": tid,
        "endpoint": task.get("endpoint"),
        "method": task.get("method") or "GET",
        "attack": task.get("attack"),
        "priority": 1,
        "tier": eff_tier,
        "reason": "L2.5 升级（%s）：%s" % (decision["verdict"], decision["why"]),
        "source": "focus_escalation" if focus_escalation else "escalation",
        "escalation_round": eff_round,
        "escalation_hint": _escalation_hint(task.get("attack"), attempts or []),
        "need_params": merged_need,
        "status": "pending",
    }
    if focus_escalation:
        out["root_task_id"] = eff_root
        out["focus_escalation"] = True
        out["focus_rounds"] = max(1, min(15, int(focus_rounds or 12)))
        out["allow_verify_script"] = bool(allow_verify_script)
    if extraction_focus:
        out["focus_extraction"] = True
        cvec_hint = task.get("_confirmed_vector") if isinstance(task, dict) and isinstance(task.get("_confirmed_vector"), dict) else None
        out["escalation_hint"] = _ctf_extraction_hint(task.get("attack"), attempts or [], confirmed_vector=cvec_hint)
    for key in _ESCALATE_INHERIT_KEYS:
        if key in task and task[key] is not None:
            val = task[key]
            out[key] = list(val) if isinstance(val, list) else (dict(val) if isinstance(val, dict) else val)
    return out


def _extract_jwt_from_attempts(attempts: list[dict]) -> str | None:
    for a in attempts or ():
        if not isinstance(a, dict):
            continue
        blob = _attempt_body_blob(a)
        m = _JWT_TOKEN_RE.search(blob)
        if m:
            return m.group(0)
    return None


_safe_nonneg_int = state.safe_nonneg_int


def _run_optional_l25_probes(rundir, root_id, task, task_attempts, *, meta, meta_cfg, sigs=None):
    """按需受控调用外部工具封装并将压缩摘要写回 working_memory；每次调用以当前 run 的 scope 与端口为准。"""
    if os.environ.get("FX_L25_EXT_TOOLS", "1").strip() == "0":
        return []
    discovered_params = []
    endpoint = str(task.get("endpoint") or "").strip()
    attack = str(task.get("attack") or "").strip().lower()
    if not endpoint:
        return []
    scope = meta.get("scope") if isinstance(meta.get("scope"), list) else []
    scope_ports = meta_cfg.get("scope_ports") if isinstance(meta_cfg.get("scope_ports"), list) else None
    scope_wild = bool(meta_cfg.get("scope_wildcard"))

    def _abort_probe(reason_code: str):
        state.update_task_working_memory(
            rundir, root_id,
            {"tool_runs": [{"tool": "l25_probe", "status": "blocked", "reason": str(reason_code), "summary": ""}]},
        )
        return []

    if not scope:
        return _abort_probe("scope_unavailable")

    scope_ok, scope_reason = guard.check_scope_url(
        endpoint, scope_hosts=scope, scope_ports=scope_ports, wildcard=scope_wild,
    )
    if not scope_ok:
        return _abort_probe(str(scope_reason))

    tool_runs = []
    prev_hosts = list(getattr(tools, "SCOPE_HOSTS", []) or [])
    prev_ports = list(getattr(tools, "SCOPE_PORTS", []) or [])
    prev_wild = bool(getattr(tools, "SCOPE_WILDCARD", False))
    scope_set_ok = False
    try:
        tools.set_scope(scope, ports=scope_ports, wildcard=scope_wild)
        scope_set_ok = True
    except Exception as exc:                                      # noqa: BLE001
        return _abort_probe(f"scope_setup_failed:{type(exc).__name__}")

    try:
        jwt_tok = _extract_jwt_from_attempts(task_attempts)
        if jwt_tok:
            try:
                origin = contracts.url_origin(endpoint)
                secrets = [
                    str(item.get("value") or "")
                    for item in state.list_derived_artifacts(rundir, origin=origin)
                    if isinstance(item, dict) and item.get("value")
                ]
                j_res = sec_tools.run_l25_tool_probe(
                    "jwt_offline", endpoint, token=jwt_tok, extra_secrets=secrets,
                )
                tool_runs.append({
                    "tool": j_res.get("tool", "check_jwt"),
                    "status": j_res.get("status", "error"),
                    "reason": "" if j_res.get("status") == "ok" else str(j_res.get("reason") or "failed"),
                    "summary": str(j_res.get("summary") or ""),
                })
            except Exception as exc:                              # noqa: BLE001
                tool_runs.append({
                    "tool": "check_jwt", "status": "error",
                    "reason": type(exc).__name__, "summary": "",
                })

        wm = state.get_task_working_memory(rundir, root_id) or {}
        sig_kinds = {
            str(s.get("kind") or "")
            for s in ((sigs if sigs is not None else wm.get("strong_signals")) or ())
            if isinstance(s, dict)
        }
        has_params = bool(
            wm.get("known_params")
            or _merge_need_params(task_attempts)
            or (urllib.parse.urlsplit(endpoint).query if endpoint else "")
        )
        l25_probe_log = os.path.join(str(rundir), "logs", "l25_probes.jsonl")
        if attack in ("sqli", "ssti", "lfi", "path_traversal", "ssrf") and not has_params:
            try:
                p_res = sec_tools.run_l25_tool_probe(
                    "param_discovery", endpoint,
                    method=str(task.get("method") or "GET").upper(),
                    log_path=l25_probe_log,
                    timeout=10,
                )
                tool_runs.append({
                    "tool": p_res.get("tool", "arjun"),
                    "status": p_res.get("status", "error"),
                    "reason": "" if p_res.get("status") == "ok" else str(p_res.get("reason") or "failed"),
                    "summary": str(p_res.get("summary") or ""),
                })
                for p in p_res.get("discovered_params") or ():
                    if isinstance(p, str) and p and p not in discovered_params:
                        discovered_params.append(p)
            except Exception as exc:                              # noqa: BLE001
                tool_runs.append({
                    "tool": "arjun", "status": "error",
                    "reason": type(exc).__name__, "summary": "",
                })

        eff_params = list(dict.fromkeys(
            list(wm.get("known_params") or [])
            + list(_merge_need_params(task_attempts))
            + discovered_params
        ))
        if (
            attack == "sqli"
            and (has_params or eff_params)
            and bool(sig_kinds & {"db_error", "status_length_diff", "waf_reachable"})
        ):
            try:
                sp_ep = urllib.parse.urlsplit(endpoint)
                sqli_url = endpoint
                if not sp_ep.query and eff_params and str(task.get("method") or "GET").upper() == "GET":
                    sqli_url = urllib.parse.urlunsplit((
                        sp_ep.scheme, sp_ep.netloc, sp_ep.path or "/",
                        urllib.parse.urlencode({str(eff_params[0]): "1"}), "",
                    ))
                s_res = sec_tools.run_l25_tool_probe(
                    "sqli_verify", sqli_url,
                    method=str(task.get("method") or "GET").upper(),
                    log_path=l25_probe_log,
                    timeout=15,
                )
                tool_runs.append({
                    "tool": s_res.get("tool", "sqlmap"),
                    "status": s_res.get("status", "error"),
                    "reason": "" if s_res.get("status") == "ok" else str(s_res.get("reason") or "failed"),
                    "summary": str(s_res.get("summary") or ""),
                })
            except Exception as exc:                              # noqa: BLE001
                tool_runs.append({
                    "tool": "sqlmap", "status": "error",
                    "reason": type(exc).__name__, "summary": "",
                })

        if (
            attack in ("config_disclosure", "sensitive_file", "dir_listing", "auth_bypass")
            and "waf_reachable" in sig_kinds
        ):
            try:
                f_res = sec_tools.run_l25_tool_probe(
                    "path_probe", endpoint,
                    log_path=l25_probe_log,
                    timeout=10,
                )
                tool_runs.append({
                    "tool": f_res.get("tool", "ffuf"),
                    "status": f_res.get("status", "error"),
                    "reason": "" if f_res.get("status") == "ok" else str(f_res.get("reason") or "failed"),
                    "summary": str(f_res.get("summary") or ""),
                })
            except Exception as exc:                              # noqa: BLE001
                tool_runs.append({
                    "tool": "ffuf", "status": "error",
                    "reason": type(exc).__name__, "summary": "",
                })
    finally:
        if scope_set_ok:
            try:
                if prev_hosts:
                    tools.set_scope(prev_hosts, ports=prev_ports or None, wildcard=prev_wild)
                else:
                    tools.SCOPE_HOSTS = []
                    tools.SCOPE_PORTS = []
                    tools.SCOPE_WILDCARD = False
            except Exception:                                     # noqa: BLE001
                pass

    if tool_runs or discovered_params:
        patch = {}
        if tool_runs:
            patch["tool_runs"] = tool_runs
        if discovered_params:
            patch["known_params"] = discovered_params
        state.update_task_working_memory(rundir, root_id, patch)
    return discovered_params


def _strict_blackbox_redact(text: str, *, custom_flag_regex: str | None = None) -> str:
    """双重黑盒强制脱敏：无论当前处于 blackbox 还是 ctf 档，均剥除一切凭据、令牌与旗帜串。"""
    s = str(text or "")
    if not s:
        return ""
    s = str(auth.redact(s, profile="blackbox") or "")
    s = str(_parsers._redact(s, profile="blackbox") or "")
    s = re.sub(evidence_assert.DEFAULT_CTF_FLAG_REGEX, "<REDACTED_FLAG>", s)
    if isinstance(custom_flag_regex, str) and custom_flag_regex.strip():
        try:
            s = re.sub(custom_flag_regex.strip(), "<REDACTED_FLAG>", s)
        except re.error:
            pass
    return s


def is_stalled_for_relay(task: dict, attempts: list[dict], decision: dict, wm: dict | None, *, a_tier_ids: set[str] | None = None) -> bool:
    """判断任务族是否处于卡壳状态（WAF/拦截受阻，或已有探索尝试但未定案 T3）。"""
    if not isinstance(task, dict) or not isinstance(decision, dict):
        return False
    tid = str(task.get("task_id") or "")
    rid = state.root_task_id_of(task)
    atk = str(task.get("attack") or "").strip().lower()
    if atk in authz_queue.A_TIER_ATTACKS or atk in _NON_FOCUS_DETERMINISTIC_ATTACKS:
        return False
    if a_tier_ids and (tid in a_tier_ids or rid in a_tier_ids):
        return False
    verdict = str(decision.get("verdict") or "")
    if verdict == "proven" and not (
        isinstance(wm, dict) and wm.get("profile") == "ctf" and wm.get("status") != "stopped_ctf_flag"
    ):
        return False
    if verdict == "blocked":
        return True
    if verdict in ("inconclusive", "insufficient_evidence", "likely", "error") and len(attempts or ()) >= 1:
        return True
    return False


def build_sanitized_stall_summary(
    rundir: str,
    task: dict,
    attempts: list[dict],
    decision: dict,
    wm: dict | None = None,
    blackboard: dict | None = None,
    *,
    custom_flag_regex: str | None = None,
) -> dict:
    """构建 100% 黑盒脱敏的卡点观察摘要（零明文 Cookie/Bearer/派生密钥/CTF Flag）。"""
    ep = str(task.get("endpoint") or "")
    method = str(task.get("method") or "GET").upper()
    atk = str(task.get("attack") or "").lower()
    rc = task.get("request_contract") if isinstance(task.get("request_contract"), dict) else {}
    statuses = sorted({
        int(a["status"]) for a in (attempts or ())
        if isinstance(a, dict) and isinstance(a.get("status"), int) and not isinstance(a.get("status"), bool)
    })
    wm_d = wm if isinstance(wm, dict) else {}
    bb_d = blackboard if isinstance(blackboard, dict) else {}
    sigs = [
        _strict_blackbox_redact(f"{s.get('kind','')}:{s.get('detail','')}", custom_flag_regex=custom_flag_regex)[:120]
        for s in (wm_d.get("strong_signals") or ()) if isinstance(s, dict)
    ][:6]
    xml_roots = [
        str(x.get("root") or "")[:40]
        for x in (bb_d.get("xml_skeletons") or ()) if isinstance(x, dict) and x.get("root")
    ][:4]
    cookie_shapes = [
        f"{c.get('name')}[{c.get('encoding')}]"
        for c in (bb_d.get("state_cookies") or ()) if isinstance(c, dict) and c.get("name")
    ][:4]
    return {
        "task_id": str(task.get("task_id") or ""),
        "root_task_id": state.root_task_id_of(task),
        "method": method,
        "endpoint_path": _strict_blackbox_redact(contracts.url_path(ep), custom_flag_regex=custom_flag_regex),
        "attack": atk,
        "verdict": str((decision or {}).get("verdict") or ""),
        "attempt_count": len(attempts or ()),
        "observed_statuses": statuses[:8],
        "query_params": contracts.sanitize_param_names(rc.get("query_params") or ()),
        "body_params": contracts.sanitize_param_names(rc.get("body_params") or ()),
        "content_type": str(rc.get("content_type") or "")[:64],
        "known_params": contracts.sanitize_param_names(wm_d.get("known_params") or ()),
        "filtered_chars": [
            _strict_blackbox_redact(c, custom_flag_regex=custom_flag_regex)[:48]
            for c in (wm_d.get("filtered_chars") or ()) if isinstance(c, str)
        ][:12],
        "strong_signals": sigs,
        "xml_roots": xml_roots,
        "cookie_shapes": cookie_shapes,
    }


def ingest_raw_http_hint(rundir: str, raw_http_text: str, *, custom_flag_regex: str | None = None) -> dict:
    """解析人工提供的原始 HTTP 请求抓包，强制校验同源与 scope，仅提取脱敏请求契约与 XML 骨架。"""
    log_p = os.path.join(rundir, "logs", "l25-escalate.jsonl")
    meta = state.read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    target_url = str(meta.get("target") or "").strip()
    target_origin = contracts.url_origin(target_url)
    scope_hosts = [str(x).strip() for x in (meta.get("scope") or ()) if str(x).strip()]
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    scope_ports = meta_cfg.get("scope_ports") or None
    scope_wild = bool(meta_cfg.get("scope_wildcard"))

    import l0_dynamic
    rec = l0_dynamic._extract_raw_http_block(str(raw_http_text or ""), base_url=target_origin or target_url)
    if rec is None or not rec.url:
        ref, _ = state.append_jsonl_with_ref(rundir, log_p, {
            "event": "interactive_hint_relay", "kind": "raw_http", "ok": False, "reason": "invalid_raw_http",
        })
        return {"ok": False, "reason": "invalid_raw_http", "evidence_ref": ref}

    # 先将原始抓包中可能携带的 Cookie / Authorization 头登记进 auth._remember 以确保全链路脱敏
    for line in str(raw_http_text or "").splitlines()[:60]:
        if ":" not in line:
            continue
        hk, hv = line.split(":", 1)
        hkl = hk.strip().lower()
        hvs = hv.strip()
        if hkl == "authorization" and hvs:
            tok = hvs.split(None, 1)[-1].strip()
            if len(tok) >= 6:
                auth._remember({"bearer": tok})
        elif hkl == "cookie" and "=" in hvs:
            cks = []
            for seg in hvs.split(";"):
                if "=" in seg:
                    cn, cv = seg.split("=", 1)
                    if cn.strip() and cv.strip():
                        cks.append({"name": cn.strip(), "value": cv.strip()})
            if cks:
                auth._remember({"cookies": cks})

    rec_origin = contracts.url_origin(rec.url)
    ok_scope, scope_why = guard.check_scope_url(
        rec.url, scope_hosts=scope_hosts, scope_ports=scope_ports, wildcard=scope_wild,
    )
    if not target_origin or rec_origin != target_origin or not ok_scope:
        reason = "cross_origin_hint_rejected" if rec_origin != target_origin else f"out_of_scope_hint_rejected:{scope_why}"
        ref, _ = state.append_jsonl_with_ref(rundir, log_p, {
            "event": "interactive_hint_relay", "kind": "raw_http", "ok": False,
            "reason": reason, "url": _strict_blackbox_redact(rec.url, custom_flag_regex=custom_flag_regex),
        })
        return {"ok": False, "reason": reason, "evidence_ref": ref}

    # 提取请求体中的 XML 骨架（若有）写入同源黑板
    body_part = ""
    parts_split = re.split(r"\r?\n\r?\n", str(raw_http_text or ""), maxsplit=1)
    if len(parts_split) == 2:
        body_part = parts_split[1].strip()
    xml_skels = []
    if body_part.startswith("<"):
        sk = state.extract_xml_skeleton(body_part, source_ref="hint:raw_http")
        if sk is not None:
            xml_skels.append(sk)

    all_params = contracts.sanitize_param_names(list(rec.query_params or ()) + list(rec.body_params or ()), max_items=24)
    state.update_site_blackboard(rundir, target_origin, {
        "observed_params": all_params,
        "auth_headers": list(rec.header_params or ()),
        "xml_skeletons": xml_skels,
        "discovered_routes": [{
            "url": rec.url,
            "method": rec.method,
            "request_content_type": rec.request_content_type,
            "query_params": list(rec.query_params or ()),
            "body_params": list(rec.body_params or ()),
            "param_types": dict(rec.param_types or {}),
            "source_ref": "hint:raw_http",
        }],
    })
    contract_built = contracts.build_request_contract({
        "url": rec.url,
        "method": rec.method,
        "query_params": rec.query_params,
        "body_params": rec.body_params,
        "request_content_type": rec.request_content_type,
        "param_types": rec.param_types,
        "header_params": rec.header_params,
        "file_fields": rec.file_fields,
        "has_file_input": rec.has_file_input,
        "json_like": rec.json_like,
        "accepts_xml": bool(xml_skels or "xml" in str(rec.request_content_type or "").lower()),
    }, method=rec.method)
    hint_summary = _strict_blackbox_redact(
        f"人工抓包契约({rec.method} {contracts.url_path(rec.url)} ct={rec.request_content_type or 'auto'} "
        f"q={','.join(rec.query_params[:6])} body={','.join(rec.body_params[:6])})",
        custom_flag_regex=custom_flag_regex,
    )
    ref, _ = state.append_jsonl_with_ref(rundir, log_p, {
        "event": "interactive_hint_relay",
        "kind": "raw_http",
        "ok": True,
        "method": rec.method,
        "path": contracts.url_path(rec.url),
        "contract": contract_built,
        "summary": hint_summary,
    })
    return {
        "ok": True,
        "url": rec.url,
        "method": rec.method,
        "contract": contract_built,
        "params": all_params,
        "summary": hint_summary,
        "evidence_ref": ref,
    }


def run(rundir, *, interactive_hint=None, hint_file=None,
        escalate_model=None, escalate_model_name=None, auto=False):
    attempts_all = state.read(rundir, "l2_attempts") or []
    tasks = [t for t in (state.read(rundir, "l1") or [])
             if isinstance(t, dict) and isinstance(t.get("task_id"), str) and t.get("task_id")]
    task_by_id = {t["task_id"]: t for t in tasks}

    # 过滤状态文件中的非 dict 异常行。
    by_task = {}
    for a in attempts_all:
        if not isinstance(a, dict):
            continue
        by_task.setdefault(a.get("task_id"), []).append(a)

    # 为无 attempt 记录的 harness finding 建索引，区分无数据与已验证。
    findings_by_task = {f.get("task_id"): f
                        for f in (state.read(rundir, "l2_findings") or [])
                        if isinstance(f, dict)}

    raw_meta = state.read(rundir, "meta")
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    raw_ckpt = state.read(rundir, "checkpoint")
    checkpoint = raw_ckpt if isinstance(raw_ckpt, dict) else {}
    eff_profile = _parsers.normalize_profile(
        meta_cfg.get("profile") or checkpoint.get("profile") or "blackbox"
    )
    eff_flag_re = meta_cfg.get("flag_regex") if isinstance(meta_cfg.get("flag_regex"), str) else None
    focus_on = focus_escalation_enabled()
    max_esc_rounds = _max_esc_subrounds()

    _a_tier_early_handoff = (
        evidence_assert.authz_force_human_enabled()
        and bool(state.read(rundir, "authz_queue"))
    )
    _a_tier_task_ids = set()
    if _a_tier_early_handoff:
        for _card in (state.read(rundir, "authz_queue") or []):
            if isinstance(_card, dict):
                for _tid in (_card.get("task_ids") or ()):
                    if isinstance(_tid, str) and _tid:
                        _a_tier_task_ids.add(_tid)

    ctf_flag_already_hit = (
        eff_profile == "ctf"
        and (
            any(bool(f.get("ctf_flag_matched")) for f in findings_by_task.values() if isinstance(f, dict))
            or any(bool(a.get("ctf_flag_matched")) for a in attempts_all if isinstance(a, dict))
        )
    )

    # 前置扫描跨漏洞类严格 T3 证据并同步落盘
    cross_hits_by_rid: dict[str, dict] = {}
    if not ctf_flag_already_hit and cross_attack_pivot_enabled():
        pre_latest_by_root: dict[str, dict] = {}
        for _t in tasks:
            if _t.get("status") == "pending":
                continue
            _rid = state.root_task_id_of(_t)
            _cr = _safe_nonneg_int(_t.get("escalation_round"), 0)
            _prev = pre_latest_by_root.get(_rid)
            if _prev is None or _cr >= _safe_nonneg_int(_prev.get("escalation_round"), 0):
                pre_latest_by_root[_rid] = _t
        l1_status_dirty = False
        direct_t3_committed = False
        for _rid, _ptask in sorted(pre_latest_by_root.items()):
            _ptid = str(_ptask.get("task_id") or "")
            if _ptid in _a_tier_task_ids or _rid in _a_tier_task_ids:
                continue
            _hit = _scan_task_cross_attack_t3(
                rundir, _ptask, by_task.get(_ptid, []),
                profile=eff_profile, flag_regex=eff_flag_re,
            )
            if not _hit:
                continue
            cross_hits_by_rid[_rid] = _hit
            if _hit.get("direct_t3_finding") is not True:
                continue
            _alt = _hit["attack"]
            _m = str(_hit.get("method") or _ptask.get("method") or "GET").strip().upper().replace("VIEW", "GET")
            _ep = str(_ptask.get("endpoint") or "").strip()
            _dk_ep = l1_plan._query_dedup_key(_ep, attack=_alt)
            _cand_root = l1_plan._stable_id(_m, _ep, _alt)
            # 仅复用已完成且非 error 的既有同端点同类别任务，否则绑定至独立跨类证据 ID（与未执行 -piv1 解耦防 error 株连）
            _existing_done = next(
                (
                    et for et in tasks
                    if isinstance(et, dict)
                    and et.get("status") not in ("pending", "error")
                    and str(et.get("attack") or "").strip().lower() == _alt
                    and str(et.get("method") or "GET").strip().upper().replace("VIEW", "GET") == _m
                    and l1_plan._query_dedup_key(et.get("endpoint"), attack=_alt) == _dk_ep
                ),
                None,
            )
            _target_tid = str(_existing_done["task_id"]) if isinstance(_existing_done, dict) else f"{_cand_root}-xt3"
            _ok_c, _rsn_c = _commit_cross_attack_t3_finding(rundir, _ptask, _hit, _target_tid)
            if _ok_c:
                direct_t3_committed = True
                if isinstance(_existing_done, dict):
                    if _existing_done.get("status") != "proven":
                        _existing_done["status"] = "proven"
                        l1_status_dirty = True
                    if isinstance(_hit.get("confirmed_param"), str) and _hit.get("confirmed_param"):
                        _existing_done["_confirmed_param"] = _hit["confirmed_param"]
        if l1_status_dirty:
            state.write(rundir, "l1", tasks)
        if direct_t3_committed:
            attempts_all = state.read(rundir, "l2_attempts") or []
            by_task = {}
            for a in attempts_all:
                if isinstance(a, dict):
                    by_task.setdefault(a.get("task_id"), []).append(a)
            findings_by_task = {
                f.get("task_id"): f
                for f in (state.read(rundir, "l2_findings") or [])
                if isinstance(f, dict)
            }
            ctf_flag_already_hit = (
                eff_profile == "ctf"
                and (
                    any(bool(f.get("ctf_flag_matched")) for f in findings_by_task.values() if isinstance(f, dict))
                    or any(bool(a.get("ctf_flag_matched")) for a in attempts_all if isinstance(a, dict))
                )
            )

    decisions = []
    strong_signals_by_task = {}
    for task_id, task in task_by_id.items():
        if task.get("status") == "pending":
            continue
        task_attempts = by_task.get(task_id, [])
        finding = findings_by_task.get(task_id)
        d = _classify(task_attempts, finding,
                      attack=task.get("attack"),
                      task=task,
                      profile=eff_profile,
                      rundir=rundir)
        d["_attempts"] = task_attempts
        sigs = extract_strong_signals(task, task_attempts, rundir=rundir) if focus_on else []
        strong_signals_by_task[task_id] = sigs
        if sigs:
            d["signals"]["strong_signals"] = [s["kind"] for s in sigs]
        mapped_kind = l1_plan.ATTACK_TO_KIND.get(task.get("attack"))
        provenance = _decision_provenance(finding, task_attempts)
        decisions.append({
            "task_id": task_id,
            "endpoint": task.get("endpoint"),
            "attack": task.get("attack"),
            "level_reached": d["level"],
            "verdict": d["verdict"],
            "recommendation": d["recommendation"],
            "why": d["why"],
            "signals": d["signals"],
            "proposition": provenance["proposition"],
            "evidence_ref": provenance["evidence_ref"],
            "evidence_refs": provenance["evidence_refs"],
            "evidence_tier": d["signals"].get("evidence_tier"),
            "kind_implemented": bool(mapped_kind and evidence_assert.is_implemented(mapped_kind)),
            "terminal": bool(d["signals"].get("terminal", False)),
            "escalation_round": _safe_nonneg_int(task.get("escalation_round"), 0),
        })

    decisions.sort(key=lambda x: x["task_id"])

    # 生成升级任务（含常规浅升阶与焦点深挖升阶）

    # 按任务族（root_task_id）聚合：有 pending 子任务或已终止族不再重复派发，只考察同族最新一轮
    pending_roots = {
        state.root_task_id_of(t)
        for t in tasks
        if t.get("status") == "pending"
    }
    latest_by_root = {}
    for x in decisions:
        t = task_by_id[x["task_id"]]
        rid = state.root_task_id_of(t)
        cur_r = _safe_nonneg_int(t.get("escalation_round"), 0)
        prev = latest_by_root.get(rid)
        if prev is None or cur_r >= _safe_nonneg_int(prev[0].get("escalation_round"), 0):
            latest_by_root[rid] = (t, x)

    _STOP_VERDICTS = frozenset({
        "proven", "likely", "absent", "preflight_blocked",
        "needs_assertion", "negative_claim", "explained", "no_data",
    })
    _task_ids_now = {t["task_id"] for t in tasks}
    ctf_extract_candidates = []
    adaptive_hints_by_tid: dict[str, str] = {}
    if (
        eff_profile == "ctf"
        and deep_verify.ctf_continue_on_safe_t3()
        and not ctf_flag_already_hit
    ):
        extracted_roots = {
            state.root_task_id_of(t_prev)
            for t_prev in tasks
            if isinstance(t_prev, dict) and t_prev.get("focus_extraction") is True
        }
        continued_roots = {
            state.root_task_id_of(t_prev)
            for t_prev in tasks
            if isinstance(t_prev, dict) and t_prev.get("adaptive_extract_continued") is True
        }
        for rid, (task, x) in latest_by_root.items():
            if rid in pending_roots:
                continue
            cur_ce_round = _safe_nonneg_int(task.get("escalation_round"), 0)
            prog_hint = ""
            if bool(task.get("focus_extraction")) and rid not in continued_roots and cur_ce_round <= 2 and cur_ce_round < max_esc_rounds:
                prog_hint = _detect_partial_blind_extract_progress(rundir, task, by_task.get(task["task_id"], ()))
            if not prog_hint:
                if rid in extracted_roots or bool(task.get("focus_extraction")):
                    continue
                is_piv_src = str(task.get("source") or "").strip().lower() == "cross_attack_pivot"
                if not is_piv_src and task.get("focus_escalation") is True:
                    continue
                if cur_ce_round > 1 or cur_ce_round >= max_esc_rounds:
                    continue
            else:
                adaptive_hints_by_tid[task["task_id"]] = prog_hint
            atk_l = str(task.get("attack") or "").strip().lower()
            if atk_l not in _CTF_EXTRACT_ATTACKS:
                continue
            if task["task_id"] in _a_tier_task_ids or rid in _a_tier_task_ids:
                continue
            finding = findings_by_task.get(task["task_id"])
            if not isinstance(finding, dict):
                continue
            if finding.get("authz_lane") == evidence_assert.AUTHZ_LANE_A:
                continue
            f_tier = str(finding.get("tier") or "")
            is_t3_pass = bool(f_tier == evidence_assert.TIER_T3 or finding.get("assert_passed") is True)
            if f_tier == evidence_assert.TIER_T2 and (atk_l != "auth_bypass" or cur_ce_round != 0):
                continue
            if atk_l != "auth_bypass" and not is_t3_pass:
                continue
            if atk_l == "auth_bypass" and not (is_t3_pass or (f_tier == evidence_assert.TIER_T2 and cur_ce_round == 0)):
                continue
            if finding.get("ctf_flag_matched") is True or finding.get("ctf_flag_value"):
                continue
            next_ce_round = cur_ce_round + 1
            if f"{rid}-esc{next_ce_round}" in _task_ids_now:
                continue
            wm = state.get_task_working_memory(rundir, rid)
            if isinstance(wm, dict):
                if wm.get("status") in ("stopped_ctf_flag", "exhausted"):
                    continue
                rb_w = _safe_nonneg_int(wm.get("round_budget"), _focus_round_budget()) or _focus_round_budget()
                if _safe_nonneg_int(wm.get("rounds_used"), 0) >= rb_w:
                    continue
            ctf_extract_candidates.append((task, x, [], True, "ctf_extract"))

    candidates = list(ctf_extract_candidates)
    if not ctf_flag_already_hit:
        for rid, (task, x) in latest_by_root.items():
            if rid in pending_roots:
                continue
            atk_l = str(task.get("attack") or "").strip().lower()
            tid = task["task_id"]
            if atk_l in authz_queue.A_TIER_ATTACKS or tid in _a_tier_task_ids or rid in _a_tier_task_ids:
                continue
            if task.get("negative_claim") is True or x["verdict"] in _STOP_VERDICTS:
                continue
            if tid in findings_by_task:
                continue
            _st_list = (x.get("signals") or {}).get("statuses") if isinstance(x.get("signals"), dict) else None
            _ep_norm = contracts.url_path(task.get("endpoint") or "").rstrip("/").lower()
            _ep_base = os.path.basename(_ep_norm)
            if os.environ.get("FX_L25_SKIP_STATUS_NOISE", "1").strip() != "0":
                if (
                    x.get("verdict") == "blocked"
                    and isinstance(_st_list, list) and _st_list and all(s == 403 for s in _st_list)
                    and _ep_norm in _SERVER_STATUS_NOISE_PATHS
                ):
                    continue
                if _ep_base in _DOTFILE_403_NOISE_NAMES:
                    _t_atts_df = by_task.get(tid, [])
                    _df_statuses = [
                        a.get("status") for a in _t_atts_df
                        if isinstance(a, dict)
                        and isinstance(a.get("status"), int)
                        and not isinstance(a.get("status"), bool)
                        and (contracts.url_path(
                            (a.get("request") or {}).get("url") if isinstance(a.get("request"), dict) else a.get("url") or ""
                        ).rstrip("/").lower() == _ep_norm)
                    ]
                    if _df_statuses and all(s in (403, 404) for s in _df_statuses):
                        continue

            cur_round = _safe_nonneg_int(task.get("escalation_round"), 0)
            sigs = strong_signals_by_task.get(tid) or []
            wm = state.get_task_working_memory(rundir, rid) if focus_on else None
            if isinstance(wm, dict):
                if wm.get("status") in ("stopped_t3", "stopped_ctf_flag", "exhausted"):
                    continue
                if _safe_nonneg_int(wm.get("rounds_used"), 0) >= (_safe_nonneg_int(wm.get("round_budget"), _focus_round_budget()) or _focus_round_budget()):
                    continue

            ctf_ab_focus = bool(
                eff_profile == "ctf"
                and atk_l == "auth_bypass"
                and cur_round < 1
                and x["recommendation"] in ("escalate_encode", "escalate_different")
            )
            p1_carrier_focus = bool(
                _is_p1_specialist_unfocused(task, atk_l, profile=eff_profile, rundir=rundir)
                and cur_round < 1
                and x["recommendation"] in ("escalate_encode", "escalate_different")
                and (sigs or eff_profile == "ctf")
            )
            _is_static_focus_skip = bool(
                _ep_norm and (contracts.STATIC_EXT_RE.search(_ep_norm) or _PIVOT_STATIC_ASSET_SKIP_RE.search(_ep_norm))
            )
            if (
                focus_on
                and not _is_static_focus_skip
                and (sigs or ctf_ab_focus or p1_carrier_focus)
                and atk_l not in _NON_FOCUS_DETERMINISTIC_ATTACKS
            ):
                if cur_round >= max_esc_rounds:
                    if isinstance(wm, dict):
                        state.update_task_working_memory(rundir, rid, {"status": "exhausted"})
                    continue
                candidates.append((task, x, sigs, True, "focus"))
            elif (
                x["recommendation"] in ("escalate_encode", "escalate_different")
                or (atk_l in ("sensitive_file", "verbose_error") and any(s.get("kind") == "waf_reachable" for s in sigs))
            ) and cur_round < 1:
                candidates.append((task, x, [], False, "shallow"))

    # 按焦点信号、目标子树亲和度（focus 优先于跨分支 sibling）、攻击类型与 task_id 稳定排序
    candidates.sort(key=lambda item: (
        0 if item[4] == "ctf_extract" else (1 if item[3] else 2),
        1 if item[0].get("target_affinity") == "sibling" else 0,
        _ESCALATE_PRIORITY.get(item[0].get("attack"), 99),
        item[0]["task_id"],
    ))
    chosen = candidates[:MAX_ESCALATIONS]

    existing = set(_task_ids_now)
    new_tasks = []
    for task, decision, sigs, is_focus, tag in chosen:
        tid = task["task_id"]
        rid = state.root_task_id_of(task)
        t_atts = by_task.get(tid, [])
        if tag == "ctf_extract":
            wm = state.get_task_working_memory(rundir, rid)
            rb = _safe_nonneg_int((wm or {}).get("round_budget"), 0) or _focus_round_budget()
            ru = _safe_nonneg_int((wm or {}).get("rounds_used"), 0)
            rem = max(0, rb - ru)
            if rem <= 0:
                state.update_task_working_memory(rundir, rid, {"status": "exhausted"})
                continue
            f_rounds = min(12, rem)
            obs_paths = _extract_observed_known_paths(rundir, task, t_atts)
            inferred_cv = (
                dict((wm or {}).get("confirmed_vector") or {})
                if isinstance((wm or {}).get("confirmed_vector"), dict) and (wm or {}).get("confirmed_vector")
                else _infer_confirmed_vector_from_attempts(task, t_atts)
            )
            if inferred_cv:
                task["_confirmed_vector"] = dict(inferred_cv)
                if inferred_cv.get("param"):
                    task["_confirmed_param"] = inferred_cv["param"]
                if inferred_cv.get("separator"):
                    task["_confirmed_sep"] = inferred_cv["separator"]
            state.update_task_working_memory(rundir, rid, {
                "endpoint": str(task.get("endpoint") or ""),
                "method": str(task.get("method") or "GET").upper(),
                "attack": str(task.get("attack") or "").lower(),
                "profile": eff_profile,
                "status": "active",
                "round_budget": rb,
                "known_params": _merge_need_params(t_atts),
                **({"known_paths": obs_paths} if obs_paths else {}),
                **({"confirmed_vector": inferred_cv} if inferred_cv else {}),
            })
            allow_vs = bool(
                os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() != "0"
                and (
                    eff_profile == "ctf"
                    or os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() == "1"
                )
            )
            finding_ce = findings_by_task.get(tid)
            is_confirmed_t3 = bool(
                isinstance(finding_ce, dict)
                and (
                    str(finding_ce.get("tier") or "") == evidence_assert.TIER_T3
                    or finding_ce.get("assert_passed") is True
                )
            )
            next_ce_r = _safe_nonneg_int(task.get("escalation_round"), 0) + 1
            adap_hint = adaptive_hints_by_tid.get(task["task_id"], "")
            nt = _make_escalation_task(
                task, decision, t_atts,
                next_round=next_ce_r,
                focus_escalation=True,
                focus_rounds=f_rounds,
                allow_verify_script=allow_vs,
                root_id=rid,
                extraction_focus=(is_confirmed_t3 or bool(adap_hint)),
            )
            if adap_hint:
                nt["adaptive_extract_continued"] = True
                nt["partial_extract_hint"] = adap_hint[:80]
                nt["escalation_hint"] = (
                    f"{nt.get('escalation_hint') or ''}\n"
                    f"已提取部分进展（勿从头重跑，请从末尾继续）：{adap_hint[:80]}"
                ).strip()
        elif is_focus:
            cur_round = _safe_nonneg_int(task.get("escalation_round"), 0)
            next_round = cur_round + 1
            wm = state.get_task_working_memory(rundir, rid)
            rb = _safe_nonneg_int((wm or {}).get("round_budget"), 0) or _focus_round_budget()
            ru = _safe_nonneg_int((wm or {}).get("rounds_used"), 0)
            rem = max(0, rb - ru)
            if rem <= 0:
                state.update_task_working_memory(rundir, rid, {"status": "exhausted"})
                continue
            f_rounds = min(12, rem)
            origin_u = contracts.url_origin(str(task.get("endpoint") or ""))
            obs_paths = _extract_observed_known_paths(rundir, task, t_atts)
            wm_patch = {
                "endpoint": str(task.get("endpoint") or ""),
                "method": str(task.get("method") or "GET").upper(),
                "attack": str(task.get("attack") or "").lower(),
                "profile": eff_profile,
                "status": "active",
                "round_budget": rb,
                "strong_signals": sigs,
                "known_params": _merge_need_params(t_atts),
                **({"known_paths": obs_paths} if obs_paths else {}),
                "derived_artifacts": state.derived_artifacts_summary(rundir, origin=origin_u) if origin_u else [],
            }
            state.update_task_working_memory(rundir, rid, wm_patch)
            probe_params = _run_optional_l25_probes(
                rundir, rid, task, t_atts, meta=meta, meta_cfg=meta_cfg, sigs=sigs,
            )
            allow_vs = bool(
                os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() != "0"
                and (
                    eff_profile == "ctf"
                    or os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() == "1"
                )
            )
            nt = _make_escalation_task(
                task, decision, t_atts,
                next_round=next_round,
                focus_escalation=True,
                focus_rounds=f_rounds,
                allow_verify_script=allow_vs,
                extra_need_params=probe_params,
                root_id=rid,
            )
        else:
            nt = _make_escalation_task(task, decision, t_atts)
        if nt["task_id"] not in existing:
            new_tasks.append(nt)
            existing.add(nt["task_id"])

    # 跨漏洞类严格 T3 证据核验派生（优先于常规升阶防饿死）
    pivot_skip_counts: dict[str, int] = {}
    pivot_tasks: list[dict] = []
    existing_atk_keys = {
        (
            str(t.get("method") or "GET").strip().upper(),
            l1_plan._query_dedup_key(t.get("endpoint"), attack=t.get("attack")),
            str(t.get("attack") or "").strip().lower(),
        )
        for t in (tasks + new_tasks)
        if isinstance(t, dict) and t.get("endpoint")
    }
    if not ctf_flag_already_hit and cross_attack_pivot_enabled():
        pivot_cap = _max_cross_attack_pivots()
        pivots_added = 0
        for _rid, (task, _dec) in sorted(latest_by_root.items()):
            tid = str(task.get("task_id") or "")
            if tid in _a_tier_task_ids or _rid in _a_tier_task_ids:
                pivot_skip_counts["pivot_a_tier_blocked"] = pivot_skip_counts.get("pivot_a_tier_blocked", 0) + 1
                continue
            t_atts = by_task.get(tid, [])
            hit = cross_hits_by_rid.get(_rid)
            if hit is None:
                hit = _scan_task_cross_attack_t3(
                    rundir, task, t_atts,
                    profile=eff_profile, flag_regex=eff_flag_re,
                )
            if (
                hit is None
                and carrier_focus_enabled()
                and str(task.get("attack") or "").strip().lower() == "xss"
                and _safe_nonneg_int(task.get("escalation_round"), 0) == 0
                and tid not in findings_by_task
            ):
                _tp_soft = contracts.url_path(str(task.get("endpoint") or ""))
                if not (_tp_soft and (contracts.STATIC_EXT_RE.search(_tp_soft) or _PIVOT_STATIC_ASSET_SKIP_RE.search(_tp_soft))):
                    _t_sigs_soft = strong_signals_by_task.get(tid) or []
                    _sld_soft = next(
                        (s for s in _t_sigs_soft if isinstance(s, dict) and s.get("kind") == "status_length_diff"),
                        None,
                    )
                    _disc_p_soft = _extract_dynamic_attempt_params(task, t_atts)
                    for _np_s in _merge_need_params(t_atts):
                        if isinstance(_np_s, str) and _np_s and _np_s not in _disc_p_soft:
                            _disc_p_soft.append(_np_s)
                    if _sld_soft is not None and _disc_p_soft:
                        hit = {
                            "attack": "ssti",
                            "method": str(task.get("method") or "GET").strip().upper(),
                            "reason": f"同端点 XSS 探测发现动态响应参数 {','.join(_disc_p_soft[:3])} 且标签受转义，联动核验模板注入",
                            "source_ref": str(_sld_soft.get("source_ref") or ""),
                            "confirmed_param": _disc_p_soft[0],
                            "discovered_params": list(_disc_p_soft[:4]),
                            "soft_carrier_pivot": True,
                        }
            if not hit:
                continue
            alt_atk = hit["attack"]
            if alt_atk in _NON_FOCUS_DETERMINISTIC_ATTACKS:
                pivot_skip_counts["pivot_deterministic_non_focus"] = (
                    pivot_skip_counts.get("pivot_deterministic_non_focus", 0) + 1
                )
                continue
            m = str(hit.get("method") or task.get("method") or "GET").strip().upper()
            if m == "VIEW":
                m = "GET"
            ep = str(task.get("endpoint") or "").strip()
            dedup_k = (m, l1_plan._query_dedup_key(ep, attack=alt_atk), alt_atk)
            if dedup_k in existing_atk_keys:
                pivot_skip_counts["pivot_already_exists"] = pivot_skip_counts.get("pivot_already_exists", 0) + 1
                continue
            if pivots_added >= pivot_cap:
                pivot_skip_counts["pivot_cap_reached"] = pivot_skip_counts.get("pivot_cap_reached", 0) + 1
                continue
            allow_vs = bool(
                os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() != "0"
                and (
                    eff_profile == "ctf"
                    or os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() == "1"
                )
            )
            piv_task, piv_root = _make_cross_attack_pivot_task(
                task, hit, t_atts,
                focus_rounds=min(12, _focus_round_budget()),
                allow_verify_script=allow_vs,
            )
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
                "endpoint": ep,
                "method": m,
                "attack": alt_atk,
                "profile": eff_profile,
                "status": "active",
                "round_budget": _focus_round_budget(),
                "strong_signals": [{
                    "kind": (
                        f"dynamic_carrier_pivot:{alt_atk}"
                        if hit.get("soft_carrier_pivot")
                        else f"cross_attack_t3:{alt_atk}"
                    ),
                    "detail": str(auth.redact(hit["reason"]) or "")[:220],
                    "source_ref": str(hit["source_ref"])[:160],
                }],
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

    # 关键卡点人机提示/抓包接力与可选强模型脱敏假设分流（默认离线零外连）
    if not ctf_flag_already_hit:
        eff_interactive = (
            bool(interactive_hint)
            if interactive_hint is not None
            else bool(meta_cfg.get("interactive_hint"))
        )
        eff_esc_url = str(
            escalate_model
            if escalate_model is not None
            else (meta_cfg.get("escalate_model") or os.environ.get("FX_ESCALATE_MODEL_URL") or "")
        ).strip()
        eff_esc_name = str(
            escalate_model_name
            if escalate_model_name is not None
            else (meta_cfg.get("escalate_model_name") or os.environ.get("FX_ESCALATE_MODEL_NAME") or "")
        ).strip() or None
        if isinstance(hint_file, str) and hint_file.strip() and os.path.isfile(hint_file.strip()):
            try:
                hf_txt = open(hint_file.strip(), encoding="utf-8", errors="replace").read().strip()
                if hf_txt:
                    is_raw_req = bool(re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/\d", hf_txt, re.I))
                    state.record_hot_hint(rundir, {
                        "kind": "raw_http" if is_raw_req else "direction",
                        "raw_http": hf_txt if is_raw_req else "",
                        "text": "" if is_raw_req else hf_txt,
                    })
            except Exception:                                     # noqa: BLE001
                pass

        pending_hot_hints = state.consume_hot_hints(rundir)
        esc_log_p = os.path.join(rundir, "logs", "l25-escalate.jsonl")
        try:
            max_esc_calls = max(0, min(10, int(os.environ.get("FX_ESCALATE_MAX_CALLS", "3"))))
        except (TypeError, ValueError):
            max_esc_calls = 3
        esc_calls_used = 0
        new_by_root = {state.root_task_id_of(nt): nt for nt in new_tasks if isinstance(nt, dict)}
        target_orig_c16 = contracts.url_origin(str(meta.get("target") or ""))
        bb_c16 = state.get_origin_blackboard(rundir, target_orig_c16) if target_orig_c16 else {}

        def _apply_relay_to_family(fam_task, fam_dec, fam_atts, relay_text: str, *, extra_params=(), updated_contract=None):
            rid_f = state.root_task_id_of(fam_task)
            clean_hint = _strict_blackbox_redact(relay_text, custom_flag_regex=eff_flag_re)[:240]
            if not clean_hint and not updated_contract:
                return
            wm_patch_r = {
                "endpoint": str(fam_task.get("endpoint") or ""),
                "method": str(fam_task.get("method") or "GET").upper(),
                "attack": str(fam_task.get("attack") or "").lower(),
                "profile": eff_profile,
                "status": "active",
                "reopen_for_relay": True,
            }
            if clean_hint:
                wm_patch_r["relay_hints"] = [clean_hint]
            if extra_params:
                wm_patch_r["known_params"] = contracts.sanitize_param_names(extra_params)
            wm_after = state.update_task_working_memory(rundir, rid_f, wm_patch_r)
            ex_nt = new_by_root.get(rid_f)
            if ex_nt is not None:
                if clean_hint:
                    prev_h = str(ex_nt.get("escalation_hint") or "").strip()
                    ex_nt["escalation_hint"] = f"{prev_h}；接力指引：{clean_hint}"[:420] if prev_h else f"接力指引：{clean_hint}"[:420]
                if isinstance(updated_contract, dict):
                    ex_nt["request_contract"] = dict(updated_contract)
                if extra_params:
                    ex_nt["need_params"] = contracts.sanitize_param_names(
                        list(ex_nt.get("need_params") or ()) + list(extra_params)
                    )
            elif len(new_tasks) < MAX_ESCALATIONS:
                allow_vs_r = bool(
                    os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() != "0"
                    and (eff_profile == "ctf" or os.environ.get("FX_ALLOW_VERIFY_SCRIPT", "").strip() == "1")
                )
                nxt_r = _safe_nonneg_int(fam_task.get("escalation_round"), 0) + 1
                rem_r = max(4, _safe_nonneg_int(wm_after.get("round_budget"), 16) - _safe_nonneg_int(wm_after.get("rounds_used"), 0))
                base_for_esc = dict(fam_task)
                if isinstance(updated_contract, dict):
                    base_for_esc["request_contract"] = dict(updated_contract)
                nt_r = _make_escalation_task(
                    base_for_esc, fam_dec, fam_atts,
                    next_round=nxt_r,
                    focus_escalation=True,
                    focus_rounds=min(8, rem_r),
                    allow_verify_script=allow_vs_r,
                    extra_need_params=list(extra_params or ()),
                    root_id=rid_f,
                )
                if clean_hint:
                    prev_h = str(nt_r.get("escalation_hint") or "").strip()
                    nt_r["escalation_hint"] = f"{prev_h}；接力指引：{clean_hint}"[:420] if prev_h else f"接力指引：{clean_hint}"[:420]
                if nt_r["task_id"] not in existing:
                    new_tasks.append(nt_r)
                    existing.add(nt_r["task_id"])
                    new_by_root[rid_f] = nt_r

        # 1) 消费预置 / inject-hint 写入的 hot_hints
        for hh in pending_hot_hints:
            req_tid = str(hh.get("task_id") or "").strip()
            req_rid = state.root_task_id_of(req_tid) if req_tid else ""
            if hh.get("kind") == "raw_http" and hh.get("raw_http"):
                parsed_hh = ingest_raw_http_hint(rundir, hh["raw_http"], custom_flag_regex=eff_flag_re)
                if not parsed_hh.get("ok"):
                    continue
                matched_pair = latest_by_root.get(req_rid) if req_rid else None
                if matched_pair is None:
                    p_path = contracts.url_path(parsed_hh["url"])
                    matched_pair = next(
                        (
                            pair for _r, pair in sorted(latest_by_root.items())
                            if contracts.url_path(str(pair[0].get("endpoint") or "")) == p_path
                            and str(pair[0].get("attack") or "").lower() not in authz_queue.A_TIER_ATTACKS
                        ),
                        None,
                    )
                if matched_pair is not None:
                    ft, fd = matched_pair
                    _apply_relay_to_family(
                        ft, fd, by_task.get(ft["task_id"], []),
                        parsed_hh["summary"],
                        extra_params=parsed_hh.get("params") or (),
                        updated_contract=parsed_hh.get("contract"),
                    )
            elif hh.get("text"):
                clean_dir = _strict_blackbox_redact(hh["text"], custom_flag_regex=eff_flag_re)[:240]
                state.append_jsonl_with_ref(rundir, esc_log_p, {
                    "event": "interactive_hint_relay", "kind": "direction", "ok": True,
                    "task_id": req_tid, "hint": clean_dir,
                })
                candidates_hh = (
                    [latest_by_root[req_rid]] if (req_rid and req_rid in latest_by_root)
                    else [
                        pair for _r, pair in sorted(latest_by_root.items())
                        if is_stalled_for_relay(
                            pair[0], by_task.get(pair[0]["task_id"], []), pair[1],
                            state.get_task_working_memory(rundir, _r), a_tier_ids=_a_tier_task_ids,
                        )
                    ][:1]
                )
                for ft, fd in candidates_hh:
                    _apply_relay_to_family(ft, fd, by_task.get(ft["task_id"], []), clean_dir)

        # 2) 交互式 TTY 接力提示与可选脱敏强模型假设分流
        if eff_interactive or eff_esc_url:
            for _rid_s, (st_task, st_dec) in sorted(latest_by_root.items()):
                st_atts = by_task.get(st_task["task_id"], [])
                st_wm = state.get_task_working_memory(rundir, _rid_s)
                if not is_stalled_for_relay(st_task, st_atts, st_dec, st_wm, a_tier_ids=_a_tier_task_ids):
                    continue
                stall_sum = build_sanitized_stall_summary(
                    rundir, st_task, st_atts, st_dec, st_wm, bb_c16,
                    custom_flag_regex=eff_flag_re,
                )
                if eff_interactive:
                    if auto or not (hasattr(sys.stdin, "isatty") and sys.stdin.isatty()):
                        state.append_jsonl_with_ref(rundir, esc_log_p, {
                            "event": "interactive_hint_relay", "kind": "tty_skipped", "ok": False,
                            "reason": "non_interactive_tty", "task_id": st_task["task_id"],
                        })
                    else:
                        print(f"\n  💡 [卡点观察摘要] {json.dumps(stall_sum, ensure_ascii=False)}")
                        try:
                            user_in = input("  请输入 1 句测试方向（或原始 HTTP 报文文件路径，直接回车跳过）：").strip()
                        except EOFError:
                            user_in = ""
                        if user_in:
                            if os.path.isfile(user_in):
                                raw_f = open(user_in, encoding="utf-8", errors="replace").read()
                                ph = ingest_raw_http_hint(rundir, raw_f, custom_flag_regex=eff_flag_re)
                                if ph.get("ok"):
                                    _apply_relay_to_family(
                                        st_task, st_dec, st_atts, ph["summary"],
                                        extra_params=ph.get("params") or (),
                                        updated_contract=ph.get("contract"),
                                    )
                            else:
                                clean_u = _strict_blackbox_redact(user_in, custom_flag_regex=eff_flag_re)[:240]
                                state.append_jsonl_with_ref(rundir, esc_log_p, {
                                    "event": "interactive_hint_relay", "kind": "direction", "ok": True,
                                    "task_id": st_task["task_id"], "hint": clean_u,
                                })
                                _apply_relay_to_family(st_task, st_dec, st_atts, clean_u)
                if eff_esc_url and esc_calls_used < max_esc_calls:
                    esc_calls_used += 1
                    msgs = [
                        {
                            "role": "system",
                            "content": (
                                "You are a blackbox web security hypothesis advisor. "
                                "Given a redacted endpoint observation summary, reply with ONE concise "
                                "JSON object: {\"hypothesis\": \"<1-sentence next protocol/parameter check>\", "
                                "\"candidate_params\": [\"param1\"]}."
                            ),
                        },
                        {"role": "user", "content": json.dumps(stall_sum, ensure_ascii=False)},
                    ]
                    esc_res = _agent.call_escalation_model(
                        eff_esc_url,
                        msgs,
                        model=eff_esc_name,
                        audit_log_path=esc_log_p,
                        rundir=rundir,
                        audit_meta={"task_id": st_task["task_id"], "root_task_id": _rid_s},
                    )
                    if esc_res.get("ok") and esc_res.get("content"):
                        raw_c = str(esc_res["content"]).strip()
                        hyp_txt = raw_c
                        cand_ps = []
                        try:
                            cleaned_json = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_c, flags=re.I).strip()
                            j_adv = json.loads(cleaned_json)
                            if isinstance(j_adv, dict):
                                hyp_txt = str(j_adv.get("hypothesis") or raw_c)
                                if isinstance(j_adv.get("candidate_params"), list):
                                    cand_ps = contracts.sanitize_param_names(j_adv["candidate_params"], max_items=6)
                        except ValueError:
                            pass
                        _apply_relay_to_family(
                            st_task, st_dec, st_atts,
                            f"[分流假设] {hyp_txt}",
                            extra_params=cand_ps,
                        )

    # 将泄露产物/黑板新发现的同源隐藏路由合成为有界待测任务
    disc_cap = max(0, int(MAX_DISCOVERED_ROUTE_TASKS))
    if not ctf_flag_already_hit and disc_cap > 0:
        try:
            raw_meta_disc = state.read(rundir, "meta")
            target_orig_disc = contracts.url_origin(
                str((raw_meta_disc or {}).get("target") or "") if isinstance(raw_meta_disc, dict) else ""
            )
        except Exception:                                         # noqa: BLE001
            target_orig_disc = None
        if target_orig_disc:
            bb_disc = state.get_origin_blackboard(rundir, target_orig_disc)
            cand_routes = list(bb_disc.get("discovered_routes") or ())
            for raw_du in (state.read(rundir, "l2_discovered") or ()):
                if isinstance(raw_du, str) and raw_du.strip():
                    cand_routes.append({"url": raw_du.strip(), "method": "GET"})
            existing_ep_methods = {
                (str(t.get("method") or "GET").upper(), contracts.url_path(str(t.get("endpoint") or "")))
                for t in list(tasks) + list(new_tasks)
                if isinstance(t, dict) and t.get("endpoint")
            }
            for t in list(tasks) + list(new_tasks):
                if isinstance(t, dict) and t.get("endpoint") and t.get("discovered_method"):
                    existing_ep_methods.add((
                        str(t["discovered_method"]).upper(),
                        contracts.url_path(str(t.get("endpoint") or "")),
                    ))
            disc_unsafe_re = re.compile(
                r"(?:^|/)(?:delete|remove|destroy|drop|purge|truncate|logout|signout|revoke|cancel|reset)(?:/|$)",
                re.I,
            )
            disc_added = 0
            for dr in cand_routes:
                if disc_added >= disc_cap:
                    break
                if not isinstance(dr, dict):
                    continue
                d_url = str(dr.get("url") or "").strip()
                if not d_url or contracts.url_origin(d_url) != target_orig_disc or contracts.has_placeholders(d_url):
                    continue
                d_meth = str(dr.get("method") or "GET").strip().upper()
                if d_meth not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    continue
                d_path = contracts.url_path(d_url)
                if contracts.STATIC_EXT_RE.search(d_path) or (d_meth != "GET" and disc_unsafe_re.search(d_path)):
                    continue
                if (d_meth, d_path) in existing_ep_methods:
                    continue
                # 对 PUT / PATCH / DELETE 隐藏路由，默认黑盒绝不发起破坏性写探测，统一转为零副作用只读访问控制边界核验
                is_non_destructive_boundary = d_meth in ("PUT", "PATCH", "DELETE")
                eff_meth = "GET" if is_non_destructive_boundary else d_meth
                if is_non_destructive_boundary:
                    d_atk = "unauth_access"
                elif getattr(l1_plan, "_SENSITIVE_EXT_RE", re.compile(r"\.(?:env|bak|sql|git|conf|ini|yml|yaml)\Z", re.I)).search(d_path):
                    d_atk = "sensitive_file"
                elif d_meth == "POST" and ("login" in d_path.lower() or "auth" in d_path.lower() or "token" in d_path.lower()):
                    d_atk = "auth_bypass"
                elif (dr.get("query_params") or dr.get("body_params")) and any(
                    k in ("q", "id", "search", "query", "filter", "user", "username")
                    for k in list(dr.get("query_params") or ()) + list(dr.get("body_params") or ())
                ):
                    d_atk = "sqli"
                else:
                    d_atk = "unauth_access"
                if d_atk not in l1_plan.ATTACK_SPECS or d_atk in authz_queue.A_TIER_ATTACKS:
                    d_atk = "unauth_access"
                dedup_dk = (eff_meth, l1_plan._query_dedup_key(d_url, attack=d_atk), d_atk)
                if not is_non_destructive_boundary and dedup_dk in existing_atk_keys:
                    continue
                if is_non_destructive_boundary and (d_meth, l1_plan._query_dedup_key(d_url, attack=d_atk), d_atk) in existing_atk_keys:
                    continue
                base_tid = l1_plan._stable_id(d_meth, d_url, d_atk)
                piv_tid = f"{base_tid}-piv1"
                if piv_tid in existing or base_tid in existing:
                    continue
                rc_disc = contracts.build_request_contract({
                    "url": d_url,
                    "method": eff_meth,
                    "query_params": dr.get("query_params") or [],
                    "body_params": ([] if is_non_destructive_boundary else (dr.get("body_params") or [])),
                    "request_content_type": ("" if is_non_destructive_boundary else (dr.get("request_content_type") or "")),
                    "param_types": ({} if is_non_destructive_boundary else (dr.get("param_types") or {})),
                    "json_like": (False if is_non_destructive_boundary else ("json" in str(dr.get("request_content_type") or "").lower())),
                }, method=eff_meth)
                new_t = {
                    "task_id": piv_tid,
                    "root_task_id": base_tid,
                    "endpoint": d_url,
                    "method": eff_meth,
                    "attack": d_atk,
                    "primitive": l1_plan.ATTACK_SPECS[d_atk]["primitive"],
                    "priority": 1,
                    "reason": (
                        f"黑盒泄露产物/目录新发现隐藏同源路由（声明方法 {d_meth}）安全只读边界核验"
                        if is_non_destructive_boundary
                        else "黑盒泄露产物/目录新发现隐藏同源路由跟进核验"
                    ),
                    "source": "discovered_route",
                    "status": "pending",
                    "escalation_round": 1,
                    "request_contract": rc_disc,
                }
                if is_non_destructive_boundary:
                    new_t["discovered_method"] = d_meth
                    new_t["note"] = f"discovered_method={d_meth}; safe_methods=GET,OPTIONS"
                if rc_disc.get("query_params") or rc_disc.get("body_params"):
                    new_t["need_params"] = list(dict.fromkeys(
                        list(rc_disc.get("query_params") or ()) + list(rc_disc.get("body_params") or ())
                    ))[:6]
                new_tasks.append(new_t)
                existing.add(piv_tid)
                existing_atk_keys.add(
                    (d_meth, l1_plan._query_dedup_key(d_url, attack=d_atk), d_atk)
                    if is_non_destructive_boundary
                    else dedup_dk
                )
                existing_ep_methods.add((d_meth, d_path))
                disc_added += 1

    if new_tasks:
        tasks = tasks + new_tasks
        state.write(rundir, "l1", tasks)
        print("  + 生成了 %d 条升级/新发现路由任务（常规上限 %d + 发现路由上限 %d）" % (
            len(new_tasks), MAX_ESCALATIONS, disc_cap))
        for t in new_tasks:
            print("    ↻ %-18s %s" % (t["attack"], _format_endpoint_brief(str(t["endpoint"]))))

    state.write(rundir, "l25", decisions)
    return decisions


def _format_endpoint_brief(url: str, max_len: int = 76) -> str:
    """保留 URL 协议与源站前缀的简洁摘要格式化，避免截断成 'ttp://...'。"""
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
