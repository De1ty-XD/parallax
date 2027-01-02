#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pipeline/l0_recon.py —— L0 侦查层：只枚举，不判断，不测漏洞（复用 agent/checklist/contracts/state SSOT）。"""
from collections import deque
from contextlib import nullcontext
from html.parser import HTMLParser
import base64
import copy
import json
import os
import posixpath
import re
import sys
import time
import urllib.parse
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "mvp"), os.path.dirname(os.path.abspath(__file__))):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from http_common import header_value, is_attachment, is_attachment_disposition  # noqa: E402
import agent                     # noqa: E402
import auth                      # noqa: E402
import budget                    # noqa: E402
import checklist as _checklist   # noqa: E402
import contracts                 # noqa: E402
import parsers as _parsers       # noqa: E402
import pathscan                  # noqa: E402
import rate_breaker              # noqa: E402
import state                     # noqa: E402

try:
    import js_analysis as _vendor_jsa
except ImportError:
    _vendor_jsa = None

SYS_PROMPT = os.path.join(_ROOT, "mvp", "prompts", "system-l0.md")
L0_TOOL_ALLOWLIST = [
    "http_request", "run_pathscan", "run_js_scan", "run_katana", "run_jsluice",
    "run_dnsx", "run_httpx", "run_subfinder", "check_headers", "check_tls",
    "check_cors", "check_cookies", "check_clickjacking", "check_methods",
    "check_session_token", "check_error_handling", "compute",
]
DEFAULT_ROUNDS = int(os.environ.get("FX_L0_ROUNDS", "6"))
DEFAULT_GOAL = (
    "只枚举这个目标的攻击面：端点、参数、技术栈。不要测试任何漏洞，不要写发现。\n\n"
    "顺序要求：\n"
    "  1. 先对**根路径**做一次 run_pathscan（不要加 prefix，用默认预算 500）。\n"
    "     词表已经优先覆盖现代运维面（healthz/metrics/version/actuator/internal/"
    "swagger/.env 等），所以这一遍能捞出真正值钱的根级端点。\n"
    "  2. 再对第 1 步发现的目录做定向扫描（这时才用 prefix）。\n"
    "  3. 读 robots.txt / sitemap.xml / 前端 JS bundle / 目录列表，把里面提到的路径记下来。\n"
    "  4. 对发现的端点试一下常见参数名（用 http_request 直接带 ?a=1 / ?id=1 / ?q=test 观察差异），\n"
    "     把参数名记进端点清单 —— 下一层要靠它决定测什么。\n\n"
    "注意：如果 pathscan 的 noise_total 很大（接近 scanned），说明这个目标用\n"
    "SPA/错误页兜底，路径爆破基本无效，改用第 3 步那些手段。"
)
_DEFAULT_GOAL_POST_HARNESS = (
    "只枚举这个目标的攻击面：端点、参数、技术栈。不要测试任何漏洞，不要写发现。\n\n"
    "说明：根路径的基础 pathscan 与首页抓取已由确定性 harness 预扫完成，"
    "**不要**再对根路径重复调用无 prefix 的 run_pathscan。\n"
    "顺序要求：\n"
    "  1. 若已发现未下钻的子目录，仅针对该子目录做定向 run_pathscan（必须带 prefix）。\n"
    "  2. 读尚未检查的 robots.txt / sitemap.xml / 前端 JS bundle / 目录列表，记录隐藏路径与表单。\n"
    "  3. 对发现的端点试一下常见参数名（用 http_request 直接带 ?a=1 / ?id=1 / ?q=test 观察差异），\n"
    "     把参数名记进端点清单 —— 下一层要靠它决定测什么；无新增路径或参数时直接结束。"
)

HOT_WORDLIST = os.path.join(_ROOT, "knowledge", "wordlists", "hot-ops.txt")
SEED_DIRS = ("/internal/", "/api/internal/", "/api/", "/api/v1/", "/api/v2/", "/rest/", "/.well-known/")
DIR_PER_WORD = int(os.environ.get("FX_L0_DIR_WORDS", "200"))
PAGE_BUDGET, SCRIPT_BUDGET, JS_BUDGET = 30, 30, 20
MAX_APP_JS_BUDGET, MAX_VENDOR_JS_BUDGET, MAX_JS_BFS_DEPTH, MAX_SOURCEMAP_PROBES = 48, 10, 3, 24
AUTH_CRAWL_BUDGET = 80
AUTH_BUDGET_EXHAUSTED_NOTE = "预算耗尽未抓取"
SAFE_METHODS = {"GET", "VIEW", "HEAD", "OPTIONS"}
AUDIT_BODY_MAX_BYTES, AUDIT_BODY_DISK_DELTA_MAX_BYTES = 4096, 8192
_TOOLS_DEFAULT_UA = "PARALLAX/1.1 (+authorized-security-test)"

_AUTOINDEX_RE = re.compile(r"(?i)<title>\s*index of\s", re.I)
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)
_REQUIRED_PARAM_RES = (
    re.compile(r"missing\s+required\s+(?:query\s+)?parameter[:\s]+([A-Za-z_][A-Za-z0-9_]{0,40})", re.I),
    re.compile(r"usage[:\s]+[^\s?]*\?([A-Za-z_][A-Za-z0-9_]{0,40})=", re.I),
    re.compile(r"required\s+parameter\s+['\"]?([A-Za-z_][A-Za-z0-9_]{0,40})['\"]?\s+is\s+missing", re.I),
    re.compile(r"missing\s+(?:param|parameter|field)[:\s]+([A-Za-z_][A-Za-z0-9_]{0,40})", re.I),
)
_PARAM_DIFF_ERR_RE = re.compile(
    r"(?:sql\s*syntax|syntax\s*error|fatal\s*error|parse\s*error|database\s*error|"
    r"traceback\s*\(|exception|stack\s*trace|undefined\s+(?:index|variable|key)|"
    r"warning:|missing\s+(?:required\s+)?param|invalid\s+param|parameter\s+required)", re.I,
)
_OPENAPI_INLINE_RE = re.compile(r"__redoc_state\s*=|SwaggerUIBundle\s*\(|swaggerDoc\b|swaggerSpec\b")

def _normalize_origin(url_or_origin) -> str:
    return (contracts.url_origin(url_or_origin) or "") if isinstance(url_or_origin, str) and url_or_origin else ""

def _append_jsonl(rundir: str | None, path: str, rec: dict) -> tuple[str, int]:
    if os.path.isfile(path) and os.path.getsize(path) > 0:
        try:
            with open(path, "rb+") as fh:
                fh.seek(-1, os.SEEK_END)
                if fh.read(1) != b"\n":
                    fh.write(b"\n")
        except OSError:
            pass
    return state.append_jsonl_with_ref(rundir, path, rec, set_evidence_ref=False)

def _make_http_log_writer(log_path: str, *, rundir: str | None = None, on_write=None):
    def _writer(url, status, length, note, *, audit_body=None, audit_parent_list=None, **fields):
        if callable(on_write):
            on_write(url)
        head = {"status": status, "length": length}
        base_rec = {"event": "tool_call", "tool": "http_request", "method": "GET", "url": url,
                    "round": 0, "ok": True, "result_head": json.dumps(head, ensure_ascii=False), "note": note, **fields}
        rec = base_rec
        extra = {"body": audit_body} if (isinstance(audit_body, str) and audit_body) else (
            {"body_kind": "parent_list", "parent_list_complete": True, "parent_list_rows": audit_parent_list}
            if _valid_audit_parent_list(audit_parent_list) else None
        )
        if extra is not None:
            cand = dict(base_rec, result_head=json.dumps({**head, **extra}, ensure_ascii=False))
            if len(json.dumps(cand, ensure_ascii=False).encode("utf-8")) - len(json.dumps(base_rec, ensure_ascii=False).encode("utf-8")) <= AUDIT_BODY_DISK_DELTA_MAX_BYTES:
                rec = cand
        try:
            return _append_jsonl(rundir, log_path, rec)[0]
        except Exception:  # noqa: BLE001
            return ""
    return _writer

def _autoindex_links(body, base_url):
    if not isinstance(body, str) or not body or not _AUTOINDEX_RE.search(body):
        return []
    uniq, seen = [], set()
    for raw in _HREF_RE.findall(body):
        h = (raw or "").strip()
        if not h or h in ("../", "..", "./") or h.startswith(("http://", "https://", "mailto:", "javascript:", "#")):
            continue
        try:
            full = urllib.parse.urljoin(base_url, h)
        except Exception:  # noqa: BLE001
            continue
        if full and full != base_url and full not in seen:
            seen.add(full)
            uniq.append(full)
            if len(uniq) >= 60:
                break
    return uniq

def _params_from_error(body):
    if not isinstance(body, str) or not body:
        return []
    out = []
    for rx in _REQUIRED_PARAM_RES:
        for m in rx.finditer(body):
            if (name := m.group(1)) and len(name) <= 40 and name not in out:
                out.append(name)
    return out

def _parse_body_params(rec):
    names = set()
    args = _checklist._parse_args(rec.get("args"))
    data = args.get("data") if isinstance(args, dict) else None
    if isinstance(data, str) and (stripped := data.strip()):
        try:
            if stripped[:1] in "{[":
                if isinstance(obj := json.loads(stripped), dict):
                    names.update(str(k) for k in obj.keys())
            else:
                names.update(urllib.parse.parse_qs(stripped).keys())
        except Exception:  # noqa: BLE001
            pass
    return sorted(names)

def _parse_params(rec):
    names = set(_parse_body_params(rec))
    try:
        if q := urllib.parse.urlsplit(rec.get("url") or "").query:
            names.update(urllib.parse.parse_qs(q).keys())
    except Exception:  # noqa: BLE001
        pass
    return sorted(names)

def _extract_http_obs_sig(rec):
    if not isinstance(rec, dict):
        return {"status": None, "ctype": "", "location": "", "length": None, "body": ""}
    rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
    dec = _checklist._decode_result_head(rh) or _checklist._partial_head_fields(rh)
    dec = dec if isinstance(dec, dict) else {}
    raw_st, raw_len = dec.get("status"), dec.get("length")
    status = int(raw_st) if type(raw_st) is int else None
    ctype = str(dec.get("content_type") or rec.get("content_type") or "").split(";", 1)[0].strip().lower()
    loc = dec["location"].strip() if isinstance(dec.get("location"), str) and dec["location"].strip() else (
        str(header_value(rec["resp_headers"], "Location") or "").strip() if isinstance(rec.get("resp_headers"), dict) else (
            str(header_value(dec["headers"], "Location") or "").strip() if isinstance(dec.get("headers"), dict) else ""
        )
    )
    body = next((c for c in (rec.get("evidence_body"), dec.get("body"), dec.get("body_head")) if isinstance(c, str) and c), "")
    if isinstance(raw_len, (int, float)) and not isinstance(raw_len, bool):
        length = int(raw_len)
    elif isinstance(rec.get("evidence_body"), str) and rec["evidence_body"]:
        length = len(rec["evidence_body"].encode("utf-8"))
    elif isinstance(dec.get("body"), str) and dec["body"]:
        length = len(dec["body"].encode("utf-8"))
    elif isinstance(dec.get("body_head"), str) and dec["body_head"] and not dec.get("truncated"):
        length = len(dec["body_head"].encode("utf-8"))
    else:
        length = None
    return {"status": status, "ctype": ctype, "location": loc, "length": length, "body": body}

def _has_custom_req_headers(rec) -> bool:
    if not isinstance(rec, dict):
        return False
    raw_args = rec.get("args")
    parsed = raw_args if isinstance(raw_args, dict) else None
    if parsed is None and isinstance(raw_args, str) and raw_args.strip().startswith("{"):
        try:
            obj = json.loads(raw_args)
            parsed = obj if isinstance(obj, dict) else None
        except (ValueError, TypeError):
            parsed = None
    return isinstance(parsed, dict) and isinstance(parsed.get("headers"), dict) and bool(parsed["headers"])

def _pick_better_bare_sig(prev, sig):
    if prev is None:
        return sig
    prev_good = prev["length"] is not None and 200 <= prev["status"] < 400
    cur_good = sig["length"] is not None and 200 <= sig["status"] < 400
    return sig if ((not prev_good and cur_good) or (prev["length"] is None and sig["length"] is not None)) else prev

def _build_bare_baselines_and_r0_keys(line_records):
    bare_baselines, model_bares, r0_query_keys = {}, {}, {}
    for _ln, rec in line_records or ():
        if not isinstance(rec, dict) or rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        if not isinstance(url := rec.get("url"), str) or not url:
            continue
        try:
            parts = urllib.parse.urlsplit(url)
        except Exception:  # noqa: BLE001
            continue
        if parts.scheme.lower() in ("ws", "wss"):
            continue
        bp_key, rec_round = (str(rec.get("method") or "GET").upper(), parts.path or "/"), rec.get("round")
        if rec_round == 0:
            known = r0_query_keys.setdefault(bp_key, set())
            if parts.query:
                known.update(urllib.parse.parse_qs(parts.query).keys())
            for rk in ("query_params", "params"):
                if isinstance(vals := rec.get(rk), (list, tuple)):
                    known.update(str(x) for x in vals if isinstance(x, str) and x)
        if not parts.query and (sig := _extract_http_obs_sig(rec))["status"] is not None:
            bare_baselines[bp_key] = _pick_better_bare_sig(bare_baselines.get(bp_key), sig)
            if type(rec_round) is int and rec_round >= 1 and not _has_custom_req_headers(rec):
                model_bares[bp_key] = _pick_better_bare_sig(model_bares.get(bp_key), sig)
    for bp_key, mb_sig in model_bares.items():
        if bp_key in bare_baselines:
            bare_baselines[bp_key] = dict(bare_baselines[bp_key], _model_bare=mb_sig)
    return bare_baselines, r0_query_keys

def _is_noop_guessed_query(url, rec, bare_baseline, known_r0_keys=None):
    if not isinstance(bare_baseline, dict) or bare_baseline.get("status") is None:
        return False
    has_custom_hdrs = _has_custom_req_headers(rec)
    model_bare = bare_baseline.get("_model_bare") if not has_custom_hdrs else None
    eff_base = model_bare if (isinstance(model_bare, dict) and model_bare.get("length") is not None) else bare_baseline
    if eff_base.get("length") is None:
        return False
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
    except Exception:  # noqa: BLE001
        return False
    q_keys = [k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True) if k] if parts.query else []
    if not q_keys or (known_r0_keys and any(k in known_r0_keys for k in q_keys)):
        return False
    obs = _extract_http_obs_sig(rec)
    if (obs["status"] is None or obs["length"] is None or obs["status"] != eff_base["status"]
            or (obs["ctype"] and eff_base["ctype"] and obs["ctype"] != eff_base["ctype"])
            or obs["location"] != eff_base["location"]):
        return False
    if bool(obs["body"] and _PARAM_DIFF_ERR_RE.search(obs["body"])) and not bool(eff_base.get("body") and _PARAM_DIFF_ERR_RE.search(eff_base["body"])):
        return False
    delta = abs(obs["length"] - eff_base["length"])
    if delta <= 4:
        return True
    if eff_base is bare_baseline and model_bare is None and not has_custom_hdrs:
        r0_ua = str((getattr(pathscan, "_UA", None) or {}).get("User-Agent") or "")
        if r0_ua and _TOOLS_DEFAULT_UA in (obs["body"] or "") and abs((obs["length"] - eff_base["length"]) - (len(_TOOLS_DEFAULT_UA) - len(r0_ua))) <= 4:
            return True
    if obs["length"] > eff_base["length"]:
        raw_q, esc_q, unq_q = parts.query, parts.query.replace("&", "&amp;"), urllib.parse.unquote(parts.query)
        body_s = obs["body"] or ""
        if body_s and (raw_q in body_s or esc_q in body_s or unq_q in body_s):
            echo_lens = {len(raw_q), len(raw_q) + 1, len(esc_q), len(esc_q) + 1, len(unq_q), len(unq_q) + 1}
            if any(abs(delta - mult * el) <= 4 for mult in (1, 2) for el in echo_lens):
                return True
    return False

def _status_and_body(rec):
    rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
    dec = _checklist._decode_result_head(rh) or _checklist._partial_head_fields(rh)
    ctype, body = (dec.get("content_type") or rec.get("content_type") or ""), (dec.get("body_head") or "")
    json_like = bool(rec.get("json_like")) or ("json" in ctype.lower()) or (bool(body) and str(body).lstrip()[:1] in "{[")
    return dec.get("status"), ctype, body, json_like

def _norm_key(method, url):
    try:
        parts = urllib.parse.urlsplit(url)
        scheme = parts.scheme.lower()
        path = urllib.parse.urlunsplit((scheme, parts.netloc.lower(), parts.path or "/", parts.query, parts.fragment)) if scheme in ("ws", "wss") else urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, parts.fragment))
    except Exception:  # noqa: BLE001
        path = url
    return ((method or "GET").upper(), path)

_MERGE_DEDUP_LIST_FIELDS = ("path_params", "body_params", "query_params", "file_fields", "dynamic_sources", "l0_response_json_keys", "header_params")
_MERGE_FIRST_SET_FIELDS = ("declared_path", "from", "template", "source_group", "binding_basis")
_MERGE_FIRST_TRUTHY_FIELDS = ("request_content_type", "form_page", "binding_basis")
_FULL_URL_SCHEMES = ("http://", "https://", "ws://", "wss://")

def _merge(entries, key, **fields):
    """声明式归并端点观察字段至 entries[key]（保持完整 URL 升级、契约累积与 catchall_non2xx 2xx 清除）。"""
    e = entries.setdefault(key, {
        "url": key[1], "method": key[0], "status": None, "first_seen_round": None,
        "params": [], "from_log": None, "note": "", "content_type": "", "json_like": False,
    })
    if (v_url := fields.get("url")) and (not e["url"] or (not str(e["url"]).startswith(_FULL_URL_SCHEMES) and str(v_url).startswith(_FULL_URL_SCHEMES))):
        e["url"] = v_url
    if "params" in fields:
        e["params"] = sorted(set(e["params"]) | set(fields["params"] or []))
    for name in _MERGE_DEDUP_LIST_FIELDS:
        if name in fields and isinstance(fields[name], (list, tuple)):
            e[name] = list(dict.fromkeys(e.get(name, []) + list(fields[name])))
    if isinstance(fields.get("param_types"), dict) and fields["param_types"]:
        cur_pt = dict(e.get("param_types") or {})
        for pk, pv in contracts.sanitize_param_types(fields["param_types"]).items():
            if len(cur_pt) < 16:
                cur_pt.setdefault(pk, pv)
        if cur_pt:
            e["param_types"] = cur_pt
    raw_gops = ([fields["graphql_op"]] if isinstance(fields.get("graphql_op"), dict) else []) + [
        x for x in (fields.get("graphql_ops") if isinstance(fields.get("graphql_ops"), (list, tuple)) else ()) if isinstance(x, dict)
    ]
    if raw_gops:
        cur_gops = [x for x in (e.get("graphql_ops") or ()) if isinstance(x, dict)]
        seen_gk = {(str(x.get("kind") or "query").lower(), str(x.get("name") or "")) for x in cur_gops}
        for rg in raw_gops:
            if (cg := contracts.sanitize_graphql_op(rg)) is not None:
                if not e.get("graphql_op") or (cg.get("args") and not e["graphql_op"].get("args")):
                    e["graphql_op"] = cg
                gk = (str(cg.get("kind") or "query").lower(), str(cg.get("name") or ""))
                if gk not in seen_gk and len(cur_gops) < 12:
                    seen_gk.add(gk)
                    cur_gops.append(cg)
        if cur_gops:
            e["graphql_ops"] = cur_gops
    if isinstance(fields.get("body_skeleton"), (dict, list)) and not isinstance(e.get("body_skeleton"), (dict, list)):
        if isinstance(clean_sk := contracts.sanitize_body_skeleton(fields["body_skeleton"]), (dict, list)) and clean_sk:
            e["body_skeleton"], e["body_leaf_pointers"] = clean_sk, contracts.extract_leaf_pointers(clean_sk)
    if isinstance(fields.get("body_leaf_pointers"), (list, tuple)):
        cur_lp = list(dict.fromkeys([*(e.get("body_leaf_pointers") or ()), *(lp for lp in fields["body_leaf_pointers"] if isinstance(lp, str) and lp.startswith("/"))]))[:32]
        if cur_lp:
            e["body_leaf_pointers"] = cur_lp
    for name in _MERGE_FIRST_SET_FIELDS:
        if fields.get(name) is not None and name not in e:
            e[name] = fields[name]
    for name in _MERGE_FIRST_TRUTHY_FIELDS:
        if fields.get(name) not in (None, "") and not e.get(name):
            e[name] = fields[name]
    if fields.get("has_file_input"):
        e["has_file_input"] = True
    for flag in ("accepts_xml", "unverified_shell_probe"):
        if fields.get(flag) is True:
            e[flag] = True
    if "json_like" in fields:
        e["json_like"] = bool(e["json_like"] or fields["json_like"])
    if isinstance(fields.get("js_signals"), dict) and fields["js_signals"]:
        cur_js = dict(e.get("js_signals") or {})
        for jk, jv in fields["js_signals"].items():
            if isinstance(jv, list):
                cur_js[jk] = list(dict.fromkeys(list(cur_js.get(jk) or []) + jv))
            elif isinstance(jv, bool):
                cur_js[jk] = bool(cur_js.get(jk) or jv)
            elif jv not in (None, "", 0) and not cur_js.get(jk):
                cur_js[jk] = jv
        e["js_signals"] = cur_js
    if isinstance(fields.get("form_defaults"), dict) and fields["form_defaults"]:
        cur_fd = dict(e.get("form_defaults") or {})
        for fk, fv in fields["form_defaults"].items():
            if len(cur_fd) < 12 and isinstance(fk, str) and fk and fk not in cur_fd and isinstance(fv, str) and fv:
                cur_fd[fk] = fv
        if cur_fd:
            e["form_defaults"] = cur_fd
    if _PLACEHOLDER_RE.search(fields.get("declared_path") or "") and not _PLACEHOLDER_RE.search(e.get("declared_path") or ""):
        e["declared_path"], e["from"] = fields["declared_path"], fields.get("from")
        if fields.get("source_group"):
            e["source_group"] = fields["source_group"]
    if (r := fields.get("first_seen_round")) is not None and (e["first_seen_round"] is None or r < e["first_seen_round"]):
        e["first_seen_round"] = r
    if fields.get("prefer_audit_body"):
        for k in ("url", "status", "from_log", "observed_by", "note", "content_type"):
            e[k] = fields.get(k)
    else:
        for k in ("status", "from_log", "note", "content_type"):
            if fields.get(k) not in (None, "") and not e.get(k):
                e[k] = fields[k]
    if fields.get("template") and fields.get("status") is None:
        e["status"], e["note"] = None, (fields.get("note") or "模板尚未绑定真实标识符")
    elif fields.get("template") is False and fields.get("status") is not None and _PLACEHOLDER_RE.search(fields.get("declared_path") or ""):
        e["status"] = fields["status"]
    inc_st, cur_st = fields.get("status"), e.get("status")
    if (type(inc_st) is int and 200 <= inc_st < 400) or (type(cur_st) is int and 200 <= cur_st < 400) or fields.get("catchall_non2xx") is False:
        e["_saw_non_error_status"] = True
        e.pop("catchall_non2xx", None)
    elif fields.get("catchall_non2xx") is True and not e.get("_saw_non_error_status") and (cur_st is None or (type(cur_st) is int and cur_st >= 400)):
        e["catchall_non2xx"] = True
    return e

def _reject_constant(_value):
    raise ValueError("non-standard JSON constant")

def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result

def _is_bound_template_route(fields_list):
    return any(isinstance(f, dict) and (dp := str(f.get("declared_path") or "")) and _PLACEHOLDER_RE.search(dp) and f.get("template") is False for f in (fields_list or ()))

def _decode_clean_audit_rows(method, url, status, raw, *, content_disposition=""):
    if (is_attachment_disposition(content_disposition) or (method or "").upper() != "GET" or type(status) is not int or status != 200
            or not isinstance(raw, bytes) or not (1 <= len(raw) <= AUDIT_BODY_MAX_BYTES) or not isinstance(url, str)):
        return None, None
    try:
        text = raw.decode("utf-8", errors="strict")
        parsed = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_object)
        if not isinstance(parsed, list) or not all(isinstance(row, dict) for row in parsed):
            return None, None
        decoded = json.dumps(parsed, ensure_ascii=False, sort_keys=True)
        if auth.redact(parsed, preserve_identity=False) != parsed or auth.redact(text) != text or auth.redact(decoded) != decoded:
            return None, None
        return text, parsed
    except Exception:  # noqa: BLE001
        return None, None

def _eligible_audit_body(method, url, status, raw, *, content_disposition=""):
    text, parsed = _decode_clean_audit_rows(method, url, status, raw, content_disposition=content_disposition)
    if text is None or parsed is None:
        return None
    try:
        return text if any(k.strip() for k, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)) else None
    except Exception:  # noqa: BLE001
        return None

_DETAIL_PATH_RE = re.compile(
    r"^/api/([a-z0-9_-]+)/([A-Za-z]+-\d+|\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/?$"
)
_DETAIL_EXCLUDED_COLLECTIONS = frozenset({
    "file", "files", "attachment", "attachments", "document", "documents",
    "download", "downloads", "upload", "uploads", "blob", "blobs", "media", "asset", "assets",
})
_DETAIL_FORBIDDEN_KEYS = frozenset({
    "filename", "file_name", "original_filename", "original_name", "attachment_name",
    "mime_type", "content_disposition", "download_path", "download_url", "content_url",
})
_SAFE_ID_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SAFE_ROUTE_SEG_RE = re.compile(r"^[a-z0-9_-]+$")
_SAFE_DOWNLOAD_SUBRESOURCES = frozenset({"content", "download", "raw", "bytes", "stream"})
_PARENT_LIST_PATH_RE = re.compile(r"^/api/[a-z0-9_-]+/[A-Za-z0-9_-]+/(?:files|attachments|documents|downloads)/?$", re.I)
_PARENT_LIST_ID_KEYS = ("id", "file_id", "attachment_id", "record_id")
_PARENT_LIST_REF_KEYS = ("project", "project_id", "parent_id")
_PARENT_LIST_URL_KEYS = ("download_path", "download_url", "content_url")
_PARENT_LIST_KEEP_SET = frozenset(_PARENT_LIST_ID_KEYS + _PARENT_LIST_REF_KEYS + _PARENT_LIST_URL_KEYS)

def _valid_safe_scalar_id(value):
    return type(value) is int or (isinstance(value, str) and bool(value) and bool(_SAFE_ID_TOKEN_RE.fullmatch(value)))

def _valid_parent_list_download_ref(value, row_ids, parent_ids=()):
    if not isinstance(value, str) or not value or value != value.strip() or not row_ids:
        return False
    try:
        parts = urllib.parse.urlsplit(value)
        unquoted = urllib.parse.unquote(parts.path)
    except ValueError:
        return False
    if parts.query or parts.fragment or "." in parts.path or "." in unquoted:
        return False
    if (parts.scheme and (parts.scheme.lower() not in ("http", "https") or not parts.netloc)) or (not parts.scheme and (parts.netloc or not parts.path.startswith("/"))):
        return False
    segs = [s for s in unquoted.split("/") if s]
    if not segs or any(not _SAFE_ID_TOKEN_RE.fullmatch(s) for s in segs):
        return False
    row_id_set = {str(x) for x in row_ids if _valid_safe_scalar_id(x)}
    parent_id_set = {str(x) for x in parent_ids if _valid_safe_scalar_id(x)}
    id_indices = [i for i, seg in enumerate(segs) if seg in row_id_set]
    if not id_indices:
        return False
    prefix, suffix = segs[: id_indices[-1]], segs[id_indices[-1] + 1 :]
    if not prefix or len(prefix) > 4 or len(suffix) > 1 or any(seg not in parent_id_set and not _SAFE_ROUTE_SEG_RE.fullmatch(seg) for seg in prefix):
        return False
    return not suffix or suffix[0].lower() in _SAFE_DOWNLOAD_SUBRESOURCES

def _valid_audit_parent_list(rows):
    if not isinstance(rows, list) or not rows:
        return False
    for row in rows:
        if not isinstance(row, dict) or not set(row.keys()) <= _PARENT_LIST_KEEP_SET:
            return False
        row_ids = [row[k] for k in _PARENT_LIST_ID_KEYS if k in row]
        parent_ids = [row[k] for k in _PARENT_LIST_REF_KEYS if k in row]
        if not row_ids or not all(_valid_safe_scalar_id(v) for v in row_ids + parent_ids):
            return False
        if any(k in row and not _valid_parent_list_download_ref(row[k], row_ids, parent_ids) for k in _PARENT_LIST_URL_KEYS):
            return False
    return True

def _eligible_parent_list(method, url, status, raw, *, content_disposition=""):
    if not isinstance(url, str) or not _PARENT_LIST_PATH_RE.match(contracts.url_path(url)):
        return None
    _text, parsed = _decode_clean_audit_rows(method, url, status, raw, content_disposition=content_disposition)
    if not parsed:
        return None
    try:
        url_orig, projected = _normalize_origin(url), []
        for row in parsed:
            item = {}
            for k in _PARENT_LIST_ID_KEYS + _PARENT_LIST_REF_KEYS:
                if k in row and row[k] is not None:
                    if not _valid_safe_scalar_id(row[k]):
                        if k in _PARENT_LIST_ID_KEYS:
                            return None
                        continue
                    item[k] = row[k]
            row_ids = [item[k] for k in _PARENT_LIST_ID_KEYS if k in item]
            if not row_ids:
                return None
            parent_ids = [item[k] for k in _PARENT_LIST_REF_KEYS if k in item]
            for k in _PARENT_LIST_URL_KEYS:
                if _valid_parent_list_download_ref(val := row.get(k), row_ids, parent_ids):
                    if not (urllib.parse.urlsplit(val).scheme and _normalize_origin(val) != url_orig):
                        item[k] = val
            projected.append(item)
        if not _valid_audit_parent_list(projected):
            return None
        proj_json = json.dumps(projected, ensure_ascii=False, sort_keys=True)
        return projected if (auth.redact(projected, preserve_identity=False) == projected and auth.redact(proj_json) == proj_json) else None
    except Exception:  # noqa: BLE001
        return None

def _contains_forbidden_detail_key(obj):
    if isinstance(obj, dict):
        return any(str(k).strip().lower() in _DETAIL_FORBIDDEN_KEYS or _contains_forbidden_detail_key(v) for k, v in obj.items())
    return isinstance(obj, list) and any(_contains_forbidden_detail_key(item) for item in obj)

def _has_audit_body(rec):
    rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
    dec = _checklist._decode_result_head(rh)
    return (isinstance(dec, dict) and dec.get("status") == 200 and not dec.get("truncated") and not rec.get("response_truncated")
            and dec.get("body_kind") not in ("detail", "parent_list") and isinstance(dec.get("body"), str) and bool(dec["body"]))

def l0_param_diff_gate_enabled() -> bool:
    return os.environ.get("FX_L0_PARAM_DIFF_GATE", "1").strip() != "0"

_AUTOINDEX_SORT_QUERY_RE = re.compile(r"\A[Cc]=[NMSD][;&][Oo]=[AD]\Z")
_FORM_DEFAULT_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|csrf|xsrf|nonce|auth|jwt|session|cookie|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|sig(?:nature)?|hash|bearer)", re.I,
)
_FORM_DEFAULT_HIGH_ENTROPY_RE = re.compile(r"^(?:eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[0-9a-fA-F]{24,}|[A-Za-z0-9+/_=-]{32,})$")

def _check_scoped_http_url(candidate_url: str) -> str | None:
    import tools as _tools
    orig = _normalize_origin(candidate_url)
    if not orig or not auth._urllib3_origin_matches(candidate_url, orig):
        return None
    _tools.check_scope(candidate_url)
    return candidate_url

def _discovery_url(page_url, ref):
    try:
        ref_s = str(ref or "").strip()
        if not ref_s or ref_s.startswith("#") or "\\" in ref_s or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in ref_s):
            return None
        joined = urllib.parse.urljoin(page_url, ref_s)
        parts = urllib.parse.urlsplit(joined)
        if not _normalize_origin(joined) or parts.scheme.lower() not in ("http", "https"):
            return None
        return _check_scoped_http_url(urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, "")))
    except Exception:  # noqa: BLE001
        return None

def _form_action_url(page_url, action_ref, method="GET"):
    ref, m = str(action_ref or "").strip(), str(method or "GET").strip().upper()
    if not ref or ref.startswith("#"):
        try:
            base_s = str(page_url or "").strip()
            if not base_s or "\\" in base_s or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in base_s):
                return None
            parts = urllib.parse.urlsplit(base_s)
            if parts.scheme.lower() not in ("http", "https"):
                return None
            return _check_scoped_http_url(urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "" if m in SAFE_METHODS else parts.query, "")))
        except Exception:  # noqa: BLE001
            return None
    return _discovery_url(page_url, ref)

def _sanitize_form_defaults(raw_defaults):
    if not isinstance(raw_defaults, dict):
        return {}
    clean = {}
    for raw_k, raw_v in raw_defaults.items():
        if len(clean) >= 12:
            break
        names = contracts.sanitize_param_names([raw_k], max_items=1)
        if not names or _FORM_DEFAULT_SENSITIVE_KEY_RE.search(names[0]) or not isinstance(raw_v, str):
            continue
        val = raw_v.strip()
        if not val or len(val) > 64 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val) or _FORM_DEFAULT_HIGH_ENTROPY_RE.match(val):
            continue
        try:
            if auth.redact(val) == val:
                clean[names[0]] = val
        except Exception:  # noqa: BLE001
            continue
    return clean

def _pageish(url):
    path = contracts.url_path(url)
    return path.endswith("/") or os.path.splitext(path)[1].lower() in ("", ".html", ".htm", ".xhtml", ".php", ".asp", ".aspx", ".jsp", ".js", ".mjs")

def _fetch_discovery(url, write_rec, note, *, endpoint=None, session=None, headers=None,
                     retain_audit_body=False, verified_identity=False, expected_origin=None,
                     bound_route=False, max_bytes=3 * 1024 * 1024, breaker=None, raw_body=False):
    import tools as _tools
    status, length, content_type, content_disposition, json_like = None, 0, "", "", False
    empty_body = b"" if raw_body else ""
    audit_body = audit_parent_list = None
    method = ((endpoint or {}).get("method") or "GET").upper()
    if method not in SAFE_METHODS:
        write_rec(url, None, 0, "写方法待 L2 执行 " + url, **(endpoint or {}))
        return None, {}, empty_body
    breaker = breaker if breaker is not None else rate_breaker.current_breaker()
    surv_guard = rate_breaker.current_run_guard()
    lease = None
    try:
        _tools.check_scope(url)
        if breaker and (lease := breaker.acquire(url)) is None:
            note += " · 限流冷却，跳过"
            return None, {}, empty_body
        client = session or pathscan.requests
        request = client.get if method in ("GET", "VIEW") else (lambda u, **kw: client.request(method, u, **kw))
        req_kw = {"headers": {**pathscan._UA, **(headers or {})}, "timeout": 8, "verify": False, "allow_redirects": False, "stream": True}
        if act_px := _tools.get_active_proxy():
            req_kw["proxies"] = {"http": act_px, "https": act_px}
        with (surv_guard.acquire_slot(url) if surv_guard is not None else nullcontext()), request(url, **req_kw) as resp:
            status = resp.status_code
            content_type = header_value(resp.headers, "Content-Type")
            content_disposition = header_value(resp.headers, "Content-Disposition")
            attachment = is_attachment_disposition(content_disposition)
            response_headers = {"Content-Type": content_type.partition(";")[0].strip(), "Content-Disposition": "attachment"} if attachment else resp.headers
            if attachment:
                content_type = response_headers["Content-Type"]
            if breaker and rate_breaker.is_limit_response(status, resp.headers) and breaker.record_response(lease, status, resp.headers) == "rate_limited":
                if surv_guard is not None:
                    surv_guard.record_response(url, status, resp.headers, "")
                note += " · 服务端限流，结束本次读取"
                return status, response_headers, empty_body
            chunks = []
            for chunk in resp.iter_content(chunk_size=65536):
                length += len(chunk)
                if length > max_bytes:
                    note += f" · 响应超过 {max_bytes} 字节，跳过解析"
                    if breaker and not lease.settled:
                        breaker.record_response(lease, status, resp.headers)
                    if surv_guard is not None:
                        surv_guard.record_response(url, status, resp.headers, "")
                    return status, response_headers, empty_body
                chunks.append(chunk)
            raw = b"".join(chunks)
            if attachment or raw_body:
                body, json_like = (empty_body if attachment else raw), False
            else:
                body = raw.decode(resp.encoding or "utf-8", errors="replace")
                json_like = "json" in content_type.lower() or body.lstrip().startswith(("{", "["))
                if status is not None and 200 <= status < 300 and json_like and body:
                    try:
                        pj = json.loads(body)
                        jkeys = [str(k) for k in list(pj.keys())[:24]] if isinstance(pj, dict) else (
                            [str(k) for k in list(pj[0].keys())[:24]] if isinstance(pj, list) and pj and isinstance(pj[0], dict) else []
                        )
                        if jkeys:
                            endpoint = dict(endpoint or {}, l0_response_json_keys=jkeys)
                    except (ValueError, TypeError):
                        pass
        if breaker and not lease.settled:
            breaker.record_response(lease, status, response_headers)
        if surv_guard is not None:
            sg_sample = "" if (attachment or raw_body) else (body or "")[:8192]
            sg_act = surv_guard.record_response(url, status, response_headers, sg_sample)
            is_anon = not verified_identity and session is None and not raw_body and not any(
                str(hk).lower() in ("authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token") for hk in (headers or {})
            )
            if is_anon and status == 200 and sg_act is None and method == "GET" and not attachment:
                surv_guard.register_clean_baseline(url, status, response_headers, sg_sample)
        if status == 405 and (allow_raw := header_value(response_headers, "Allow")):
            for tok in re.split(r"[\s,]+", allow_raw.upper()):
                if tok in ("POST", "PUT", "PATCH", "DELETE"):
                    write_rec(url, None, 0, f"405 Allow 响应头声明允许 {tok} 方法", method=tok, declared_path=contracts.url_path(url))
        if retain_audit_body and not raw_body:
            audit_body = _eligible_audit_body(method, url, status, raw, content_disposition=content_disposition)
            if audit_body is None:
                audit_parent_list = _eligible_parent_list(method, url, status, raw, content_disposition=content_disposition)
        return status, response_headers, body
    except rate_breaker.RateLimitCircuitOpen:
        note += " · 限流护栏熔断，跳过"
        return None, {}, empty_body
    except Exception as e:  # noqa: BLE001
        if lease is not None:
            breaker.record_error(lease, e)
        if surv_guard is not None:
            surv_guard.record_error(url, e)
        note += f" · 抓取失败 {type(e).__name__}"
        return status, {}, empty_body
    finally:
        if lease is not None:
            breaker.release_if_unsettled(lease)
        meta = {k: v for k, v in (endpoint or {}).items() if k not in ("audit_body", "audit_parent_list")}
        if audit_body is not None:
            meta["audit_body"] = audit_body
        if audit_parent_list is not None:
            meta["audit_parent_list"] = audit_parent_list
        write_rec(url, status, length, note, content_type=content_type, json_like=json_like, **meta)

class _PageRefs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.forms, self.text, self.comments, self.inline_scripts = [], [], [], [], []
        self.form = self._cur_select = None
        self.in_script = False

    def handle_data(self, data):
        (self.inline_scripts if self.in_script else self.text).append(data)

    def handle_comment(self, data):
        if isinstance(data, str) and data.strip() and len(self.comments) < 80:
            self.comments.append(data.strip()[:2000])

    def handle_endtag(self, tag):
        if tag in ("select", "form"):
            self._cur_select = None
        if tag == "form":
            self.form = None
        elif tag == "script":
            self.in_script = False
        elif tag in ("p", "div", "li"):
            self.text.append("\n")

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            self.in_script = True
        elif tag == "br":
            self.text.append("\n")
        elif tag == "form":
            m = (attrs.get("method") or "GET").strip().upper()
            self.form = {
                "action": attrs.get("action") or "", "method": m if m in ("GET", "POST", "PUT", "PATCH", "DELETE") else "GET",
                "enctype": (attrs.get("enctype") or "").strip().lower(), "password": False,
                "username_key": "username", "password_key": "password", "fields": [], "hidden_fields": [],
                "file_fields": [], "has_file_input": False, "submit_targets": [], "defaults": {}, "accept_attrs": [],
            }
            self._cur_select = None
            self.forms.append(self.form)
        if self.form is not None:
            f = self.form
            if tag in ("input", "textarea", "select"):
                kind, name = (attrs.get("type") or "text").strip().lower(), (attrs.get("name") or "").strip()
                if name and name not in f["fields"] and len(f["fields"]) < 24:
                    f["fields"].append(name)
                if tag == "select":
                    self._cur_select = name or None
                elif tag == "input":
                    val = attrs.get("value")
                    if kind == "file":
                        f["has_file_input"] = True
                        if name and name not in f["file_fields"]:
                            f["file_fields"].append(name)
                        if (acc := str(attrs.get("accept") or "").strip()) and len(f["accept_attrs"]) < 8:
                            f["accept_attrs"].append(acc[:80])
                    elif kind == "hidden" and name and name not in f["hidden_fields"]:
                        f["hidden_fields"].append(name)
                    elif kind == "password":
                        f["password"], f["password_key"] = True, (name or "password")
                    elif name and (kind in ("text", "email") or attrs.get("autocomplete") == "username"):
                        f["username_key"] = name
                    if name and kind not in ("password", "file") and isinstance(val, str) and val.strip() and len(f["defaults"]) < 16:
                        if (kind in ("radio", "checkbox") and "checked" in attrs) or name not in f["defaults"]:
                            f["defaults"][name] = val.strip()[:64]
            elif tag == "option" and self._cur_select and isinstance(ov := attrs.get("value"), str) and ov.strip() and len(f["defaults"]) < 16:
                if "selected" in attrs or self._cur_select not in f["defaults"]:
                    f["defaults"][self._cur_select] = ov.strip()[:64]
            elif tag == "button" and (bname := (attrs.get("name") or "").strip()) and (attrs.get("type") or "submit").strip().lower() in ("", "submit"):
                if bname not in f["fields"] and len(f["fields"]) < 24:
                    f["fields"].append(bname)
                if isinstance(bv := attrs.get("value"), str) and bv.strip() and bname not in f["defaults"] and len(f["defaults"]) < 16:
                    f["defaults"][bname] = bv.strip()[:64]
            if tag in ("button", "input") and (fa := (attrs.get("formaction") or "").strip()):
                f["submit_targets"].append((fa, (attrs.get("formmethod") or f.get("method") or "POST").strip().upper()))
        tag_map = {"a": "href", "iframe": "src", "frame": "src", "script": "src", "form": "action"} if auth._ssr_html_verify_enabled() else {"a": "href", "script": "src", "form": "action"}
        if (attr := tag_map.get(tag)) and (attr in attrs or tag == "form"):
            ref_m = (attrs.get("method") or "GET").strip().upper()
            self.refs.append((tag, attrs.get(attr) or "", "GET" if (tag == "form" and ref_m not in ("GET", "POST", "PUT", "PATCH", "DELETE")) else ref_m))

_HTML_COMMENT_PATH_RE = re.compile(r"(?<![A-Za-z0-9_\-./:])(/[A-Za-z][A-Za-z0-9_\-./]{2,120}(?:\?[A-Za-z0-9_.\-=&%/]{1,120})?)")

def _html_comment_endpoints(comments, source):
    out, seen = [], set()
    for ctext in comments or ():
        for m in (_HTML_COMMENT_PATH_RE.finditer(ctext) if isinstance(ctext, str) else ()):
            p = m.group(1).rstrip(".,;:)")
            if not p.startswith("//") and not contracts.STATIC_EXT_RE.search(p.split("?", 1)[0]) and p not in seen:
                seen.add(p)
                out.append(_endpoint_fields(p, source, "GET"))
    return out

def _form_endpoint_extras(form, page_url):
    if not isinstance(form, dict):
        return {}
    method = str(form.get("method") or "GET").upper()
    fields = contracts.sanitize_param_names(form.get("fields") or (), max_items=16)
    enctype = str(form.get("enctype") or "").split(";")[0].strip().lower()
    file_fields = contracts.sanitize_param_names(form.get("file_fields") or (), max_items=8)
    has_file = bool(form.get("has_file_input")) or bool(file_fields)
    extras = {"form_page": page_url}
    if method in SAFE_METHODS:
        if fields:
            extras["query_params"] = fields
    else:
        if fields:
            extras["body_params"] = fields
        if has_file:
            extras.update(request_content_type="multipart/form-data", has_file_input=True)
            if file_fields:
                extras["file_fields"] = file_fields
        elif enctype in ("multipart/form-data", "application/x-www-form-urlencoded", "application/json", "text/plain"):
            extras["request_content_type"] = enctype
        elif fields:
            extras["request_content_type"] = "application/x-www-form-urlencoded"
    if clean_defaults := _sanitize_form_defaults(form.get("defaults")):
        extras["form_defaults"] = clean_defaults
    if any(isinstance(a, str) and "xml" in a.lower() for a in (form.get("accept_attrs") or ())):
        extras["accepts_xml"] = True
    return extras

def _merge_form_extras(target_dict, extra_fields):
    if not isinstance(extra_fields, dict):
        return target_dict
    for ek, ev in extra_fields.items():
        if ek in ("body_params", "query_params", "file_fields") and isinstance(ev, list):
            target_dict[ek] = list(dict.fromkeys(list(target_dict.get(ek) or []) + ev))
        elif ek == "form_defaults" and isinstance(ev, dict):
            cur_fd = dict(target_dict.get("form_defaults") or {})
            for dk, dv in ev.items():
                if len(cur_fd) < 12 and dk not in cur_fd:
                    cur_fd[dk] = dv
            if cur_fd:
                target_dict["form_defaults"] = cur_fd
        elif ek == "accepts_xml" and ev is True:
            target_dict["accepts_xml"] = True
        elif ev not in (None, "", [], {}):
            target_dict[ek] = ev
    return target_dict

def _extract_html_surface(body: str, page_url: str, *, filter_vendor_inline: bool = False) -> dict:
    parser = _PageRefs()
    parser.feed(body)
    inline_blocks, inline_for_eps = [], []
    if filter_vendor_inline:
        for block in parser.inline_scripts:
            if not isinstance(block, str) or not block.strip():
                continue
            has_oa = bool(_OPENAPI_INLINE_RE.search(block[:4096]))
            if _vendor_jsa is not None and _vendor_jsa.is_vendor_js_asset("", block[:2048]) and not has_oa:
                continue
            if not has_oa:
                inline_for_eps.append(block)
            if len(inline_blocks) < 20:
                inline_blocks.append(block[:2_097_152] if has_oa else block[:200_000])
    else:
        inline_for_eps = list(parser.inline_scripts)
    form_targets, parsed_forms = [], []
    for form in parser.forms:
        f_method = str(form.get("method") or "GET").upper()
        if action := _form_action_url(page_url, form.get("action") or "", f_method):
            parsed_forms.append(dict(form, url=action))
            ap = urllib.parse.urlsplit(action)
            form_targets.append((action, form.get("action") or "", urllib.parse.urlunsplit(("", "", ap.path or "/", ap.query, "")), f_method, _form_endpoint_extras(form, page_url)))
        for sub_act, sub_m in form.get("submit_targets") or ():
            if sub_url := _form_action_url(page_url, sub_act, sub_m):
                sp = urllib.parse.urlsplit(sub_url)
                form_targets.append((sub_url, sub_act, urllib.parse.urlunsplit(("", "", sp.path or "/", sp.query, "")), sub_m, _form_endpoint_extras(dict(form, method=sub_m), page_url)))
    return {
        "inline_blocks": inline_blocks, "comments": parser.comments,
        "source_text": "\n".join(inline_for_eps + parser.text + parser.comments),
        "forms": parsed_forms, "form_targets": form_targets,
        "refs": [("scripts" if tag == "script" else "pages", ref) for tag, ref, _ in parser.refs if tag != "form"],
        "comment_endpoints": _html_comment_endpoints(parser.comments, page_url),
    }

def _page_pass(base, scope, seed_pages, write_rec, budget, wildcard=False, scope_ports=None):
    import tools as _tools
    _tools.set_scope(scope, ports=scope_ports, wildcard=wildcard)
    result = {"pages": [], "scripts": [], "forms": [], "html_comments": [], "bodies": {}}
    seen = {kind: set() for kind in ("pages", "scripts", "forms")}
    declared, queue = [], deque()

    def add(ref, source, kind="pages", method=None, extra_fields=None):
        eff_method = (method or "GET").upper()
        if not (url := (_form_action_url(source, ref, eff_method) if kind == "forms" else _discovery_url(source, ref))):
            return
        if kind == "pages" and (up := urllib.parse.urlsplit(url)).query and _AUTOINDEX_SORT_QUERY_RE.fullmatch(up.query):
            url = urllib.parse.urlunsplit((up.scheme, up.netloc, up.path or "/", "", ""))
        ext = os.path.splitext(contracts.url_path(url))[1].lower()
        if kind == "pages" and ext in (".js", ".mjs"):
            kind = "scripts"
        ref_str = str(ref or "").strip()
        if kind == "forms" and (not ref_str or ref_str.startswith("#")):
            up = urllib.parse.urlsplit(url)
            eff_ref = urllib.parse.urlunsplit(("", "", up.path or "/", up.query, ""))
        else:
            eff_ref = ref
        key = (eff_method, url) if kind == "forms" else url
        if key in seen[kind]:
            if kind == "forms" and extra_fields:
                ef = _merge_form_extras(_endpoint_fields(eff_ref, source, eff_method), extra_fields)
                write_rec(url, None, 0, f"表单字段补充来自 {source}", **{k: v for k, v in ef.items() if k != "url"})
            return
        seen[kind].add(key)
        if kind == "scripts" and len(result[kind]) >= SCRIPT_BUDGET:
            write_rec(url, None, 0, f"页面引用来自 {source} · 脚本预算已满，跳过", **_endpoint_fields(eff_ref, source, eff_method))
            return
        entry = _merge_form_extras({"url": (url if kind == "forms" else _endpoint_url(source, eff_ref)) or url, **_endpoint_fields(eff_ref, source, eff_method)}, extra_fields)
        result[kind].append(entry)
        if ext in (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map"):
            entry["skipped"] = True
            write_rec(url, None, 0, f"页面引用来自 {source} · 静态资源，跳过", **{k: v for k, v in entry.items() if k not in ("url", "skipped")})
        elif kind == "pages":
            queue.append(entry)
        elif kind == "forms":
            note = (f"写方法待 L2 执行 {url} · 页面引用来自 {source}" if eff_method not in SAFE_METHODS else f"页面引用来自 {source} · form method={eff_method}")
            note += (" · multipart 文件上传表单" if entry.get("has_file_input") else "") + (" · 模板尚未绑定真实标识符" if entry["template"] else "")
            write_rec(url, None, 0, note, **{k: v for k, v in entry.items() if k != "url"})

    for seed in seed_pages:
        add(seed["url"], seed.get("from") or base) if isinstance(seed, dict) else add(seed, base)
    fetched = 0
    while queue and fetched < min(PAGE_BUDGET, max(0, budget)):
        entry = queue.popleft()
        url = entry["url"]
        if entry["template"]:
            declared.append(entry)
            continue
        fetched += 1
        status, headers, body = _fetch_discovery(url, write_rec, f"页面抓取，引用来自 {entry['from']}", endpoint={k: v for k, v in entry.items() if k != "url"})
        if status in (301, 302, 303, 307, 308) and headers.get("Location"):
            add(headers["Location"], url)
            continue
        if not status or not 200 <= status < 300:
            continue
        ct_base = headers.get("Content-Type", "").lower().split(";", 1)[0].strip()
        if not (("html" in ct_base) or (ct_base in ("", "application/xhtml+xml") and body.lstrip().startswith("<") and not body.lstrip().lower().startswith(("<?php", "<?xml")))):
            continue
        result["bodies"][url] = body
        surf = _extract_html_surface(body, url, filter_vendor_inline=True)
        if surf["inline_blocks"]:
            ib = result.setdefault("inline_scripts", [])
            ib.extend(surf["inline_blocks"][: max(0, 20 - len(ib))])
        for ctext in surf["comments"]:
            if len(result["html_comments"]) < 100:
                result["html_comments"].append({"url": url, "text": ctext})
        declared.extend(_source_endpoints(surf["source_text"], url))
        declared.extend(surf["comment_endpoints"])
        result["forms"].extend(surf["forms"])
        for _act_url, raw_ref, _rel, f_m, f_ext in surf["form_targets"]:
            add(raw_ref, url, "forms", f_m, extra_fields=f_ext)
        for kind, ref in surf["refs"]:
            add(ref, url, kind, None)
    _probe_endpoints(declared, write_rec)
    for entry in queue:
        entry["skipped"] = entry["budget_skipped"] = True
        write_rec(entry["url"], None, 0, f"页面引用来自 {entry['from']} · 页面预算已满，跳过", **{k: v for k, v in entry.items() if k not in ("url", "skipped", "budget_skipped")})
    return result

def _join(prefix, word):
    p, w = (prefix or "").strip("/"), (word or "").lstrip("/")
    return f"/{p}/{w}" if p else f"/{w}"

def _with_slash(path):
    seg = (path or "").rstrip("/").rsplit("/", 1)[-1]
    return (path + "/") if (seg and "." not in seg and not path.endswith("/")) else None

_JS_REF_RE = re.compile(r"""(?:src|href)\s*=\s*["']([^"']+\.m?js(?:\?[^"']*)?)["']""", re.I)
_PATH_IN_JS_RE = re.compile(r"""(?<![A-Za-z0-9_\-/])/(?:api|rest|internal)/[A-Za-z0-9_][A-Za-z0-9_/\-{}.<>:]{1,60}(?:\?[^"'`\s#]{1,160})?(?:\#[^"'`\s]{1,80})?""")
_ROUTE_IN_JS_RE = re.compile(r"""["'`](/[^"'`\s]{1,160})["'`]""")
_TPL_BASE_IN_JS_RE = re.compile(r"""`(\$\{[A-Za-z_$][A-Za-z0-9_$.]*\}/[^`\s"'\\]{1,180})`""")
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][\w-]*)\}|<([A-Za-z_][\w-]*)>|(?<=[/=:#]):([A-Za-z_][\w-]*)")
_METHOD_RE = re.compile(
    r"""["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)["']|\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)\b|"""
    r"""(?i:\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)["'])"""
)
_OPERATION_ROW_RE = re.compile(
    r"""\[\s*["'][^"'\n]*["']\s*,\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)["']\s*,\s*(["'])(/[^"'\n]+)\2((?:\s*,\s*["'][^"'\n]*["'])*)\s*\]""", re.I,
)
_JS_GROUP_HEAD_RE = re.compile(r"""(?:([A-Za-z_][\w-]*)|["']([A-Za-z_][\w-]*)["'])\s*:\s*\[""")

def _placeholder_names(text):
    return list(dict.fromkeys(next(g for g in m.groups() if g) for m in _PLACEHOLDER_RE.finditer(text)))

def _js_group_spans(src):
    spans, n = [], len(src)
    for m in _JS_GROUP_HEAD_RE.finditer(src):
        name, depth, quote = (m.group(1) or m.group(2)), 0, None
        for i in range(m.end() - 1, n):
            ch = src[i]
            if quote:
                if ch == quote and _unescaped_quote(src, i, m.end() - 1):
                    quote = None
            elif ch in ("'", '"', "`"):
                quote = ch
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    spans.append((m.end() - 1, i + 1, name))
                    break
    return spans

def _enclosing_js_group(pos, spans):
    hits = [(e - s, name) for s, e, name in spans if s <= pos < e]
    return min(hits, key=lambda x: x[0])[1] if hits else None

def _endpoint_fields(path, source, method="GET", body_params=(), *, source_group=None, group_order=None):
    parts = urllib.parse.urlsplit(path)
    out = {
        "method": (method or "GET").upper(), "declared_path": path,
        "path_params": _placeholder_names(parts.path + "#" + parts.fragment),
        "body_params": list(body_params),
        "query_params": list(dict.fromkeys(k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True))),
        "from": source, "template": bool(_PLACEHOLDER_RE.search(path)),
    }
    if isinstance(source_group, str) and source_group.strip():
        out["source_group"] = source_group.strip()
    if isinstance(group_order, int):
        out["group_order"] = group_order
    return out

def _endpoint_url(source, path):
    url, frag = _discovery_url(source, path), urllib.parse.urlsplit(path).fragment
    return f"{url}#{frag}" if (url and frag) else url

def _clean_js_candidate_path(raw_path, *, allow_full_url=False):
    return _vendor_jsa.clean_js_candidate_path(raw_path, allow_full_url=allow_full_url, keep_fragment=True) if (isinstance(raw_path, str) and _vendor_jsa is not None) else ""

def _same_js_call_context(between):
    if not isinstance(between, str):
        return False
    depths, quote, escaped, n = [0, 0, 0], None, False, len(between)
    open_map, close_map = {"{": 0, "(": 1, "[": 2}, {"}": 0, ")": 1, "]": 2}
    for idx, ch in enumerate(between):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch == ";" or (idx + 1 < n and between[idx : idx + 2] in ("/*", "//", "*/")):
            return False
        elif ch in open_map:
            depths[open_map[ch]] += 1
        elif ch in close_map:
            depths[close_map[ch]] -= 1
            if depths[close_map[ch]] < 0:
                return False
    return True

def _unescaped_quote(src: str, pos: int, floor: int) -> bool:
    bs, k = 0, pos - 1
    while k >= floor and src[k] == "\\":
        bs, k = bs + 1, k - 1
    return bs % 2 == 0

def _enclosing_quote_span(src, m_start, m_end, line_start, line_end):
    left_lim, right_lim = max(line_start, m_start - 160), min(line_end, m_end + 160)
    lq_idx, lq_ch = -1, None
    for i in range(m_start - 1, left_lim - 1, -1):
        if src[i] == ";" or (i + 1 <= m_start and src[i : i + 2] in ("/*", "*/", "//")):
            break
        if src[i] in ("'", '"', "`") and _unescaped_quote(src, i, left_lim):
            lq_idx, lq_ch = i, src[i]
            break
    if lq_ch is None:
        return m_start, m_end
    for j in range(m_end, right_lim):
        if j + 1 < right_lim and src[j : j + 2] in ("/*", "*/", "//"):
            break
        if src[j] == lq_ch and _unescaped_quote(src, j, m_end):
            return lq_idx, j + 1
    return m_start, m_end

def _source_endpoints(src, source):
    if not isinstance(src, str) or not src:
        return []
    out, covered, seen_structured = [], [], {}
    group_spans = _js_group_spans(src)
    for m in _OPERATION_ROW_RE.finditer(src):
        if (path := _clean_js_candidate_path(m.group(3))) and len(path) <= 160:
            rec = _endpoint_fields(path, source, m.group(1), re.findall(r"[\"']([^\"']+)[\"']", m.group(4)),
                                   source_group=_enclosing_js_group(m.start(), group_spans), group_order=m.start())
            out.append(rec)
            seen_structured[(rec["method"], path)] = rec
            covered.append(m.span())
    js_routes = []
    if _vendor_jsa is not None:
        try:
            js_routes = _vendor_jsa.extract_js_routes(src)
        except Exception:  # noqa: BLE001
            js_routes = []
    for rt in js_routes:
        if not isinstance(rt, dict) or not (rpath := _clean_js_candidate_path(rt.get("path"), allow_full_url=True)) or len(rpath) > 200:
            continue
        rmethod = str(rt.get("method") or "GET").upper()
        bparams = contracts.sanitize_param_names(rt.get("body_params") or (), max_items=16)
        ct = str(rt.get("content_type") or "").strip().lower()
        if (prev := seen_structured.get((rmethod, rpath))) is not None:
            if bparams:
                prev["body_params"] = list(dict.fromkeys(list(prev.get("body_params") or []) + bparams))
            if ct and not prev.get("request_content_type"):
                prev["request_content_type"] = ct
        else:
            rec = _endpoint_fields(rpath, source, rmethod, bparams)
            if ct:
                rec["request_content_type"] = ct
            out.append(rec)
            seen_structured[(rmethod, rpath)] = rec
    write_paths = {p for (m, p) in seen_structured if m in contracts.WRITE_METHODS}
    for rx in (_ROUTE_IN_JS_RE, _PATH_IN_JS_RE, _TPL_BASE_IN_JS_RE):
        for m in rx.finditer(src):
            if any(a <= m.start() < b for a, b in covered):
                continue
            raw_cand = m.group(1) if rx in (_ROUTE_IN_JS_RE, _TPL_BASE_IN_JS_RE) else m.group(0).rstrip(",;")
            if not (path := _clean_js_candidate_path(raw_cand)):
                continue
            line_start, raw_end = src.rfind("\n", 0, m.start()) + 1, src.find("\n", m.end())
            line_end = raw_end if raw_end != -1 else len(src)
            q_start, q_end = _enclosing_quote_span(src, m.start(), m.end(), line_start, line_end) if rx is _PATH_IN_JS_RE else (m.start(), m.end())
            valid_cands = []
            for t in _METHOD_RE.finditer(src, max(line_start, m.start() - 120), min(line_end, m.end() + 120)):
                if t.end() <= m.start():
                    between = src[t.end() : (q_start if t.end() <= q_start else m.start())]
                elif t.start() >= m.end():
                    between = src[(q_end if t.start() >= q_end else m.end()) : t.start()]
                else:
                    continue
                if _same_js_call_context(between):
                    valid_cands.append((len(between), abs(t.start() - m.start()), t))
            has_method_tok = bool(valid_cands)
            method = next(g for g in min(valid_cands, key=lambda it: (it[0], it[1]))[2].groups() if g) if valid_cands else "GET"
            if path.endswith("/") and rx is _ROUTE_IN_JS_RE and (mc := re.match(r"(?:\s*\+\s*|\s*\)?\s*\.\s*concat\s*\(\s*)([A-Za-z_$][\w$.]{0,40})", src[m.end() : min(line_end, m.end() + 64)])):
                concat_p = path + "{" + mc.group(1).rsplit(".", 1)[-1] + "}"
                if (method.upper(), concat_p) in seen_structured or (method.upper() == "GET" and concat_p in write_paths and not has_method_tok):
                    covered.append(m.span())
                    continue
            if (method.upper(), path) not in seen_structured and not (method.upper() == "GET" and path in write_paths and not has_method_tok):
                out.append(_endpoint_fields(path, source, method, source_group=_enclosing_js_group(m.start(), group_spans), group_order=m.start()))
            covered.append(m.span())
    return out

def _enumeration_pathscan(args):
    import tools as _tools
    return pathscan.run_pathscan({**args, "_scope_check": _tools.check_scope, "_skip_write_confirm": True, "_breaker": rate_breaker.current_breaker()})

def _probe_endpoints(endpoints, write_rec):
    found, seen, probed, get_groups = 0, set(), set(), {}
    for raw_fields in endpoints:
        fields = {k: v for k, v in raw_fields.items() if k != "url"}
        path, source = fields["declared_path"], fields["from"]
        if not (url := _endpoint_url(source, path)):
            continue
        if fields["method"] not in SAFE_METHODS:
            write_rec(url, None, 0, "写方法待 L2 执行 " + url, **fields)
            continue
        if (key := (fields["method"], url, path)) in seen:
            write_rec(url, None, 0, "源代码补充声明" + (" · 模板尚未绑定真实标识符" if fields["template"] else ""), **fields)
            continue
        seen.add(key)
        if fields["template"]:
            write_rec(url, None, 0, "源代码声明的模板尚未绑定真实标识符", **fields)
        for candidate in ([_PLACEHOLDER_RE.sub(v, path) for v in ("1", "2")] if fields["template"] else [path]):
            if not (bound := _endpoint_url(source, candidate)) or (probe_key := (fields["method"], bound)) in probed:
                continue
            if len(probed) >= 80:
                if not fields["template"]:
                    write_rec(url, None, 0, "源代码声明 · 路径探测预算已满", **fields)
                continue
            probed.add(probe_key)
            parts = urllib.parse.urlsplit(bound)
            if fields["method"] == "GET" and not parts.query and not parts.fragment:
                get_groups.setdefault(urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", "")), {})[parts.path] = dict(fields, template=False)
            elif (st := _fetch_discovery(bound, write_rec, f"源代码路径探测，引用来自 {source}", endpoint=dict(fields, template=False))[0]) is not None and st != 404:
                found += 1
    allow_405_probed = 0
    for origin, paths in get_groups.items():
        try:
            result = _enumeration_pathscan({"base_url": origin, "paths": list(paths), "no_trim": True})
        except Exception:  # noqa: BLE001
            continue
        for status, items in (result.get("hits") or {}).items():
            for path, length in items:
                if (fields := paths.get(path)) is None:
                    continue
                st = int(status) if str(status).isdigit() else 500
                if st == 405 and allow_405_probed < 12:
                    allow_405_probed += 1
                    _fetch_discovery(origin + path, write_rec, f"源代码路径 405 Allow 探测，引用来自 {fields['from']}", endpoint=dict(fields, template=False))
                else:
                    write_rec(origin + path, st, length, f"源代码路径探测，引用来自 {fields['from']}", **fields)
                found += 1
    return found

_VENDOR_JS_RE = _vendor_jsa.VENDOR_JS_ASSET_RE if _vendor_jsa is not None else re.compile(
    r"(?:^|/)(?:vendor|vendors|polyfill|polyfills|chunk-vendors|jquery|react(?:-dom)?|"
    r"vue(?:\.runtime)?|angular|lodash|bootstrap|swagger-ui(?:-bundle|-standalone-preset)?|redoc(?:\.standalone)?|graphiql)"
    r"(?:[-._][A-Za-z0-9_.-]*)?\.(?:m?js|js\.map|map)$", re.I,
)
_CHUNK_MAP_VAL_RE = re.compile(r"^[A-Za-z0-9_.\-/~]{1,120}$")
_FLAT_MAP_PAIR_RE = re.compile(r"""\s*(?:"([^"\\]*)"|'([^'\\]*)'|([A-Za-z0-9_$+\-.]+))\s*:\s*(?:"([^"\\]*)"|'([^'\\]*)')\s*(?:,|\Z)""")
_CHUNK_MAP_INDEX_RE = re.compile(r"\}\s*\[\s*([A-Za-z_$][\w$]*)\s*\]")
_CHUNK_SUFFIX_RE = re.compile(r"""^\s*(?:\|\|\s*(?:[A-Za-z_$][\w$]*|["'][A-Za-z0-9_.\-]*["'])\s*)?\)?\s*\+\s*(["'])(\.[A-Za-z0-9_.\-]*m?js(?:\?[A-Za-z0-9_.\-=&]*)?)\1""", re.I)
_WEBPACK_PUBLIC_PATH_RE = re.compile(r"""(?:\b__webpack_require__|[A-Za-z_$][\w$]*)\s*\.\s*p\s*=\s*(["'])([^"'`<>\s]{0,120})\1""")
_WEBPACK_TERNARY_CHUNK_RE = re.compile(r"""(["'])((?:/|(?:static|assets|js|chunks|dist|build)/)[A-Za-z0-9_.\-/]*)\1\s*\+\s*\(([^;{}]{3,600}?)\)\s*\+\s*(["'])(\.(?:chunk\.)?m?js)\4""", re.I)
_DYN_IMPORT_JS_RE = re.compile(r"""\bimport\s*\(\s*(?:/\*[\s\S]{0,160}?\*/\s*)?(["'])([^"'`<>\s]{1,200}?\.m?js(?:\?[A-Za-z0-9_.\-=&]*)?)\1\s*\)""", re.I)
_JS_ARRAY_LITERAL_RE = re.compile(r"\[([^\[\]]{3,32768})\]")
_QUOTED_JS_ASSET_RE = re.compile(r"""(["'])([^"'`<>\s]{1,200}?\.m?js(?:\?[A-Za-z0-9_.\-=&]*)?)\1""", re.I)
_NEXT_STATIC_BUILD_RE = re.compile(r"""((?:/[A-Za-z0-9_.\-]+)?/_next/static/([A-Za-z0-9_~.\-]{2,80})/)""")
_NEXT_RESERVED_STATIC_DIRS = frozenset({"chunks", "css", "media", "webpack", "images", "fonts"})
_NEXT_DATA_BUILD_ID_RE = re.compile(r"""["']buildId["']\s*:\s*["']([A-Za-z0-9_~.\-]{2,80})["']""")
_NEXT_MANIFEST_CHUNK_RE = re.compile(r"""(["'])((?:(?:/[A-Za-z0-9_.\-]+)?/_next/)?static/chunks/[A-Za-z0-9_.\-/%~]+\.m?js(?:\?[A-Za-z0-9_.\-=&]*)?)\1""", re.I)
_FORBIDDEN_CHUNK_PATH_CHARS = frozenset("{}<>\\$*\"'`;,() ")

def l0_chunk_harvest_enabled() -> bool:
    return os.environ.get("FX_L0_CHUNK_HARVEST", "1").strip() != "0"

def l0_multi_auth_browser_enabled() -> bool:
    return os.environ.get("FX_L0_MULTI_AUTH_BROWSER", "1").strip() != "0"

def l0_sourcemap_probe_limit() -> int:
    try:
        val = int(os.environ.get("FX_L0_SOURCEMAP_QUOTA", str(MAX_SOURCEMAP_PROBES)).strip())
    except ValueError:
        val = MAX_SOURCEMAP_PROBES
    return max(1, min(MAX_SOURCEMAP_PROBES, val))

def _is_html_soft_404_js(body: object) -> bool:
    return isinstance(body, str) and bool(body) and body.lstrip("\ufeff \t\r\n").startswith("<")

def _find_matching_open_brace(text: str, close_idx: int, max_back: int = 32768) -> int:
    limit, depth, i = max(0, close_idx - max_back), 0, close_idx
    while i >= limit:
        ch = text[i]
        if ch in ('"', "'", "`"):
            i -= 1
            while i >= limit and not (text[i] == ch and _unescaped_quote(text, i, limit)):
                i -= 1
        elif ch == "}":
            depth += 1
        elif ch == "{":
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return -1

def _parse_flat_str_map(inner: str) -> dict[str, str] | None:
    s = inner.strip()
    if not s:
        return {}
    out, pos, n = {}, 0, len(s)
    while pos < n:
        if not (m := _FLAT_MAP_PAIR_RE.match(s, pos)):
            return None
        q1, q2, raw_k, v1, v2 = m.groups()
        if raw_k is not None:
            if re.fullmatch(r"\d+[eE]\+?\d+", raw_k):
                try:
                    key = str(int(float(raw_k)))
                except (ValueError, OverflowError):
                    return None
            elif re.fullmatch(r"[A-Za-z0-9_$]+", raw_k):
                key = raw_k
            else:
                return None
        else:
            key = q1 if q1 is not None else q2
        val = v1 if v1 is not None else v2
        if not key or len(key) > 80 or any(c in _FORBIDDEN_CHUNK_PATH_CHARS for c in key) or not _CHUNK_MAP_VAL_RE.fullmatch(val):
            return None
        out[key] = val
        pos = m.end()
    return out

def _extract_left_concat_prefix(text: str, expr_start: int) -> str:
    w = text[max(0, expr_start - 160) : expr_start].rstrip()
    while w.endswith("("):
        w = w[:-1].rstrip()
    if not w.endswith("+"):
        return ""
    w, lits = w[:-1].rstrip(), []
    while w and (m := re.search(r"""(["'])([^"'`<>\r\n]{0,120})\1\s*$""", w)):
        lits.append(m.group(2))
        w = w[: m.start()].rstrip()
        if not w.endswith("+"):
            break
        w = w[:-1].rstrip()
    joined = "".join(reversed(lits))
    return "" if (not lits or any(c in _FORBIDDEN_CHUNK_PATH_CHARS for c in joined)) else joined

def _normalize_chunk_url(cand_url: str, base_origin: str, self_norm_url: str = "") -> str:
    if not isinstance(cand_url, str) or not (s := cand_url.strip()) or not base_origin or "\\" in s or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in s):
        return ""
    try:
        parts = urllib.parse.urlsplit(s)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc or _normalize_origin(s) != base_origin or not auth._urllib3_origin_matches(s, base_origin):
        return ""
    raw_path = parts.path or "/"
    if any(ch in _FORBIDDEN_CHUNK_PATH_CHARS for ch in raw_path) or "node_modules/" in raw_path or "webpack:" in raw_path.lower():
        return ""
    norm_path = posixpath.normpath(raw_path)
    norm_path = norm_path if norm_path.startswith("/") else ("/" + norm_path)
    low_np = norm_path.lower()
    b_stem = posixpath.basename(norm_path)[:-4] if low_np.endswith(".mjs") else (posixpath.basename(norm_path)[:-3] if low_np.endswith(".js") else "")
    if not b_stem or not any(ch.isalnum() for ch in b_stem):
        return ""
    norm_full = base_origin + norm_path + (f"?{parts.query}" if parts.query else "")
    return "" if (self_norm_url and norm_full == self_norm_url) else norm_full

def _resolve_bundler_asset_url(rel_or_url: str, *, script_url: str, base_origin: str, script_dir: str, public_path: str = "", force_next_root: str = "") -> str:
    if not (ref := str(rel_or_url or "").strip()):
        return ""
    if ref.startswith(("http://", "https://", "//", "./", "../")):
        return urllib.parse.urljoin(script_url, ref)
    if ref.startswith("/"):
        return base_origin + ref
    if force_next_root and ref.startswith("static/"):
        return base_origin + force_next_root.rstrip("/") + "/" + ref
    if public_path:
        base_pp = public_path.rstrip("/") + "/" if public_path.startswith(("http://", "https://")) else (base_origin + (public_path if public_path.startswith("/") else "/" + public_path).rstrip("/") + "/")
        return urllib.parse.urljoin(base_pp, ref)
    ref_parts = [p for p in ref.split("/") if p]
    for k in range(len(ref_parts) - 1, 0, -1):
        sub_dir = "/" + "/".join(ref_parts[:k]) + "/"
        if script_dir.endswith(sub_dir):
            return urllib.parse.urljoin(base_origin + script_dir[: len(script_dir) - len(sub_dir) + 1], ref)
    if "/_next/" in script_dir and ref.startswith("static/"):
        return urllib.parse.urljoin(base_origin + script_dir.split("/_next/", 1)[0] + "/_next/", ref)
    return urllib.parse.urljoin(base_origin + "/", ref) if ref.startswith(("static/", "assets/", "_next/")) else urllib.parse.urljoin(script_url, ref)

def discover_lazy_chunk_urls(js_text: str, script_url: str, html_bodies: list[str] | tuple[str, ...] = ()) -> list[str]:
    if not l0_chunk_harvest_enabled() or not isinstance(script_url, str) or not (base_origin := _normalize_origin(script_url.strip())):
        return []
    src = js_text if isinstance(js_text, str) else ""
    html_seq = [h for h in html_bodies if isinstance(h, str) and h] if isinstance(html_bodies, (list, tuple, set)) else []
    self_norm, s_path = _normalize_chunk_url(script_url, base_origin, ""), contracts.url_path(script_url)
    script_dir = s_path.rsplit("/", 1)[0] + "/" if "/" in s_path else "/"
    out, seen = [], set()

    def _emit(raw_cand: str) -> None:
        if len(out) < 128 and (nu := _normalize_chunk_url(raw_cand, base_origin, self_norm)) and nu not in seen:
            seen.add(nu)
            out.append(nu)

    public_path = next((
        pp for pm in (_WEBPACK_PUBLIC_PATH_RE.finditer(src) if src else ())
        if ((pp := pm.group(2).strip()).startswith(("http://", "https://")) and _normalize_origin(pp) == base_origin) or pp.startswith("/")
    ), "")
    res_kw = {"script_url": script_url, "base_origin": base_origin, "script_dir": script_dir, "public_path": public_path}
    if src:
        parsed_maps = [
            (open_b, mm.end(), mm.group(1), mp)
            for mm in _CHUNK_MAP_INDEX_RE.finditer(src)
            if (open_b := _find_matching_open_brace(src, mm.start())) >= 0 and (mp := _parse_flat_str_map(src[open_b + 1 : mm.start()])) is not None
        ]
        for idx_m, (open_b, end_idx, var_name, cur_map) in enumerate(parsed_maps):
            if not cur_map or not (sm := _CHUNK_SUFFIX_RE.match(src[end_idx : end_idx + 96])):
                continue
            suffix = sm.group(2)
            if idx_m > 0:
                p_open, p_end, p_var, prev_map = parsed_maps[idx_m - 1]
                if p_var == var_name and 0 <= (open_b - p_end) <= 64 and (bm := re.fullmatch(
                    rf"\s*(?:\|\|\s*{re.escape(var_name)}\s*)?\)\s*\+\s*([\"'])([A-Za-z0-9_.\-~]{{1,12}})\1\s*\+\s*\(?|\s*\+\s*([\"'])([A-Za-z0-9_.\-~]{{1,12}})\3\s*\+\s*\(?",
                    src[p_end:open_b],
                )):
                    sep, prefix = (bm.group(2) or bm.group(4) or "."), _extract_left_concat_prefix(src, p_open)
                    for cid, chash in cur_map.items():
                        _emit(_resolve_bundler_asset_url(f"{prefix}{prev_map.get(cid, cid)}{sep}{chash}{suffix}", **res_kw))
                    continue
            if vm := re.search(
                rf"(?<![A-Za-z0-9_$.])\(\s*{re.escape(var_name)}\s*\)\s*\+\s*([\"'])([A-Za-z0-9_.\-~]{{1,12}})\1\s*\+\s*\(?$|(?<![A-Za-z0-9_$.]){re.escape(var_name)}\s*\+\s*([\"'])([A-Za-z0-9_.\-~]{{1,12}})\3\s*\+\s*\(?$",
                src[max(0, open_b - 96) : open_b],
            ):
                sep, prefix = (vm.group(2) or vm.group(4) or "."), _extract_left_concat_prefix(src, max(0, open_b - 96) + vm.start())
                for cid, chash in cur_map.items():
                    _emit(_resolve_bundler_asset_url(f"{prefix}{cid}{sep}{chash}{suffix}", **res_kw))
                continue
            prefix = _extract_left_concat_prefix(src, open_b)
            for cval in cur_map.values():
                _emit(_resolve_bundler_asset_url(f"{prefix}{cval}{suffix}", **res_kw))
        for tm in _WEBPACK_TERNARY_CHUNK_RE.finditer(src):
            for bm in re.finditer(r"""[?:]\s*(["'])([A-Za-z0-9_.\-/]{1,120})\1""", tm.group(3)):
                _emit(_resolve_bundler_asset_url(f"{tm.group(2)}{bm.group(2)}{tm.group(5)}", **res_kw))
        for im in _DYN_IMPORT_JS_RE.finditer(src):
            spec = im.group(2).strip()
            _emit(urllib.parse.urljoin(script_url, spec) if spec.startswith(("./", "../", "/", "http://", "https://")) else _resolve_bundler_asset_url(spec, **res_kw))
        for am in _JS_ARRAY_LITERAL_RE.finditer(src):
            arr_body = am.group(1)
            if ".js" not in arr_body.lower() and ".mjs" not in arr_body.lower():
                continue
            left_ctx = src[max(0, am.start() - 120) : am.start()]
            is_vite = "mapDeps" in left_ctx or "__vite__" in left_ctx
            for qm in _QUOTED_JS_ASSET_RE.finditer(arr_body):
                dep_ref = qm.group(2).strip()
                if not dep_ref.startswith(("webpack:", "node:")) and (is_vite or "/" in dep_ref or re.search(r"(?:\.chunk\.m?js$|[.-][0-9a-fA-F]{6,}\.m?js$|-[A-Za-z0-9_]{6,}\.m?js$)", dep_ref, re.I)):
                    _emit(_resolve_bundler_asset_url(dep_ref, **res_kw))
    next_root = s_path.split("/_next/", 1)[0] + "/_next/" if "/_next/" in s_path else ""
    for text_blob in (script_url, src, *html_seq):
        if not text_blob:
            continue
        for nm in _NEXT_STATIC_BUILD_RE.finditer(text_blob):
            if nm.group(2).lower() not in _NEXT_RESERVED_STATIC_DIRS:
                next_root = next_root or (nm.group(1).split("/_next/", 1)[0] + "/_next/")
                _emit(base_origin + nm.group(1) + "_buildManifest.js")
        if "__NEXT_DATA__" in text_blob or "/_next/" in text_blob or next_root:
            for bm in _NEXT_DATA_BUILD_ID_RE.finditer(text_blob):
                if (bid := bm.group(1)).lower() not in _NEXT_RESERVED_STATIC_DIRS:
                    _emit(base_origin + (next_root or "/_next/").rstrip("/") + f"/static/{bid}/_buildManifest.js")
    if src and ("__BUILD_MANIFEST" in src or "_buildManifest" in s_path or next_root):
        for cm in _NEXT_MANIFEST_CHUNK_RE.finditer(src):
            _emit(_resolve_bundler_asset_url(cm.group(2).strip(), script_url=script_url, base_origin=base_origin, script_dir=script_dir, force_next_root=(next_root or "/_next/")))
    return out

def _compact_script_body(src: str) -> str:
    return "" if not isinstance(src, str) else (src if len(src) <= 500_000 else (src[:200_000] + "\n/*__PARALLAX_SPLIT__*/\n" + src[-300_000:]))

def _record_script_body_and_intel(script_bodies, full_js_analysis, ju, src, *, max_entries, jsa_mod):
    if isinstance(script_bodies, dict) and ju not in script_bodies and len(script_bodies) < max_entries:
        script_bodies[ju] = _compact_script_body(src)
    if isinstance(full_js_analysis, dict) and ju not in full_js_analysis and len(full_js_analysis) < max_entries and len(src) > 400_000 and jsa_mod is not None:
        try:
            if isinstance(full_res := jsa_mod._analyze_js(src, file_hint=ju), dict):
                full_js_analysis[ju] = full_res
        except Exception:  # noqa: BLE001
            pass

_ROUTE_DISPATCH_QUERY_KEYS = frozenset({
    "action", "act", "do", "op", "dopost", "c", "a", "m", "r", "s", "cmd", "func", "step", "mode", "module",
    "controller", "route", "view", "tab", "task", "opt", "method", "event", "handler", "mod", "option", "plugin", "p", "sub", "component",
})
_ENUM_FOLD_PRESERVE_QUERY_KEYS = frozenset({
    "id", "uid", "user_id", "userid", "account_id", "doc_id", "file_id", "order_id", "item_id", "record_id",
    "project_id", "org_id", "team_id", "tenant_id", "team", "tenant", "org", "organization", "workspace",
    "owner", "user", "username", "account", "role", "token", "code", "state",
})
_CATCHALL_NON2XX_ALLOWED_STATUSES = frozenset({400, 401, 403, 405, 406})

def is_route_dispatch_query_pair(qk: str, qv: str) -> bool:
    kl = str(qk or "").strip().lower()
    return True if kl in _ROUTE_DISPATCH_QUERY_KEYS else (kl == "page" and bool(vs := str(qv or "").strip()) and not vs.lstrip("-").isdigit())

def l0_auth_crawl_fairness_enabled() -> bool:
    return os.environ.get("FX_L0_AUTH_CRAWL_FAIRNESS", "1").strip() != "0"

def l0_filter_catchall_guesses_enabled() -> bool:
    return os.environ.get("FX_L0_FILTER_CATCHALL_GUESSES", "1").strip() != "0"

def _normalize_catchall_non2xx_baseline(raw_bl) -> list[tuple[int, int]]:
    if not l0_filter_catchall_guesses_enabled() or not isinstance(raw_bl, (list, tuple)) or not raw_bl:
        return []
    out = []
    for item in raw_bl:
        if not isinstance(item, (list, tuple)) or len(item) != 2 or type(item[0]) is not int or type(item[1]) is not int or item[0] not in _CATCHALL_NON2XX_ALLOWED_STATUSES:
            return []
        out.append((item[0], item[1]))
    return out

def _matches_catchall_non2xx_baseline(status, length, catchall_baseline) -> bool:
    if not l0_filter_catchall_guesses_enabled() or type(status) is not int or type(length) is not int or status not in _CATCHALL_NON2XX_ALLOWED_STATUSES:
        return False
    norm_bl = _normalize_catchall_non2xx_baseline(catchall_baseline)
    return bool(norm_bl and pathscan._matches_baseline(status, length, norm_bl))

def _js_pass(base, known_paths, write_rec, extra_scripts=None, script_bodies=None,
             not_found_get_paths=None, html_bodies=None, full_js_analysis=None, catchall_baseline=None):
    harvest_on, norm_catchall_bl, base_origin = l0_chunk_harvest_enabled(), _normalize_catchall_non2xx_baseline(catchall_baseline), _normalize_origin(base)
    js_urls, js_seen, map_cands, map_seen = [], set(), [], set()
    eff_html_bodies = tuple(h for h in html_bodies if isinstance(h, str) and h) if isinstance(html_bodies, (list, tuple, set)) else ()

    def _script_writer(is_guess: bool):
        def _w(u, st, ln, nt, **kw):
            if _matches_catchall_non2xx_baseline(st, ln, norm_catchall_bl):
                return None if is_guess else write_rec(u, st, ln, nt, **dict(kw, catchall_non2xx=True))
            return write_rec(u, st, ln, nt, **kw)
        return _w

    def add_script(ref, source, *, depth=0, is_guess=False):
        if (not harvest_on or depth <= MAX_JS_BFS_DEPTH) and (url := _discovery_url(source, ref)) and (not base_origin or _normalize_origin(url) == base_origin) and url not in js_seen:
            js_seen.add(url)
            js_urls.append({"url": url, "from": source, "declared_path": ref, "depth": int(depth),
                            "is_vendor": bool(_VENDOR_JS_RE.search(contracts.url_path(url))), "is_guess": bool(is_guess)})

    def add_map(ref, source, *, is_guess=False):
        if (url := _discovery_url(source, ref)) and url not in map_seen and _normalize_origin(url) == base_origin:
            map_seen.add(url)
            map_cands.append({"url": url, "from": source, "declared_path": ref,
                              "is_vendor": bool(_VENDOR_JS_RE.search(contracts.url_path(str(source or "")))), "is_guess": bool(is_guess)})

    for script in extra_scripts or ():
        if isinstance(script, dict):
            if not script.get("skipped"):
                add_script(script.get("declared_path") or script["url"], script.get("from") or base, depth=0)
        else:
            add_script(script, base, depth=0)
    for p in known_paths:
        if contracts.url_path(p).lower().endswith((".js", ".mjs")):
            add_script(p, base, depth=0)
    if harvest_on and eff_html_bodies:
        for pre_chunk in discover_lazy_chunk_urls("", base.rstrip("/") + "/", html_bodies=eff_html_bodies):
            add_script(pre_chunk, base, depth=0)
    for guess in ("/static/js/main.js", "/main.js", "/app.js", "/bundle.js", "/static/js/app.js", "/js/app.js", "/assets/index.js"):
        if guess not in known_paths:
            add_script(guess, base, depth=0, is_guess=True)

    endpoints, processed, app_fetched, vendor_fetched, html_checked_once = [], set(), 0, 0, False
    max_js_bytes = _vendor_jsa.get_max_js_bytes() if (_vendor_jsa is not None and hasattr(_vendor_jsa, "get_max_js_bytes")) else 3 * 1024 * 1024
    while True:
        if not harvest_on:
            pick_idx = len(processed) if len(processed) < min(JS_BUDGET, len(js_urls)) else None
        else:
            cands = [
                (((2 if it["is_vendor"] else (1 if it["is_guess"] else 0)), it["depth"], idx_s), idx_s)
                for idx_s, it in enumerate(js_urls) if idx_s not in processed
                and ((it["is_vendor"] and vendor_fetched < MAX_VENDOR_JS_BUDGET) or (not it["is_vendor"] and app_fetched < MAX_APP_JS_BUDGET))
            ]
            pick_idx = min(cands, key=lambda x: x[0])[1] if cands else None
        if pick_idx is None:
            break
        processed.add(pick_idx)
        script = js_urls[pick_idx]
        if script["is_vendor"]:
            vendor_fetched += 1
        else:
            app_fetched += 1
        ju, cur_depth = script["url"], script["depth"]
        status, headers, src = _fetch_discovery(ju, _script_writer(bool(script.get("is_guess"))), f"JS 抓取，引用来自 {script['from']}",
                                                endpoint=_endpoint_fields(script["declared_path"], script["from"]), max_bytes=max_js_bytes)
        if status in (301, 302, 303, 307, 308) and headers.get("Location"):
            add_script(headers["Location"], ju, depth=cur_depth if harvest_on else 0)
            continue
        if status != 200 or not src or (harvest_on and _is_html_soft_404_js(src)):
            continue
        _record_script_body_and_intel(script_bodies, full_js_analysis, ju, src, max_entries=(64 if harvest_on else 40), jsa_mod=_vendor_jsa)
        endpoints.extend(_source_endpoints(src, ju))
        if not harvest_on or cur_depth < MAX_JS_BFS_DEPTH:
            next_d = (cur_depth + 1) if harvest_on else 0
            for m in _JS_REF_RE.finditer(src):
                add_script(m.group(1), ju, depth=next_d)
            if harvest_on:
                for lurl in discover_lazy_chunk_urls(src, ju, html_bodies=() if html_checked_once else eff_html_bodies):
                    add_script(lurl, ju, depth=next_d)
                html_checked_once = True
        for hname in ("SourceMap", "X-SourceMap") if headers else ():
            if isinstance(hval := header_value(headers, hname), str) and hval.strip():
                for raw_ref in hval.split(","):
                    if (ref := raw_ref.strip().strip("\"'")) and not ref.lower().startswith("data:"):
                        add_map(ref, ju)
        if _vendor_jsa is not None:
            for sm in _vendor_jsa.extract_source_maps(src):
                add_map(sm, ju)
        jpath = contracts.url_path(ju)
        if jpath.lower().endswith((".js", ".mjs")) and not _VENDOR_JS_RE.search(jpath):
            add_map(jpath + ".map", ju, is_guess=True)

    for _idx, mc in sorted(enumerate(map_cands), key=lambda pair: (1 if pair[1].get("is_vendor") else 0, pair[0]))[: l0_sourcemap_probe_limit()]:
        mu = mc["url"]
        st, _, mbody = _fetch_discovery(mu, _script_writer(bool(mc.get("is_guess"))), f"SourceMap 探测，引用来自 {mc['from']}",
                                        endpoint=_endpoint_fields(mc["declared_path"], mc["from"]), max_bytes=2_000_000)
        if st == 200 and mbody and mbody.lstrip().startswith("{"):
            try:
                import artifact_ingest as _aing
                sm_info = _aing.extract_sourcemap_app_sources(mbody)
            except Exception:  # noqa: BLE001
                sm_info = {"app_source_paths": [], "joined_app_content": ""}
            joined = sm_info.get("joined_app_content") or ""
            if not joined:
                try:
                    mobj = json.loads(mbody)
                except (ValueError, TypeError):
                    mobj = None
                if isinstance(mobj, dict) and ("sources" in mobj or "sourcesContent" in mobj):
                    sc_list = mobj.get("sourcesContent")
                    joined = "\n".join(s for s in sc_list if isinstance(s, str))[:200_000] if isinstance(sc_list, list) else mbody[:200_000]
            if joined:
                if isinstance(script_bodies, dict) and mu not in script_bodies and len(script_bodies) < 64:
                    script_bodies[mu] = joined
                endpoints.extend(_source_endpoints(joined, mu))
            for spath in sm_info.get("app_source_paths") or ():
                if isinstance(spath, str) and re.search(r"(?:^|/)(?:api|routes?|controllers?|admin|internal|graphql)/[A-Za-z0-9_/-]+", spath, re.I):
                    if (m_sp := re.search(r"(/(?:api|admin|internal|graphql)/[A-Za-z0-9_/-]+)", "/" + spath.lstrip("/"), re.I)) and (clean_route := re.sub(r"\.(?:ts|tsx|js|jsx|vue|svelte)\Z", "", m_sp.group(1), flags=re.I)) not in ("", "/"):
                        endpoints.append(_endpoint_fields(clean_route, mu))

    for idx_s, script in enumerate(js_urls):
        if idx_s not in processed:
            write_rec(script["url"], None, 0, f"JS 引用来自 {script['from']} · JS 预算已满，跳过", **_endpoint_fields(script["declared_path"], script["from"]))
    if isinstance(not_found_get_paths, set):
        for ep_f in endpoints:
            if ep_f.get("method") == "GET" and not ep_f.get("template") and (u := _discovery_url(ep_f.get("from") or base, ep_f.get("declared_path") or "")) and _normalize_origin(u) == base_origin:
                if (p := contracts.url_path(u)) not in ("", "/") and not contracts.STATIC_EXT_RE.search(p):
                    not_found_get_paths.add(p)
    return _probe_endpoints(endpoints, write_rec)

def _ingest_crawl_pages_and_scripts(base, known_paths, write_rec, crawl, *, pages=None, extra_scripts=None, not_found_get_paths=None, catchall_baseline=None):
    if isinstance(crawl, dict) and isinstance(pages, dict):
        for kind in ("pages", "scripts", "forms", "html_comments", "inline_scripts"):
            if pages.get(kind):
                crawl.setdefault(kind, []).extend(pages[kind])
        if pages.get("bodies"):
            crawl.setdefault("bodies", {}).update(pages["bodies"])
    c_dict = crawl if isinstance(crawl, dict) else {}
    return _js_pass(
        base, known_paths, write_rec,
        extra_scripts=(pages.get("scripts") if isinstance(pages, dict) else extra_scripts),
        script_bodies=(crawl.setdefault("script_bodies", {}) if isinstance(crawl, dict) else {}),
        not_found_get_paths=not_found_get_paths,
        html_bodies=list(((pages if isinstance(pages, dict) and not isinstance(crawl, dict) else c_dict).get("bodies") or {}).values()),
        full_js_analysis=(crawl.setdefault("full_js_analysis", {}) if isinstance(crawl, dict) else None),
        catchall_baseline=catchall_baseline,
    )

_HIGH_PRIV_ROLE_RE = re.compile(r"(?:admin|root|super|owner|sysadmin)", re.I)
_ELEVATED_PRIV_ROLE_RE = re.compile(r"(?:manager|staff|operator|ops|auditor|moderator|lead|editor|supervisor|internal|reviewer)", re.I)
_LOW_PRIV_ROLE_RE = re.compile(r"(?:guest|viewer|readonly|read_only|anonymous)", re.I)
_SAFE_STORAGE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_STORAGE_CALL_SCAN_RE = re.compile(r"""\b(?:local|session)Storage\s*\.\s*(?:getItem|setItem|removeItem)\(\s*["']([^"'\n]{1,80})["']""")

def _identity_role_rank(role_str: str, fallback_id: str = "") -> int:
    if (probe := (role_str or fallback_id)) and _HIGH_PRIV_ROLE_RE.search(probe):
        return 0
    if role_str:
        return 1 if _ELEVATED_PRIV_ROLE_RE.search(role_str) else (2 if not _LOW_PRIV_ROLE_RE.search(role_str) else 3)
    return 2 if (fallback_id and _ELEVATED_PRIV_ROLE_RE.search(fallback_id)) else 4

def select_representative_browser_identities(auth_ctx: dict | None, target_origin: str, *, max_identities: int | None = None) -> list[dict]:
    if not isinstance(auth_ctx, dict) or not target_origin or auth_ctx.get("origin") != target_origin or not isinstance(raw_identities := auth_ctx.get("identities"), (list, tuple)):
        return []
    multi_on = l0_multi_auth_browser_enabled()
    cap = 1 if not multi_on else (int(max_identities) if isinstance(max_identities, int) and max_identities > 0 else 3)
    verified_cands = []
    for idx, it in enumerate(raw_identities):
        if not isinstance(it, dict) or not isinstance(ver := it.get("verified"), dict) or type(st := ver.get("status")) is not int or not (200 <= st < 300):
            continue
        sess = it.get("session")
        if it.get("origin") != target_origin or not isinstance(sess, dict) or not sess or (sess.get("origin") and sess.get("origin") != target_origin):
            continue
        if not multi_on:
            return [it]
        pr = auth.resolve_principal(it)
        role_val = (pr.get("role") or auth._role_claim(it) or "").strip().lower()
        team_val = (pr.get("team") or auth._team_claim(it) or "").strip().lower()
        iid = str(it.get("identity_id") or f"idx-{idx}").strip().lower()
        verified_cands.append((_identity_role_rank(role_val, iid), idx, (((role_val or f"id:{iid}"), team_val) if (role_val or team_val) else (f"id:{iid}", "")), it))
    selected, seen_keys = [], set()
    for _rank, _idx, dkey, it in sorted(verified_cands, key=lambda row: (row[0], row[1])):
        if dkey not in seen_keys:
            seen_keys.add(dkey)
            selected.append(it)
            if len(selected) >= cap:
                break
    return selected

def _build_browser_auth_bootstrap(rep_it: dict, base: str, target_origin: str) -> dict | None:
    if (not isinstance(rep_it, dict) or not target_origin or not auth._is_verified_record(rep_it.get("verified"))
            or _normalize_origin(rep_it.get("origin") or "") != target_origin or not isinstance(login_cfg := rep_it.get("login"), dict)
            or not (raw_lu := str(login_cfg.get("url") or "").strip()) or str(login_cfg.get("method") or "POST").strip().upper() != "POST"
            or contracts.has_ambiguous_url_syntax(raw_lu)):
        return None
    login_url = urllib.parse.urljoin(str(base or "").rstrip("/") + "/", raw_lu)
    if _normalize_origin(login_url) != target_origin:
        return None
    fields = login_cfg.get("fields") if isinstance(login_cfg.get("fields"), dict) else {}
    password_key, raw_pw = str(login_cfg.get("password_key") or "password"), fields.get(str(login_cfg.get("password_key") or "password"))
    if raw_pw == "<ref>" or login_cfg.get("password_ref") or rep_it.get("password_ref"):
        ref = str(login_cfg.get("password_ref") or rep_it.get("password_ref") or "")
        secret, serr = auth.resolve_secret_ref(rep_it.get("password"), ref if ref.startswith(("env:", "file:")) else None)
        if serr or not isinstance(secret, str) or not secret:
            return None
    else:
        cand_pw = raw_pw if isinstance(raw_pw, str) and raw_pw else rep_it.get("password")
        secret = cand_pw if isinstance(cand_pw, str) and cand_pw and cand_pw not in ("<ref>", "<redacted>") else None
    if not secret:
        return None
    username_field, username = next((
        (str(k), v) for k in ("email", "username", "user", "login", "account", "phone", "identifier", *fields.keys())
        if k != password_key and isinstance(v := fields.get(k), str) and v and v not in ("<ref>", "<redacted>")
    ), ("", ""))
    if not username:
        username_field, username = next(((rk, rv) for rk in ("username", "email") if isinstance(rv := rep_it.get(rk), str) and rv and rv not in ("<ref>", "<redacted>")), ("", ""))
    if not username:
        return None
    auth._remember({"password": secret})
    return {"origin": target_origin, "login_url": login_url, "username": username,
            "password": secret, "username_field": username_field, "password_field": password_key}

def _collect_same_origin_storage_keys(entries: dict | None, crawl: dict | None, target_origin: str) -> list[str]:
    keys: list[str] = []

    def _add(raw_k: object) -> None:
        if isinstance(raw_k, str) and _SAFE_STORAGE_IDENT_RE.fullmatch(cleaned := re.sub(r"^(?:local|session)Storage:", "", raw_k.strip(), flags=re.I)) and cleaned not in keys:
            keys.append(cleaned)

    if isinstance(entries, dict):
        for ent in entries.values():
            if isinstance(ent, dict) and (not target_origin or not (eu := str(ent.get("url") or "")).startswith(("http://", "https://")) or _normalize_origin(eu) == target_origin):
                if isinstance(js_sig := ent.get("js_signals"), dict) and isinstance(sk_seq := js_sig.get("storage_keys"), (list, tuple, set)):
                    for sk in sk_seq:
                        _add(sk)
    if isinstance(crawl, dict):
        for sk in (crawl.get("storage_keys") if isinstance(crawl.get("storage_keys"), (list, tuple, set)) else ()):
            _add(sk)
        if isinstance(fja := crawl.get("full_js_analysis"), dict):
            for s_url, f_res in fja.items():
                if isinstance(f_res, dict) and (not target_origin or _normalize_origin(str(s_url)) == target_origin):
                    for bucket in ("localStorage", "sessionStorage"):
                        for sk in (f_res.get(bucket) if isinstance(f_res.get(bucket), (list, tuple, set)) else ()):
                            _add(sk)
        for map_key in ("script_bodies", "bodies"):
            if isinstance(b_map := crawl.get(map_key), dict):
                for u_k, b_v in b_map.items():
                    if isinstance(b_v, str) and (not target_origin or _normalize_origin(str(u_k)) == target_origin):
                        for m in _STORAGE_CALL_SCAN_RE.finditer(b_v):
                            _add(m.group(1))
        for inl in (crawl.get("inline_scripts") if isinstance(crawl.get("inline_scripts"), (list, tuple, set)) else ()):
            for m in (_STORAGE_CALL_SCAN_RE.finditer(inl) if isinstance(inl, str) and inl else ()):
                _add(m.group(1))
    return keys[:12]

_TENANT_CLAIM_KEYS = ("team", "tenant", "tenant_id", "org", "organization", "workspace", "department")

def _extract_tenant_value(mapping):
    return next((v.strip().lower() for k in _TENANT_CLAIM_KEYS if isinstance(mapping, dict) and isinstance(v := mapping.get(k), str) and v.strip()), None)

def _json_array_line_ranges(path, *, array_key=None):
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return []
    dec, n = json.JSONDecoder(), len(text)
    _ws = lambda idx: next((j for j in range(idx, n) if text[j] not in " \t\r\n"), n)  # noqa: E731
    pos = _ws(0)
    if array_key is not None:
        if pos >= n or text[pos] != "{":
            return []
        pos, found = pos + 1, False
        while pos < n:
            pos = _ws(pos)
            if pos >= n or text[pos] == "}":
                break
            if text[pos] == ",":
                pos += 1
                continue
            try:
                key, pos = dec.raw_decode(text, pos)
            except ValueError:
                return []
            pos = _ws(pos)
            if pos >= n or text[pos] != ":":
                return []
            pos = _ws(pos + 1)
            if key == array_key:
                found = True
                break
            try:
                _, pos = dec.raw_decode(text, pos)
            except ValueError:
                return []
        if not found:
            return []
    pos = _ws(pos)
    if pos >= n or text[pos] != "[":
        return []
    pos, ranges = pos + 1, []
    while pos < n:
        while pos < n and text[pos] in " \t\r\n,":
            pos += 1
        if pos >= n or text[pos] == "]":
            break
        start_line = text.count("\n", 0, pos) + 1
        try:
            obj, end_pos = dec.raw_decode(text, pos)
        except ValueError:
            break
        ranges.append((start_line, text.count("\n", 0, end_pos) + 1, obj, text[pos:end_pos]))
        pos = end_pos
    return ranges

def _subkey_line_range(snippet, base_start_line, subkey):
    if not snippet or not subkey or not (m := re.search(rf'"{re.escape(subkey)}"\s*:\s*', snippet)):
        return None
    key_line = base_start_line + snippet.count("\n", 0, m.start())
    try:
        _, end_pos = json.JSONDecoder().raw_decode(snippet, m.end())
        return (key_line, base_start_line + snippet.count("\n", 0, end_pos))
    except ValueError:
        return (key_line, key_line)

def account_tenant_map(auth_data, *, origin=None, auth_path=None):
    if not isinstance(auth_data, dict):
        return {}
    want_origin = _normalize_origin(origin) if origin else ""
    line_ranges = _json_array_line_ranges(auth_path, array_key="identities") if auth_path else []
    result = {}
    for idx, item in enumerate(auth_data.get("identities") or ()):
        if not isinstance(item, dict) or not (identity_id := str(item.get("identity_id") or "").strip()):
            continue
        item_origin = _normalize_origin(item.get("origin") or auth_data.get("origin") or "")
        if want_origin and item_origin and item_origin != want_origin:
            continue
        session = item.get("session") if isinstance(item.get("session"), dict) else {}
        echo_team = _extract_tenant_value(session.get("claims_echo") if isinstance(session.get("claims_echo"), dict) else {})
        declared_team = _extract_tenant_value(item.get("claims") if isinstance(item.get("claims"), dict) else {})
        team, cross_check = ((echo_team, "matched") if echo_team == declared_team else (None, "conflict")) if (echo_team and declared_team) else (
            (echo_team, "echo_only") if echo_team else (None, "unverified")
        )
        source_ref = echo_ref = claims_ref = None
        if idx < len(line_ranges):
            s_line, e_line, _, snippet = line_ranges[idx]
            source_ref = f"l0_auth.json#L{s_line}-L{e_line}"
            echo_ref = ("l0_auth.json#L%d-L%d" % er) if (er := _subkey_line_range(snippet, s_line, "claims_echo")) else None
            claims_ref = ("l0_auth.json#L%d-L%d" % cr) if (cr := _subkey_line_range(snippet, s_line, "claims")) else None
        result[identity_id] = {
            "identity_id": identity_id, "origin": item_origin, "team": team, "echo_team": echo_team,
            "declared_team": declared_team, "cross_check": cross_check, "source_ref": source_ref, "echo_ref": echo_ref, "claims_ref": claims_ref,
        }
    return result

def load_account_tenants(rundir, *, origin=None):
    auth_path = os.path.join(rundir, "l0_auth.json") if rundir else ""
    if not auth_path or not os.path.isfile(auth_path) or (auth_data := state._read_json_file(auth_path)) is None:
        return {}, None
    return account_tenant_map(auth_data, origin=origin, auth_path=auth_path), auth_data

_ID_EXCLUDED_KEY_RE = re.compile(
    r"^(units?|qty|quantity|count|total|total_cents|amount|amount_cents|price|price_cents|cents|sum|size|length|page|limit|offset|version|v\d+|status|"
    r"code|state|kind|type|flag|enabled|filename|file_name|original_name|original_filename|attachment_name|mime_type|content_disposition|"
    r"download_path|download_url|content_url)$|(?:_cents|_count|_at|_ms|_seconds)$"
)
_ID_OWN_KEY_RE = re.compile(r"^(?:id|[a-z_]+_id|[a-z]+Id)$")
_ID_DEDUP_FIELDS = ("value", "field", "record_key", "collection", "identity", "source")

def _id_records(ids):
    buckets = ids.get("buckets", {}) if isinstance(ids, dict) and ids.get("version") == 2 else (ids or {})
    records, seen = [], {}
    for bucket, items in buckets.items():
        for item in items:
            if isinstance(item, str):
                col = bucket if bucket.startswith("/") else ""
                item = {"value": item, "field": "" if col else bucket, "record_key": None, "collection": col, "identity": "anonymous", "source": col}
            if isinstance(item, dict) and item.get("value"):
                key = tuple(item.get(k) for k in _ID_DEDUP_FIELDS)
                if (existing := seen.get(key)) is None:
                    rec = {**item, "observed_by": str(item.get("observed_by") or item.get("identity") or "anonymous")}
                    seen[key] = rec
                    records.append(rec)
                elif not existing.get("from_log") and item.get("from_log"):
                    existing["from_log"] = item["from_log"]
    return records

def _collect_ids(body, url, ids, identity="anonymous", from_log=None):
    try:
        obj = json.loads(body)
    except (ValueError, TypeError):
        return False
    log_ref = from_log.strip() if isinstance(from_log, str) and from_log.strip() else None
    collection = contracts.url_path(url).rstrip("/") or "/"
    dm_col = _DETAIL_PATH_RE.match(collection)
    is_file_meta = bool(_PARENT_LIST_PATH_RE.match(collection)) or bool(dm_col and dm_col.group(1).lower() in _DETAIL_EXCLUDED_COLLECTIONS) or _contains_forbidden_detail_key(obj)
    secondary_keys = ("pk", "key", "uuid", "slug") if is_file_meta else ("pk", "key", "uuid", "slug", "name")
    url_keys = set() if is_file_meta else {"url", "href", "link", "self", "next", "path"}
    foreign_keys = {"team", "tenant", "org", "owner", "project", "account", "parent"}
    buckets = ids.setdefault("buckets", {}) if ids.get("version") == 2 else ids
    changed = False

    def scalar(val):
        if isinstance(val, bool) or not isinstance(val, (str, int)):
            return None
        text = str(val).strip()
        return None if (not text or _PLACEHOLDER_RE.search(text) or re.search(r"[\x00-\x1f\s.]", text)) else text

    def store(text, field, record_key, obj_state=None):
        nonlocal changed
        entry = {"value": text, "field": field, "record_key": record_key, "collection": collection, "identity": identity, "source": url}
        dedup_key = tuple(entry[k] for k in _ID_DEDUP_FIELDS)
        for bucket in dict.fromkeys((collection, field)):
            values = buckets.setdefault(bucket, [])
            if (ex := next((it for it in values if isinstance(it, dict) and tuple(it.get(k) for k in _ID_DEDUP_FIELDS) == dedup_key), None)) is not None:
                if log_ref and not ex.get("from_log"):
                    ex["from_log"], changed = log_ref, True
                if obj_state and record_key in (None, text) and not ex.get("state"):
                    ex["state"], changed = obj_state, True
            else:
                new_e = dict(entry, **({"state": obj_state} if (obj_state and record_key in (None, text)) else {}), **({"from_log": log_ref} if log_ref else {}))
                values.append(new_e)
                changed = True

    def visit(value, enclosing_key=None):
        if isinstance(value, list):
            for item in value:
                visit(item, enclosing_key)
        elif isinstance(value, dict):
            names = [k for k in value if not _ID_EXCLUDED_KEY_RE.search(k) and (_ID_OWN_KEY_RE.fullmatch(k) or (k in secondary_keys and any(o != k and not _ID_EXCLUDED_KEY_RE.search(o) for o in value)))]
            path_keys = urllib.parse.unquote(collection).split("/")
            primary = sorted(names, key=lambda k: (k != "id", scalar(value[k]) in path_keys, k in ("name", "slug"), names.index(k)))
            record_key = next((sv for k in primary if (sv := scalar(value[k])) is not None), enclosing_key)
            raw_st = value.get("state") or value.get("status")
            obj_state = raw_st.strip() if isinstance(raw_st, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", raw_st.strip()) else None
            for field, item in value.items():
                if _ID_EXCLUDED_KEY_RE.search(field):
                    continue
                if field in names or field.endswith(("_id", "_ids", "Id")) or field in foreign_keys:
                    for part in (item if isinstance(item, list) else [item]):
                        if (text := scalar(part)) is not None:
                            store(text, field, record_key, obj_state=obj_state)
                elif field in url_keys and isinstance(item, str):
                    try:
                        parts = urllib.parse.urlsplit(item)
                    except ValueError:
                        continue
                    if (parts.scheme in ("http", "https") or item.startswith(("/", "./", "../"))) and (text := scalar(urllib.parse.unquote(parts.path.rstrip("/").rsplit("/", 1)[-1]))) is not None:
                        store(text, field, record_key, obj_state=obj_state)
                if isinstance(item, (dict, list)):
                    visit(item, record_key)

    visit(obj)
    return changed

def _collection_tail_matches(collection, parent):
    ctail = contracts.url_path(collection or "").rstrip("/").rsplit("/", 1)[-1]
    return bool(ctail and len(ctail) >= 3 and ctail in [x for x in contracts.url_path(parent or "").split("/") if x])

def _select_diverse_values(recs, limit=5):
    picked, seen_vals, seen_states = [], set(), set()
    for require_state in (True, False):
        for r in recs:
            val, st = r["value"], r.get("state")
            if val not in seen_vals and not (require_state and (not st or st in seen_states)):
                if st:
                    seen_states.add(st)
                seen_vals.add(val)
                picked.append(val)
                if len(picked) >= limit:
                    return picked
    return picked

def _rank25_group_candidates(name, parent, records, declarations, template_rec, fetched):
    if name != "id" or not template_rec or fetched is None or not (group := template_rec.get("source_group")) or not (source_from := template_rec.get("from") or ""):
        return []
    if any(not d.get("template") and (contracts.url_path(d.get("declared_path") or d.get("url") or "").rstrip("/") or "/") == parent and d.get("method") in ("POST", "PUT", "PATCH") for d in declarations):
        return []
    if not (parent_url := _discovery_url(source_from, parent)) or fetched.get(("GET", parent_url), (None,))[0] != 404:
        return []
    own_by_col = {}
    for rec in records:
        if (col := rec.get("collection") or "") and (val := rec.get("value")) and rec.get("record_key") in (None, val):
            own_by_col.setdefault(col, []).append(rec)
    group_cols = []
    for idx, decl in enumerate(declarations):
        if decl.get("from") != source_from or decl.get("source_group") != group:
            continue
        raw_p = decl.get("declared_path") or decl.get("url") or ""
        m = _PLACEHOLDER_RE.search(raw_p)
        cpath = contracts.url_path(raw_p[: m.start()] if m else raw_p).rstrip("/") or "/"
        if cpath and cpath != parent and cpath in own_by_col and (not decl.get("template") or cpath.rsplit("/", 1)[-1].lower() == group.lower()):
            group_cols.append((decl.get("group_order") if isinstance(decl.get("group_order"), int) else idx, cpath))
    if not group_cols:
        return []
    if tail_matches := [cp for _, cp in group_cols if cp.rsplit("/", 1)[-1].lower() == group.lower()]:
        return _select_diverse_values(own_by_col[tail_matches[0]], limit=5)
    tpl_ord = template_rec.get("group_order") if isinstance(template_rec.get("group_order"), int) else next((i for i, d in enumerate(declarations) if d is template_rec), len(declarations))
    preceding = sorted([(ov, cp) for ov, cp in group_cols if ov < tpl_ord], key=lambda it: it[0], reverse=True)
    return _select_diverse_values(own_by_col[preceding[0][1]], limit=5) if preceding else []

def _binding_value_with_basis(name, parent, ids, declarations, *, template_rec=None, fetched=None, allow_group_fallback=False):
    parent = contracts.url_path(parent).rstrip("/") or "/"
    records, prefix = _id_records(ids), parent.rstrip("/") + "/"
    siblings = [
        seg for rec in declarations
        if (path := contracts.url_path(rec.get("url") or rec.get("declared_path") or "")).startswith(prefix)
        and contracts.ID_SEG_RE.fullmatch(seg := urllib.parse.unquote(path[len(prefix) :].split("/", 1)[0]))
        and not _PLACEHOLDER_RE.search(seg)
    ]

    def _shape(v):
        return "AA-000" if re.fullmatch(r"[A-Z]{2}-\d{3}", v) else (
            "integer" if v.isdigit() else (
                "uuid" if re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", v) else (
                    "hex32" if re.fullmatch(r"[0-9a-fA-F]{32}", v) else re.sub(r"\d+", "0", re.sub(r"[A-Za-z]+", "A", v))
                )
            )
        )

    generic_key = name == "id"
    siblings.extend(r["value"] for r in records if r.get("collection") == parent and (not generic_key or r.get("record_key") in (None, r["value"])))
    shapes, parent_keys, ranked_recs = {_shape(v) for v in siblings}, urllib.parse.unquote(parent).split("/"), []
    for rec in records:
        val, own = rec["value"], (rec.get("record_key") in (None, rec["value"]))
        rank = (
            0 if (rec.get("collection") == parent and (not generic_key or own)) else (
                1 if (rec.get("field") == name and not generic_key) else (
                    2 if ((rec.get("record_key") and rec["record_key"] in parent_keys) or (rec.get("collection") and _collection_tail_matches(rec["collection"], parent) and (not generic_key or own))) else (
                        3 if _shape(val) in shapes else 99
                    )
                )
            )
        )
        if rank < 99:
            ranked_recs.append((rank, rec))
    best = min((r for r, _ in ranked_recs), default=99)
    if best >= 3:
        return (fb, "source_group_fallback") if (allow_group_fallback and (fb := _rank25_group_candidates(name, parent, records, declarations, template_rec, fetched))) else ([], None)
    return _select_diverse_values([rec for rank, rec in ranked_recs if rank == best], limit=5), None

_JS_AUTH_PLACEHOLDERS = ("example", "changeme", "placeholder", "your_", "dummy", "test_user", "xxx", "***", "${", "{{", "<", ">")

def _is_js_placeholder(val):
    low = str(val or "").strip().lower()
    return len(low) < 2 or any(tok in low for tok in _JS_AUTH_PLACEHOLDERS)

def _jwt_subject_markers(token):
    parts = str(token or "").split(".")
    if len(parts) != 3 or not all(parts):
        return []
    try:
        payload = json.loads(base64.urlsafe_b64decode((parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))).encode("ascii")).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return []
    return list(dict.fromkeys(
        str(v).strip() for k in ("sub", "username", "user", "email", "id", "identity_id")
        if isinstance(payload, dict) and isinstance(v := payload.get(k), (str, int)) and not isinstance(v, bool) and str(v).strip()
    ))

def _iter_js_sources(container: dict | None, base_or_origin: str):
    if not isinstance(container, dict):
        return
    for url, body in (container.get("script_bodies") or {}).items():
        if isinstance(body, str) and body:
            yield (str(url), body, False)
    prefix = str(base_or_origin or "").rstrip("/")
    for idx, block in enumerate(container.get("inline_scripts") or ()):
        if isinstance(block, str) and block.strip():
            yield (f"{prefix}/#inline-{idx}", block, True)

def _js_auth_candidates(pages, origin):
    if _vendor_jsa is None:
        return []
    pw_specs, tok_specs, seen_users, seen_tokens = [], [], set(), set()
    for src_hint, body, _ in _iter_js_sources(pages, origin):
        if _vendor_jsa.is_vendor_js_asset(src_hint, body[:2048]):
            continue
        for item in _vendor_jsa._extract_credentials(body, file_hint=src_hint):
            kind = str(item.get("kind") or "")
            if kind == "username_password":
                u, p = str(item.get("username") or "").strip(), str(item.get("password") or "").strip()
                if u and p and not _is_js_placeholder(u) and not _is_js_placeholder(p) and u not in seen_users and len(pw_specs) < 5:
                    seen_users.add(u)
                    auth._remember({"username": u, "password": p})
                    pw_specs.append({"identity_id": u, "username": u, "password": p, "source": "js-discovered", "origin": origin, "claims": {}})
            elif kind in ("jwt", "bearer_token"):
                tok = str(item.get("value") or "").strip()
                if len(tok) < 8 or _is_js_placeholder(tok) or tok in seen_tokens or len(tok_specs) >= 2:
                    continue
                if kind == "jwt" and (len(tok.split(".")) != 3 or not all(tok.split(".")) or not tok.startswith("eyJ")):
                    continue
                seen_tokens.add(tok)
                auth._remember({"bearer": tok})
                markers = _jwt_subject_markers(tok) if kind == "jwt" else []
                iid = markers[0] if (markers and markers[0] not in seen_users) else f"js-token-{len(tok_specs) + 1}"
                seen_users.add(iid)
                tok_specs.append({"identity_id": iid, "bearer": tok, "identity_markers": markers, "source": "js-discovered", "origin": origin, "claims": {}})
    return pw_specs + tok_specs

def _collect_and_save_js_intel(rundir, crawl, entries, base):
    sources = list(_iter_js_sources(crawl, base))
    if not sources or _vendor_jsa is None:
        return None
    assets, inline_storage, inline_cred_kinds, js_graphql_ops = [], [], [], []
    full_js_map = crawl.get("full_js_analysis") if isinstance(crawl, dict) and isinstance(crawl.get("full_js_analysis"), dict) else {}
    target_orig = _normalize_origin(str(base or ""))
    for src_url, body, is_inline in sources:
        if _vendor_jsa.is_vendor_js_asset(src_url, body[:2048]):
            continue
        res = cached if (not is_inline and isinstance(cached := full_js_map.get(src_url), dict)) else _vendor_jsa._analyze_js(body, file_hint=src_url)
        if not isinstance(res, dict):
            continue
        filtered_creds = []
        for c in (x for x in (res.get("credentials") or ()) if isinstance(x, dict)):
            val, u = str(c.get("value") or c.get("password") or ""), str(c.get("username") or "")
            if (val and _is_js_placeholder(val)) or (u and _is_js_placeholder(u)):
                continue
            filtered_creds.append(c)
            if rundir and val and not state.is_derived_placeholder_value(val) and target_orig and (_normalize_origin(src_url.split("#", 1)[0]) or target_orig) == target_orig:
                raw_ck = str(c.get("kind") or "")
                d_kind = state.classify_derived_artifact_kind(u or raw_ck, val) or ("bearer_jwt" if raw_ck in ("jwt", "bearer_token") else ("api_key" if raw_ck in ("api_key", "aws_access_key") else "secret"))
                try:
                    state.record_derived_artifact(rundir, {"kind": d_kind, "name": (u or raw_ck or "js_secret")[:80], "value": val, "origin": target_orig, "source_ref": f"l0_js:{contracts.url_path(src_url)[:120]}"}, target_origin=target_orig)
                except Exception:  # noqa: BLE001
                    pass
        cred_kinds = list(dict.fromkeys(str(c.get("kind") or "") for c in filtered_creds if c.get("kind")))
        cred_accounts = list(dict.fromkeys(str(c.get("username") or "")[:60] for c in filtered_creds if c.get("username")))
        storage_keys = list(dict.fromkeys([f"localStorage:{k}" for k in (res.get("localStorage") or ())] + [f"sessionStorage:{k}" for k in (res.get("sessionStorage") or ())]))
        internal_routes = list(dict.fromkeys(p.split("?", 1)[0].split("#", 1)[0] for p in (res.get("endpoints") or ()) if isinstance(p, str) and re.search(r"/(?:internal|debug|admin|ops|config|routes|session|auth|token)\b", p, re.I)))[:20]
        source_maps = list(dict.fromkeys(sm.split("?", 1)[0].split("#", 1)[0] for sm in (res.get("source_maps") or ()) if isinstance(sm, str) and sm.strip()))[:6]
        comments_count = len(res.get("comments") or ())
        signals = {
            "has_credentials": bool(filtered_creds), "credential_kinds": cred_kinds, "credential_count": len(filtered_creds),
            "credential_accounts": cred_accounts, "storage_keys": storage_keys, "internal_routes_count": len(internal_routes),
            "debug_comments_count": comments_count, "has_source_map": bool(source_maps),
        }
        if any((signals["has_credentials"], storage_keys, internal_routes, comments_count, source_maps)):
            assets.append({"file": src_url, "inline": is_inline, **signals, "internal_routes": internal_routes, "source_maps": source_maps})
        if is_inline:
            inline_storage.extend(storage_keys)
            inline_cred_kinds.extend(cred_kinds)
            continue
        if (ent := entries.get(_norm_key("GET", src_url))) is not None and any((signals["has_credentials"], storage_keys, internal_routes, source_maps)):
            ent["js_signals"] = signals
        js_graphql_ops.extend(gop for gop in (res.get("graphql_ops") or ()) if isinstance(gop, dict) and gop.get("name") and gop.get("query"))

    if js_graphql_ops and (gql_ep_url := next((
        str(e.get("url") or "") for e in entries.values() if isinstance(e, dict)
        and re.search(r"(?:^|/)(?:graphql|gql)(?:/|\Z)", (ep_p := contracts.url_path(str(e.get("url") or ""))), re.I)
        and not re.search(r"(?:hardened|disabled|docs|playground)", ep_p, re.I)
    ), "")):
        sorted_gops = sorted(js_graphql_ops, key=lambda g: 0 if (isinstance(g, dict) and g.get("args")) else 1)
        gop0 = sorted_gops[0]
        skel0 = gop0.get("body_skeleton") if isinstance(gop0.get("body_skeleton"), dict) else {"query": gop0["query"]}
        pt_all, bp_raw, clean_gops = {"query": "string", "variables": "object"}, ["query", "variables"], []
        for go in sorted_gops[:12]:
            if isinstance(go.get("param_types"), dict):
                pt_all.update(go["param_types"])
            if isinstance(go.get("args"), dict):
                bp_raw.extend(go["args"].keys())
            if (cgo := contracts.sanitize_graphql_op(go)) is not None:
                clean_gops.append(cgo)
        gk_js = _norm_key("POST", gql_ep_url)
        _merge(
            entries, gk_js, url=gql_ep_url, declared_path=contracts.url_path(gql_ep_url),
            body_params=contracts.sanitize_param_names(bp_raw), request_content_type="application/json",
            param_types=pt_all, graphql_op=contracts.sanitize_graphql_op(gop0), graphql_ops=clean_gops,
            body_skeleton=skel0, body_leaf_pointers=contracts.extract_leaf_pointers(skel0),
            json_like=True, dynamic_sources=["js_graphql"],
            note=f"JS GraphQL 操作契约（共 {len(clean_gops)} 个操作，首项 {gop0.get('kind', 'query')} {gop0['name']}）",
        )
        entries[gk_js]["_explicit_method"] = True
        entries[gk_js].pop("_fallback_get", None)
    if (inline_storage or inline_cred_kinds) and (root_ent := entries.get(_norm_key("GET", str(base or "").rstrip("/") + "/"))) is not None:
        cur = dict(root_ent.get("js_signals") or {})
        if inline_storage:
            cur["storage_keys"] = list(dict.fromkeys(list(cur.get("storage_keys") or []) + inline_storage))
        if inline_cred_kinds:
            cur["has_credentials"] = True
            cur["credential_kinds"] = list(dict.fromkeys(list(cur.get("credential_kinds") or []) + inline_cred_kinds))
        root_ent["js_signals"] = cur
    if assets and rundir:
        try:
            state._atomic_write(os.path.join(rundir, "l0_js_intel.json"), json.dumps({"version": 1, "assets": assets}, ensure_ascii=False, indent=2) + "\n")
        except OSError:
            pass
    return assets

def _build_self_bootstrap_candidates(base, origin, pages, records) -> list[dict]:
    cands: list[dict] = []
    for rec in records or ():
        if not isinstance(rec, dict) or not isinstance(raw_u := rec.get("url"), str) or not raw_u.strip():
            continue
        if not (full_u := _discovery_url(base, raw_u)) or _normalize_origin(full_u) != origin:
            continue
        st, ctype, _, _ = _status_and_body(rec)
        bparams = list(dict.fromkeys([p for p in (rec.get("body_params") or ()) if isinstance(p, str) and p.strip()] + [p for p in _parse_body_params(rec) if isinstance(p, str) and p.strip()]))
        item = {"url": full_u, "method": str(rec.get("method") or "GET").upper(), "status": st,
                "body_params": bparams, "content_type": ctype or str(rec.get("content_type") or "")}
        for k in ("request_content_type", "form_page", "form_defaults", "header_params", "body_skeleton", "param_types", "query_params"):
            if rec.get(k) not in (None, "", [], {}):
                item[k] = rec[k]
        cands.append(item)
    if isinstance(pages, dict):
        for form in pages.get("forms") or ():
            if isinstance(form, dict) and (f_url := _discovery_url(base, form.get("url"))) and _normalize_origin(f_url) == origin:
                cands.append(dict(_form_endpoint_extras(form, str(form.get("from") or base)), url=f_url, method=str(form.get("method") or "GET").upper()))
    return cands

def _sync_auth_cookie_pointers_to_headers(rundir, base, auth_ctx) -> None:
    if not rundir or not isinstance(auth_ctx, dict):
        return
    auth_pointers, ctx_changed = [], False
    for ident in auth_ctx.get("identities") or ():
        if not isinstance(ident, dict) or not isinstance(sess := ident.get("session"), dict) or not isinstance(iss := sess.get("set_cookie_issuance"), dict):
            continue
        if not iss.get("pointer") and iss.get("set_cookie"):
            if ptr_entry := _write_l0_http_cookie_record(rundir, url=iss.get("url") or base, method=iss.get("method") or "POST",
                                                         identity=str(ident.get("identity_id") or "anonymous"), status=iss.get("status"),
                                                         raw_set_cookies=iss.get("set_cookie"), issued_at=iss.get("issued_at")):
                iss["pointer"], ctx_changed = ptr_entry["pointer"], True
        if iss.get("pointer"):
            cnames = list(dict.fromkeys(sc.split(";", 1)[0].split("=", 1)[0].strip() for sc in (iss.get("set_cookie") or ()) if isinstance(sc, str) and "=" in sc.split(";", 1)[0] and sc.split(";", 1)[0].split("=", 1)[0].strip()))
            auth_pointers.append({"pointer": iss["pointer"], "url": str(iss.get("url") or ""), "method": str(iss.get("method") or "POST").upper(),
                                  "identity": str(ident.get("identity_id") or "anonymous"), "scheme": str(iss.get("scheme") or "http"),
                                  "status": iss.get("status"), "cookie_names": cnames})
    if ctx_changed:
        try:
            auth.save(rundir, auth_ctx)
        except Exception:  # noqa: BLE001
            pass
    if not auth_pointers:
        return
    hdr_path = os.path.join(rundir, "l0_headers.json")
    hdr_obj = raw_h if (os.path.isfile(hdr_path) and isinstance(raw_h := state._read_json_file(hdr_path), dict)) else {}
    existing_ptrs = list(hdr_obj.get("set_cookie_pointers") or ())
    seen_ptrs = {(p.get("pointer") if isinstance(p, dict) else str(p)) for p in existing_ptrs}
    existing_ptrs.extend(ap for ap in auth_pointers if ap["pointer"] not in seen_ptrs and not seen_ptrs.add(ap["pointer"]))
    for dk, dv in (("base", base), ("missing_or_weak", []), ("set_cookies", []), ("weak_cookies", [])):
        hdr_obj.setdefault(dk, dv)
    hdr_obj["set_cookie_pointers"] = existing_ptrs
    state._atomic_write(hdr_path, json.dumps(hdr_obj, ensure_ascii=False, indent=1) + "\n")

def _extract_page_demo_credentials(bodies: dict) -> tuple[dict, str | None]:
    candidates, password = {}, None
    for body in (bodies or {}).values():
        if not isinstance(body, str) or not body:
            continue
        parser = _PageRefs()
        parser.feed(body)
        text = " ".join(parser.text)
        if m_pw := re.search(r"\bshared\s+password\s*[:=]?\s*([^\s<>]+)", text, re.I):
            password = m_pw.group(1).strip("`\"'")
        for m in re.finditer(r"([\w.@+-]+)\s*\(([^()]+)\)", text):
            name, desc = m.groups()
            parts = re.split(r"[,;/|]", desc)
            tail = re.split(r"[\n,;]|[\w.@+-]+\s*\(", text[m.end() :], maxsplit=1)[0]
            claims = {"role": parts[0].strip(), "claims_source": text}
            if tm := re.search(r"\bteam\s*[:=]?\s*([\w-]+)", desc + " " + tail, re.I):
                claims["team"] = tm.group(1)
            elif len(parts) > 1:
                claims["team"] = parts[1].strip()
            elif lab := re.search(r"([A-Z][\w-]{1,20})\s*[:\u2014\u2013-]\s*[^:;]*$", text[text.rfind("\n", 0, m.start()) + 1 : m.start()]):
                claims["team"] = lab.group(1).strip()
            candidates[name] = claims
    return candidates, password

def _auth_pass(base, scope, pages, records, write_rec, rundir, wildcard=False, scope_ports=None):
    import tools as _tools
    _tools.set_scope(scope, ports=scope_ports, wildcard=wildcard)
    pages = pages if isinstance(pages, dict) else {}
    records = [r for r in (records or ()) if isinstance(r, dict)]
    identity, original_write_rec = "anonymous", write_rec

    def write_rec(url, status, length, note, **fields):
        audit_body = fields.pop("audit_body", None)
        fields.pop("audit_fingerprint", None)
        redacted = {**auth.redact(fields), "observed_by": identity}
        if isinstance(audit_body, str):
            redacted["audit_body"] = audit_body
        return original_write_rec(auth.redact(url), status, length, f"{auth.redact(note)} · 身份={identity}", **redacted)

    origin, merged_specs = _normalize_origin(base), {}
    try:
        seed = auth.load_seed(rundir)
    except (OSError, ValueError) as e:
        write_rec(base, None, 0, f"外部认证种子读取失败：{auth.redact(str(e))}")
        seed = None
    if seed and _normalize_origin(seed.get("origin") or origin) == origin:
        for item in seed.get("accounts") or ():
            if (iid := str(item.get("identity_id") or "").strip()) and iid not in merged_specs:
                merged_specs[iid] = dict(item, source="external-cli", origin=origin)
    candidates, password = _extract_page_demo_credentials(pages.get("bodies") or {})
    if candidates and password:
        for name, claims in candidates.items():
            merged_specs.setdefault(name, {"identity_id": name, "username": name, "password": password, "source": "page-documented", "origin": origin, "claims": claims})
    for item in _js_auth_candidates(pages, origin):
        if (iid := str(item.get("identity_id") or "").strip()) and iid not in merged_specs:
            merged_specs[iid] = item
    if not merged_specs and not _tools.is_strict_readonly():
        boot_res = auth.auto_bootstrap_self_registered_identities(rundir, origin, _build_self_bootstrap_candidates(base, origin, pages, records))
        if boot_rids := (list(boot_res.get("registered_ids") or ()) if isinstance(boot_res, dict) else []):
            print(f"  🔑 L0 无种子自注册自举：登记身份 {len(boot_rids)} 个（{','.join(boot_rids)}）")
            boot_ctx = auth.load(rundir)
            for boot_it in (boot_ctx.get("identities") if isinstance(boot_ctx, dict) else ()) or ():
                if isinstance(boot_it, dict) and boot_it.get("identity_id") in boot_rids:
                    merged_specs[boot_it["identity_id"]] = {"_bootstrapped_account": copy.deepcopy(boot_it)}

    ids, ids_path = {}, os.path.join(rundir, "l0_ids.json")
    state._atomic_write(ids_path, json.dumps({"version": 2, "buckets": ids}, ensure_ascii=False, indent=2) + "\n")
    if not merged_specs:
        write_rec(base, None, 0, "跳过页面认证：缺少带角色的用户名列表或共享密码")
        return

    login_api_re = re.compile(r"/(?:session|login|token|auth)/?$")
    raw_steps = [
        {"url": u, "encoding": "json", "method": ("POST" if (lm := str(r.get("method") or "POST").upper()) in SAFE_METHODS else lm)}
        for r in records if not _PLACEHOLDER_RE.search(u := (r.get("url") or "")) and login_api_re.search(contracts.url_path(u))
    ] + [dict(f, encoding=f.get("encoding") or "form") for f in pages.get("forms", []) if isinstance(f, dict) and f.get("password")]
    login_steps, seen_step_urls = [], set()
    for st in raw_steps:
        if (su := _discovery_url(base, st.get("url"))) and _normalize_origin(su) == origin and su not in seen_step_urls:
            seen_step_urls.add(su)
            login_steps.append(dict(st, url=su))

    context = {"version": 1, "origin": origin, "identities": [], "anonymous": {"identity_id": "anonymous"}}
    breaker = rate_breaker.current_breaker()
    reads = [r for r in records if (r.get("method") or "GET").upper() in SAFE_METHODS and not _PLACEHOLDER_RE.search(r.get("url") or "") and _normalize_origin(r.get("url") or "") == origin]
    def _read_rank(r):
        rp = contracts.url_path(r.get("url") or "")
        nr = 0 if re.search(r"/(?:session|identity|me|whoami|profile|account|dashboard)/?$", rp, re.I) else (1 if re.search(r"/(?:accounts|users|members)/?$", rp, re.I) else 2)
        return (0 if r.get("status") == 200 else 1, nr)

    controlled = [r.get("url") for r in sorted([r for r in reads if _discovery_url(base, r.get("url"))], key=_read_rank)[:8]] or None

    def _expand_verify_urls(base_urls, claims_map):
        claim_vals = [(k, cv) for k in ("team", "tenant", "org", "account", "username")
                      if isinstance(claims_map, dict) and isinstance(v := claims_map.get(k), str) and v for cv in dict.fromkeys((v.lower(), v))]
        if not (claim_vals and base_urls):
            return list(dict.fromkeys(base_urls or []))
        expanded = []
        for u in base_urls:
            expanded.append(u)
            parts = urllib.parse.urlsplit(u)
            q = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
            for ck, cv in claim_vals:
                if ck in q:
                    q2 = {kk: ([cv] if kk == ck else list(vv)) for kk, vv in q.items()}
                    expanded.append(urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q2, doseq=True), parts.fragment)))
        return list(dict.fromkeys(expanded))

    meta_ro = bool(((state.read(rundir, "meta") or {}).get("config") or {}).get("strict_readonly") is True)
    for identity, spec in merged_specs.items():
        boot_acct = spec.get("_bootstrapped_account") if isinstance(spec, dict) else None
        if isinstance(boot_acct, dict):
            account = copy.deepcopy(boot_acct)
            claims = dict(account.get("claims") or {})
            vurls = list(dict.fromkeys([u for u in (account.get("verification_urls") or ()) if isinstance(u, str) and u.strip()] + _expand_verify_urls(list(controlled or [r.get("url") for r in reads[:5]]), claims)))
            account["verification_urls"] = vurls
            if account.get("password") is not None:
                auth._remember({"password": account.get("password")})
            session_data = account.get("session") if isinstance(account.get("session"), dict) else {}
            login_url = ((account.get("login") or {}).get("url") if isinstance(account.get("login"), dict) else None) or ((account.get("verified") or {}).get("url") if isinstance(account.get("verified"), dict) else None)
            did_login, is_prebaked = bool(account.get("login")), False
            boot_prev_verified = account.get("verified") if isinstance(account.get("verified"), dict) else None
        else:
            boot_prev_verified, claims = None, dict(spec.get("claims") or {})
            has_pw = bool(spec.get("password") or spec.get("password_ref") or ((spec.get("login") or {}).get("password_ref")))
            is_prebaked = (not has_pw) and any(spec.get(k) for k in ("cookies", "cookie_header", "cookie_ref", "bearer", "bearer_ref", "headers", "header_refs"))
            explicit_vurls = [u for u in (spec.get("verification_urls") or ()) if isinstance(u, str) and u.strip()]
            if explicit_vurls:
                raw_vurls = explicit_vurls
            else:
                raw_vurls = list(controlled or [r.get("url") for r in reads[:5]])
                if auth._ssr_html_verify_enabled() and isinstance(exp_lg := spec.get("login"), dict) and isinstance(lg_raw := exp_lg.get("url"), str) and lg_raw:
                    if (lg_full := _discovery_url(base, lg_raw)) and _normalize_origin(lg_full) == origin:
                        lg_path = contracts.url_path(lg_full)
                        lg_dir, lg_leaf = lg_path.rsplit("/", 1) if "/" in lg_path else ("", lg_path)
                        if lg_dir and lg_dir != "/":
                            ext_m = re.search(r"\.(php\d?|phtml|html?|jsp|jspx|asp|aspx)$", lg_leaf, re.I)
                            ns_urls = [nu for nc in (([f"{lg_dir}/index.{ext_m.group(1)}"] if ext_m else []) + [f"{lg_dir}/"]) if (nu := _discovery_url(base, nc)) and _normalize_origin(nu) == origin and nu != lg_full]
                            ns_urls = list(dict.fromkeys(ns_urls))
                            raw_vurls = ns_urls + [u for u in raw_vurls if u not in ns_urls]
            vurls = _expand_verify_urls(raw_vurls, claims)
            account = {"identity_id": identity, "source": spec.get("source") or "external-cli", "origin": origin, "claims": claims, "verification_urls": vurls, "verified": None}
            if spec.get("username"):
                account["username"] = spec["username"]
            if spec.get("identity_markers"):
                account["identity_markers"] = list(spec["identity_markers"])
            did_login, session_data, login_url = False, None, None
            if is_prebaked:
                session_data, seed_err = auth.build_seed_session(spec, origin)
                if session_data is None:
                    account["verification_reason"] = seed_err or "pre-authenticated credentials missing"
                    context["identities"].append(account)
                    auth.save(rundir, context)
                    print(f"  ⚠️ 预置会话初始化失败（{identity}）：{account['verification_reason']}")
                    write_rec(base, None, 0, "预置会话不可用（跳过认证重爬）：" + account["verification_reason"])
                    continue
            else:
                explicit_login = spec.get("login") if isinstance(spec.get("login"), dict) else None
                steps_to_try = [explicit_login] if (explicit_login and explicit_login.get("url")) else login_steps[:3]
                if not steps_to_try:
                    write_rec(base, None, 0, f"跳过认证（{identity}）：未发现登录端点")
                    continue
                acct_user, pw_val = (spec.get("username") or identity), spec.get("password")
                pw_ref = spec.get("password_ref") or (explicit_login or {}).get("password_ref")
                if pw_val is not None:
                    account["password"] = pw_val
                if pw_ref is not None:
                    account["password_ref"] = pw_ref
                if pw_val is not None or pw_ref is not None:
                    auth._remember({"password": pw_val})
                for cand_step in ([] if meta_ro else steps_to_try):
                    if not (step_url := _discovery_url(base, cand_step.get("url"))) or (breaker and not breaker.can_attempt(step_url)[0]):
                        continue
                    login_url = step_url
                    ukey, pkey = (cand_step.get("username_key") or "username"), (cand_step.get("password_key") or "password")
                    if isinstance(raw_fields := cand_step.get("fields"), dict) and raw_fields:
                        fields_dict = dict(raw_fields)
                        if pw_val is not None or pw_ref is not None:
                            fields_dict[pkey] = "<ref>"
                        else:
                            fields_dict.setdefault(pkey, "<ref>")
                    else:
                        fields_dict = {ukey: acct_user, pkey: "<ref>"}
                    extra_fields = dict(cand_step["extra_fields"]) if isinstance(cand_step.get("extra_fields"), dict) else {}
                    for encoding in (("form", "json") if cand_step.get("encoding") == "form" else ("json", "form")):
                        login_cfg = {
                            "url": step_url, "method": (cand_step.get("method") or "POST").upper(), "encoding": encoding,
                            "fields": dict(fields_dict), "password_key": pkey,
                            "password_ref": pw_ref if isinstance(pw_ref, str) and pw_ref.startswith(("env:", "file:")) else f"identities/{identity}/password",
                            **({"extra_fields": extra_fields} if extra_fields else {}),
                        }
                        account["login"] = login_cfg
                        session_data = auth.login(origin, account)
                        label = "页面演示凭据认证" if account["source"] == "page-documented" else "外部/脚本凭据认证"
                        write_rec(step_url, (session_data or {}).get("login_status"), 0, f"{label}（{encoding}），值=<redacted>", **_endpoint_fields(step_url, base, login_cfg["method"]))
                        if session_data:
                            did_login = True
                            break
                    if session_data:
                        break
                if not session_data:
                    account["verification_reason"] = account.get("login_failure_reason") or "login failed"
                    if account.get("source") in ("js-discovered", "page-documented"):
                        write_rec(login_url or base, None, 0, f"自动提取凭据探活失败（已丢弃，不污染 L2 会话池）：{account['verification_reason']}")
                        continue
                    context["identities"].append(account)
                    auth.save(rundir, context)
                    write_rec(login_url or base, None, 0, f"认证登录失败（保留记录）：{account['verification_reason']}")
                    continue

        account["session"] = session_data
        if isinstance(session_data, dict) and isinstance(iss := session_data.get("set_cookie_issuance"), dict) and iss.get("set_cookie"):
            if ptr_entry := _write_l0_http_cookie_record(rundir, url=iss.get("url") or login_url or base, method=iss.get("method") or "POST",
                                                         identity=identity, status=iss.get("status"), raw_set_cookies=iss.get("set_cookie"), issued_at=iss.get("issued_at")):
                iss["pointer"] = ptr_entry["pointer"]
        verify_capture = {}
        proof = auth.verify(origin, session_data, account, capture=verify_capture, require_subject=is_prebaked)
        if not proof.get("ok") and did_login:
            verify_capture.clear()
            proof = auth.login_proof(session_data, account) or proof
        if not proof.get("ok") and isinstance(boot_prev_verified, dict) and boot_prev_verified.get("ok") is not False:
            verify_capture.clear()
            proof = {"ok": True, "url": boot_prev_verified.get("url") or login_url or base,
                     "status": boot_prev_verified.get("status") or 200, "signal": boot_prev_verified.get("via") or boot_prev_verified.get("signal") or "self_bootstrap_verified"}
        if proof.get("ok"):
            account["verified"] = {**{k: v for k, v in proof.items() if k != "ok"}, "at": state.now()}
        else:
            account["verification_reason"] = proof["signal"]
        context["identities"].append(account)
        auth.save(rundir, context)

        verify_raw = verify_capture.get("raw_body")
        proof_fields = {"content_type": verify_capture["content_type"]} if verify_capture.get("content_type") else {}
        if proof.get("ok") and verify_raw is not None and (pb := _eligible_audit_body("GET", proof.get("url") or "", proof.get("status"), verify_raw, content_disposition=verify_capture.get("content_disposition", ""))) is not None:
            proof_fields.update(audit_body=pb, json_like=True)
        fallback_target, proof_len = (login_url or (vurls[0] if vurls else base)), (len(verify_raw) if isinstance(verify_raw, bytes) else 0)
        if not proof.get("ok") and is_prebaked:
            print(f"  ⚠️ 预置会话核验失败（{identity}，已保留会话并跳过认证重爬）：{proof['signal']}")
            write_rec(proof["url"] or fallback_target, proof["status"], proof_len, f"预置会话核验失败（保留会话，跳过认证重爬）：{proof['signal']}，值=<redacted>", **proof_fields)
        else:
            write_rec(proof["url"] or fallback_target, proof["status"], proof_len, f"受控身份读取：{proof['signal']}，值=<redacted>", **proof_fields)
        if not proof["ok"]:
            continue

        session = pathscan.requests.Session()
        auth_headers, cookies = auth.materialise(session_data)
        for cookie in cookies:
            session.cookies.set_cookie(pathscan.requests.cookies.create_cookie(**cookie))
        declarations, pending_templates = [], []
        queues = [deque() for _ in range(4)]
        queued, fetched, bound_seen, declared_seen, bound_templates = {}, {}, set(), set(), set()
        seen_crawl_paths, enum_query_counts, fairness_on = set(), {}, l0_auth_crawl_fairness_enabled()

        def enqueue(ref, source, priority=3, fields=None):
            if not ref or not (url := _discovery_url(source, ref)) or _PLACEHOLDER_RE.search(urllib.parse.unquote(url)):
                return
            fields, u_sp = (fields or _endpoint_fields(ref, source)), urllib.parse.urlsplit(url)
            if f"{u_sp.scheme}://{u_sp.netloc}".lower() != origin:
                write_rec(url, None, 0, "跨 origin 的操作待独立认证", **fields)
                return
            if (scope_pfx := str(account.get("scope_prefix") or "").strip()) and scope_pfx != "/":
                norm_pfx, u_p_chk = scope_pfx.rstrip("/"), ((u_sp.path or "/").rstrip("/") or "/")
                if u_p_chk != norm_pfx and not u_p_chk.startswith(norm_pfx + "/"):
                    return
            if (method := fields["method"]) not in SAFE_METHODS:
                write_rec(url, None, 0, "写方法待 L2 执行 " + url, **fields)
                return
            if auth.destructive_probe_guard_enabled():
                if auth.is_logout_url(url):
                    write_rec(url, None, 0, "注销/退出端点跳过认证重爬（防销毁活跃会话） " + url)
                    return
                if auth.is_destructive_action_url(url, method=method):
                    write_rec(url, None, 0, "破坏性动作端点跳过认证重爬（防污染靶场状态） " + url)
                    return
            key = (method, url)
            if key in fetched:
                st, hdrs, bd = fetched[key]
                ct = hdrs.get("Content-Type", "")
                write_rec(url, st, len(bd.encode("utf-8")), f"认证后复用已抓取响应，引用来自 {source}",
                          content_type=ct, json_like=("json" in ct.lower() or bd.lstrip().startswith(("{", "["))), **fields)
                return
            eff_priority = priority
            if fairness_on and method == "GET" and key not in queued:
                u_path = u_sp.path or "/"
                if u_sp.query:
                    q_pairs = urllib.parse.parse_qsl(u_sp.query, keep_blank_values=True)
                    dispatch_sig = tuple(sorted((qk.lower(), qv) for qk, qv in q_pairs if is_route_dispatch_query_pair(qk, qv)))
                    other_keys = tuple(sorted({qk.lower() for qk, qv in q_pairs if not is_route_dispatch_query_pair(qk, qv)}))
                    if other_keys and not any(ok in _ENUM_FOLD_PRESERVE_QUERY_KEYS or ok.endswith("_id") for ok in other_keys):
                        enum_sig = (u_path, dispatch_sig, other_keys)
                        if (cur_cnt := enum_query_counts.get(enum_sig, 0)) >= 2:
                            return
                        enum_query_counts[enum_sig] = cur_cnt + 1
                if eff_priority == 0:
                    eff_priority = 2 if u_path in seen_crawl_paths else 0
                    seen_crawl_paths.add(u_path)
            if key in queued:
                entry = queued[key]
                if fields not in entry["fields"]:
                    entry["fields"].append(fields)
                if eff_priority < entry["priority"]:
                    entry.update(priority=eff_priority, source=source)
                    queues[eff_priority].append(key)
                return
            queued[key] = {"url": url, "source": source, "priority": eff_priority, "fields": [fields]}
            queues[eff_priority].append(key)

        def declare(rec, priority=3):
            path, source = rec["declared_path"], (rec.get("from") or base)
            if not (target := _endpoint_url(source, path)):
                return
            fields = _merge_form_extras(
                _endpoint_fields(path, source, rec.get("method", "GET"), rec.get("body_params") or (), source_group=rec.get("source_group"), group_order=rec.get("group_order")),
                {k: rec[k] for k in ("query_params", "request_content_type", "has_file_input", "file_fields", "form_page", "form_defaults", "accepts_xml") if k in rec},
            )
            if (key := (fields["method"], target, path)) in declared_seen:
                if not fields["template"]:
                    enqueue(target, source, priority, fields)
                return
            declared_seen.add(key)
            decl = dict(fields, url=target)
            declarations.append(decl)
            if fields["template"]:
                pending_templates.append(decl)
                if (m := _PLACEHOLDER_RE.search(path)) and (parent := contracts.url_path(path[: m.start()]).rstrip("/")):
                    enqueue(parent, source, 2)
            else:
                enqueue(target, source, priority, fields)

        def bind_pending(allow_group_fallback=False):
            for rec in pending_templates:
                if (tkey := (rec["method"], rec["declared_path"], rec["from"])) in bound_templates:
                    continue
                paths, used_basis = [rec["declared_path"]], None
                while paths and any(_PLACEHOLDER_RE.search(p) for p in paths):
                    expanded = []
                    for path in paths:
                        if not (match := _PLACEHOLDER_RE.search(path)):
                            expanded.append(path)
                            continue
                        name, parent = next(g for g in match.groups() if g), contracts.url_path(path[: match.start()]).rstrip("/")
                        if parent and (pu := _discovery_url(rec["from"], parent)) and ("GET", pu) not in fetched:
                            enqueue(parent, rec["from"], 2)
                        cands, basis = _binding_value_with_basis(name, parent, ids, declarations, template_rec=rec, fetched=fetched, allow_group_fallback=allow_group_fallback)
                        used_basis = used_basis or basis
                        expanded.extend(_PLACEHOLDER_RE.sub(lambda m: urllib.parse.quote(val, safe="") if next(g for g in m.groups() if g) == name else m.group(0), path) for val in cands)
                    paths = list(dict.fromkeys(expanded))
                for path in paths:
                    if (url := _endpoint_url(rec["from"], path)) and (bkey := (rec["method"], url, rec["declared_path"], rec["from"])) not in bound_seen:
                        bound_seen.add(bkey)
                        bound_templates.add(tkey)
                        enqueue(path, rec["from"], 3, {**{k: v for k, v in rec.items() if k != "url"}, "template": False, **({"binding_basis": used_basis} if used_basis else {})})

        if location := session_data.get("location_hint"):
            enqueue(location, login_url or base, 0)
        if auth._ssr_html_verify_enabled() and isinstance(proof, dict) and proof.get("url"):
            enqueue(proof["url"], login_url or base, 0)
        enqueue(base, base, 0)
        for page in pages.get("pages", []):
            enqueue(page["url"], page.get("from") or base)
        for page in pages.get("bodies", {}):
            enqueue(page, base)
        for script in pages.get("scripts", []):
            enqueue(script["url"], script.get("from") or base, 1)
        for rec in records:
            u = rec.get("url") or ""
            if _status_and_body(rec)[0] == 200 and (contracts.url_path(u).endswith(".js") or "javascript" in rec.get("content_type", "").lower()):
                enqueue(u, rec.get("from") or base, 1)
            if rec.get("declared_path"):
                declare(rec)
            elif (rec.get("method") or "GET").upper() in SAFE_METHODS and not rec.get("template"):
                declare(_endpoint_fields(u, rec.get("from") or base, rec.get("method") or "GET"))

        crawl_budget = AUTH_CRAWL_BUDGET

        def _drain_crawl():
            nonlocal crawl_budget
            while queued and crawl_budget > 0:
                key = None
                for prio, q in enumerate(queues):
                    while q and (q[0] not in queued or queued[q[0]]["priority"] != prio):
                        q.popleft()
                    if q:
                        key = q.popleft()
                        break
                entry = queued.pop(key)
                url, source, crawl_budget, written_refs = entry["url"], entry["source"], crawl_budget - 1, []

                def audit(fetch_url, st, ln, nt, **metadata):
                    meta_m = str(metadata.get("method") or "").upper()
                    entry_m = str((entry["fields"][0].get("method") if entry["fields"] else "") or "GET").upper()
                    if meta_m and meta_m != entry_m:
                        write_rec(fetch_url, st, ln, nt, **metadata)
                    else:
                        for f_item in entry["fields"]:
                            if ref := write_rec(fetch_url, st, ln, nt, **dict(metadata, **f_item)):
                                written_refs.append((f_item, ref))

                status, headers, body = _fetch_discovery(url, audit, f"认证后重爬，引用来自 {source}", session=session, headers=auth_headers,
                                                         endpoint=entry["fields"][0], retain_audit_body=True, verified_identity=True,
                                                         expected_origin=origin, bound_route=_is_bound_template_route(entry["fields"]))
                fetched[key] = (status, headers, body)
                if status in (301, 302, 303, 307, 308) and headers.get("Location"):
                    enqueue(headers["Location"], url, entry["priority"], _endpoint_fields(headers["Location"], url, key[0]))
                if status is None or not 200 <= status < 300 or is_attachment(headers):
                    continue
                parent_ref = next(
                    (ref for f, ref in written_refs if isinstance(f, dict) and _PLACEHOLDER_RE.search(str(f.get("declared_path") or ""))),
                    next((ref for f, ref in written_refs if isinstance(f, dict) and f.get("declared_path")), written_refs[0][1] if written_refs else None),
                )
                changed, decl_cnt = _collect_ids(body, url, ids, identity, from_log=parent_ref), len(declarations)
                ctype_low, u_path, source_body = headers.get("Content-Type", "").lower(), contracts.url_path(url), body
                if "html" in ctype_low or body.lstrip().startswith("<"):
                    surf = _extract_html_surface(body, url, filter_vendor_inline=False)
                    source_body = surf["source_text"]
                    for _act_u, _raw_ref, rel_ref, f_m, f_ext in surf["form_targets"]:
                        declare(_merge_form_extras(_endpoint_fields(rel_ref, url, f_m), f_ext), 0)
                    for kind, ref in surf["refs"]:
                        declare(_endpoint_fields(ref, url, "GET"), 1 if kind == "scripts" else 0)
                    for c_ep in surf["comment_endpoints"]:
                        declare(c_ep)
                if ("javascript" in ctype_low or u_path.lower().endswith((".js", ".mjs", ".map"))) and body:
                    sb = pages.setdefault("script_bodies", {})
                    if url not in sb and len(sb) < 40:
                        sb[url] = body[:200_000]
                dm = _DETAIL_PATH_RE.match(u_path)
                has_file_meta = bool(dm and dm.group(1).lower() in _DETAIL_EXCLUDED_COLLECTIONS)
                if dm and not has_file_meta:
                    try:
                        has_file_meta = isinstance(pd := json.loads(body), dict) and _contains_forbidden_detail_key(pd)
                    except (ValueError, TypeError):
                        pass
                if _PARENT_LIST_PATH_RE.match(u_path):
                    for row in (_eligible_parent_list("GET", url, status, body.encode("utf-8"), content_disposition=header_value(headers, "Content-Disposition")) or ()):
                        for ukey in _PARENT_LIST_URL_KEYS:
                            if ukey in row:
                                declare(_endpoint_fields(row[ukey], url, "GET"))
                elif not has_file_meta and ("javascript" in ctype_low or "html" in ctype_low or _pageish(url)):
                    for f_ep in _source_endpoints(source_body, url):
                        declare(f_ep)
                    for m_js in _JS_REF_RE.finditer(body):
                        enqueue(m_js.group(1), url, 1)
                if changed or len(declarations) != decl_cnt:
                    bind_pending(allow_group_fallback=False)

        _drain_crawl()
        bind_pending(allow_group_fallback=True)
        if queued and crawl_budget > 0:
            _drain_crawl()
        for entry in queued.values():
            write_rec(entry["url"], None, 0, f"{AUTH_BUDGET_EXHAUSTED_NOTE} · 引用来自 {entry['source']}", **entry["fields"][0])
        for rec in pending_templates:
            if (rec["method"], rec["declared_path"], rec["from"]) not in bound_templates:
                write_rec(rec["url"], None, 0, "无依据绑定 · 模板缺少可关联的标识符", **{k: v for k, v in rec.items() if k != "url"})
        state._atomic_write(ids_path, json.dumps({"version": 2, "buckets": ids}, ensure_ascii=False, indent=2) + "\n")
        session.close()
    return context

def _scope_ports_from_meta(meta):
    out = []
    for x in ((meta.get("config") or {}).get("scope_ports") if isinstance(meta, dict) else None) or ():
        try:
            p = int(x)
        except (TypeError, ValueError):
            continue
        if 1 <= p <= 65535 and p not in out:
            out.append(p)
    return out or None

_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]{1,240})\s*</loc>", re.I)
_ACCOUNT_RECOVERY_POST_PATHS = ("/reset", "/reset/confirm", "/forgot-password", "/password/reset", "/password/forgot", "/auth/reset", "/api/reset", "/api/auth/reset")
_PROFILE_ROOT_RE = re.compile(r"^/(?:profile|account|settings)$", re.I)
_PROFILE_SUB_POST_SUFFIXES = ("/email", "/password")
_UNSAFE_POST_PROBE_SEG_RE = re.compile(r"(?:^|/)(?:delete|remove|destroy|drop|purge|truncate|logout|signout|revoke|cancel|transfer|pay|approve|settle|release)(?:/|$)", re.I)

def _exposure_pass(base, write_rec, page_seeds, *, catchall_baseline=None):
    discovered, origin = [], _normalize_origin(base)
    norm_catchall_bl, default_sm_url = _normalize_catchall_non2xx_baseline(catchall_baseline), base.rstrip("/") + "/sitemap.xml"
    sitemap_urls, declared_sitemaps = [default_sm_url], set()

    def _exp_writer(is_blind: bool):
        return lambda u, st, ln, nt, **kw: (
            (None if is_blind else write_rec(u, st, ln, nt, **dict(kw, catchall_non2xx=True)))
            if _matches_catchall_non2xx_baseline(st, ln, norm_catchall_bl) else write_rec(u, st, ln, nt, **kw)
        )

    st, _, body = _fetch_discovery(base.rstrip("/") + "/robots.txt", _exp_writer(True), "暴露面采集（robots.txt）", endpoint=_endpoint_fields("/robots.txt", base))
    if st == 200 and body:
        for ln in body.splitlines():
            if ":" in ln:
                k, _, v = ln.partition(":")
                kl, val = k.strip().lower(), v.strip()
                if kl in ("disallow", "allow") and val.startswith("/") and "*" not in val and (clean := val.rstrip("$")) not in ("", "/"):
                    if (full := _discovery_url(base + "/", clean)) and _normalize_origin(full) == origin:
                        discovered.append(full)
                elif kl == "sitemap" and (full := _discovery_url(base + "/", val)) and _normalize_origin(full) == origin:
                    declared_sitemaps.add(full)
                    if full not in sitemap_urls:
                        sitemap_urls.append(full)
    for sm_url in sitemap_urls[:3]:
        st2, _, body2 = _fetch_discovery(sm_url, _exp_writer(sm_url == default_sm_url and sm_url not in declared_sitemaps),
                                         "暴露面采集（sitemap）", endpoint=_endpoint_fields(contracts.url_path(sm_url), base))
        if st2 == 200 and body2:
            discovered.extend(full for loc in _SITEMAP_LOC_RE.findall(body2)[:60] if (full := _discovery_url(base + "/", loc.strip())) and _normalize_origin(full) == origin)
    seen_seeds, added = {s["url"] if isinstance(s, dict) else s for s in page_seeds}, 0
    for u in list(dict.fromkeys(discovered))[:40]:
        if u not in seen_seeds:
            seen_seeds.add(u)
            page_seeds.append(u)
            added += 1
    return added

def _probe_post_only_routes(base, seen_paths, js_get_paths, write_rec):
    if os.environ.get("FX_L0_POST_ROUTE_PROBE", "1") == "0" or not (origin := _normalize_origin(base)):
        return 0
    import tools as _tools
    breaker, anon_sess = rate_breaker.current_breaker(), pathscan.requests.Session()
    anon_sess.trust_env = False

    def _anon_empty_post(path):
        url = base.rstrip("/") + path
        if not auth._urllib3_origin_matches(url, origin):
            return None, "", 0, ""
        try:
            _tools.check_scope(url)
        except Exception:  # noqa: BLE001
            return None, "", 0, ""
        lease = breaker.acquire(url) if breaker else None
        if breaker and lease is None:
            return None, "", 0, ""
        try:
            resp = anon_sess.post(url, data=b"", headers=dict(pathscan._UA), timeout=5, allow_redirects=False, verify=False)
            if breaker and not lease.settled:
                breaker.record_response(lease, resp.status_code, resp.headers)
            raw = resp.content or b""
            return resp.status_code, (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower(), len(raw), raw[:512].decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            if breaker and lease is not None:
                breaker.record_error(lease, exc)
            return None, "", 0, ""
        finally:
            if breaker and lease is not None:
                breaker.release_if_unsettled(lease)

    try:
        nonce = uuid.uuid4().hex[:10]
        baselines = [(st, ct, ln) for i in range(2) if isinstance((row := _anon_empty_post(f"/zz-post-{nonce}-{i}"))[0], int) for st, ct, ln, _ in (row,)]
        if not baselines:
            return 0
        cands = list(_ACCOUNT_RECOVERY_POST_PATHS)
        for sp in list(seen_paths):
            if _PROFILE_ROOT_RE.match(sp_clean := str(sp or "").rstrip("/")):
                cands.extend(sp_clean + suf for suf in _PROFILE_SUB_POST_SUFFIXES)
        cands.extend([jp for jp in sorted(js_get_paths or ()) if jp not in seen_paths and not _UNSAFE_POST_PROBE_SEG_RE.search(jp)][:24])
        found = 0
        for path in dict.fromkeys(cands):
            st, ct, ln, bh = _anon_empty_post(path)
            if not isinstance(st, int) or st in (405, 501, 429, 503) or st >= 500 or any(bs == st and abs(bln - ln) <= 16 and (not bct or bct == ct) for bs, bct, bln in baselines):
                continue
            if st == 404:
                if any(bct == "application/json" for _, bct, _ in baselines) or ct != "application/json":
                    continue
                try:
                    jobj = json.loads(bh)
                except (ValueError, TypeError):
                    continue
                if not (isinstance(jobj, dict) and any(k in jobj for k in ("error", "message", "detail", "reason"))):
                    continue
            elif st in (200, 201, 202, 204) and any(bs == st for bs, _, _ in baselines):
                continue
            write_rec(base.rstrip("/") + path, (st if st != 404 else None), ln,
                      f"匿名空体 POST 路由存在性探测命中（HTTP {st}，与不存在路径基线可区分，待 L2 执行）",
                      method="POST", declared_path=path, content_type=ct, json_like=(ct == "application/json"))
            found += 1
        return found
    finally:
        anon_sess.close()

def _harness_pathscan(meta, log_path, crawl=None, scope_wildcard=False, scope_ports=None):
    base, scope = str(meta.get("target") or "").rstrip("/"), (meta.get("scope") or [])
    if not base:
        return 0
    try:
        import pathscan as _ps
        import tools as _tools
    except Exception as e:  # noqa: BLE001
        print(f"  ⚠️ harness 预扫不可用：{e}")
        return 0
    scope_ports = scope_ports if scope_ports is not None else _scope_ports_from_meta(meta)
    _tools.set_scope(scope, ports=scope_ports, wildcard=scope_wildcard)
    prev_wl = getattr(_ps, "WORDLIST_PATH", None)
    if os.path.isfile(HOT_WORDLIST):
        _ps.WORDLIST_PATH = HOT_WORDLIST
    written, seen_paths = 0, set()

    def _on_write(u):
        nonlocal written
        seen_paths.add(urllib.parse.urlsplit(str(u or "")).path or str(u or ""))
        written += 1

    _write_rec = _make_http_log_writer(log_path, on_write=_on_write)

    def _emit(res, tag):
        if isinstance(res, dict) and not res.get("error"):
            for status, items in (res.get("hits") or {}).items():
                for path, length in items:
                    if path not in seen_paths:
                        st_num = 500 if status == "5xx-confirmed" else (int(status) if str(status).isdigit() else None)
                        _write_rec(base + path, st_num, length, f"harness 预扫（{tag}）" + (" · GET 5xx 但 POST 可区分，疑似 POST-only 端点" if status == "5xx-confirmed" else ""))

    try:
        try:
            r1 = _enumeration_pathscan({"base_url": base, "max_paths": int(os.environ.get("FX_L0_PATHS", "500")), "no_trim": True})
        except Exception as e:  # noqa: BLE001
            print(f"  ⚠️ Pass1 失败：{type(e).__name__}: {e}")
            return 0
        _emit(r1, "Pass1 根路径")
        print(f"  + Pass1 根路径：{written} 个端点")
        found_301 = [path.rstrip("/") + "/" for st, items in (r1.get("hits") or {}).items() if st == "301" for path, _ in items if (seg := path.rstrip("/").rsplit("/", 1)[-1]) and "." not in seg]
        all_dirs = list(dict.fromkeys(list(SEED_DIRS) + [d for d in found_301 if d not in SEED_DIRS]))
        dirs, unsolved_dirs = all_dirs[:8], set(all_dirs[8:])
        print("  · Pass2 待下钻目录: %s" % ", ".join(dirs))
        words = []
        try:
            with open(_ps.WORDLIST_PATH, encoding="utf-8") as wf:
                words = [l.strip() for l in wf if l.strip()][:DIR_PER_WORD]
        except Exception:  # noqa: BLE001
            pass
        breaker, drilled_dirs = rate_breaker.current_breaker(), set(dirs)
        for d in dirs:
            if breaker and not breaker.can_attempt(base + d)[0]:
                unsolved_dirs.add(d)
                continue
            try:
                r2 = _enumeration_pathscan({"base_url": base, "paths": list(dict.fromkeys(p for w in words for p in (_join(d, w), _with_slash(_join(d, w))) if p)), "no_trim": True})
            except Exception:  # noqa: BLE001
                unsolved_dirs.add(d)
                continue
            before = written
            _emit(r2, f"Pass2 下钻 {d}")
            for st2, items2 in (r2.get("hits") or {}).items() if isinstance(r2, dict) else ():
                if st2 == "301":
                    for p2, _ in items2 or ():
                        if (seg2 := str(p2 or "").rstrip("/").rsplit("/", 1)[-1]) and "." not in seg2 and (sub_d := str(p2).rstrip("/") + "/") not in drilled_dirs:
                            unsolved_dirs.add(sub_d)
            if written > before:
                print(f"  + Pass2 {d}：新增 {written - before} 个端点")
    finally:
        if prev_wl is not None:
            _ps.WORDLIST_PATH = prev_wl

    catchall_bl = _normalize_catchall_non2xx_baseline(r1.get("baseline") if isinstance(r1, dict) else None)
    if crawl is not None and catchall_bl:
        crawl["catchall_non2xx_baseline"] = [[s, ln] for s, ln in catchall_bl]
    page_seeds = [s for s in dict.fromkeys([str(meta.get("target") or "").strip(), urllib.parse.urljoin(base + "/", "/")]) if s]
    page_seeds.extend(urllib.parse.urljoin(base + "/", path) for items in (r1.get("hits") or {}).values() for path, _ in items if _pageish(path))
    try:
        if n_exp := _exposure_pass(base, _write_rec, page_seeds, catchall_baseline=catchall_bl):
            print(f"  + 暴露面采集（robots/sitemap）：新增 {n_exp} 个候选入口")
    except Exception as e:  # noqa: BLE001
        print(f"  ⚠️ 暴露面采集失败（不影响主流程）：{type(e).__name__}: {e}")
    pages = {"scripts": []}
    try:
        pages = _page_pass(base, scope, page_seeds, _write_rec, PAGE_BUDGET, wildcard=scope_wildcard, scope_ports=scope_ports)
    except Exception as e:  # noqa: BLE001
        print(f"  ⚠️ 页面遍历失败（不影响主流程）：{type(e).__name__}: {e}")
    js_known, js_get_paths = set(seen_paths), set()
    try:
        if n3 := _ingest_crawl_pages_and_scripts(base, js_known, _write_rec, crawl, pages=pages, not_found_get_paths=js_get_paths, catchall_baseline=catchall_bl):
            print(f"  + Pass3 JS bundle：新增 {n3} 个端点")
    except Exception as e:  # noqa: BLE001
        print(f"  ⚠️ Pass3 JS 提取失败（不影响主流程）：{type(e).__name__}: {e}")
    try:
        if n_post := _probe_post_only_routes(base, seen_paths, js_get_paths, _write_rec):
            print(f"  + Pass3.5 匿名空体 POST 路由存在性探测：新增 {n_post} 个写端点")
    except Exception as e:  # noqa: BLE001
        print(f"  ⚠️ POST 路由存在性探测失败（不影响主流程）：{type(e).__name__}: {e}")
    if crawl is not None:
        crawl.update(pages)
        crawl["pathscan_stats"] = {
            "valid_html_pages": len(pages.get("bodies") or {}),
            "unsolved_dirs_count": len(unsolved_dirs) + sum(1 for p in (pages.get("pages") or ()) if isinstance(p, dict) and p.get("budget_skipped")),
        }
    try:
        if n4 := _param_pass(base, log_path):
            print(f"  + Pass4 参数名：发现 {n4} 个端点的参数名")
    except Exception as e:  # noqa: BLE001
        print(f"  ⚠️ Pass4 参数名发现失败（不影响主流程）：{type(e).__name__}: {e}")
    try:
        rundir_p5 = os.path.abspath(os.path.join(os.path.dirname(log_path), ".."))
        hdr_info = _header_audit_details(base, rundir=rundir_p5)
        if hdr := hdr_info["missing_or_weak"]:
            print(f"  + Pass5 响应头审计：缺失/弱配置 {len(hdr)} 项 → {', '.join(hdr[:5])}")
        if hdr or hdr_info.get("set_cookie_pointers") or hdr_info.get("set_cookies") or hdr_info["server"] or hdr_info["x_powered_by"]:
            try:
                state._atomic_write(os.path.join(rundir_p5, "l0_headers.json"), json.dumps(hdr_info, ensure_ascii=False, indent=1) + "\n")
            except Exception:  # noqa: BLE001
                pass
    except Exception as e:  # noqa: BLE001
        print(f"  ⚠️ Pass5 响应头审计失败（不影响主流程）：{type(e).__name__}: {e}")
    print(f"  + harness 预扫完成：共 {written} 个端点")
    return written

_SEC_HEADERS = ("x-frame-options", "content-security-policy", "x-content-type-options", "referrer-policy", "strict-transport-security", "permissions-policy")

def _write_l0_http_cookie_record(rundir, *, url, method, identity, status, raw_set_cookies, issued_at=None):
    if not rundir or not raw_set_cookies:
        return None
    sanitized, cookie_names = [], []
    for raw in raw_set_cookies:
        for single in (auth._split_set_cookie_values(raw) if isinstance(raw, str) and raw.strip() else ()):
            if clean := auth.sanitize_set_cookie_header(single):
                sanitized.append(clean)
                first = clean.split(";", 1)[0]
                if "=" in first and (cname := first.split("=", 1)[0].strip()) and cname not in cookie_names:
                    cookie_names.append(cname)
    if not sanitized:
        return None
    jsonl_path = os.path.join(rundir, "l0_http", "set_cookie.jsonl")
    next_ln = 1
    if os.path.isfile(jsonl_path):
        try:
            with open(jsonl_path, encoding="utf-8") as fh:
                next_ln = sum(1 for _ in fh) + 1
        except OSError:
            next_ln = 1
    record = {
        "url": str(url or ""), "method": str(method or "GET").upper(), "identity": str(identity or "anonymous"),
        "scheme": (urllib.parse.urlsplit(str(url or "")).scheme or "http").lower(),
        "status": int(status) if type(status) is int else status,
        "set_cookie": sanitized, "issued_at": str(issued_at or state.now()), "pointer": f"l0_http/set_cookie.jsonl#L{next_ln}",
    }
    try:
        _, lineno = _append_jsonl(rundir, jsonl_path, record)
    except OSError:
        return None
    if not lineno:
        return None
    return {"pointer": f"l0_http/set_cookie.jsonl#L{lineno}", "url": record["url"], "method": record["method"],
            "identity": record["identity"], "scheme": record["scheme"], "status": record["status"], "cookie_names": cookie_names}

def _extract_raw_set_cookies(response):
    raw_sc, raw_hdrs = [], getattr(getattr(response, "raw", None), "headers", None)
    if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
        for item in raw_hdrs.getlist("Set-Cookie") or ():
            raw_sc.extend(auth._split_set_cookie_values(item))
    elif getattr(response, "headers", None) and response.headers.get("Set-Cookie"):
        raw_sc.extend(auth._split_set_cookie_values(response.headers.get("Set-Cookie")))
    return [x for x in raw_sc if isinstance(x, str) and x.strip()]

def _header_audit_details(base, rundir=None):
    import pathscan as _ps
    import tools as _tools
    empty = {"missing_or_weak": [], "base": base, "set_cookies": [], "weak_cookies": [], "set_cookie_pointers": [], "server": "", "x_powered_by": ""}
    cookie_pointers = []
    try:
        url = base.rstrip("/") + "/"
        for _ in range(31):
            _tools.check_scope(url)
            r = _ps.requests.get(url, headers=_ps._UA, timeout=10, verify=False, allow_redirects=False)
            if (hop_sc := _extract_raw_set_cookies(r)) and rundir:
                if ptr := _write_l0_http_cookie_record(rundir, url=url, method="GET", identity="anonymous", status=r.status_code, raw_set_cookies=hop_sc):
                    cookie_pointers.append(ptr)
                try:
                    sc_shapes, src_ref = [], str((ptr or {}).get("pointer") or "")
                    for raw_item in hop_sc:
                        for single in auth._split_set_cookie_values(raw_item):
                            if "=" in (first_kv := single.split(";", 1)[0].strip()):
                                cn, cv = [x.strip() for x in first_kv.split("=", 1)]
                                if (cshape := state.classify_state_cookie_shape(cn, cv, source_ref=src_ref)) is not None:
                                    sc_shapes.append(cshape)
                    if sc_shapes:
                        state.update_site_blackboard(rundir, url, {"state_cookies": sc_shapes})
                except Exception:  # noqa: BLE001
                    pass
            if r.status_code not in (301, 302, 303, 307, 308) or not r.headers.get("Location") or not (next_url := _discovery_url(url, r.headers["Location"])):
                break
            url = next_url
    except Exception:  # noqa: BLE001
        return empty
    low = {k.lower(): v for k, v in (r.headers or {}).items()}
    missing, weak = [h for h in _SEC_HEADERS if h not in low], []
    xfo = (low.get("x-frame-options") or "").strip()
    if not xfo:
        if "x-frame-options" not in missing:
            missing.append("x-frame-options")
    elif xfo.upper().startswith("ALLOW-FROM") or xfo.upper() not in ("DENY", "SAMEORIGIN"):
        weak.append("x-frame-options")
    csp = (low.get("content-security-policy") or "").strip()
    if "content-security-policy" in low and not csp and "content-security-policy" not in missing:
        missing.append("content-security-policy")
    if csp and any(tok in re.sub(r"https?://\S+", "", csp).lower() for tok in ("unsafe-inline", "unsafe-eval")):
        weak.append("content-security-policy")
    sensitive_hdrs = {"set-cookie", "authorization", "www-authenticate", "proxy-authenticate", "x-csrf-token", "x-xsrf-token", "x-auth-token", "x-api-key"}
    custom_headers, hint_routes = {}, []
    for hk, hv in (r.headers or {}).items():
        hkl, hvs = str(hk or "").strip().lower(), str(hv or "").strip()
        if hkl and hvs and hkl not in sensitive_hdrs and not any(tok in hkl for tok in ("cookie", "token", "secret", "auth", "key")):
            if hkl.startswith("x-") or hkl in ("via", "link", "allow"):
                custom_headers[hkl] = hvs[:200]
                if hkl == "link":
                    hint_routes.extend(lm for lm in re.findall(r"<(/[^>\s]{1,160})>", hvs) if lm not in hint_routes)
    return {
        "missing_or_weak": missing + weak, "base": base, "set_cookies": [], "weak_cookies": [],
        "set_cookie_pointers": cookie_pointers, "server": str(low.get("server") or "").strip(),
        "x_powered_by": str(low.get("x-powered-by") or "").strip(), "custom_headers": custom_headers, "hint_routes": hint_routes,
    }

def _header_audit(base):
    return _header_audit_details(base)["missing_or_weak"]

def _param_pass(base, log_path, limit=120):
    if not os.path.isfile(log_path):
        return 0
    recs = [r for _, r in state.read_jsonl_with_lineno(log_path) if r.get("tool") == "http_request"]
    found = {}
    for r in recs[:limit]:
        if not (url := str(r.get("url") or "")) or _PLACEHOLDER_RE.search(url):
            continue
        try:
            import tools as _tools
            req_url = url
            for _ in range(31):
                resp, outcome, _ = pathscan._checked_response(req_url, scope_check=_tools.check_scope, breaker=rate_breaker.current_breaker(), timeout=8)
                if resp is None or outcome or resp.status_code not in (301, 302, 303, 307, 308) or not resp.headers.get("Location") or not (next_url := _discovery_url(req_url, resp.headers["Location"])):
                    break
                req_url = next_url
            if resp is not None and not outcome and not is_attachment(resp.headers) and (names := _params_from_error(resp.text[:4000])):
                found[url] = names
        except Exception:  # noqa: BLE001
            continue
    if not found:
        return 0
    try:
        out = []
        with open(log_path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except Exception:  # noqa: BLE001
                    out.append(line.rstrip("\n"))
                    continue
                if isinstance(r, dict) and str(r.get("url") or "") in found:
                    r["params"] = found[str(r.get("url") or "")]
                out.append(json.dumps(r, ensure_ascii=False))
        state._atomic_write(log_path, "\n".join(out) + "\n")
    except Exception:  # noqa: BLE001
        pass
    return len(found)

def _page_leads(records, base):
    leads = {}
    for rec in records:
        if not isinstance(rec, dict) or rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        source = rec.get("url") or base
        refs, (status, _, body, _) = [source], _status_and_body(rec)
        if isinstance(status, int) and 200 <= status < 400 and body:
            eff_orig = _normalize_origin(str(source or "")) or _normalize_origin(str(base or ""))
            refs.extend(contracts.paths_from_value(body, allowed_origin=eff_orig))
            refs.extend(_autoindex_links(body, source))
        for ref in refs:
            if not _PLACEHOLDER_RE.search(urllib.parse.unquote(ref)) and (url := _discovery_url(source, ref)) and _pageish(url):
                leads.setdefault(url, {"url": url, "from": source})
    return leads

def _scope_wildcard_from_meta(meta):
    return bool(((meta or {}).get("config") or {}).get("scope_wildcard"))

_CL_METHOD_ARROW_RE = re.compile(r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*→")
_CL_METHOD_PAREN_RE = re.compile(r"[（(]\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*[）)]")
_WRITE_ONLY_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

def _extract_checklist_method(entry, *, return_explicit=False):
    if isinstance(entry, dict) and entry.get("method"):
        m = str(entry["method"]).upper()
        return (m, True) if return_explicit else m
    text = str((entry or {}).get("reason") or (entry or {}).get("why") or "")
    for rx in (_CL_METHOD_ARROW_RE, _CL_METHOD_PAREN_RE):
        if m := rx.search(text):
            return (m.group(1).upper(), True) if return_explicit else m.group(1).upper()
    return ("GET", False) if return_explicit else "GET"

_RESERVED_LLM_PORTS = frozenset({11434, 11435})
_OIDC_EXTRA_URL_RE = re.compile(r"(?:openid-connect|/realms/|/oauth2?/|/authorize)", re.I)

def associated_oidc_enabled() -> bool:
    return os.environ.get("FX_OIDC_ASSOCIATED_IDP", "1").strip() != "0"

def _hostname_matches_scope(host: str, scope_hosts, *, wildcard: bool = False) -> bool:
    if not (h := str(host or "").strip().lower().rstrip(".")):
        return False
    for pat_raw in scope_hosts or ():
        if isinstance(pat_raw, str) and (pat := pat_raw.strip().lower().rstrip(".")):
            if (pat.startswith("*.") and wildcard and h.endswith(pat[1:]) and h != pat[2:]) or (not pat.startswith("*.") and h == pat):
                return True
    return False

def is_authorized_associated_idp_url(url: str, target_origin: str, *, scope_hosts=(), scope_ports=None, scope_wildcard: bool = False) -> bool:
    if not isinstance(url, str) or not (raw := url.strip()) or any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in raw):
        return False
    try:
        sp = urllib.parse.urlsplit(raw)
        port = sp.port
    except ValueError:
        return False
    if sp.scheme.lower() not in ("http", "https") or not sp.hostname or sp.username is not None or sp.password is not None or "@" in (sp.netloc or ""):
        return False
    eff_port = port if port is not None else (443 if sp.scheme.lower() == "https" else 80)
    if not (1 <= eff_port <= 65535) or eff_port in _RESERVED_LLM_PORTS:
        return False
    norm_orig = _normalize_origin(target_origin)
    if norm_orig and _normalize_origin(raw) == norm_orig:
        return True
    if not associated_oidc_enabled():
        return False
    eff_hosts = [h for h in (scope_hosts or ()) if isinstance(h, str) and h.strip()]
    if not eff_hosts and norm_orig and (t_host := urllib.parse.urlsplit(norm_orig).hostname):
        eff_hosts = [t_host]
    if not _hostname_matches_scope(sp.hostname, eff_hosts, wildcard=bool(scope_wildcard)):
        return False
    if scope_ports:
        allowed_ports = set()
        for p in scope_ports:
            if not isinstance(p, bool):
                try:
                    allowed_ports.add(int(p))
                except (TypeError, ValueError):
                    pass
        if allowed_ports and eff_port not in allowed_ports:
            return False
    return True

def _normalize_oidc_issuer_base(raw_url: str) -> str:
    try:
        sp = urllib.parse.urlsplit(str(raw_url or "").strip())
    except ValueError:
        return ""
    if sp.scheme.lower() not in ("http", "https") or not sp.netloc:
        return ""
    path = (sp.path or "").rstrip("/")
    for rx in (r"/\.well-known/.*\Z", r"/protocol/openid-connect/.*\Z", r"/oauth2?/(?:authorize|token|userinfo).*\Z", r"/connect/(?:authorize|token|userinfo).*\Z", r"/sso/authorize.*\Z"):
        path = re.sub(rx, "", path, flags=re.I)
    return urllib.parse.urlunsplit((sp.scheme.lower(), sp.netloc.lower(), path.rstrip("/"), "", ""))

def discover_oidc_well_known(target_origin: str, request_fn, *, scope_hosts=(), scope_ports=None, scope_wildcard: bool = False, extra_issuer_urls=()) -> dict:
    if os.environ.get("FX_OAUTH_STATE_MACHINE", "1").strip() == "0" or not callable(request_fn) or not (norm_orig := _normalize_origin(target_origin)):
        return {"endpoints": [], "config": {}}
    raw_path = contracts.url_path(str(target_origin or "")).rstrip("/")
    issuer_bases = [norm_orig.rstrip("/")]
    if raw_path and raw_path != "/" and not raw_path.startswith("/.well-known"):
        issuer_bases.insert(0, norm_orig.rstrip("/") + raw_path)
    scope_kw = {"scope_hosts": scope_hosts, "scope_ports": scope_ports, "scope_wildcard": scope_wildcard}
    if associated_oidc_enabled() and extra_issuer_urls:
        added_extra = 0
        for raw_eu in extra_issuer_urls:
            if added_extra < 3 and is_authorized_associated_idp_url(str(raw_eu or ""), norm_orig, **scope_kw) and (cand_base := _normalize_oidc_issuer_base(str(raw_eu or ""))) and cand_base not in issuer_bases:
                issuer_bases.append(cand_base)
                added_extra += 1
    out_eps, seen_u, cfg_summary = [], set(), {}
    oidc_fields = (
        ("authorization_endpoint", "GET", ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method"], "OIDC 授权端点"),
        ("token_endpoint", "POST", [], "OIDC 令牌端点"),
        ("userinfo_endpoint", "GET", [], "OIDC 用户信息端点"),
    )
    for base_prefix in issuer_bases:
        base_is_assoc, found_on_base = (_normalize_origin(base_prefix) != norm_orig), False
        for wk_path in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
            wk_url = base_prefix + wk_path
            if not is_authorized_associated_idp_url(wk_url, norm_orig, **scope_kw):
                continue
            try:
                resp = request_fn("GET", wk_url, timeout=5, allow_redirects=False)
                doc = json.loads(getattr(resp, "text", "") or "") if (resp is not None and getattr(resp, "status_code", 0) == 200) else None
            except Exception:  # noqa: BLE001
                doc = None
            if not isinstance(doc, dict):
                continue
            cc_raw = doc.get("code_challenge_methods_supported")
            cc_methods = [str(m).strip() for m in (cc_raw if isinstance(cc_raw, list) else ()) if isinstance(m, str) and m.strip()]
            if cc_methods and not cfg_summary.get("code_challenge_methods_supported"):
                cfg_summary["code_challenge_methods_supported"] = cc_methods
            if isinstance(jwks_uri := doc.get("jwks_uri"), str) and is_authorized_associated_idp_url(jwks_uri, norm_orig, **scope_kw):
                cfg_summary["jwks_uri"] = jwks_uri
            for field_name, meth, qparams, note_s in oidc_fields:
                if not isinstance(raw_ep := doc.get(field_name), str) or not (ep_url := raw_ep.strip()) or not is_authorized_associated_idp_url(ep_url, norm_orig, **scope_kw) or (meth, ep_url) in seen_u:
                    continue
                seen_u.add((meth, ep_url))
                ep_orig = _normalize_origin(ep_url)
                rec = {"method": meth, "url": ep_url, "declared_path": contracts.url_path(ep_url),
                       "query_params": list(qparams), "dynamic_sources": ["oidc_discovery"], "note": note_s}
                if ep_orig != norm_orig:
                    rec.update(associated_idp_origin=ep_orig, anonymous=True)
                if field_name == "authorization_endpoint" and cc_methods:
                    rec["oidc_code_challenge_methods"] = list(cc_methods)
                out_eps.append(rec)
                found_on_base = True
            if found_on_base:
                break
        if found_on_base and not base_is_assoc and not (associated_oidc_enabled() and extra_issuer_urls):
            break
    return {"endpoints": out_eps, "config": cfg_summary}

def _prune_ghost_get_entries(entries):
    if not isinstance(entries, dict):
        return entries
    write_paths = {contracts.url_path(str((ep or {}).get("url") or p or "")) for (m, p), ep in entries.items() if str(m).upper() in _WRITE_ONLY_HTTP_METHODS}
    to_drop = []
    for key, ep in entries.items():
        if not isinstance(ep, dict):
            continue
        is_fallback, is_explicit = bool(ep.pop("_fallback_get", False)), bool(ep.pop("_explicit_method", False))
        ep.pop("_saw_non_error_status", None)
        if not write_paths or str(key[0]).upper() != "GET" or is_explicit or ep.get("status") is not None or ep.get("from_log"):
            continue
        if any(ep.get(pk) for pk in ("params", "query_params", "body_params", "path_params")):
            continue
        note_write_hint = any((m := rx.search(str(ep.get("note") or ""))) and m.group(1).upper() in _WRITE_ONLY_HTTP_METHODS for rx in (_CL_METHOD_ARROW_RE, _CL_METHOD_PAREN_RE))
        if (is_fallback or note_write_hint) and contracts.url_path(str(ep.get("url") or key[1] or "")) in write_paths:
            to_drop.append(key)
    for k in to_drop:
        entries.pop(k, None)
    return entries

_FORWARD_REC_KEYS = (
    "declared_path", "path_params", "body_params", "query_params", "dynamic_sources",
    "from", "template", "source_group", "binding_basis", "request_content_type",
    "has_file_input", "file_fields", "form_page", "form_defaults", "accepts_xml",
    "l0_response_json_keys", "js_signals", "param_types", "header_params",
    "graphql_op", "graphql_ops", "body_skeleton", "body_leaf_pointers", "unverified_shell_probe", "catchall_non2xx",
)
_HIGH_SIG_ART_RE = re.compile(
    r"(?:^|/)(?:openapi\.(?:json|ya?ml)|swagger\.json|swagger-json|api-json|api-docs\.json|"
    r"api-docs/?|v[123]/api-docs|swagger-ui-init\.m?js|swagger-initializer\.m?js|"
    r"\.env(?:\.bak|\.local|\.example)?|\.git/(?:config|HEAD|index)|source\.txt|appsettings\.json|config\.(?:json|ya?ml|bak|old)|backup\.sql)\Z", re.I,
)
_OPENAPI_SIG_RE = re.compile(r"(?:^|/)(?:openapi\.(?:json|ya?ml)|swagger\.json|swagger-json|api-json|api-docs\.json|v[123]/api-docs|swagger-ui-init\.m?js|swagger-initializer\.m?js)\Z", re.I)
_DOC_PORTAL_RE = re.compile(r"(?:^|/)(?:api-docs|swagger|swagger-ui|redoc|docs|rapidoc|scalar)/?\Z", re.I)
_PORTAL_STATIC_EXT_RE = re.compile(r"\.(?:m?js|cjs|css|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|otf|pdf|zip|gz|tar|rar|7z|mp[34]|webm|txt|xml|csv)\Z", re.I)
_PORTAL_LINK_RES = (
    re.compile(r"(?is)<(?:redoc|rapi-doc)\b[^>]*\bspec-url=[\"']([^\"']+)[\"']"),
    re.compile(r"(?is)<elements-api\b[^>]*\bapiDescriptionUrl=[\"']([^\"']+)[\"']"),
    re.compile(r"(?is)<script\b[^>]*\bsrc=[\"']([^\"']*swagger-(?:ui-init|initializer)\.m?js[^\"']*)[\"']"),
    re.compile(r"(?is)\burl\s*:\s*[\"']([^\"']*(?:openapi|swagger|api-docs|api-json)[^\"']*(?:\.(?:json|ya?ml)|-json|/v[123]/api-docs))[\"']"),
)
_GQL_PATH_RE = re.compile(r"(?:^|/)(?:graphql|gql)\Z", re.I)
_GQL_INTROSPECTION_QUERY = '{"query":"{__schema{queryType{name}mutationType{name}types{name kind fields{name args{name type{kind name ofType{kind name ofType{kind name}}}}}inputFields{name type{kind name ofType{kind name}}}}}}"}'

def _merge_log_records_into_entries(line_records, entries, log_path, *, diff_gate_on, bare_baselines, r0_query_keys, run_catchall_bl, noop_model_url_map, is_tail=False, min_lineno=0):
    body_backed = set()
    for lineno, rec in line_records:
        if lineno <= min_lineno or (not is_tail and (rec.get("event") != "tool_call" or rec.get("tool") != "http_request")):
            continue
        if not isinstance(url := rec.get("url"), str) or not url:
            continue
        status, ctype, _body, json_like = _status_and_body(rec)
        eff_url, noop_keys = url, set()
        if is_tail:
            eff_url = noop_model_url_map.get(url, url) if diff_gate_on else url
            if eff_url != url:
                try:
                    noop_keys = set(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).keys())
                except Exception:  # noqa: BLE001
                    noop_keys = set()
        elif diff_gate_on and type(rec_round := rec.get("round")) is int and rec_round >= 1:
            try:
                up = urllib.parse.urlsplit(url)
            except Exception:  # noqa: BLE001
                up = None
            if up is not None and up.query and up.scheme.lower() not in ("ws", "wss"):
                bp_key = (str(rec.get("method") or "GET").upper(), up.path or "/")
                if _is_noop_guessed_query(url, rec, bare_baselines.get(bp_key), r0_query_keys.get(bp_key)):
                    noop_keys = set(urllib.parse.parse_qs(up.query).keys())
                    eff_url = urllib.parse.urlunsplit((up.scheme, up.netloc, up.path or "/", "", ""))
                    noop_model_url_map[url] = eff_url
        k = _norm_key(rec.get("method"), eff_url)
        raw_params = (_parse_body_params(rec) + [p for p in (rec.get("params") or []) if p not in noop_keys]) if noop_keys else (_parse_params(rec) + (rec.get("params") or []))
        fwd = {kk: rec[kk] for kk in _FORWARD_REC_KEYS if kk in rec}
        if run_catchall_bl and "catchall_non2xx" not in fwd and isinstance(status, int):
            try:
                rh_obj = json.loads(rec.get("result_head") or "{}") if isinstance(rec.get("result_head"), str) else {}
            except (ValueError, TypeError):
                rh_obj = {}
            if _matches_catchall_non2xx_baseline(status, rh_obj.get("length") if isinstance(rh_obj, dict) else None, run_catchall_bl):
                fwd["catchall_non2xx"] = True
        if not is_tail and noop_keys and isinstance(fwd.get("query_params"), list):
            if clean_qp := [p for p in fwd["query_params"] if p not in noop_keys]:
                fwd["query_params"] = clean_qp
            else:
                fwd.pop("query_params", None)
        extra_kw = {}
        if is_tail:
            cur_url = (entries.get(k) or {}).get("url", k[1])
            prefer_body = _has_audit_body(rec) and bool(rec.get("observed_by")) and k not in body_backed and eff_url.startswith(("http://", "https://")) and cur_url in (k[1], eff_url)
            if prefer_body:
                body_backed.add(k)
            extra_kw = {"prefer_audit_body": prefer_body, "observed_by": rec.get("observed_by")}
        _merge(entries, k, url=eff_url, status=status, first_seen_round=rec.get("round"), from_log=f"log:{log_path}#L{lineno}",
               params=raw_params, note=rec.get("note"), content_type=ctype, json_like=json_like, **extra_kw, **fwd)
        if rec.get("method"):
            entries[k]["_explicit_method"] = True
            entries[k].pop("_fallback_get", None)

def _ingest_exposed_artifacts(rundir, base, meta, crawl, entries, log_path, write_lead_rec, scope_ports, scope_wildcard):
    import artifact_ingest as _aing
    if not (_aing.artifact_ingest_enabled() and base and (target_orig := _normalize_origin(base))):
        return

    def _git_audit_rec(url, status, length, note, **fields):
        rec = {"event": "artifact_fetch", "tool": "git_object_fetch", "method": "GET", "url": url, "round": 0, "ok": True,
               "result_head": json.dumps({"status": status, "length": length}, ensure_ascii=False), "note": note,
               **{k: fields[k] for k in ("method", "content_type", "json_like", "declared_path") if k in fields}}
        try:
            return _append_jsonl(rundir, log_path, rec)[0]
        except OSError:
            return ""

    def _git_binary_fetch(u, max_bytes):
        if _normalize_origin(u) != target_orig:
            return None, b""
        st_g, _, bd_g = _fetch_discovery(u, _git_audit_rec, "黑盒 .git 索引/对象还原（有界只读）", endpoint=_endpoint_fields(contracts.url_path(u), u), max_bytes=int(max_bytes), raw_body=True)
        bd_g = bd_g.encode("latin-1", "ignore") if isinstance(bd_g, str) else bd_g
        return st_g, (bytes(bd_g) if isinstance(bd_g, (bytes, bytearray)) else b"")

    def _absorb_summary(ing):
        for spec_ep in (list(ing.get("openapi_endpoints") or ()) + list(ing.get("routes") or ())) if isinstance(ing, dict) else ():
            if isinstance(spec_ep, dict) and spec_ep.get("url"):
                sk = _norm_key(spec_ep.get("method") or "GET", spec_ep["url"])
                _merge(
                    entries, sk, url=spec_ep["url"], declared_path=spec_ep.get("declared_path") or contracts.url_path(spec_ep["url"]),
                    query_params=spec_ep.get("query_params") or [], body_params=spec_ep.get("body_params") or [],
                    path_params=spec_ep.get("path_params") or [], request_content_type=spec_ep.get("request_content_type") or "",
                    param_types=spec_ep.get("param_types") or {}, header_params=spec_ep.get("header_params") or [],
                    form_defaults=spec_ep.get("form_defaults") or {}, body_skeleton=spec_ep.get("body_skeleton"),
                    body_leaf_pointers=spec_ep.get("body_leaf_pointers") or [], file_fields=spec_ep.get("file_fields") or [],
                    has_file_input=bool(spec_ep.get("has_file_input")), accepts_xml=bool(spec_ep.get("accepts_xml")),
                    json_like=bool(spec_ep.get("json_like", True)), template=bool(spec_ep.get("template")),
                    dynamic_sources=spec_ep.get("dynamic_sources") or ["artifact_ingest"], note=spec_ep.get("note") or "黑盒暴露产物解析发现",
                )
                entries[sk]["_explicit_method"] = True
                entries[sk].pop("_fallback_get", None)

    def _merge_gql_endpoints(gql_eps, epath, dyn_source, default_note, from_log=None):
        for gep in gql_eps or ():
            if isinstance(gep, dict) and gep.get("url"):
                gk = _norm_key("POST", gep["url"])
                _merge(entries, gk, url=gep["url"], declared_path=gep.get("declared_path") or epath, body_params=gep.get("body_params") or [],
                       request_content_type="application/json", param_types=gep.get("param_types") or {}, graphql_op=gep.get("graphql_op"),
                       body_skeleton=gep.get("body_skeleton"), body_leaf_pointers=gep.get("body_leaf_pointers") or [],
                       json_like=True, dynamic_sources=[dyn_source], from_log=from_log, note=gep.get("note") or default_note)
                entries[gk]["_explicit_method"] = True
                entries[gk].pop("_fallback_get", None)

    fetched_cnt, unprobed_portals, seen_portals, git_done_repos = 0, 0, set(), set()
    cached_scripts = crawl.get("script_bodies") if isinstance(crawl, dict) and isinstance(crawl.get("script_bodies"), dict) else {}

    def _ingest_html_portal(html_body, page_url, src_ref):
        nonlocal fetched_cnt
        if not isinstance(html_body, str) or not html_body.strip() or not page_url or _normalize_origin(page_url) != target_orig:
            return
        seen_blk = ing_blk = 0
        for sm in re.finditer(r"(?is)<script\b[^>]*>([\s\S]*?)</script>", html_body):
            if seen_blk >= 12 or ing_blk >= 4:
                break
            seen_blk += 1
            if (sblk := (sm.group(1) or "")).strip() and _OPENAPI_INLINE_RE.search(sblk[:8192]):
                ing_blk += 1
                _absorb_summary(_aing.ingest_leaked_artifact(sblk, source_url=page_url, target_origin=target_orig, rundir=rundir, source_ref=src_ref or "l0_portal_inline_openapi"))
        linked_cands, html_head = [], html_body[:262_144]
        for pre in _PORTAL_LINK_RES:
            for lm in pre.finditer(html_head):
                if (raw_ref := (lm.group(1) or "").strip()) and _normalize_origin(spec_u := urllib.parse.urljoin(page_url, raw_ref)) == target_orig:
                    if spec_u.rstrip("/") not in seen_portals and spec_u not in linked_cands:
                        linked_cands.append(spec_u)
                        if len(linked_cands) >= 2:
                            break
            if len(linked_cands) >= 2:
                break
        for spec_u in linked_cands:
            if fetched_cnt >= 16:
                break
            seen_portals.add(spec_u.rstrip("/"))
            fetched_cnt += 1
            sp_path = contracts.url_path(spec_u)
            st_sp, _, bd_sp = _fetch_discovery(spec_u, write_lead_rec, f"API 文档门户关联规范采集（{sp_path}）", endpoint=_endpoint_fields(sp_path, page_url), max_bytes=_aing.MAX_OPENAPI_DOC_BYTES)
            if st_sp == 200 and isinstance(bd_sp, str) and bd_sp.strip() and not bd_sp.lstrip().startswith("<"):
                _absorb_summary(_aing.ingest_leaked_artifact(bd_sp, source_url=spec_u, target_origin=target_orig, rundir=rundir, source_ref=src_ref or f"l0_portal_spec:{sp_path}", http_fetcher=_git_binary_fetch))

    for _ek, ev in sorted(list(entries.items()), key=lambda pair: 0 if ("/.git/" in (pl := contracts.url_path(str((pair[1] if isinstance(pair[1], dict) else {}).get("url") or "")).lower()) or _OPENAPI_SIG_RE.search(pl)) else (1 if _DOC_PORTAL_RE.search(pl) else 2)):
        if fetched_cnt >= 16:
            break
        if not isinstance(ev, dict) or not (eu := str(ev.get("url") or "")) or _normalize_origin(eu) != target_orig:
            continue
        epath, est = contracts.url_path(eu), ev.get("status")
        epath_low = epath.lower()
        git_drv = _aing._derive_git_repo_root(eu, target_orig) if "/.git/" in epath_low else None
        git_key = git_drv[0] if isinstance(git_drv, tuple) else ""
        if est == 200 and git_key and git_key in git_done_repos:
            continue
        if est == 200 and epath_low.endswith("/.git/index"):
            fetched_cnt += 1
            ggit = _aing.ingest_git_exposed_repo(eu, target_origin=target_orig, http_fetcher=_git_binary_fetch, rundir=rundir, source_ref=str(ev.get("from_log") or f"l0_git:{epath}"))
            if isinstance(ggit, dict):
                _absorb_summary(ggit)
                if git_key and isinstance(gm := ggit.get("git_ingest"), dict) and gm.get("requests_made") and not gm.get("skipped_reason"):
                    git_done_repos.add(git_key)
        elif est == 200 and _HIGH_SIG_ART_RE.search(epath):
            if isinstance(cached_js := cached_scripts.get(eu), str) and 0 < len(cached_js) < 200_000:
                st_a, bd_a = 200, cached_js
            else:
                st_a, _, bd_a = _fetch_discovery(eu, write_lead_rec, f"高信号暴露产物采集（{epath}）", endpoint=_endpoint_fields(epath, base),
                                                 max_bytes=(_aing.MAX_OPENAPI_DOC_BYTES if _OPENAPI_SIG_RE.search(epath) else 524_288))
                if not (bd_a and bd_a.lstrip().startswith("<") and epath_low.rstrip("/").endswith("api-docs")):
                    fetched_cnt += 1
            if st_a == 200 and bd_a:
                sref = str(ev.get("from_log") or f"l0_artifact:{epath}")
                if bd_a.lstrip().startswith("<"):
                    seen_portals.add(eu.rstrip("/"))
                    _ingest_html_portal(bd_a, eu, sref)
                else:
                    ing = _aing.ingest_leaked_artifact(bd_a, source_url=eu, target_origin=target_orig, rundir=rundir, source_ref=sref, http_fetcher=_git_binary_fetch)
                    _absorb_summary(ing)
                    if git_key and isinstance(gmeta := ing.get("git_ingest"), dict) and gmeta.get("requests_made") and not gmeta.get("skipped_reason"):
                        git_done_repos.add(git_key)
        elif est in (200, 400, 405) and _GQL_PATH_RE.search(epath):
            fetched_cnt += 1
            import tools as _tools
            _tools.set_scope(meta.get("scope") or [], ports=scope_ports, wildcard=scope_wildcard)
            try:
                gr = _tools._request_for("POST", eu, anonymous=True, headers={"Content-Type": "application/json"}, data=_GQL_INTROSPECTION_QUERY.encode("utf-8"), timeout=6, allow_redirects=False)
                gbody = getattr(gr, "text", "") or ""
                if getattr(gr, "status_code", 0) == 200 and "__schema" in gbody:
                    gref = write_lead_rec(eu, 200, len(gbody), "GraphQL 内省契约采集", method="POST", json_like=True, request_content_type="application/json")
                    _merge_gql_endpoints(_aing.ingest_leaked_artifact(gbody, source_url=eu, target_origin=target_orig, rundir=rundir, source_ref=gref).get("graphql_endpoints"), epath, "graphql_introspection", "GraphQL 内省契约", from_log=gref)
                elif _aing.graphql_blind_schema_enabled():
                    _merge_gql_endpoints(_aing.probe_graphql_blind_schema(eu, lambda m, u, **kw: _tools._request_for(m, u, anonymous=True, **kw), max_probes=10), epath, "graphql_blind_schema", "GraphQL 盲 Schema 契约")
            except Exception:  # noqa: BLE001
                pass
        elif (est == 200 and str(ev.get("method") or "GET").upper() == "GET" and eu.rstrip("/") not in seen_portals
              and (_DOC_PORTAL_RE.search(epath) or (not ev.get("from_log") and epath not in ("", "/") and not _PORTAL_STATIC_EXT_RE.search(epath) and unprobed_portals < 4))):
            seen_portals.add(eu.rstrip("/"))
            if not _DOC_PORTAL_RE.search(epath):
                unprobed_portals += 1
            fetched_cnt += 1
            st_p, _, bd_p = _fetch_discovery(eu, write_lead_rec, f"API 文档门户/未探子路径规范采集（{epath}）", endpoint=_endpoint_fields(epath, base), max_bytes=_aing.MAX_OPENAPI_DOC_BYTES)
            if st_p == 200 and isinstance(bd_p, str) and (bd_l := bd_p.lstrip()):
                p_ref = str(ev.get("from_log") or f"l0_portal:{epath}")
                if bd_l.startswith("<"):
                    _ingest_html_portal(bd_p, eu, p_ref)
                elif bd_l.startswith("{") and re.search(r'"(?:openapi|swagger)"', bd_l[:1024], re.I):
                    _absorb_summary(_aing.ingest_leaked_artifact(bd_p, source_url=eu, target_origin=target_orig, rundir=rundir, source_ref=p_ref))

    inline_oa_cnt = 0
    for blk in (crawl.get("inline_scripts") if isinstance(crawl, dict) else ()) or ():
        if inline_oa_cnt < 4 and isinstance(blk, str) and blk.strip() and _OPENAPI_INLINE_RE.search(blk[:8192]):
            inline_oa_cnt += 1
            _absorb_summary(_aing.ingest_leaked_artifact(blk, source_url=base, target_origin=target_orig, rundir=rundir, source_ref="l0_inline_openapi"))

def _ingest_oidc_endpoints(base, meta, entries, scope_ports, scope_wildcard):
    if os.environ.get("FX_OAUTH_STATE_MACHINE", "1").strip() == "0" or not (target_orig := _normalize_origin(base)):
        return
    import tools as _tools_oidc
    scope_hosts = meta.get("scope") or []
    scope_kw = {"scope_hosts": scope_hosts, "scope_ports": scope_ports, "scope_wildcard": scope_wildcard}
    extra_urls = []
    for ev_row in list(entries.values()):
        if isinstance(ev_row, dict):
            for fk in ("url", "from", "redirect_to", "location"):
                if isinstance(fv := ev_row.get(fk), str) and _OIDC_EXTRA_URL_RE.search(fv) and fv not in extra_urls and is_authorized_associated_idp_url(fv, target_orig, **scope_kw):
                    extra_urls.append(fv)
    _tools_oidc.set_scope(scope_hosts, ports=scope_ports, wildcard=scope_wildcard)
    try:
        oidc_res = discover_oidc_well_known(target_orig, lambda m, u, **kw: _tools_oidc._request_for(m, u, anonymous=True, **kw), extra_issuer_urls=extra_urls[:3], **scope_kw)
    finally:
        _tools_oidc.set_scope(scope_hosts, ports=scope_ports, wildcard=scope_wildcard)
    for oep in oidc_res.get("endpoints") or ():
        is_assoc = _normalize_origin(oep["url"]) != target_orig
        ok = (oep["method"].upper(), oep["url"]) if is_assoc else _norm_key(oep["method"], oep["url"])
        _merge(entries, ok, url=oep["url"], declared_path=oep.get("declared_path") or "", query_params=oep.get("query_params") or [],
               dynamic_sources=["oidc_discovery"], note=oep.get("note") or "OIDC discovery")
        if oep.get("oidc_code_challenge_methods"):
            entries[ok]["oidc_code_challenge_methods"] = list(oep["oidc_code_challenge_methods"])
        if is_assoc:
            entries[ok]["anonymous"] = True
            entries[ok]["associated_idp_origin"] = str(oep.get("associated_idp_origin") or _normalize_origin(oep["url"]))

def run(rundir, *, rounds=None, goal=None, import_burp=None, burp_url=None, burp_file=None, browser_recon=None, budget_policy=None):
    import tools as _tools
    meta = state.read(rundir, "meta")
    meta_cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
    prev_ro = _tools.set_strict_readonly(bool(meta_cfg.get("strict_readonly") is True))
    try:
        with (
            _parsers.runtime_profile(_parsers.normalize_profile(meta_cfg.get("profile") or "blackbox"), flag_regex=meta_cfg.get("flag_regex")),
            rate_breaker.use_breaker(rate_breaker.configured_breaker()),
            rate_breaker.open_rundir_guard(rundir, on_proxy_rotate=_tools.set_active_proxy),
        ):
            return _run(rundir, rounds=rounds, goal=goal, import_burp=import_burp, burp_url=burp_url, burp_file=burp_file, browser_recon=browser_recon, budget_policy=budget_policy)
    finally:
        _tools.set_strict_readonly(prev_ro)

def _run(rundir, *, rounds=None, goal=None, import_burp=None, burp_url=None, burp_file=None, browser_recon=None, budget_policy=None):
    meta = state.read(rundir, "meta")
    if meta is None:
        raise state.LayerError("meta.json 不存在——请先跑 `new` 初始化 run 目录")
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    scope_wildcard, scope_ports = _scope_wildcard_from_meta(meta), _scope_ports_from_meta(meta)
    log_path, crawl = state.run_log_path(rundir, "l0"), {}
    _harness_pathscan(meta, log_path, crawl, scope_wildcard=scope_wildcard)
    eff_goal = goal or (_DEFAULT_GOAL_POST_HARNESS if isinstance(crawl.get("pathscan_stats"), dict) else DEFAULT_GOAL)
    before_model_urls = _page_leads([r for _, r in state.read_jsonl_with_lineno(log_path)], meta["target"])

    adaptive_on = budget.l0_adaptive_budget_enabled()
    total_budget_sec, global_elapsed = None, 0.0
    if budget_policy is not None and getattr(budget_policy, "enabled", False):
        total_budget_sec, global_elapsed = budget_policy.budget_sec, budget_policy.elapsed()
    else:
        try:
            total_budget_sec = budget.resolve_budget_seconds(meta_cfg.get("time_budget_sec"))
        except ValueError:
            total_budget_sec = None

    bodies = crawl.get("bodies") if isinstance(crawl.get("bodies"), dict) else {}
    pages_list = crawl.get("pages") if isinstance(crawl.get("pages"), list) else []
    pstats = crawl.get("pathscan_stats") if isinstance(crawl.get("pathscan_stats"), dict) else {}
    raw_vhp, raw_ud = pstats.get("valid_html_pages"), pstats.get("unsolved_dirs_count")
    crawl_page_count = max(0, raw_vhp) if type(raw_vhp) is int else (len(bodies) if bodies else len([p for p in pages_list if isinstance(p, dict) and not p.get("skipped")]))
    unsolved_dirs_count = max(0, raw_ud) if type(raw_ud) is int else 0
    eff_rounds = max(1, int(rounds)) if rounds is not None else (
        budget.recommended_l0_rounds(total_budget_sec, crawl_page_count, unsolved_dirs_count, default_rounds=DEFAULT_ROUNDS)
        if (adaptive_on and total_budget_sec is not None) else max(1, int(DEFAULT_ROUNDS))
    )
    l0_stage_budget = budget.compute_stage_budget(total_budget_sec, global_elapsed, stage="l0", small_surface=(crawl_page_count <= 4 and unsolved_dirs_count == 0)) if total_budget_sec is not None else None
    l0_brake_fn = None
    if l0_stage_budget is not None or (budget_policy is not None and getattr(budget_policy, "enabled", False)):
        l0_clock = budget_policy._clock if (budget_policy is not None and callable(getattr(budget_policy, "_clock", None))) else time.monotonic
        model_start = float(l0_clock())
        l0_brake_fn = lambda: bool((budget_policy is not None and getattr(budget_policy, "enabled", False) and budget_policy.should_brake_in_flight()) or (l0_stage_budget is not None and (float(l0_clock()) - model_start) >= l0_stage_budget))  # noqa: E731
    if l0_stage_budget is not None:
        print(f"  · L0 自适应模型配额：rounds={eff_rounds}，阶段预算={l0_stage_budget:.1f}s（页面={crawl_page_count}，未探目录={unsolved_dirs_count}）")
    try:
        agent.run_job(
            target=meta["target"], goal=eff_goal, scope_hosts=meta.get("scope") or [],
            system_prompt_path=SYS_PROMPT, log_path=log_path, scope_wildcard=scope_wildcard,
            tool_allowlist=L0_TOOL_ALLOWLIST, omit_attachment_body=True,
            report_mode=("l0_minimal" if adaptive_on else "full"), round_brake_fn=l0_brake_fn, max_rounds=eff_rounds,
            **({"scope_ports": scope_ports} if scope_ports else {}),
        )
    except Exception as e:  # noqa: BLE001
        raise state.LayerError(f"L0 侦查失败（目标不可达或模型调用失败）：{type(e).__name__}: {e}") from e

    line_records = state.read_jsonl_with_lineno(log_path)
    records = [r for _, r in line_records]
    cl = _checklist.build_checklist([r for r in records if not str(r.get("url") or "").lower().startswith(("ws://", "wss://"))])
    entries = {}
    for e in cl.get("tested") or ():
        k = (e["method"], e["path"])
        _merge(entries, k, url=e["path"], status=e.get("status"), note=e.get("conclusion"))
        entries[k]["_explicit_method"] = True
    for bucket, note_key, parse_st in (("untested", "why", False), ("blocked", "reason", True)):
        for e in cl.get(bucket) or ():
            cm, is_exp = _extract_checklist_method(e, return_explicit=True)
            k = (cm, e["path"])
            m_st = re.search(r"\b(\d{3})\b", e.get("reason") or "") if parse_st else None
            _merge(entries, k, url=e["path"], status=(int(m_st.group(1)) if m_st else None), note=e.get(note_key))
            if is_exp:
                entries[k]["_explicit_method"] = True
                entries[k].pop("_fallback_get", None)
            elif not entries[k].get("_explicit_method"):
                entries[k]["_fallback_get"] = True

    diff_gate_on = l0_param_diff_gate_enabled()
    bare_baselines, r0_query_keys = _build_bare_baselines_and_r0_keys(line_records) if diff_gate_on else ({}, {})
    run_catchall_bl = _normalize_catchall_non2xx_baseline(crawl.get("catchall_non2xx_baseline"))
    noop_model_url_map: dict[str, str] = {}
    _merge_log_records_into_entries(line_records, entries, log_path, diff_gate_on=diff_gate_on, bare_baselines=bare_baselines,
                                    r0_query_keys=r0_query_keys, run_catchall_bl=run_catchall_bl, noop_model_url_map=noop_model_url_map)

    known_paths, target_orig_meta = {k[1] for k in entries}, _normalize_origin(str(meta.get("target") or ""))
    for lineno, rec in line_records:
        if rec.get("event") == "tool_call" and rec.get("tool") == "http_request":
            st, _, body, _ = _status_and_body(rec)
            if isinstance(st, int) and 200 <= st < 400 and body:
                rec_orig = _normalize_origin(str(rec.get("url") or "")) or target_orig_meta
                for p in contracts.paths_from_value(body, allowed_origin=rec_orig):
                    if "<id>" not in p and p not in known_paths:
                        known_paths.add(p)
                        _merge(entries, ("GET", p), url=p, first_seen_round=rec.get("round"), from_log=f"log:{log_path}#L{lineno}",
                               note="在响应正文中被提及，未直接请求验证（contracts.paths_from_value）")
    for lineno, rec in line_records:
        if rec.get("event") == "tool_call" and rec.get("tool") == "http_request":
            st, _, body, _ = _status_and_body(rec)
            if isinstance(st, int) and 200 <= st < 400 and body and (rec_base := str(rec.get("url") or "")):
                for full in _autoindex_links(body, rec_base):
                    if (key := ("GET", contracts.url_path(full) if "://" in full else full)) not in entries:
                        _merge(entries, key, url=full, first_seen_round=rec.get("round"), from_log=f"log:{log_path}#L{lineno}",
                               note="从上级目录的 nginx autoindex 链接中发现（未直接请求）")

    lead_records = [(dict(r, url=noop_model_url_map[r["url"]]) if isinstance(r, dict) and r.get("url") in noop_model_url_map else r) for r in records] if noop_model_url_map else records
    new_leads = [lead for u, lead in _page_leads(lead_records, meta["target"]).items() if u not in before_model_urls]
    last_lineno = max((n for n, _ in line_records), default=0)
    _write_lead_rec = _make_http_log_writer(log_path, rundir=rundir)
    base = str(meta["target"]).rstrip("/")

    import l0_dynamic
    use_burp, eff_burp_file = l0_dynamic.burp_import_enabled(meta, import_burp), l0_dynamic.burp_file_path(meta, burp_file)
    use_browser, browser_trigger = l0_dynamic.should_run_browser_recon(meta, browser_recon, crawl=crawl)

    def _ingest_dynamic_batch(dyn_recs, err_label):
        if dyn_recs:
            import tools as _tools
            before_s = len(crawl.get("scripts") or ())
            l0_dynamic.ingest_traffic_records(dyn_recs, base, _write_lead_rec, crawl=crawl, scope_check=_tools.check_scope)
            if added_s := (crawl.get("scripts") or [])[before_s:]:
                try:
                    _ingest_crawl_pages_and_scripts(base, known_paths, _write_lead_rec, crawl, extra_scripts=added_s, catchall_baseline=run_catchall_bl)
                except Exception as exc:  # noqa: BLE001
                    print(f"  ⚠️ {err_label}（不影响主流程）：{type(exc).__name__}: {exc}")

    if use_burp or eff_burp_file or use_browser:
        import tools as _tools
        _tools.set_scope(meta.get("scope") or [], ports=scope_ports, wildcard=scope_wildcard)
        dynamic_records = []
        if use_burp:
            brecs, bmeta = l0_dynamic.import_burp_history(base, mcp_url=(burp_url or meta_cfg.get("burp_url")))
            if bmeta.get("status") == "skipped":
                print(f"  ℹ️ Burp MCP 动态导入已跳过：{bmeta.get('reason')}")
            dynamic_records.extend(brecs)
        if eff_burp_file:
            frecs, fmeta = l0_dynamic.import_burp_file(eff_burp_file, base)
            if fmeta.get("status") == "skipped":
                print(f"  ⚠️ 离线 Burp/HAR 流量文件导入已跳过：{fmeta.get('reason')}")
            dynamic_records.extend(frecs)
        if use_browser:
            seed_urls = [p["url"] for p in (crawl.get("pages") or ())[:5] if isinstance(p, dict) and p.get("url")] or [base + "/"]
            precs, pmeta = l0_dynamic.capture_playwright_recon(base, seed_urls, breaker=rate_breaker.current_breaker(), scope_check=_tools.check_scope, crawl=crawl)
            if pmeta.get("status") == "skipped":
                deg_reason = str(pmeta.get("reason") or "playwright_unavailable")
                print(f"  ⚠️ Playwright 动态测绘降级（trigger={browser_trigger}）：{deg_reason}，已平滑回退静态分析")
                try:
                    _append_jsonl(rundir, log_path, {"event": "browser_recon_degraded", "trigger": browser_trigger, "reason": deg_reason})
                except OSError:
                    pass
            dynamic_records.extend(precs)
        _ingest_dynamic_batch(dynamic_records, "动态脚本 JS 提取失败")

    if new_leads:
        try:
            lead_pages = _page_pass(base, meta.get("scope") or [], new_leads, _write_lead_rec, PAGE_BUDGET, wildcard=scope_wildcard, scope_ports=scope_ports)
            _ingest_crawl_pages_and_scripts(base, known_paths, _write_lead_rec, crawl, pages=lead_pages, catchall_baseline=run_catchall_bl)
        except Exception as e:  # noqa: BLE001
            print(f"  ⚠️ 收尾页面/JS 提取失败（不影响主流程）：{type(e).__name__}: {e}")

    auth_ctx = None
    try:
        auth_ctx = _auth_pass(base, meta.get("scope") or [], crawl, [r for _, r in state.read_jsonl_with_lineno(log_path)], _write_lead_rec, rundir, wildcard=scope_wildcard, scope_ports=scope_ports)
    except Exception as e:  # noqa: BLE001
        print(f"  ⚠️ 页面认证重爬失败（不影响主流程）：{type(e).__name__}: {e}")

    target_orig_auth = _normalize_origin(base)
    if use_browser and auth_ctx and auth_ctx.get("origin") == target_orig_auth:
        try:
            if rep_idents := select_representative_browser_identities(auth_ctx, target_orig_auth):
                import tools as _tools
                _tools.set_scope(meta.get("scope") or [], ports=scope_ports, wildcard=scope_wildcard)
                site_storage_keys = _collect_same_origin_storage_keys(entries, crawl, target_orig_auth)
                for rep_it in rep_idents:
                    try:
                        ah, ac = auth.materialise(rep_it["session"])
                        seed_urls = [p["url"] for p in (crawl.get("pages") or ())[:4] if isinstance(p, dict) and p.get("url")] or [base + "/"]
                        bs_arg = _build_browser_auth_bootstrap(rep_it, base, target_orig_auth) if l0_dynamic.browser_form_bootstrap_enabled() else None
                        auth_recs, ameta = l0_dynamic.capture_playwright_recon(
                            base, seed_urls, session={"headers": ah, "cookies": ac}, observed_by=rep_it["identity_id"],
                            breaker=rate_breaker.current_breaker(), scope_check=_tools.check_scope, crawl=crawl,
                            storage_keys=site_storage_keys, auth_bootstrap=bs_arg,
                        )
                        if isinstance(ameta, dict) and ameta.get("status") == "ok" and rep_it.get("l0_auth_crawled") is not True:
                            rep_it["l0_auth_crawled"] = True
                            try:
                                auth.save(rundir, auth_ctx)
                            except Exception:  # noqa: BLE001
                                pass
                        _ingest_dynamic_batch(auth_recs, "认证动态脚本 JS 提取失败")
                    except Exception as rep_exc:  # noqa: BLE001
                        print(f"  ⚠️ 认证身份 {rep_it.get('identity_id')} Playwright 捕获隔离跳过：{type(rep_exc).__name__}: {rep_exc}")
        except Exception as e:  # noqa: BLE001
            print(f"  ⚠️ 认证态 Playwright 只读捕获跳过：{type(e).__name__}: {e}")

    _merge_log_records_into_entries(state.read_jsonl_with_lineno(log_path), entries, log_path, diff_gate_on=diff_gate_on,
                                    bare_baselines=bare_baselines, r0_query_keys=r0_query_keys, run_catchall_bl=run_catchall_bl,
                                    noop_model_url_map=noop_model_url_map, is_tail=True, min_lineno=last_lineno)

    full_base = meta.get("target") or ""
    for e in entries.values():
        if full_base and not str(e["url"]).lower().startswith(_FULL_URL_SCHEMES):
            try:
                e["url"] = urllib.parse.urljoin(full_base, e["url"])
            except Exception:  # noqa: BLE001
                pass

    _collect_and_save_js_intel(rundir, crawl, entries, full_base)
    try:
        _ingest_exposed_artifacts(rundir, full_base, meta, crawl, entries, log_path, _write_lead_rec, scope_ports, scope_wildcard)
    except Exception as ing_exc:  # noqa: BLE001
        print(f"  ⚠️ 高信号暴露产物解析跳过（已隔离）：{type(ing_exc).__name__}: {ing_exc}")
    try:
        _ingest_oidc_endpoints(full_base, meta, entries, scope_ports, scope_wildcard)
    except Exception:  # noqa: BLE001
        pass

    _prune_ghost_get_entries(entries)
    endpoints = sorted(entries.values(), key=lambda e: (e["url"], e["method"]))
    state.write(rundir, "l0", endpoints)
    if auth_ctx:
        try:
            _sync_auth_cookie_pointers_to_headers(rundir, full_base, auth_ctx)
        except Exception:  # noqa: BLE001
            pass
    try:
        if target_origin := _normalize_origin(full_base):
            state.harvest_crawl_to_blackboard(rundir, crawl, target_origin)
            state.harvest_log_to_blackboard(rundir, log_path, target_origin)
            if ep_params := [
                str(x) for ep in endpoints if isinstance(ep, dict) and _normalize_origin(ep.get("url") or "") == target_origin
                for pk in ("params", "query_params", "body_params") if isinstance(ep.get(pk), list) for x in ep[pk] if isinstance(x, str)
            ]:
                state.update_site_blackboard(rundir, target_origin, {"observed_params": ep_params})
            import d0_fingerprint as _d0_fp
            import tools as _tools_boot
            _d0_fp.run_d0_fingerprint(rundir, endpoints)
            if not _tools_boot.is_strict_readonly():
                boot_l0 = auth.auto_bootstrap_self_registered_identities(rundir, target_origin, endpoints)
                if isinstance(boot_l0, dict) and boot_l0.get("registered_ids"):
                    rids = boot_l0["registered_ids"]
                    print(f"  🔑 L0 尾声无种子自注册自举：登记身份 {len(rids)} 个（{','.join(rids)}）")
                    _sync_auth_cookie_pointers_to_headers(rundir, full_base, auth.load(rundir))
    except Exception:  # noqa: BLE001
        pass
    return endpoints
