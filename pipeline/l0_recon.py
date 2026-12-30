#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pipeline/l0_recon.py —— L0 侦查层：只枚举，不判断，不测漏洞。

复用边界：
  · 执行引擎复用 mvp/agent.run_job()；
  · 端点骨架与 result_head 解码复用 mvp/checklist.build_checklist() / _decode_result_head()；
  · 正文路径抽取复用 pipeline/path_utils.paths_from_value()（过滤带占位符模板）。
"""
import hashlib
import json
import os
import posixpath
import re
import sys
import time
import urllib.parse
from collections import deque
from html.parser import HTMLParser

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(_ROOT, "mvp"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)
if os.path.dirname(os.path.abspath(__file__)) not in sys.path:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from http_common import header_value, is_attachment, is_attachment_disposition

import agent                     # noqa: E402
import checklist as _checklist   # noqa: E402
import path_utils as _extract    # noqa: E402

import rate_breaker              # noqa: E402
import parsers as _parsers       # noqa: E402
import pathscan                  # noqa: E402
import state                     # noqa: E402
import auth                      # noqa: E402
import budget                    # noqa: E402
import contracts                 # noqa: E402

SYS_PROMPT = os.path.join(_ROOT, "mvp", "prompts", "system-l0.md")
L0_TOOL_ALLOWLIST = [
    "http_request",
    "run_pathscan",
    "run_js_scan",
    "run_katana",
    "run_jsluice",
    "run_dnsx",
    "run_httpx",
    "run_subfinder",
    "check_headers",
    "check_tls",
    "check_cors",
    "check_cookies",
    "check_clickjacking",
    "check_methods",
    "check_session_token",
    "check_error_handling",
    "compute",
]
DEFAULT_ROUNDS = int(os.environ.get("FX_L0_ROUNDS", "6"))
# 先扫根路径，再按子目录展开下钻。
DEFAULT_GOAL = (
    "只枚举这个目标的攻击面：端点、参数、技术栈。不要测试任何漏洞，不要写发现。\n"
    "\n"
    "顺序要求：\n"
    "  1. 先对**根路径**做一次 run_pathscan（不要加 prefix，用默认预算 500）。\n"
    "     词表已经优先覆盖现代运维面（healthz/metrics/version/actuator/internal/"
    "swagger/.env 等），所以这一遍能捞出真正值钱的根级端点。\n"
    "  2. 再对第 1 步发现的目录做定向扫描（这时才用 prefix）。\n"
    "  3. 读 robots.txt / sitemap.xml / 前端 JS bundle / 目录列表，把里面提到的路径记下来。\n"
    "  4. 对发现的端点试一下常见参数名（用 http_request 直接带 ?a=1 / ?id=1 / ?q=test 观察差异），\n"
    "     把参数名记进端点清单 —— 下一层要靠它决定测什么。\n"
    "\n"
    "注意：如果 pathscan 的 noise_total 很大（接近 scanned），说明这个目标用\n"
    "SPA/错误页兜底，路径爆破基本无效，改用第 3 步那些手段。"
)
_DEFAULT_GOAL_POST_HARNESS = (
    "只枚举这个目标的攻击面：端点、参数、技术栈。不要测试任何漏洞，不要写发现。\n"
    "\n"
    "说明：根路径的基础 pathscan 与首页抓取已由确定性 harness 预扫完成，"
    "**不要**再对根路径重复调用无 prefix 的 run_pathscan。\n"
    "顺序要求：\n"
    "  1. 若已发现未下钻的子目录，仅针对该子目录做定向 run_pathscan（必须带 prefix）。\n"
    "  2. 读尚未检查的 robots.txt / sitemap.xml / 前端 JS bundle / 目录列表，记录隐藏路径与表单。\n"
    "  3. 对发现的端点试一下常见参数名（用 http_request 直接带 ?a=1 / ?id=1 / ?q=test 观察差异），\n"
    "     把参数名记进端点清单 —— 下一层要靠它决定测什么；无新增路径或参数时直接结束。"
)


# 窄 autoindex 解析器：仅在 HTML 含 Index of 标题时解析相对 href 链接。
_AUTOINDEX_RE = re.compile(r"(?i)<title>\s*index of\s", re.I)
_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.I)


def _autoindex_links(body, base_url):
    """从 nginx autoindex 的 HTML 里抽出子路径（相对链接解析成完整 URL）。

    只在 body 确实含 "Index of" 标题时才启用 —— 避免把任意 HTML 的 href
    （导航栏、外链、CDN）当成目标端点。这是这条规则唯一的护栏。
    """
    if not isinstance(body, str) or not body or not _AUTOINDEX_RE.search(body):
        return []
    out = []
    for raw in _HREF_RE.findall(body):
        h = (raw or "").strip()
        if not h or h.startswith(("http://", "https://", "mailto:", "javascript:", "#")):
            continue
        if h in ("../", "..", "./"):
            continue
        try:
            full = urllib.parse.urljoin(base_url, h)
        except Exception:                                        # noqa: BLE001
            continue
        if full and full != base_url:
            out.append(full)
    seen, uniq = set(), []
    for u in out:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq[:60]        # 一个目录最多 60 条，防止巨大 listing 撑爆


# 从错误响应中提取端点显式提示的必填参数名。
_REQUIRED_PARAM_RES = (
    re.compile(r"missing\s+required\s+(?:query\s+)?parameter[:\s]+([A-Za-z_][A-Za-z0-9_]{0,40})", re.I),
    re.compile(r"usage[:\s]+[^\s?]*\?([A-Za-z_][A-Za-z0-9_]{0,40})=", re.I),
    re.compile(r"required\s+parameter\s+['\"]?([A-Za-z_][A-Za-z0-9_]{0,40})['\"]?\s+is\s+missing", re.I),
    re.compile(r"missing\s+(?:param|parameter|field)[:\s]+([A-Za-z_][A-Za-z0-9_]{0,40})", re.I),
)


def _params_from_error(body):
    """从"缺参数"类错误响应里抽出参数名。抽不到返回空列表。"""
    if not body or not isinstance(body, str):
        return []
    out = []
    for rx in _REQUIRED_PARAM_RES:
        for m in rx.finditer(body):
            name = m.group(1)
            if name and name not in out and len(name) <= 40:
                out.append(name)
    return out


def _parse_body_params(rec):
    """仅提取 http_request 记录的请求体参数名（JSON 对象键或 urlencoded 键），不含 URL query。"""
    names = set()
    args = _checklist._parse_args(rec.get("args"))
    data = args.get("data") if isinstance(args, dict) else None
    if isinstance(data, str) and data.strip():
        stripped = data.strip()
        if stripped[:1] in "{[":
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    names.update(str(k) for k in obj.keys())
            except Exception:                                    # noqa: BLE001
                pass
        else:
            try:
                names.update(urllib.parse.parse_qs(stripped).keys())
            except Exception:                                    # noqa: BLE001
                pass
    return sorted(names)


def _parse_params(rec):
    """从一条 http_request 记录提取参数名（GET 取 URL query，POST 再取 data），提不到返回空列表。"""
    names = set(_parse_body_params(rec))
    url = rec.get("url") or ""
    try:
        q = urllib.parse.urlsplit(url).query
        if q:
            names.update(urllib.parse.parse_qs(q).keys())
    except Exception:                                            # noqa: BLE001
        pass
    return sorted(names)


_PARAM_DIFF_ERR_RE = re.compile(
    r"(?:sql\s*syntax|syntax\s*error|fatal\s*error|parse\s*error|database\s*error|"
    r"traceback\s*\(|exception|stack\s*trace|undefined\s+(?:index|variable|key)|"
    r"warning:|missing\s+(?:required\s+)?param|invalid\s+param|parameter\s+required)",
    re.I,
)


def _extract_http_obs_sig(rec):
    """从单条 http_request 审计记录提取基线差分所需的 (status, ctype, location, length, body)。"""
    if not isinstance(rec, dict):
        return {"status": None, "ctype": "", "location": "", "length": None, "body": ""}
    rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
    dec = _checklist._decode_result_head(rh) or _checklist._partial_head_fields(rh)
    if not isinstance(dec, dict):
        dec = {}
    raw_st = dec.get("status")
    status = int(raw_st) if isinstance(raw_st, int) and not isinstance(raw_st, bool) else None
    raw_ct = dec.get("content_type") or rec.get("content_type") or ""
    ctype = str(raw_ct).split(";", 1)[0].strip().lower()
    loc = ""
    if isinstance(dec.get("location"), str) and dec["location"].strip():
        loc = dec["location"].strip()
    elif isinstance(rec.get("resp_headers"), dict):
        loc = str(header_value(rec["resp_headers"], "Location") or "").strip()
    elif isinstance(dec.get("headers"), dict):
        loc = str(header_value(dec["headers"], "Location") or "").strip()
    body = ""
    for cand in (rec.get("evidence_body"), dec.get("body"), dec.get("body_head")):
        if isinstance(cand, str) and cand:
            body = cand
            break
    raw_len = dec.get("length")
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


_TOOLS_DEFAULT_UA = "PARALLAX/1.1 (+authorized-security-test)"


def _has_custom_req_headers(rec) -> bool:
    if not isinstance(rec, dict):
        return False
    raw_args = rec.get("args")
    parsed = None
    if isinstance(raw_args, dict):
        parsed = raw_args
    elif isinstance(raw_args, str) and raw_args.strip().startswith("{"):
        try:
            obj = json.loads(raw_args)
            if isinstance(obj, dict):
                parsed = obj
        except (ValueError, TypeError):
            parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("headers"), dict) and bool(parsed["headers"]):
        return True
    return False


def _pick_better_bare_sig(prev, sig):
    if prev is None:
        return sig
    prev_good = prev["length"] is not None and 200 <= prev["status"] < 400
    cur_good = sig["length"] is not None and 200 <= sig["status"] < 400
    if (not prev_good and cur_good) or (prev["length"] is None and sig["length"] is not None):
        return sig
    return prev


def _build_bare_baselines_and_r0_keys(line_records):
    """构建同 (method, bare_path) 裸请求基线表（区分爬虫与模型默认头通道）与 round==0 查询参数白名单。"""
    bare_baselines = {}
    model_bares = {}
    r0_query_keys = {}
    for _ln, rec in line_records or ():
        if not isinstance(rec, dict) or rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        url = rec.get("url")
        if not isinstance(url, str) or not url:
            continue
        try:
            parts = urllib.parse.urlsplit(url)
        except Exception:                                         # noqa: BLE001
            continue
        if parts.scheme.lower() in ("ws", "wss"):
            continue
        method = str(rec.get("method") or "GET").upper()
        bare_path = parts.path or "/"
        bp_key = (method, bare_path)
        rec_round = rec.get("round")
        is_model_round = isinstance(rec_round, int) and not isinstance(rec_round, bool) and rec_round >= 1
        if rec_round == 0:
            known = r0_query_keys.setdefault(bp_key, set())
            if parts.query:
                known.update(urllib.parse.parse_qs(parts.query).keys())
            for rk in ("query_params", "params"):
                vals = rec.get(rk)
                if isinstance(vals, (list, tuple)):
                    known.update(str(x) for x in vals if isinstance(x, str) and x)
        if not parts.query:
            sig = _extract_http_obs_sig(rec)
            if sig["status"] is None:
                continue
            bare_baselines[bp_key] = _pick_better_bare_sig(bare_baselines.get(bp_key), sig)
            if is_model_round and not _has_custom_req_headers(rec):
                model_bares[bp_key] = _pick_better_bare_sig(model_bares.get(bp_key), sig)
    for bp_key, mb_sig in model_bares.items():
        if bp_key in bare_baselines:
            bare_baselines[bp_key] = dict(bare_baselines[bp_key], _model_bare=mb_sig)
    return bare_baselines, r0_query_keys


def _is_noop_guessed_query(url, rec, bare_baseline, known_r0_keys=None):
    """判定 L0 模型试探的带 query 请求是否相对裸请求无实质响应差异。"""
    if not isinstance(bare_baseline, dict) or bare_baseline.get("status") is None:
        return False
    has_custom_hdrs = _has_custom_req_headers(rec)
    model_bare = bare_baseline.get("_model_bare") if not has_custom_hdrs else None
    eff_base = model_bare if (isinstance(model_bare, dict) and model_bare.get("length") is not None) else bare_baseline
    if eff_base.get("length") is None:
        return False
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
    except Exception:                                             # noqa: BLE001
        return False
    if not parts.query:
        return False
    q_keys = [k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True) if k]
    if not q_keys:
        return False
    if known_r0_keys and any(k in known_r0_keys for k in q_keys):
        return False
    obs = _extract_http_obs_sig(rec)
    if obs["status"] is None or obs["length"] is None:
        return False
    if obs["status"] != eff_base["status"]:
        return False
    if obs["ctype"] and eff_base["ctype"] and obs["ctype"] != eff_base["ctype"]:
        return False
    if obs["location"] != eff_base["location"]:
        return False
    obs_has_err = bool(obs["body"] and _PARAM_DIFF_ERR_RE.search(obs["body"]))
    base_has_err = bool(eff_base.get("body") and _PARAM_DIFF_ERR_RE.search(eff_base["body"]))
    if obs_has_err and not base_has_err:
        return False
    delta = abs(obs["length"] - eff_base["length"])
    if delta <= 4:
        return True
    # 跨通道（round=0 爬虫 UA vs round>=1 默认工具 UA）固定 User-Agent 回显长度差补偿
    if eff_base is bare_baseline and model_bare is None and not has_custom_hdrs:
        r0_ua = str((getattr(pathscan, "_UA", None) or {}).get("User-Agent") or "")
        if r0_ua and _TOOLS_DEFAULT_UA in (obs["body"] or ""):
            ua_shift = len(_TOOLS_DEFAULT_UA) - len(r0_ua)
            if abs((obs["length"] - eff_base["length"]) - ua_shift) <= 4:
                return True
    # 仅等于页面回显自身 URL query 字符串（无报错关键字）也判为无效猜测参数
    if obs["length"] > eff_base["length"]:
        raw_q = parts.query
        esc_q = raw_q.replace("&", "&amp;")
        unq_q = urllib.parse.unquote(raw_q)
        body_s = obs["body"] or ""
        echo_lens = {len(raw_q), len(raw_q) + 1, len(esc_q), len(esc_q) + 1, len(unq_q), len(unq_q) + 1}
        echoed_in_body = bool(body_s and (raw_q in body_s or esc_q in body_s or unq_q in body_s))
        if echoed_in_body:
            for mult in (1, 2):
                if any(abs(delta - mult * el) <= 4 for el in echo_lens):
                    return True
    return False


def _status_and_body(rec):
    rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
    dec = _checklist._decode_result_head(rh) or _checklist._partial_head_fields(rh)
    status = dec.get("status")
    ctype = dec.get("content_type") or rec.get("content_type") or ""
    body = dec.get("body_head") or ""
    json_like = bool(rec.get("json_like")) or ("json" in ctype.lower()) or (
        bool(body) and str(body).lstrip()[:1] in "{[")
    return status, ctype, body, json_like


def _norm_key(method, url):
    try:
        parts = urllib.parse.urlsplit(url)
        # Keep the legacy path key for HTTP. A WebSocket handshake is a separate route.
        scheme = parts.scheme.lower()
        if scheme in ("ws", "wss"):
            path = urllib.parse.urlunsplit((scheme, parts.netloc.lower(), parts.path or "/",
                                           parts.query, parts.fragment))
        else:
            path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query,
                                           parts.fragment))
    except Exception:                                            # noqa: BLE001
        path = url
    return ((method or "GET").upper(), path)


def _merge(entries, key, **fields):
    """把新观察到的字段并进 entries[key]，冲突时的取舍规则见各分支注释。"""
    e = entries.get(key)
    if e is None:
        e = {"url": key[1], "method": key[0], "status": None,
             "first_seen_round": None, "params": [], "from_log": None,
             "note": "", "content_type": "", "json_like": False}
        entries[key] = e

    if fields.get("url"):
        # url 字段特殊处理：优先保留**完整 URL**（带 scheme/host），
        # checklist 的 tested/untested/blocked 桶只给裸路径——
        # 一旦有任何一次真实请求的完整 URL 出现，就升级上去（L2 需要能直接
        # 拿来发请求的完整 URL，裸路径不能直接当 run_job 的 target 用）。
        v = fields["url"]
        cur = e["url"] or ""
        _full_schemes = ("http://", "https://", "ws://", "wss://")
        if not cur or (not cur.startswith(_full_schemes) and str(v).startswith(_full_schemes)):
            e["url"] = v

    if "params" in fields:
        e["params"] = sorted(set(e["params"]) | set(fields["params"] or []))

    for name in ("path_params", "body_params", "query_params", "file_fields", "dynamic_sources", "l0_response_json_keys", "header_params"):
        if name in fields and isinstance(fields[name], (list, tuple)):
            e[name] = list(dict.fromkeys(e.get(name, []) + list(fields[name])))
    if isinstance(fields.get("param_types"), dict) and fields["param_types"]:
        cur_pt = dict(e.get("param_types") or {})
        for pk, pv in contracts.sanitize_param_types(fields["param_types"]).items():
            if len(cur_pt) >= 16:
                break
            cur_pt.setdefault(pk, pv)
        if cur_pt:
            e["param_types"] = cur_pt
    if isinstance(fields.get("graphql_op"), dict) and not e.get("graphql_op"):
        clean_gop = contracts.sanitize_graphql_op(fields["graphql_op"])
        if clean_gop is not None:
            e["graphql_op"] = clean_gop
    if isinstance(fields.get("body_skeleton"), (dict, list)) and not isinstance(e.get("body_skeleton"), (dict, list)):
        clean_sk = contracts.sanitize_body_skeleton(fields["body_skeleton"])
        if isinstance(clean_sk, (dict, list)) and clean_sk:
            e["body_skeleton"] = clean_sk
            e["body_leaf_pointers"] = contracts.extract_leaf_pointers(clean_sk)
    if isinstance(fields.get("body_leaf_pointers"), (list, tuple)):
        cur_lp = list(e.get("body_leaf_pointers") or [])
        for lp in fields["body_leaf_pointers"]:
            if isinstance(lp, str) and lp.startswith("/") and lp not in cur_lp:
                cur_lp.append(lp)
        if cur_lp:
            e["body_leaf_pointers"] = cur_lp[:32]
    for name in ("declared_path", "from", "template", "source_group", "binding_basis"):
        if name in fields and fields[name] is not None and name not in e:
            e[name] = fields[name]
    for name in ("request_content_type", "form_page"):
        if name in fields and fields[name] is not None and not e.get(name):
            e[name] = fields[name]
    if fields.get("has_file_input"):
        e["has_file_input"] = True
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
            if len(cur_fd) >= 12:
                break
            if isinstance(fk, str) and fk and fk not in cur_fd and isinstance(fv, str) and fv:
                cur_fd[fk] = fv
        if cur_fd:
            e["form_defaults"] = cur_fd
    if fields.get("accepts_xml") is True:
        e["accepts_xml"] = True
    if fields.get("unverified_shell_probe") is True:
        e["unverified_shell_probe"] = True
    if (_PLACEHOLDER_RE.search(fields.get("declared_path") or "") and
            not _PLACEHOLDER_RE.search(e.get("declared_path") or "")):
        e["declared_path"] = fields["declared_path"]
        e["from"] = fields.get("from")
        if fields.get("source_group"):
            e["source_group"] = fields["source_group"]
    if fields.get("binding_basis") and not e.get("binding_basis"):
        e["binding_basis"] = fields["binding_basis"]

    if fields.get("first_seen_round") is not None:
        r = fields["first_seen_round"]
        if e["first_seen_round"] is None or r < e["first_seen_round"]:
            e["first_seen_round"] = r

    if "json_like" in fields:
        # 任一次观察是 JSON 就记为 JSON——不能被后来一次非 JSON 的观察冲掉。
        e["json_like"] = bool(e["json_like"] or fields["json_like"])

    # status/from_log/note/content_type：先到先得。
    # 这保证了 checklist 在步骤 1 给出的代表性结论
    # 不会被步骤 2 里单次请求的状态覆盖。
    # 例外：认证后 200 且留存了完整 result_head.body 的首次记录可整体升级
    # 早先的无正文摘要/401/声明引用，避免端点 from_log 指向无正文行。
    if fields.get("prefer_audit_body"):
        for k in ("url", "status", "from_log", "observed_by", "note", "content_type"):
            e[k] = fields[k]
    else:
        for k in ("status", "from_log", "note", "content_type"):
            if fields.get(k) not in (None, "") and not e.get(k):
                e[k] = fields[k]
    # 未绑定声明不是请求失败；真实绑定的探测状态覆盖早先的替代值观察。
    if fields.get("template") and fields.get("status") is None:
        e["status"] = None
        e["note"] = fields.get("note") or "模板尚未绑定真实标识符"
    elif (fields.get("template") is False and fields.get("status") is not None and
          _PLACEHOLDER_RE.search(fields.get("declared_path") or "")):
        e["status"] = fields["status"]
    return e


HOT_WORDLIST = os.path.join(_ROOT, "knowledge", "wordlists", "hot-ops.txt")
# 下钻的固定种子 —— 这几个目录即使**没有链接可跟**也必须主动爆破。
# 理由：/api/internal/ 返回的是服务横幅（{"service":..., "version":...}），
# 不是目录列表，所以任何被动解析（读 Index of / 抽响应体路径 / 跟相对链接）
# 永远发现不了它的子路径。只能主动请求。
SEED_DIRS = ("/internal/", "/api/internal/", "/api/", "/api/v1/", "/api/v2/",
             "/rest/", "/.well-known/")
DIR_PER_WORD = int(os.environ.get("FX_L0_DIR_WORDS", "200"))
PAGE_BUDGET = 30
SCRIPT_BUDGET = 30
JS_BUDGET = 20
MAX_APP_JS_BUDGET = 48
MAX_VENDOR_JS_BUDGET = 10
MAX_JS_BFS_DEPTH = 3
MAX_SOURCEMAP_PROBES = 24
AUTH_CRAWL_BUDGET = 80
AUTH_BUDGET_EXHAUSTED_NOTE = "预算耗尽未抓取"
SAFE_METHODS = {"GET", "VIEW", "HEAD", "OPTIONS"}
AUDIT_BODY_MAX_BYTES = 4096
AUDIT_BODY_DISK_DELTA_MAX_BYTES = 8192


def _reject_constant(value):
    raise ValueError("non-standard JSON constant")


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _is_bound_template_route(fields_list):
    """判断是否来自已绑定的模板路由（declared_path 含占位符且 template 已转为 False）。"""
    for fields in fields_list or ():
        if not isinstance(fields, dict):
            continue
        dpath = str(fields.get("declared_path") or "")
        if dpath and _PLACEHOLDER_RE.search(dpath) and fields.get("template") is False:
            return True
    return False


def _eligible_audit_body(method, url, status, raw, *, content_disposition=""):
    """筛选满足留存条件的响应原文；任一条件或双层脱敏未通过均返回 None。"""
    # 响应头声明 attachment 时不走明文留存分支。
    if is_attachment_disposition(content_disposition):
        return None
    if (method or "").upper() != "GET" or type(status) is not int or status != 200:
        return None
    if not isinstance(raw, bytes) or not (1 <= len(raw) <= AUDIT_BODY_MAX_BYTES):
        return None
    try:
        if not isinstance(url, str):
            return None
        pairs = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)
        if not any(key.strip() for key, _ in pairs):
            return None
        text = raw.decode("utf-8", errors="strict")
        parsed = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_object)
        if not isinstance(parsed, list) or not all(isinstance(row, dict) for row in parsed):
            return None
        if auth.redact(parsed, preserve_identity=False) != parsed or auth.redact(text) != text:
            return None
        # 转义后的键名也可能回显已知秘密，结构脱敏本身会保留键名。
        decoded = json.dumps(parsed, ensure_ascii=False)
        if auth.redact(decoded) != decoded:
            return None
    except Exception:  # 任一解析或脱敏检查失败，仅丢弃这份候选正文。
        return None
    return text


# 详情端点路径形状：/api/<collection>/<id>（支持前缀+数字、纯数字 ID 与标准 UUID）。
_DETAIL_PATH_RE = re.compile(
    r"^/api/([a-z0-9_-]+)/([A-Za-z]+-\d+|\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/?$"
)
# 文件/附件类集合不走详情原文留存，仅投影白名单归属/标识键。
_DETAIL_EXCLUDED_COLLECTIONS = frozenset({
    "file", "files", "attachment", "attachments",
    "document", "documents", "download", "downloads",
    "upload", "uploads", "blob", "blobs", "media", "asset", "assets",
})
_DETAIL_FORBIDDEN_KEYS = frozenset({
    "filename", "file_name", "original_filename", "original_name",
    "attachment_name", "mime_type", "content_disposition",
    "download_path", "download_url", "content_url",
})
_SAFE_ID_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SAFE_ROUTE_SEG_RE = re.compile(r"^[a-z0-9_-]+$")
_SAFE_DOWNLOAD_SUBRESOURCES = frozenset({"content", "download", "raw", "bytes", "stream"})

# 无参父列表仅保留白名单标识与绑定字段，不含文件名或正文原文。
_PARENT_LIST_PATH_RE = re.compile(
    r"^/api/[a-z0-9_-]+/[A-Za-z0-9_-]+/(?:files|attachments|documents|downloads)/?$",
    re.I,
)
_PARENT_LIST_ID_KEYS = ("id", "file_id", "attachment_id", "record_id")
_PARENT_LIST_REF_KEYS = ("project", "project_id", "parent_id")
_PARENT_LIST_URL_KEYS = ("download_path", "download_url", "content_url")
_PARENT_LIST_KEEP_KEYS = _PARENT_LIST_ID_KEYS + _PARENT_LIST_REF_KEYS + _PARENT_LIST_URL_KEYS
_PARENT_LIST_KEEP_SET = frozenset(_PARENT_LIST_KEEP_KEYS)


def _valid_safe_scalar_id(value):
    """仅接受非空整型或纯标识符字符（禁止空白、点号、斜杠），防止文件名混入主键或租户。"""
    if type(value) is int:
        return True
    return isinstance(value, str) and bool(value) and bool(_SAFE_ID_TOKEN_RE.fullmatch(value))


def _valid_parent_list_download_ref(value, row_ids, parent_ids=()):
    """校验父列表投影里的下载路径：必须不含扩展名/query，且以当前行主键绑定固定只读子段。"""
    if not isinstance(value, str) or not value or value != value.strip() or not row_ids:
        return False
    try:
        parts = urllib.parse.urlsplit(value)
        unquoted = urllib.parse.unquote(parts.path)
    except ValueError:
        return False
    if parts.query or parts.fragment:
        return False
    if parts.scheme:
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            return False
    elif parts.netloc or not parts.path.startswith("/"):
        return False
    if "." in parts.path or "." in unquoted:
        return False
    segs = [s for s in unquoted.split("/") if s]
    if not segs or any(not _SAFE_ID_TOKEN_RE.fullmatch(s) for s in segs):
        return False
    row_id_set = {str(x) for x in row_ids if _valid_safe_scalar_id(x)}
    parent_id_set = {str(x) for x in parent_ids if _valid_safe_scalar_id(x)}
    id_indices = [i for i, seg in enumerate(segs) if seg in row_id_set]
    if not id_indices:
        return False
    idx = id_indices[-1]
    prefix = segs[:idx]
    if not prefix or len(prefix) > 4:
        return False
    for seg in prefix:
        if seg not in parent_id_set and not _SAFE_ROUTE_SEG_RE.fullmatch(seg):
            return False
    suffix = segs[idx + 1:]
    if len(suffix) > 1:
        return False
    if suffix and suffix[0].lower() not in _SAFE_DOWNLOAD_SUBRESOURCES:
        return False
    return True


def _valid_audit_parent_list(rows):
    """校验父列表独立槽位结构：仅允许白名单投影键，校验纯标识符与受控下载路径。"""
    if not isinstance(rows, list) or not rows:
        return False
    for row in rows:
        if not isinstance(row, dict) or not set(row.keys()) <= _PARENT_LIST_KEEP_SET:
            return False
        row_ids = [row[k] for k in _PARENT_LIST_ID_KEYS if k in row]
        if not row_ids or not all(_valid_safe_scalar_id(v) for v in row_ids):
            return False
        parent_ids = [row[k] for k in _PARENT_LIST_REF_KEYS if k in row]
        if not all(_valid_safe_scalar_id(v) for v in parent_ids):
            return False
        for k in _PARENT_LIST_URL_KEYS:
            if k in row and not _valid_parent_list_download_ref(row[k], row_ids, parent_ids):
                return False
    return True


def _eligible_parent_list(method, url, status, raw, *, content_disposition=""):
    """筛选无参父列表的 200 JSON 对象数组并仅投影安全关联键（剥除 name/filename 及含扩展名的下载路径）。"""
    if is_attachment_disposition(content_disposition):
        return None
    if (method or "").upper() != "GET" or type(status) is not int or status != 200:
        return None
    if not isinstance(raw, bytes) or not (1 <= len(raw) <= AUDIT_BODY_MAX_BYTES):
        return None
    try:
        if not isinstance(url, str):
            return None
        path = urllib.parse.urlsplit(url).path
        if not _PARENT_LIST_PATH_RE.match(path):
            return None
        url_origin = _normalize_origin(url)
        text = raw.decode("utf-8", errors="strict")
        parsed = json.loads(text, parse_constant=_reject_constant,
                            object_pairs_hook=_unique_object)
        if not isinstance(parsed, list) or not parsed or not all(isinstance(row, dict) for row in parsed):
            return None
        if auth.redact(parsed, preserve_identity=False) != parsed or auth.redact(text) != text:
            return None
        decoded = json.dumps(parsed, ensure_ascii=False, sort_keys=True)
        if auth.redact(decoded) != decoded:
            return None
        projected = []
        for row in parsed:
            item = {}
            for k in _PARENT_LIST_ID_KEYS + _PARENT_LIST_REF_KEYS:
                if k not in row or row[k] is None:
                    continue
                val = row[k]
                if not _valid_safe_scalar_id(val):
                    if k in _PARENT_LIST_ID_KEYS:
                        return None
                    continue
                item[k] = val
            row_ids = [item[k] for k in _PARENT_LIST_ID_KEYS if k in item]
            if not row_ids:
                return None
            parent_ids = [item[k] for k in _PARENT_LIST_REF_KEYS if k in item]
            for k in _PARENT_LIST_URL_KEYS:
                val = row.get(k)
                if not _valid_parent_list_download_ref(val, row_ids, parent_ids):
                    continue
                if urllib.parse.urlsplit(val).scheme and _normalize_origin(val) != url_origin:
                    continue
                item[k] = val
            projected.append(item)
        if not _valid_audit_parent_list(projected):
            return None
        if auth.redact(projected, preserve_identity=False) != projected:
            return None
        proj_json = json.dumps(projected, ensure_ascii=False, sort_keys=True)
        if auth.redact(proj_json) != proj_json:
            return None
    except Exception:  # noqa: BLE001 任一解析或脱敏检查失败，仅丢弃这份候选父列表
        return None
    return projected


def _contains_forbidden_detail_key(obj):
    """递归检查响应对象是否含任何文件/附件相关字段，命中则拒绝保留该详情。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).strip().lower() in _DETAIL_FORBIDDEN_KEYS:
                return True
            if _contains_forbidden_detail_key(v):
                return True
    elif isinstance(obj, list):
        return any(_contains_forbidden_detail_key(item) for item in obj)
    return False


def _has_audit_body(rec):
    """判断审计行是否已留存可解析的 200 完整内层 result_head.body。
    显式排除 detail 与 parent_list 专用 body_kind 标记槽位。
    """
    rh = rec.get("result_head") if isinstance(rec.get("result_head"), str) else ""
    dec = _checklist._decode_result_head(rh)
    return (isinstance(dec, dict) and dec.get("status") == 200
            and not dec.get("truncated") and not rec.get("response_truncated")
            and dec.get("body_kind") not in ("detail", "parent_list")
            and isinstance(dec.get("body"), str) and bool(dec["body"]))


def l0_param_diff_gate_enabled() -> bool:
    """回滚开关：L0 模型试探 query 参数是否经裸请求基线差分门禁过滤（FX_L0_PARAM_DIFF_GATE=0 关闭）。"""
    return os.environ.get("FX_L0_PARAM_DIFF_GATE", "1").strip() != "0"


_AUTOINDEX_SORT_QUERY_RE = re.compile(r"\A[Cc]=[NMSD][;&][Oo]=[AD]\Z")


def _discovery_url(page_url, ref):
    """相对引用转完整 URL，去片段并复用工具层的作用域检查；拒绝含反斜杠/控制字符/userinfo 的歧义 URL。"""
    import tools as _tools
    try:
        ref = str(ref or "").strip()
        if not ref or ref.startswith("#") or "\\" in ref or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in ref):
            return None
        joined = urllib.parse.urljoin(page_url, ref)
        if not auth._origin(joined):
            return None
        parts = urllib.parse.urlsplit(joined)
        if parts.scheme.lower() not in ("http", "https"):
            return None
        url = urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(),
                                       parts.path or "/", parts.query, ""))
        if not auth._urllib3_origin_matches(url, auth._origin(url)):
            return None
        _tools.check_scope(url)
        return url
    except Exception:                                            # noqa: BLE001
        return None


def _form_action_url(page_url, action_ref, method="GET"):
    """HTML5 表单 action 规范化：空 action 或纯片段 # 绑定当前 page_url，非空沿用 _discovery_url 作用域校验。"""
    import tools as _tools
    ref = str(action_ref or "").strip()
    m = str(method or "GET").strip().upper()
    if not ref or ref.startswith("#"):
        try:
            base_s = str(page_url or "").strip()
            if not base_s or "\\" in base_s or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in base_s):
                return None
            parts = urllib.parse.urlsplit(base_s)
            if parts.scheme.lower() not in ("http", "https"):
                return None
            query = "" if m in SAFE_METHODS else parts.query
            url = urllib.parse.urlunsplit((
                parts.scheme.lower(), parts.netloc.lower(),
                parts.path or "/", query, "",
            ))
            if not auth._origin(url) or not auth._urllib3_origin_matches(url, auth._origin(url)):
                return None
            _tools.check_scope(url)
            return url
        except Exception:                                         # noqa: BLE001
            return None
    return _discovery_url(page_url, ref)


_FORM_DEFAULT_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|csrf|xsrf|nonce|auth|jwt|session|cookie|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|sig(?:nature)?|hash|bearer)",
    re.I,
)
_FORM_DEFAULT_HIGH_ENTROPY_RE = re.compile(
    r"^(?:eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[0-9a-fA-F]{24,}|[A-Za-z0-9+/_=-]{32,})$"
)


def _sanitize_form_defaults(raw_defaults):
    """清洗表单非敏安全默认值，拒绝凭据/高熵令牌/脱敏冲突项（最多保留 12 项）。"""
    if not isinstance(raw_defaults, dict):
        return {}
    clean = {}
    for raw_k, raw_v in raw_defaults.items():
        if len(clean) >= 12:
            break
        names = contracts.sanitize_param_names([raw_k], max_items=1)
        if not names:
            continue
        key = names[0]
        if _FORM_DEFAULT_SENSITIVE_KEY_RE.search(key):
            continue
        if not isinstance(raw_v, str):
            continue
        val = raw_v.strip()
        if not val or len(val) > 64 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
            continue
        if _FORM_DEFAULT_HIGH_ENTROPY_RE.match(val):
            continue
        try:
            if auth.redact(val) != val:
                continue
        except Exception:                                         # noqa: BLE001
            continue
        clean[key] = val
    return clean


def _pageish(url):
    path = urllib.parse.urlsplit(url).path
    ext = os.path.splitext(path)[1].lower()
    return path.endswith("/") or ext in ("", ".html", ".htm", ".xhtml",
                                         ".php", ".asp", ".aspx", ".jsp", ".js", ".mjs")


def _fetch_discovery(url, write_rec, note, *, endpoint=None, session=None, headers=None,
                     retain_audit_body=False,
                     verified_identity=False, expected_origin=None, bound_route=False,
                     max_bytes=3 * 1024 * 1024, breaker=None, raw_body=False):
    """有界读取页面/脚本；重定向由调用方重新入队，每次请求都留审计。"""
    import tools as _tools
    status, length, content_type, content_disposition, json_like = None, 0, "", "", False
    empty_body = b"" if raw_body else ""
    # 候选正文与投影父列表初值均为 None，仅在流完整读完且上下文正常退出、所有校验通过后才赋值。
    audit_body = None
    audit_parent_list = None
    # method 键在但值为 None 时 .get 默认值不生效。
    method = ((endpoint or {}).get("method") or "GET").upper()
    if method not in SAFE_METHODS:
        write_rec(url, None, 0, "写方法待 L2 执行 " + url, **(endpoint or {}))
        return None, {}, empty_body
    breaker = breaker if breaker is not None else rate_breaker.current_breaker()
    surv_guard = rate_breaker.current_run_guard()
    lease = None
    try:
        from contextlib import nullcontext
        _tools.check_scope(url)
        if breaker:
            lease = breaker.acquire(url)
            if lease is None:
                note += " · 限流冷却，跳过"
                return None, {}, empty_body
        client = session or pathscan.requests
        request = client.get if method in ("GET", "VIEW") else (
            lambda url, **kw: client.request(method, url, **kw))
        act_px = _tools.get_active_proxy()
        req_kw = dict(
            headers={**pathscan._UA, **(headers or {})},
            timeout=8,
            verify=False,
            allow_redirects=False,
            stream=True,
        )
        if act_px:
            req_kw["proxies"] = {"http": act_px, "https": act_px}
        slot_cm = surv_guard.acquire_slot(url) if surv_guard is not None else nullcontext()
        with slot_cm:
            with request(url, **req_kw) as resp:
                status = resp.status_code
                content_type = header_value(resp.headers, "Content-Type")
                content_disposition = header_value(resp.headers, "Content-Disposition")
                attachment = is_attachment_disposition(content_disposition)
                response_headers = resp.headers
                if attachment:
                    content_type = content_type.partition(";")[0].strip()
                    response_headers = {"Content-Type": content_type, "Content-Disposition": "attachment"}
                if breaker and rate_breaker.is_limit_response(status, resp.headers):
                    if breaker.record_response(lease, status, resp.headers) == "rate_limited":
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
                if attachment:
                    # attachment 响应不解码也不回传正文，防止 JSON 附件经 _collect_ids 泄露进 l0_ids.json。
                    body = empty_body
                    json_like = False
                elif raw_body:
                    body = raw
                    json_like = False
                else:
                    body = raw.decode(resp.encoding or "utf-8", errors="replace")
                    json_like = "json" in content_type.lower() or body.lstrip().startswith(("{", "["))
                    if status is not None and 200 <= status < 300 and json_like and body:
                        try:
                            parsed_j = json.loads(body)
                            jkeys = []
                            if isinstance(parsed_j, dict):
                                jkeys = [str(k) for k in list(parsed_j.keys())[:24]]
                            elif isinstance(parsed_j, list) and parsed_j and isinstance(parsed_j[0], dict):
                                jkeys = [str(k) for k in list(parsed_j[0].keys())[:24]]
                            if jkeys:
                                endpoint = dict(endpoint or {}, l0_response_json_keys=jkeys)
                        except (ValueError, TypeError):
                            pass
        if breaker and not lease.settled:
            breaker.record_response(lease, status, response_headers)
        if surv_guard is not None:
            sg_sample = "" if (attachment or raw_body) else (body or "")[:8192]
            sg_act = surv_guard.record_response(url, status, response_headers, sg_sample)
            is_anon_disc = (
                not verified_identity
                and session is None
                and not raw_body
                and not any(
                    str(hk).lower() in ("authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token")
                    for hk in (headers or {})
                )
            )
            if is_anon_disc and status == 200 and sg_act is None and method == "GET" and not attachment:
                surv_guard.register_clean_baseline(url, status, response_headers, sg_sample)
        if status == 405:
            allow_raw = header_value(response_headers, "Allow")
            if allow_raw:
                for tok in re.split(r"[\s,]+", allow_raw.upper()):
                    if tok in ("POST", "PUT", "PATCH", "DELETE"):
                        write_rec(
                            url, None, 0,
                            f"405 Allow 响应头声明允许 {tok} 方法",
                            method=tok,
                            declared_path=urllib.parse.urlsplit(url).path or "/",
                        )
        if retain_audit_body and not raw_body:
            audit_body = _eligible_audit_body(
                method, url, status, raw, content_disposition=content_disposition)
            # 无参父列表仅存投影主键行（无 name/filename），与列表正文分槽。
            if audit_body is None:
                audit_parent_list = _eligible_parent_list(
                    method, url, status, raw, content_disposition=content_disposition)
        return status, response_headers, body
    except rate_breaker.RateLimitCircuitOpen:
        note += " · 限流护栏熔断，跳过"
        return None, {}, empty_body
    except Exception as e:                                        # noqa: BLE001
        if lease is not None:
            breaker.record_error(lease, e)
        if surv_guard is not None:
            surv_guard.record_error(url, e)
        note += " · 抓取失败 %s" % type(e).__name__
        return status, {}, empty_body
    finally:
        if lease is not None:
            breaker.release_if_unsettled(lease)
        meta = dict(endpoint or {})
        meta.pop("audit_body", None)
        meta.pop("audit_parent_list", None)
        if audit_body is not None:
            meta["audit_body"] = audit_body
        if audit_parent_list is not None:
            meta["audit_parent_list"] = audit_parent_list
        write_rec(url, status, length, note, content_type=content_type,
                  json_like=json_like, **meta)


class _PageRefs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs = []
        self.forms = []
        self.form = None
        self._cur_select = None
        self.text = []
        self.comments = []
        self.in_script = False
        self.inline_scripts = []

    def handle_data(self, data):
        if self.in_script:
            self.inline_scripts.append(data)
        else:
            self.text.append(data)

    def handle_comment(self, data):
        if isinstance(data, str) and data.strip() and len(self.comments) < 80:
            self.comments.append(data.strip()[:2000])

    def handle_endtag(self, tag):
        if tag == "select":
            self._cur_select = None
        if tag == "form":
            self.form = None
            self._cur_select = None
        if tag == "script":
            self.in_script = False
        if tag in ("p", "div", "li"):
            self.text.append("\n")

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            self.in_script = True
        if tag == "form":
            m = (attrs.get("method") or "GET").strip().upper()
            if m not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                m = "GET"
            enctype = (attrs.get("enctype") or "").strip().lower()
            self.form = {
                "action": attrs.get("action") or "",
                "method": m,
                "enctype": enctype,
                "password": False,
                "username_key": "username",
                "password_key": "password",
                "fields": [],
                "hidden_fields": [],
                "file_fields": [],
                "has_file_input": False,
                "submit_targets": [],
                "defaults": {},
                "accept_attrs": [],
            }
            self._cur_select = None
            self.forms.append(self.form)
        if self.form is not None and tag in ("input", "textarea", "select"):
            kind = (attrs.get("type") or "text").strip().lower()
            name = (attrs.get("name") or "").strip()
            if name and name not in self.form["fields"] and len(self.form["fields"]) < 24:
                self.form["fields"].append(name)
            if tag == "select":
                self._cur_select = name or None
            if tag == "input":
                val = attrs.get("value")
                if kind == "file":
                    self.form["has_file_input"] = True
                    if name and name not in self.form["file_fields"]:
                        self.form["file_fields"].append(name)
                    acc = str(attrs.get("accept") or "").strip()
                    if acc and len(self.form["accept_attrs"]) < 8:
                        self.form["accept_attrs"].append(acc[:80])
                elif kind == "hidden" and name and name not in self.form["hidden_fields"]:
                    self.form["hidden_fields"].append(name)
                elif kind == "password":
                    self.form["password"] = True
                    self.form["password_key"] = name or "password"
                elif name and (kind in ("text", "email") or
                               attrs.get("autocomplete") == "username"):
                    self.form["username_key"] = name
                if (
                    name
                    and kind not in ("password", "file")
                    and isinstance(val, str)
                    and val.strip()
                    and len(self.form["defaults"]) < 16
                ):
                    if kind in ("radio", "checkbox"):
                        if "checked" in attrs or name not in self.form["defaults"]:
                            self.form["defaults"][name] = val.strip()[:64]
                    elif name not in self.form["defaults"]:
                        self.form["defaults"][name] = val.strip()[:64]
        if self.form is not None and tag == "option" and self._cur_select:
            opt_val = attrs.get("value")
            if isinstance(opt_val, str) and opt_val.strip() and len(self.form["defaults"]) < 16:
                if "selected" in attrs or self._cur_select not in self.form["defaults"]:
                    self.form["defaults"][self._cur_select] = opt_val.strip()[:64]
        if self.form is not None and tag == "button":
            bkind = (attrs.get("type") or "submit").strip().lower()
            bname = (attrs.get("name") or "").strip()
            bval = attrs.get("value")
            if bname and bkind in ("", "submit"):
                if bname not in self.form["fields"] and len(self.form["fields"]) < 24:
                    self.form["fields"].append(bname)
                if isinstance(bval, str) and bval.strip() and bname not in self.form["defaults"] and len(self.form["defaults"]) < 16:
                    self.form["defaults"][bname] = bval.strip()[:64]
        if self.form is not None and tag in ("button", "input") and attrs.get("formaction"):
            fa = (attrs.get("formaction") or "").strip()
            fm = (attrs.get("formmethod") or self.form.get("method") or "POST").strip().upper()
            if fa:
                self.form["submit_targets"].append((fa, fm))
        if tag == "br":
            self.text.append("\n")
        attr = {"a": "href", "script": "src", "form": "action"}.get(tag)
        if attr and (attr in attrs or tag == "form"):
            ref_m = (attrs.get("method") or "GET").strip().upper()
            if tag == "form" and ref_m not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                ref_m = "GET"
            self.refs.append((tag, attrs.get(attr) or "", ref_m))


_HTML_COMMENT_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_\-./:])(/[A-Za-z][A-Za-z0-9_\-./]{2,120}(?:\?[A-Za-z0-9_.\-=&%/]{1,120})?)"
)


def _html_comment_endpoints(comments, source):
    """从 HTML 注释中提取未加引号的相对路径线索（如 `<!-- SSO: /login?next=/dashboard -->`）。"""
    out, seen = [], set()
    for ctext in comments or ():
        if not isinstance(ctext, str):
            continue
        for m in _HTML_COMMENT_PATH_RE.finditer(ctext):
            p = m.group(1).rstrip(".,;:)")
            if p.startswith("//") or contracts.STATIC_EXT_RE.search(p.split("?", 1)[0]):
                continue
            if p not in seen:
                seen.add(p)
                out.append(_endpoint_fields(p, source, "GET"))
    return out


def _form_endpoint_extras(form, page_url):
    """将 HTML <form> 解析结果转为标准化的 L0 请求契约元数据（不含敏感值）。"""
    if not isinstance(form, dict):
        return {}
    method = str(form.get("method") or "GET").upper()
    fields = contracts.sanitize_param_names(form.get("fields") or (), max_items=16)
    enctype = str(form.get("enctype") or "").split(";")[0].strip().lower()
    file_fields = contracts.sanitize_param_names(form.get("file_fields") or (), max_items=8)
    # 仅真实 <input type=file>（或已采到文件字段名）才算上传表单；
    # 纯文本字段的 multipart 表单不得生成 upload 任务。
    has_file = bool(form.get("has_file_input")) or bool(file_fields)
    extras = {"form_page": page_url}
    if method in SAFE_METHODS:
        if fields:
            extras["query_params"] = fields
    else:
        if fields:
            extras["body_params"] = fields
        if has_file:
            extras["request_content_type"] = "multipart/form-data"
            extras["has_file_input"] = True
            if file_fields:
                extras["file_fields"] = file_fields
        elif enctype == "multipart/form-data":
            extras["request_content_type"] = "multipart/form-data"
        elif enctype in ("application/x-www-form-urlencoded", "application/json", "text/plain"):
            extras["request_content_type"] = enctype
        elif fields:
            extras["request_content_type"] = "application/x-www-form-urlencoded"
    clean_defaults = _sanitize_form_defaults(form.get("defaults"))
    if clean_defaults:
        extras["form_defaults"] = clean_defaults
    accept_attrs = form.get("accept_attrs") or ()
    if any(isinstance(a, str) and "xml" in a.lower() for a in accept_attrs):
        extras["accepts_xml"] = True
    return extras


def _page_pass(base, scope, seed_pages, write_rec, budget, wildcard=False, scope_ports=None):
    """广度优先读取 HTML 引用，表单只记录目标、方法与字段契约，不提交。"""
    import tools as _tools
    _tools.set_scope(scope, ports=scope_ports, wildcard=wildcard)
    result = {
        "pages": [], "scripts": [], "forms": [], "html_comments": [],
        "bodies": {},
    }
    seen = {kind: set() for kind in ("pages", "scripts", "forms")}
    declared = []
    queue = deque()

    def _merge_extra(target_dict, extra_fields):
        if not isinstance(extra_fields, dict):
            return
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
            elif ev not in (None, ""):
                target_dict[ek] = ev

    def add(ref, source, kind="pages", method=None, extra_fields=None):
        eff_method = (method or "GET").upper()
        url = (
            _form_action_url(source, ref, eff_method)
            if kind == "forms"
            else _discovery_url(source, ref)
        )
        if not url:
            return
        if kind == "pages":
            _up = urllib.parse.urlsplit(url)
            if _up.query and _AUTOINDEX_SORT_QUERY_RE.fullmatch(_up.query):
                url = urllib.parse.urlunsplit((_up.scheme, _up.netloc, _up.path or "/", "", ""))
        ext = os.path.splitext(urllib.parse.urlsplit(url).path)[1].lower()
        if kind == "pages" and ext in (".js", ".mjs"):
            kind = "scripts"
        ref_str = str(ref or "").strip()
        if kind == "forms" and (not ref_str or ref_str.startswith("#")):
            u_parts = urllib.parse.urlsplit(url)
            eff_ref = urllib.parse.urlunsplit(("", "", u_parts.path or "/", u_parts.query, ""))
        else:
            eff_ref = ref
        key = (eff_method, url) if kind == "forms" else url
        if key in seen[kind]:
            if kind == "forms" and extra_fields:
                ef = _endpoint_fields(eff_ref, source, eff_method)
                _merge_extra(ef, extra_fields)
                write_rec(url, None, 0,
                          "表单字段补充来自 %s" % source,
                          **{k: v for k, v in ef.items() if k != "url"})
            return
        seen[kind].add(key)
        if kind == "scripts" and len(result[kind]) >= SCRIPT_BUDGET:
            write_rec(url, None, 0, "页面引用来自 %s · 脚本预算已满，跳过" % source,
                      **_endpoint_fields(eff_ref, source, eff_method))
            return
        entry_url = url if kind == "forms" else _endpoint_url(source, eff_ref)
        entry = {"url": entry_url or url,
                 **_endpoint_fields(eff_ref, source, eff_method)}
        _merge_extra(entry, extra_fields)
        result[kind].append(entry)
        if ext in (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                   ".woff", ".woff2", ".ttf", ".map"):
            entry["skipped"] = True
            write_rec(url, None, 0, "页面引用来自 %s · 静态资源，跳过" % source,
                      **{k: v for k, v in entry.items() if k not in ("url", "skipped")})
        elif kind == "pages":
            queue.append(entry)
        elif kind == "forms":
            note = ("写方法待 L2 执行 %s · 页面引用来自 %s" % (url, source)
                    if eff_method not in SAFE_METHODS else
                    "页面引用来自 %s · form method=%s" % (source, eff_method))
            if entry.get("has_file_input"):
                note += " · multipart 文件上传表单"
            if entry["template"]:
                note += " · 模板尚未绑定真实标识符"
            write_rec(url, None, 0,
                      note,
                      **{k: v for k, v in entry.items() if k != "url"})

    for seed in seed_pages:
        if isinstance(seed, dict):
            add(seed["url"], seed.get("from") or base)
        else:
            add(seed, base)
    fetched = 0
    while queue and fetched < min(PAGE_BUDGET, max(0, budget)):
        entry = queue.popleft()
        url = entry["url"]
        if entry["template"]:
            declared.append(entry)
            continue
        fetched += 1
        status, headers, body = _fetch_discovery(
            url, write_rec, "页面抓取，引用来自 %s" % entry["from"],
            endpoint={k: v for k, v in entry.items() if k != "url"})
        if status in (301, 302, 303, 307, 308) and headers.get("Location"):
            add(headers["Location"], url)
            continue
        if not status or not 200 <= status < 300:
            continue
        ctype = headers.get("Content-Type", "").lower()
        ct_base = ctype.split(";", 1)[0].strip()
        is_html_resp = (
            ("html" in ct_base)
            or (
                ct_base in ("", "application/xhtml+xml")
                and body.lstrip().startswith("<")
                and not body.lstrip().lower().startswith(("<?php", "<?xml"))
            )
        )
        if not is_html_resp:
            continue
        result["bodies"][url] = body
        parser = _PageRefs()
        parser.feed(body)
        try:
            import js_analysis as _inline_jsa
        except ImportError:
            _inline_jsa = None
        inline_for_endpoints = []
        if parser.inline_scripts:
            inline_bucket = result.setdefault("inline_scripts", [])
            for block in parser.inline_scripts:
                if not isinstance(block, str) or not block.strip():
                    continue
                _has_openapi_embed = bool(
                    re.search(r"__redoc_state\s*=|SwaggerUIBundle\s*\(|swaggerDoc\b|swaggerSpec\b", block[:4096])
                )
                if _inline_jsa is not None and _inline_jsa.is_vendor_js_asset("", block[:2048]) and not _has_openapi_embed:
                    continue
                if not _has_openapi_embed:
                    inline_for_endpoints.append(block)
                if len(inline_bucket) < 20:
                    inline_bucket.append(block[:2_097_152] if _has_openapi_embed else block[:200_000])
        if parser.comments:
            for ctext in parser.comments:
                if len(result["html_comments"]) < 100:
                    result["html_comments"].append({"url": url, "text": ctext})
        declared.extend(_source_endpoints(
            "\n".join(inline_for_endpoints + parser.text + parser.comments), url
        ))
        declared.extend(_html_comment_endpoints(parser.comments, url))
        for form in parser.forms:
            f_method = str(form.get("method") or "GET").upper()
            action = _form_action_url(url, form["action"], f_method)
            if action:
                result["forms"].append(dict(form, url=action))
                f_extras = _form_endpoint_extras(form, url)
                add(form.get("action") or "", url, "forms", f_method, extra_fields=f_extras)
                for sub_act, sub_m in form.get("submit_targets") or ():
                    add(sub_act, url, "forms", sub_m, extra_fields=_form_endpoint_extras(
                        dict(form, method=sub_m), url
                    ))
        for tag, ref, method in parser.refs:
            if tag == "form":
                continue
            kind = {"a": "pages", "script": "scripts"}[tag]
            add(ref, url, kind, None)
    _probe_endpoints(declared, write_rec)
    for entry in queue:
        entry["skipped"] = True
        entry["budget_skipped"] = True
        write_rec(entry["url"], None, 0,
                  "页面引用来自 %s · 页面预算已满，跳过" % entry["from"],
                  **{k: v for k, v in entry.items() if k not in ("url", "skipped", "budget_skipped")})
    return result


def _join(prefix, word):
    """拼路径时保证只有一个斜杠。word 以 / 开头、prefix 以 / 结尾都会踩到。"""
    p = (prefix or "").strip("/")
    w = (word or "").lstrip("/")
    return ("/" + p + "/" + w) if p else ("/" + w)


def _with_slash(path):
    """末段无扩展名时补一个尾斜杠变体。"""
    seg = (path or "").rstrip("/").rsplit("/", 1)[-1]
    if not seg or "." in seg or path.endswith("/"):
        return None
    return path + "/"


# Pass 3：从前端 JS bundle（含注释与字符串字面量）提取 API 路径与路由声明。
_JS_REF_RE = re.compile(r"""(?:src|href)\s*=\s*["']([^"']+\.m?js(?:\?[^"']*)?)["']""", re.I)
_PATH_IN_JS_RE = re.compile(
    r"""(?<![A-Za-z0-9_\-/])/(?:api|rest|internal)/[A-Za-z0-9_][A-Za-z0-9_/\-{}.<>:]{1,60}(?:\?[^"'`\s#]{1,160})?(?:\#[^"'`\s]{1,80})?""")
_ROUTE_IN_JS_RE = re.compile(r"""["'`](/[^"'`\s]{1,160})["'`]""")
_TPL_BASE_IN_JS_RE = re.compile(
    r"""`(\$\{[A-Za-z_$][A-Za-z0-9_$.]*\}/[^`\s"'\\]{1,180})`"""
)
_PLACEHOLDER_RE = re.compile(
    r"\{([A-Za-z_][\w-]*)\}|<([A-Za-z_][\w-]*)>|(?<=[/=:#]):([A-Za-z_][\w-]*)")
_METHOD_RE = re.compile(
    r"""["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)["']|\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)\b|"""
    r"""(?i:\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)["'])""")
_OPERATION_ROW_RE = re.compile(
    r"""\[\s*["'][^"'\n]*["']\s*,\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|VIEW)["']\s*,\s*(["'])(/[^"'\n]+)\2((?:\s*,\s*["'][^"'\n]*["'])*)\s*\]""", re.I)


def _placeholder_names(text):
    return list(dict.fromkeys(next(g for g in m.groups() if g)
                              for m in _PLACEHOLDER_RE.finditer(text)))


_JS_GROUP_HEAD_RE = re.compile(r"""(?:([A-Za-z_][\w-]*)|["']([A-Za-z_][\w-]*)["'])\s*:\s*\[""")


def _js_group_spans(src):
    """纯粹按 JS 对象属性数组字面量定界分组块（不含任何业务词硬编码）。"""
    spans = []
    n = len(src)
    for m in _JS_GROUP_HEAD_RE.finditer(src):
        name = m.group(1) or m.group(2)
        depth = 0
        quote = None
        escaped = False
        i = m.end() - 1
        while i < n:
            ch = src[i]
            if quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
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
            i += 1
    return spans


def _enclosing_js_group(pos, spans):
    best = None
    for s, e, name in spans:
        if s <= pos < e:
            if best is None or (e - s) < (best[1] - best[0]):
                best = (s, e, name)
    return best[2] if best else None


def _endpoint_fields(path, source, method="GET", body_params=(), *, source_group=None, group_order=None):
    parts = urllib.parse.urlsplit(path)
    out = {"method": (method or "GET").upper(), "declared_path": path,
           "path_params": _placeholder_names(parts.path + "#" + parts.fragment),
           "body_params": list(body_params),
           "query_params": list(dict.fromkeys(k for k, _ in
               urllib.parse.parse_qsl(parts.query, keep_blank_values=True))),
           "from": source, "template": bool(_PLACEHOLDER_RE.search(path))}
    if isinstance(source_group, str) and source_group.strip():
        out["source_group"] = source_group.strip()
    if isinstance(group_order, int):
        out["group_order"] = group_order
    return out


def _endpoint_url(source, path):
    """HTTP 抓取仍由作用域检查约束，端点产品保留前端片段。"""
    url = _discovery_url(source, path)
    fragment = urllib.parse.urlsplit(path).fragment
    return url + "#" + fragment if url and fragment else url


def _clean_js_candidate_path(raw_path, *, allow_full_url=False):
    """复用 js_analysis 权威路径清洗逻辑，并保留前端 hash 路由片段。"""
    if not isinstance(raw_path, str):
        return ""
    import js_analysis as _jsa
    return _jsa.clean_js_candidate_path(
        raw_path, allow_full_url=allow_full_url, keep_fragment=True,
    )


def _same_js_call_context(between):
    """引号感知的轻量调用/对象定界检查：拒绝跨语句 `;`、跨注释边界或闭合外层 `}`/`)`/`]` 的方法误绑。"""
    if not isinstance(between, str):
        return False
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    quote = None
    escaped = False
    n = len(between)
    for idx, ch in enumerate(between):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            continue
        if ch == ";":
            return False
        if ch == "/" and idx + 1 < n and between[idx + 1] in ("*", "/"):
            return False
        if ch == "*" and idx + 1 < n and between[idx + 1] == "/":
            return False
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                return False
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                return False
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                return False
    return True


def _enclosing_quote_span(src, m_start, m_end, line_start, line_end):
    """若非引号正则命中的路径位于短字符串/模板字面量内，返回包含外层引号的区间以避免引号极性反转。"""
    left_lim = max(line_start, m_start - 160)
    right_lim = min(line_end, m_end + 160)
    lq_idx, lq_ch = -1, None
    for i in range(m_start - 1, left_lim - 1, -1):
        ch = src[i]
        if ch == ";":
            break
        if i + 1 <= m_start and src[i:i + 2] in ("/*", "*/", "//"):
            break
        if ch in ("'", '"', "`"):
            bs = 0
            k = i - 1
            while k >= left_lim and src[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0:
                lq_idx, lq_ch = i, ch
                break
    if lq_ch is None:
        return m_start, m_end
    for j in range(m_end, right_lim):
        ch = src[j]
        if j + 1 < right_lim and src[j:j + 2] in ("/*", "*/", "//"):
            break
        if ch == lq_ch:
            bs = 0
            k = j - 1
            while k >= m_end and src[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 0:
                return lq_idx, j + 1
    return m_start, m_end


def _source_endpoints(src, source):
    """先认操作表与结构化 fetch/axios/XHR 调用，再补同行方法与注释路径。"""
    if not isinstance(src, str) or not src:
        return []
    out, covered = [], []
    seen_structured = {}
    group_spans = _js_group_spans(src)
    for m in _OPERATION_ROW_RE.finditer(src):
        path = _clean_js_candidate_path(m.group(3))
        if not path or len(path) > 160:
            continue
        fields = re.findall(r"[\"']([^\"']+)[\"']", m.group(4))
        grp = _enclosing_js_group(m.start(), group_spans)
        rec = _endpoint_fields(path, source, m.group(1), fields,
                               source_group=grp, group_order=m.start())
        out.append(rec)
        seen_structured[(rec["method"], path)] = rec
        covered.append(m.span())
    try:
        import js_analysis as _jsa
        js_routes = _jsa.extract_js_routes(src)
    except Exception:                                             # noqa: BLE001
        js_routes = []
    for rt in js_routes:
        if not isinstance(rt, dict):
            continue
        rpath = _clean_js_candidate_path(rt.get("path"), allow_full_url=True)
        rmethod = str(rt.get("method") or "GET").upper()
        if not rpath or len(rpath) > 200:
            continue
        bparams = contracts.sanitize_param_names(rt.get("body_params") or (), max_items=16)
        ct = str(rt.get("content_type") or "").strip().lower()
        prev = seen_structured.get((rmethod, rpath))
        if prev is not None:
            if bparams:
                prev["body_params"] = list(dict.fromkeys(list(prev.get("body_params") or []) + bparams))
            if ct and not prev.get("request_content_type"):
                prev["request_content_type"] = ct
            continue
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
            raw_cand = (
                m.group(1) if rx in (_ROUTE_IN_JS_RE, _TPL_BASE_IN_JS_RE)
                else m.group(0).rstrip(",;")
            )
            path = _clean_js_candidate_path(raw_cand)
            if not path:
                continue
            line_start = src.rfind("\n", 0, m.start()) + 1
            raw_end = src.find("\n", m.end())
            line_end = raw_end if raw_end != -1 else len(src)
            method = "GET"
            has_method_token = False
            win_start = max(line_start, m.start() - 120)
            win_end = min(line_end, m.end() + 120)
            q_start, q_end = (
                _enclosing_quote_span(src, m.start(), m.end(), line_start, line_end)
                if rx is _PATH_IN_JS_RE else (m.start(), m.end())
            )
            valid_candidates = []
            for t in _METHOD_RE.finditer(src, win_start, win_end):
                if t.end() <= m.start():
                    eff_s = q_start if t.end() <= q_start else m.start()
                    between = src[t.end():eff_s]
                elif t.start() >= m.end():
                    eff_e = q_end if t.start() >= q_end else m.end()
                    between = src[eff_e:t.start()]
                else:
                    continue
                if _same_js_call_context(between):
                    valid_candidates.append((len(between), abs(t.start() - m.start()), t))
            if valid_candidates:
                has_method_token = True
                _, _, nearest = min(valid_candidates, key=lambda item: (item[0], item[1]))
                method = next(g for g in nearest.groups() if g)
            if path.endswith("/") and rx is _ROUTE_IN_JS_RE:
                mc = re.match(
                    r"(?:\s*\+\s*|\s*\)?\s*\.\s*concat\s*\(\s*)([A-Za-z_$][\w$.]{0,40})",
                    src[m.end():min(line_end, m.end() + 64)],
                )
                if mc:
                    leaf = mc.group(1).rsplit(".", 1)[-1]
                    concat_p = path + "{" + leaf + "}"
                    if (method.upper(), concat_p) in seen_structured or (
                        method.upper() == "GET" and concat_p in write_paths and not has_method_token
                    ):
                        covered.append(m.span())
                        continue
            if (method.upper(), path) in seen_structured:
                covered.append(m.span())
                continue
            if method.upper() == "GET" and path in write_paths and not has_method_token:
                covered.append(m.span())
                continue
            grp = _enclosing_js_group(m.start(), group_spans)
            out.append(_endpoint_fields(path, source, method,
                                        source_group=grp, group_order=m.start()))
            covered.append(m.span())
    return out


def _enumeration_pathscan(args):
    """L0 候选和基线均逐请求检查作用域，仅使用 GET。"""
    import tools as _tools
    return pathscan.run_pathscan({**args, "_scope_check": _tools.check_scope,
                                  "_skip_write_confirm": True,
                                  "_breaker": rate_breaker.current_breaker()})


def _probe_endpoints(endpoints, write_rec):
    """模板单独留底；1/2 探测失败也不会吞掉未绑定声明。"""
    found, seen, probed = 0, set(), set()
    get_groups = {}
    for fields in endpoints:
        fields = {k: v for k, v in fields.items() if k != "url"}
        path, source = fields["declared_path"], fields["from"]
        url = _endpoint_url(source, path)
        key = (fields["method"], url, path)
        if not url:
            continue
        if fields["method"] not in SAFE_METHODS:
            write_rec(url, None, 0, "写方法待 L2 执行 " + url, **fields)
            continue
        if key in seen:
            note = "源代码补充声明"
            if fields["template"]:
                note += " · 模板尚未绑定真实标识符"
            write_rec(url, None, 0, note, **fields)
            continue
        seen.add(key)
        if fields["template"]:
            write_rec(url, None, 0, "源代码声明的模板尚未绑定真实标识符", **fields)
        candidates = [path]
        if fields["template"]:
            candidates = [_PLACEHOLDER_RE.sub(value, path) for value in ("1", "2")]
        for candidate in candidates:
            bound = _endpoint_url(source, candidate)
            if not bound:
                continue
            probe_key = (fields["method"], bound)
            if probe_key in probed:
                continue
            if len(probed) >= 80:
                if not fields["template"]:
                    write_rec(url, None, 0, "源代码声明 · 路径探测预算已满", **fields)
                continue
            probed.add(probe_key)
            parts = urllib.parse.urlsplit(bound)
            if fields["method"] == "GET" and not parts.query and not parts.fragment:
                origin = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))
                get_groups.setdefault(origin, {})[parts.path] = dict(fields, template=False)
                continue
            status, _headers, _body = _fetch_discovery(
                bound, write_rec, "源代码路径探测，引用来自 %s" % source,
                endpoint=dict(fields, template=False))
            if status is not None and status != 404:
                found += 1
    # 普通 GET 保留 pathscan 的噪声过滤，枚举不做写方法确认。
    allow_405_probed = 0
    for origin, paths in get_groups.items():
        try:
            result = _enumeration_pathscan({"base_url": origin, "paths": list(paths),
                                            "no_trim": True})
        except Exception:                                        # noqa: BLE001
            continue
        for status, items in (result.get("hits") or {}).items():
            for path, length in items:
                fields = paths.get(path)
                if fields is None:
                    continue
                st = int(status) if str(status).isdigit() else 500
                if st == 405 and allow_405_probed < 12:
                    allow_405_probed += 1
                    _fetch_discovery(
                        origin + path, write_rec,
                        "源代码路径 405 Allow 探测，引用来自 %s" % fields["from"],
                        endpoint=dict(fields, template=False),
                    )
                else:
                    write_rec(origin + path, st, length,
                              "源代码路径探测，引用来自 %s" % fields["from"], **fields)
                found += 1
    return found


try:
    import js_analysis as _vendor_jsa
except ImportError:
    _vendor_jsa = None

_VENDOR_JS_RE = (
    _vendor_jsa.VENDOR_JS_ASSET_RE
    if _vendor_jsa is not None
    else re.compile(
        r"(?:^|/)(?:vendor|vendors|polyfill|polyfills|chunk-vendors|jquery|react(?:-dom)?|"
        r"vue(?:\.runtime)?|angular|lodash|bootstrap|"
        r"swagger-ui(?:-bundle|-standalone-preset)?|redoc(?:\.standalone)?|graphiql)"
        r"(?:[-._][A-Za-z0-9_.-]*)?\.(?:m?js|js\.map|map)$",
        re.I,
    )
)
_CHUNK_MAP_VAL_RE = re.compile(r"^[A-Za-z0-9_.\-/~]{1,120}$")
_CHUNK_MAP_INDEX_RE = re.compile(r"\}\s*\[\s*([A-Za-z_$][\w$]*)\s*\]")
_CHUNK_SUFFIX_RE = re.compile(
    r"""^\s*(?:\|\|\s*(?:[A-Za-z_$][\w$]*|["'][A-Za-z0-9_.\-]*["'])\s*)?\)?\s*\+\s*(["'])(\.[A-Za-z0-9_.\-]*m?js(?:\?[A-Za-z0-9_.\-=&]*)?)\1""",
    re.I,
)
_WEBPACK_PUBLIC_PATH_RE = re.compile(
    r"""(?:\b__webpack_require__|[A-Za-z_$][\w$]*)\s*\.\s*p\s*=\s*(["'])([^"'`<>\s]{0,120})\1"""
)
_WEBPACK_TERNARY_CHUNK_RE = re.compile(
    r"""(["'])((?:/|(?:static|assets|js|chunks|dist|build)/)[A-Za-z0-9_.\-/]*)\1\s*\+\s*\(([^;{}]{3,600}?)\)\s*\+\s*(["'])(\.(?:chunk\.)?m?js)\4""",
    re.I,
)
_DYN_IMPORT_JS_RE = re.compile(
    r"""\bimport\s*\(\s*(?:/\*[\s\S]{0,160}?\*/\s*)?(["'])([^"'`<>\s]{1,200}?\.m?js(?:\?[A-Za-z0-9_.\-=&]*)?)\1\s*\)""",
    re.I,
)
_JS_ARRAY_LITERAL_RE = re.compile(r"\[([^\[\]]{3,32768})\]")
_QUOTED_JS_ASSET_RE = re.compile(
    r"""(["'])([^"'`<>\s]{1,200}?\.m?js(?:\?[A-Za-z0-9_.\-=&]*)?)\1""",
    re.I,
)
_NEXT_STATIC_BUILD_RE = re.compile(
    r"""((?:/[A-Za-z0-9_.\-]+)?/_next/static/([A-Za-z0-9_~.\-]{2,80})/)"""
)
_NEXT_RESERVED_STATIC_DIRS = frozenset({"chunks", "css", "media", "webpack", "images", "fonts"})
_NEXT_DATA_BUILD_ID_RE = re.compile(r"""["']buildId["']\s*:\s*["']([A-Za-z0-9_~.\-]{2,80})["']""")
_NEXT_MANIFEST_CHUNK_RE = re.compile(
    r"""(["'])((?:(?:/[A-Za-z0-9_.\-]+)?/_next/)?static/chunks/[A-Za-z0-9_.\-/%~]+\.m?js(?:\?[A-Za-z0-9_.\-=&]*)?)\1""",
    re.I,
)
_FORBIDDEN_CHUNK_PATH_CHARS = frozenset("{}<>\\$*\"'`;,() ")


def l0_chunk_harvest_enabled() -> bool:
    """回滚开关：FX_L0_CHUNK_HARVEST=0 时回退 JS_BUDGET=20 与单层扫描路径。"""
    return os.environ.get("FX_L0_CHUNK_HARVEST", "1").strip() != "0"


def l0_multi_auth_browser_enabled() -> bool:
    """回滚开关：FX_L0_MULTI_AUTH_BROWSER=0 时回退单身份认证态浏览器重爬。"""
    return os.environ.get("FX_L0_MULTI_AUTH_BROWSER", "1").strip() != "0"


def l0_sourcemap_probe_limit() -> int:
    """非 vendor 脚本 SourceMap 探测配额（默认 24；可用 FX_L0_SOURCEMAP_QUOTA 调回 6）。"""
    raw = os.environ.get("FX_L0_SOURCEMAP_QUOTA", str(MAX_SOURCEMAP_PROBES)).strip()
    try:
        val = int(raw)
    except ValueError:
        val = MAX_SOURCEMAP_PROBES
    return max(1, min(MAX_SOURCEMAP_PROBES, val))


def _is_html_soft_404_js(body: object) -> bool:
    """识别 SPA 路由兜底返回的 HTTP 200 HTML 软 404（去除前导 BOM/空白后以 `<` 开头）。"""
    if not isinstance(body, str) or not body:
        return False
    return body.lstrip("\ufeff \t\r\n").startswith("<")


def _find_matching_open_brace(text: str, close_idx: int, max_back: int = 32768) -> int:
    """从 `}` 位置向左做引号感知的花括号配对，返回对应 `{` 的下标，失败返回 -1。"""
    limit = max(0, close_idx - max_back)
    depth = 0
    i = close_idx
    while i >= limit:
        ch = text[i]
        if ch in ('"', "'", "`"):
            quote = ch
            i -= 1
            while i >= limit:
                if text[i] == quote:
                    bs = 0
                    k = i - 1
                    while k >= limit and text[k] == "\\":
                        bs += 1
                        k -= 1
                    if bs % 2 == 0:
                        break
                i -= 1
            i -= 1
            continue
        if ch == "}":
            depth += 1
        elif ch == "{":
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return -1


def _parse_flat_str_map(inner: str) -> dict[str, str] | None:
    """安全解析扁平 `{key: "hash_or_name", ...}` 映射表；含嵌套表达式或非法值时返回 None。"""
    s = inner.strip()
    if not s:
        return {}
    out: dict[str, str] = {}
    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        # 解析 key（引号字符串或无引号数字/科学计数法/标识符）
        if s[i] in ('"', "'"):
            q = s[i]
            i += 1
            ks = i
            while i < n and s[i] != q:
                if s[i] == "\\":
                    return None
                i += 1
            if i >= n:
                return None
            key = s[ks:i]
            i += 1
        else:
            ks = i
            while i < n and (s[i].isalnum() or s[i] in ("_", "$", "+", "-", ".")):
                i += 1
            raw_k = s[ks:i].strip()
            if not raw_k:
                return None
            if re.fullmatch(r"\d+[eE]\+?\d+", raw_k):
                try:
                    key = str(int(float(raw_k)))
                except (ValueError, OverflowError):
                    return None
            elif re.fullmatch(r"[A-Za-z0-9_$]+", raw_k):
                key = raw_k
            else:
                return None
        if not key or len(key) > 80 or any(c in _FORBIDDEN_CHUNK_PATH_CHARS for c in key):
            return None
        while i < n and s[i].isspace():
            i += 1
        if i >= n or s[i] != ":":
            return None
        i += 1
        while i < n and s[i].isspace():
            i += 1
        if i >= n or s[i] not in ('"', "'"):
            return None
        vq = s[i]
        i += 1
        vs = i
        while i < n and s[i] != vq:
            if s[i] == "\\":
                return None
            i += 1
        if i >= n:
            return None
        val = s[vs:i]
        i += 1
        if not _CHUNK_MAP_VAL_RE.fullmatch(val):
            return None
        out[key] = val
        while i < n and s[i].isspace():
            i += 1
        if i < n:
            if s[i] != ",":
                return None
            i += 1
    return out


def _extract_left_concat_prefix(text: str, expr_start: int) -> str:
    """提取紧邻 chunk 拼接表达式左侧的字符串前缀（如 `n.p + "static/js/" + ` -> `"static/js/"`）。"""
    window = text[max(0, expr_start - 160):expr_start]
    # 剥去最外层包裹的左括号与空白
    w = window.rstrip()
    while w.endswith("("):
        w = w[:-1].rstrip()
    if not w.endswith("+"):
        return ""
    w = w[:-1].rstrip()
    lits: list[str] = []
    while w:
        m = re.search(r"""(["'])([^"'`<>\r\n]{0,120})\1\s*$""", w)
        if not m:
            break
        lits.append(m.group(2))
        w = w[:m.start()].rstrip()
        if w.endswith("+"):
            w = w[:-1].rstrip()
        else:
            break
    if not lits:
        return ""
    joined = "".join(reversed(lits))
    if any(c in _FORBIDDEN_CHUNK_PATH_CHARS for c in joined):
        return ""
    return joined


def _normalize_chunk_url(cand_url: str, base_origin: str, self_norm_url: str = "") -> str:
    """校验并归一化同源 `.js`/`.mjs` 完整 URL，拒绝跨源、非法字符与自身循环。"""
    if not isinstance(cand_url, str) or not cand_url or not base_origin:
        return ""
    s = cand_url.strip()
    if not s or "\\" in s or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in s):
        return ""
    try:
        parts = urllib.parse.urlsplit(s)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return ""
    if auth._origin(s) != base_origin or not auth._urllib3_origin_matches(s, base_origin):
        return ""
    raw_path = parts.path or "/"
    if any(ch in _FORBIDDEN_CHUNK_PATH_CHARS for ch in raw_path):
        return ""
    if "node_modules/" in raw_path or "webpack:" in raw_path.lower():
        return ""
    norm_path = posixpath.normpath(raw_path)
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    low_np = norm_path.lower()
    if low_np.endswith(".mjs"):
        b_stem = posixpath.basename(norm_path)[:-4]
    elif low_np.endswith(".js"):
        b_stem = posixpath.basename(norm_path)[:-3]
    else:
        return ""
    if not b_stem or not any(ch.isalnum() for ch in b_stem):
        return ""
    norm_full = base_origin + norm_path + (f"?{parts.query}" if parts.query else "")
    if self_norm_url and norm_full == self_norm_url:
        return ""
    return norm_full


def _resolve_bundler_asset_url(
    rel_or_url: str,
    *,
    script_url: str,
    base_origin: str,
    script_dir: str,
    public_path: str = "",
    force_next_root: str = "",
) -> str:
    """将打包器提取出的相对或绝对 chunk 引用解析为同源完整 URL，避免目录前缀重复拼接。"""
    ref = str(rel_or_url or "").strip()
    if not ref:
        return ""
    if ref.startswith(("http://", "https://", "//")):
        return urllib.parse.urljoin(script_url, ref)
    if ref.startswith("/"):
        return base_origin + ref
    if ref.startswith(("./", "../")):
        return urllib.parse.urljoin(script_url, ref)
    if force_next_root and ref.startswith("static/"):
        return base_origin + force_next_root.rstrip("/") + "/" + ref
    if public_path:
        if public_path.startswith(("http://", "https://")):
            return urllib.parse.urljoin(public_path.rstrip("/") + "/", ref)
        pp = public_path if public_path.startswith("/") else ("/" + public_path)
        return urllib.parse.urljoin(base_origin + pp.rstrip("/") + "/", ref)

    # 无显式 publicPath 时：消除 script_dir 与 ref 头部目录重叠（如 /static/js/ + static/js/x.js 或 /assets/ + assets/x.js）
    ref_parts = [p for p in ref.split("/") if p]
    if len(ref_parts) >= 2:
        # 检查最长重叠目录后缀（如 static/js/、static/chunks/、assets/、js/）
        for k in range(len(ref_parts) - 1, 0, -1):
            sub_dir = "/" + "/".join(ref_parts[:k]) + "/"
            if script_dir.endswith(sub_dir):
                parent_dir = script_dir[: len(script_dir) - len(sub_dir) + 1]
                return urllib.parse.urljoin(base_origin + parent_dir, ref)
    if "/_next/" in script_dir and ref.startswith("static/"):
        next_root = script_dir.split("/_next/", 1)[0] + "/_next/"
        return urllib.parse.urljoin(base_origin + next_root, ref)
    if ref.startswith(("static/", "assets/", "_next/")):
        return urllib.parse.urljoin(base_origin + "/", ref)
    return urllib.parse.urljoin(script_url, ref)


def discover_lazy_chunk_urls(
    js_text: str,
    script_url: str,
    html_bodies: list[str] | tuple[str, ...] = (),
) -> list[str]:
    """纯确定性提取 Webpack / Vite / Next.js / ES Module 懒加载 Chunk URL 清单（严格同源、完整 URL 去重）。"""
    if not l0_chunk_harvest_enabled():
        return []
    if not isinstance(script_url, str) or not script_url.strip():
        return []
    base_origin = auth._origin(script_url)
    if not base_origin:
        return []
    src = js_text if isinstance(js_text, str) else ""
    html_seq = (
        [h for h in html_bodies if isinstance(h, str) and h]
        if isinstance(html_bodies, (list, tuple, set))
        else []
    )
    self_norm = _normalize_chunk_url(script_url, base_origin, "")
    s_parts = urllib.parse.urlsplit(script_url)
    s_path = s_parts.path or "/"
    script_dir = s_path.rsplit("/", 1)[0] + "/" if "/" in s_path else "/"

    out: list[str] = []
    seen: set[str] = set()

    def _emit(raw_cand: str) -> None:
        if len(out) >= 128:
            return
        nu = _normalize_chunk_url(raw_cand, base_origin, self_norm)
        if nu and nu not in seen:
            seen.add(nu)
            out.append(nu)

    # 检测 Webpack 显式字符串 publicPath（仅采信同源或以 / 开头的安全路径）
    public_path = ""
    if src:
        for pm in _WEBPACK_PUBLIC_PATH_RE.finditer(src):
            cand_pp = pm.group(2).strip()
            if not cand_pp:
                continue
            if cand_pp.startswith(("http://", "https://")):
                if auth._origin(cand_pp) == base_origin:
                    public_path = cand_pp
                    break
            elif cand_pp.startswith("/"):
                public_path = cand_pp
                break

    # 1. Webpack 数字与命名异步 Chunk 映射表拼接表达式
    if src:
        parsed_maps: list[tuple[int, int, str, dict[str, str]]] = []
        for mm in _CHUNK_MAP_INDEX_RE.finditer(src):
            open_b = _find_matching_open_brace(src, mm.start())
            if open_b < 0:
                continue
            mp = _parse_flat_str_map(src[open_b + 1 : mm.start()])
            if mp is not None:
                parsed_maps.append((open_b, mm.end(), mm.group(1), mp))

        for idx_m, (open_b, end_idx, var_name, cur_map) in enumerate(parsed_maps):
            sm = _CHUNK_SUFFIX_RE.match(src[end_idx : end_idx + 96])
            if not sm or not cur_map:
                continue
            suffix = sm.group(2)
            # 检查左侧是否紧邻同变量的 name_map: `({0:"admin"}[e]||e) + "." + {0:"hash"}[e] + ".js"`
            matched_prev = False
            if idx_m > 0:
                p_open, p_end, p_var, prev_map = parsed_maps[idx_m - 1]
                if p_var == var_name and 0 <= (open_b - p_end) <= 64:
                    between = src[p_end:open_b]
                    bm = re.fullmatch(
                        rf"\s*(?:\|\|\s*{re.escape(var_name)}\s*)?\)\s*\+\s*([\"'])([A-Za-z0-9_.\-~]{{1,12}})\1\s*\+\s*\(?"
                        rf"|\s*\+\s*([\"'])([A-Za-z0-9_.\-~]{{1,12}})\3\s*\+\s*\(?",
                        between,
                    )
                    if bm:
                        sep = bm.group(2) or bm.group(4) or "."
                        prefix = _extract_left_concat_prefix(src, p_open)
                        for cid, chash in cur_map.items():
                            cstem = prev_map.get(cid, cid)
                            rel = f"{prefix}{cstem}{sep}{chash}{suffix}"
                            _emit(_resolve_bundler_asset_url(
                                rel, script_url=script_url, base_origin=base_origin,
                                script_dir=script_dir, public_path=public_path,
                            ))
                        matched_prev = True
            if matched_prev:
                continue

            # 检查左侧是否为裸变量: `e + "." + {0:"hash", "named":"hash"}[e] + ".chunk.js"`
            left_win = src[max(0, open_b - 96) : open_b]
            vm = re.search(
                rf"(?<![A-Za-z0-9_$.])\(\s*{re.escape(var_name)}\s*\)\s*\+\s*([\"'])([A-Za-z0-9_.\-~]{{1,12}})\1\s*\+\s*\(?$"
                rf"|(?<![A-Za-z0-9_$.]){re.escape(var_name)}\s*\+\s*([\"'])([A-Za-z0-9_.\-~]{{1,12}})\3\s*\+\s*\(?$",
                left_win,
            )
            if vm:
                sep = vm.group(2) or vm.group(4) or "."
                v_start = max(0, open_b - 96) + vm.start()
                prefix = _extract_left_concat_prefix(src, v_start)
                for cid, chash in cur_map.items():
                    rel = f"{prefix}{cid}{sep}{chash}{suffix}"
                    _emit(_resolve_bundler_asset_url(
                        rel, script_url=script_url, base_origin=base_origin,
                        script_dir=script_dir, public_path=public_path,
                    ))
                continue

            # 单表直接拼接: `"static/js/" + {0:"a1b2", "admin":"admin.c3d4"}[e] + ".js"`
            prefix = _extract_left_concat_prefix(src, open_b)
            for _cid, cval in cur_map.items():
                rel = f"{prefix}{cval}{suffix}"
                _emit(_resolve_bundler_asset_url(
                    rel, script_url=script_url, base_origin=base_origin,
                    script_dir=script_dir, public_path=public_path,
                ))

        # Webpack 5 三元分支小表优化: `"static/js/" + (742 === e ? "admin.9a8b" : ...) + ".chunk.js"`
        for tm in _WEBPACK_TERNARY_CHUNK_RE.finditer(src):
            t_prefix, t_body, t_suffix = tm.group(2), tm.group(3), tm.group(5)
            for branch_m in re.finditer(r"""[?:]\s*(["'])([A-Za-z0-9_.\-/]{1,120})\1""", t_body):
                stem = branch_m.group(2)
                _emit(_resolve_bundler_asset_url(
                    f"{t_prefix}{stem}{t_suffix}",
                    script_url=script_url, base_origin=base_origin,
                    script_dir=script_dir, public_path=public_path,
                ))

    # 2. ES Module 动态 import("./views/Admin.js") / import("/assets/panel.mjs") 与 Vite __vite__mapDeps 数组
    if src:
        for im in _DYN_IMPORT_JS_RE.finditer(src):
            spec = im.group(2).strip()
            if spec.startswith(("./", "../", "/", "http://", "https://")):
                _emit(urllib.parse.urljoin(script_url, spec))
            else:
                _emit(_resolve_bundler_asset_url(
                    spec, script_url=script_url, base_origin=base_origin,
                    script_dir=script_dir, public_path=public_path,
                ))

        for am in _JS_ARRAY_LITERAL_RE.finditer(src):
            arr_body = am.group(1)
            if ".js" not in arr_body.lower() and ".mjs" not in arr_body.lower():
                continue
            left_ctx = src[max(0, am.start() - 120) : am.start()]
            is_vite_dep_map = "mapDeps" in left_ctx or "__vite__" in left_ctx
            for qm in _QUOTED_JS_ASSET_RE.finditer(arr_body):
                dep_ref = qm.group(2).strip()
                if dep_ref.startswith(("webpack:", "node:")):
                    continue
                if not is_vite_dep_map and "/" not in dep_ref:
                    # 排除普通业务文案数组中的框架名（如 ["Node.js", "Vue.js", "React.js"]），仅放行带路径或带构建哈希/chunk后缀的脚本名
                    if not re.search(
                        r"(?:\.chunk\.m?js$|[.-][0-9a-fA-F]{6,}\.m?js$|-[A-Za-z0-9_]{6,}\.m?js$)",
                        dep_ref,
                        re.I,
                    ):
                        continue
                _emit(_resolve_bundler_asset_url(
                    dep_ref, script_url=script_url, base_origin=base_origin,
                    script_dir=script_dir, public_path=public_path,
                ))

    # 3. Next.js _buildManifest.js 自动推导与页面脚本表提取
    next_root = ""
    if "/_next/" in s_path:
        next_root = s_path.split("/_next/", 1)[0] + "/_next/"
    for text_blob in (script_url, src, *html_seq):
        if not text_blob:
            continue
        for nm in _NEXT_STATIC_BUILD_RE.finditer(text_blob):
            prefix_dir, build_id = nm.group(1), nm.group(2)
            if build_id.lower() in _NEXT_RESERVED_STATIC_DIRS:
                continue
            if not next_root:
                next_root = prefix_dir.split("/_next/", 1)[0] + "/_next/"
            _emit(base_origin + prefix_dir + "_buildManifest.js")
        if "__NEXT_DATA__" in text_blob or "/_next/" in text_blob or next_root:
            for bm in _NEXT_DATA_BUILD_ID_RE.finditer(text_blob):
                bid = bm.group(1)
                if bid.lower() not in _NEXT_RESERVED_STATIC_DIRS:
                    eff_nroot = next_root or "/_next/"
                    _emit(base_origin + eff_nroot.rstrip("/") + f"/static/{bid}/_buildManifest.js")

    if src and ("__BUILD_MANIFEST" in src or "_buildManifest" in s_path or next_root):
        eff_nroot = next_root or "/_next/"
        for cm in _NEXT_MANIFEST_CHUNK_RE.finditer(src):
            cref = cm.group(2).strip()
            _emit(_resolve_bundler_asset_url(
                cref, script_url=script_url, base_origin=base_origin,
                script_dir=script_dir, force_next_root=eff_nroot,
            ))

    return out


def _compact_script_body(src: str) -> str:
    """大脚本缓存采用头 200KB + 尾 300KB 双窗保留，避免业务尾部被 Vendor 截断。"""
    if not isinstance(src, str):
        return ""
    if len(src) <= 500_000:
        return src
    return src[:200_000] + "\n/*__PARALLAX_SPLIT__*/\n" + src[-300_000:]


def _record_script_body_and_intel(script_bodies, full_js_analysis, ju, src, *, max_entries, jsa_mod):
    if isinstance(script_bodies, dict) and ju not in script_bodies and len(script_bodies) < max_entries:
        script_bodies[ju] = _compact_script_body(src)
    if (
        isinstance(full_js_analysis, dict)
        and ju not in full_js_analysis
        and len(full_js_analysis) < max_entries
        and len(src) > 400_000
        and jsa_mod is not None
    ):
        try:
            full_res = jsa_mod._analyze_js(src, file_hint=ju)
            if isinstance(full_res, dict):
                full_js_analysis[ju] = full_res
        except Exception:                                         # noqa: BLE001
            pass


def _js_pass(base, known_paths, write_rec, extra_scripts=None, script_bodies=None,
             not_found_get_paths=None, html_bodies=None, full_js_analysis=None):
    """抓脚本并保留操作声明、懒加载 Chunk BFS 递归与 sourceMappingURL .js.map 探测。"""
    harvest_on = l0_chunk_harvest_enabled()
    base_origin = auth._origin(base)
    js_urls, js_seen = [], set()
    map_cands, map_seen = [], set()
    eff_html_bodies = (
        tuple(h for h in html_bodies if isinstance(h, str) and h)
        if isinstance(html_bodies, (list, tuple, set))
        else ()
    )

    def add_script(ref, source, *, depth=0, is_guess=False):
        if harvest_on and depth > MAX_JS_BFS_DEPTH:
            return
        url = _discovery_url(source, ref)
        if not url:
            return
        if base_origin and auth._origin(url) != base_origin:
            return
        if url not in js_seen:
            js_seen.add(url)
            jpath = urllib.parse.urlsplit(url).path
            js_urls.append({
                "url": url,
                "from": source,
                "declared_path": ref,
                "depth": int(depth),
                "is_vendor": bool(_VENDOR_JS_RE.search(jpath)),
                "is_guess": bool(is_guess),
            })

    def add_map(ref, source):
        url = _discovery_url(source, ref)
        if url and url not in map_seen and auth._origin(url) == base_origin:
            map_seen.add(url)
            src_path = urllib.parse.urlsplit(str(source or "")).path or ""
            map_cands.append({
                "url": url,
                "from": source,
                "declared_path": ref,
                "is_vendor": bool(_VENDOR_JS_RE.search(src_path)),
            })

    def add_header_maps(headers, source_url):
        if not headers:
            return
        for hname in ("SourceMap", "X-SourceMap"):
            hval = header_value(headers, hname)
            if not isinstance(hval, str) or not hval.strip():
                continue
            for raw_ref in hval.split(","):
                ref = raw_ref.strip().strip("\"'")
                if ref and not ref.lower().startswith("data:"):
                    add_map(ref, source_url)

    for script in extra_scripts or ():
        if isinstance(script, dict):
            if not script.get("skipped"):
                add_script(script.get("declared_path") or script["url"],
                           script.get("from") or base, depth=0)
        else:
            add_script(script, base, depth=0)
    for p in known_paths:
        ext_Filter = (".js", ".mjs")
        if urllib.parse.urlsplit(p).path.lower().endswith(ext_Filter):
            add_script(p, base, depth=0)
    if harvest_on and eff_html_bodies:
        for pre_chunk in discover_lazy_chunk_urls("", base.rstrip("/") + "/", html_bodies=eff_html_bodies):
            add_script(pre_chunk, base, depth=0)
    for guess in ("/static/js/main.js", "/main.js", "/app.js", "/bundle.js",
                  "/static/js/app.js", "/js/app.js", "/assets/index.js"):
        if guess not in known_paths:
            add_script(guess, base, depth=0, is_guess=True)

    endpoints = []
    try:
        import js_analysis as _jsa
    except Exception:                                             # noqa: BLE001
        _jsa = None

    if not harvest_on:
        for index in range(JS_BUDGET):
            if index >= len(js_urls):
                break
            script = js_urls[index]
            ju = script["url"]
            status, headers, src = _fetch_discovery(
                ju, write_rec, "JS 抓取，引用来自 %s" % script["from"],
                endpoint=_endpoint_fields(script["declared_path"], script["from"]),
                max_bytes=(_jsa.get_max_js_bytes() if _jsa is not None and hasattr(_jsa, "get_max_js_bytes") else 3 * 1024 * 1024))
            if status in (301, 302, 303, 307, 308) and headers.get("Location"):
                add_script(headers["Location"], ju)
                continue
            if status != 200 or not src:
                continue
            _record_script_body_and_intel(
                script_bodies, full_js_analysis, ju, src, max_entries=40, jsa_mod=_jsa,
            )
            endpoints.extend(_source_endpoints(src, ju))
            add_header_maps(headers, ju)
            for m in _JS_REF_RE.finditer(src):
                add_script(m.group(1), ju)
            if _jsa is not None:
                for sm in _jsa.extract_source_maps(src):
                    add_map(sm, ju)
            jpath = urllib.parse.urlsplit(ju).path
            if jpath.lower().endswith((".js", ".mjs")) and not _VENDOR_JS_RE.search(jpath):
                add_map(jpath + ".map", ju)
        unfetched_scripts = js_urls[JS_BUDGET:]
    else:
        app_fetched = 0
        vendor_fetched = 0
        processed_indices: set[int] = set()
        html_checked_once = False
        while True:
            pick_idx = None
            pick_rank = None
            for idx_s, item in enumerate(js_urls):
                if idx_s in processed_indices:
                    continue
                if item["is_vendor"]:
                    if vendor_fetched >= MAX_VENDOR_JS_BUDGET:
                        continue
                    rank = (2, item["depth"], idx_s)
                elif item["is_guess"]:
                    if app_fetched >= MAX_APP_JS_BUDGET:
                        continue
                    rank = (1, item["depth"], idx_s)
                else:
                    if app_fetched >= MAX_APP_JS_BUDGET:
                        continue
                    rank = (0, item["depth"], idx_s)
                if pick_rank is None or rank < pick_rank:
                    pick_rank = rank
                    pick_idx = idx_s
            if pick_idx is None:
                break
            processed_indices.add(pick_idx)
            script = js_urls[pick_idx]
            if script["is_vendor"]:
                vendor_fetched += 1
            else:
                app_fetched += 1
            ju = script["url"]
            cur_depth = script["depth"]
            status, headers, src = _fetch_discovery(
                ju, write_rec, "JS 抓取，引用来自 %s" % script["from"],
                endpoint=_endpoint_fields(script["declared_path"], script["from"]),
                max_bytes=(_jsa.get_max_js_bytes() if _jsa is not None and hasattr(_jsa, "get_max_js_bytes") else 3 * 1024 * 1024))
            if status in (301, 302, 303, 307, 308) and headers.get("Location"):
                add_script(headers["Location"], ju, depth=cur_depth)
                continue
            if status != 200 or not src or _is_html_soft_404_js(src):
                continue
            _record_script_body_and_intel(
                script_bodies, full_js_analysis, ju, src, max_entries=64, jsa_mod=_jsa,
            )
            endpoints.extend(_source_endpoints(src, ju))
            if cur_depth < MAX_JS_BFS_DEPTH:
                for m in _JS_REF_RE.finditer(src):
                    add_script(m.group(1), ju, depth=cur_depth + 1)
                lazy_urls = discover_lazy_chunk_urls(
                    src, ju, html_bodies=() if html_checked_once else eff_html_bodies,
                )
                html_checked_once = True
                for lurl in lazy_urls:
                    add_script(lurl, ju, depth=cur_depth + 1)
            add_header_maps(headers, ju)
            if _jsa is not None:
                for sm in _jsa.extract_source_maps(src):
                    add_map(sm, ju)
            jpath = urllib.parse.urlsplit(ju).path
            if jpath.lower().endswith((".js", ".mjs")) and not _VENDOR_JS_RE.search(jpath):
                add_map(jpath + ".map", ju)
        unfetched_scripts = [
            item for idx_s, item in enumerate(js_urls) if idx_s not in processed_indices
        ]

    probe_limit = l0_sourcemap_probe_limit()
    ordered_maps = sorted(
        enumerate(map_cands),
        key=lambda pair: (1 if pair[1].get("is_vendor") else 0, pair[0]),
    )
    for _mc_idx, mc in ordered_maps[:probe_limit]:
        mu = mc["url"]
        st, _hdrs, mbody = _fetch_discovery(
            mu, write_rec, "SourceMap 探测，引用来自 %s" % mc["from"],
            endpoint=_endpoint_fields(mc["declared_path"], mc["from"]),
            max_bytes=2_000_000)
        if st == 200 and mbody and mbody.lstrip().startswith("{"):
            try:
                import artifact_ingest as _aing
                sm_info = _aing.extract_sourcemap_app_sources(mbody)
            except Exception:                                     # noqa: BLE001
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
            for spath in (sm_info.get("app_source_paths") or ()):
                if isinstance(spath, str) and re.search(r"(?:^|/)(?:api|routes?|controllers?|admin|internal|graphql)/[A-Za-z0-9_/-]+", spath, re.I):
                    m_sp = re.search(r"(/(?:api|admin|internal|graphql)/[A-Za-z0-9_/-]+)", "/" + spath.lstrip("/"), re.I)
                    if m_sp:
                        clean_route = re.sub(r"\.(?:ts|tsx|js|jsx|vue|svelte)\Z", "", m_sp.group(1), flags=re.I)
                        if clean_route and clean_route != "/":
                            endpoints.append(_endpoint_fields(clean_route, mu))

    for script in unfetched_scripts:
        write_rec(script["url"], None, 0,
                  "JS 引用来自 %s · JS 预算已满，跳过" % script["from"],
                  **_endpoint_fields(script["declared_path"], script["from"]))
    if isinstance(not_found_get_paths, set):
        for ep_f in endpoints:
            if ep_f.get("method") == "GET" and not ep_f.get("template"):
                u = _discovery_url(ep_f.get("from") or base, ep_f.get("declared_path") or "")
                if u and auth._origin(u) == base_origin:
                    p = urllib.parse.urlsplit(u).path
                    if p and p != "/" and not contracts.STATIC_EXT_RE.search(p):
                        not_found_get_paths.add(p)
    return _probe_endpoints(endpoints, write_rec)


_HIGH_PRIV_ROLE_RE = re.compile(r"(?:admin|root|super|owner|sysadmin)", re.I)
_ELEVATED_PRIV_ROLE_RE = re.compile(
    r"(?:manager|staff|operator|ops|auditor|moderator|lead|editor|supervisor|internal|reviewer)",
    re.I,
)
_LOW_PRIV_ROLE_RE = re.compile(r"(?:guest|viewer|readonly|read_only|anonymous)", re.I)
_SAFE_STORAGE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_STORAGE_CALL_SCAN_RE = re.compile(
    r"""\b(?:local|session)Storage\s*\.\s*(?:getItem|setItem|removeItem)\(\s*["']([^"'\n]{1,80})["']"""
)


def _identity_role_rank(role_str: str, fallback_id: str = "") -> int:
    probe = role_str or fallback_id
    if probe and _HIGH_PRIV_ROLE_RE.search(probe):
        return 0
    if role_str and _ELEVATED_PRIV_ROLE_RE.search(role_str):
        return 1
    if role_str and not _LOW_PRIV_ROLE_RE.search(role_str):
        return 2
    if role_str:
        return 3
    if fallback_id and _ELEVATED_PRIV_ROLE_RE.search(fallback_id):
        return 2
    return 4


def select_representative_browser_identities(
    auth_ctx: dict | None,
    target_origin: str,
    *,
    max_identities: int | None = None,
) -> list[dict]:
    """从 auth_ctx 中筛选严格同源、2xx 已验证身份，按 (role, team) 去重并按高权限角色优先选出最多 3 个代表性身份。"""
    if not isinstance(auth_ctx, dict) or not target_origin:
        return []
    ctx_origin = auth_ctx.get("origin")
    if not ctx_origin or ctx_origin != target_origin:
        return []
    multi_on = l0_multi_auth_browser_enabled()
    cap = 1 if not multi_on else (int(max_identities) if isinstance(max_identities, int) and max_identities > 0 else 3)

    raw_identities = auth_ctx.get("identities")
    if not isinstance(raw_identities, (list, tuple)):
        return []
    verified_cands: list[tuple[int, int, tuple[str, str], dict]] = []
    for idx, it in enumerate(raw_identities):
        if not isinstance(it, dict):
            continue
        ver = it.get("verified")
        if not isinstance(ver, dict):
            continue
        st = ver.get("status")
        if not (isinstance(st, int) and not isinstance(st, bool) and 200 <= st < 300):
            continue
        if it.get("origin") != ctx_origin:
            continue
        sess = it.get("session")
        if not isinstance(sess, dict) or not sess:
            continue
        if sess.get("origin") and sess.get("origin") != ctx_origin:
            continue
        if not multi_on:
            return [it]
        pr = auth.resolve_principal(it)
        role_val = (pr.get("role") or auth._role_claim(it) or "").strip().lower()
        team_val = (pr.get("team") or auth._team_claim(it) or "").strip().lower()
        iid = str(it.get("identity_id") or f"idx-{idx}").strip().lower()
        if role_val or team_val:
            dedup_key = (role_val or f"id:{iid}", team_val)
        else:
            dedup_key = (f"id:{iid}", "")
        rank = _identity_role_rank(role_val, iid)
        verified_cands.append((rank, idx, dedup_key, it))

    verified_cands.sort(key=lambda row: (row[0], row[1]))
    selected: list[dict] = []
    seen_keys: set[tuple[str, str]] = set()
    for _rank, _idx, dkey, it in verified_cands:
        if dkey in seen_keys:
            continue
        seen_keys.add(dkey)
        selected.append(it)
        if len(selected) >= cap:
            break
    return selected


def _build_browser_auth_bootstrap(rep_it: dict, base: str, target_origin: str) -> dict | None:
    """从已核验同源身份构造内存级原生表单登录自举参数（严禁跨源或落盘明文凭据）。"""
    if not isinstance(rep_it, dict) or not target_origin:
        return None
    if not auth._is_verified_record(rep_it.get("verified")):
        return None
    if auth._origin(rep_it.get("origin") or "") != target_origin:
        return None
    login_cfg = rep_it.get("login")
    if not isinstance(login_cfg, dict) or not login_cfg.get("url"):
        return None
    if str(login_cfg.get("method") or "POST").strip().upper() != "POST":
        return None
    raw_lu = str(login_cfg.get("url") or "").strip()
    if contracts.has_ambiguous_url_syntax(raw_lu):
        return None
    login_url = urllib.parse.urljoin(str(base or "").rstrip("/") + "/", raw_lu)
    if auth._origin(login_url) != target_origin:
        return None
    fields = login_cfg.get("fields") if isinstance(login_cfg.get("fields"), dict) else {}
    password_key = str(login_cfg.get("password_key") or "password")
    raw_pw = fields.get(password_key)
    secret = None
    if raw_pw == "<ref>" or login_cfg.get("password_ref") or rep_it.get("password_ref"):
        ref = login_cfg.get("password_ref") or rep_it.get("password_ref") or ""
        secret, serr = auth.resolve_secret_ref(
            rep_it.get("password"), ref if str(ref).startswith(("env:", "file:")) else None,
        )
        if serr or not isinstance(secret, str) or not secret:
            return None
    else:
        cand_pw = raw_pw if isinstance(raw_pw, str) and raw_pw else rep_it.get("password")
        if isinstance(cand_pw, str) and cand_pw and cand_pw not in ("<ref>", "<redacted>"):
            secret = cand_pw
    if not secret:
        return None
    username_field = ""
    username = ""
    for pref_k in ("email", "username", "user", "login", "account", "phone", "identifier"):
        val = fields.get(pref_k)
        if isinstance(val, str) and val and val not in ("<ref>", "<redacted>"):
            username_field, username = pref_k, val
            break
    if not username:
        for fk, fv in fields.items():
            if fk != password_key and isinstance(fv, str) and fv and fv not in ("<ref>", "<redacted>"):
                username_field, username = str(fk), fv
                break
    if not username:
        for rk in ("username", "email"):
            rv = rep_it.get(rk)
            if isinstance(rv, str) and rv and rv not in ("<ref>", "<redacted>"):
                username_field, username = rk, rv
                break
    if not username:
        return None
    auth._remember({"password": secret})
    return {
        "origin": target_origin,
        "login_url": login_url,
        "username": username,
        "password": secret,
        "username_field": username_field,
        "password_field": password_key,
    }


def _collect_same_origin_storage_keys(entries: dict | None, crawl: dict | None, target_origin: str) -> list[str]:
    """汇总当前已发现同源 entries（js_signals.storage_keys）与 crawl 脚本中的 Web Storage 安全键名。"""
    keys: list[str] = []

    def _add(raw_k: object) -> None:
        if not isinstance(raw_k, str):
            return
        cleaned = re.sub(r"^(?:local|session)Storage:", "", raw_k.strip(), flags=re.I)
        if _SAFE_STORAGE_IDENT_RE.fullmatch(cleaned) and cleaned not in keys:
            keys.append(cleaned)

    if isinstance(entries, dict):
        for ent in entries.values():
            if not isinstance(ent, dict):
                continue
            eu = str(ent.get("url") or "")
            if eu.startswith(("http://", "https://")) and target_origin and auth._origin(eu) != target_origin:
                continue
            js_sig = ent.get("js_signals")
            if isinstance(js_sig, dict):
                raw_sk_list = js_sig.get("storage_keys")
                if isinstance(raw_sk_list, (list, tuple, set)):
                    for sk in raw_sk_list:
                        _add(sk)

    if isinstance(crawl, dict):
        raw_cst = crawl.get("storage_keys")
        if isinstance(raw_cst, (list, tuple, set)):
            for sk in raw_cst:
                _add(sk)
        fja_map = crawl.get("full_js_analysis")
        if isinstance(fja_map, dict):
            for s_url, f_res in fja_map.items():
                if not isinstance(f_res, dict):
                    continue
                if target_origin and auth._origin(str(s_url)) != target_origin:
                    continue
                for sk_list in (f_res.get("localStorage"), f_res.get("sessionStorage")):
                    if isinstance(sk_list, (list, tuple, set)):
                        for sk in sk_list:
                            _add(sk)
        sb_map = crawl.get("script_bodies")
        if isinstance(sb_map, dict):
            for s_url, s_body in sb_map.items():
                if isinstance(s_body, str) and (not target_origin or auth._origin(str(s_url)) == target_origin):
                    for m in _STORAGE_CALL_SCAN_RE.finditer(s_body):
                        _add(m.group(1))
        raw_inl = crawl.get("inline_scripts")
        if isinstance(raw_inl, (list, tuple, set)):
            for inl in raw_inl:
                if isinstance(inl, str) and inl:
                    for m in _STORAGE_CALL_SCAN_RE.finditer(inl):
                        _add(m.group(1))
        b_map = crawl.get("bodies")
        if isinstance(b_map, dict):
            for p_url, p_body in b_map.items():
                if isinstance(p_body, str) and (not target_origin or auth._origin(str(p_url)) == target_origin):
                    for m in _STORAGE_CALL_SCAN_RE.finditer(p_body):
                        _add(m.group(1))

    return keys[:12]


_TENANT_CLAIM_KEYS = (
    "team", "tenant", "tenant_id", "org", "organization", "workspace", "department",
)


def _normalize_origin(url_or_origin):
    """提取规整后的 scheme://host[:port] 源站标识（与 auth._origin / contracts.url_origin 统一），解析失败返回空串。"""
    if not url_or_origin or not isinstance(url_or_origin, str):
        return ""
    return auth._origin(url_or_origin)


def _extract_tenant_value(mapping):
    """从单个 dict 顶层按租户键集提取小写租户名，只认非空字符串。"""
    if not isinstance(mapping, dict):
        return None
    for key in _TENANT_CLAIM_KEYS:
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return None


def _json_array_line_ranges(path, *, array_key=None):
    """定位 JSON 文件中顶层数组（或顶层 dict 指定键下数组）每项的 1-based 行号区间。"""
    if not path or not os.path.isfile(path):
        return []
    try:
        text = open(path, "r", encoding="utf-8").read()
    except OSError:
        return []
    dec = json.JSONDecoder()
    pos = 0
    n = len(text)

    def _skip_ws(idx):
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        return idx

    pos = _skip_ws(pos)
    if array_key is not None:
        if pos >= n or text[pos] != "{":
            return []
        pos += 1
        found = False
        while pos < n:
            pos = _skip_ws(pos)
            if pos >= n or text[pos] == "}":
                break
            if text[pos] == ",":
                pos += 1
                continue
            try:
                key, pos = dec.raw_decode(text, pos)
            except ValueError:
                return []
            pos = _skip_ws(pos)
            if pos >= n or text[pos] != ":":
                return []
            pos = _skip_ws(pos + 1)
            if key == array_key:
                found = True
                break
            try:
                _, pos = dec.raw_decode(text, pos)
            except ValueError:
                return []
        if not found:
            return []

    pos = _skip_ws(pos)
    if pos >= n or text[pos] != "[":
        return []
    pos += 1
    ranges = []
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
        end_line = text.count("\n", 0, end_pos) + 1
        ranges.append((start_line, end_line, obj, text[pos:end_pos]))
        pos = end_pos
    return ranges


def _subkey_line_range(snippet, base_start_line, subkey):
    """在某个 JSON 对象文本片段里定位指定键的 1-based 行号区间。"""
    if not snippet or not subkey:
        return None
    m = re.search(r'"%s"\s*:\s*' % re.escape(subkey), snippet)
    if not m:
        return None
    dec = json.JSONDecoder()
    key_line = base_start_line + snippet.count("\n", 0, m.start())
    try:
        _, end_pos = dec.raw_decode(snippet, m.end())
    except ValueError:
        return (key_line, key_line)
    end_line = base_start_line + snippet.count("\n", 0, end_pos)
    return (key_line, end_line)


def account_tenant_map(auth_data, *, origin=None, auth_path=None):
    """从 l0_auth.json 读取账号租户：以 session.claims_echo 为主，与页面 claims 交叉核对。

    绝不从 l0_ids.json 的采集者身份反推账号租户（采集者可能读到公开或跨租户记录）。
    """
    if not isinstance(auth_data, dict):
        return {}
    want_origin = _normalize_origin(origin) if origin else ""
    line_ranges = _json_array_line_ranges(auth_path, array_key="identities") if auth_path else []
    identities = auth_data.get("identities") or []
    result = {}
    for idx, item in enumerate(identities):
        if not isinstance(item, dict):
            continue
        identity_id = str(item.get("identity_id") or "").strip()
        if not identity_id:
            continue
        item_origin = _normalize_origin(item.get("origin") or auth_data.get("origin") or "")
        if want_origin and item_origin and item_origin != want_origin:
            continue
        session = item.get("session") if isinstance(item.get("session"), dict) else {}
        claims_echo = session.get("claims_echo") if isinstance(session.get("claims_echo"), dict) else {}
        claims = item.get("claims") if isinstance(item.get("claims"), dict) else {}
        echo_team = _extract_tenant_value(claims_echo)
        declared_team = _extract_tenant_value(claims)
        if echo_team and declared_team:
            if echo_team == declared_team:
                team, cross_check = echo_team, "matched"
            else:
                team, cross_check = None, "conflict"
        elif echo_team:
            team, cross_check = echo_team, "echo_only"
        else:
            team, cross_check = None, "unverified"
        source_ref = echo_ref = claims_ref = None
        if idx < len(line_ranges):
            s_line, e_line, _, snippet = line_ranges[idx]
            source_ref = "l0_auth.json#L%d-L%d" % (s_line, e_line)
            er = _subkey_line_range(snippet, s_line, "claims_echo")
            if er:
                echo_ref = "l0_auth.json#L%d-L%d" % er
            cr = _subkey_line_range(snippet, s_line, "claims")
            if cr:
                claims_ref = "l0_auth.json#L%d-L%d" % cr
        result[identity_id] = {
            "identity_id": identity_id,
            "origin": item_origin,
            "team": team,
            "echo_team": echo_team,
            "declared_team": declared_team,
            "cross_check": cross_check,
            "source_ref": source_ref,
            "echo_ref": echo_ref,
            "claims_ref": claims_ref,
        }
    return result


def load_account_tenants(rundir, *, origin=None):
    """从指定批次 rundir 读取 l0_auth.json 并返回账号租户映射表。"""
    if not rundir:
        return {}, None
    auth_path = os.path.join(rundir, "l0_auth.json")
    if not os.path.isfile(auth_path):
        return {}, None
    try:
        auth_data = json.load(open(auth_path, "r", encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}, None
    return account_tenant_map(auth_data, origin=origin, auth_path=auth_path), auth_data


def _id_records(ids):
    """兼容字符串桶和 v2 信封。
    语义约定：记录里的 identity / observed_by 仅表示采集者，不表示对象属主；不得据此反推账号租户或值归属。
    """
    buckets = ids.get("buckets", {}) if isinstance(ids, dict) and ids.get("version") == 2 else (ids or {})
    records, seen = [], {}
    for bucket, items in buckets.items():
        for item in items:
            if isinstance(item, str):
                collection = bucket if bucket.startswith("/") else ""
                item = {"value": item, "field": "" if collection else bucket,
                        "record_key": None, "collection": collection,
                        "identity": "anonymous", "source": collection}
            if isinstance(item, dict) and item.get("value"):
                # 保持 6 字段去重键不变；同键记录仅补全缺失的 from_log。
                key = tuple(item.get(k) for k in (
                    "value", "field", "record_key", "collection", "identity", "source"))
                existing = seen.get(key)
                if existing is None:
                    rec = dict(item)
                    rec["observed_by"] = str(rec.get("observed_by") or rec.get("identity") or "anonymous")
                    seen[key] = rec
                    records.append(rec)
                elif not existing.get("from_log") and item.get("from_log"):
                    existing["from_log"] = item["from_log"]
    return records


def _collect_ids(body, url, ids, identity="anonymous", from_log=None):
    """按字段用途收集标识符，保留记录主键、响应来源、认证身份与可选精确日志行引用。"""
    try:
        obj = json.loads(body)
    except (ValueError, TypeError):
        return False
    log_ref = from_log.strip() if isinstance(from_log, str) and from_log.strip() else None
    collection = urllib.parse.urlsplit(url).path.rstrip("/") or "/"
    excluded = re.compile(
        r"^(units?|qty|quantity|count|total|total_cents|amount|amount_cents|price|"
        r"price_cents|cents|sum|size|length|page|limit|offset|version|v\d+|status|"
        r"code|state|kind|type|flag|enabled|filename|file_name|original_name|"
        r"original_filename|attachment_name|mime_type|content_disposition|"
        r"download_path|download_url|content_url)$|"
        r"(?:_cents|_count|_at|_ms|_seconds)$")
    is_parent_file_list = bool(_PARENT_LIST_PATH_RE.match(collection))
    dm_col = _DETAIL_PATH_RE.match(collection)
    is_file_meta_obj = (
        is_parent_file_list
        or bool(dm_col and dm_col.group(1).lower() in _DETAIL_EXCLUDED_COLLECTIONS)
        or _contains_forbidden_detail_key(obj)
    )
    own_key = re.compile(r"^(?:id|[a-z_]+_id|[a-z]+Id)$")
    secondary_keys = ("pk", "key", "uuid", "slug") if is_file_meta_obj else ("pk", "key", "uuid", "slug", "name")
    url_keys = set() if is_file_meta_obj else {"url", "href", "link", "self", "next", "path"}
    foreign_keys = {"team", "tenant", "org", "owner", "project", "account", "parent"}
    buckets = ids.setdefault("buckets", {}) if ids.get("version") == 2 else ids
    changed = False

    def scalar(value):
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            return None
        text = str(value).strip()
        if not text or _PLACEHOLDER_RE.search(text) or re.search(r"[\x00-\x1f]", text):
            return None
        # 排除明显非标识符的值（如带空白、点号的文件名或版本号）。
        if re.search(r"[\s.]", text):
            return None
        return text

    def store(text, field, record_key, obj_state=None):
        nonlocal changed
        entry = {"value": text, "field": field, "record_key": record_key,
                 "collection": collection, "identity": identity, "source": url}
        dedup_key = tuple(entry[k] for k in (
            "value", "field", "record_key", "collection", "identity", "source"))
        for bucket in dict.fromkeys((collection, field)):
            values = buckets.setdefault(bucket, [])
            existing = next((
                item for item in values
                if isinstance(item, dict) and tuple(item.get(k) for k in (
                    "value", "field", "record_key", "collection", "identity", "source")) == dedup_key
            ), None)
            if existing is not None:
                # 已有记录缺引用时原地补上，不因行号不同重复入桶。
                if log_ref and not existing.get("from_log"):
                    existing["from_log"] = log_ref
                    changed = True
                if obj_state and record_key in (None, text) and not existing.get("state"):
                    existing["state"] = obj_state
                    changed = True
            else:
                new_entry = dict(entry)
                if obj_state and record_key in (None, text):
                    new_entry["state"] = obj_state
                if log_ref:
                    new_entry["from_log"] = log_ref
                values.append(new_entry)
                changed = True

    def visit(value, enclosing_key=None):
        if isinstance(value, list):
            for item in value:
                visit(item, enclosing_key)
        elif isinstance(value, dict):
            # 通用名称需有其它对象属性作旁证，纯数量/金额行不成为对象。
            names = [k for k in value if not excluded.search(k) and (
                own_key.fullmatch(k) or k in secondary_keys and any(
                    other != k and not excluded.search(other) for other in value))]
            # 显式主键优先，已出现在请求路径里的外键不抢占对象自己的键。
            path_keys = urllib.parse.unquote(collection).split("/")
            primary = sorted(names, key=lambda k: (
                k != "id", scalar(value[k]) in path_keys,
                k in ("name", "slug"), names.index(k)))
            record_key = next((scalar(value[k]) for k in primary
                               if scalar(value[k]) is not None), enclosing_key)
            raw_state = value.get("state") or value.get("status")
            obj_state = (raw_state.strip()
                         if isinstance(raw_state, str)
                         and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", raw_state.strip())
                         else None)
            for field, item in value.items():
                if excluded.search(field):
                    continue
                foreign = field.endswith(("_id", "_ids", "Id")) or field in foreign_keys
                if field in names or foreign:
                    for part in item if isinstance(item, list) else [item]:
                        text = scalar(part)
                        if text is not None:
                            store(text, field, record_key, obj_state=obj_state)
                elif field in url_keys and isinstance(item, str):
                    try:
                        parts = urllib.parse.urlsplit(item)
                    except ValueError:
                        continue
                    if parts.scheme in ("http", "https") or item.startswith(("/", "./", "../")):
                        text = scalar(urllib.parse.unquote(parts.path.rstrip("/").rsplit("/", 1)[-1]))
                        if text is not None:
                            store(text, field, record_key, obj_state=obj_state)
                if isinstance(item, (dict, list)):
                    visit(item, record_key)
    visit(obj)
    return changed


def _collection_tail_matches(collection, parent):
    """集合路径的末段是否出现在占位符的父路径里（跨资源的通用同名线索）。"""
    ctail = urllib.parse.urlsplit(collection or "").path.rstrip("/").rsplit("/", 1)[-1]
    if not ctail or len(ctail) < 3:
        return False
    segs = [x for x in urllib.parse.urlsplit(parent or "").path.split("/") if x]
    return ctail in segs


def _select_diverse_values(recs, limit=5):
    """按状态多样性优先采样（每个状态先保底 1 个），无状态字段时退回出现顺序。"""
    picked = []
    seen_vals = set()
    seen_states = set()
    # 第一轮：每个可区分的 obj.state 至少取一个代表值
    for r in recs:
        val = r["value"]
        st = r.get("state")
        if st and st not in seen_states and val not in seen_vals:
            seen_states.add(st)
            seen_vals.add(val)
            picked.append(val)
            if len(picked) >= limit:
                return picked
    # 第二轮：按原顺序补满名额
    for r in recs:
        val = r["value"]
        if val not in seen_vals:
            seen_vals.add(val)
            picked.append(val)
            if len(picked) >= limit:
                break
    return picked


def _rank25_group_candidates(name, parent, records, declarations, template_rec, fetched):
    """同源码分组主集合受控回退（Rank 2.5）：仅在全部负向守卫通过时启用。"""
    if name != "id" or not template_rec or fetched is None:
        return []
    group = template_rec.get("source_group")
    source_from = template_rec.get("from") or ""
    if not group or not source_from:
        return []
    # 负向守卫 1a：parent 自身没有独立的创建/写/非 404 集合声明
    for decl in declarations:
        if decl.get("template"):
            continue
        dpath = urllib.parse.urlsplit(decl.get("declared_path") or decl.get("url") or "").path.rstrip("/") or "/"
        if dpath == parent and decl.get("method") in ("POST", "PUT", "PATCH"):
            return []
    # 负向守卫 1b：parent_url 已实际探测并返回 404（区分 405/401/200 独立集合与未探情况）
    parent_url = _discovery_url(source_from, parent)
    if not parent_url or fetched.get(("GET", parent_url), (None,))[0] != 404:
        return []

    own_by_col = {}
    for rec in records:
        val = rec.get("value")
        col = rec.get("collection") or ""
        if col and val and rec.get("record_key") in (None, val):
            own_by_col.setdefault(col, []).append(rec)

    group_cols = []
    tpl_order = template_rec.get("group_order")
    for idx, decl in enumerate(declarations):
        if decl.get("from") != source_from or decl.get("source_group") != group:
            continue
        raw_p = decl.get("declared_path") or decl.get("url") or ""
        m = _PLACEHOLDER_RE.search(raw_p)
        cpath = urllib.parse.urlsplit(raw_p[:m.start()] if m else raw_p).path.rstrip("/") or "/"
        if not cpath or cpath == parent or cpath not in own_by_col:
            continue
        # 优先采用组内显式非模板主集合或路径末段与分组名一致的集合；嵌套子资源前缀不作为兄弟模板回退源
        is_direct = not decl.get("template")
        tail_ok = cpath.rsplit("/", 1)[-1].lower() == group.lower()
        if not is_direct and not tail_ok:
            continue
        order = decl.get("group_order") if isinstance(decl.get("group_order"), int) else idx
        group_cols.append((order, cpath))
    if not group_cols:
        return []

    # 优先 A：同一分组内路径末段与分组名一致的主集合
    tail_matches = [cpath for _ord, cpath in group_cols
                    if cpath.rsplit("/", 1)[-1].lower() == group.lower()]
    if tail_matches:
        chosen_col = tail_matches[0]
        return _select_diverse_values(own_by_col[chosen_col], limit=5)

    # 优先 B：若末段均不等，则取同分组内紧邻模板的前置主集合
    if isinstance(tpl_order, int):
        preceding = [(ord_v, cp) for ord_v, cp in group_cols if ord_v < tpl_order]
    else:
        tpl_idx = next((i for i, d in enumerate(declarations) if d is template_rec), len(declarations))
        preceding = [(ord_v, cp) for ord_v, cp in group_cols if ord_v < tpl_idx]
    if not preceding:
        return []
    preceding.sort(key=lambda item: item[0], reverse=True)
    chosen_col = preceding[0][1]
    return _select_diverse_values(own_by_col[chosen_col], limit=5)


def _binding_value_with_basis(name, parent, ids, declarations, *,
                              template_rec=None, fetched=None,
                              allow_group_fallback=False):
    """只返回有来源证据的候选，通用 id 字段本身不能关联不同资源；同时返回绑定依据标签。"""
    from l1_plan import _ID_SEG_RE
    parent = urllib.parse.urlsplit(parent).path.rstrip("/") or "/"
    records = _id_records(ids)
    siblings = []
    for rec in declarations:
        path = urllib.parse.urlsplit(rec.get("url") or rec.get("declared_path") or "").path
        prefix = parent.rstrip("/") + "/"
        if path.startswith(prefix):
            segment = urllib.parse.unquote(path[len(prefix):].split("/", 1)[0])
            if _ID_SEG_RE.fullmatch(segment) and not _PLACEHOLDER_RE.search(segment):
                siblings.append(segment)

    def shape(value):
        if re.fullmatch(r"[A-Z]{2}-\d{3}", value):
            return "AA-000"
        if value.isdigit():
            return "integer"
        if re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value):
            return "uuid"
        if re.fullmatch(r"[0-9a-fA-F]{32}", value):
            return "hex32"
        return re.sub(r"\d+", "0", re.sub(r"[A-Za-z]+", "A", value))

    generic_key = name == "id"
    # 同一集合里仅对象自己的键为通用占位符提供兄弟形状，外键不混入。
    siblings.extend(r["value"] for r in records if r.get("collection") == parent and (
        not generic_key or r.get("record_key") in (None, r["value"])))
    shapes = {shape(v) for v in siblings}
    parent_keys = urllib.parse.unquote(parent).split("/")
    ranked = []
    ranked_recs = []
    for rec in records:
        value = rec["value"]
        own = rec.get("record_key") in (None, value)
        if rec.get("collection") == parent and (not generic_key or own):
            rank = 0
        elif rec.get("field") == name and not generic_key:
            rank = 1
        elif rec.get("record_key") and rec["record_key"] in parent_keys:
            rank = 2
        elif (rec.get("collection")
              and _collection_tail_matches(rec["collection"], parent)
              and (not generic_key or own)):
            rank = 2
        elif shape(value) in shapes:
            rank = 3
        else:
            continue
        ranked.append((rank, value))
        ranked_recs.append((rank, rec))
    # 仅采用具备集合或字段依据的最强档（rank 0/1/2）；仅靠形状（rank>=3）直接丢弃以防跨资源串绑。
    if not ranked:
        if allow_group_fallback:
            fallback_vals = _rank25_group_candidates(
                name, parent, records, declarations, template_rec, fetched)
            if fallback_vals:
                return fallback_vals, "source_group_fallback"
        return [], None
    ranked.sort(key=lambda r: r[0])
    best = ranked[0][0]
    if best >= 3:
        if allow_group_fallback:
            fallback_vals = _rank25_group_candidates(
                name, parent, records, declarations, template_rec, fetched)
            if fallback_vals:
                return fallback_vals, "source_group_fallback"
        return [], None
    return _select_diverse_values([rec for rank, rec in ranked_recs if rank == best], limit=5), None


_JS_AUTH_PLACEHOLDERS = (
    "example", "changeme", "placeholder", "your_", "dummy",
    "test_user", "xxx", "***", "${", "{{", "<", ">",
)


def _is_js_placeholder(val):
    low = str(val or "").strip().lower()
    if len(low) < 2:
        return True
    return any(tok in low for tok in _JS_AUTH_PLACEHOLDERS)


def _jwt_subject_markers(token):
    import base64
    parts = str(token or "").split(".")
    if len(parts) != 3 or not all(parts):
        return []
    seg = parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))
    try:
        payload = json.loads(base64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8"))
    except Exception:                                             # noqa: BLE001
        return []
    if not isinstance(payload, dict):
        return []
    markers = []
    for k in ("sub", "username", "user", "email", "id", "identity_id"):
        v = payload.get(k)
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
            markers.append(str(v).strip())
    return list(dict.fromkeys(markers))


def _js_auth_candidates(pages, origin):
    """从内存 JS/内联脚本正文中提取高置信度登录账号或 Bearer/JWT。"""
    if not isinstance(pages, dict):
        return []
    sources = []
    for url, body in (pages.get("script_bodies") or {}).items():
        if isinstance(body, str) and body:
            sources.append((url, body))
    for idx, block in enumerate(pages.get("inline_scripts") or ()):
        if isinstance(block, str) and block:
            sources.append((f"{origin}/#inline-{idx}", block))
    if not sources:
        return []
    try:
        import js_analysis
    except ImportError:
        return []

    pw_specs, tok_specs = [], []
    seen_users, seen_tokens = set(), set()
    for src_hint, body in sources:
        if js_analysis.is_vendor_js_asset(src_hint, body[:2048]):
            continue
        for item in js_analysis._extract_credentials(body, file_hint=src_hint):
            kind = str(item.get("kind") or "")
            if kind == "username_password":
                u = str(item.get("username") or "").strip()
                p = str(item.get("password") or "").strip()
                if not u or not p or _is_js_placeholder(u) or _is_js_placeholder(p):
                    continue
                if u in seen_users or len(pw_specs) >= 5:
                    continue
                seen_users.add(u)
                auth._remember({"username": u, "password": p})
                pw_specs.append({
                    "identity_id": u,
                    "username": u,
                    "password": p,
                    "source": "js-discovered",
                    "origin": origin,
                    "claims": {},
                })
            elif kind in ("jwt", "bearer_token"):
                tok = str(item.get("value") or "").strip()
                if len(tok) < 8 or _is_js_placeholder(tok) or tok in seen_tokens:
                    continue
                if kind == "jwt":
                    parts = tok.split(".")
                    if len(parts) != 3 or not all(parts) or not tok.startswith("eyJ"):
                        continue
                if len(tok_specs) >= 2:
                    continue
                seen_tokens.add(tok)
                auth._remember({"bearer": tok})
                markers = _jwt_subject_markers(tok) if kind == "jwt" else []
                iid = markers[0] if markers else f"js-token-{len(tok_specs) + 1}"
                if iid in seen_users:
                    iid = f"js-token-{len(tok_specs) + 1}"
                seen_users.add(iid)
                tok_specs.append({
                    "identity_id": iid,
                    "bearer": tok,
                    "identity_markers": markers,
                    "source": "js-discovered",
                    "origin": origin,
                    "claims": {},
                })
    return pw_specs + tok_specs


def _collect_and_save_js_intel(rundir, crawl, entries, base):
    """对匿名与认证后采集到的全部前端 JS/SourceMap/内联脚本执行静态分析并落盘脱敏情报。

    安全约束：
    - 绝不向 l0_js_intel.json 或 l0_endpoints.json 写入任何原始密钥/口令值；
    - 仅保存凭据类型、账号名、本地存储键名、内部路由计数与调试注释计数，供 L1 规划优先立项。
    """
    if not isinstance(crawl, dict):
        return None
    sources = []
    for url, body in (crawl.get("script_bodies") or {}).items():
        if isinstance(body, str) and body:
            sources.append((str(url), body, False))
    for idx, block in enumerate(crawl.get("inline_scripts") or ()):
        if isinstance(block, str) and block.strip():
            sources.append((f"{str(base or '').rstrip('/')}/#inline-{idx}", block, True))
    if not sources:
        return None
    try:
        import js_analysis
    except ImportError:
        return None

    assets = []
    inline_storage = []
    inline_cred_kinds = []
    js_graphql_ops = []
    full_js_map = crawl.get("full_js_analysis") if isinstance(crawl.get("full_js_analysis"), dict) else {}
    for src_url, body, is_inline in sources:
        if js_analysis.is_vendor_js_asset(src_url, body[:2048]):
            continue
        cached_res = None if is_inline else full_js_map.get(src_url)
        res = cached_res if isinstance(cached_res, dict) else js_analysis._analyze_js(body, file_hint=src_url)
        if not isinstance(res, dict):
            continue
        creds_raw = [c for c in (res.get("credentials") or ()) if isinstance(c, dict)]
        filtered_creds = []
        for c in creds_raw:
            val = str(c.get("value") or c.get("password") or "")
            u = str(c.get("username") or "")
            if val and _is_js_placeholder(val):
                continue
            if u and _is_js_placeholder(u):
                continue
            filtered_creds.append(c)
            if rundir and val and not state.is_derived_placeholder_value(val):
                target_orig = auth._origin(str(base or ""))
                src_orig = auth._origin(src_url.split("#", 1)[0]) or target_orig
                if target_orig and src_orig == target_orig:
                    raw_ck = str(c.get("kind") or "")
                    d_kind = state.classify_derived_artifact_kind(u or raw_ck, val) or (
                        "bearer_jwt" if raw_ck in ("jwt", "bearer_token") else (
                            "api_key" if raw_ck in ("api_key", "aws_access_key") else "secret"
                        )
                    )
                    try:
                        state.record_derived_artifact(
                            rundir,
                            {
                                "kind": d_kind,
                                "name": (u or raw_ck or "js_secret")[:80],
                                "value": val,
                                "origin": target_orig,
                                "source_ref": f"l0_js:{contracts.url_path(src_url)[:120]}",
                            },
                            target_origin=target_orig,
                        )
                    except Exception:                             # noqa: BLE001
                        pass
        cred_kinds = list(dict.fromkeys(str(c.get("kind") or "") for c in filtered_creds if c.get("kind")))
        cred_accounts = list(dict.fromkeys(str(c.get("username") or "")[:60] for c in filtered_creds if c.get("username")))
        storage_keys = list(dict.fromkeys(
            [f"localStorage:{k}" for k in (res.get("localStorage") or ())]
            + [f"sessionStorage:{k}" for k in (res.get("sessionStorage") or ())]
        ))
        internal_routes = list(dict.fromkeys(
            p.split("?", 1)[0].split("#", 1)[0] for p in (res.get("endpoints") or ())
            if isinstance(p, str) and re.search(r"/(?:internal|debug|admin|ops|config|routes|session|auth|token)\b", p, re.I)
        ))[:20]
        source_maps = list(dict.fromkeys(
            sm.split("?", 1)[0].split("#", 1)[0] for sm in (res.get("source_maps") or ())
            if isinstance(sm, str) and sm.strip()
        ))[:6]
        comments_count = len(res.get("comments") or ())
        signals = {
            "has_credentials": bool(filtered_creds),
            "credential_kinds": cred_kinds,
            "credential_count": len(filtered_creds),
            "credential_accounts": cred_accounts,
            "storage_keys": storage_keys,
            "internal_routes_count": len(internal_routes),
            "debug_comments_count": comments_count,
            "has_source_map": bool(source_maps),
        }
        if any((signals["has_credentials"], storage_keys, internal_routes, comments_count, source_maps)):
            assets.append({
                "file": src_url,
                "inline": is_inline,
                **signals,
                "internal_routes": internal_routes,
                "source_maps": source_maps,
            })
        if is_inline:
            inline_storage.extend(storage_keys)
            inline_cred_kinds.extend(cred_kinds)
            continue
        ep_key = _norm_key("GET", src_url)
        ent = entries.get(ep_key)
        if ent is not None and any((signals["has_credentials"], storage_keys, internal_routes, source_maps)):
            ent["js_signals"] = signals
        for gop in (res.get("graphql_ops") or ()):
            if isinstance(gop, dict) and gop.get("name") and gop.get("query"):
                js_graphql_ops.append(gop)

    # D09: 若 JS Bundle 提取到 gql/graphql 操作且站点存在 GraphQL 路由，合并操作契约至对应 POST 端点
    if js_graphql_ops:
        _gql_target_urls = [
            str(e.get("url") or "")
            for e in entries.values()
            if isinstance(e, dict)
            and re.search(r"(?:^|/)(?:graphql|gql)(?:/|\Z)", contracts.url_path(str(e.get("url") or "")), re.I)
            and not re.search(r"(?:hardened|disabled|docs|playground)", contracts.url_path(str(e.get("url") or "")), re.I)
        ]
        _gql_ep_url = _gql_target_urls[0] if _gql_target_urls else ""
        if _gql_ep_url:
            _gql_ep_path = contracts.url_path(_gql_ep_url)
            _gk_js = _norm_key("POST", _gql_ep_url)
            _gop0 = js_graphql_ops[0]
            _skel0 = _gop0.get("body_skeleton") if isinstance(_gop0.get("body_skeleton"), dict) else {"query": _gop0["query"]}
            _pt0 = _gop0.get("param_types") if isinstance(_gop0.get("param_types"), dict) else {"query": "string", "variables": "object"}
            _bp0 = contracts.sanitize_param_names(["query", "variables"] + list((_gop0.get("args") or {}).keys()))
            _merge(
                entries, _gk_js,
                url=_gql_ep_url,
                declared_path=_gql_ep_path,
                body_params=_bp0,
                request_content_type="application/json",
                param_types=_pt0,
                graphql_op=contracts.sanitize_graphql_op(_gop0),
                body_skeleton=_skel0,
                body_leaf_pointers=contracts.extract_leaf_pointers(_skel0),
                json_like=True,
                dynamic_sources=["js_graphql"],
                note=f"JS GraphQL 操作契约（{_gop0.get('kind', 'query')} {_gop0['name']}）",
            )
            entries[_gk_js]["_explicit_method"] = True
            entries[_gk_js].pop("_fallback_get", None)

    if inline_storage or inline_cred_kinds:
        root_key = _norm_key("GET", str(base or "").rstrip("/") + "/")
        root_ent = entries.get(root_key)
        if root_ent is not None:
            cur = dict(root_ent.get("js_signals") or {})
            if inline_storage:
                cur["storage_keys"] = list(dict.fromkeys(list(cur.get("storage_keys") or []) + inline_storage))
            if inline_cred_kinds:
                cur["has_credentials"] = True
                cur["credential_kinds"] = list(dict.fromkeys(list(cur.get("credential_kinds") or []) + inline_cred_kinds))
            root_ent["js_signals"] = cur

    if assets and rundir:
        intel_path = os.path.join(rundir, "l0_js_intel.json")
        try:
            state._atomic_write(intel_path, json.dumps(
                {"version": 1, "assets": assets}, ensure_ascii=False, indent=2
            ) + "\n")
        except OSError:
            pass
    return assets


def _auth_pass(base, scope, pages, records, write_rec, rundir, wildcard=False, scope_ports=None):
    """页面显式演示凭据 → 一次有界认证重爬 → 用真实 ID 绑定模板。"""
    import tools as _tools
    _tools.set_scope(scope, ports=scope_ports, wildcard=wildcard)
    records = list(records or ())
    identity = "anonymous"
    original_write_rec = write_rec

    def write_rec(url, status, length, note, **fields):
        # 正文只允许原样透传：触发脱敏改写或校验失败则省略，绝不落盘被改写后的副本。
        audit_body = fields.pop("audit_body", None)
        fields.pop("audit_fingerprint", None)
        redacted_fields = auth.redact(fields)
        redacted_fields["observed_by"] = identity
        if isinstance(audit_body, str):
            redacted_fields["audit_body"] = audit_body
        return original_write_rec(auth.redact(url), status, length,
                                  auth.redact(note) + " · 身份=" + identity,
                                  **redacted_fields)

    candidates, password = {}, None
    for body in pages.get("bodies", {}).values():
        parser = _PageRefs()
        parser.feed(body)
        text = " ".join(parser.text)
        match = re.search(r"\bshared\s+password\s*[:=]?\s*([^\s<>]+)", text, re.I)
        if match:
            password = match.group(1).strip("`\"'")
        for match in re.finditer(r"([\w.@+-]+)\s*\(([^()]+)\)", text):
            name, description = match.groups()
            parts = re.split(r"[,;/|]", description)
            role = parts[0].strip()
            tail = re.split(r"[\n,;]|[\w.@+-]+\s*\(", text[match.end():], maxsplit=1)[0]
            team_match = re.search(r"\bteam\s*[:=]?\s*([\w-]+)",
                                   description + " " + tail, re.I)
            claims = {"role": role, "claims_source": text}
            if team_match:
                claims["team"] = team_match.group(1)
            elif len(parts) > 1:
                claims["team"] = parts[1].strip()
            else:
                # 团队名位于冒号前的角色列表前。
                _ls = text.rfind("\n", 0, match.start()) + 1
                _prefix = text[_ls:match.start()]
                _lab = re.search(r"([A-Z][\w-]{1,20})\s*[:\u2014\u2013-]\s*[^:;]*$", _prefix)
                if _lab:
                    claims["team"] = _lab.group(1).strip()
            candidates[name] = claims
    origin = auth._origin(base)
    merged_specs = {}
    # 优先级 1：外部 --auth 种子（已剥除任何自称 verified/claims_echo）
    try:
        seed = auth.load_seed(rundir)
    except (OSError, ValueError) as e:
        write_rec(base, None, 0, "外部认证种子读取失败：%s" % auth.redact(str(e)))
        seed = None
    if seed and auth._origin(seed.get("origin") or origin) == origin:
        for item in seed.get("accounts") or ():
            iid = str(item.get("identity_id") or "").strip()
            if iid and iid not in merged_specs:
                merged_specs[iid] = dict(item, source="external-cli", origin=origin)
    # 优先级 2：页面演示凭据（必须同时有角色列表和 shared password，保持既有行为）
    if candidates and password:
        for name, claims in candidates.items():
            if name not in merged_specs:
                merged_specs[name] = {
                    "identity_id": name,
                    "username": name,
                    "password": password,
                    "source": "page-documented",
                    "origin": origin,
                    "claims": claims,
                }
    # 优先级 3：JS 发现凭据
    for item in _js_auth_candidates(pages, origin):
        iid = str(item.get("identity_id") or "").strip()
        if iid and iid not in merged_specs:
            merged_specs[iid] = item

    ids = {}
    ids_path = os.path.join(rundir, "l0_ids.json")
    state._atomic_write(ids_path, json.dumps(
        {"version": 2, "buckets": ids}, ensure_ascii=False, indent=2) + "\n")
    if not merged_specs:
        write_rec(base, None, 0, "跳过页面认证：缺少带角色的用户名列表或共享密码")
        return
    # 保留多个登录候选；返回令牌/属性的 API 端点优先于 HTML 表单。
    _LOGIN_API_RE = re.compile(r"/(?:session|login|token|auth)/?$")
    login_steps = []
    for _r in records:
        _u = _r.get("url") or ""
        if _PLACEHOLDER_RE.search(_u):
            continue
        if _LOGIN_API_RE.search(urllib.parse.urlsplit(_u).path):
            _lm = str(_r.get("method") or "POST").upper()
            if _lm in SAFE_METHODS:
                _lm = "POST"
            login_steps.append({"url": _u, "encoding": "json", "method": _lm})
    for _f in pages.get("forms", []):
        if _f.get("password"):
            login_steps.append(dict(_f, encoding=_f.get("encoding") or "form"))
    dedup_steps, seen_step_urls = [], set()
    for st in login_steps:
        su = _discovery_url(base, st.get("url"))
        if su and auth._origin(su) == origin and su not in seen_step_urls:
            seen_step_urls.add(su)
            dedup_steps.append(dict(st, url=su))
    login_steps = dedup_steps

    context = {"version": 1, "origin": origin, "identities": [],
               "anonymous": {"identity_id": "anonymous"}}
    breaker = rate_breaker.current_breaker()
    # 只选择已发现的安全读取操作；身份端点优先，其后为可能包含本人账号的集合。
    reads = [r for r in records if (r.get("method") or "GET").upper() in SAFE_METHODS
             and not _PLACEHOLDER_RE.search(r.get("url") or "")
             and auth._origin(r.get("url") or "") == origin]
    # 准备一组受控读取候选：已验证 200 优先，其次身份/会话类端点，再次集合类。
    def _identity_read_rank(r):
        path = urllib.parse.urlsplit(r.get("url") or "").path
        self_named = bool(re.search(
            r"/(?:session|identity|me|whoami|profile|account|dashboard)/?$", path, re.I))
        coll_named = bool(re.search(
            r"/(?:accounts|users|members)/?$", path, re.I))
        # 单主体自述端点严格优先于集合端点，避免集合短路导致 claims_echo 缺失。
        name_rank = 0 if self_named else (1 if coll_named else 2)
        return (0 if r.get("status") == 200 else 1, name_rank)

    controlled = [r.get("url") for r in sorted(
        [r for r in reads if _discovery_url(base, r.get("url"))],
        key=_identity_read_rank)[:8]] or None

    def _expand_verify_urls(base_urls, claims_map):
        _claim_values = []
        for _key in ("team", "tenant", "org", "account", "username"):
            _val = claims_map.get(_key) if isinstance(claims_map, dict) else None
            if isinstance(_val, str) and _val:
                # 将页面显示团队名规范化为小写查询值。
                _low = _val.lower()
                _claim_values.append((_key, _low))
                if _low != _val:
                    _claim_values.append((_key, _val))
        if not (_claim_values and base_urls):
            return list(dict.fromkeys(base_urls or []))
        _expanded = []
        for _u in base_urls:
            _expanded.append(_u)
            _parts = urllib.parse.urlsplit(_u)
            _q = urllib.parse.parse_qs(_parts.query, keep_blank_values=True)
            for _k, _v in _claim_values:
                _q2 = {kk: list(vv) for kk, vv in _q.items()}
                if _k in _q2:
                    _q2[_k] = [_v]
                    _expanded.append(urllib.parse.urlunsplit((
                        _parts.scheme, _parts.netloc, _parts.path,
                        urllib.parse.urlencode(_q2, doseq=True), _parts.fragment)))
        return list(dict.fromkeys(_expanded))

    for identity, spec in merged_specs.items():
        claims = dict(spec.get("claims") or {})
        has_pw = bool(spec.get("password") or spec.get("password_ref")
                      or ((spec.get("login") or {}).get("password_ref")))
        has_prebaked = bool(spec.get("cookies") or spec.get("cookie_header")
                            or spec.get("cookie_ref") or spec.get("bearer")
                            or spec.get("bearer_ref") or spec.get("headers")
                            or spec.get("header_refs"))
        is_prebaked = (not has_pw) and has_prebaked

        explicit_vurls = [u for u in (spec.get("verification_urls") or [])
                          if isinstance(u, str) and u.strip()]
        raw_vurls = explicit_vurls if explicit_vurls else (
            controlled or [r.get("url") for r in reads[:5]])
        vurls = _expand_verify_urls(raw_vurls, claims)

        account = {
            "identity_id": identity,
            "source": spec.get("source") or "external-cli",
            "origin": origin,
            "claims": claims,
            "verification_urls": vurls,
            "verified": None,
        }
        if spec.get("username"):
            account["username"] = spec["username"]
        if spec.get("identity_markers"):
            account["identity_markers"] = list(spec["identity_markers"])

        did_login = False
        session_data = None
        login_url = None
        if is_prebaked:
            session_data, seed_err = auth.build_seed_session(spec, origin)
            if session_data is None:
                account["verification_reason"] = seed_err or "pre-authenticated credentials missing"
                context["identities"].append(account)
                auth.save(rundir, context)
                print(f"  ⚠️ 预置会话初始化失败（{identity}）：{account['verification_reason']}")
                write_rec(base, None, 0,
                          "预置会话不可用（跳过认证重爬）：" + account["verification_reason"])
                continue
        else:
            explicit_login = spec.get("login") if isinstance(spec.get("login"), dict) else None
            if explicit_login and explicit_login.get("url"):
                steps_to_try = [explicit_login]
            elif login_steps:
                steps_to_try = login_steps[:3]
            else:
                write_rec(base, None, 0, "跳过认证（%s）：未发现登录端点" % identity)
                continue

            acct_user = spec.get("username") or identity
            pw_val = spec.get("password")
            pw_ref = spec.get("password_ref") or ((explicit_login or {}).get("password_ref"))
            if pw_val is not None:
                account["password"] = pw_val
            if pw_ref is not None:
                account["password_ref"] = pw_ref
            if pw_val is not None or pw_ref is not None:
                auth._remember({"password": pw_val})

            for cand_step in steps_to_try:
                step_url = _discovery_url(base, cand_step.get("url"))
                if not step_url:
                    continue
                if breaker and not breaker.can_attempt(step_url)[0]:
                    continue
                login_url = step_url
                ukey = cand_step.get("username_key") or "username"
                pkey = cand_step.get("password_key") or "password"
                raw_fields = cand_step.get("fields")
                if isinstance(raw_fields, dict) and raw_fields:
                    fields_dict = dict(raw_fields)
                    if pw_val is not None or pw_ref is not None:
                        fields_dict[pkey] = "<ref>"
                    else:
                        fields_dict.setdefault(pkey, "<ref>")
                else:
                    fields_dict = {ukey: acct_user, pkey: "<ref>"}
                raw_extra = cand_step.get("extra_fields")
                extra_fields = dict(raw_extra) if isinstance(raw_extra, dict) else {}
                encodings = (("form", "json") if cand_step.get("encoding") == "form"
                             else ("json", "form"))
                for encoding in encodings:
                    login_cfg = {
                        "url": step_url,
                        "method": (cand_step.get("method") or "POST").upper(),
                        "encoding": encoding,
                        "fields": dict(fields_dict),
                        "password_key": pkey,
                        "password_ref": (
                            pw_ref if isinstance(pw_ref, str) and pw_ref.startswith(("env:", "file:"))
                            else ("identities/%s/password" % identity)
                        ),
                    }
                    if extra_fields:
                        login_cfg["extra_fields"] = extra_fields
                    account["login"] = login_cfg
                    session_data = auth.login(origin, account)
                    label = ("页面演示凭据认证" if account["source"] == "page-documented"
                             else "外部/脚本凭据认证")
                    write_rec(step_url, (session_data or {}).get("login_status"), 0,
                              "%s（%s），值=<redacted>" % (label, encoding),
                              **_endpoint_fields(step_url, base, login_cfg["method"]))
                    if session_data:
                        did_login = True
                        break
                if session_data:
                    break
            if not session_data:
                account["verification_reason"] = account.get("login_failure_reason") or "login failed"
                if account.get("source") in ("js-discovered", "page-documented"):
                    write_rec(login_url or base, None, 0,
                              "自动提取凭据探活失败（已丢弃，不污染 L2 会话池）：%s" % account["verification_reason"])
                    continue
                context["identities"].append(account)
                auth.save(rundir, context)
                write_rec(login_url or base, None, 0,
                          "认证登录失败（保留记录）：%s" % account["verification_reason"])
                continue

        account["session"] = session_data
        # 将登录响应下发的原始 Set-Cookie 脱敏落盘到 l0_http/ 并挂指针。
        issuance = session_data.get("set_cookie_issuance") if isinstance(session_data, dict) else None
        if isinstance(issuance, dict) and issuance.get("set_cookie"):
            ptr_entry = _write_l0_http_cookie_record(
                rundir,
                url=issuance.get("url") or login_url or base,
                method=issuance.get("method") or "POST",
                identity=identity,
                status=issuance.get("status"),
                raw_set_cookies=issuance.get("set_cookie"),
                issued_at=issuance.get("issued_at"),
            )
            if ptr_entry:
                issuance["pointer"] = ptr_entry["pointer"]
        verify_capture = {}
        proof = auth.verify(origin, session_data, account, capture=verify_capture,
                            require_subject=is_prebaked)
        if not proof.get("ok") and did_login:
            verify_capture.clear()
            proof = auth.login_proof(session_data, account) or proof
        if proof.get("ok"):
            account["verified"] = {k: v for k, v in proof.items() if k != "ok"}
            account["verified"]["at"] = state.now()
        else:
            account["verification_reason"] = proof["signal"]
        context["identities"].append(account)
        auth.save(rundir, context)
        # 受控身份读取成功且命中 GET 200 带查询的合格目录响应时，同步留存真实长度与原文。
        verify_raw = verify_capture.get("raw_body")
        proof_length = len(verify_raw) if isinstance(verify_raw, bytes) else 0
        proof_fields = {}
        if verify_capture.get("content_type"):
            proof_fields["content_type"] = verify_capture["content_type"]
        if proof.get("ok") and verify_raw is not None:
            proof_body = _eligible_audit_body(
                "GET", proof.get("url") or "", proof.get("status"), verify_raw,
                content_disposition=verify_capture.get("content_disposition", ""))
            if proof_body is not None:
                proof_fields["audit_body"] = proof_body
                proof_fields["json_like"] = True
        fallback_target = login_url or (vurls[0] if vurls else base)
        if not proof.get("ok") and is_prebaked:
            print(f"  ⚠️ 预置会话核验失败（{identity}，已保留会话并跳过认证重爬）：{proof['signal']}")
            write_rec(proof["url"] or fallback_target, proof["status"], proof_length,
                      "预置会话核验失败（保留会话，跳过认证重爬）：" + proof["signal"] + "，值=<redacted>",
                      **proof_fields)
        else:
            write_rec(proof["url"] or fallback_target, proof["status"], proof_length,
                      "受控身份读取：" + proof["signal"] + "，值=<redacted>",
                      **proof_fields)
        if not proof["ok"]:
            continue
        session = pathscan.requests.Session()
        auth_headers, cookies = auth.materialise(session_data)
        for cookie in cookies:
            session.cookies.set_cookie(pathscan.requests.cookies.create_cookie(**cookie))
        location = session_data.get("location_hint")

        declarations, pending_templates = [], []
        queues = [deque() for _ in range(4)]
        queued, fetched, bound_seen, declared_seen = {}, {}, set(), set()
        bound_templates = set()

        def enqueue(ref, source, priority=3, fields=None):
            if not ref:
                return
            url = _discovery_url(source, ref)
            if not url or _PLACEHOLDER_RE.search(urllib.parse.unquote(url)):
                return
            fields = fields or _endpoint_fields(ref, source)
            if ("%s://%s" % urllib.parse.urlsplit(url)[:2]).lower() != origin:
                write_rec(url, None, 0, "跨 origin 的操作待独立认证", **fields)
                return
            method = fields["method"]
            if method not in SAFE_METHODS:
                write_rec(url, None, 0, "写方法待 L2 执行 " + url, **fields)
                return
            key = (method, url)
            if key in fetched:
                status, headers, body = fetched[key]
                write_rec(url, status, len(body.encode("utf-8")),
                          "认证后复用已抓取响应，引用来自 %s" % source,
                          content_type=headers.get("Content-Type", ""),
                          json_like="json" in headers.get("Content-Type", "").lower() or
                          body.lstrip().startswith(("{", "[")), **fields)
                return
            if key in queued:
                entry = queued[key]
                if fields not in entry["fields"]:
                    entry["fields"].append(fields)
                if priority < entry["priority"]:
                    entry["priority"] = priority
                    entry["source"] = source
                    queues[priority].append(key)
                return
            queued[key] = {"url": url, "source": source, "priority": priority,
                           "fields": [fields]}
            queues[priority].append(key)

        def declare(rec, priority=3):
            path, source = rec["declared_path"], rec.get("from") or base
            target = _endpoint_url(source, path)
            if not target:
                return
            fields = _endpoint_fields(
                path, source, rec.get("method", "GET"),
                rec.get("body_params") or (),
                source_group=rec.get("source_group"),
                group_order=rec.get("group_order"),
            )
            for extra_k in (
                "query_params", "request_content_type", "has_file_input",
                "file_fields", "form_page", "form_defaults", "accepts_xml",
            ):
                if extra_k in rec and rec[extra_k] not in (None, "", [], {}):
                    if extra_k in ("query_params", "file_fields") and isinstance(rec[extra_k], list):
                        fields[extra_k] = list(dict.fromkeys(list(fields.get(extra_k) or []) + rec[extra_k]))
                    else:
                        fields[extra_k] = rec[extra_k]
            key = (fields["method"], target, path)
            if key in declared_seen:
                if not fields["template"]:
                    enqueue(target, source, priority, fields)
                return
            declared_seen.add(key)
            declaration = dict(fields, url=target)
            declarations.append(declaration)
            if fields["template"]:
                pending_templates.append(declaration)
                # 模板首个占位符前是可读取的父集合。
                match = _PLACEHOLDER_RE.search(path)
                parent = urllib.parse.urlsplit(path[:match.start()]).path.rstrip("/")
                if parent:
                    enqueue(parent, source, 2)
            else:
                enqueue(target, source, priority, fields)

        def bind_pending(allow_group_fallback=False):
            for rec in pending_templates:
                if (rec["method"], rec["declared_path"], rec["from"]) in bound_templates:
                    continue
                paths = [rec["declared_path"]]
                used_basis = None
                while paths and any(_PLACEHOLDER_RE.search(p) for p in paths):
                    expanded = []
                    for path in paths:
                        match = _PLACEHOLDER_RE.search(path)
                        if not match:
                            expanded.append(path)
                            continue
                        name = next(g for g in match.groups() if g)
                        parent = urllib.parse.urlsplit(path[:match.start()]).path.rstrip("/")
                        parent_url = _discovery_url(rec["from"], parent) if parent else None
                        if parent_url and ("GET", parent_url) not in fetched:
                            enqueue(parent, rec["from"], 2)
                        candidates, basis = _binding_value_with_basis(
                            name, parent, ids, declarations,
                            template_rec=rec, fetched=fetched,
                            allow_group_fallback=allow_group_fallback,
                        )
                        if basis and not used_basis:
                            used_basis = basis
                        for value in candidates:
                            # 同名占位符沿用同一个值，多级父路径在下一轮重新求证。
                            bound = _PLACEHOLDER_RE.sub(
                                lambda m: urllib.parse.quote(value, safe="")
                                if next(g for g in m.groups() if g) == name else m.group(0), path)
                            expanded.append(bound)
                    paths = list(dict.fromkeys(expanded))
                for path in paths:
                    url = _endpoint_url(rec["from"], path)
                    key = (rec["method"], url, rec["declared_path"], rec["from"])
                    if not url or key in bound_seen:
                        continue
                    bound_seen.add(key)
                    bound_templates.add((rec["method"], rec["declared_path"], rec["from"]))
                    fields = {k: v for k, v in rec.items() if k != "url"}
                    fields["template"] = False
                    if used_basis:
                        fields["binding_basis"] = used_basis
                    enqueue(path, rec["from"], 3, fields)

        # 页面优先，其后为页面脚本、模板父集合、剩余安全方法端点。
        enqueue(base, base, 0)
        if location:
            enqueue(location, login_url, 0)
        for page in pages.get("pages", []):
            enqueue(page["url"], page.get("from") or base)
        for page in pages.get("bodies", {}):
            enqueue(page, base)
        for script in pages.get("scripts", []):
            enqueue(script["url"], script.get("from") or base, 1)
        for rec in records:
            url = rec.get("url") or ""
            if (_status_and_body(rec)[0] == 200 and (
                    urllib.parse.urlsplit(url).path.endswith(".js") or
                    "javascript" in rec.get("content_type", "").lower())):
                enqueue(url, rec.get("from") or base, 1)
            if rec.get("declared_path"):
                declare(rec)
            elif (rec.get("method") or "GET").upper() in SAFE_METHODS and not rec.get("template"):
                declare(_endpoint_fields(url, rec.get("from") or base,
                                         rec.get("method") or "GET"))

        budget = AUTH_CRAWL_BUDGET

        def _drain_crawl():
            nonlocal budget
            while queued and budget > 0:
                for priority, queue in enumerate(queues):
                    while queue and (queue[0] not in queued or
                                     queued[queue[0]]["priority"] != priority):
                        queue.popleft()
                    if queue:
                        key = queue.popleft()
                        break
                entry = queued.pop(key)
                url, source = entry["url"], entry["source"]
                budget -= 1

                written_refs = []

                def audit(fetch_url, status, length, note, **metadata):
                    meta_m = str(metadata.get("method") or "").upper()
                    entry_m = str((entry["fields"][0].get("method") if entry["fields"] else "") or "GET").upper()
                    if meta_m and meta_m != entry_m:
                        write_rec(fetch_url, status, length, note, **metadata)
                        return
                    for fields in entry["fields"]:
                        ref = write_rec(fetch_url, status, length, note,
                                        **dict(metadata, **fields))
                        if ref:
                            written_refs.append((fields, ref))

                status, headers, body = _fetch_discovery(
                    url, audit, "认证后重爬，引用来自 %s" % source,
                    session=session, headers=auth_headers, endpoint=entry["fields"][0],
                    retain_audit_body=True,
                    verified_identity=True, expected_origin=origin,
                    bound_route=_is_bound_template_route(entry["fields"]))
                fetched[key] = (status, headers, body)
                if status in (301, 302, 303, 307, 308) and headers.get("Location"):
                    enqueue(headers["Location"], url, entry["priority"],
                            _endpoint_fields(headers["Location"], url, key[0]))
                if status is None or not 200 <= status < 300:
                    continue
                if is_attachment(headers):
                    continue
                parent_log_ref = next(
                    (ref for f, ref in written_refs
                     if isinstance(f, dict) and _PLACEHOLDER_RE.search(str(f.get("declared_path") or ""))),
                    next(
                        (ref for f, ref in written_refs if isinstance(f, dict) and f.get("declared_path")),
                        written_refs[0][1] if written_refs else None,
                    ),
                )
                changed = _collect_ids(body, url, ids, identity, from_log=parent_log_ref)
                declaration_count = len(declarations)
                source_body = body
                if "html" in headers.get("Content-Type", "").lower() or body.lstrip().startswith("<"):
                    parser = _PageRefs()
                    parser.feed(body)
                    source_body = "\n".join(parser.inline_scripts + parser.text + parser.comments)
                    for form in parser.forms:
                        f_method = str(form.get("method") or "GET").upper()
                        f_action = _form_action_url(url, form.get("action") or "", f_method)
                        if f_action:
                            fp_parts = urllib.parse.urlsplit(f_action)
                            f_rel = urllib.parse.urlunsplit(("", "", fp_parts.path or "/", fp_parts.query, ""))
                            f_fields = _endpoint_fields(f_rel, url, f_method)
                            f_ef = _form_endpoint_extras(form, url)
                            for ek, ev in f_ef.items():
                                if ek in ("body_params", "query_params", "file_fields") and isinstance(ev, list):
                                    f_fields[ek] = list(dict.fromkeys(list(f_fields.get(ek) or []) + ev))
                                elif ev not in (None, ""):
                                    f_fields[ek] = ev
                            declare(f_fields, 0)
                        for sub_act, sub_m in form.get("submit_targets") or ():
                            sub_url = _form_action_url(url, sub_act, sub_m)
                            if not sub_url:
                                continue
                            sp_parts = urllib.parse.urlsplit(sub_url)
                            sub_rel = urllib.parse.urlunsplit(("", "", sp_parts.path or "/", sp_parts.query, ""))
                            sub_fields = _endpoint_fields(sub_rel, url, sub_m)
                            sub_ef = _form_endpoint_extras(dict(form, method=sub_m), url)
                            for ek, ev in sub_ef.items():
                                if ek in ("body_params", "query_params", "file_fields") and isinstance(ev, list):
                                    sub_fields[ek] = list(dict.fromkeys(list(sub_fields.get(ek) or []) + ev))
                                elif ev not in (None, ""):
                                    sub_fields[ek] = ev
                            declare(sub_fields, 0)
                    for tag, ref, method in parser.refs:
                        if tag == "form":
                            continue
                        fields = _endpoint_fields(ref, url, "GET")
                        declare(fields, 1 if tag == "script" else 0)
                    for c_fields in _html_comment_endpoints(parser.comments, url):
                        declare(c_fields)
                if (isinstance(pages, dict)
                        and ("javascript" in headers.get("Content-Type", "").lower()
                             or urllib.parse.urlsplit(url).path.lower().endswith((".js", ".mjs", ".map")))
                        and body):
                    sb = pages.setdefault("script_bodies", {})
                    if url not in sb and len(sb) < 40:
                        sb[url] = body[:200_000]
                # 父列表与带文件属性字段的详情响应不再从原始正文正则捞路径。
                url_path = urllib.parse.urlsplit(url).path
                is_pl_path = bool(_PARENT_LIST_PATH_RE.match(url_path))
                dm_path = _DETAIL_PATH_RE.match(url_path)
                has_file_meta = bool(dm_path and dm_path.group(1).lower() in _DETAIL_EXCLUDED_COLLECTIONS)
                if dm_path and not has_file_meta:
                    try:
                        parsed_detail = json.loads(body)
                    except (ValueError, TypeError):
                        parsed_detail = None
                    if isinstance(parsed_detail, dict) and _contains_forbidden_detail_key(parsed_detail):
                        has_file_meta = True
                if is_pl_path:
                    safe_rows = _eligible_parent_list(
                        "GET", url, status, body.encode("utf-8"),
                        content_disposition=header_value(headers, "Content-Disposition"))
                    for row in safe_rows or ():
                        for ukey in _PARENT_LIST_URL_KEYS:
                            if ukey in row:
                                declare(_endpoint_fields(row[ukey], url, "GET"))
                elif not has_file_meta and (
                        "javascript" in headers.get("Content-Type", "").lower() or
                        "html" in headers.get("Content-Type", "").lower() or _pageish(url)):
                    for fields in _source_endpoints(source_body, url):
                        declare(fields)
                    for match in _JS_REF_RE.finditer(body):
                        enqueue(match.group(1), url, 1)
                if changed or len(declarations) != declaration_count:
                    bind_pending(allow_group_fallback=False)

        _drain_crawl()
        # 常规直接/父集合绑定收敛后，再对仍未绑定且父路径返回 404 的动作模板运行一次 Rank 2.5 回退，
        # 若产生新的 GET 读请求则在剩余预算内继续排干。
        bind_pending(allow_group_fallback=True)
        if queued and budget > 0:
            _drain_crawl()

        for entry in queued.values():
            write_rec(entry["url"], None, 0,
                      AUTH_BUDGET_EXHAUSTED_NOTE + " · 引用来自 " + entry["source"],
                      **entry["fields"][0])
        for rec in pending_templates:
            if (rec["method"], rec["declared_path"], rec["from"]) not in bound_templates:
                write_rec(rec["url"], None, 0, "无依据绑定 · 模板缺少可关联的标识符",
                          **{k: v for k, v in rec.items() if k != "url"})
        state._atomic_write(ids_path, json.dumps(
            {"version": 2, "buckets": ids}, ensure_ascii=False, indent=2) + "\n")

        session.close()

    return context


def _scope_ports_from_meta(meta):
    raw = (meta.get("config") or {}).get("scope_ports") if isinstance(meta, dict) else None
    if not raw:
        return None
    out = []
    for x in raw:
        try:
            p = int(x)
        except (TypeError, ValueError):
            continue
        if 1 <= p <= 65535 and p not in out:
            out.append(p)
    return out or None


_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]{1,240})\s*</loc>", re.I)
_ACCOUNT_RECOVERY_POST_PATHS = (
    "/reset", "/reset/confirm", "/forgot-password", "/password/reset",
    "/password/forgot", "/auth/reset", "/api/reset", "/api/auth/reset",
)
_PROFILE_ROOT_RE = re.compile(r"^/(?:profile|account|settings)$", re.I)
_PROFILE_SUB_POST_SUFFIXES = ("/email", "/password")
_UNSAFE_POST_PROBE_SEG_RE = re.compile(
    r"(?:^|/)(?:delete|remove|destroy|drop|purge|truncate|logout|signout|revoke|cancel|transfer|pay|approve|settle|release)(?:/|$)",
    re.I,
)


def _exposure_pass(base, write_rec, page_seeds):
    """确定性解析 /robots.txt 与 /sitemap.xml，将同源路径回灌页面遍历与端点清单。"""
    discovered = []
    origin = auth._origin(base)
    sitemap_urls = [base.rstrip("/") + "/sitemap.xml"]
    st, _hdrs, body = _fetch_discovery(
        base.rstrip("/") + "/robots.txt", write_rec, "暴露面采集（robots.txt）",
        endpoint=_endpoint_fields("/robots.txt", base),
    )
    if st == 200 and body:
        for ln in body.splitlines():
            if ":" not in ln:
                continue
            k, _, v = ln.partition(":")
            kl = k.strip().lower()
            val = v.strip()
            if kl in ("disallow", "allow"):
                if not val.startswith("/") or "*" in val:
                    continue
                clean = val.rstrip("$")
                if clean and clean != "/":
                    full = _discovery_url(base + "/", clean)
                    if full and auth._origin(full) == origin:
                        discovered.append(full)
            elif kl == "sitemap":
                full = _discovery_url(base + "/", val)
                if full and auth._origin(full) == origin and full not in sitemap_urls:
                    sitemap_urls.append(full)
    for sm_url in sitemap_urls[:3]:
        st2, _hdrs2, body2 = _fetch_discovery(
            sm_url, write_rec, "暴露面采集（sitemap）",
            endpoint=_endpoint_fields(urllib.parse.urlsplit(sm_url).path or "/sitemap.xml", base),
        )
        if st2 == 200 and body2:
            for loc in _SITEMAP_LOC_RE.findall(body2)[:60]:
                full = _discovery_url(base + "/", loc.strip())
                if full and auth._origin(full) == origin:
                    discovered.append(full)
    added = 0
    seen_seeds = {s["url"] if isinstance(s, dict) else s for s in page_seeds}
    for u in list(dict.fromkeys(discovered))[:40]:
        if u not in seen_seeds:
            seen_seeds.add(u)
            page_seeds.append(u)
            added += 1
    return added


def _probe_post_only_routes(base, seen_paths, js_get_paths, write_rec):
    """严格匿名空体 POST 存在性差分探测，仅用于发现 GET 404 的常见账号恢复/资料子路由与 JS 未命中路由。

    安全约束：
    - 100% 匿名（不带任何 Cookie/Bearer 凭据）、空请求体（data=b""）、allow_redirects=False；
    - 严禁探测破坏性动作词（delete/remove/logout/revoke/approve/settle/transfer 等）；
    - 与 2 条随机不存在路径的 POST 基线严格比对（status/content-type/length），过滤 SPA 软 200 与通用 JSON 404；
    - 受 FX_L0_POST_ROUTE_PROBE（默认 "1"）环境变量控制，支持一键回滚。
    """
    if os.environ.get("FX_L0_POST_ROUTE_PROBE", "1") == "0":
        return 0
    import tools as _tools
    import uuid as _uuid
    origin = auth._origin(base)
    if not origin:
        return 0
    breaker = rate_breaker.current_breaker()
    anon_sess = pathscan.requests.Session()
    anon_sess.trust_env = False

    def _anon_empty_post(path):
        url = base.rstrip("/") + path
        if not auth._urllib3_origin_matches(url, origin):
            return None, "", 0, ""
        try:
            _tools.check_scope(url)
        except Exception:                                         # noqa: BLE001
            return None, "", 0, ""
        lease = None
        if breaker:
            lease = breaker.acquire(url)
            if lease is None:
                return None, "", 0, ""
        try:
            resp = anon_sess.post(
                url, data=b"", headers=dict(pathscan._UA), timeout=5,
                allow_redirects=False, verify=False,
            )
            if breaker and not lease.settled:
                breaker.record_response(lease, resp.status_code, resp.headers)
            ct = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            raw = resp.content or b""
            body_head = raw[:512].decode("utf-8", errors="replace")
            return resp.status_code, ct, len(raw), body_head
        except Exception as exc:                                  # noqa: BLE001
            if breaker and lease is not None:
                breaker.record_error(lease, exc)
            return None, "", 0, ""
        finally:
            if breaker and lease is not None:
                breaker.release_if_unsettled(lease)

    try:
        # 1. 采 2 条随机路径匿名空体 POST 基线
        nonce = _uuid.uuid4().hex[:10]
        baselines = []
        for i in range(2):
            st, ct, ln, _bh = _anon_empty_post(f"/zz-post-{nonce}-{i}")
            if isinstance(st, int):
                baselines.append((st, ct, ln))
        if not baselines:
            return 0

        def _matches_post_baseline(st, ct, ln):
            for bs, bct, bln in baselines:
                if bs == st and abs(bln - ln) <= 16 and (not bct or bct == ct):
                    return True
            return False

        # 2. 组装候选路径：通用账号恢复路径 + 已发现 profile/account 子路径 + JS 声明但 GET 未命中的安全路径
        cands = []
        for p in _ACCOUNT_RECOVERY_POST_PATHS:
            cands.append(p)
        for sp in list(seen_paths):
            sp_clean = str(sp or "").rstrip("/")
            if _PROFILE_ROOT_RE.match(sp_clean):
                for suf in _PROFILE_SUB_POST_SUFFIXES:
                    cands.append(sp_clean + suf)
        extra_js = 0
        for jp in sorted(js_get_paths or ()):
            if jp in seen_paths or _UNSAFE_POST_PROBE_SEG_RE.search(jp):
                continue
            cands.append(jp)
            extra_js += 1
            if extra_js >= 24:
                break
        cands = list(dict.fromkeys(cands))

        found = 0
        for path in cands:
            st, ct, ln, bh = _anon_empty_post(path)
            if not isinstance(st, int):
                continue
            if st in (405, 501, 429, 503) or st >= 500:
                continue
            if _matches_post_baseline(st, ct, ln):
                continue
            # 404 仅在响应 Content-Type 变为 JSON 且含结构化错误键、而基线非 JSON 时判定为真实路由
            if st == 404:
                base_is_json = any(bct == "application/json" for _, bct, _ in baselines)
                if base_is_json or ct != "application/json":
                    continue
                try:
                    jobj = json.loads(bh)
                except (ValueError, TypeError):
                    continue
                if not (isinstance(jobj, dict) and any(k in jobj for k in ("error", "message", "detail", "reason"))):
                    continue
            elif st in (200, 201, 202, 204):
                if any(bs == st for bs, _, _ in baselines):
                    continue
            url = base.rstrip("/") + path
            rec_status = st if st != 404 else None
            write_rec(
                url, rec_status, ln,
                f"匿名空体 POST 路由存在性探测命中（HTTP {st}，与不存在路径基线可区分，待 L2 执行）",
                method="POST",
                declared_path=path,
                content_type=ct,
                json_like=(ct == "application/json"),
            )
            found += 1
        return found
    finally:
        anon_sess.close()


def _harness_pathscan(meta, log_path, crawl=None, scope_wildcard=False, scope_ports=None):
    """确定性目录与端点扫描，分两段并将合成 tool_call 记录写入审计日志：
      Pass 1  根路径热路径词表扫描；
      Pass 2  目录下钻（robots 目录 ∪ Pass 1 命中无扩展名目录 ∪ 固定种子），同时探测 dir+word 与 dir+word/。
    失败不抛异常。
    """
    base = str(meta.get("target") or "").rstrip("/")
    scope = meta.get("scope") or []
    if not base:
        return 0
    try:
        import pathscan as _ps
        import tools as _tools
    except Exception as e:                                        # noqa: BLE001
        print(f"  ⚠️ harness 预扫不可用：{e}")
        return 0

    if scope_ports is None:
        scope_ports = _scope_ports_from_meta(meta)
    _tools.set_scope(scope, ports=scope_ports, wildcard=scope_wildcard)
    # 用热路径词表（如果存在），Pass1/2 完成后务必还原全局 WORDLIST_PATH，避免覆盖后续 run_pathscan 全量词表
    _prev_wordlist_path = getattr(_ps, "WORDLIST_PATH", None)
    if os.path.isfile(HOT_WORDLIST):
        _ps.WORDLIST_PATH = HOT_WORDLIST

    written = 0
    seen_paths = set()

    def _emit(res, tag):
        nonlocal written
        if not isinstance(res, dict) or res.get("error"):
            return
        try:
            with open(log_path, "a", encoding="utf-8") as f:
                for status, items in (res.get("hits") or {}).items():
                    for path, length in items:
                        if path in seen_paths:
                            continue
                        seen_paths.add(path)
                        url = base + path
                        st_num = 500 if status == "5xx-confirmed" else (
                            int(status) if str(status).isdigit() else None)
                        rec = {"event": "tool_call", "tool": "http_request",
                               "method": "GET", "url": url, "round": 0, "ok": True,
                               "result_head": json.dumps(
                                   {"status": st_num, "length": length}),
                               "note": "harness 预扫（%s）" % tag}
                        if status == "5xx-confirmed":
                            rec["note"] += " · GET 5xx 但 POST 可区分，疑似 POST-only 端点"
                        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        written += 1
        except Exception as e:                                    # noqa: BLE001
            print(f"  ⚠️ 预扫结果写日志失败：{e}")

    try:
        # Pass 1：根路径
        try:
            r1 = _enumeration_pathscan({"base_url": base,
                                   "max_paths": int(os.environ.get("FX_L0_PATHS", "500")),
                                   "no_trim": True})
        except Exception as e:                                        # noqa: BLE001
            print(f"  ⚠️ Pass1 失败：{type(e).__name__}: {e}")
            return 0
        _emit(r1, "Pass1 根路径")
        print(f"  + Pass1 根路径：{written} 个端点")

        # Pass 2：收集待下钻目录（固定种子优先，其次 301 目录）
        found_301 = []
        for status, items in (r1.get("hits") or {}).items():
            if status != "301":
                continue
            for path, _length in items:
                seg = path.rstrip("/").rsplit("/", 1)[-1]
                if seg and "." not in seg:
                    found_301.append(path.rstrip("/") + "/")
        all_candidate_dirs = list(dict.fromkeys(
            list(SEED_DIRS) + [d for d in found_301 if d not in SEED_DIRS]
        ))
        dirs = all_candidate_dirs[:8]
        unsolved_dirs = set(all_candidate_dirs[8:])
        print("  · Pass2 待下钻目录: %s" % ", ".join(dirs))

        # Pass 2：逐目录扫描（dir+word 与 dir+word/）
        words = []
        try:
            with open(_ps.WORDLIST_PATH, encoding="utf-8") as f:
                words = [l.strip() for l in f if l.strip()]
        except Exception:                                             # noqa: BLE001
            pass
        words = words[:DIR_PER_WORD]

        breaker = rate_breaker.current_breaker()
        drilled_dirs = set(dirs)
        for d in dirs:
            if breaker and not breaker.can_attempt(base + d)[0]:
                unsolved_dirs.add(d)
                continue
            cands = []
            for w in words:
                path = _join(d, w)
                cands.append(path)
                alt = _with_slash(path)
                if alt:
                    cands.append(alt)
            cands = list(dict.fromkeys(cands))
            try:
                r2 = _enumeration_pathscan({"base_url": base, "paths": cands, "no_trim": True})
            except Exception:                                         # noqa: BLE001
                unsolved_dirs.add(d)
                continue
            before = written
            _emit(r2, "Pass2 下钻 %s" % d)
            for st2, items2 in (r2.get("hits") or {}).items() if isinstance(r2, dict) else ():
                if st2 != "301":
                    continue
                for p2, _len2 in items2 or ():
                    seg2 = str(p2 or "").rstrip("/").rsplit("/", 1)[-1]
                    if seg2 and "." not in seg2:
                        sub_dir = str(p2).rstrip("/") + "/"
                        if sub_dir not in drilled_dirs:
                            unsolved_dirs.add(sub_dir)
            if written > before:
                print(f"  + Pass2 {d}：新增 {written - before} 个端点")
    finally:
        if _prev_wordlist_path is not None:
            _ps.WORDLIST_PATH = _prev_wordlist_path

    # Pass 3：JS bundle 路径提取
    def _write_rec(url, st, length, note, **fields):
        nonlocal written
        path = urllib.parse.urlsplit(url).path or url
        # 声明元数据和认证后的状态必须落盘，不能被早先的 GET 观察吞掉。
        seen_paths.add(path)
        rec = {"event": "tool_call", "tool": "http_request",
               "method": "GET", "url": url, "round": 0, "ok": True,
               "result_head": json.dumps({"status": st, "length": length}),
               "note": note, **fields}
        try:
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            written += 1
        except Exception:                                         # noqa: BLE001
            pass

    # 页面遍历：先读入口与 robots/sitemap，再将脚本交给 Pass 3
    root_seed = urllib.parse.urljoin(base + "/", "/")
    target_seed = str(meta.get("target") or "").strip()
    page_seeds = [target_seed] if target_seed else []
    if root_seed and root_seed not in page_seeds:
        page_seeds.append(root_seed)
    for items in (r1.get("hits") or {}).values():
        for path, _length in items:
            if _pageish(path):
                page_seeds.append(urllib.parse.urljoin(base + "/", path))
    try:
        n_exp = _exposure_pass(base, _write_rec, page_seeds)
        if n_exp:
            print(f"  + 暴露面采集（robots/sitemap）：新增 {n_exp} 个候选入口")
    except Exception as e:                                        # noqa: BLE001
        print(f"  ⚠️ 暴露面采集失败（不影响主流程）：{type(e).__name__}: {e}")
    pages = {"scripts": []}
    try:
        pages = _page_pass(base, scope, page_seeds, _write_rec, PAGE_BUDGET,
                           wildcard=scope_wildcard, scope_ports=scope_ports)
    except Exception as e:                                        # noqa: BLE001
        print(f"  ⚠️ 页面遍历失败（不影响主流程）：{type(e).__name__}: {e}")

    js_known = set(seen_paths)
    js_bodies = crawl.setdefault("script_bodies", {}) if crawl is not None else {}
    js_get_paths = set()
    try:
        n3 = _js_pass(base, js_known, _write_rec, extra_scripts=pages["scripts"],
                      script_bodies=js_bodies, not_found_get_paths=js_get_paths,
                      html_bodies=list((pages.get("bodies") or {}).values()),
                      full_js_analysis=(crawl.setdefault("full_js_analysis", {}) if crawl is not None else None))
        if n3:
            print(f"  + Pass3 JS bundle：新增 {n3} 个端点")
    except Exception as e:                                        # noqa: BLE001
        print(f"  ⚠️ Pass3 JS 提取失败（不影响主流程）：{type(e).__name__}: {e}")

    try:
        n_post = _probe_post_only_routes(base, seen_paths, js_get_paths, _write_rec)
        if n_post:
            print(f"  + Pass3.5 匿名空体 POST 路由存在性探测：新增 {n_post} 个写端点")
    except Exception as e:                                        # noqa: BLE001
        print(f"  ⚠️ POST 路由存在性探测失败（不影响主流程）：{type(e).__name__}: {e}")

    if crawl is not None:
        crawl.update(pages)
        unfetched_pages = sum(
            1 for p in (pages.get("pages") or [])
            if isinstance(p, dict) and p.get("budget_skipped")
        )
        crawl["pathscan_stats"] = {
            "valid_html_pages": len(pages.get("bodies") or {}),
            "unsolved_dirs_count": len(unsolved_dirs) + unfetched_pages,
        }

    # Pass 4：参数名发现
    try:
        n4 = _param_pass(base, log_path)
        if n4:
            print(f"  + Pass4 参数名：发现 {n4} 个端点的参数名")
    except Exception as e:                                        # noqa: BLE001
        print(f"  ⚠️ Pass4 参数名发现失败（不影响主流程）：{type(e).__name__}: {e}")

    # Pass 5：全站响应头审计（主动执行一次 GET，不依赖模型触发）
    try:
        _rundir_p5 = os.path.abspath(os.path.join(os.path.dirname(log_path), ".."))
        hdr_info = _header_audit_details(base, rundir=_rundir_p5)
        hdr = hdr_info["missing_or_weak"]
        if hdr:
            print(f"  + Pass5 响应头审计：缺失/弱配置 {len(hdr)} 项 → {', '.join(hdr[:5])}")
        if (hdr or hdr_info.get("set_cookie_pointers") or hdr_info.get("set_cookies")
                or hdr_info["server"] or hdr_info["x_powered_by"]):
            try:
                with open(os.path.join(os.path.dirname(log_path), "..",
                                       "l0_headers.json"), "w", encoding="utf-8") as f:
                    json.dump(hdr_info, f, ensure_ascii=False, indent=1)
            except Exception:                                     # noqa: BLE001
                pass
    except Exception as e:                                        # noqa: BLE001
        print(f"  ⚠️ Pass5 响应头审计失败（不影响主流程）：{type(e).__name__}: {e}")

    print(f"  + harness 预扫完成：共 {written} 个端点")
    return written


# 值得检查的安全响应头（缺失或弱配置都算问题）
_SEC_HEADERS = ("x-frame-options", "content-security-policy",
                "x-content-type-options", "referrer-policy",
                "strict-transport-security", "permissions-policy")


def _write_l0_http_cookie_record(rundir, *, url, method, identity, status, raw_set_cookies, issued_at=None):
    """将下发 Set-Cookie 的原始响应脱敏后写入 `<rundir>/l0_http/set_cookie.jsonl` 并返回指针对象。"""
    if not rundir or not raw_set_cookies:
        return None
    sanitized = []
    cookie_names = []
    for raw in raw_set_cookies:
        if not isinstance(raw, str) or not raw.strip():
            continue
        for single in auth._split_set_cookie_values(raw):
            clean = auth.sanitize_set_cookie_header(single)
            if not clean:
                continue
            sanitized.append(clean)
            first = clean.split(";", 1)[0]
            if "=" in first:
                cname = first.split("=", 1)[0].strip()
                if cname and cname not in cookie_names:
                    cookie_names.append(cname)
    if not sanitized:
        return None
    http_dir = os.path.join(rundir, "l0_http")
    os.makedirs(http_dir, exist_ok=True)
    jsonl_path = os.path.join(http_dir, "set_cookie.jsonl")
    lineno = 1
    if os.path.isfile(jsonl_path):
        try:
            with open(jsonl_path, encoding="utf-8") as fh:
                lineno = sum(1 for _ in fh) + 1
        except OSError:
            lineno = 1
    pointer = f"l0_http/set_cookie.jsonl#L{lineno}"
    scheme = (urllib.parse.urlsplit(str(url or "")).scheme or "http").lower()
    record = {
        "url": str(url or ""),
        "method": str(method or "GET").upper(),
        "identity": str(identity or "anonymous"),
        "scheme": scheme,
        "status": int(status) if isinstance(status, int) else status,
        "set_cookie": sanitized,
        "issued_at": str(issued_at or state.now()),
        "pointer": pointer,
    }
    try:
        with open(jsonl_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        return None
    return {
        "pointer": pointer,
        "url": record["url"],
        "method": record["method"],
        "identity": record["identity"],
        "scheme": record["scheme"],
        "status": record["status"],
        "cookie_names": cookie_names,
    }


def _extract_raw_set_cookies(response):
    raw_sc = []
    raw_obj = getattr(response, "raw", None)
    raw_hdrs = getattr(raw_obj, "headers", None) if raw_obj is not None else None
    if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
        for item in (raw_hdrs.getlist("Set-Cookie") or ()):
            raw_sc.extend(auth._split_set_cookie_values(item))
    elif getattr(response, "headers", None) and response.headers.get("Set-Cookie"):
        raw_sc.extend(auth._split_set_cookie_values(response.headers.get("Set-Cookie")))
    return [x for x in raw_sc if isinstance(x, str) and x.strip()]


def _header_audit_details(base, rundir=None):
    """对首页做安全响应头与 Cookie 指针采集；原始 Set-Cookie 写 l0_http/，l0_headers.json 只放指针。"""
    import pathscan as _ps
    import tools as _tools
    empty = {
        "missing_or_weak": [],
        "base": base,
        "set_cookies": [],
        "weak_cookies": [],
        "set_cookie_pointers": [],
        "server": "",
        "x_powered_by": "",
    }
    cookie_pointers = []
    try:
        url = base.rstrip("/") + "/"
        for _ in range(31):
            _tools.check_scope(url)
            r = _ps.requests.get(url, headers=_ps._UA, timeout=10, verify=False,
                                 allow_redirects=False)
            hop_sc = _extract_raw_set_cookies(r)
            if hop_sc and rundir:
                ptr = _write_l0_http_cookie_record(
                    rundir, url=url, method="GET", identity="anonymous",
                    status=r.status_code, raw_set_cookies=hop_sc,
                )
                if ptr:
                    cookie_pointers.append(ptr)
                try:
                    sc_shapes = []
                    src_ref = str((ptr or {}).get("pointer") or "")
                    for raw_item in hop_sc:
                        for single in auth._split_set_cookie_values(raw_item):
                            first_kv = single.split(";", 1)[0].strip()
                            if "=" in first_kv:
                                cn, cv = [x.strip() for x in first_kv.split("=", 1)]
                                cshape = state.classify_state_cookie_shape(cn, cv, source_ref=src_ref)
                                if cshape is not None:
                                    sc_shapes.append(cshape)
                    if sc_shapes:
                        state.update_site_blackboard(rundir, url, {"state_cookies": sc_shapes})
                except Exception:                                 # noqa: BLE001
                    pass
            if r.status_code not in (301, 302, 303, 307, 308) or not r.headers.get("Location"):
                break
            next_url = _discovery_url(url, r.headers["Location"])
            if not next_url:
                break
            url = next_url
    except Exception:                                             # noqa: BLE001
        return empty
    low = {k.lower(): v for k, v in (r.headers or {}).items()}
    missing = [h for h in _SEC_HEADERS if h not in low]
    weak = []

    xfo = (low.get("x-frame-options") or "").strip()
    if xfo == "":
        if "x-frame-options" not in missing:
            missing.append("x-frame-options")
    else:
        up = xfo.upper()
        if up.startswith("ALLOW-FROM"):
            weak.append("x-frame-options")
        elif up not in ("DENY", "SAMEORIGIN"):
            weak.append("x-frame-options")

    if "content-security-policy" in low and not (low.get("content-security-policy") or "").strip():
        if "content-security-policy" not in missing:
            missing.append("content-security-policy")
    csp = (low.get("content-security-policy") or "").strip()
    if csp:
        _dirs = re.sub(r"https?://\S+", "", csp).lower()
        if "unsafe-inline" in _dirs or "unsafe-eval" in _dirs:
            weak.append("content-security-policy")

    _SENSITIVE_HDR_NAMES = frozenset({
        "set-cookie", "authorization", "www-authenticate", "proxy-authenticate",
        "x-csrf-token", "x-xsrf-token", "x-auth-token", "x-api-key",
    })
    custom_headers = {}
    hint_routes = []
    for hk, hv in (r.headers or {}).items():
        hkl = str(hk or "").strip().lower()
        hvs = str(hv or "").strip()
        if not hkl or not hvs or hkl in _SENSITIVE_HDR_NAMES:
            continue
        if any(tok in hkl for tok in ("cookie", "token", "secret", "auth", "key")):
            continue
        if hkl.startswith("x-") or hkl in ("via", "link", "allow"):
            custom_headers[hkl] = hvs[:200]
            if hkl == "link":
                for lm in re.findall(r"<(/[^>\s]{1,160})>", hvs):
                    if lm not in hint_routes:
                        hint_routes.append(lm)

    return {
        "missing_or_weak": missing + weak,
        "base": base,
        # l0_headers.json 仅保留指向 l0_http/ 原始记录的指针。
        "set_cookies": [],
        "weak_cookies": [],
        "set_cookie_pointers": cookie_pointers,
        "server": str(low.get("server") or "").strip(),
        "x_powered_by": str(low.get("x-powered-by") or "").strip(),
        "custom_headers": custom_headers,
        "hint_routes": hint_routes,
    }


def _header_audit(base):
    """对一个页面做安全响应头审计，兼容返回缺失/弱配置头名列表。"""
    return _header_audit_details(base)["missing_or_weak"]


def _param_pass(base, log_path, limit=120):
    """对已发现的端点逐个取响应体，从"缺参数"错误里抽参数名，回写进日志记录。

    → 处理过的端点数（= 抽到参数名的端点数）
    """
    if not os.path.isfile(log_path):
        return 0
    recs = []
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except Exception:                                 # noqa: BLE001
                    continue
                if r.get("tool") == "http_request":
                    recs.append(r)
    except Exception:                                             # noqa: BLE001
        return 0

    found = {}
    for r in recs[:limit]:
        url = str(r.get("url") or "")
        if not url or _PLACEHOLDER_RE.search(url):
            continue
        try:
            import tools as _tools
            request_url = url
            for _ in range(31):
                resp, outcome, _ = pathscan._checked_response(
                    request_url, scope_check=_tools.check_scope,
                    breaker=rate_breaker.current_breaker(), timeout=8)
                if resp is None or outcome:
                    break
                if resp.status_code not in (301, 302, 303, 307, 308) or not resp.headers.get("Location"):
                    break
                next_url = _discovery_url(request_url, resp.headers["Location"])
                if not next_url:
                    break
                request_url = next_url
            if resp is None or outcome or is_attachment(resp.headers):
                continue
            body = resp.text[:4000]
        except Exception:                                         # noqa: BLE001
            continue
        names = _params_from_error(body)
        if names:
            found[url] = names

    if not found:
        return 0
    try:
        out = []
        with open(log_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except Exception:                                 # noqa: BLE001
                    out.append(line.rstrip("\n"))
                    continue
                u = str(r.get("url") or "")
                if u in found:
                    r["params"] = found[u]
                out.append(json.dumps(r, ensure_ascii=False))
        with open(log_path, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
    except Exception:                                             # noqa: BLE001
        pass
    return len(found)


def _page_leads(records, base):
    """给模型前后各留一份完整 URL 快照，识别本轮新增的页面/脚本线索。"""
    leads = {}
    for rec in records:
        if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        source = rec.get("url") or base
        refs = [source]
        status, _ctype, body, _jl = _status_and_body(rec)
        if isinstance(status, int) and 200 <= status < 400 and body:
            eff_orig = auth._origin(str(source or "")) or auth._origin(str(base or ""))
            refs.extend(_extract.paths_from_value(body, allowed_origin=eff_orig))
            refs.extend(_autoindex_links(body, source))
        for ref in refs:
            if _PLACEHOLDER_RE.search(urllib.parse.unquote(ref)):
                continue
            url = _discovery_url(source, ref)
            if url and _pageish(url):
                leads.setdefault(url, {"url": url, "from": source})
    return leads


def _scope_wildcard_from_meta(meta):
    """从 meta.config 读作用域通配开关；默认关，缺字段/旧 run 一律按关处理。"""
    config = (meta or {}).get("config") or {}
    return bool(config.get("scope_wildcard"))


_CL_METHOD_ARROW_RE = re.compile(r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*→")
_CL_METHOD_PAREN_RE = re.compile(r"[（(]\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*[）)]")
_WRITE_ONLY_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _extract_checklist_method(entry, *, return_explicit=False):
    """从 checklist 条目的 method / reason / why 中还原实际 HTTP 方法，缺失时回退 GET。"""
    if isinstance(entry, dict) and entry.get("method"):
        m = str(entry["method"]).upper()
        return (m, True) if return_explicit else m
    text = str((entry or {}).get("reason") or (entry or {}).get("why") or "")
    for rx in (_CL_METHOD_ARROW_RE, _CL_METHOD_PAREN_RE):
        m = rx.search(text)
        if m:
            mm = m.group(1).upper()
            return (mm, True) if return_explicit else mm
    return ("GET", False) if return_explicit else "GET"


_RESERVED_LLM_PORTS = frozenset({11434, 11435})
_OIDC_EXTRA_URL_RE = re.compile(r"(?:openid-connect|/realms/|/oauth2?/|/authorize)", re.I)


def associated_oidc_enabled() -> bool:
    """回滚开关：FX_OIDC_ASSOCIATED_IDP=0 时停用授权作用域内多源关联 OIDC IdP 发现。"""
    return os.environ.get("FX_OIDC_ASSOCIATED_IDP", "1").strip() != "0"


def _hostname_matches_scope(host: str, scope_hosts, *, wildcard: bool = False) -> bool:
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return False
    for pat_raw in (scope_hosts or ()):
        if not isinstance(pat_raw, str):
            continue
        pat = pat_raw.strip().lower().rstrip(".")
        if not pat:
            continue
        if pat.startswith("*."):
            if not wildcard:
                continue
            suf = pat[1:]
            if h.endswith(suf) and h != suf[1:]:
                return True
        elif h == pat:
            return True
    return False


def is_authorized_associated_idp_url(
    url: str,
    target_origin: str,
    *,
    scope_hosts=(),
    scope_ports=None,
    scope_wildcard: bool = False,
) -> bool:
    """校验 OIDC/IdP URL 是否同源，或属于显式授权 scope 内非保留端口的关联 IdP 源站。"""
    if not isinstance(url, str) or not url.strip():
        return False
    raw = url.strip()
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in raw):
        return False
    try:
        sp = urllib.parse.urlsplit(raw)
        port = sp.port
    except ValueError:
        return False
    if sp.scheme.lower() not in ("http", "https") or not sp.hostname:
        return False
    if sp.username is not None or sp.password is not None or "@" in (sp.netloc or ""):
        return False
    eff_port = port if port is not None else (443 if sp.scheme.lower() == "https" else 80)
    if not (1 <= eff_port <= 65535) or eff_port in _RESERVED_LLM_PORTS:
        return False
    norm_orig = contracts.url_origin(target_origin)
    ep_orig = contracts.url_origin(raw)
    if norm_orig and ep_orig == norm_orig:
        return True
    if not associated_oidc_enabled():
        return False
    eff_hosts = [h for h in (scope_hosts or ()) if isinstance(h, str) and h.strip()]
    if not eff_hosts and norm_orig:
        t_host = urllib.parse.urlsplit(norm_orig).hostname
        if t_host:
            eff_hosts = [t_host]
    if not _hostname_matches_scope(sp.hostname, eff_hosts, wildcard=bool(scope_wildcard)):
        return False
    if scope_ports:
        allowed_ports = set()
        for p in scope_ports:
            if isinstance(p, bool):
                continue
            try:
                allowed_ports.add(int(p))
            except (TypeError, ValueError):
                continue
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
    for rx in (
        r"/\.well-known/.*\Z",
        r"/protocol/openid-connect/.*\Z",
        r"/oauth2?/(?:authorize|token|userinfo).*\Z",
        r"/connect/(?:authorize|token|userinfo).*\Z",
        r"/sso/authorize.*\Z",
    ):
        path = re.sub(rx, "", path, flags=re.I)
    return urllib.parse.urlunsplit((sp.scheme.lower(), sp.netloc.lower(), path.rstrip("/"), "", ""))


def discover_oidc_well_known(
    target_origin: str,
    request_fn,
    *,
    scope_hosts=(),
    scope_ports=None,
    scope_wildcard: bool = False,
    extra_issuer_urls=(),
) -> dict:
    """D12: 探测同源及授权作用域内关联 IdP 的 /.well-known/openid-configuration 与 oauth-authorization-server。"""
    if os.environ.get("FX_OAUTH_STATE_MACHINE", "1").strip() == "0" or not callable(request_fn):
        return {"endpoints": [], "config": {}}
    norm_orig = contracts.url_origin(target_origin)
    if not norm_orig:
        return {"endpoints": [], "config": {}}
    raw_path = contracts.url_path(str(target_origin or "")).rstrip("/")
    issuer_bases = [norm_orig.rstrip("/")]
    if raw_path and raw_path != "/" and not raw_path.startswith("/.well-known"):
        issuer_bases.insert(0, norm_orig.rstrip("/") + raw_path)
    if associated_oidc_enabled() and extra_issuer_urls:
        added_extra = 0
        for raw_eu in extra_issuer_urls:
            if added_extra >= 3:
                break
            if not is_authorized_associated_idp_url(
                str(raw_eu or ""), norm_orig,
                scope_hosts=scope_hosts, scope_ports=scope_ports, scope_wildcard=scope_wildcard,
            ):
                continue
            cand_base = _normalize_oidc_issuer_base(str(raw_eu or ""))
            if cand_base and cand_base not in issuer_bases:
                issuer_bases.append(cand_base)
                added_extra += 1
    out_eps: list[dict] = []
    seen_u: set[tuple[str, str]] = set()
    cfg_summary: dict = {}
    for base_prefix in issuer_bases:
        base_is_assoc = contracts.url_origin(base_prefix) != norm_orig
        found_on_base = False
        for wk_path in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
            wk_url = base_prefix + wk_path
            if not is_authorized_associated_idp_url(
                wk_url, norm_orig,
                scope_hosts=scope_hosts, scope_ports=scope_ports, scope_wildcard=scope_wildcard,
            ):
                continue
            try:
                resp = request_fn("GET", wk_url, timeout=5, allow_redirects=False)
            except Exception:                                     # noqa: BLE001
                continue
            if resp is None or getattr(resp, "status_code", 0) != 200:
                continue
            try:
                doc = json.loads(getattr(resp, "text", "") or "")
            except (ValueError, TypeError):
                continue
            if not isinstance(doc, dict):
                continue
            cc_methods = [
                str(m).strip() for m in (doc.get("code_challenge_methods_supported") or ())
                if isinstance(m, str) and m.strip()
            ] if isinstance(doc.get("code_challenge_methods_supported"), list) else []
            if cc_methods and not cfg_summary.get("code_challenge_methods_supported"):
                cfg_summary["code_challenge_methods_supported"] = cc_methods
            jwks_uri = doc.get("jwks_uri")
            if isinstance(jwks_uri, str) and is_authorized_associated_idp_url(
                jwks_uri, norm_orig,
                scope_hosts=scope_hosts, scope_ports=scope_ports, scope_wildcard=scope_wildcard,
            ):
                cfg_summary["jwks_uri"] = jwks_uri
            for field_name, meth, qparams, note_s in (
                ("authorization_endpoint", "GET", ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method"], "OIDC 授权端点"),
                ("token_endpoint", "POST", [], "OIDC 令牌端点"),
                ("userinfo_endpoint", "GET", [], "OIDC 用户信息端点"),
            ):
                raw_ep = doc.get(field_name)
                if not isinstance(raw_ep, str) or not raw_ep.strip():
                    continue
                ep_url = raw_ep.strip()
                if not is_authorized_associated_idp_url(
                    ep_url, norm_orig,
                    scope_hosts=scope_hosts, scope_ports=scope_ports, scope_wildcard=scope_wildcard,
                ):
                    continue
                ep_orig = contracts.url_origin(ep_url)
                key = (meth, ep_url)
                if key in seen_u:
                    continue
                seen_u.add(key)
                rec = {
                    "method": meth,
                    "url": ep_url,
                    "declared_path": contracts.url_path(ep_url),
                    "query_params": list(qparams),
                    "dynamic_sources": ["oidc_discovery"],
                    "note": note_s,
                }
                if ep_orig != norm_orig:
                    rec["associated_idp_origin"] = ep_orig
                    rec["anonymous"] = True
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
    """清理因 checklist 回退或写方法提示产生的幽灵 GET 条目，保留显式声明的未测 GET。"""
    if not isinstance(entries, dict):
        return entries
    write_paths = set()
    for (method, _path), ep in entries.items():
        if str(method).upper() in _WRITE_ONLY_HTTP_METHODS:
            raw_u = str((ep or {}).get("url") or _path or "")
            p = urllib.parse.urlsplit(raw_u).path or "/"
            write_paths.add(p)
    to_drop = []
    for key, ep in entries.items():
        method, _path = key
        if not isinstance(ep, dict):
            continue
        is_fallback = bool(ep.pop("_fallback_get", False))
        is_explicit = bool(ep.pop("_explicit_method", False))
        if not write_paths or str(method).upper() != "GET" or is_explicit:
            continue
        if ep.get("status") is not None or ep.get("from_log"):
            continue
        has_own_params = bool(
            ep.get("params") or ep.get("query_params") or ep.get("body_params") or ep.get("path_params")
        )
        if has_own_params:
            continue
        note_str = str(ep.get("note") or "")
        note_write_hint = any(
            (m := rx.search(note_str)) and m.group(1).upper() in _WRITE_ONLY_HTTP_METHODS
            for rx in (_CL_METHOD_ARROW_RE, _CL_METHOD_PAREN_RE)
        )
        if not (is_fallback or note_write_hint):
            continue
        p = urllib.parse.urlsplit(str(ep.get("url") or _path or "")).path or "/"
        if p in write_paths:
            to_drop.append(key)
    for k in to_drop:
        entries.pop(k, None)
    return entries


def run(rundir, *, rounds=None, goal=None,
        import_burp=None, burp_url=None, burp_file=None, browser_recon=None,
        budget_policy=None):
    import tools as _tools
    meta = state.read(rundir, "meta")
    meta_cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
    eff_prof = _parsers.normalize_profile(meta_cfg.get("profile") or "blackbox")
    eff_freg = meta_cfg.get("flag_regex")
    with (
        _parsers.runtime_profile(eff_prof, flag_regex=eff_freg),
        rate_breaker.use_breaker(rate_breaker.configured_breaker()),
        rate_breaker.open_rundir_guard(rundir, on_proxy_rotate=_tools.set_active_proxy),
    ):
        return _run(rundir, rounds=rounds, goal=goal,
                    import_burp=import_burp, burp_url=burp_url,
                    burp_file=burp_file,
                    browser_recon=browser_recon,
                    budget_policy=budget_policy)


def _run(rundir, *, rounds=None, goal=None, import_burp=None, burp_url=None,
         burp_file=None, browser_recon=None, budget_policy=None):
    meta = state.read(rundir, "meta")
    if meta is None:
        raise state.LayerError("meta.json 不存在——请先跑 `new` 初始化 run 目录")

    explicit_goal = goal
    meta_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    scope_wildcard = _scope_wildcard_from_meta(meta)
    scope_ports = _scope_ports_from_meta(meta)
    log_path = state.run_log_path(rundir, "l0")
    crawl = {}
    _harness_pathscan(meta, log_path, crawl,
                      scope_wildcard=scope_wildcard)     # 先确定性扫描根路径
    goal = explicit_goal or (
        _DEFAULT_GOAL_POST_HARNESS
        if isinstance(crawl.get("pathscan_stats"), dict)
        else DEFAULT_GOAL
    )
    before_model_urls = _page_leads(
        [r for _, r in state.read_jsonl_with_lineno(log_path)], meta["target"])

    adaptive_on = budget.l0_adaptive_budget_enabled()
    total_budget_sec = None
    global_elapsed = 0.0
    if budget_policy is not None and getattr(budget_policy, "enabled", False):
        total_budget_sec = budget_policy.budget_sec
        global_elapsed = budget_policy.elapsed()
    else:
        try:
            total_budget_sec = budget.resolve_budget_seconds(meta_cfg.get("time_budget_sec"))
        except ValueError:
            total_budget_sec = None

    bodies = crawl.get("bodies") if isinstance(crawl, dict) and isinstance(crawl.get("bodies"), dict) else {}
    pages_list = crawl.get("pages") if isinstance(crawl, dict) and isinstance(crawl.get("pages"), list) else []
    pstats = crawl.get("pathscan_stats") if isinstance(crawl, dict) and isinstance(crawl.get("pathscan_stats"), dict) else {}
    raw_vhp = pstats.get("valid_html_pages")
    if isinstance(raw_vhp, int) and not isinstance(raw_vhp, bool):
        crawl_page_count = max(0, raw_vhp)
    else:
        crawl_page_count = len(bodies) if bodies else len([
            p for p in pages_list if isinstance(p, dict) and not p.get("skipped")
        ])
    raw_ud = pstats.get("unsolved_dirs_count")
    unsolved_dirs_count = max(0, raw_ud) if isinstance(raw_ud, int) and not isinstance(raw_ud, bool) else 0
    small_surface = (crawl_page_count <= 4 and unsolved_dirs_count == 0)

    if rounds is not None:
        eff_rounds = max(1, int(rounds))
    elif adaptive_on and total_budget_sec is not None:
        eff_rounds = budget.recommended_l0_rounds(
            total_budget_sec, crawl_page_count, unsolved_dirs_count,
            default_rounds=DEFAULT_ROUNDS,
        )
    else:
        eff_rounds = max(1, int(DEFAULT_ROUNDS))

    l0_stage_budget = (
        budget.compute_stage_budget(
            total_budget_sec, global_elapsed,
            stage="l0", small_surface=small_surface,
        )
        if total_budget_sec is not None else None
    )
    l0_report_mode = "l0_minimal" if adaptive_on else "full"
    l0_brake_fn = None
    if l0_stage_budget is not None or (budget_policy is not None and getattr(budget_policy, "enabled", False)):
        _l0_clock = (
            budget_policy._clock
            if (budget_policy is not None and callable(getattr(budget_policy, "_clock", None)))
            else time.monotonic
        )
        _l0_model_start = float(_l0_clock())

        def _l0_round_brake():
            if budget_policy is not None and getattr(budget_policy, "enabled", False) and budget_policy.should_brake_in_flight():
                return True
            if l0_stage_budget is not None and (float(_l0_clock()) - _l0_model_start) >= l0_stage_budget:
                return True
            return False

        l0_brake_fn = _l0_round_brake
    if l0_stage_budget is not None:
        print(
            f"  · L0 自适应模型配额：rounds={eff_rounds}，阶段预算={l0_stage_budget:.1f}s"
            f"（页面={crawl_page_count}，未探目录={unsolved_dirs_count}）"
        )
    try:
        agent.run_job(target=meta["target"], goal=goal,
                      scope_hosts=meta.get("scope") or [],
                      system_prompt_path=SYS_PROMPT, log_path=log_path,
                      scope_wildcard=scope_wildcard,
                      tool_allowlist=L0_TOOL_ALLOWLIST,
                      omit_attachment_body=True,
                      report_mode=l0_report_mode,
                      round_brake_fn=l0_brake_fn,
                      max_rounds=eff_rounds,
                      **({"scope_ports": scope_ports} if scope_ports else {}))
    except Exception as e:                                        # noqa: BLE001
        raise state.LayerError(
            f"L0 侦查失败（目标不可达或模型调用失败）：{type(e).__name__}: {e}") from e

    line_records = state.read_jsonl_with_lineno(log_path)
    records = [r for _, r in line_records]

    # 1. 使用 checklist 既有状态机提取确定性部分
    cl = _checklist.build_checklist([
        r for r in records if not str(r.get("url") or "").lower().startswith(("ws://", "wss://"))
    ])
    entries = {}
    for e in cl.get("tested") or []:
        k = (e["method"], e["path"])
        _merge(entries, k, url=e["path"],
               status=e.get("status"), note=e.get("conclusion"))
        entries[k]["_explicit_method"] = True
    for e in cl.get("untested") or []:
        cm, is_exp = _extract_checklist_method(e, return_explicit=True)
        k = (cm, e["path"])
        _merge(entries, k, url=e["path"], note=e.get("why"))
        if is_exp:
            entries[k]["_explicit_method"] = True
            entries[k].pop("_fallback_get", None)
        elif not entries[k].get("_explicit_method"):
            entries[k]["_fallback_get"] = True
    for e in cl.get("blocked") or []:
        m = re.search(r"\b(\d{3})\b", e.get("reason") or "")
        cm, is_exp = _extract_checklist_method(e, return_explicit=True)
        k = (cm, e["path"])
        _merge(entries, k, url=e["path"],
               status=int(m.group(1)) if m else None, note=e.get("reason"))
        if is_exp:
            entries[k]["_explicit_method"] = True
            entries[k].pop("_fallback_get", None)
        elif not entries[k].get("_explicit_method"):
            entries[k]["_fallback_get"] = True

    # 2. 逐条 http_request 记录：补参数名、首次出现轮次、证据指针、json_like、
    #    以及把 url 升级成完整 URL（round>=1 模型猜测 query 受基线差分门禁约束）
    _diff_gate_on = l0_param_diff_gate_enabled()
    _bare_baselines, _r0_query_keys = (
        _build_bare_baselines_and_r0_keys(line_records) if _diff_gate_on else ({}, {})
    )
    _FORWARD_REC_KEYS = (
        "declared_path", "path_params", "body_params",
        "query_params", "dynamic_sources", "from", "template", "source_group", "binding_basis",
        "request_content_type", "has_file_input", "file_fields", "form_page",
        "form_defaults", "accepts_xml", "l0_response_json_keys", "js_signals",
        "param_types", "header_params", "graphql_op", "body_skeleton", "body_leaf_pointers",
        "unverified_shell_probe",
    )
    noop_model_url_map: dict[str, str] = {}
    for lineno, rec in line_records:
        if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        url = rec.get("url")
        if not isinstance(url, str) or not url:
            continue
        status, ctype, body, json_like = _status_and_body(rec)
        eff_url = url
        rec_round = rec.get("round")
        is_model_round = isinstance(rec_round, int) and not isinstance(rec_round, bool) and rec_round >= 1
        noop_guessed_keys = set()
        if _diff_gate_on and is_model_round:
            try:
                _up = urllib.parse.urlsplit(url)
            except Exception:                                     # noqa: BLE001
                _up = None
            if _up is not None and _up.query and _up.scheme.lower() not in ("ws", "wss"):
                _bp_key = (str(rec.get("method") or "GET").upper(), _up.path or "/")
                if _is_noop_guessed_query(url, rec, _bare_baselines.get(_bp_key), _r0_query_keys.get(_bp_key)):
                    noop_guessed_keys = set(urllib.parse.parse_qs(_up.query).keys())
                    eff_url = urllib.parse.urlunsplit((_up.scheme, _up.netloc, _up.path or "/", "", ""))
                    noop_model_url_map[url] = eff_url
        k = _norm_key(rec.get("method"), eff_url)
        if noop_guessed_keys:
            raw_params = _parse_body_params(rec) + [
                p for p in (rec.get("params") or []) if p not in noop_guessed_keys
            ]
        else:
            raw_params = _parse_params(rec) + (rec.get("params") or [])
        fwd = {kk: rec[kk] for kk in _FORWARD_REC_KEYS if kk in rec}
        if noop_guessed_keys and isinstance(fwd.get("query_params"), list):
            fwd["query_params"] = [p for p in fwd["query_params"] if p not in noop_guessed_keys]
            if not fwd["query_params"]:
                fwd.pop("query_params", None)
        _merge(entries, k, url=eff_url, status=status,
               first_seen_round=rec.get("round"),
               from_log=f"log:{log_path}#L{lineno}",
               params=raw_params,
               note=rec.get("note"), content_type=ctype, json_like=json_like,
               **fwd)
        if rec.get("method"):
            entries[k]["_explicit_method"] = True
            entries[k].pop("_fallback_get", None)

    # 响应正文顺带提到的路径（仅扫 2xx，丢弃含占位符模板）。
    known_paths = {k[1] for k in entries}
    for lineno, rec in line_records:
        if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        status, _ctype, body, _jl = _status_and_body(rec)
        if not (isinstance(status, int) and 200 <= status < 400 and body):
            continue
        rec_origin = auth._origin(str(rec.get("url") or "")) or auth._origin(str(meta.get("target") or ""))
        for p in _extract.paths_from_value(body, allowed_origin=rec_origin):
            if "<id>" in p or p in known_paths:
                continue
            known_paths.add(p)
            _merge(entries, ("GET", p), url=p, first_seen_round=rec.get("round"),
                   from_log=f"log:{log_path}#L{lineno}",
                   note="在响应正文中被提及，未直接请求验证（path_utils.paths_from_value）")

    # nginx autoindex 相对链接
    for lineno, rec in line_records:
        if rec.get("event") != "tool_call" or rec.get("tool") != "http_request":
            continue
        _st, _ct, body, _jl = _status_and_body(rec)
        if not (isinstance(_st, int) and 200 <= _st < 400 and body):
            continue
        base = str(rec.get("url") or "")
        if not base:
            continue
        for full in _autoindex_links(body, base):
            key = ("GET", urllib.parse.urlsplit(full).path or full)
            if key in entries:
                continue
            _merge(entries, key, url=full, first_seen_round=rec.get("round"),
                   from_log=f"log:{log_path}#L{lineno}",
                   note="从上级目录的 nginx autoindex 链接中发现（未直接请求）")

    # 3.6 模型新找到的页面/脚本只补消费一次，结果并入同一端点产品（已剔除的无差分猜测 query 不二次重放）。
    lead_records = (
        [
            (dict(r, url=noop_model_url_map[r["url"]]) if isinstance(r, dict) and r.get("url") in noop_model_url_map else r)
            for r in records
        ]
        if noop_model_url_map else records
    )
    new_leads = [lead for url, lead in _page_leads(lead_records, meta["target"]).items()
                 if url not in before_model_urls]
    last_lineno = max((n for n, _ in line_records), default=0)

    written_state = {"lineno": None, "size": None, "needs_nl": False}

    def _inspect_log_tail():
        """统计当前物理行数及末尾是否缺少换行符，防止无尾换行时追加行粘连与行号失真。"""
        if not os.path.isfile(log_path):
            return 0, False
        size = os.path.getsize(log_path)
        if written_state["size"] == size and written_state["lineno"] is not None:
            return written_state["lineno"], written_state["needs_nl"]
        with open(log_path, "rb") as rf:
            data = rf.read()
        if not data:
            return 0, False
        if data.endswith(b"\n"):
            return data.count(b"\n"), False
        return data.count(b"\n") + 1, True

    def _write_lead_rec(url, status, length, note, *, audit_body=None,
                        audit_parent_list=None, **fields):
        # 显式消费内部参数 audit_body / audit_parent_list，
        # 仅写入内层 result_head，绝不污染外层字段。
        base_rec = {"event": "tool_call", "tool": "http_request",
                    "method": "GET", "url": url, "round": 0, "ok": True,
                    "result_head": json.dumps({"status": status, "length": length},
                                              ensure_ascii=False),
                    "note": note, **fields}
        summary_line = json.dumps(base_rec, ensure_ascii=False)
        line = summary_line
        inner_extra = None
        if isinstance(audit_body, str) and audit_body:
            inner_extra = {"body": audit_body}
        elif _valid_audit_parent_list(audit_parent_list):
            inner_extra = {
                "body_kind": "parent_list",
                "parent_list_complete": True,
                "parent_list_rows": audit_parent_list,
            }
        if inner_extra is not None:
            inner_head = {"status": status, "length": length, **inner_extra}
            with_extra_rec = dict(
                base_rec,
                result_head=json.dumps(inner_head, ensure_ascii=False),
            )
            candidate_line = json.dumps(with_extra_rec, ensure_ascii=False)
            # 按最终落盘的 UTF-8 字节差计量单行增量（含双层 JSON 转义开销），超限整组省略回退原摘要。
            delta = len(candidate_line.encode("utf-8")) - len(summary_line.encode("utf-8"))
            if delta <= AUDIT_BODY_DISK_DELTA_MAX_BYTES:
                line = candidate_line
        prev_lineno, needs_nl = _inspect_log_tail()
        payload = ("\n" if needs_nl else "") + line + "\n"
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(payload)
        written_lineno = prev_lineno + 1
        written_state["lineno"] = written_lineno
        written_state["needs_nl"] = False
        try:
            written_state["size"] = os.path.getsize(log_path)
        except OSError:
            written_state["size"] = None
        try:
            real_run = os.path.realpath(rundir)
            real_log = os.path.realpath(log_path)
            ref_path = os.path.relpath(real_log, real_run) if os.path.commonpath([real_log, real_run]) == real_run else log_path
        except ValueError:
            ref_path = log_path
        return "log:%s#L%d" % (ref_path, written_lineno)

    base = str(meta["target"]).rstrip("/")
    import l0_dynamic
    use_burp = l0_dynamic.burp_import_enabled(meta, import_burp)
    eff_burp_file = l0_dynamic.burp_file_path(meta, burp_file)
    use_browser, browser_trigger = l0_dynamic.should_run_browser_recon(meta, browser_recon, crawl=crawl)
    if use_burp or eff_burp_file or use_browser:
        import tools as _tools
        _tools.set_scope(meta.get("scope") or [], ports=scope_ports, wildcard=scope_wildcard)
        dynamic_records = []
        if use_burp:
            mcp_endpoint = burp_url or ((meta.get("config") or {}).get("burp_url"))
            brecs, bmeta = l0_dynamic.import_burp_history(base, mcp_url=mcp_endpoint)
            if bmeta.get("status") == "skipped":
                print(f"  ℹ️ Burp MCP 动态导入已跳过：{bmeta.get('reason')}")
            dynamic_records.extend(brecs)
        if eff_burp_file:
            frecs, fmeta = l0_dynamic.import_burp_file(eff_burp_file, base)
            if fmeta.get("status") == "skipped":
                print(f"  ⚠️ 离线 Burp/HAR 流量文件导入已跳过：{fmeta.get('reason')}")
            dynamic_records.extend(frecs)
        if use_browser:
            seed_urls = [p["url"] for p in (crawl.get("pages") or [])[:5] if isinstance(p, dict) and p.get("url")] or [base + "/"]
            precs, pmeta = l0_dynamic.capture_playwright_recon(
                base, seed_urls, breaker=rate_breaker.current_breaker(),
                scope_check=_tools.check_scope, crawl=crawl,
            )
            if pmeta.get("status") == "skipped":
                deg_reason = str(pmeta.get("reason") or "playwright_unavailable")
                print(f"  ⚠️ Playwright 动态测绘降级（trigger={browser_trigger}）：{deg_reason}，已平滑回退静态分析")
                try:
                    _prev_ln, _needs_nl = _inspect_log_tail()
                    _deg_line = json.dumps({
                        "event": "browser_recon_degraded",
                        "trigger": browser_trigger,
                        "reason": deg_reason,
                    }, ensure_ascii=False)
                    with open(log_path, "a", encoding="utf-8") as _df:
                        _df.write(("\n" if _needs_nl else "") + _deg_line + "\n")
                    written_state["lineno"] = _prev_ln + 1
                    written_state["needs_nl"] = False
                    written_state["size"] = os.path.getsize(log_path)
                except OSError:
                    pass
            dynamic_records.extend(precs)
        if dynamic_records:
            before_scripts = len(crawl.get("scripts") or [])
            l0_dynamic.ingest_traffic_records(
                dynamic_records, base, _write_lead_rec,
                crawl=crawl, scope_check=_tools.check_scope,
            )
            added_scripts = (crawl.get("scripts") or [])[before_scripts:]
            if added_scripts:
                try:
                    _js_pass(base, known_paths, _write_lead_rec,
                             extra_scripts=added_scripts,
                             script_bodies=crawl.setdefault("script_bodies", {}),
                             html_bodies=list((crawl.get("bodies") or {}).values()),
                             full_js_analysis=crawl.setdefault("full_js_analysis", {}))
                except Exception as e:                            # noqa: BLE001
                    print(f"  ⚠️ 动态脚本 JS 提取失败（不影响主流程）：{type(e).__name__}: {e}")

    if new_leads:
        try:
            pages = _page_pass(base, meta.get("scope") or [], new_leads,
                               _write_lead_rec, PAGE_BUDGET,
                               wildcard=scope_wildcard, scope_ports=scope_ports)
            for kind in ("pages", "scripts", "forms", "html_comments"):
                crawl.setdefault(kind, []).extend(pages.get(kind) or [])
            crawl.setdefault("bodies", {}).update(pages.get("bodies") or {})
            if pages.get("inline_scripts"):
                crawl.setdefault("inline_scripts", []).extend(pages["inline_scripts"])
            _js_pass(base, known_paths, _write_lead_rec, extra_scripts=pages["scripts"],
                     script_bodies=crawl.setdefault("script_bodies", {}),
                     html_bodies=list((crawl.get("bodies") or {}).values()),
                     full_js_analysis=crawl.setdefault("full_js_analysis", {}))
        except Exception as e:                                    # noqa: BLE001
            print(f"  ⚠️ 收尾页面/JS 提取失败（不影响主流程）：{type(e).__name__}: {e}")

    # 所有匿名页面读取完成后只认证重爬一次，包含模型后来找到的入口。
    auth_ctx = None
    try:
        current = [r for _, r in state.read_jsonl_with_lineno(log_path)]
        auth_ctx = _auth_pass(base, meta.get("scope") or [], crawl, current, _write_lead_rec,
                              rundir, wildcard=scope_wildcard, scope_ports=scope_ports)
    except Exception as e:                                        # noqa: BLE001
        print(f"  ⚠️ 页面认证重爬失败（不影响主流程）：{type(e).__name__}: {e}")

    target_orig_auth = auth._origin(base)
    if use_browser and auth_ctx and auth_ctx.get("origin") == target_orig_auth:
        try:
            rep_idents = select_representative_browser_identities(auth_ctx, target_orig_auth)
            if rep_idents:
                import tools as _tools
                _tools.set_scope(meta.get("scope") or [], ports=scope_ports, wildcard=scope_wildcard)
                site_storage_keys = _collect_same_origin_storage_keys(entries, crawl, target_orig_auth)
                for rep_it in rep_idents:
                    try:
                        ah, ac = auth.materialise(rep_it["session"])
                        seed_urls = (
                            [p["url"] for p in (crawl.get("pages") or [])[:4] if isinstance(p, dict) and p.get("url")]
                            or [base + "/"]
                        )
                        bs_arg = (
                            _build_browser_auth_bootstrap(rep_it, base, target_orig_auth)
                            if l0_dynamic.browser_form_bootstrap_enabled()
                            else None
                        )
                        auth_recs, _ameta = l0_dynamic.capture_playwright_recon(
                            base, seed_urls, session={"headers": ah, "cookies": ac},
                            observed_by=rep_it["identity_id"],
                            breaker=rate_breaker.current_breaker(),
                            scope_check=_tools.check_scope,
                            crawl=crawl,
                            storage_keys=site_storage_keys,
                            auth_bootstrap=bs_arg,
                        )
                        if (
                            isinstance(_ameta, dict)
                            and _ameta.get("status") == "ok"
                            and rep_it.get("l0_auth_crawled") is not True
                        ):
                            rep_it["l0_auth_crawled"] = True
                            try:
                                auth.save(rundir, auth_ctx)
                            except Exception:                     # noqa: BLE001
                                pass
                        if auth_recs:
                            before_auth_scripts = len(crawl.get("scripts") or [])
                            l0_dynamic.ingest_traffic_records(
                                auth_recs, base, _write_lead_rec,
                                crawl=crawl, scope_check=_tools.check_scope,
                            )
                            added_auth_scripts = (crawl.get("scripts") or [])[before_auth_scripts:]
                            if added_auth_scripts:
                                _js_pass(
                                    base, known_paths, _write_lead_rec,
                                    extra_scripts=added_auth_scripts,
                                    script_bodies=crawl.setdefault("script_bodies", {}),
                                    html_bodies=list((crawl.get("bodies") or {}).values()),
                                    full_js_analysis=crawl.setdefault("full_js_analysis", {}),
                                )
                    except Exception as _rep_exc:                 # noqa: BLE001
                        print(f"  ⚠️ 认证身份 {rep_it.get('identity_id')} Playwright 捕获隔离跳过：{type(_rep_exc).__name__}: {_rep_exc}")
        except Exception as e:                                    # noqa: BLE001
            print(f"  ⚠️ 认证态 Playwright 只读捕获跳过：{type(e).__name__}: {e}")
    body_backed = set()
    for lineno, rec in state.read_jsonl_with_lineno(log_path):
        if lineno <= last_lineno:
            continue
        url = rec.get("url")
        if not url:
            continue
        eff_tail_url = noop_model_url_map.get(url, url) if _diff_gate_on else url
        tail_noop_keys = set()
        if eff_tail_url != url:
            try:
                tail_noop_keys = set(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).keys())
            except Exception:                                     # noqa: BLE001
                tail_noop_keys = set()
        key = _norm_key(rec.get("method"), eff_tail_url)
        has_body = _has_audit_body(rec)
        # path 级清单可能包含同路径的另一个源站；只升级这个完整 URL 的引用。
        current_url = (entries.get(key) or {}).get("url", key[1])
        prefer_body = (has_body and rec.get("observed_by") and key not in body_backed
                       and eff_tail_url.startswith(("http://", "https://"))
                       and current_url in (key[1], eff_tail_url))
        if prefer_body:
            body_backed.add(key)
        status, ctype, _body, json_like = _status_and_body(rec)
        tail_params = (
            _parse_body_params(rec) + [p for p in (rec.get("params") or []) if p not in tail_noop_keys]
            if tail_noop_keys else (_parse_params(rec) + (rec.get("params") or []))
        )
        _merge(entries, key, url=eff_tail_url, status=status,
               first_seen_round=rec.get("round"), note=rec.get("note"),
               from_log=f"log:{log_path}#L{lineno}",
               params=tail_params,
               content_type=ctype, json_like=json_like,
               prefer_audit_body=prefer_body, observed_by=rec.get("observed_by"),
               **{k: rec[k] for k in _FORWARD_REC_KEYS if k in rec})
        if rec.get("method"):
            entries[key]["_explicit_method"] = True
            entries[key].pop("_fallback_get", None)

    # 4. 收尾：裸路径条目拼成相对 target 的完整 URL
    base = meta.get("target") or ""
    for e in entries.values():
        if base and not str(e["url"]).lower().startswith(("http://", "https://", "ws://", "wss://")):
            try:
                e["url"] = urllib.parse.urljoin(base, e["url"])
            except Exception:                                    # noqa: BLE001
                pass

    _collect_and_save_js_intel(rundir, crawl, entries, base)
    try:
        import artifact_ingest as _aing
        if _aing.artifact_ingest_enabled() and base:
            _high_sig_re = re.compile(
                r"(?:^|/)(?:openapi\.(?:json|ya?ml)|swagger\.json|swagger-json|api-json|api-docs\.json|"
                r"api-docs/?|v[123]/api-docs|"
                r"swagger-ui-init\.m?js|swagger-initializer\.m?js|"
                r"\.env(?:\.bak|\.local|\.example)?|\.git/(?:config|HEAD|index)|source\.txt|"
                r"appsettings\.json|config\.(?:json|ya?ml|bak|old)|backup\.sql)\Z",
                re.I,
            )
            _openapi_sig_re = re.compile(
                r"(?:^|/)(?:openapi\.(?:json|ya?ml)|swagger\.json|swagger-json|api-json|api-docs\.json|"
                r"v[123]/api-docs|"
                r"swagger-ui-init\.m?js|swagger-initializer\.m?js)\Z",
                re.I,
            )
            _doc_portal_re = re.compile(
                r"(?:^|/)(?:api-docs|swagger|swagger-ui|redoc|docs|rapidoc|scalar)/?\Z",
                re.I,
            )
            _static_ext_re = re.compile(
                r"\.(?:m?js|cjs|css|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|otf|"
                r"pdf|zip|gz|tar|rar|7z|mp[34]|webm|txt|xml|csv)\Z",
                re.I,
            )
            _portal_link_res = (
                re.compile(r"(?is)<(?:redoc|rapi-doc)\b[^>]*\bspec-url=[\"']([^\"']+)[\"']"),
                re.compile(r"(?is)<elements-api\b[^>]*\bapiDescriptionUrl=[\"']([^\"']+)[\"']"),
                re.compile(r"(?is)<script\b[^>]*\bsrc=[\"']([^\"']*swagger-(?:ui-init|initializer)\.m?js[^\"']*)[\"']"),
                re.compile(r"(?is)\burl\s*:\s*[\"']([^\"']*(?:openapi|swagger|api-docs|api-json)[^\"']*(?:\.(?:json|ya?ml)|-json|/v[123]/api-docs))[\"']"),
            )
            _gql_path_re = re.compile(r"(?:^|/)(?:graphql|gql)\Z", re.I)
            _target_orig = auth._origin(base)

            def _git_audit_rec(url, status, length, note, **fields):
                rec = {
                    "event": "artifact_fetch", "tool": "git_object_fetch",
                    "method": "GET", "url": url, "round": 0, "ok": True,
                    "result_head": json.dumps({"status": status, "length": length}, ensure_ascii=False),
                    "note": note,
                }
                for k in ("method", "content_type", "json_like", "declared_path"):
                    if k in fields:
                        rec[k] = fields[k]
                try:
                    prev_ln, needs_nl = _inspect_log_tail()
                    payload = ("\n" if needs_nl else "") + json.dumps(rec, ensure_ascii=False) + "\n"
                    with open(log_path, "a", encoding="utf-8") as _gf:
                        _gf.write(payload)
                    written_ln = prev_ln + 1
                    written_state["lineno"] = written_ln
                    written_state["needs_nl"] = False
                    try:
                        written_state["size"] = os.path.getsize(log_path)
                    except OSError:
                        written_state["size"] = None
                    return state.normalize_evidence_ref(rundir, log_path, written_ln)
                except OSError:
                    return ""

            def _git_binary_fetch(_url, _max_bytes):
                try:
                    if auth._origin(_url) != _target_orig:
                        return None, b""
                except Exception:                                 # noqa: BLE001
                    return None, b""
                _st_g, _hd_g, _bd_g = _fetch_discovery(
                    _url, _git_audit_rec, "黑盒 .git 索引/对象还原（有界只读）",
                    endpoint=_endpoint_fields(contracts.url_path(_url), _url),
                    max_bytes=int(_max_bytes), raw_body=True,
                )
                if isinstance(_bd_g, str):
                    _bd_g = _bd_g.encode("latin-1", "ignore")
                return _st_g, bytes(_bd_g) if isinstance(_bd_g, (bytes, bytearray)) else b""

            def _absorb_artifact_summary(_ing):
                if not isinstance(_ing, dict):
                    return
                for _spec_ep in list(_ing.get("openapi_endpoints") or ()) + list(_ing.get("routes") or ()):
                    if not isinstance(_spec_ep, dict) or not _spec_ep.get("url"):
                        continue
                    _sk = _norm_key(_spec_ep.get("method") or "GET", _spec_ep["url"])
                    _merge(
                        entries, _sk,
                        url=_spec_ep["url"],
                        declared_path=_spec_ep.get("declared_path") or contracts.url_path(_spec_ep["url"]),
                        query_params=_spec_ep.get("query_params") or [],
                        body_params=_spec_ep.get("body_params") or [],
                        path_params=_spec_ep.get("path_params") or [],
                        request_content_type=_spec_ep.get("request_content_type") or "",
                        param_types=_spec_ep.get("param_types") or {},
                        header_params=_spec_ep.get("header_params") or [],
                        form_defaults=_spec_ep.get("form_defaults") or {},
                        body_skeleton=_spec_ep.get("body_skeleton"),
                        body_leaf_pointers=_spec_ep.get("body_leaf_pointers") or [],
                        file_fields=_spec_ep.get("file_fields") or [],
                        has_file_input=bool(_spec_ep.get("has_file_input")),
                        accepts_xml=bool(_spec_ep.get("accepts_xml")),
                        json_like=bool(_spec_ep.get("json_like", True)),
                        template=bool(_spec_ep.get("template")),
                        dynamic_sources=_spec_ep.get("dynamic_sources") or ["artifact_ingest"],
                        note=_spec_ep.get("note") or "黑盒暴露产物解析发现",
                    )
                    entries[_sk]["_explicit_method"] = True
                    entries[_sk].pop("_fallback_get", None)

            _fetched_cnt = 0
            _unprobed_portal_fetches = 0
            _seen_portal_urls: set[str] = set()
            _git_done_repos: set[str] = set()
            _cached_scripts = crawl.get("script_bodies") if isinstance(crawl.get("script_bodies"), dict) else {}

            def _ingest_html_openapi_portal(_html_body, _page_url, _src_ref):
                nonlocal _fetched_cnt
                if not isinstance(_html_body, str) or not _html_body.strip():
                    return
                try:
                    if not _page_url or auth._origin(_page_url) != _target_orig:
                        return
                except Exception:                                 # noqa: BLE001
                    return
                _sblocks_seen = 0
                _sblocks_ingested = 0
                for _sm in re.finditer(r"(?is)<script\b[^>]*>([\s\S]*?)</script>", _html_body):
                    if _sblocks_seen >= 12 or _sblocks_ingested >= 4:
                        break
                    _sblocks_seen += 1
                    _sblk = _sm.group(1) or ""
                    if not _sblk.strip():
                        continue
                    if re.search(r"__redoc_state\s*=|SwaggerUIBundle\s*\(|swaggerDoc\b|swaggerSpec\b", _sblk[:8192]):
                        _sblocks_ingested += 1
                        _ing_p = _aing.ingest_leaked_artifact(
                            _sblk,
                            source_url=_page_url,
                            target_origin=_target_orig,
                            rundir=rundir,
                            source_ref=_src_ref or "l0_portal_inline_openapi",
                        )
                        _absorb_artifact_summary(_ing_p)
                _linked_cands: list[str] = []
                _html_head = _html_body[:262_144]
                for _pre in _portal_link_res:
                    for _lm in _pre.finditer(_html_head):
                        _raw_ref = (_lm.group(1) or "").strip()
                        if not _raw_ref:
                            continue
                        try:
                            _spec_u = urllib.parse.urljoin(_page_url, _raw_ref)
                            if auth._origin(_spec_u) != _target_orig:
                                continue
                        except Exception:                         # noqa: BLE001
                            continue
                        _spec_key = _spec_u.rstrip("/")
                        if _spec_key in _seen_portal_urls or _spec_u in _linked_cands:
                            continue
                        _linked_cands.append(_spec_u)
                        if len(_linked_cands) >= 2:
                            break
                    if len(_linked_cands) >= 2:
                        break
                for _spec_u in _linked_cands:
                    if _fetched_cnt >= 16:
                        break
                    _seen_portal_urls.add(_spec_u.rstrip("/"))
                    _fetched_cnt += 1
                    _sp_path = contracts.url_path(_spec_u)
                    _st_sp, _hd_sp, _bd_sp = _fetch_discovery(
                        _spec_u, _write_lead_rec,
                        "API 文档门户关联规范采集（%s）" % _sp_path,
                        endpoint=_endpoint_fields(_sp_path, _page_url),
                        max_bytes=_aing.MAX_OPENAPI_DOC_BYTES,
                    )
                    if _st_sp == 200 and isinstance(_bd_sp, str) and _bd_sp.strip() and not _bd_sp.lstrip().startswith("<"):
                        _ing_sp = _aing.ingest_leaked_artifact(
                            _bd_sp,
                            source_url=_spec_u,
                            target_origin=_target_orig,
                            rundir=rundir,
                            source_ref=_src_ref or f"l0_portal_spec:{_sp_path}",
                            http_fetcher=_git_binary_fetch,
                        )
                        _absorb_artifact_summary(_ing_sp)

            def _entry_artifact_priority(_pair):
                _ev_p = _pair[1] if isinstance(_pair[1], dict) else {}
                _p_low = contracts.url_path(str(_ev_p.get("url") or "")).lower()
                if "/.git/" in _p_low or _openapi_sig_re.search(_p_low):
                    return 0
                if _doc_portal_re.search(_p_low):
                    return 1
                return 2

            for _ek, _ev in sorted(list(entries.items()), key=_entry_artifact_priority):
                if _fetched_cnt >= 16:
                    break
                if not isinstance(_ev, dict):
                    continue
                _eu = str(_ev.get("url") or "")
                if not _eu or auth._origin(_eu) != _target_orig:
                    continue
                _epath = contracts.url_path(_eu)
                _est = _ev.get("status")
                _epath_low = str(_epath or "").lower()
                _git_drv = _aing._derive_git_repo_root(_eu, _target_orig) if "/.git/" in _epath_low else None
                _git_repo_key = _git_drv[0] if isinstance(_git_drv, tuple) else ""
                if _est == 200 and _git_repo_key and _git_repo_key in _git_done_repos:
                    continue
                if _est == 200 and _epath_low.endswith("/.git/index"):
                    _fetched_cnt += 1
                    _ggit = _aing.ingest_git_exposed_repo(
                        _eu, target_origin=_target_orig,
                        http_fetcher=_git_binary_fetch,
                        rundir=rundir,
                        source_ref=str(_ev.get("from_log") or f"l0_git:{_epath}"),
                    )
                    if isinstance(_ggit, dict):
                        _absorb_artifact_summary(_ggit)
                        _gm = _ggit.get("git_ingest") if isinstance(_ggit.get("git_ingest"), dict) else {}
                        if _git_repo_key and _gm.get("requests_made") and not _gm.get("skipped_reason"):
                            _git_done_repos.add(_git_repo_key)
                    continue
                if _est == 200 and _high_sig_re.search(_epath):
                    _cached_js = _cached_scripts.get(_eu)
                    if isinstance(_cached_js, str) and 0 < len(_cached_js) < 200_000:
                        _st_a, _bd_a = 200, _cached_js
                    else:
                        _max_art_bytes = (
                            _aing.MAX_OPENAPI_DOC_BYTES if _openapi_sig_re.search(_epath) else 524_288
                        )
                        _st_a, _hd_a, _bd_a = _fetch_discovery(
                            _eu, _write_lead_rec, "高信号暴露产物采集（%s）" % _epath,
                            endpoint=_endpoint_fields(_epath, base),
                            max_bytes=_max_art_bytes,
                        )
                        if not (_bd_a and _bd_a.lstrip().startswith("<") and _epath_low.rstrip("/").endswith("api-docs")):
                            _fetched_cnt += 1
                    if _st_a == 200 and _bd_a:
                        if _bd_a.lstrip().startswith("<"):
                            _seen_portal_urls.add(_eu.rstrip("/"))
                            _ingest_html_openapi_portal(
                                _bd_a, _eu,
                                str(_ev.get("from_log") or f"l0_artifact:{_epath}"),
                            )
                        else:
                            _ing = _aing.ingest_leaked_artifact(
                                _bd_a, source_url=_eu, target_origin=_target_orig,
                                rundir=rundir, source_ref=str(_ev.get("from_log") or f"l0_artifact:{_epath}"),
                                http_fetcher=_git_binary_fetch,
                            )
                            _absorb_artifact_summary(_ing)
                            _gmeta = _ing.get("git_ingest") if isinstance(_ing.get("git_ingest"), dict) else {}
                            if _git_repo_key and _gmeta.get("requests_made") and not _gmeta.get("skipped_reason"):
                                _git_done_repos.add(_git_repo_key)
                elif _est in (200, 400, 405) and _gql_path_re.search(_epath):
                    _fetched_cnt += 1
                    _gql_q = '{"query":"{__schema{queryType{name}mutationType{name}types{name kind fields{name args{name type{kind name ofType{kind name ofType{kind name}}}}}inputFields{name type{kind name ofType{kind name}}}}}}"}'
                    import tools as _tools
                    _tools.set_scope(meta.get("scope") or [], ports=scope_ports, wildcard=scope_wildcard)
                    try:
                        _gr = _tools._request_for(
                            "POST", _eu, anonymous=True,
                            headers={"Content-Type": "application/json"},
                            data=_gql_q.encode("utf-8"), timeout=6, allow_redirects=False,
                        )
                        _gbody = getattr(_gr, "text", "") or ""
                        if getattr(_gr, "status_code", 0) == 200 and "__schema" in _gbody:
                            _gref = _write_lead_rec(_eu, 200, len(_gbody), "GraphQL 内省契约采集", method="POST", json_like=True, request_content_type="application/json")
                            _ging = _aing.ingest_leaked_artifact(
                                _gbody, source_url=_eu, target_origin=_target_orig,
                                rundir=rundir, source_ref=_gref,
                            )
                            for _gep in (_ging.get("graphql_endpoints") or ()):
                                if isinstance(_gep, dict) and _gep.get("url"):
                                    _gk = _norm_key("POST", _gep["url"])
                                    _merge(
                                        entries, _gk,
                                        url=_gep["url"],
                                        declared_path=_gep.get("declared_path") or _epath,
                                        body_params=_gep.get("body_params") or [],
                                        request_content_type="application/json",
                                        param_types=_gep.get("param_types") or {},
                                        graphql_op=_gep.get("graphql_op"),
                                        body_skeleton=_gep.get("body_skeleton"),
                                        body_leaf_pointers=_gep.get("body_leaf_pointers") or [],
                                        json_like=True,
                                        dynamic_sources=["graphql_introspection"],
                                        from_log=_gref,
                                        note=_gep.get("note") or "GraphQL 内省契约",
                                    )
                                    entries[_gk]["_explicit_method"] = True
                                    entries[_gk].pop("_fallback_get", None)
                        elif _aing.graphql_blind_schema_enabled():
                            # D09: 内省被禁用时，执行硬封顶 <=10 次的 Did you mean 盲 Schema 重构
                            _blind_eps = _aing.probe_graphql_blind_schema(
                                _eu,
                                lambda m, u, **kw: _tools._request_for(m, u, anonymous=True, **kw),
                                max_probes=10,
                            )
                            for _gep in _blind_eps:
                                if isinstance(_gep, dict) and _gep.get("url"):
                                    _gk = _norm_key("POST", _gep["url"])
                                    _merge(
                                        entries, _gk,
                                        url=_gep["url"],
                                        declared_path=_gep.get("declared_path") or _epath,
                                        body_params=_gep.get("body_params") or [],
                                        request_content_type="application/json",
                                        param_types=_gep.get("param_types") or {},
                                        graphql_op=_gep.get("graphql_op"),
                                        body_skeleton=_gep.get("body_skeleton"),
                                        body_leaf_pointers=_gep.get("body_leaf_pointers") or [],
                                        json_like=True,
                                        dynamic_sources=["graphql_blind_schema"],
                                        note=_gep.get("note") or "GraphQL 盲 Schema 契约",
                                    )
                                    entries[_gk]["_explicit_method"] = True
                                    entries[_gk].pop("_fallback_get", None)
                    except Exception:                             # noqa: BLE001
                        pass
                elif (
                    _est == 200
                    and str(_ev.get("method") or "GET").upper() == "GET"
                    and _eu.rstrip("/") not in _seen_portal_urls
                    and (
                        _doc_portal_re.search(_epath)
                        or (
                            not _ev.get("from_log")
                            and _epath not in ("", "/")
                            and not _static_ext_re.search(_epath)
                            and _unprobed_portal_fetches < 4
                        )
                    )
                ):
                    _is_doc_portal = bool(_doc_portal_re.search(_epath))
                    _seen_portal_urls.add(_eu.rstrip("/"))
                    if not _is_doc_portal:
                        _unprobed_portal_fetches += 1
                    _fetched_cnt += 1
                    _st_p, _hd_p, _bd_p = _fetch_discovery(
                        _eu, _write_lead_rec,
                        "API 文档门户/未探子路径规范采集（%s）" % _epath,
                        endpoint=_endpoint_fields(_epath, base),
                        max_bytes=_aing.MAX_OPENAPI_DOC_BYTES,
                    )
                    if _st_p == 200 and isinstance(_bd_p, str) and _bd_p.strip():
                        _bd_l = _bd_p.lstrip()
                        _p_ref = str(_ev.get("from_log") or f"l0_portal:{_epath}")
                        if _bd_l.startswith("<"):
                            _ingest_html_openapi_portal(_bd_p, _eu, _p_ref)
                        elif _bd_l.startswith("{") and re.search(r'"(?:openapi|swagger)"', _bd_l[:1024], re.I):
                            _ing_pj = _aing.ingest_leaked_artifact(
                                _bd_p, source_url=_eu, target_origin=_target_orig,
                                rundir=rundir, source_ref=_p_ref,
                            )
                            _absorb_artifact_summary(_ing_pj)
            _inline_oa_cnt = 0
            for _blk in (crawl.get("inline_scripts") or ()):
                if _inline_oa_cnt >= 4:
                    break
                if not isinstance(_blk, str) or not _blk.strip():
                    continue
                if re.search(r"__redoc_state\s*=|SwaggerUIBundle\s*\(|swaggerDoc\b|swaggerSpec\b", _blk[:8192]):
                    _inline_oa_cnt += 1
                    _ing_inl = _aing.ingest_leaked_artifact(
                        _blk,
                        source_url=base,
                        target_origin=_target_orig,
                        rundir=rundir,
                        source_ref="l0_inline_openapi",
                    )
                    _absorb_artifact_summary(_ing_inl)
    except Exception as _ing_exc:                                 # noqa: BLE001
        print(f"  ⚠️ 高信号暴露产物解析跳过（已隔离）：{type(_ing_exc).__name__}: {_ing_exc}")
    # D12: 同源及授权作用域内关联 OAuth2/OIDC .well-known 自动发现
    if os.environ.get("FX_OAUTH_STATE_MACHINE", "1").strip() != "0" and _target_orig:
        try:
            import tools as _tools_oidc
            _scope_hosts_oidc = meta.get("scope") or []
            _extra_oidc_urls: list[str] = []
            for _ev_row in list(entries.values()):
                if not isinstance(_ev_row, dict):
                    continue
                for _fk in ("url", "from", "redirect_to", "location"):
                    _fv = _ev_row.get(_fk)
                    if isinstance(_fv, str) and _OIDC_EXTRA_URL_RE.search(_fv):
                        if is_authorized_associated_idp_url(
                            _fv, _target_orig,
                            scope_hosts=_scope_hosts_oidc,
                            scope_ports=scope_ports,
                            scope_wildcard=scope_wildcard,
                        ) and _fv not in _extra_oidc_urls:
                            _extra_oidc_urls.append(_fv)
            _tools_oidc.set_scope(_scope_hosts_oidc, ports=scope_ports, wildcard=scope_wildcard)
            try:
                _oidc_res = discover_oidc_well_known(
                    _target_orig,
                    lambda m, u, **kw: _tools_oidc._request_for(m, u, anonymous=True, **kw),
                    scope_hosts=_scope_hosts_oidc,
                    scope_ports=scope_ports,
                    scope_wildcard=scope_wildcard,
                    extra_issuer_urls=_extra_oidc_urls[:3],
                )
            finally:
                _tools_oidc.set_scope(_scope_hosts_oidc, ports=scope_ports, wildcard=scope_wildcard)
            for _oep in (_oidc_res.get("endpoints") or ()):
                _is_assoc_ep = contracts.url_origin(_oep["url"]) != _target_orig
                _ok = (_oep["method"].upper(), _oep["url"]) if _is_assoc_ep else _norm_key(_oep["method"], _oep["url"])
                _merge(
                    entries, _ok,
                    url=_oep["url"],
                    declared_path=_oep.get("declared_path") or "",
                    query_params=_oep.get("query_params") or [],
                    dynamic_sources=["oidc_discovery"],
                    note=_oep.get("note") or "OIDC discovery",
                )
                if _oep.get("oidc_code_challenge_methods"):
                    entries[_ok]["oidc_code_challenge_methods"] = list(_oep["oidc_code_challenge_methods"])
                if _is_assoc_ep:
                    entries[_ok]["anonymous"] = True
                    entries[_ok]["associated_idp_origin"] = str(_oep.get("associated_idp_origin") or contracts.url_origin(_oep["url"]))
        except Exception:                                         # noqa: BLE001
            pass
    _prune_ghost_get_entries(entries)
    endpoints = sorted(entries.values(), key=lambda e: (e["url"], e["method"]))
    state.write(rundir, "l0", endpoints)
    if auth_ctx:
        try:
            # 仅登记已落盘到 l0_http/ 的原始签发记录指针。
            auth_pointers = []
            for ident in (auth_ctx.get("identities") or ()):
                if not isinstance(ident, dict):
                    continue
                sess = ident.get("session") if isinstance(ident.get("session"), dict) else {}
                iss = sess.get("set_cookie_issuance") if isinstance(sess.get("set_cookie_issuance"), dict) else None
                if not iss or not iss.get("pointer"):
                    continue
                cnames = []
                for sc in iss.get("set_cookie") or ():
                    if isinstance(sc, str) and "=" in sc.split(";", 1)[0]:
                        cn = sc.split(";", 1)[0].split("=", 1)[0].strip()
                        if cn and cn not in cnames:
                            cnames.append(cn)
                auth_pointers.append({
                    "pointer": iss["pointer"],
                    "url": str(iss.get("url") or ""),
                    "method": str(iss.get("method") or "POST").upper(),
                    "identity": str(ident.get("identity_id") or "anonymous"),
                    "scheme": str(iss.get("scheme") or "http"),
                    "status": iss.get("status"),
                    "cookie_names": cnames,
                })
            if auth_pointers:
                hdr_path = os.path.join(rundir, "l0_headers.json")
                hdr_obj = {}
                if os.path.isfile(hdr_path):
                    with open(hdr_path, encoding="utf-8") as hf:
                        hdr_obj = json.load(hf)
                if not isinstance(hdr_obj, dict):
                    hdr_obj = {}
                existing_ptrs = list(hdr_obj.get("set_cookie_pointers") or ())
                seen_ptrs = {
                    (p.get("pointer") if isinstance(p, dict) else str(p))
                    for p in existing_ptrs
                }
                for ap in auth_pointers:
                    if ap["pointer"] not in seen_ptrs:
                        seen_ptrs.add(ap["pointer"])
                        existing_ptrs.append(ap)
                hdr_obj.setdefault("base", base)
                hdr_obj.setdefault("missing_or_weak", [])
                hdr_obj.setdefault("set_cookies", [])
                hdr_obj.setdefault("weak_cookies", [])
                hdr_obj["set_cookie_pointers"] = existing_ptrs
                state._atomic_write(hdr_path, json.dumps(hdr_obj, ensure_ascii=False, indent=1) + "\n")
        except Exception:                                         # noqa: BLE001
            pass
    try:
        target_origin = auth._origin(base)
        if target_origin:
            state.harvest_crawl_to_blackboard(rundir, crawl, target_origin)
            state.harvest_log_to_blackboard(rundir, log_path, target_origin)
            ep_params = []
            for ep in endpoints:
                if isinstance(ep, dict) and auth._origin(ep.get("url") or "") == target_origin:
                    for pk in ("params", "query_params", "body_params"):
                        if isinstance(ep.get(pk), list):
                            ep_params.extend(str(x) for x in ep[pk] if isinstance(x, str))
            if ep_params:
                state.update_site_blackboard(rundir, target_origin, {"observed_params": ep_params})
            import d0_fingerprint as _d0_fp
            _d0_fp.run_d0_fingerprint(rundir, endpoints)
    except Exception:                                             # noqa: BLE001
        pass
    return endpoints
