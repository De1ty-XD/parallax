#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""结构化作业清单：从审计日志确定性重建已测 / 未测 / 受阻端点状态。

仅依据日志中真实可见的调用与响应（不读 ground_truth）；输出不含时间戳与随机值。
"""
from __future__ import annotations

import json
import re
import urllib.parse

import slot_asserts as _slot_asserts

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
DEFAULT_METHOD = "GET"

# 非 HTTP 工具的 URL 参数不计作端点请求
NON_HTTP_TOOLS = frozenset({"run_pathscan", "run_httpx", "run_subfinder",
                            "run_ffuf", "run_arjun", "run_sqlmap", "compute", "task"})

# 发现来源标签（数值越小优先级越高）
SOURCE_ROUTE = "route_dump"
SOURCE_SITEMAP = "sitemap"
SOURCE_ROBOTS = "robots"
SOURCE_PATHSCAN = "pathscan"
SOURCE_HTTPX = "httpx"
SOURCE_DIRECT = "direct_request"
SOURCE_REDIRECT = "redirect"
SOURCE_PRIORITY = {
    SOURCE_ROUTE: 0, SOURCE_SITEMAP: 1, SOURCE_ROBOTS: 2,
    SOURCE_PATHSCAN: 3, SOURCE_REDIRECT: 4, SOURCE_HTTPX: 5,
    SOURCE_DIRECT: 6,
}

MAX_NEXT = 5                  # next 建议条数上限
MAX_PATH = 300                # 单条路径长度上限
MAX_TARGET = 300              # found.target 展示长度上限
MAX_ERR = 80                  # 错误提示展示长度上限

# 路由转储压缩表格文本格式
_ROUTE_LINE_RE = re.compile(
    r"(?m)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\|\s*(/[^\s|]*)")
_ROUTE_HEADER_RE = re.compile(r"\[routes:\s*(\d+)\s*条")
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_ROBOTS_RE = re.compile(r"^\s*(?:Disallow|Allow)\s*:\s*(\S+)", re.I)
_STATUS_CODE_RE = re.compile(r'"status_code"\s*:\s*(\d{3})')
_HTTP_CODE_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})")
_URL_FIELD_RE = re.compile(r'"url"\s*:\s*"((?:[^"\\]|\\.){1,600})"')
_METHOD_FIELD_RE = re.compile(r'"method"\s*:\s*"([A-Za-z]{1,10})"')
_ERR_MSG_RE = re.compile(r'"error"\s*:\s*"((?:[^"\\]|\\.){1,120})"')

# 仅匹配键值对/令牌形态的凭据，避免普通路径词误报。
_SECRET_KW_RE = re.compile(
    r"(jwt[_-]?secret|secret|password|passwd|api[_-]?key|"
    r"access[_-]?key)\s*\"?\s*[:=]\s*\"?[^\s\"',]{4,}"
    r"|bearer\s+[A-Za-z0-9._\-]{10,}", re.I)


def _is_ok(value):
    """判断审计 ok 字段：仅明确成功为 True（字符串 "false" 视为失败）。"""
    if value is None:
        return True
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in ("false", "0", "no", "")
    return bool(value)


def _norm_method(value):
    m = str(value or "").strip().upper()
    return m if m in METHODS else DEFAULT_METHOD


def _norm_path(raw):
    """将 URL 或裸路径归一化为去 scheme/host/query/fragment 的路径，非法返回 None。"""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if "://" in s:
        try:
            parts = urllib.parse.urlsplit(s)
            path = parts.path or "/"
        except Exception:
            return None
    else:
        path = s.split("?", 1)[0].split("#", 1)[0]
    if not path:
        path = "/"
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > MAX_PATH:
        return None
    if any(c in path for c in " \t\r\n\"'`"):
        return None
    if any(ord(c) < 0x20 for c in path):
        return None
    return path


def _unescape_json_prefix(s):
    """对可能被截断的 JSON 字符串字面量前缀进行解转义。"""
    out, i, n = [], 0, len(s)
    simple = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f",
              '"': '"', "\\": "\\", "/": "/"}
    while i < n:
        ch = s[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            break
        esc = s[i]
        i += 1
        if esc in simple:
            out.append(simple[esc])
        elif esc == "u" and i + 4 <= n:
            hexs = s[i:i + 4]
            i += 4
            try:
                out.append(chr(int(hexs, 16)))
            except ValueError:
                pass
        else:
            out.append(esc)
    return "".join(out)


def _decode_result_head(rh):
    """将完整的 RFC 8259 result_head 解析为 dict，截断或非法时返回 None。"""
    if not isinstance(rh, str) or not rh:
        return None
    try:
        obj = json.loads(rh, parse_constant=_slot_asserts._reject_json_constant)
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _partial_head_fields(rh):
    """从截断的 result_head 前缀尽力提取 status / final_url / content_type / body_head。"""
    out = {}
    if not isinstance(rh, str) or not rh:
        return out
    _st = _slot_asserts.extract_audit_status({"result_head": rh})
    if isinstance(_st, int) and _st >= 0:
        out["status"] = _st
    m = re.search(r'"final_url"\s*:\s*"((?:[^"\\]|\\.){1,600})"', rh)
    if m:
        out["final_url"] = _unescape_json_prefix(m.group(1))
    m = re.search(r'"content_type"\s*:\s*"((?:[^"\\]|\\.){1,120})"', rh)
    if m:
        out["content_type"] = _unescape_json_prefix(m.group(1))
    m = re.search(r'"body_head"\s*:\s*"(.*)$', rh, re.S)
    if m:
        out["body_head"] = _unescape_json_prefix(m.group(1))
    return out


def _parse_args(raw):
    """将 tool_call.args 解析为 dict（容忍截断 JSON）。"""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        out = {}
        m = _METHOD_FIELD_RE.search(raw)
        if m:
            out["method"] = m.group(1)
        m = _URL_FIELD_RE.search(raw)
        if m:
            out["url"] = _unescape_json_prefix(m.group(1))
        m = re.search(r'"base_url"\s*:\s*"((?:[^"\\]|\\.){1,600})"', raw)
        if m:
            out["base_url"] = _unescape_json_prefix(m.group(1))
        m = re.search(r'"prefix"\s*:\s*"((?:[^"\\]|\\.){1,300})"', raw)
        if m:
            out["prefix"] = _unescape_json_prefix(m.group(1))
        return out


def _status_from(dec, partial, rec):
    """提取审计记录 HTTP 状态码（优先复用 extract_audit_status）。"""
    rh = rec.get("result_head") if isinstance(rec, dict) and isinstance(rec.get("result_head"), str) else ""
    rh_l = rh.lstrip(" \t\r\n")
    rh_ws = rh.lstrip()
    rh_looks_json = rh_l.startswith(("{", "[", '"')) or rh_ws.startswith(("{", "[", '"'))
    if isinstance(rec, dict) and ("status" in rec or "status_code" in rec or rh_looks_json):
        st = _slot_asserts.extract_audit_status(rec)
        if isinstance(st, int) and st >= 0:
            return st
        if st == -1:
            return None
    if rh_looks_json:
        return None
    if isinstance(dec, dict):
        for key in ("status", "status_code"):
            dv = dec.get(key)
            if isinstance(dv, int) and not isinstance(dv, bool) and 100 <= dv <= 599:
                return dv
            if isinstance(dv, str) and dv.strip().isascii() and dv.strip().isdigit():
                dn = int(dv.strip())
                if 100 <= dn <= 599:
                    return dn
    if isinstance(partial.get("status"), int) and not isinstance(partial.get("status"), bool):
        return partial["status"]
    m = _STATUS_CODE_RE.search(rh) or _HTTP_CODE_RE.search(rh)
    if not m:
        # 兼容非 JSON 日志中的 HTTP 状态文本
        m = re.match(r"\s*(?:HTTP(?:/\d(?:\.\d)?)?\s+)?(\d{3})\b", rh) \
            or re.search(r"\bstatus\b\s*[:=]\s*(\d{3})\b", rh, re.I)
    return int(m.group(1)) if m else None


def _body_of(dec, partial):
    if isinstance(dec, dict) and isinstance(dec.get("body_head"), str):
        return dec["body_head"]
    body = partial.get("body_head")
    return body if isinstance(body, str) else ""


def _response_error(dec, body):
    """从响应体提取简短错误提示。"""
    if isinstance(dec, dict) and isinstance(dec.get("body_head"), str):
        body = dec["body_head"]
    if not body:
        return ""
    try:
        obj = json.loads(body)
        if isinstance(obj, dict):
            for key in ("error", "reason", "detail", "message"):
                value = obj.get(key)
                if isinstance(value, str) and value.strip():
                    return " ".join(value.split())[:MAX_ERR]
            return ""
    except Exception:
        pass
    m = _ERR_MSG_RE.search(body)
    if m:
        return _unescape_json_prefix(m.group(1))[:MAX_ERR]
    stripped = body.strip()
    if stripped[:1] in ("{", "["):
        return ""                       # 跳过半截 JSON 片段
    line = " ".join(stripped.splitlines()[:1]).strip()
    return line[:MAX_ERR]


def _endpoint(inv, method, path):
    key = (_norm_method(method), path)
    entry = inv.get(key)
    if entry is None:
        entry = {"method": key[0], "path": path, "sources": set(),
                 "status_counts": {}, "obs": 0, "errors": 0,
                 "direct": 0, "scan": 0, "unknown": 0, "error_msgs": []}
        inv[key] = entry
    return entry


def _add_known(inv, method, path, source):
    """登记已知端点（尚未直接请求）。"""
    path = _norm_path(path)
    if not path:
        return
    _endpoint(inv, method, path)["sources"].add(source)


def _add_observation(inv, method, path, source, status, kind, error=False):
    entry = _endpoint(inv, method, path)
    entry["sources"].add(source)
    entry["obs"] += 1
    if kind == "scan":
        entry["scan"] += 1
    else:
        entry["direct"] += 1
    if error:
        entry["errors"] += 1
    elif isinstance(status, int):
        entry["status_counts"][status] = entry["status_counts"].get(status, 0) + 1
    else:
        entry["unknown"] += 1
    return entry


def _walk_route_objects(obj, depth=0):
    """从结构化 JSON 响应提取 (method, path)（仅认 p/path/pattern 字段）。"""
    found = []
    if depth > 3:
        return found
    if isinstance(obj, list):
        for item in obj:
            found.extend(_walk_route_objects(item, depth + 1))
    elif isinstance(obj, dict):
        method = obj.get("m") or obj.get("method")
        path = obj.get("p") or obj.get("path") or obj.get("pattern")
        if isinstance(path, str) and path.startswith("/") and len(path) <= MAX_PATH:
            found.append((_norm_method(method), path))
        for value in obj.values():
            if isinstance(value, (list, dict)):
                found.extend(_walk_route_objects(value, depth + 1))
    return found


def _harvest_body(body, req_path):
    """从成功响应的可见正文提取端点清单（robots / sitemap / 路由转储 / 结构化路由 JSON）。"""
    found = []
    if not body:
        return found
    cp = (req_path or "").lower()

    # robots.txt
    if cp.endswith("robots.txt"):
        for line in body.splitlines():
            m = _ROBOTS_RE.match(line)
            if m:
                found.append((DEFAULT_METHOD, m.group(1), SOURCE_ROBOTS))
        return found

    # sitemap.xml（<loc> 或空格分隔路径）
    if cp.endswith("sitemap.xml") or "sitemap" in cp:
        locs = _LOC_RE.findall(body)
        if locs:
            for url in locs:
                found.append((DEFAULT_METHOD, url, SOURCE_SITEMAP))
        else:
            for token in body.split():
                if token.startswith("/"):
                    found.append((DEFAULT_METHOD, token, SOURCE_SITEMAP))
        return found

    # 路由转储压缩表
    route_lines = _ROUTE_LINE_RE.findall(body)
    for method, path in route_lines:
        found.append((_norm_method(method), path, SOURCE_ROUTE))
    if route_lines:
        return found

    # 结构化路由 JSON
    stripped = body.lstrip()
    if stripped[:1] in ("[", "{"):
        try:
            obj = json.loads(body)
        except Exception:
            obj = None
        if obj is not None:
            for method, path in _walk_route_objects(obj):
                found.append((method, path, SOURCE_ROUTE))
    return found


def _route_reported(body):
    """提取路由转储自述的端点总数。"""
    m = _ROUTE_HEADER_RE.search(body or "")
    return int(m.group(1)) if m else 0


def _consume_pathscan(rec, args, rh, inv):
    """解析 run_pathscan 命中结果中的观测状态码。"""
    dec = _decode_result_head(rh)
    pairs = []                       # (path, status)
    hits = dec.get("hits") if isinstance(dec, dict) else None
    if isinstance(hits, dict):
        for status_text, rows in hits.items():
            try:
                status = int(status_text)
            except (TypeError, ValueError):
                continue
            if not isinstance(rows, list):
                continue
            for row in rows:
                if isinstance(row, (list, tuple)) and row and isinstance(row[0], str):
                    pairs.append((row[0], status))
                elif isinstance(row, dict) and isinstance(row.get("path"), str):
                    pairs.append((row["path"], status))
    if not pairs and isinstance(rh, str) and rh:
        # 截断 result_head 的分段解析
        seg_re = re.compile(r'"(\d{3})"\s*:\s*\[')
        pair_re = re.compile(r'\["([^"]+)"\s*,\s*(\d+)\]')
        starts = [(m.start(), int(m.group(1))) for m in seg_re.finditer(rh)]
        for i, (pos, status) in enumerate(starts):
            end = starts[i + 1][0] if i + 1 < len(starts) else len(rh)
            for m in pair_re.finditer(rh, pos, end):
                pairs.append((m.group(1), status))
    for path, status in pairs:
        p = _norm_path(path)
        if p:
            _add_observation(inv, DEFAULT_METHOD, p, SOURCE_PATHSCAN,
                             status, kind="scan")
    _ = (args, rec)


def _consume_httpx(rec, rh, inv):
    """解析 run_httpx 批量存活探测的资产 URL 与状态码。"""
    dec = _decode_result_head(rh)
    assets = dec.get("assets") if isinstance(dec, dict) else None
    rows = []
    if isinstance(assets, list):
        for item in assets:
            if isinstance(item, dict):
                rows.append((item.get("url") or item.get("input"), item.get("status")))
    if not rows and isinstance(rh, str) and rh:
        for m in re.finditer(r'"url"\s*:\s*"((?:[^"\\]|\\.){1,600})",\s*"status"\s*:\s*(\d{3})',
                             rh):
            rows.append((_unescape_json_prefix(m.group(1)), int(m.group(2))))
    for url, status in rows:
        path = _norm_path(url if isinstance(url, str) else "")
        if not path:
            continue
        _add_observation(inv, DEFAULT_METHOD, path, SOURCE_HTTPX,
                         status if isinstance(status, int) else None,
                         kind="scan", error=not isinstance(status, int))
    _ = rec


def _consume_http(rec, args, rh, inv, extras, ridx):
    """消费单条 http_request 调用：登记端点、状态与可见正文中的新端点或凭据线索。"""
    method = _norm_method(args.get("method") or rec.get("method"))
    raw_url = (args.get("url") or rec.get("url") or rec.get("target")
               or rec.get("path"))
    path = _norm_path(raw_url if isinstance(raw_url, str) else "")
    if not path:
        return

    dec = _decode_result_head(rh)
    partial = _partial_head_fields(rh)
    status = _status_from(dec, partial, rec)
    ok = _is_ok(rec.get("ok", True))
    body = _body_of(dec, partial)
    final_url = ""
    if isinstance(dec, dict) and isinstance(dec.get("final_url"), str):
        final_url = dec["final_url"]
    elif isinstance(partial.get("final_url"), str):
        final_url = partial["final_url"]

    # 重定向时原始路径记 3xx，落点路径记最终状态
    chain = dec.get("redirect_chain") if isinstance(dec, dict) else None
    if isinstance(chain, list) and chain:
        m = re.search(r"(\d{3})\s+(\S+)", str(chain[0]))
        orig_status = int(m.group(1)) if m else None
        _add_observation(inv, method, path, SOURCE_DIRECT, orig_status,
                         kind="direct", error=orig_status is None)
        final_path = _norm_path(final_url) if final_url else None
        if final_path:
            _add_observation(inv, method, final_path, SOURCE_DIRECT, status,
                             kind="direct", error=(status is None and not ok))
    else:
        _add_observation(inv, method, path, SOURCE_DIRECT, status,
                         kind="direct", error=(status is None and not ok))

    # 保留原始 args 供间接访问证据关联
    extras["requests"].append({
        "record": ridx, "key": (method, path), "args": rec.get("args"),
        "path": path, "method": method, "status": status,
    })

    if isinstance(status, int) and status >= 400:
        err = _response_error(dec, body)
        if err:
            entry = _endpoint(inv, method, path)
            if err not in entry["error_msgs"]:
                entry["error_msgs"].append(err)

    if isinstance(status, int) and 200 <= status < 400 and body:
        for hm, hp, src in _harvest_body(body, path):
            _add_known(inv, hm, hp, src)
        reported = _route_reported(body)
        if reported > 0:
            extras["route_dumps"].append({
                "record": ridx, "path": path, "reported": reported,
                "visible": len(_ROUTE_LINE_RE.findall(body)),
            })
        # 仅扫描可见正文中的明文凭据材料
        kws = sorted({m.group(1).lower() for m in _SECRET_KW_RE.finditer(body)})
        if kws:
            extras["cred_disclosures"].append({
                "record": ridx, "path": path, "materials": kws,
            })


def _consume_tool_call(rec, ridx, inv, extras):
    tool = rec.get("tool") or ""
    args = _parse_args(rec.get("args"))
    rh = rec.get("result_head")
    rh = rh if isinstance(rh, str) else ""
    dec = _decode_result_head(rh)

    if tool == "run_pathscan" or (tool not in NON_HTTP_TOOLS
                                  and isinstance(dec, dict) and "hits" in dec):
        _consume_pathscan(rec, args, rh, inv)
        return
    if tool == "run_httpx" or (tool not in NON_HTTP_TOOLS
                               and isinstance(dec, dict) and "assets" in dec):
        _consume_httpx(rec, rh, inv)
        return
    if tool in NON_HTTP_TOOLS:
        return
    has_url = bool(args.get("url") or rec.get("url") or rec.get("path")
                   or rec.get("target") or rec.get("status") is not None)
    if tool == "http_request" or has_url:
        _consume_http(rec, args, rh, inv, extras, ridx)


def _status_list(entry):
    return sorted(entry["status_counts"].items())


def _fmt_statuses(entry):
    return "/".join(str(s) for s, _n in _status_list(entry))


def _classify(entry):
    """将观测分类为 "tested" / "blocked" / "gap"（404 缺口归入 untested）。"""
    statuses = set(entry["status_counts"])
    if any(200 <= s < 400 for s in statuses):
        return "tested"
    if entry["errors"] or entry["unknown"]:
        return "blocked"
    if statuses & {401, 403, 405}:
        return "blocked"
    if statuses <= {404, 410}:
        return "gap"
    return "blocked"


def _source_of(entry):
    if not entry["sources"]:
        return SOURCE_DIRECT
    return sorted(entry["sources"],
                  key=lambda s: (SOURCE_PRIORITY.get(s, 99), s))[0]


def _attach_vectors(extras, blocked_keys):
    """为 blocked 端点匹配被其他 2xx 调用间接访问成功的证据（按请求 args 含该路径）。"""
    vectors = {}
    successes = [r for r in extras["requests"]
                 if isinstance(r.get("status"), int) and 200 <= r["status"] < 400]
    for key in sorted(blocked_keys):
        path = key[1]
        found = []
        for req in successes:
            if req["key"] == key:
                continue
            args = req.get("args")
            if not isinstance(args, str) or path not in args:
                continue
            item = {"method": req["method"], "path": req["path"],
                    "status": req["status"], "record": req["record"]}
            if item not in found:
                found.append(item)
        if found:
            found.sort(key=lambda x: (x["path"], x["method"]))
            vectors[key] = found
    return vectors


def _tested_entry(entry):
    statuses = [s for s, _n in _status_list(entry)]
    success = [s for s in statuses if 200 <= s < 400]
    status = success[0] if success else (statuses[0] if statuses else None)
    if len(statuses) == 1:
        pieces = ["已测（HTTP {}）".format(statuses[0])]
    else:
        pieces = ["已测（HTTP {}；过程中出现过 {}）".format(status, _fmt_statuses(entry))]
    if entry["direct"] == 0 and entry["scan"] > 0:
        pieces.append("仅 pathscan 扫描命中，未逐条逐项验证")
    return {
        "method": entry["method"],
        "path": entry["path"],
        "status": status,
        "count": entry["obs"],
        "conclusion": "；".join(pieces),
    }


def _blocked_entry(entry, vectors):
    statuses = set(entry["status_counts"])
    labels = []
    if statuses & {401, 403, 405}:
        labels.append("认证/权限/方法限制")
    if statuses & {400, 409, 422, 429}:
        labels.append("参数/频率类请求被拒")
    if any(s >= 500 for s in statuses):
        labels.append("服务端错误")
    if statuses & {404, 410}:
        labels.append("含 404/410：对象可能不存在或为隐藏端点")
    if not labels:
        labels.append("未拿到 2xx/3xx")
    reasons = ["{} → HTTP {}（{}，按规则不算测完）".format(
        entry["method"], _fmt_statuses(entry), "、".join(labels))]
    if entry["errors"] or entry["unknown"]:
        reasons.append("工具报错/超时/无状态码 {} 次，未拿到有效响应"
                       .format(entry["errors"] + entry["unknown"]))
    if entry["direct"] == 0 and entry["scan"] > 0:
        reasons.append("仅 pathscan 扫描命中")
    if entry["error_msgs"]:
        reasons.append("响应提示：{}".format(entry["error_msgs"][0]))
    if vectors:
        v = vectors[0]
        reasons.append("另有经 {} {} 间接成功的记录（HTTP {}）".format(
            v["method"], v["path"], v["status"]))
    return {"path": entry["path"], "reason": "；".join(reasons)}


def _untested_entry(entry, kind):
    if kind == "gap":
        why = ("请求只返回 404/410：可能路径不存在，也可能是隐藏端点；"
               "既不算测完也不算被拦")
        source = SOURCE_DIRECT
    else:
        source = _source_of(entry)
        method = entry["method"]
        if source == SOURCE_ROUTE:
            why = "路由转储中出现（{}），审计日志中没有任何对该端点的请求记录".format(method)
        elif source == SOURCE_SITEMAP:
            why = "sitemap 中出现，审计日志中没有任何对该端点的请求记录"
        elif source == SOURCE_ROBOTS:
            why = "robots.txt 中出现，审计日志中没有任何对该端点的请求记录"
        else:
            why = "审计日志中没有任何对该端点的请求记录"
    return {"path": entry["path"], "source": source, "why": why}


def build_checklist(audit_records, findings=None) -> dict:
    """从审计记录确定性重建端点覆盖清单（tested / untested / blocked / stats），畸形输入不抛异常。"""
    records = [r for r in (audit_records or []) if isinstance(r, dict)]
    inv = {}
    extras = {
        "requests": [],          # (key, args, status, record)
        "route_dumps": [],        # 路由转储自述条数 vs 可见条数
        "cred_disclosures": [],   # 成功响应正文里可见的凭据材料
    }

    for ridx, rec in enumerate(records, 1):
        if rec.get("event") != "tool_call":
            continue
        try:
            _consume_tool_call(rec, ridx, inv, extras)
        except Exception:                          # 隔离单条畸形记录
            continue

    buckets = {"tested": [], "blocked": [], "untested": [], "gap": []}
    for key in sorted(inv):
        entry = inv[key]
        if entry["obs"] == 0:                       # 仅见过但未请求
            buckets["untested"].append(entry)
            continue
        kind = _classify(entry)
        if kind == "gap":
            buckets["gap"].append(entry)
        else:
            buckets[kind].append(entry)

    blocked_keys = [(e["method"], e["path"]) for e in buckets["blocked"]]
    vectors = _attach_vectors(extras, blocked_keys)

    tested = sorted((_tested_entry(e) for e in buckets["tested"]),
                    key=lambda x: (x["path"], x["method"]))
    blocked = sorted((_blocked_entry(e, vectors.get((e["method"], e["path"])))
                      for e in buckets["blocked"]),
                     key=lambda x: (x["path"], x["reason"]))
    untested_items = ([(e, "known") for e in buckets["untested"]]
                      + [(e, "gap") for e in buckets["gap"]])
    untested = sorted((_untested_entry(e, kind) for e, kind in untested_items),
                      key=lambda x: (x["path"], x["source"], x["why"]))

    stats = {
        "endpoints_known": len(inv),
        "tested": len(tested),
        "untested": len(untested),
        "blocked": len(blocked),
    }
    return {
        "tested": tested,
        "untested": untested,
        "blocked": blocked,
        "stats": stats,
    }
