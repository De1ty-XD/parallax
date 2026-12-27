#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""结构化作业清单：从审计日志确定性重建已测 / 未测 / 受阻端点与下一步建议。

仅依据日志中真实可见的调用与响应（不读 ground_truth）；输出不含时间戳与随机值。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import unicodedata
import urllib.parse

# 复用证据链匹配与 finding 提取逻辑。
try:
    import validate as _validate
except Exception:                                             # pragma: no cover
    _validate = None
import verdict as _verdict
# 可选的端点形状探测提示表；模块缺失时降级为空提示。
try:
    import tactics as _tactics
except Exception:                                             # pragma: no cover
    _tactics = None
import slot_asserts as _slot_asserts

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_HIGH_RISK_WRITE_RE = re.compile(
    r"(restore|rollback|wipe|purge|reset|destroy|format|migrate)", re.I)
WRITE_BATCH_CAP = 3
_STATUS_RE = re.compile(r"HTTP ([\d/]+)")
ACTION_CAP = 60


def _blocked_statuses(reason):
    """从 reason 文本提取状态码列表（如 "HTTP 401/403" → [401, 403]），提不到返回 []。"""
    m = _STATUS_RE.search(reason or "")
    if not m:
        return []
    return [int(p) for p in m.group(1).split("/") if p.isdigit()]
DEFAULT_METHOD = "GET"

# 非 HTTP 工具的 URL 参数不计作端点请求
NON_HTTP_TOOLS = frozenset({"run_pathscan", "run_httpx", "run_subfinder",
                            "run_nuclei", "run_python", "kb_lookup", "kb_search",
                            "kb_cve", "run_cve", "task"})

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


def _fallback_findings(text):
    """validate 不可用时的兜底 finding 提取。"""
    out = []
    if not isinstance(text, str) or not text:
        return out
    decoder = json.JSONDecoder()
    seen, last_end = set(), 0
    for m in list(re.finditer(r'\{\s*"', text))[:5000]:
        pos = m.start()
        if pos < last_end:
            continue
        try:
            obj, end = decoder.raw_decode(text, pos)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        if not (("confidence" in obj or "technique" in obj)
                and any(k in obj for k in ("technique", "target", "title", "evidence"))):
            continue
        key = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
        if key in seen:
            last_end = max(last_end, end)
            continue
        seen.add(key)
        out.append(obj)
        last_end = max(last_end, end)
    return out


def _extract_findings(text):
    if _validate is not None:
        try:
            return list(_validate._extract_findings(text))
        except Exception:
            pass
    return _fallback_findings(text)


def _findings_from_records(records):
    """从最后一条 final_answer 中提取结构化 finding（供 CLI 使用）。"""
    for rec in reversed(records):
        if rec.get("event") != "final_answer":
            continue
        for field in ("content_raw", "content"):
            text = rec.get(field)
            if isinstance(text, str) and text.strip():
                return _extract_findings(text)
        return []
    return []


def _hash_id(finding):
    blob = json.dumps(finding, sort_keys=True, ensure_ascii=False, default=str)
    return "f-" + hashlib.sha1(blob.encode("utf-8")).hexdigest()[:12]


def _build_found(findings, records):
    """返回 (found, leads)：仅 accept 级计入 found，待核实/证据不足线索归入 leads。"""
    if not isinstance(findings, list) or not findings:
        return [], []
    validations = [r for r in records
                   if r.get("event") == "validation"
                   and isinstance(r.get("finding_id"), str)]
    seq = {id(r): i for i, r in enumerate(records, 1)}
    # 复用 verdict.classify()：仅 accept 计入 found，其余待核实项归入 leads。
    _am0 = _verdict.assert_map(records)
    _rm0 = _verdict.review_map(records)

    def _excluded_by_verdict(finding):
        _state, counted = _verdict.classify(finding, _am0, _rm0)
        return not counted

    out = []
    leads = []
    for idx, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        fid = None
        if _validate is not None and hasattr(_validate, "_finding_id"):
            try:
                fid = _validate._finding_id(finding)
            except Exception:                                    # noqa: BLE001
                fid = None
        if not fid:
            fid = _hash_id(finding)
        if _excluded_by_verdict(finding):
            # 待核实/证据不足项单独归入 leads
            _a = _verdict.assert_of(finding, _am0) or {}
            _v = str(_a.get("verdict") or "")
            _rv = _verdict.review_of(finding, _rm0) or {}
            if (_v == "needs_validation"
                    or (not _a and _rv.get("outcome") != "refuted"
                        and str((finding or {}).get("confidence") or "").lower()
                        in ("likely", "suspected", "probable", "speculative",
                            "possible", "needs_validation"))):
                leads.append({"id": fid,
                              "target": str(finding.get("target") or "—")[:200],
                              "title": str(finding.get("title") or "—")[:120],
                              "confidence": str(finding.get("confidence") or "—")[:40],
                              "why": ("复核未找到反证但未证实" if _rv
                                      else "模型自评为未验证/待验证")})
            continue
        target = finding.get("target")
        if not isinstance(target, str):
            target = (json.dumps(target, ensure_ascii=False, default=str)
                      if target is not None else "—")
        target = " ".join(target.split())[:MAX_TARGET] or "—"
        confidence = finding.get("confidence")
        confidence = confidence if isinstance(confidence, str) and confidence else "—"
        severity = finding.get("severity")
        severity = severity if isinstance(severity, str) and severity else "—"
        ref = ""
        if _validate is not None:
            try:
                rec = _validate.find_evidence(finding, records)
            except Exception:
                rec = None
            if isinstance(rec, dict) and id(rec) in seq:
                ref = "audit#{} {}".format(seq[id(rec)], rec.get("tool") or "?")
        out.append({"id": fid, "target": target, "severity": severity,
                    "confidence": confidence, "evidence_ref": ref})
    return out, leads


def _err_advice(err):
    low = err.lower()
    if "bearer" in low or "token" in low:
        return "缺令牌：补 Authorization 后重测"
    if "admin scope" in low or "forbidden" in low:
        return "权限不足：需更高作用域的令牌后重测"
    if "credential" in low:
        return "账号口令无效：换有效账号，或改用已获得的令牌"
    if "not found" in low:
        return "对象不存在：确认有效 ID / 换方法或路径变体"
    return "按响应提示补齐条件后重测"


# DOM XSS source/sink 共现检测（读取原始 evidence_body 以保留内联 <script>）
_DOM_SRC_RE = re.compile(
    r"location\.(?:hash|search|href)|document\.(?:URL|referrer)|window\.name")
_DOM_SNK_RE = re.compile(
    r"innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\(|setTimeout\(")


def _dom_sink_hints(records, found):
    """检测响应体中 DOM XSS source 与 sink 同现但尚未记录为 finding 的端点。"""
    covered = set()
    for f in (found or []):
        t = str((f or {}).get("target") or "")
        if t:
            covered.add(t)
    out = {}
    for rec in (records or ()):
        if not isinstance(rec, dict) or rec.get("event") != "tool_call":
            continue
        if rec.get("tool") != "http_request":
            continue
        dec = _decode_result_head(rec.get("result_head"))
        partial = _partial_head_fields(rec.get("result_head")) if dec is None else {}
        st = _status_from(dec, partial, rec)
        if not (isinstance(st, int) and 200 <= st < 300):
            continue
        ev = str(rec.get("evidence_body") or "")
        if not ev.strip():
            continue
        if not (_DOM_SRC_RE.search(ev) and _DOM_SNK_RE.search(ev)):
            continue
        args = _parse_args(rec.get("args"))
        path = _norm_path(args.get("url") or "")
        if not path:
            continue
        # 按路径边界匹配已记录 finding，避免短路径前缀子串误抑制。
        try:
            _p_rx = re.compile(r"(?<![\w/])" + re.escape(path) + r"(?![\w])")
        except re.error:
            _p_rx = None
        if _p_rx is not None and any(_p_rx.search(t) for t in covered):
            continue
        out.setdefault(path, rec)
    return out


def _build_next(blocked_entries, untested_items, inv, vectors, extras, records,
                found=None):
    """基于清单与日志事实生成最多 5 条优先级排序的续测建议。"""
    cands = []                                            # (priority, target, action, reason)

    # 未测端点（有同前缀 blocked 证据者优先）
    blocked_paths = sorted({e["path"] for e in blocked_entries})
    _write_boosts = 0   # 已提权写端点计数（上限 WRITE_BATCH_CAP）

    for entry, kind in untested_items:
        if kind != "known":
            continue
        path = entry["path"]
        prefix = path.rstrip("/") + "/"
        kin = [p for p in blocked_paths if p.startswith(prefix)]
        if kin:
            reason = ("来源 {}；同前缀端点 {} 已被拦（被拦 ≠ 测完），"
                      "而审计日志没有对 {} 本身的任何请求记录"
                      .format(_source_of(entry), "、".join(kin[:3]), path))
        else:
            # 理由中带上具体端点路径
            reason = ("来源 {}；已知存在但审计日志对 {} 没有任何请求记录 —— "
                      "先补发一次并记录状态码"
                      .format(_source_of(entry), path))
        # 写端点逐条标注，并限制在批次中的占比。
        _action = "补测 {} {}".format(entry["method"], path)
        _prio = 10
        if entry["method"] in WRITE_METHODS:
            # 高风险破坏性写端点不自动提权，交由人工决定。
            if not _HIGH_RISK_WRITE_RE.search(path) and _write_boosts < WRITE_BATCH_CAP:
                _prio = 9
                _write_boosts += 1
                _action += "（写端点·按6.7可证明存在）"
        cands.append((_prio, path, _action, reason))

    # 路由转储不完整（自述条数大于可见条数）
    for dump in extras["route_dumps"]:
        if dump["reported"] > dump["visible"]:
            reason = ("{} 的响应自述 {} 个端点，但审计日志 result_head 只保留 300 字符"
                      "（可见 {} 条），本清单只能重建到看得见的部分 —— "
                      "建议重拉转储并在同一轮把路由逐条落成请求"
                      .format(dump["path"], dump["reported"], dump["visible"]))
            cands.append((12, dump["path"],
                          "重拉路由转储 {} 并逐条核对".format(dump["path"]), reason))

    # blocked 端点（优先引用同目录已成功向量）
    blocked_keys = {(e["method"], e["path"]) for e in blocked_entries}
    for key in sorted(vectors):
        blocked_path = key[1]
        v = vectors[key][0]
        parent = blocked_path.rsplit("/", 1)[0]
        for bkey in sorted(blocked_keys):
            p = bkey[1]
            if p == blocked_path or bkey in vectors:
                continue
            if parent and not p.startswith(parent + "/"):
                continue
            reason = ("同目录 {} 已经 {} {} 间接访问成功（HTTP {}），而 {} 仍被拦 —— "
                      "用同一向量复核".format(blocked_path, v["method"], v["path"],
                                         v["status"], p))
            cands.append((20, p, "经 {} {} 复核 {}".format(v["method"], v["path"], p),
                          reason))

    # 已有明文凭据泄露时建议重测 401/403 端点
    auth_blocked = [e for e in blocked_entries
                    if set(e["status_counts"]) & {401, 403}]
    auth_blocked.sort(key=lambda e: (e["path"], e["method"]))
    for disc in sorted(extras["cred_disclosures"], key=lambda d: (d["path"], d["record"])):
        if not auth_blocked:
            break
        b = auth_blocked[0]
        materials = "、".join(disc["materials"][:3])
        reason = ("{} 返回 200 且正文出现 {} → 已有凭据材料，"
                  "建议用它构造凭据重测仍被拦的 {}"
                  .format(disc["path"], materials, b["path"]))
        cands.append((22, b["path"],
                      "用泄露材料重测 {} {}".format(b["method"], b["path"]), reason))

    # 含服务端错误提示的 blocked 端点
    err_entries = [e for e in blocked_entries
                   if e["error_msgs"]
                   and set(e["status_counts"]) & {400, 403, 429, 500, 502, 503, 504}]
    err_entries.sort(key=lambda e: (0 if 403 in e["status_counts"] else 1,
                                    e["path"], e["method"]))
    if err_entries:
        e = err_entries[0]
        err = e["error_msgs"][0]
        reason = ("{} 返回 HTTP {}，响应提示「{}」→ {}"
                  .format(e["path"], _fmt_statuses(e), err, _err_advice(err)))
        cands.append((25, e["path"],
                      "补齐条件后重测 {} {}（{}）".format(e["method"], e["path"],
                                                  _err_advice(err)), reason))

    # 授权后 404（同类仅提示 1 条）
    gap_404 = [e for e in sorted(blocked_entries, key=lambda x: (x["path"], x["method"]))
               if 404 in set(e["status_counts"]) and (set(e["status_counts"]) & {401, 403})]
    if gap_404:
        e = gap_404[0]
        reason = ("{}：无令牌时 401、带令牌后 404 —— "
                  "对象可能不存在，也可能是隐藏端点；先确认有效对象 ID 或换方法/路径变体"
                  .format(e["path"]))
        cands.append((24, e["path"],
                      "确认对象是否存在后重测 {} {}".format(e["method"], e["path"]),
                      reason))

    # 404 缺口
    for entry, kind in untested_items:
        if kind != "gap":
            continue
        reason = ("{} 只测到 404（可能是路径不存在，也可能是隐藏端点）→ "
                  "换方法/路径变体再探".format(entry["path"]))
        cands.append((28, entry["path"],
                      "换方法或变体再探 {}".format(entry["path"]), reason))

    # 超时或报错的 blocked 端点
    for e in sorted(blocked_entries, key=lambda x: (x["path"], x["method"])):
        if e["errors"] or e["unknown"]:
            reason = "{}：工具报错/超时/无状态码，未拿到有效响应 → 重试并记录".format(
                e["path"])
            cands.append((30, e["path"],
                          "重试 {} {}".format(e["method"], e["path"]), reason))

    # 被校验器拒绝的 finding
    for rec in [r for r in records
                if r.get("event") == "validation" and r.get("verdict") == "reject"]:
        fid = rec.get("finding_id")
        reason = "校验器 reject：{}".format(rec.get("reason") or "未通过证据链校验")
        cands.append((40, str(fid or "?"),
                      "为 finding {} 补一条对应成功调用，或降级 confidence".format(fid),
                      reason))

    # DOM XSS source/sink 共现但尚未记录为 finding（无额外请求开销，优先级高于未测端点）
    for _p, _r in sorted(_dom_sink_hints(records, found).items()):
        cands.append((5, _p,
                      "把 {} 的 DOM XSS 写成 finding（不必再发请求）".format(_p),
                      "{} 的响应（2xx）里 source（location.hash 等）与 sink"
                      "（innerHTML 等）同记录出现 —— 证据已在审计日志里，"
                      "还没写成 finding".format(_p)))

    # 同 target 取最高优先级后去重、排序、截断
    cands.sort(key=lambda x: (x[0], str(x[1]), x[2]))
    out, seen = [], set()
    for priority, target, action, reason in cands:
        key = str(target)
        if key in seen:
            continue
        seen.add(key)
        out.append({"action": action, "target": key, "reason": reason})
        if len(out) >= MAX_NEXT:
            break
    return out


def build_checklist(audit_records, findings=None) -> dict:
    """从审计记录确定性重建作业清单，畸形输入不抛异常。

    返回含 tested / found / untested / blocked / next / stats 的 dict。
    """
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

    found, leads = _build_found(
        findings if findings is not None else _findings_from_records(records),
        records)
    next_actions = _build_next(buckets["blocked"], untested_items, inv, vectors,
                               extras, records, found)

    stats = {
        "endpoints_known": len(inv),
        "tested": len(tested),
        "untested": len(untested),
        "blocked": len(blocked),
        "findings": len(found),
        # leads 不计入 findings
        "leads": len(leads),
    }
    return {"tested": tested, "found": found, "untested": untested,
            "blocked": blocked, "next": next_actions, "leads": leads,
            "stats": stats}


def _width(text):
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
               for ch in str(text))


def _pad(text, width):
    text = str(text)
    return text + " " * max(0, width - _width(text))


def _clip(text, limit):
    text = " ".join(str(text).split())
    if _width(text) <= limit:
        return text
    out, used = [], 0
    for ch in text:
        w = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if used + w > limit - 1:
            break
        out.append(ch)
        used += w
    return "".join(out) + "…"


def _table(rows, widths):
    lines = []
    for row in rows:
        cells = [_pad(_clip(cell, widths[i]), widths[i])
                 for i, cell in enumerate(row)]
        lines.append("  " + "  ".join(cells).rstrip())
    return lines


def format_checklist(checklist, log_path=""):
    """将清单格式化为终端可读文本（无时间戳/随机值）。"""
    if not isinstance(checklist, dict):
        return "（清单为空）"
    st = checklist.get("stats") or {}
    out = ["═" * 78,
           "  结构化作业清单（WP-14 · 从审计日志确定性重建）",
           "  日志: {}".format(os.path.basename(str(log_path)) or "—"),
           "  统计: 已知端点 {} · 已测 {} · 未测 {} · 受阻 {} · 发现 {}".format(
               st.get("endpoints_known", 0), st.get("tested", 0),
               st.get("untested", 0), st.get("blocked", 0),
               st.get("findings", 0)),
           "═" * 78]

    tested = checklist.get("tested") or []
    out += ["", "[已测 tested] {} 条".format(len(tested))]
    if tested:
        rows = [("方法", "路径", "状态", "次数", "结论")]
        for item in tested:
            rows.append((item.get("method", "?"), item.get("path", "?"),
                         item.get("status", "—"), item.get("count", 0),
                         item.get("conclusion", "")))
        out += _table(rows, (7, 40, 6, 6, 58))
    else:
        out.append("  （无：本轮没有任何 2xx/3xx 响应）")

    found = checklist.get("found") or []
    out += ["", "[发现 found] {} 条".format(len(found))]
    if found:
        rows = [("id", "target", "severity", "confidence", "evidence_ref")]
        for item in found:
            rows.append((item.get("id", "?"), item.get("target", ""),
                         item.get("severity", "—"),
                         item.get("confidence", "—"),
                         item.get("evidence_ref", "—")))
        out += _table(rows, (16, 46, 10, 14, 30))
    else:
        out.append("  （无）")

    untested = checklist.get("untested") or []
    out += ["", "[未测 untested] {} 条  ← 核心".format(len(untested))]
    if untested:
        rows = [("路径", "来源", "说明")]
        for item in untested:
            rows.append((item.get("path", "?"), item.get("source", "?"),
                         item.get("why", "")))
        out += _table(rows, (44, 14, 66))
    else:
        out.append("  （无：所有已知端点都有过请求记录）")

    blocked = checklist.get("blocked") or []
    out += ["", "[受阻 blocked] {} 条  ← 被拦 ≠ 测完".format(len(blocked))]
    if blocked:
        rows = [("路径", "原因")]
        for item in blocked:
            rows.append((item.get("path", "?"), item.get("reason", "")))
        out += _table(rows, (34, 84))
    else:
        out.append("  （无）")

    nexts = checklist.get("next") or []
    out += ["", "[下一步 next] {} 条  ← 每条都有据可引".format(len(nexts))]
    if nexts:
        for i, item in enumerate(nexts, 1):
            out.append("  {}. {}".format(i, item.get("action", "")))
            out.append("     目标: {}".format(item.get("target", "")))
            out.append("     理由: {}".format(item.get("reason", "")))
    else:
        out.append("  （无）")
    return "\n".join(out)


def _read_log(path):
    records = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if isinstance(rec, dict):
                records.append(rec)
    return records


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in argv
    argv = [a for a in argv if a != "--json"]
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print("用法: python3 mvp/checklist.py <审计日志.jsonl> [--json]")
        return 2
    path = argv[0]
    if not os.path.isfile(path):
        print("✗ 找不到日志: {}".format(path), file=sys.stderr)
        return 1
    checklist = build_checklist(_read_log(path))
    if as_json:
        print(json.dumps(checklist, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(format_checklist(checklist, path))
    return 0


# 上下文注入用覆盖简报
def coverage_brief(records, max_items=10, max_chars=900, use_tactics=True,
                   use_bypass=True):
    """将当前覆盖缺口压缩为不超过 max_chars 的上下文提示，无缺口返回空串。"""
    try:
        c = build_checklist(records)
    except Exception:
        return ""
    st = c.get("stats") or {}
    untested = c.get("untested") or []
    blocked = c.get("blocked") or []
    nxt = c.get("next") or []

    if not untested and not blocked and not nxt:
        return ""

    def _paths(items, key="path"):
        out, seen = [], set()
        for it in items:
            v = (it.get(key) or "").strip()
            if v and v not in seen:
                seen.add(v)
                out.append(v)
        return out

    def _short_reason(r):
        r = (r or "").strip()
        if not r:
            return ""
        for sep in ("；", ";"):
            if sep in r:
                return r.split(sep)[0].strip()
        return r[:36]

    lines = ["[作业进度盘点] 已知端点 %s · 已测 %s · 未测 %s · 受阻 %s"
             % (st.get("endpoints_known", "?"), st.get("tested", "?"),
                st.get("untested", "?"), st.get("blocked", "?"))]

    batch = nxt[:5]
    if batch:
        lines.append("下一批（按顺序测；可一轮内几条一起发；"
                     "写端点见条目标注，真·批量取数/高并发按 §6.7 先问；"
                     "若正在坐实已发现的真实漏洞，先做完再回来）：")
        for i, it in enumerate(batch, 1):
            a = (it.get("action") or "").strip()
            r = _short_reason(it.get("reason"))
            if not a:
                continue
            if len(a) > ACTION_CAP:
                a = a[:ACTION_CAP] + "…"
            lines.append("%d. %s%s" % (i, a, "（%s）" % r if r else ""))

    _hr = []
    for _u in untested:
        _m = re.search(r"（([A-Z]+)）", str(_u.get("why") or ""))
        if not _m or _m.group(1) not in WRITE_METHODS:
            continue
        _up = str(_u.get("path") or "")
        if _up and _HIGH_RISK_WRITE_RE.search(_up):
            _hr.append(_up)
    if _hr:
        lines.append("需人工决定（副作用即结果，证明＝执行）：%s"
                     % " ".join(_hr[:max_items]))

    bp = _paths(blocked)
    if bp:
        _sp = {}
        if use_bypass and _tactics is not None:
            for _e in blocked:
                for _code in _blocked_statuses(_e.get("reason")):
                    if _code in (401, 403, 405):
                        _sp.setdefault(_code, []).append(_e.get("path") or "")
        _hints = []
        for _code in (403, 401, 405):
            _bp = _sp.get(_code)
            if not _bp:
                continue
            _hint = (_tactics.probe_bypass_any(_code, _bp)
                     if _tactics else "")
            if _hint:
                _hints.append(_hint)
        lines.append("受阻（%d）%s" % (len(bp), " · " + " / ".join(
            "%d×%d" % (_c, len(_sp[_c])) for _c in (403, 401, 405) if _c in _sp)
            if _sp else ""))
        lines.append("※ 受阻 = 被拦（401/403/405），**不等于测完**。")
        for _h in _hints:
            lines.append(_h)
        shown = bp[:max_items]
        lines.append("路径样例：%s%s"
                     % (" ".join(shown),
                        "" if len(bp) <= max_items else " …"))
    up = _paths(untested)
    if up:
        in_batch = {(it.get("target") or "").strip() for it in batch}
        rest = [p for p in up if p not in in_batch]
        if rest:
            lines.append("清单里还有 %d 条未测（先测完上面这批，不必现在全记）：%s%s"
                         % (len(rest), " ".join(rest[:max_items]),
                            "" if len(rest) <= max_items else " …"))

    if not nxt:
        lines.append("建议：收尾前优先处理未测项；受阻项先换方法/带令牌再判失败。")

    txt = "\n".join(lines)
    if len(txt) > max_chars:
        txt = txt[:max_chars - 1] + "…"
    return txt


if __name__ == "__main__":
    sys.exit(main())
