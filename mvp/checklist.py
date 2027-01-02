#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""结构化作业清单：从审计日志确定性重建已测 / 未测 / 受阻端点状态。"""
from __future__ import annotations
import json, re, urllib.parse
import slot_asserts as _slot_asserts

METHODS, DEFAULT_METHOD, MAX_PATH = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"), "GET", 300
NON_HTTP_TOOLS = frozenset({"run_pathscan", "run_httpx", "run_subfinder", "run_ffuf", "run_arjun", "run_sqlmap", "compute", "task"})
SOURCE_ROUTE, SOURCE_SITEMAP, SOURCE_ROBOTS = "route_dump", "sitemap", "robots"
SOURCE_PATHSCAN, SOURCE_HTTPX, SOURCE_DIRECT = "pathscan", "httpx", "direct_request"
SOURCE_PRIORITY = {SOURCE_ROUTE: 0, SOURCE_SITEMAP: 1, SOURCE_ROBOTS: 2, SOURCE_PATHSCAN: 3, SOURCE_HTTPX: 5, SOURCE_DIRECT: 6}
_ROUTE_LINE_RE = re.compile(r"(?m)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\|\s*(/[^\s|]*)")
_LOC_RE, _ROBOTS_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I), re.compile(r"^\s*(?:Disallow|Allow)\s*:\s*(\S+)", re.I)
_ESC_MAP = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", '"': '"', "\\": "\\", "/": "/"}
_JSON_ESC_RE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|(.|$))", re.S)
_HEAD_SPECS = (("final_url", r'"final_url"\s*:\s*"((?:[^"\\]|\\.){1,600})"', 0), ("content_type", r'"content_type"\s*:\s*"((?:[^"\\]|\\.){1,120})"', 0), ("body_head", r'"body_head"\s*:\s*"(.*)$', re.S))
_ARG_SPECS = (("method", r'"method"\s*:\s*"([A-Za-z]{1,10})"', 0), ("url", r'"url"\s*:\s*"((?:[^"\\]|\\.){1,600})"', 0), ("base_url", r'"base_url"\s*:\s*"((?:[^"\\]|\\.){1,600})"', 0), ("prefix", r'"prefix"\s*:\s*"((?:[^"\\]|\\.){1,300})"', 0))

def _unescape_json_prefix(s: str) -> str:
    return _JSON_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else _ESC_MAP.get(m.group(2), m.group(2)), s)

def _is_ok(v) -> bool:
    return (True if v is None else v) if (v is None or isinstance(v, bool)) else (v.strip().lower() not in ("false", "0", "no", "") if isinstance(v, str) else bool(v))

def _norm_method(value) -> str:
    m = str(value or "").strip().upper()
    return m if m in METHODS else DEFAULT_METHOD

def _norm_path(raw) -> str | None:
    if not isinstance(raw, str) or not (s := raw.strip()):
        return None
    p = (urllib.parse.urlsplit(s).path or "/") if "://" in s else (s.split("?", 1)[0].split("#", 1)[0] or "/")
    p = p if p.startswith("/") else ("/" + p)
    return None if (len(p) > MAX_PATH or any(c in " \t\r\n\"'`" or ord(c) < 0x20 for c in p)) else p

def _decode_result_head(rh):
    if not isinstance(rh, str) or not rh:
        return None
    try:
        return obj if isinstance(obj := json.loads(rh, parse_constant=_slot_asserts._reject_json_constant), dict) else None
    except Exception:
        return None

def _scan_fields(raw: str, specs) -> dict:
    return {k: _unescape_json_prefix(m.group(1)) for k, pat, flags in specs if (m := re.search(pat, raw, flags))}

def _partial_head_fields(rh) -> dict:
    if not isinstance(rh, str) or not rh:
        return {}
    out = _scan_fields(rh, _HEAD_SPECS)
    if isinstance(st := _slot_asserts.extract_audit_status({"result_head": rh}), int) and st >= 0:
        out["status"] = st
    return out

def _parse_args(raw) -> dict:
    if isinstance(raw, dict) or not isinstance(raw, str) or not raw.strip():
        return raw if isinstance(raw, dict) else {}
    try:
        return obj if isinstance(obj := json.loads(raw), dict) else {}
    except Exception:
        return _scan_fields(raw, _ARG_SPECS)

def _status_from(dec, partial, rec):
    rh = rec.get("result_head") if isinstance(rec, dict) and isinstance(rec.get("result_head"), str) else ""
    rh_json = rh.lstrip(" \t\r\n").startswith(("{", "[", '"')) or rh.lstrip().startswith(("{", "[", '"'))
    if isinstance(rec, dict) and ("status" in rec or "status_code" in rec or rh_json):
        return st if (isinstance(st := _slot_asserts.extract_audit_status(rec), int) and st >= 0) else None
    if rh_json:
        return None
    for dv in ((dec.get("status"), dec.get("status_code")) if isinstance(dec, dict) else ()):
        if isinstance(dv, int) and not isinstance(dv, bool) and 100 <= dv <= 599:
            return dv
        if isinstance(dv, str) and dv.strip().isascii() and dv.strip().isdigit() and 100 <= int(dv.strip()) <= 599:
            return int(dv.strip())
    if isinstance(ps := partial.get("status"), int) and not isinstance(ps, bool):
        return ps
    m = (re.search(r'"status_code"\s*:\s*(\d{3})|HTTP/\d(?:\.\d)?\s+(\d{3})', rh)
         or re.match(r"\s*(?:HTTP(?:/\d(?:\.\d)?)?\s+)?(\d{3})\b", rh) or re.search(r"\bstatus\b\s*[:=]\s*(\d{3})\b", rh, re.I))
    return int(next(g for g in m.groups() if g)) if m else None

def _walk_routes(obj, depth=0):
    if depth > 3 or not isinstance(obj, (list, dict)):
        return []
    if isinstance(obj, list):
        return [r for item in obj for r in _walk_routes(item, depth + 1)]
    p = obj.get("p") or obj.get("path") or obj.get("pattern")
    own = [(_norm_method(obj.get("m") or obj.get("method")), p)] if isinstance(p, str) and p.startswith("/") and len(p) <= MAX_PATH else []
    return own + [r for v in obj.values() if isinstance(v, (list, dict)) for r in _walk_routes(v, depth + 1)]

def _harvest_body(body: str, req_path: str):
    cp = (req_path or "").lower()
    if cp.endswith("robots.txt"):
        return [(DEFAULT_METHOD, m.group(1), SOURCE_ROBOTS) for ln in body.splitlines() if (m := _ROBOTS_RE.match(ln))]
    if cp.endswith("sitemap.xml") or "sitemap" in cp:
        return [(DEFAULT_METHOD, u, SOURCE_SITEMAP) for u in (_LOC_RE.findall(body) or [t for t in body.split() if t.startswith("/")])]
    if routes := _ROUTE_LINE_RE.findall(body):
        return [(_norm_method(m), p, SOURCE_ROUTE) for m, p in routes]
    if body.lstrip()[:1] in ("[", "{"):
        try:
            return [(m, p, SOURCE_ROUTE) for m, p in _walk_routes(json.loads(body))]
        except Exception:
            return []
    return []

def build_checklist(audit_records, findings=None) -> dict:
    inv: dict[tuple[str, str], dict] = {}
    def _ep(m, p, src):
        e = inv.setdefault((_norm_method(m), p), {"method": _norm_method(m), "path": p, "sources": set(), "sc": {}, "obs": 0, "err": 0})
        e["sources"].add(src)
        return e
    def _obs(m, p, src, st, error=False):
        e = _ep(m, p, src)
        e["obs"] += 1
        if error or not isinstance(st, int):
            e["err"] += 1
        else:
            e["sc"][st] = e["sc"].get(st, 0) + 1
    for rec in (r for r in (audit_records or ()) if isinstance(r, dict) and r.get("event") == "tool_call"):
        try:
            tool, args, rh = rec.get("tool") or "", _parse_args(rec.get("args")), (rec.get("result_head") if isinstance(rec.get("result_head"), str) else "")
            dec = _decode_result_head(rh)
            if tool == "run_pathscan" or (tool not in NON_HTTP_TOOLS and isinstance(dec, dict) and "hits" in dec):
                for st_s, rows in (dec.get("hits") if isinstance(dec, dict) and isinstance(dec.get("hits"), dict) else {}).items():
                    for r0 in (rows if str(st_s).isdigit() and isinstance(rows, list) else ()):
                        if p := _norm_path(r0[0] if isinstance(r0, (list, tuple)) and r0 else (r0.get("path") if isinstance(r0, dict) else "")):
                            _obs(DEFAULT_METHOD, p, SOURCE_PATHSCAN, int(st_s))
            elif tool == "run_httpx" or (tool not in NON_HTTP_TOOLS and isinstance(dec, dict) and "assets" in dec):
                for it in (dec.get("assets") if isinstance(dec, dict) and isinstance(dec.get("assets"), list) else ()):
                    if isinstance(it, dict) and (p := _norm_path(it.get("url") or it.get("input") or "")):
                        _obs(DEFAULT_METHOD, p, SOURCE_HTTPX, it.get("status") if isinstance(it.get("status"), int) else None, error=not isinstance(it.get("status"), int))
            elif tool not in NON_HTTP_TOOLS and (tool == "http_request" or args.get("url") or rec.get("url") or rec.get("path") or rec.get("target") or rec.get("status") is not None):
                method, path = _norm_method(args.get("method") or rec.get("method")), _norm_path(str(args.get("url") or rec.get("url") or rec.get("target") or rec.get("path") or ""))
                if not path:
                    continue
                partial = _partial_head_fields(rh)
                status, ok = _status_from(dec, partial, rec), _is_ok(rec.get("ok", True))
                body = dec["body_head"] if isinstance(dec, dict) and isinstance(dec.get("body_head"), str) else (partial.get("body_head") or "")
                if isinstance(chain := (dec.get("redirect_chain") if isinstance(dec, dict) else None), list) and chain:
                    m = re.search(r"(\d{3})\s+(\S+)", str(chain[0]))
                    _obs(method, path, SOURCE_DIRECT, int(m.group(1)) if m else None, error=m is None)
                    if fp := _norm_path((dec.get("final_url") if isinstance(dec, dict) else None) or partial.get("final_url") or ""):
                        _obs(method, fp, SOURCE_DIRECT, status, error=(status is None and not ok))
                else:
                    _obs(method, path, SOURCE_DIRECT, status, error=(status is None and not ok))
                if isinstance(status, int) and 200 <= status < 400 and body:
                    for hm, hp, src in _harvest_body(body, path):
                        if np := _norm_path(hp):
                            _ep(hm, np, src)
        except Exception:
            continue
    tested, blocked, untested = [], [], []
    for e in (inv[k] for k in sorted(inv)):
        sts = sorted(e["sc"])
        if e["obs"] == 0:
            src = min(e["sources"], key=lambda s: (SOURCE_PRIORITY.get(s, 99), s)) if e["sources"] else SOURCE_DIRECT
            untested.append({"path": e["path"], "source": src, "why": f"路由转储中出现（{e['method']}）" if src == SOURCE_ROUTE else f"{src} 中发现但尚未请求"})
        elif ok_sts := [s for s in sts if 200 <= s < 400]:
            tested.append({"method": e["method"], "path": e["path"], "status": ok_sts[0], "count": e["obs"], "conclusion": f"已测（HTTP {ok_sts[0]}）"})
        elif not e["err"] and set(sts) <= {404, 410}:
            untested.append({"path": e["path"], "source": SOURCE_DIRECT, "why": "请求只返回 404/410"})
        else:
            blocked.append({"path": e["path"], "reason": f"{e['method']} → HTTP {'/'.join(map(str, sts))}"})
    return {
        "tested": sorted(tested, key=lambda x: (x["path"], x["method"])),
        "untested": sorted(untested, key=lambda x: (x["path"], x["source"], x["why"])),
        "blocked": sorted(blocked, key=lambda x: (x["path"], x["reason"])),
        "stats": {"endpoints_known": len(inv), "tested": len(tested), "untested": len(untested), "blocked": len(blocked)},
    }
