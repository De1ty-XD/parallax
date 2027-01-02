#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""结构化 finding 抽取与审计证据链核验（纯函数，无网络、无 SQLite I/O）。"""
from collections.abc import Iterable, Mapping
import hashlib, json, re, urllib.parse

VERDICT_ACCEPT, VERDICT_REJECT = "accept", "reject"
CONFIDENCE_VALUES = ("confirmed", "likely", "speculative")
REASON_NO_EVIDENCE = "标为 confirmed 但审计日志无对应成功调用"
REASON_BAD_TECHNIQUE = "技术编号不存在: {}"
REASON_BAD_CONFIDENCE = "confidence 取值非法"
REASON_NOT_MAPPING = "finding 不是 dict"
REASON_INTERNAL = "校验器内部错误: {}"
MAX_SUBJECT, MAX_MATCH_TEXT, CALL_EVENT = 120, 4000, "tool_call"

_MITRE_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.I)
_TARGET_KEYS = ("url", "target", "targets", "host", "hostname", "domain", "endpoint", "uri", "path", "address")
_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]{},;]+", re.I)
_PATH_RE = re.compile(r"/[A-Za-z0-9._~%!$&'()*+=:@\-/]{0,300}")
_PATH_TRIM = ",.;:!?)]}\"'>、，。；：！？）】》\"\"''"
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b", re.I)
_HOST_RE = re.compile(r"\b(?:[a-z0-9_-]{1,63}\.)+[a-z]{2,24}(?::\d{1,5})?\b|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b", re.I)
_FIELD_RES = {k: re.compile(r'"' + k + r'"\s*:\s*"([^"]{0,600})"') for k in ("url", "target", "endpoint", "uri", "host", "final_url")}
_JSON_START_RE = re.compile(r'\{\s*"')
_FENCE_RE = re.compile(r"```(?:json)?[ \t]*\r?\n(.*?)(?:(?P<closed>\r?\n```)|\Z)", re.S)
_TAIL_ENDINGS = (",", '"', "}", "]", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "e", "l")


def _safe_text(value, limit=MAX_SUBJECT):
    try:
        s = value if isinstance(value, str) else str(value)
    except Exception:
        return "<不可表示>"
    s = " ".join("".join(ch if ch.isprintable() else " " for ch in s[:limit * 4]).split())
    return (s[:limit] + "…") if len(s) > limit else s


def _safe_str(value, limit=MAX_MATCH_TEXT):
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")[:limit]
    try:
        return str(value)[:limit]
    except Exception:
        return ""


def _is_ok(value):
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "ok", "success")
    return (value == 1) if isinstance(value, (int, float)) else bool(value)


def _iter_records(audit_records):
    if isinstance(audit_records, (list, tuple)):
        return list(audit_records)
    if isinstance(audit_records, (str, bytes, bytearray)):
        try:
            parsed = json.loads(_safe_str(audit_records, 200000))
        except Exception:
            return []
        return list(parsed) if isinstance(parsed, list) else []
    if isinstance(audit_records, Mapping):
        return []
    if isinstance(audit_records, Iterable):
        try:
            return list(audit_records)
        except Exception:
            return []
    return []


def _norm_path(path):
    p = _safe_str(path, 600).strip().rstrip(_PATH_TRIM).lower().split("?", 1)[0].split("#", 1)[0]
    return p.rstrip("/") or "/" if len(p) > 1 else p


def _path_match(declared, actual):
    a, b = _norm_path(declared), _norm_path(actual)
    return True if a == b else bool(a and b and b.startswith(a) and len(b) > len(a) and b[len(a)] in "/?&#")


def _split_host(host):
    h = _safe_str(host, 300).strip().lower()
    h = h if (h.startswith("[") and "]" in h) else h.rstrip(".")
    if ":" in h and not h.startswith("["):
        name, _, port = h.rpartition(":")
        if port.isdigit():
            return h, name, port
    return h, h, ""


def _host_match(a, b):
    ha, na, pa = _split_host(a)
    hb, nb, pb = _split_host(b)
    return bool(ha and hb) and (ha == hb or (na == nb and (pa == pb if (pa and pb) else True)))


def _host_of_url(url):
    try:
        pr = urllib.parse.urlparse(_safe_str(url, 2000).strip())
        host = (pr.hostname or "").lower()
        return (f"{host}:{pr.port}" if pr.port else host) if host else ""
    except Exception:
        return ""


def _parse_finding_target(raw):
    out = {"host": "", "paths": [], "host_only": False, "method": "", "text": ""}
    if not isinstance(raw, str) or not raw.strip():
        return out
    low = _safe_str(raw, MAX_MATCH_TEXT).strip().lower()
    out["text"] = low
    if m := _METHOD_RE.match(low):
        out["method"] = m.group(1).upper()
    urls = _URL_RE.findall(low)
    rest = low
    for u in urls:
        if (host := _host_of_url(u)) and not out["host"]:
            out["host"] = host
        try:
            out["paths"].append(urllib.parse.urlparse(u).path or "/")
        except Exception:
            out["paths"].append("/")
        rest = rest.replace(u, " ")
    if urls and not any(p and p != "/" for p in out["paths"]):
        out["host_only"] = True
    for p in _PATH_RE.findall(rest):
        out["paths"].append(_safe_str(p, 600).strip().rstrip(_PATH_TRIM))
        rest = rest.replace(p, " ")
    if not urls and not out["host"] and (hm := _HOST_RE.search(rest)):
        out["host"] = hm.group(0)
    out["paths"] = [p for p in out["paths"] if p]
    return out


def _call_surfaces(rec):
    tool = rec.get("tool")
    sur = {"tool": tool.strip().lower() if isinstance(tool, str) else "", "method": "", "host": "", "path": "", "text": "", "hosts": [], "paths": []}
    primary, args = [], rec.get("args")
    if isinstance(args, Mapping):
        for k in _TARGET_KEYS:
            v = args.get(k)
            primary.extend([v] if isinstance(v, str) else ([x for x in v if isinstance(x, str)] if isinstance(v, (list, tuple)) else []))
        if isinstance(m := args.get("method"), str):
            sur["method"] = m.strip().upper()
    elif isinstance(args, str):
        primary.append(args)
    elif args is not None:
        primary.append(_safe_str(args, 500))
    primary.extend(v for k in ("target", "url", "host") if isinstance(v := rec.get(k), str))
    head = _safe_str(rec.get("result_head"), MAX_MATCH_TEXT) if isinstance(rec.get("result_head"), str) else ""
    if not sur["method"] and isinstance(rm := rec.get("method"), str):
        sur["method"] = rm.strip().upper()
    ptext = _safe_str(" ".join(primary), MAX_MATCH_TEXT).lower()
    sur["text"], sur["text_full"] = ptext, _safe_str(" ".join(primary + ([head] if head else [])), MAX_MATCH_TEXT).lower()
    if not sur["method"] and (mm := _METHOD_RE.search(ptext[:200])):
        sur["method"] = mm.group(1).upper()
    urls = _URL_RE.findall(ptext) + [m.group(1) for k in ("url", "target", "endpoint", "uri", "host") if (m := _FIELD_RES[k].search(ptext))]
    if head and (fm := _FIELD_RES["final_url"].search(head.lower())):
        urls.append(fm.group(1))
    hosts, paths = [], []
    for u in urls:
        if h := _host_of_url(u):
            hosts.append(h)
        if "/" in u:
            try:
                paths.append(urllib.parse.urlparse(u).path or "/")
            except Exception:
                paths.append("/")
    if not hosts:
        hosts = [c.strip() for c in primary if _HOST_RE.fullmatch(c.strip())]
        if not hosts and (hm := _HOST_RE.search(ptext)):
            hosts = [hm.group(0)]
    if not paths:
        paths = [cp for p in _PATH_RE.findall(ptext) if (cp := _safe_str(p, 600).strip().rstrip(_PATH_TRIM))]
    sur.update(host=hosts[0] if hosts else "", path=paths[0] if paths else "", hosts=hosts, paths=paths)
    return sur


def _substring_hit(ft, sur):
    if ft["host"] or len(text := ft["text"]) < 4:
        return False
    return text in (sur["text"] if (text.startswith("/") or "://" in text or bool(ft["method"])) else sur.get("text_full", sur["text"]))


def _find_successful_call(target, audit_records, tool_hint=""):
    ft = _parse_finding_target(target)
    hint = tool_hint.strip().lower() if isinstance(tool_hint, str) else ""
    need_host = bool(ft["host"])
    pending = [] if ft["host_only"] else [np for p in ft["paths"] if (np := _norm_path(p))]
    require_text = (not need_host) and (not pending)
    for rec in _iter_records(audit_records):
        try:
            if not isinstance(rec, Mapping) or not _is_ok(rec.get("ok")):
                continue
            if isinstance(ev := rec.get("event"), str) and ev.strip().lower() != CALL_EVENT:
                continue
            sur = _call_surfaces(rec)
            if (hint and sur["tool"] and sur["tool"].lower() != hint) or (ft["method"] and sur["method"] and ft["method"] != sur["method"]):
                continue
            hosts = sur.get("hosts") or ([sur["host"]] if sur["host"] else [])
            if need_host and not any(_host_match(ft["host"], h) for h in hosts):
                continue
            if require_text:
                if _substring_hit(ft, sur):
                    return rec
                continue
            if _substring_hit(ft, sur) or not pending:
                return rec
            paths = sur.get("paths") or ([sur["path"]] if sur["path"] else [""])
            pending = [p for p in pending if not any(_path_match(p, c) for c in paths)]
            if not pending:
                return rec
        except Exception:
            continue
    return None


def _has_successful_call(target, audit_records, tool_hint=""):
    return _find_successful_call(target, audit_records, tool_hint) is not None


def _finding_id(finding):
    try:
        if not isinstance(finding, Mapping):
            return "f-unknown"
        if isinstance(own := finding.get("id"), str) and own.strip():
            return _safe_text(own.strip(), 64)
        basis = "|".join(_safe_str(finding.get(k), 200) for k in ("technique", "target", "title", "confidence"))
        return "f-" + hashlib.sha1(basis.encode("utf-8", "replace")).hexdigest()[:12]
    except Exception:
        return "f-unknown"


def validate_finding(finding: dict, audit_records: list[dict]) -> tuple[str, str]:
    try:
        if not isinstance(finding, Mapping):
            return (VERDICT_REJECT, REASON_NOT_MAPPING)
        conf_raw = finding.get("confidence")
        conf = conf_raw.strip().lower() if isinstance(conf_raw, str) and conf_raw.strip().lower() in CONFIDENCE_VALUES else None
        if conf is None:
            return (VERDICT_REJECT, REASON_BAD_CONFIDENCE)
        tech_raw = finding.get("technique")
        tech = _safe_str(tech_raw, 200).strip().upper()
        if not tech or not _MITRE_TECH_RE.match(tech):
            return (VERDICT_REJECT, REASON_BAD_TECHNIQUE.format(_safe_text(tech_raw)))
        if conf == "confirmed" and not _has_successful_call(finding.get("target"), audit_records, finding.get("tool")):
            return (VERDICT_REJECT, REASON_NO_EVIDENCE)
        return (VERDICT_ACCEPT, "")
    except Exception as exc:
        return (VERDICT_REJECT, REASON_INTERNAL.format(_safe_text(f"{type(exc).__name__}: {exc}", 80)))


def _looks_like_finding(obj):
    return (isinstance(obj, Mapping)
            and any(isinstance(obj.get(k), str) and bool(obj.get(k).strip()) for k in ("confidence", "technique"))
            and any(isinstance(obj.get(k), str) and bool(obj.get(k).strip()) for k in ("target", "title", "evidence")))


def _repair_truncated_json(text):
    if not isinstance(text, str) or "```" not in text:
        return text
    def _fix(m):
        body = m.group(1)
        if m.group("closed") is not None or not body or not body.lstrip().startswith(("{", "[")):
            return m.group(0)
        try:
            json.loads(body)
            return m.group(0)
        except Exception:
            pass
        lines = body.rstrip().split("\n")
        while lines and (not lines[-1].strip() or not lines[-1].strip().endswith(_TAIL_ENDINGS)):
            lines.pop()
        core = "\n".join(lines).rstrip().rstrip(",").rstrip()
        if core and (core.count('"') % 2 == 0):
            for n in range(1, 5):
                try:
                    if _looks_like_finding(json.loads(core + ("}" * n))):
                        return "```json\n" + core + ("}" * n) + "\n```"
                except Exception:
                    continue
        return m.group(0)
    return _FENCE_RE.sub(_fix, text)


def _extract_findings(text):
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "replace")
    if not isinstance(text, str) or not text:
        return []
    text = _repair_truncated_json(text[:4_000_000])
    decoder, out, seen, last_end = json.JSONDecoder(), [], set(), 0
    for pos in [m.start() for m in _JSON_START_RE.finditer(text)][:20000]:
        if pos < last_end:
            continue
        try:
            obj, end = decoder.raw_decode(text, pos)
        except Exception:
            continue
        if _looks_like_finding(obj):
            last_end = max(last_end, end)
            if (key := json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)) not in seen:
                seen.add(key)
                out.append(obj)
                if len(out) >= 500:
                    break
    return out
