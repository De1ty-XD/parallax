#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""结构化 finding 抽取与审计证据链核验（纯函数，无网络、无 SQLite I/O）。"""
import hashlib
import json
import re
import urllib.parse
from collections.abc import Iterable, Mapping

VERDICT_ACCEPT = "accept"
VERDICT_REJECT = "reject"
CONFIDENCE_VALUES = ("confirmed", "likely", "speculative")

REASON_NO_EVIDENCE = "标为 confirmed 但审计日志无对应成功调用"
REASON_BAD_TECHNIQUE = "技术编号不存在: {}"
REASON_BAD_CONFIDENCE = "confidence 取值非法"
REASON_NOT_MAPPING = "finding 不是 dict"
REASON_INTERNAL = "校验器内部错误: {}"

MAX_SUBJECT = 120
MAX_MATCH_TEXT = 4000
CALL_EVENT = "tool_call"

_MITRE_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.I)
_TARGET_KEYS = ("url", "target", "targets", "host", "hostname", "domain",
                "endpoint", "uri", "path", "address")
_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]{},;]+", re.I)
_PATH_RE = re.compile(r"/[A-Za-z0-9._~%!$&'()*+=:@\-/]{0,300}")
_PATH_TRIM = ",.;:!?)]}\"'>、，。；：！？）】》\"\"''"
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b", re.I)
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9_-]{1,63}\.)+[a-z]{2,24}(?::\d{1,5})?\b"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b",
    re.I,
)
_FIELD_RE = lambda name: re.compile(r'"' + name + r'"\s*:\s*"([^"]{0,600})"')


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
    if isinstance(value, (int, float)):
        return value == 1
    return bool(value)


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


def _norm_confidence(value):
    if not isinstance(value, str):
        return None
    v = value.strip().lower()
    return v if v in CONFIDENCE_VALUES else None


def _clean_path_token(path):
    return _safe_str(path, 600).strip().rstrip(_PATH_TRIM)


def _norm_path(path):
    p = _clean_path_token(path).lower().split("?", 1)[0].split("#", 1)[0]
    while len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p


def _path_match(declared, actual):
    a, b = _norm_path(declared), _norm_path(actual)
    if a == b:
        return True
    if not a or not b or not b.startswith(a):
        return False
    return len(b) > len(a) and b[len(a)] in "/?&#"


def _norm_host(host):
    h = _safe_str(host, 300).strip().lower()
    return h if (h.startswith("[") and "]" in h) else h.rstrip(".")


def _split_host(host):
    h = _norm_host(host)
    if ":" in h and not h.startswith("["):
        name, _, port = h.rpartition(":")
        if port.isdigit():
            return name, port
    return h, ""


def _host_match(a, b):
    a, b = _norm_host(a), _norm_host(b)
    if not a or not b:
        return False
    if a == b:
        return True
    na, pa = _split_host(a)
    nb, pb = _split_host(b)
    return na == nb and (pa == pb if (pa and pb) else True)


def _host_of_url(url):
    try:
        pr = urllib.parse.urlparse(_safe_str(url, 2000).strip())
        host = (pr.hostname or "").lower()
        if not host:
            return ""
        port = pr.port
        return f"{host}:{port}" if port else host
    except Exception:
        return ""


def _parse_finding_target(raw):
    out = {"host": "", "paths": [], "host_only": False, "method": "", "text": ""}
    if not isinstance(raw, str) or not raw.strip():
        return out
    low = _safe_str(raw, MAX_MATCH_TEXT).strip().lower()
    out["text"] = low
    m = _METHOD_RE.match(low)
    if m:
        out["method"] = m.group(1).upper()

    urls = _URL_RE.findall(low)
    for u in urls:
        host = _host_of_url(u)
        if host and not out["host"]:
            out["host"] = host
        try:
            path = urllib.parse.urlparse(u).path or "/"
        except Exception:
            path = "/"
        out["paths"].append(path)
    if urls and not any(p and p != "/" for p in out["paths"]):
        out["host_only"] = True
    rest = low
    for u in urls:
        rest = rest.replace(u, " ")
    for p in _PATH_RE.findall(rest):
        out["paths"].append(_clean_path_token(p))
        rest = rest.replace(p, " ")
    if not urls:
        host = _HOST_RE.search(rest)
        if host and not out["host"]:
            out["host"] = host.group(0)
    out["paths"] = [p for p in out["paths"] if p]
    return out


def _call_surfaces(rec):
    tool = rec.get("tool")
    sur = {"tool": tool.strip().lower() if isinstance(tool, str) else "",
           "method": "", "host": "", "path": "", "text": "", "hosts": [], "paths": []}
    primary, extra = [], []
    args = rec.get("args")
    if isinstance(args, Mapping):
        for key in _TARGET_KEYS:
            val = args.get(key)
            if isinstance(val, str):
                primary.append(val)
            elif isinstance(val, (list, tuple)):
                primary.extend([v for v in val if isinstance(v, str)])
        m = args.get("method")
        if isinstance(m, str):
            sur["method"] = m.strip().upper()
    elif isinstance(args, str):
        primary.append(args)
    elif args is not None:
        primary.append(_safe_str(args, 500))
    for key in ("target", "url", "host"):
        val = rec.get(key)
        if isinstance(val, str):
            primary.append(val)
    head = _safe_str(rec.get("result_head"), MAX_MATCH_TEXT) if isinstance(
        rec.get("result_head"), str) else ""
    if head:
        extra.append(head)
    if not sur["method"]:
        val = rec.get("method")
        if isinstance(val, str):
            sur["method"] = val.strip().upper()

    ptext = _safe_str(" ".join(primary), MAX_MATCH_TEXT).lower()
    sur["text"] = ptext
    sur["text_full"] = _safe_str(" ".join(primary + extra), MAX_MATCH_TEXT).lower()
    if not sur["method"]:
        m = _METHOD_RE.search(ptext[:200])
        if m:
            sur["method"] = m.group(1).upper()

    urls = _URL_RE.findall(ptext)
    for name in ("url", "target", "endpoint", "uri", "host"):
        m = _FIELD_RE(name).search(ptext)
        if m:
            urls.append(m.group(1))
    if head:
        m = _FIELD_RE("final_url").search(head.lower())
        if m:
            urls.append(m.group(1))
    hosts, paths = [], []
    for u in urls:
        h = _host_of_url(u)
        if h:
            hosts.append(h)
        if "/" in u:
            try:
                paths.append(urllib.parse.urlparse(u).path or "/")
            except Exception:
                paths.append("/")
    if not hosts:
        for chunk in primary:
            if _HOST_RE.fullmatch(chunk.strip()):
                hosts.append(chunk.strip())
        if not hosts:
            m = _HOST_RE.search(ptext)
            if m:
                hosts.append(m.group(0))
    if not paths:
        paths = [p for p in (_clean_path_token(p) for p in _PATH_RE.findall(ptext)) if p]

    sur["host"] = hosts[0] if hosts else ""
    sur["path"] = paths[0] if paths else ""
    sur["hosts"] = hosts
    sur["paths"] = paths
    return sur


def _substring_hit(ft, sur):
    if ft["host"]:
        return False
    text = ft["text"]
    if len(text) < 4:
        return False
    pathlike = text.startswith("/") or "://" in text or bool(ft["method"])
    return text in (sur["text"] if pathlike else sur.get("text_full", sur["text"]))


def _find_successful_call(target, audit_records, tool_hint=""):
    """检索首条闭合声明主机/全部端点的 ok=true 工具调用记录。"""
    ft = _parse_finding_target(target)
    hint = tool_hint.strip().lower() if isinstance(tool_hint, str) else ""
    need_host = bool(ft["host"])
    pending = [] if ft["host_only"] else [_norm_path(p) for p in ft["paths"] if _norm_path(p)]
    require_text = (not need_host) and (not pending)

    for rec in _iter_records(audit_records):
        try:
            if not isinstance(rec, Mapping):
                continue
            ev = rec.get("event")
            if isinstance(ev, str) and ev.strip().lower() != CALL_EVENT:
                continue
            if not _is_ok(rec.get("ok")):
                continue
            sur = _call_surfaces(rec)
            if hint and sur["tool"] and sur["tool"].lower() != hint:
                continue
            if ft["method"] and sur["method"] and ft["method"] != sur["method"]:
                continue
            hosts = sur.get("hosts") or ([sur["host"]] if sur["host"] else [])
            if need_host and not any(_host_match(ft["host"], h) for h in hosts):
                continue
            if require_text:
                if _substring_hit(ft, sur):
                    return rec
                continue
            if _substring_hit(ft, sur):
                return rec
            if not pending:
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
    """计算稳定短 finding_id（优先自带 id，否则对关键字段哈希）。"""
    try:
        own = finding.get("id")
        if isinstance(own, str) and own.strip():
            return _safe_text(own.strip(), 64)
        basis = "|".join(_safe_str(finding.get(k), 200) for k in
                         ("technique", "target", "title", "confidence"))
        return "f-" + hashlib.sha1(basis.encode("utf-8", "replace")).hexdigest()[:12]
    except Exception:
        return "f-unknown"


def validate_finding(finding: dict, audit_records: list[dict]) -> tuple[str, str]:
    """校验单条 finding，返回 ("accept", "") 或 ("reject", "<原因>")，不抛异常。"""
    try:
        if not isinstance(finding, Mapping):
            return (VERDICT_REJECT, REASON_NOT_MAPPING)
        conf = _norm_confidence(finding.get("confidence"))
        if conf is None:
            return (VERDICT_REJECT, REASON_BAD_CONFIDENCE)
        tech_raw = finding.get("technique")
        tech = _safe_str(tech_raw, 200).strip().upper()
        if not tech or not _MITRE_TECH_RE.match(tech):
            return (VERDICT_REJECT, REASON_BAD_TECHNIQUE.format(_safe_text(tech_raw)))
        if conf == "confirmed":
            if not _has_successful_call(finding.get("target"), audit_records, finding.get("tool")):
                return (VERDICT_REJECT, REASON_NO_EVIDENCE)
        return (VERDICT_ACCEPT, "")
    except Exception as exc:
        return (VERDICT_REJECT, REASON_INTERNAL.format(
            _safe_text("{}: {}".format(type(exc).__name__, exc), 80)))


def _looks_like_finding(obj):
    """判断 JSON 对象是否具备 finding 字段特征。"""
    if not isinstance(obj, Mapping):
        return False
    has_key = any(isinstance(obj.get(k), str) and bool(obj.get(k).strip())
                  for k in ("confidence", "technique"))
    has_shape = any(isinstance(obj.get(k), str) and bool(obj.get(k).strip())
                    for k in ("target", "title", "evidence"))
    return has_key and has_shape


_JSON_START_RE = re.compile(r'\{\s*"')
_FENCE_RE = re.compile(r'```(?:json)?[ \t]*\r?\n(.*?)(?:(?P<closed>\r?\n```)|\Z)', re.S)


def _repair_truncated_json(text):
    """修补文本末尾未闭合的 ```json 围栏块（最多补 4 层括号）；失败原样返回。"""
    if not isinstance(text, str) or "```" not in text:
        return text

    def _fix(m):
        if m.group("closed") is not None:
            return m.group(0)
        body = m.group(1)
        if not body or not body.lstrip().startswith(("{", "[")):
            return m.group(0)
        try:
            json.loads(body)
            return m.group(0)
        except Exception:
            pass
        lines = body.rstrip().split("\n")
        while lines:
            last = lines[-1].strip()
            if not last or not last.endswith((",", '"', "}", "]", "0", "1", "2",
                                              "3", "4", "5", "6", "7", "8", "9",
                                              "e", "l")):
                lines.pop()
                continue
            break
        core = "\n".join(lines).rstrip().rstrip(",").rstrip()
        if not core or (core.count('"') % 2):
            return m.group(0)
        for n in range(1, 5):
            cand = core + ("}" * n)
            try:
                obj = json.loads(cand)
            except Exception:
                continue
            if _looks_like_finding(obj):
                return "```json\n" + cand + "\n```"
        return m.group(0)

    return _FENCE_RE.sub(_fix, text)


def _extract_findings(text):
    """从回答文本提取 finding 对象（支持围栏块、裸 JSON、数组、包装对象及截断围栏）。"""
    out = []
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8", "replace")
        except Exception:
            return out
    if not isinstance(text, str) or not text:
        return out
    text = _repair_truncated_json(text[:4_000_000])
    decoder = json.JSONDecoder()
    seen = set()
    last_end = 0
    for pos in [m.start() for m in _JSON_START_RE.finditer(text)][:20000]:
        if pos < last_end:
            continue
        try:
            obj, end = decoder.raw_decode(text, pos)
        except Exception:
            continue
        if not _looks_like_finding(obj):
            continue
        try:
            key = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
        except Exception:
            key = None
        if key is not None:
            if key in seen:
                last_end = max(last_end, end)
                continue
            seen.add(key)
        out.append(obj)
        last_end = max(last_end, end)
        if len(out) >= 500:
            break
    return out
