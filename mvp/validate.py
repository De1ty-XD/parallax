#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""输出证据链校验器：校验 finding 的置信度取值、技术编号白名单与审计日志证据匹配。

仅读证据不联网、不修改输入；任何畸形输入均返回 reject 而不抛异常。
"""
import hashlib
import importlib
import json
import os
import re
import sqlite3
import urllib.parse
from collections.abc import Iterable, Mapping

# 取值域与理由常量
VERDICT_ACCEPT = "accept"
VERDICT_REJECT = "reject"

CONFIDENCE_VALUES = ("confirmed", "likely", "speculative")

REASON_NO_EVIDENCE = "标为 confirmed 但审计日志无对应成功调用"
REASON_BAD_TECHNIQUE = "技术编号不存在: {}"
REASON_BAD_CONFIDENCE = "confidence 取值非法"
REASON_NOT_MAPPING = "finding 不是 dict"
REASON_INTERNAL = "校验器内部错误: {}"

# 理由中内嵌输入长度上限
MAX_SUBJECT = 120
# 参与匹配的单个字段上限
MAX_MATCH_TEXT = 4000

def _default_kb_path():
    env_dir = os.environ.get("PARALLAX_KB_DIR")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if env_dir:
        return os.path.abspath(os.path.join(env_dir, "kb.sqlite"))
    local = os.path.join(root, "kb", "kb.sqlite")
    parent = os.path.join(os.path.dirname(root), "kb", "kb.sqlite")
    if not os.path.isfile(local) and os.path.isfile(parent):
        return os.path.abspath(parent)
    return os.path.abspath(local)


KB_PATH = os.environ.get("KB_PATH") or _default_kb_path()

# 视为工具调用的事件名；缺 event 字段时宽松保留，显式非调用事件排除。
CALL_EVENT = "tool_call"

_TARGET_KEYS = ("url", "target", "targets", "host", "hostname", "domain",
                "endpoint", "uri", "path", "address")
_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]{},;]+", re.I)
# 不包含逗号/分号，避免散文列举粘连。
_PATH_RE = re.compile(r"/[A-Za-z0-9._~%!$&'()*+=:@\-/]{0,300}")
_PATH_TRIM = ",.;:!?)]}\"'>、，。；：！？）】》""''"
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b", re.I)
_HOST_RE = re.compile(r"\b(?:[a-z0-9_-]{1,63}\.)+[a-z]{2,24}(?::\d{1,5})?\b"
                      r"|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b", re.I)
# args 被截断时用于正则兜底提取字段
_FIELD_RE = lambda name: re.compile(r'"' + name + r'"\s*:\s*"([^"]{0,600})"')

# 技术编号白名单（只读懒加载）
_TECH_CACHE = None          # set[str] 或 None
_TECH_ERROR = ""


def _load_technique_ids():
    """只读加载 attack_technique.id 白名单，失败返回 (None, 原因)。"""
    global _TECH_CACHE, _TECH_ERROR
    if _TECH_CACHE is not None or _TECH_ERROR:
        return _TECH_CACHE, _TECH_ERROR
    conn = None
    try:
        if not os.path.isfile(KB_PATH):
            raise sqlite3.OperationalError("知识库文件不存在: {}".format(KB_PATH))
        uri = "file:{}?mode=ro".format(urllib.parse.quote(KB_PATH))
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        except sqlite3.Error:
            # 兜底连接前确认文件存在，避免 sqlite3.connect 创建空库。
            conn = sqlite3.connect(KB_PATH, timeout=3.0)
        rows = conn.execute("SELECT id FROM attack_technique").fetchall()
        ids = set()
        for (tid,) in rows:
            if isinstance(tid, str) and tid.strip():
                ids.add(tid.strip().upper())
        if not ids:
            raise sqlite3.DatabaseError("attack_technique 表为空")
        _TECH_CACHE = ids
        return _TECH_CACHE, ""
    except Exception as exc:                                  # 库缺失、被锁或表不存在
        _TECH_ERROR = _safe_text("{}.{}".format(type(exc).__name__, exc), 80)
        return None, _TECH_ERROR
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def technique_count():
    """返回知识库技术编号白名单条目数（不可用时返回 0）。"""
    ids, _ = _load_technique_ids()
    return len(ids) if ids else 0


# 输入消毒与类型守卫
def _safe_text(value, limit=MAX_SUBJECT):
    """将任意对象消毒为可安全打印与落盘的短字符串，不抛异常。"""
    try:
        s = value if isinstance(value, str) else str(value)
    except Exception:
        try:
            s = object.__repr__(value)
        except Exception:
            return "<不可表示>"
    s = " ".join("".join(ch if ch.isprintable() else " " for ch in s[:limit * 4]).split())
    if not s and value not in ("", None):
        try:
            alt = ascii(value)
        except Exception:
            alt = "<不可打印>"
        alt = "".join(ch if ch.isprintable() else " " for ch in alt[:limit * 2])
        s = " ".join(alt.split())[:limit] or "<不可打印>"
    return (s[:limit] + "…") if len(s) > limit else s


def _safe_str(value, limit=MAX_MATCH_TEXT):
    """提取长度受控的 str，非字符串返回空串。"""
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")[:limit]
    try:
        return str(value)[:limit]
    except Exception:
        return ""


def _is_ok(value):
    """判断审计 ok 字段：仅明确成功为 True（字符串 'false' 视为失败）。"""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "ok", "success")
    if isinstance(value, (int, float)):
        return value == 1
    try:
        return bool(value)
    except Exception:
        return False


def _iter_records(audit_records):
    """将 audit_records 归一化为可迭代记录序列，畸形输入返回空序列。"""
    if isinstance(audit_records, (list, tuple)):
        return list(audit_records)
    if isinstance(audit_records, (str, bytes, bytearray)):
        # 兼容 JSON 文本形式的审计日志
        text = _safe_str(audit_records, 200000)
        try:
            parsed = json.loads(text)
        except Exception:
            return []
        return list(parsed) if isinstance(parsed, list) else []
    if isinstance(audit_records, Mapping):
        return []                                            # 拒绝单条 dict 冒充列表
    if isinstance(audit_records, Iterable):
        try:
            return list(audit_records)
        except Exception:
            return []
    return []


def _norm_confidence(value):
    """归一化置信度为 'confirmed' / 'likely' / 'speculative'，非法返回 None。"""
    if not isinstance(value, str):
        return None
    v = value.strip().lower()
    return v if v in CONFIDENCE_VALUES else None


# target 匹配
def _clean_path_token(path):
    """剥离路径 token 末尾的散文标点。"""
    return _safe_str(path, 600).strip().rstrip(_PATH_TRIM)


def _norm_path(path):
    p = _clean_path_token(path).lower().split("?", 1)[0].split("#", 1)[0]
    while len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p


def _path_match(declared, actual):
    """相等或实际路径位于声明路径更深层时匹配（根路径 '/' 仅精确匹配）。"""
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
    """将 finding.target 解析为匹配结构（先提 URL 与路径再匹配裸主机）。"""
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
    """提取审计记录的请求侧落点（args/target/url/host 与 final_url）；响应正文不参与 URL 匹配。"""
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
    sur["text"] = ptext                                        # 请求侧文本（不含响应正文）
    sur["text_full"] = _safe_str(" ".join(primary + extra), MAX_MATCH_TEXT).lower()
    if not sur["method"]:
        m = _METHOD_RE.search(ptext[:200])
        if m:
            sur["method"] = m.group(1).upper()

    urls = _URL_RE.findall(ptext)
    for name in ("url", "target", "endpoint", "uri", "host"):
        m = _FIELD_RE(name).search(ptext)                    # args 截断兜底
        if m:
            urls.append(m.group(1))
    if head:
        for name in ("final_url",):
            m = _FIELD_RE(name).search(head.lower())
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
    if not hosts:                                            # 纯主机/IP 目标
        for chunk in primary:
            if _HOST_RE.fullmatch(chunk.strip()):
                hosts.append(chunk.strip())
        if not hosts:
            m = _HOST_RE.search(ptext)
            if m:
                hosts.append(m.group(0))
    if not paths:
        paths = [_clean_path_token(p) for p in _PATH_RE.findall(ptext)]
        paths = [p for p in paths if p]

    sur["host"] = hosts[0] if hosts else ""
    sur["path"] = paths[0] if paths else ""
    sur["hosts"] = hosts
    sur["paths"] = paths
    return sur


def _substring_hit(ft, sur):
    """仅对纯资产名（不含主机/路径形态）允许整串在工具输出中匹配。"""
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
    require_text = (not need_host) and (not pending)           # 纯资产名仅走整串匹配

    for rec in _iter_records(audit_records):
        try:
            if not isinstance(rec, Mapping):
                continue
            ev = rec.get("event")
            if isinstance(ev, str) and ev.strip().lower() != CALL_EVENT:
                continue                                     # 排除非调用事件
            if not _is_ok(rec.get("ok")):
                continue
            sur = _call_surfaces(rec)
            if hint and sur["tool"] and sur["tool"].lower() != hint:
                continue
            if ft["method"] and sur["method"] and ft["method"] != sur["method"]:
                continue                                     # 排除方法不符的调用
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
            continue                                         # 隔离单条畸形记录
    return None


def _has_successful_call(target, audit_records, tool_hint=""):
    """布尔封装：是否存在匹配的成功工具调用。"""
    return _find_successful_call(target, audit_records, tool_hint) is not None


# 审计事件写入
_AUDIT_MOD = None
_AUDIT_TRIED = False


def _audit_module():
    """查找已导入的 mvp/audit.py 模块。"""
    global _AUDIT_MOD, _AUDIT_TRIED
    if _AUDIT_TRIED:
        return _AUDIT_MOD
    _AUDIT_TRIED = True
    for name in ("audit", "mvp.audit"):
        try:
            mod = importlib.import_module(name)
        except Exception:
            continue
        if hasattr(mod, "log"):
            _AUDIT_MOD = mod
            break
    return _AUDIT_MOD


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


def _audit_validation(finding, verdict, reason):
    """将校验结论追加进审计日志；audit 未初始化或失败时静默跳过。"""
    try:
        mod = _audit_module()
        if mod is None:
            return
        if getattr(mod, "LOG_PATH", None) is None:
            return                                           # audit 未初始化时不创建文件
        fid = _finding_id(finding) if isinstance(finding, Mapping) else "f-invalid"
        mod.log("validation", finding_id=fid, verdict=verdict, reason=reason)
    except Exception:
        pass


def validate_finding(finding: dict, audit_records: list[dict]) -> tuple[str, str]:
    """校验单条 finding，返回 ("accept", "") 或 ("reject", "<原因>")，不抛异常。"""
    try:
        if not isinstance(finding, Mapping):
            return _reject(REASON_NOT_MAPPING, None)

        # 校验 confidence 取值
        conf = _norm_confidence(finding.get("confidence"))
        if conf is None:
            return _reject(REASON_BAD_CONFIDENCE, finding)

        # 校验 technique 白名单
        tech_raw = finding.get("technique")
        tech = _safe_str(tech_raw, 200).strip().upper()
        ids, kb_err = _load_technique_ids()
        if ids is None:
            return _reject(REASON_BAD_TECHNIQUE.format(_safe_text(tech_raw))
                           + "（知识库不可用，无法确认: {}）".format(kb_err), finding)
        if not tech or tech not in ids:
            return _reject(REASON_BAD_TECHNIQUE.format(_safe_text(tech_raw)), finding)

        # 校验审计证据链
        if conf == "confirmed":
            if not _has_successful_call(finding.get("target"), audit_records,
                                        finding.get("tool")):
                return _reject(REASON_NO_EVIDENCE, finding)

        return _finish(VERDICT_ACCEPT, "", finding)
    except Exception as exc:                                 # 内部异常按 reject 返回
        try:
            return _reject(REASON_INTERNAL.format(
                _safe_text("{}: {}".format(type(exc).__name__, exc), 80)),
                finding if isinstance(finding, Mapping) else None)
        except Exception:
            return (VERDICT_REJECT, REASON_INTERNAL.format("unknown"))


def validate_answer(text: str, audit_records: list[dict]) -> list[dict]:
    """从最终回答提取 findings 并逐条校验，不抛异常。"""
    results = []
    try:
        for finding in _extract_findings(text):
            verdict, reason = validate_finding(finding, audit_records)
            results.append({"finding": finding, "verdict": verdict, "reason": reason})
    except Exception:
        return results
    return results


def _finish(verdict, reason, finding):
    _audit_validation(finding, verdict, reason)
    return (verdict, reason)


def _reject(reason, finding):
    return _finish(VERDICT_REJECT, reason, finding)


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

# 仅修补延伸至文本末尾的未闭合围栏。
_FENCE_RE = re.compile(r'```(?:json)?[ \t]*\r?\n(.*?)(?:(?P<closed>\r?\n```)|\Z)', re.S)


def _repair_truncated_json(text):
    """修补文本末尾未闭合的 ```json 围栏块（最多补 4 层括号）；失败原样返回。"""
    if not isinstance(text, str) or "```" not in text:
        return text

    def _fix(m):
        if m.group("closed") is not None:
            return m.group(0)                          # 已闭合围栏不当作截断修补
        body = m.group(1)
        if not body or not body.lstrip().startswith(("{", "[")):
            return m.group(0)
        try:
            json.loads(body)
            return m.group(0)                          # 已完整则原样返回
        except Exception:
            pass
        # 剥除残行后仍须满足 finding 特征。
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
        if not core:
            return m.group(0)
        # 截断在未闭合字符串内时放弃修补
        if core.count('"') % 2:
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
    text = text[:4_000_000]
    # 先修补末尾未闭合围栏块再抽取，避免截断丢条。
    text = _repair_truncated_json(text)
    decoder = json.JSONDecoder()
    seen = set()
    last_end = 0
    positions = [m.start() for m in _JSON_START_RE.finditer(text)][:20000]
    for pos in positions:
        if pos < last_end:
            continue                                          # 跳过已收集 finding 内部的嵌套对象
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


def find_evidence(finding: dict, audit_records: list[dict]) -> dict | None:
    """找出支撑 finding 的原始审计记录对象，不抛异常。"""
    try:
        if not isinstance(finding, Mapping):
            return None
        rec = _find_successful_call(finding.get("target"), audit_records, finding.get("tool"))
        return rec if isinstance(rec, Mapping) else None
    except Exception:
        return None
