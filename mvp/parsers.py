#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""工具输出聚合与压缩：压掉冗余日志，对结构化文档（JSON 路由表、HTML、配置）做语义压缩。"""
import base64
from contextlib import contextmanager
import json
import os
import re
import threading

if __package__:
    from .http_common import header_value, is_attachment
else:
    from http_common import header_value, is_attachment


def _cap(lst, n):
    """截断并标注被截断的数量。"""
    if len(lst) <= n:
        return lst, 0
    return lst[:n], len(lst) - n


def parse_httpx(stdout: str):
    """将 httpx -json 输出解析为存活资产摘要。"""
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        rows.append({
            "url": d.get("url") or d.get("input"),
            "status": d.get("status_code"),
            "title": (d.get("title") or "")[:80],
            "tech": (d.get("tech") or [])[:6],
            "server": (d.get("webserver") or "")[:40],
            "length": d.get("content_length"),
        })
    shown, dropped = _cap(rows, 40)
    return {"alive_count": len(rows), "assets": shown, "dropped": dropped}


def parse_nuclei(stdout: str, min_severity=("critical", "high", "medium")):
    """将 nuclei -jsonl 输出解析为中高危发现摘要。"""
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    keep = {rank.get(s, 0) for s in min_severity}
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        sev = (d.get("info", {}).get("severity") or "info").lower()
        if rank.get(sev, 0) not in keep:
            continue
        rows.append({
            # 兼容连字符 template-id 与下划线 template_id
            "template": d.get("template-id") or d.get("template_id"),
            "severity": sev,
            "name": (d.get("info", {}).get("name") or "")[:80],
            "matched_at": (d.get("matched-at") or d.get("matched_at")
                           or d.get("host") or d.get("url")),
        })
    shown, dropped = _cap(rows, 25)
    return {"finding_count": len(rows), "findings": shown, "dropped": dropped}


def parse_subfinder(stdout: str):
    hosts = [l.strip() for l in stdout.splitlines() if l.strip()]
    shown, dropped = _cap(hosts, 80)
    return {"subdomain_count": len(hosts), "subdomains": shown, "dropped": dropped}


# ANSI 颜色码
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# dnsx -resp 行格式：example.com [A] [172.66.147.243]
_DNSX_LINE = re.compile(r"^(\S+)\s+\[([A-Za-z0-9]+)\]\s+\[([^\]]+)\]")


def parse_dnsx(stdout: str):
    """解析 dnsx -resp 输出，按主机聚合成 {resolved: [{host, a, aaaa, cname}]}。"""
    text = _ANSI_RE.sub("", stdout or "")
    by_host = {}
    for line in text.splitlines():
        m = _DNSX_LINE.match(line.strip())
        if not m:
            continue
        host, rtype, value = m.group(1), m.group(2).upper(), m.group(3).strip()
        rec = by_host.setdefault(host, {"host": host, "a": [], "aaaa": [],
                                        "cname": []})
        if rtype == "A":
            rec["a"].append(value)
        elif rtype == "AAAA":
            rec["aaaa"].append(value)
        elif rtype in ("CNAME", "ALIAS"):
            rec["cname"].append(value)
    resolved = list(by_host.values())
    shown, dropped = _cap(resolved, 80)
    return {"resolved": shown, "count": len(resolved), "dropped": dropped}


# 单次工具输出预算
RESULT_BUDGET = 2400
BODY_BUDGET = 2000


def _brief_json(obj, budget: int) -> str:
    """将 JSON 对象数组压缩为表头 + 行格式，键名仅输出一次。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if (isinstance(v, list) and len(v) >= 3
                    and all(isinstance(i, dict) for i in v)):
                # 取键并集保序，超预算时先丢末尾非定位列而非尾部行。
                keys = list(dict.fromkeys(
                    kk for r in v if isinstance(r, dict) for kk in r.keys()))
                rest_ = {kk: vv for kk, vv in obj.items() if kk != k}

                def _render(use_keys, _v=v, _rest=rest_, _k=k):
                    h = " | ".join(use_keys)
                    ls = [" | ".join(str(r.get(kk, "")).replace("\n", " ")
                                     for kk in use_keys) for r in _v]
                    ps = []
                    if _rest:
                        ps.append(json.dumps(_rest, ensure_ascii=False))
                    ps.append("[%s: %d 条 · 字段 %s]" % (_k, len(_v), h))
                    ps.extend(ls)
                    return "\n".join(ps)

                use = list(keys)
                txt = _render(use)
                while len(txt) > budget and len(use) > 1:
                    use = use[:-1]
                    txt = _render(use)
                return txt
    return json.dumps(obj, ensure_ascii=False)


_TAG_RE = re.compile(r"<(script|style)\b.*?</\1>", re.S | re.I)
_ANYTAG_RE = re.compile(r"<[^>]+>")
_HTML_SNIFF_RE = re.compile(
    r"^<(?:!doctype\s+html\b|!--|(?:html|head|body|script|style|title|meta|link|"
    r"div|p|span|h[1-6]|form|table|ul|ol|li|a|img|pre|br|hr|header|main|section|nav)\b)",
    re.I,
)


def _is_html_payload(ctype: str, stripped: str) -> bool:
    if "html" in ctype:
        return True
    if os.environ.get("FX_PARSER_PRESERVE_PLAIN_LT", "1").strip() == "0":
        return stripped[:1] == "<"
    if ctype:
        return False
    return bool(_HTML_SNIFF_RE.match(stripped))


def _brief(body: str, ctype: str, budget: int) -> str:
    """按内容类型压缩：JSON 语义压缩、HTML 剥标签、其余按预算截断。"""
    if not body:
        return ""
    ctype = (ctype or "").lower()
    stripped = body.lstrip()

    # JSON 语义压缩
    if "json" in ctype or stripped[:1] in "{[":
        try:
            txt = _brief_json(json.loads(body), budget)
            if len(txt) <= budget:
                return txt
            return txt[:budget] + "…[TRUNCATED]"
        except (json.JSONDecodeError, ValueError):
            pass

    # HTML 剥标签（保留非 HTML 源码）
    if _is_html_payload(ctype, stripped):
        t = _TAG_RE.sub(" ", body)
        t = _ANYTAG_RE.sub(" ", t)
        t = re.sub(r"[ \t]+", " ", t)
        t = re.sub(r"\n\s*\n+", "\n", t).strip()
        return t if len(t) <= budget else t[:budget] + "…[TRUNCATED]"

    # 其余纯文本按预算截断
    if len(body) <= budget:
        return body
    return body[:budget] + "…[TRUNCATED]"


def parse_http_response(resp, *, omit_attachment_body: bool = False) -> dict:
    """将 Python 直发的 HTTP 响应压成紧凑摘要；启用 omit_attachment_body 且为附件响应时省略正文与证据。"""
    if omit_attachment_body and is_attachment(resp.headers):
        raw = getattr(resp, "content", None)
        return {"status": resp.status_code, "length": len(raw) if isinstance(raw, bytes) else None,
                "body_head": "", "body_truncated": False, "__evidence__": ""}
    ctype = header_value(resp.headers, "content-type")
    body = resp.text or ""
    brief = _brief(body, ctype, BODY_BUDGET)
    result = {
        "status": resp.status_code,
        # content_type 紧跟 status 防截断先丢 MIME；保留 120 字符以容纳长 +json 后缀。
        "content_type": ctype[:120],
        "final_url": str(resp.url),
        "length": len(body),
        "server": header_value(resp.headers, "server")[:40],
        "powered_by": header_value(resp.headers, "x-powered-by")[:40],
        "location": header_value(resp.headers, "location")[:120],
        "body_head": brief,
        "body_truncated": brief.endswith("…[TRUNCATED]"),
        "__evidence__": evidence_slice(body),
    }
    if resp.headers:
        result["cors"] = {
            header: resp.headers.get(header)[:120]
            for header in (
                "access-control-allow-origin",
                "access-control-allow-credentials",
                "access-control-allow-methods",
                "access-control-allow-headers",
                "access-control-expose-headers",
                "access-control-max-age",
                "vary",
            )
            if header in resp.headers
        }
    return result


# 旁路证据通道保留原始标签且不进模型上下文。
EVIDENCE_BUDGET = int(os.environ.get("FX_EVIDENCE_BUDGET", "8192"))

DEFAULT_CTF_FLAG_SHAPE_PATTERN = (
    r"(?i)(?<![a-z0-9_.])(?:[a-z0-9_]{0,16}flag|ctf[a-z0-9_]{0,12})\{[^}\r\n]{4,128}\}"
)
_CTF_FLAG_SHAPE_RE = re.compile(DEFAULT_CTF_FLAG_SHAPE_PATTERN)
_PROFILE_LOCAL = threading.local()


def normalize_profile(profile) -> str:
    """归一化运行档位：仅显式 'ctf' 为 CTF 档，其余回落 'blackbox'。"""
    return "ctf" if str(profile or "").strip().lower() == "ctf" else "blackbox"


def get_local_runtime_profile() -> str | None:
    return getattr(_PROFILE_LOCAL, "profile", None)


def get_local_runtime_flag_regex() -> str | None:
    return getattr(_PROFILE_LOCAL, "flag_regex", None)


def set_runtime_profile(profile, *, flag_regex: str | None = None) -> str:
    norm = normalize_profile(profile)
    _PROFILE_LOCAL.profile = norm
    if norm == "ctf" and isinstance(flag_regex, str) and flag_regex.strip():
        _PROFILE_LOCAL.flag_regex = flag_regex.strip()
    else:
        _PROFILE_LOCAL.flag_regex = None
    return norm


def clear_runtime_profile() -> None:
    if hasattr(_PROFILE_LOCAL, "profile"):
        delattr(_PROFILE_LOCAL, "profile")
    if hasattr(_PROFILE_LOCAL, "flag_regex"):
        delattr(_PROFILE_LOCAL, "flag_regex")


def get_runtime_profile(profile=None) -> str:
    if profile is not None:
        return normalize_profile(profile)
    tl = getattr(_PROFILE_LOCAL, "profile", None)
    return normalize_profile(tl) if tl is not None else "blackbox"


def is_ctf_profile(profile=None) -> bool:
    return get_runtime_profile(profile) == "ctf"


def get_ctf_flag_regex(profile=None, flag_regex: str | None = None):
    """非 CTF 档返回 None；CTF 档编译有效 flag_regex 或回退默认正则。"""
    if not is_ctf_profile(profile):
        return None
    eff_raw = flag_regex if flag_regex is not None else getattr(_PROFILE_LOCAL, "flag_regex", None)
    if isinstance(eff_raw, str) and eff_raw.strip():
        try:
            return re.compile(eff_raw.strip())
        except re.error:
            return _CTF_FLAG_SHAPE_RE
    return _CTF_FLAG_SHAPE_RE


def matches_ctf_flag_shape(val, *, profile=None, flag_regex: str | None = None) -> bool:
    if not isinstance(val, str) or not val:
        return False
    rx = get_ctf_flag_regex(profile=profile, flag_regex=flag_regex)
    return bool(rx is not None and rx.search(val))


@contextmanager
def runtime_profile(profile, *, flag_regex: str | None = None):
    """线程局部运行档位上下文管理器，退出时恢复上层状态。"""
    had_prev = hasattr(_PROFILE_LOCAL, "profile")
    prev = getattr(_PROFILE_LOCAL, "profile", None)
    had_prev_freg = hasattr(_PROFILE_LOCAL, "flag_regex")
    prev_freg = getattr(_PROFILE_LOCAL, "flag_regex", None)
    norm = normalize_profile(profile)
    _PROFILE_LOCAL.profile = norm
    if norm == "ctf":
        if isinstance(flag_regex, str) and flag_regex.strip():
            _PROFILE_LOCAL.flag_regex = flag_regex.strip()
        elif flag_regex is None and prev == "ctf" and isinstance(prev_freg, str) and prev_freg.strip():
            _PROFILE_LOCAL.flag_regex = prev_freg
        else:
            _PROFILE_LOCAL.flag_regex = None
    else:
        _PROFILE_LOCAL.flag_regex = None
    try:
        yield _PROFILE_LOCAL.profile
    finally:
        if had_prev:
            _PROFILE_LOCAL.profile = prev
        elif hasattr(_PROFILE_LOCAL, "profile"):
            delattr(_PROFILE_LOCAL, "profile")
        if had_prev_freg:
            _PROFILE_LOCAL.flag_regex = prev_freg
        elif hasattr(_PROFILE_LOCAL, "flag_regex"):
            delattr(_PROFILE_LOCAL, "flag_regex")


_B64_EVIDENCE_CHUNK_RE = re.compile(r"\b[A-Za-z0-9+/_-]{20,4096}={0,2}\b")
_KV_SECRET_RE = re.compile(
    r"((?<![A-Za-z0-9_])"
    r"(?:"
    r"(?:[A-Za-z0-9]+[_-])*(?:(?i:password|passwd|secret(?:[_-]?key)?|token|access[_-]?token|api[_-]?key))"
    r"|[A-Za-z][A-Za-z0-9]*?(?<=[a-z0-9])(?:Password|Passwd|Secret(?:Key)?|Token|ApiKey)"
    r")"
    r"(?![A-Za-z0-9_])(?:\\?[\"\'])?\s*(?:=>|(?<![=!<>])=(?![=>])|:)\s*)"
    r"(?:"
    r"(\\\"((?:\\\\(?![\"])|[^\"\r\n\\]){6,})\\\")"
    r"|(\"((?:\\.|[^\"\r\n\\]){6,})\")"
    r"|(\'((?:\\.|[^\'\r\n\\]){6,})\')"
    r"|([^\s\"\',\\&;<>]{6,})"
    r")",
)
_UI_NON_SECRET_KEY_RE = re.compile(
    r"^(?:show|hide|has|is|forgot|confirm|change|reset|check|validate)[_-]?(?:password|passwd|token|secret)\b",
    re.I,
)
_CODE_EXPR_PREFIX_RE = re.compile(
    r"^(?:req|request|res|response|ctx|self|this|os|sys|env|process\.env|params|query|args|form|cookies|"
    r"hashlib|hmac|jwt|base64|urllib|json|crypto|math)\.[A-Za-z_][A-Za-z0-9_.]*(?:[\(\[].*)?$",
    re.I,
)
_CODE_FUNC_CALL_RE = re.compile(
    r"^(?:base64_(?:en|de)code|json_(?:en|de)code|md5|sha1|sha256|sha512|hash(?:_hmac)?|hmac|"
    r"urlencode|urldecode|rawurlencode|rawurldecode|hex2bin|bin2hex|xor_(?:en|de)crypt|"
    r"getenv|env|config|input|param|cookie|session|header|post|get)\s*\(",
    re.I,
)
_ALREADY_MASKED_VAL_RE = re.compile(r"^<(?:redacted|jwt_redacted|censored|hidden|none)>$", re.I)
_REDACT_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{12,}"), r"\1<REDACTED>"),
    (re.compile(r"(eyJ[A-Za-z0-9_\-]{8,})\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
     "<JWT_REDACTED>"),
]


def _redact(s: str, *, profile: str | None = None, flag_regex: str | None = None) -> str:
    out = s
    for pat, rep in _REDACT_PATTERNS:
        out = pat.sub(rep, out)
    flag_rx = get_ctf_flag_regex(profile=profile, flag_regex=flag_regex)

    def _sub_kv(m: re.Match) -> str:
        prefix = m.group(1)
        if _UI_NON_SECRET_KEY_RE.match(prefix.strip()):
            return m.group(0)
        if m.group(2) is not None:
            q, val = '\\"', m.group(3)
        elif m.group(4) is not None:
            q, val = '"', m.group(5)
        elif m.group(6) is not None:
            q, val = "'", m.group(7)
        else:
            q, val = "", m.group(8) or ""
        if not val or _ALREADY_MASKED_VAL_RE.fullmatch(val):
            return m.group(0)
        if flag_rx is not None and flag_rx.search(val):
            return m.group(0)
        if not q:
            if val.startswith("$") or _CODE_EXPR_PREFIX_RE.fullmatch(val) or _CODE_FUNC_CALL_RE.match(val):
                return m.group(0)
        return f"{prefix}{q}<REDACTED>{q}"

    return _KV_SECRET_RE.sub(_sub_kv, out)


def _find_tail_high_signal_window(t: str, head_limit: int, max_win: int, *, flag_rx=None) -> str:
    """响应超预算时，在截断尾部（前移 80 字节防腰斩）检索高信号自证片段。"""
    if not t or head_limit <= 0 or max_win < 64 or len(t) <= head_limit:
        return ""
    rx = flag_rx if flag_rx is not None else _CTF_FLAG_SHAPE_RE
    scan_start = max(0, head_limit - 80)
    tail = t[scan_start:]
    m = rx.search(tail)
    if m and (scan_start + m.end()) > head_limit:
        abs_s, abs_e = scan_start + m.start(), scan_start + m.end()
        span_len = abs_e - abs_s
        if span_len <= max_win:
            pad = max(0, (max_win - span_len) // 2)
            ws = max(0, abs_s - pad)
            we = min(len(t), ws + max_win)
            return t[ws:we]
        return t[abs_s:abs_s + max_win]

    checked = 0
    for bm in _B64_EVIDENCE_CHUNK_RE.finditer(tail):
        if checked >= 8:
            break
        abs_bs, abs_be = scan_start + bm.start(), scan_start + bm.end()
        if abs_be <= head_limit:
            continue
        tok = bm.group(0)
        norm = tok.replace("-", "+").replace("_", "/")
        pad_n = (-len(norm)) % 4
        if pad_n == 3:
            continue
        checked += 1
        try:
            raw = base64.b64decode(norm + ("=" * pad_n), validate=False)
        except Exception:                                         # noqa: BLE001
            continue
        if not raw:
            continue
        txt = raw.decode("utf-8", "ignore")
        if not txt:
            continue
        printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(txt)) < 0.8:
            continue
        dm = rx.search(txt)
        if not dm:
            continue
        if len(tok) <= max_win:
            pad = max(0, (max_win - len(tok)) // 2)
            ws = max(0, abs_bs - pad)
            we = min(len(t), ws + max_win)
            if we < abs_be:
                we = abs_be
                ws = max(0, we - max_win)
            return t[ws:we]
        # 超长 Base64 按 4 字节对齐截取，保证可独立解码。
        approx_char_pos = int((dm.start() / max(1, len(txt))) * len(tok))
        aligned_max = (max_win // 4) * 4
        if aligned_max < 24:
            continue
        rel_s = max(0, ((approx_char_pos - aligned_max // 3) // 4) * 4)
        if rel_s + aligned_max > len(tok):
            rel_s = max(0, ((len(tok) - aligned_max) // 4) * 4)
        return tok[rel_s:rel_s + aligned_max]
    return ""


def evidence_slice(
    body: str,
    budget: int = None,
    *,
    profile: str | None = None,
    flag_regex: str | None = None,
) -> str:
    """为审计提取保留原始标签且脱敏的证据片段（不做语义压缩与漏洞判定）。"""
    if not body:
        return ""
    b = budget if isinstance(budget, int) and budget > 0 else EVIDENCE_BUDGET
    t = _redact(body, profile=profile, flag_regex=flag_regex)
    if len(t) <= b:
        return t
    # 截断标记计入总预算，避免下游硬截断切掉不完整标识。
    marker = "…[TRUNCATED]"
    if b < len(marker):
        # 预算短于标记时仍保留完整标记，供下游识别正文不完整。
        return marker
    head_limit = b - len(marker)
    omit = "…[OMITTED]…"
    flag_rx = get_ctf_flag_regex(profile=profile, flag_regex=flag_regex)
    if flag_rx is not None and b >= 240:
        max_win = min(1536, max(96, (b - len(marker) - len(omit)) // 2))
        win = _find_tail_high_signal_window(t, head_limit, max_win, flag_rx=flag_rx)
        if win:
            keep_head = b - len(omit) - len(win) - len(marker)
            if keep_head >= 48:
                return t[:keep_head] + omit + win + marker
    return t[:head_limit] + marker


def compact(obj, limit=RESULT_BUDGET) -> str:
    """统一序列化为紧凑 JSON，超限时截断兜底。"""
    s = json.dumps(obj, ensure_ascii=False)
    if len(s) > limit:
        s = s[:limit] + '…[TRUNCATED]'
    return s
