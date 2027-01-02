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
    from . import confidentiality as _conf
else:
    from http_common import header_value, is_attachment
    import confidentiality as _conf

RESULT_BUDGET, BODY_BUDGET = 2400, 2000
EVIDENCE_BUDGET = int(os.environ.get("FX_EVIDENCE_BUDGET", "8192"))
DEFAULT_CTF_FLAG_SHAPE_PATTERN = r"(?i)(?<![a-z0-9_.])(?:[a-z0-9_]{0,16}flag|ctf[a-z0-9_]{0,12})\{[^}\r\n]{4,128}\}"
_CTF_FLAG_SHAPE_RE = re.compile(DEFAULT_CTF_FLAG_SHAPE_PATTERN)
_PROFILE_LOCAL = threading.local()
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_DNSX_LINE = re.compile(r"^(\S+)\s+\[([A-Za-z0-9]+)\]\s+\[([^\]]+)\]")
_TAG_RE = re.compile(r"<(script|style)\b.*?</\1>", re.S | re.I)
_ANYTAG_RE = re.compile(r"<[^>]+>")
_HTML_SNIFF_RE = re.compile(
    r"^<(?:!doctype\s+html\b|!--|(?:html|head|body|script|style|title|meta|link|"
    r"div|p|span|h[1-6]|form|table|ul|ol|li|a|img|pre|br|hr|header|main|section|nav)\b)", re.I,
)
_CORS_HEADERS = (
    "access-control-allow-origin", "access-control-allow-credentials", "access-control-allow-methods",
    "access-control-allow-headers", "access-control-expose-headers", "access-control-max-age", "vary",
)


def _cap(lst, n):
    return (lst, 0) if len(lst) <= n else (lst[:n], len(lst) - n)


def parse_httpx(stdout: str):
    rows = []
    for line in stdout.splitlines():
        if line.strip():
            try:
                d = json.loads(line.strip())
                rows.append({"url": d.get("url") or d.get("input"), "status": d.get("status_code"),
                             "title": (d.get("title") or "")[:80], "tech": (d.get("tech") or [])[:6],
                             "server": (d.get("webserver") or "")[:40], "length": d.get("content_length")})
            except json.JSONDecodeError:
                continue
    shown, dropped = _cap(rows, 40)
    return {"alive_count": len(rows), "assets": shown, "dropped": dropped}


def parse_subfinder(stdout: str):
    hosts = [l.strip() for l in stdout.splitlines() if l.strip()]
    shown, dropped = _cap(hosts, 80)
    return {"subdomain_count": len(hosts), "subdomains": shown, "dropped": dropped}


def parse_dnsx(stdout: str):
    by_host = {}
    for line in _ANSI_RE.sub("", stdout or "").splitlines():
        if m := _DNSX_LINE.match(line.strip()):
            host, rtype, value = m.group(1), m.group(2).upper(), m.group(3).strip()
            rec = by_host.setdefault(host, {"host": host, "a": [], "aaaa": [], "cname": []})
            if rtype in ("A", "AAAA"):
                rec[rtype.lower()].append(value)
            elif rtype in ("CNAME", "ALIAS"):
                rec["cname"].append(value)
    resolved = list(by_host.values())
    shown, dropped = _cap(resolved, 80)
    return {"resolved": shown, "count": len(resolved), "dropped": dropped}


def _brief_json(obj, budget: int) -> str:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, list) and len(v) >= 3 and all(isinstance(i, dict) for i in v):
                keys = list(dict.fromkeys(kk for r in v if isinstance(r, dict) for kk in r.keys()))
                rest = {kk: vv for kk, vv in obj.items() if kk != k}

                def _render(use_keys):
                    ps = [json.dumps(rest, ensure_ascii=False)] if rest else []
                    ps.append(f"[{k}: {len(v)} 条 · 字段 {' | '.join(use_keys)}]")
                    ps.extend(" | ".join(str(r.get(kk, "")).replace("\n", " ") for kk in use_keys) for r in v)
                    return "\n".join(ps)

                use, txt = list(keys), _render(keys)
                while len(txt) > budget and len(use) > 1:
                    use = use[:-1]
                    txt = _render(use)
                return txt
    return json.dumps(obj, ensure_ascii=False)


def _is_html_payload(ctype: str, stripped: str) -> bool:
    if "html" in ctype:
        return True
    if os.environ.get("FX_PARSER_PRESERVE_PLAIN_LT", "1").strip() == "0":
        return stripped[:1] == "<"
    return False if ctype else bool(_HTML_SNIFF_RE.match(stripped))


def _brief(body: str, ctype: str, budget: int) -> str:
    if not body:
        return ""
    ctype, stripped = (ctype or "").lower(), body.lstrip()
    if "json" in ctype or stripped[:1] in "{[":
        try:
            txt = _brief_json(json.loads(body), budget)
            return txt if len(txt) <= budget else txt[:budget] + "…[TRUNCATED]"
        except (json.JSONDecodeError, ValueError):
            pass
    if _is_html_payload(ctype, stripped):
        t = re.sub(r"\n\s*\n+", "\n", re.sub(r"[ \t]+", " ", _ANYTAG_RE.sub(" ", _TAG_RE.sub(" ", body)))).strip()
        return t if len(t) <= budget else t[:budget] + "…[TRUNCATED]"
    return body if len(body) <= budget else body[:budget] + "…[TRUNCATED]"


def parse_http_response(resp, *, omit_attachment_body: bool = False) -> dict:
    if omit_attachment_body and is_attachment(resp.headers):
        raw = getattr(resp, "content", None)
        return {"status": resp.status_code, "length": len(raw) if isinstance(raw, bytes) else None,
                "body_head": "", "body_truncated": False, "__evidence__": ""}
    ctype, body, pre_prot = header_value(resp.headers, "content-type"), (resp.text or ""), None
    if resp.status_code == 200 and body:
        try:
            insp = _conf.inspect_unmasked_protected_text(body)
            pre_prot = insp if insp.get("has_protected") else None
        except Exception:                                         # noqa: BLE001
            pre_prot = None
    brief = _brief(body, ctype, BODY_BUDGET)
    result = {
        "status": resp.status_code, "content_type": ctype[:120], "final_url": str(resp.url),
        "length": len(body), "server": header_value(resp.headers, "server")[:40],
        "powered_by": header_value(resp.headers, "x-powered-by")[:40],
        "location": header_value(resp.headers, "location")[:120],
        "body_head": brief, "body_truncated": brief.endswith("…[TRUNCATED]"),
        "__evidence__": evidence_slice(body),
    }
    if pre_prot:
        result["__pre_redaction_protected__"] = pre_prot
    if resp.headers:
        result["cors"] = {h: resp.headers.get(h)[:120] for h in _CORS_HEADERS if h in resp.headers}
    return result


def normalize_profile(profile) -> str:
    return "ctf" if str(profile or "").strip().lower() == "ctf" else "blackbox"


def get_local_runtime_profile() -> str | None:
    return getattr(_PROFILE_LOCAL, "profile", None)


def get_local_runtime_flag_regex() -> str | None:
    return getattr(_PROFILE_LOCAL, "flag_regex", None)


def set_runtime_profile(profile, *, flag_regex: str | None = None) -> str:
    norm = normalize_profile(profile)
    _PROFILE_LOCAL.profile = norm
    _PROFILE_LOCAL.flag_regex = flag_regex.strip() if (norm == "ctf" and isinstance(flag_regex, str) and flag_regex.strip()) else None
    return norm


def clear_runtime_profile() -> None:
    for attr in ("profile", "flag_regex"):
        if hasattr(_PROFILE_LOCAL, attr):
            delattr(_PROFILE_LOCAL, attr)


def get_runtime_profile(profile=None) -> str:
    if profile is not None:
        return normalize_profile(profile)
    tl = getattr(_PROFILE_LOCAL, "profile", None)
    return normalize_profile(tl) if tl is not None else "blackbox"


def is_ctf_profile(profile=None) -> bool:
    return get_runtime_profile(profile) == "ctf"


def get_ctf_flag_regex(profile=None, flag_regex: str | None = None):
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
    rx = get_ctf_flag_regex(profile=profile, flag_regex=flag_regex) if isinstance(val, str) and val else None
    return bool(rx is not None and rx.search(val))


@contextmanager
def runtime_profile(profile, *, flag_regex: str | None = None):
    had_p, prev_p = hasattr(_PROFILE_LOCAL, "profile"), getattr(_PROFILE_LOCAL, "profile", None)
    had_f, prev_f = hasattr(_PROFILE_LOCAL, "flag_regex"), getattr(_PROFILE_LOCAL, "flag_regex", None)
    norm = normalize_profile(profile)
    _PROFILE_LOCAL.profile = norm
    _PROFILE_LOCAL.flag_regex = (
        flag_regex.strip() if (norm == "ctf" and isinstance(flag_regex, str) and flag_regex.strip())
        else (prev_f if (norm == "ctf" and flag_regex is None and prev_p == "ctf" and isinstance(prev_f, str) and prev_f.strip()) else None)
    )
    try:
        yield _PROFILE_LOCAL.profile
    finally:
        if had_p:
            _PROFILE_LOCAL.profile = prev_p
        else:
            clear_runtime_profile()
        if had_f:
            _PROFILE_LOCAL.flag_regex = prev_f
        elif hasattr(_PROFILE_LOCAL, "flag_regex"):
            delattr(_PROFILE_LOCAL, "flag_regex")


_B64_EVIDENCE_CHUNK_RE = re.compile(r"\b[A-Za-z0-9+/_-]{20,4096}={0,2}\b")
_KV_SECRET_RE = re.compile(
    r"((?<![A-Za-z0-9_])(?:(?:[A-Za-z0-9]+[_-])*(?:(?i:password|passwd|secret(?:[_-]?key)?|token|access[_-]?token|api[_-]?key))"
    r"|[A-Za-z][A-Za-z0-9]*?(?<=[a-z0-9])(?:Password|Passwd|Secret(?:Key)?|Token|ApiKey))"
    r"(?![A-Za-z0-9_])(?:\\?[\"\'])?\s*(?:=>|(?<![=!<>])=(?![=>])|:)\s*)"
    r"(?:(\\\"((?:\\\\(?![\"])|[^\"\r\n\\]){6,})\\\")|(\"((?:\\.|[^\"\r\n\\]){6,})\")"
    r"|(\'((?:\\.|[^\'\r\n\\]){6,})\')|([^\s\"\',\\&;<>]{6,}))",
)
_UI_NON_SECRET_KEY_RE = re.compile(r"^(?:show|hide|has|is|forgot|confirm|change|reset|check|validate)[_-]?(?:password|passwd|token|secret)\b", re.I)
_CODE_EXPR_PREFIX_RE = re.compile(
    r"^(?:req|request|res|response|ctx|self|this|os|sys|env|process\.env|params|query|args|form|cookies|"
    r"hashlib|hmac|jwt|base64|urllib|json|crypto|math)\.[A-Za-z_][A-Za-z0-9_.]*(?:[\(\[].*)?$", re.I,
)
_CODE_FUNC_CALL_RE = re.compile(
    r"^(?:base64_(?:en|de)code|json_(?:en|de)code|md5|sha1|sha256|sha512|hash(?:_hmac)?|hmac|"
    r"urlencode|urldecode|rawurlencode|rawurldecode|hex2bin|bin2hex|xor_(?:en|de)crypt|"
    r"getenv|env|config|input|param|cookie|session|header|post|get)\s*\(", re.I,
)
_REDACT_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{12,}"), r"\1<REDACTED>"),
    (re.compile(r"(eyJ[A-Za-z0-9_\-]{8,})\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), "<JWT_REDACTED>"),
]


def _redact(s: str, *, profile: str | None = None, flag_regex: str | None = None) -> str:
    out = s
    for pat, rep in _REDACT_PATTERNS:
        out = pat.sub(rep, out)
    flag_rx = get_ctf_flag_regex(profile=profile, flag_regex=flag_regex)
    if _conf.redact_prefix_keys_enabled():
        out = _conf.VENDOR_PREFIX_TOKEN_RE.sub(
            lambda m: m.group(0) if ((flag_rx is not None and flag_rx.search(m.group(0)))
                                     or any(w in m.group(0).lower() for w in ("example", "placeholder", "xxxx", "changeme"))) else "<REDACTED>",
            out,
        )

    def _sub_kv(m: re.Match) -> str:
        prefix = m.group(1)
        if _UI_NON_SECRET_KEY_RE.match(prefix.strip()):
            return m.group(0)
        q, val = ('\\"', m.group(3)) if m.group(2) is not None else (
            ('"', m.group(5)) if m.group(4) is not None else (
                ("'", m.group(7)) if m.group(6) is not None else ("", m.group(8) or "")))
        if not val or _conf.is_redacted_placeholder(val) or val.strip().lower() == "<none>" or (flag_rx is not None and flag_rx.search(val)):
            return m.group(0)
        if not q and (val.startswith("$") or _CODE_EXPR_PREFIX_RE.fullmatch(val) or _CODE_FUNC_CALL_RE.match(val)):
            return m.group(0)
        return f"{prefix}{q}<REDACTED>{q}"

    return _KV_SECRET_RE.sub(_sub_kv, out)


def _find_tail_high_signal_window(t: str, head_limit: int, max_win: int, *, flag_rx=None) -> str:
    if not t or head_limit <= 0 or max_win < 64 or len(t) <= head_limit:
        return ""
    rx = flag_rx if flag_rx is not None else _CTF_FLAG_SHAPE_RE
    scan_start = max(0, head_limit - 80)
    tail = t[scan_start:]
    if (m := rx.search(tail)) and (scan_start + m.end()) > head_limit:
        abs_s, span = scan_start + m.start(), m.end() - m.start()
        ws = max(0, abs_s - max(0, (max_win - span) // 2)) if span <= max_win else abs_s
        return t[ws:min(len(t), ws + max_win)]
    try:
        import evidence_assert as _ea
        det_fn = _ea.detect_ctf_flag
    except Exception:                                             # noqa: BLE001
        det_fn = None
    checked = 0
    for bm in _B64_EVIDENCE_CHUNK_RE.finditer(tail):
        if checked >= 8:
            break
        abs_bs, abs_be, tok = scan_start + bm.start(), scan_start + bm.end(), bm.group(0)
        norm = tok.replace("-", "+").replace("_", "/")
        if abs_be <= head_limit or (-len(norm)) % 4 == 3:
            continue
        checked += 1
        if not (hit := (det_fn(tok, profile="ctf", flag_regex=rx.pattern) if det_fn else None)):
            continue
        if len(tok) <= max_win:
            we = max(abs_be, min(len(t), max(0, abs_bs - max(0, (max_win - len(tok)) // 2)) + max_win))
            return t[max(0, we - max_win):we]
        if (aligned_max := (max_win // 4) * 4) < 24:
            continue
        txt = base64.b64decode(norm + "=" * ((-len(norm)) % 4), validate=False).decode("utf-8", "ignore")
        approx_pos = int((max(0, txt.find(hit)) / max(1, len(txt))) * len(tok))
        rel_s = min(max(0, ((len(tok) - aligned_max) // 4) * 4), max(0, ((approx_pos - aligned_max // 3) // 4) * 4))
        return tok[rel_s:rel_s + aligned_max]
    return ""


def evidence_slice(body: str, budget: int = None, *, profile: str | None = None, flag_regex: str | None = None) -> str:
    if not body:
        return ""
    b = budget if isinstance(budget, int) and budget > 0 else EVIDENCE_BUDGET
    t = _redact(body, profile=profile, flag_regex=flag_regex)
    if len(t) <= b:
        return t
    marker, omit = "…[TRUNCATED]", "…[OMITTED]…"
    if b < len(marker):
        return marker
    head_limit = b - len(marker)
    if (flag_rx := get_ctf_flag_regex(profile=profile, flag_regex=flag_regex)) is not None and b >= 240:
        if win := _find_tail_high_signal_window(t, head_limit, min(1536, max(96, (b - len(marker) - len(omit)) // 2)), flag_rx=flag_rx):
            if (keep_head := b - len(omit) - len(win) - len(marker)) >= 48:
                return t[:keep_head] + omit + win + marker
    return t[:head_limit] + marker


def compact(obj, limit=RESULT_BUDGET) -> str:
    s = json.dumps(obj, ensure_ascii=False)
    return s if len(s) <= limit else s[:limit] + "…[TRUNCATED]"
