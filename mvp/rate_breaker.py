"""Per-run, thread-safe admission control for existing HTTP requests."""
from __future__ import annotations

import json
import math
import os
import random
import re
import tempfile
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import requests
from requests.exceptions import ChunkedEncodingError, ConnectionError as HTTPConnectionError, Timeout

if __package__:
    from .http_common import header_value, is_attachment
else:
    from http_common import header_value, is_attachment


def is_limit_response(status, headers):
    return status in (429, 503) or header_value(headers, "cf-mitigated").strip().lower() == "challenge"


def parse_retry_after(headers, *, now_wall=None):
    value = header_value(headers, "Retry-After").strip()
    if re.fullmatch(r"[0-9]+", value):
        return float(value)
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        return max(0.0, date.timestamp() - (time.time() if now_wall is None else now_wall))
    except (ValueError, TypeError, OverflowError, OSError):
        return None


@dataclass
class BucketState:
    epoch: int = 0
    fails: int = 0
    trips: int = 0
    open_until: float = 0.0
    half_open_busy: bool = False
    exhausted: bool = False
    last_reason: str = ""
    skipped: int = 0


@dataclass
class Lease:
    key: tuple[str, str]
    origin_key: tuple[str, str]
    epoch: int
    origin_epoch: int
    is_half_open: bool
    is_origin_half_open: bool
    settled: bool = False


def _keys(url):
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:
        host = "[" + host + "]"
    port = parts.port
    if port is not None and port != {"http": 80, "https": 443}.get(parts.scheme):
        host += ":" + str(port)
    origin = f"{parts.scheme}://{host}"
    return (origin, "/" + parts.path.strip("/").partition("/")[0]), (origin, "*")


class RateBreaker:
    def __init__(self, *, clock=time.monotonic, wall_clock=time.time,
                 cooldown_ladder=(2.0, 6.0), soft_trip_after=3,
                 timeout_trip_after=5, origin_trip_prefixes=2):
        self._clock = clock
        self._wall_clock = wall_clock
        self._ladder = tuple(cooldown_ladder)
        if not self._ladder or any(not math.isfinite(s) or s <= 0 for s in self._ladder):
            raise ValueError("cooldown_ladder requires positive finite delays")
        if min(soft_trip_after, timeout_trip_after, origin_trip_prefixes) < 1:
            raise ValueError("thresholds must be positive")
        self._soft = soft_trip_after
        self._timeouts = timeout_trip_after
        self._origin_prefixes = origin_trip_prefixes
        self._states = {}
        self._lock = threading.Lock()

    def _blocked(self, keys, now):
        for key in keys:
            state = self._states.get(key)
            if state and (state.exhausted or state.open_until > now or state.half_open_busy):
                return key
        return None

    def can_attempt(self, url):
        keys = _keys(url)
        with self._lock:
            key = self._blocked(keys, self._clock())
            return (False, self._states[key].last_reason) if key else (True, "")

    def acquire(self, url):
        keys = _keys(url)
        with self._lock:
            blocked = self._blocked(keys, self._clock())
            if blocked:
                self._states[blocked].skipped += 1
                return None
            prefix, origin = (self._states.setdefault(key, BucketState()) for key in keys)
            prefix.half_open_busy = bool(prefix.open_until)
            origin.half_open_busy = bool(origin.open_until)
            return Lease(*keys, prefix.epoch, origin.epoch,
                         prefix.half_open_busy, origin.half_open_busy)

    def snapshot(self):
        with self._lock:
            return {key: replace(state) for key, state in self._states.items()}

    def _trip(self, state, reason, now, delay):
        state.trips += 1
        state.epoch += 1
        state.half_open_busy = False
        state.fails = 0
        state.last_reason = reason
        state.exhausted = state.trips > len(self._ladder)
        step = self._ladder[min(state.trips, len(self._ladder)) - 1]
        state.open_until = max(state.open_until, now + max(step, delay))

    @staticmethod
    def _extend(state, deadline):
        if state.open_until > 0 and deadline > state.open_until:
            state.open_until = deadline
            if state.half_open_busy:
                state.epoch += 1
                state.half_open_busy = False

    @staticmethod
    def _pass(state):
        # Fence off outstanding failures even after recovery.
        if state.open_until:
            state.epoch += 1
        state.fails = state.trips = 0
        state.open_until = 0.0
        state.half_open_busy = False
        state.last_reason = ""

    def _record(self, lease, reason, wait=None, immediate=False):
        with self._lock:
            if lease.settled:
                return
            lease.settled = True
            now = self._clock()
            state = self._states[lease.key]
            origin = self._states[lease.origin_key]
            tripped = False
            if lease.epoch != state.epoch:
                if wait:
                    self._extend(state, now + wait)
            elif not reason:
                self._pass(state)
            else:
                same_class = bool(state.last_reason) and (
                    (state.last_reason == "conn_error") == (reason == "conn_error"))
                state.fails = state.fails + 1 if same_class else 1
                state.last_reason = reason
                threshold = self._timeouts if reason == "conn_error" else self._soft
                if immediate or lease.is_half_open or state.fails >= threshold:
                    self._trip(state, reason, now, wait or 0.0)
                    tripped = True

            if lease.origin_epoch != origin.epoch:
                if wait:
                    self._extend(origin, now + wait)
            elif lease.is_origin_half_open:
                if reason:
                    self._trip(origin, reason, now, wait or 0.0)
                else:
                    self._pass(origin)
            elif tripped:
                active = [s for (host, prefix), s in self._states.items()
                          if host == lease.key[0] and prefix != "*" and
                          (s.open_until > now or s.exhausted)]
                if len(active) >= self._origin_prefixes:
                    self._trip(origin, reason, now, 0.0)
                    origin.open_until = max(origin.open_until, *(s.open_until for s in active))

    def record_response(self, lease, status, headers=None):
        wait = parse_retry_after(headers, now_wall=self._wall_clock()) if status in (429, 503) else None
        challenge = header_value(headers, "cf-mitigated").strip().lower() == "challenge"
        if status == 429 or (status == 503 and wait is not None):
            self._record(lease, f"http_{status}", wait, immediate=True)
            return "rate_limited"
        if challenge or status == 503:
            self._record(lease, "waf_block" if challenge else "http_503")
            return "rate_limited"
        self._record(lease, "")
        return None

    def record_error(self, lease, exc):
        if isinstance(exc, (Timeout, HTTPConnectionError, ConnectionError, TimeoutError)):
            self._record(lease, "conn_error")
        else:
            self.release_if_unsettled(lease)

    def release_if_unsettled(self, lease):
        if lease is None:
            return
        with self._lock:
            if lease.settled:
                return
            for key, epoch, owned in ((lease.key, lease.epoch, lease.is_half_open),
                                     (lease.origin_key, lease.origin_epoch, lease.is_origin_half_open)):
                state = self._states[key]
                if owned and epoch == state.epoch:
                    state.half_open_busy = False
            lease.settled = True


_current = ContextVar("rate_breaker", default=None)


def current_breaker():
    return _current.get()


def configured_breaker():
    return RateBreaker() if os.environ.get("FX_L0_BREAKER", "1") != "0" else None


@contextmanager
def use_breaker(breaker):
    token = _current.set(breaker)
    try:
        yield
    finally:
        _current.reset(token)


# 黑盒自适应限流/WAF 退避与并发压缩生存护栏
class RateLimitCircuitOpen(HTTPConnectionError):
    """连续跨越全部退避阶梯仍被目标硬封禁时抛出的快速熔断异常（继承 requests ConnectionError 以安全隔离）。"""


_WAF_CHALLENGE_HEADERS = (
    "x-waf-event", "x-waf-block", "x-waf-status", "x-cdn-block",
    "x-sucuri-id", "x-sucuri-block", "x-datadome",
    "x-aliyun-waf-block", "x-tencent-waf-block", "x-f5-asm-block",
)
_WAF_BODY_SIGNATURES_RE = re.compile(
    r"(?:Attention Required!\s*\|\s*Cloudflare"
    r"|cf-error-details"
    r"|Request blocked\.\s*We can't connect to the server"
    r"|Mod_Security|ModSecurity Action"
    r"|blocked by (?:waf|firewall|security policy)"
    r"|SafeLine|Ray ID:\s*[0-9a-f]{12,}"
    r"|Access Denied[\s\S]{0,160}?Reference\s*#[0-9a-f.]+"
    r"|errors\.aliyun\.com"
    r"|(?:aliyun|alicdn)[\s\S]{0,200}?(?:web\s*application\s*firewall|\bwaf\b|request\s+blocked|访问被拦截|很抱歉[，,]由于您访问的URL有可能对网站造成安全威胁)"
    r"|waf\.tencent\.com|Tencent\s+Cloud\s+WAF|腾讯云\s*WAF"
    r"|/_Incapsula_Resource|Incapsula\s+incident\s+ID"
    r"|The\s+requested\s+URL\s+was\s+rejected\.\s*Please\s+consult\s+with\s+your\s+administrator[\s\S]{0,240}?support\s+ID)",
    re.I,
)
_JSON_RULE_KEY_RE = re.compile(r'"rule"\s*:\s*"([^"]{1,120})"')
_HTML_TAG_RE = re.compile(r"<(?:!doctype|html|head|body|script|form|div|iframe|meta|title)\b", re.I)
_HTML_CHALLENGE_SHELL_RE = re.compile(
    r"(?:cf-turnstile|challenges\.cloudflare\.com/turnstile|cf-chl-bypass"
    r"|/cdn-cgi/challenge-platform/|\b__cf_chl_opt\b"
    r"|\binitGeetest\b|\bgeetest_challenge\b|static\.geetest\.com"
    r"|AWSC\.use\(\s*[\"']nc[\"']|g\.alicdn\.com/sd/ncpc/nc\.js|\baliyunCaptcha\b"
    r"|datadome\.co/captcha|/_Incapsula_Resource\?SWJIYLWA)",
    re.I,
)
_GENERIC_CHALLENGE_MUTATION_RE = re.compile(
    r"(?:captcha-delivery|verify\s+you\s+are\s+human"
    r"|checking\s+your\s+browser\s+before\s+accessing"
    r"|enable\s+javascript\s+and\s+cookies\s+to\s+continue)",
    re.I,
)
_EXPLICIT_CAPTCHA_WIDGET_RE = re.compile(
    r"(?:\bg-recaptcha\b|google\.com/recaptcha|\bh-captcha\b|hcaptcha\.com/1/api\.js"
    r"|cf-turnstile|challenges\.cloudflare\.com/turnstile|\b__cf_chl_opt\b"
    r"|\binitGeetest\b|\bgeetest_challenge\b|datadome\.co/captcha|verify\s+you\s+are\s+human)",
    re.I,
)
_JSON_CAPTCHA_ERRORS = frozenset({
    "captcha_required", "invalid_captcha", "human_verification_required",
    "challenge_required", "turnstile_required", "recaptcha_required",
})
_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})


def l2_rate_guard_enabled() -> bool:
    return os.environ.get("FX_L2_RATE_GUARD", "1").strip() != "0"


def unified_rate_guard_enabled() -> bool:
    return os.environ.get("FX_UNIFIED_RATE_GUARD", "1").strip() != "0"


def per_route_rate_guard_enabled() -> bool:
    return os.environ.get("FX_PER_ROUTE_RATE_GUARD", "1").strip() != "0"


_UUID_SEG_RE = re.compile(
    r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z",
    re.I,
)


def _route_bucket_of(url: str) -> str:
    """提取通用路由冷却桶（取前 3 个非纯数字/非 UUID 路径段并转小写）。"""
    path = urlsplit(str(url or "")).path or "/"
    kept: list[str] = []
    for raw_seg in path.split("/"):
        seg = raw_seg.strip()
        if not seg:
            continue
        if seg.isdigit() or _UUID_SEG_RE.match(seg):
            continue
        kept.append(seg.lower())
        if len(kept) >= 3:
            break
    return "/" + "/".join(kept) if kept else "/"


def _safe_nonneg_int(val, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, float) and not math.isfinite(val):
        return default
    try:
        return max(0, int(val))
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_nonneg_float(val, default: float = 0.0) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(f) or f < 0.0:
        return default
    return f


def redact_proxy_url(proxy_url: str | None) -> str:
    """抹除代理 URL 中的 user:pass@ 凭据，仅保留 scheme://host[:port]。"""
    raw = str(proxy_url or "").strip()
    if not raw:
        return ""
    try:
        sp = urlsplit(raw)
        scheme = (sp.scheme or "http").lower()
        host = sp.hostname or ""
        if host:
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port_part = f":{sp.port}" if sp.port is not None else ""
            return f"{scheme}://{host}{port_part}"
    except Exception:                                             # noqa: BLE001
        pass
    if "@" in raw:
        scheme_prefix = ""
        rest = raw
        if "://" in raw:
            scheme_prefix, rest = raw.split("://", 1)
            scheme_prefix += "://"
        rest = rest.rsplit("@", 1)[-1]
        return scheme_prefix + rest.split("/", 1)[0]
    return "<redacted_proxy>"


def validate_proxy_url(raw_line: str) -> str:
    s = str(raw_line or "").strip()
    if not s or any(ch in s for ch in "\r\n\t\x00 "):
        raise ValueError("代理地址包含空白或控制字符")
    sp = urlsplit(s)
    scheme = (sp.scheme or "").lower()
    if scheme not in _ALLOWED_PROXY_SCHEMES:
        raise ValueError(f"不支持的代理协议 {scheme!r}（需为 http/https/socks5/socks5h）")
    if not sp.hostname:
        raise ValueError("代理地址缺少主机名")
    try:
        port = sp.port
    except ValueError as exc:
        raise ValueError("代理端口格式非法") from exc
    if port is not None and not (1 <= int(port) <= 65535):
        raise ValueError(f"代理端口超出范围：{port}")
    return s


def load_proxy_pool_file(path: str, *, strict: bool = False) -> list[str]:
    """加载可选本地代理池文件（每行一个代理，忽略空行与 # 注释）。"""
    p = str(path or "").strip()
    if not p:
        if strict:
            raise ValueError("代理池文件路径为空")
        return []
    norm_p = os.path.abspath(os.path.expanduser(p))
    if not os.path.isfile(norm_p):
        if strict:
            raise ValueError(f"代理池文件不存在：{norm_p}")
        return []
    out: list[str] = []
    try:
        with open(norm_p, encoding="utf-8", errors="replace") as fh:
            for lineno, raw_ln in enumerate(fh, 1):
                ln = raw_ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                try:
                    valid_u = validate_proxy_url(ln)
                except ValueError as exc:
                    if strict:
                        raise ValueError(f"代理池文件第 {lineno} 行格式非法：{exc}") from exc
                    continue
                if valid_u not in out:
                    out.append(valid_u)
    except OSError as exc:
        if strict:
            raise ValueError(f"读取代理池文件失败：{exc}") from exc
        return []
    if strict and not out:
        raise ValueError(f"代理池文件未包含任何有效代理地址：{norm_p}")
    return out


def _parse_positive_retry_val(val) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if not isinstance(val, (int, float, str)):
        return None
    try:
        f = float(str(val).strip()) if isinstance(val, str) else float(val)
    except (TypeError, ValueError, OverflowError):
        return None
    if math.isfinite(f) and f > 0.0:
        return f
    return None


def classify_defense_signal(status, headers=None, body: str = "", *, baseline_sig: dict | None = None) -> dict:
    """精确区分 429/503 限流、200 软封禁/挑战壳、WAF/CDN 规则拦截与常规业务 RBAC 401/403。"""
    out = {
        "blocked": False,
        "kind": "none",
        "rule": None,
        "retry_after": None,
        "source": "none",
        "soft_block": False,
    }
    try:
        st = int(status)
    except (TypeError, ValueError):
        return out

    hdrs = headers if isinstance(headers, dict) or hasattr(headers, "items") else {}
    wait = parse_retry_after(hdrs) if st in (429, 503) else None
    cf_mit = header_value(hdrs, "cf-mitigated").strip().lower()

    if st == 429 or (st == 503 and wait is not None):
        out.update(blocked=True, kind="rate_limit", rule=f"http_{st}", retry_after=wait, source="status")
        return out

    if cf_mit == "challenge":
        out.update(blocked=True, kind="waf_block", rule="cf-mitigated:challenge", retry_after=wait, source="header")
        return out

    if st in (403, 406, 429, 501, 503):
        for hk in _WAF_CHALLENGE_HEADERS:
            hv = header_value(hdrs, hk).strip()
            if hv:
                out.update(blocked=True, kind="waf_block", rule=f"{hk}:{hv[:40]}", source="header")
                return out

    raw_body = str(body or "")
    b_str = raw_body[:8192]

    if 200 <= st < 300 and unified_rate_guard_enabled() and b_str:
        stripped = b_str.lstrip()
        if stripped.startswith("{"):
            parsed = None
            try:
                parsed = json.loads(stripped)
            except (TypeError, ValueError):
                if len(raw_body) <= 32768:
                    try:
                        parsed = json.loads(raw_body)
                    except (TypeError, ValueError):
                        parsed = None
            if isinstance(parsed, dict):
                parsed_retry = None
                for rk in ("retry_after", "retryAfter"):
                    pr = _parse_positive_retry_val(parsed.get(rk))
                    if pr is not None:
                        parsed_retry = pr
                        break
                code_is_429 = False
                for ck in ("code", "status", "errno", "statusCode", "error_code"):
                    cv = parsed.get(ck)
                    if not isinstance(cv, bool) and (
                        cv == 429 or (isinstance(cv, str) and cv.strip() == "429")
                    ):
                        code_is_429 = True
                        break
                err_is_rl = False
                err_is_captcha = False
                for ek in ("error", "type", "code", "message"):
                    ev = parsed.get(ek)
                    if isinstance(ev, str):
                        ev_low = ev.strip().lower()
                        if ev_low in ("rate_limit_exceeded", "too_many_requests"):
                            err_is_rl = True
                        elif ev_low in _JSON_CAPTCHA_ERRORS or "captcha_required" in ev_low:
                            err_is_captcha = True
                if parsed.get("captcha_required") is True or err_is_captcha:
                    out.update(
                        blocked=True,
                        kind="human_challenge",
                        soft_block=True,
                        human_challenge_required=True,
                        rule="json_human_challenge",
                        source="body_json",
                    )
                    return out
                if code_is_429 or parsed_retry is not None or err_is_rl:
                    eff_retry = parsed_retry if parsed_retry is not None else parse_retry_after(hdrs)
                    out.update(
                        blocked=True,
                        kind="rate_limit",
                        soft_block=True,
                        rule="json_soft_429",
                        retry_after=eff_retry,
                        source="body_json",
                    )
                    return out

        if _HTML_TAG_RE.search(b_str):
            matched_shell = bool(_HTML_CHALLENGE_SHELL_RE.search(b_str))
            if not matched_shell and isinstance(baseline_sig, dict):
                base_len = _safe_nonneg_int(baseline_sig.get("length"), 0)
                base_had_chal = bool(baseline_sig.get("has_challenge"))
                if (
                    base_len >= 512
                    and not base_had_chal
                    and len(raw_body) < 4096
                    and "<script" in b_str.lower()
                    and bool(_GENERIC_CHALLENGE_MUTATION_RE.search(b_str))
                ):
                    matched_shell = True
            if matched_shell:
                out.update(
                    blocked=True,
                    kind="waf_block",
                    soft_block=True,
                    human_challenge_required=bool(_EXPLICIT_CAPTCHA_WIDGET_RE.search(b_str)),
                    rule="html_challenge_shell",
                    source="body_html",
                )
                return out
            if _EXPLICIT_CAPTCHA_WIDGET_RE.search(b_str):
                out.update(
                    blocked=True,
                    kind="human_challenge",
                    soft_block=True,
                    human_challenge_required=True,
                    rule="html_captcha_widget",
                    source="body_html",
                )
                return out

    if st in (403, 406, 501, 503):
        if not b_str:
            return out
        m_rule = _JSON_RULE_KEY_RE.search(b_str)
        if m_rule:
            out.update(blocked=True, kind="waf_block", rule=m_rule.group(1), source="body")
            return out
        if _WAF_BODY_SIGNATURES_RE.search(b_str):
            out.update(blocked=True, kind="waf_block", rule="waf_signature", source="body")
            return out
        if st == 403:
            low = b_str.lower()
            # 排除普通 JSON 业务鉴权错误（如 {"error":"forbidden"} / {"detail":"permission denied"}）
            looks_plain_app_json = (
                b_str.lstrip().startswith("{")
                and '"rule"' not in low
                and "waf" not in low
            )
            if not looks_plain_app_json and not re.search(r"\bnot\s+blocked\b", low):
                if re.search(r"\bwaf\b", low) or re.search(r"\bblocked\b", low) or re.search(r"\bedge\b", low):
                    out.update(blocked=True, kind="waf_block", rule="body_keyword", source="body")
                    return out
    return out


@dataclass
class _SurvivalOriginState:
    cooldown_until: float = 0.0
    next_allowed_at: float = 0.0
    min_interval_sec: float = 0.0
    throttled_single_slot: bool = False
    waf_detected: bool = False
    rate_limit_trips: int = 0
    waf_hits: int = 0
    consecutive_waf_blocks: int = 0
    conn_errors: int = 0
    clean_streak: int = 0
    exhausted: bool = False
    last_reason: str = ""
    backoff_events: int = 0
    skipped: int = 0
    clean_baseline_url: str = ""
    clean_baseline_sig: dict | None = None
    probe_in_flight: bool = False
    human_challenge_endpoints: list[str] = None  # type: ignore[assignment]
    rate_limited_routes: list[str] = None  # type: ignore[assignment]
    serial_lock: threading.RLock = None  # type: ignore[assignment]

    def __post_init__(self):
        if self.human_challenge_endpoints is None:
            self.human_challenge_endpoints = []
        if self.rate_limited_routes is None:
            self.rate_limited_routes = []
        if self.serial_lock is None:
            self.serial_lock = threading.RLock()


class BlackboxSurvivalGuard:
    """跨工作线程与跨流水线阶段共享的黑盒自适应退避、软封禁防护、基线探活与熔断护栏。"""

    def __init__(
        self,
        *,
        clock=time.monotonic,
        wall_clock=time.time,
        sleeper=time.sleep,
        cooldown_ladder=(1.0, 3.0, 8.0),
        pacing_ladder=(0.15, 0.4, 1.0),
        max_wait_sec=20.0,
        waf_throttle_after=2,
        conn_trip_after=4,
        hard_ban_after_trips=4,
        audit_callback=None,
        state_path: str | None = None,
        step_down_streak: int = 8,
        jitter_ratio: float = 0.25,
        rng=None,
        ip_ban_probe_after: int = 5,
        baseline_probe_fn=None,
        proxy_pool: list[str] | None = None,
        on_proxy_rotate=None,
    ):
        self._clock = clock
        self._wall_clock = wall_clock
        self._sleeper = sleeper
        self._ladder = tuple(float(x) for x in cooldown_ladder)
        self._pacing = tuple(float(x) for x in pacing_ladder)
        self._max_wait = max(0.05, float(max_wait_sec))
        self._waf_after = max(1, int(waf_throttle_after))
        self._conn_after = max(1, int(conn_trip_after))
        self._hard_ban_trips = max(1, int(hard_ban_after_trips))
        self._audit_cb = audit_callback
        self._state_path = os.path.abspath(str(state_path)) if state_path else None
        self._step_down_streak = max(1, int(step_down_streak))
        self._jitter_ratio = max(0.0, min(0.9, float(jitter_ratio)))
        self._rng = rng if rng is not None else random.Random()
        self._ip_ban_probe_after = max(1, int(ip_ban_probe_after))
        self._baseline_probe_fn = baseline_probe_fn
        self._proxy_pool: list[str] = [
            str(p).strip() for p in (proxy_pool or ()) if isinstance(p, str) and str(p).strip()
        ]
        self._active_proxy_idx: int = 0 if self._proxy_pool else -1
        self._on_proxy_rotate = on_proxy_rotate
        self._origins: dict[str, _SurvivalOriginState] = {}
        self._lock = threading.Lock()
        if self._state_path and unified_rate_guard_enabled():
            self.load_state()
        if self._proxy_pool and 0 <= self._active_proxy_idx < len(self._proxy_pool):
            self._notify_proxy_rotate(self._proxy_pool[self._active_proxy_idx])

    @property
    def state_path(self) -> str | None:
        return self._state_path

    @staticmethod
    def _origin_of(url: str) -> str:
        return _keys(str(url or ""))[1][0]

    def _notify_proxy_rotate(self, proxy_url: str | None) -> None:
        if callable(self._on_proxy_rotate):
            try:
                self._on_proxy_rotate(proxy_url)
            except Exception:                                     # noqa: BLE001
                pass

    def active_proxy_url(self) -> str | None:
        with self._lock:
            if self._proxy_pool and 0 <= self._active_proxy_idx < len(self._proxy_pool):
                return self._proxy_pool[self._active_proxy_idx]
            return None

    def active_proxy_index(self) -> int:
        with self._lock:
            return self._active_proxy_idx

    def _apply_jitter(self, base_val: float, *, floor_val: float = 0.0) -> float:
        base = max(0.0, float(base_val))
        floor = max(0.0, float(floor_val))
        if base <= 0.0 and floor <= 0.0:
            return 0.0
        if not unified_rate_guard_enabled() or self._jitter_ratio <= 0.0:
            return min(self._max_wait, max(floor, base))
        factor = 1.0 + float(self._rng.uniform(-self._jitter_ratio, self._jitter_ratio))
        return min(self._max_wait, max(floor, base * factor))

    def _recompute_pacing_locked(self, st: _SurvivalOriginState) -> None:
        if st.rate_limit_trips > 0:
            p_idx = min(st.rate_limit_trips, len(self._pacing)) - 1
            st.min_interval_sec = self._pacing[p_idx]
            st.throttled_single_slot = True
        elif st.waf_hits >= self._waf_after:
            st.min_interval_sec = self._pacing[0]
            st.throttled_single_slot = True
        else:
            st.min_interval_sec = 0.0
            st.throttled_single_slot = False
            st.waf_hits = 0

    def _emit_audit(self, event: str, **fields) -> None:
        if callable(self._audit_cb):
            try:
                self._audit_cb(event, fields)
            except Exception:                                     # noqa: BLE001
                pass

    def _get_state(self, origin: str) -> _SurvivalOriginState:
        st = self._origins.get(origin)
        if st is None:
            st = _SurvivalOriginState()
            self._origins[origin] = st
        return st

    def load_state(self) -> bool:
        """从 state_path 恢复持久化限流/WAF 状态；文件不存在或损坏时安全回退零崩溃。"""
        if not self._state_path or not unified_rate_guard_enabled():
            return False
        if not os.path.isfile(self._state_path):
            return False
        try:
            with open(self._state_path, encoding="utf-8", errors="replace") as fh:
                doc = json.loads(fh.read(524288))
        except Exception:                                         # noqa: BLE001
            return False
        if not isinstance(doc, dict):
            return False
        origins_raw = doc.get("origins")
        if not isinstance(origins_raw, dict):
            return False
        now_mono = float(self._clock())
        now_wall = float(self._wall_clock())
        saved_wall = _safe_nonneg_float(doc.get("saved_wall_ts"), default=now_wall)
        elapsed_wall = max(0.0, now_wall - saved_wall) if now_wall >= saved_wall else 0.0

        with self._lock:
            raw_pidx = doc.get("active_proxy_idx")
            if self._proxy_pool and not isinstance(raw_pidx, bool) and isinstance(raw_pidx, int):
                if 0 <= raw_pidx < len(self._proxy_pool):
                    self._active_proxy_idx = raw_pidx
            for orig_key, item in origins_raw.items():
                if not isinstance(orig_key, str) or not orig_key.strip() or not isinstance(item, dict):
                    continue
                st = self._get_state(orig_key.strip())
                st.throttled_single_slot = bool(item.get("throttled_single_slot"))
                st.min_interval_sec = min(self._max_wait, _safe_nonneg_float(item.get("min_interval_sec"), 0.0))
                st.waf_detected = bool(item.get("waf_detected"))
                st.rate_limit_trips = _safe_nonneg_int(item.get("rate_limit_trips"), 0)
                st.waf_hits = _safe_nonneg_int(item.get("waf_hits"), 0)
                st.consecutive_waf_blocks = _safe_nonneg_int(item.get("consecutive_waf_blocks"), 0)
                st.conn_errors = _safe_nonneg_int(item.get("conn_errors"), 0)
                st.clean_streak = _safe_nonneg_int(item.get("clean_streak"), 0)
                st.exhausted = bool(item.get("exhausted"))
                st.last_reason = str(item.get("last_reason") or "")[:160]
                st.backoff_events = _safe_nonneg_int(item.get("backoff_events"), 0)
                st.skipped = _safe_nonneg_int(item.get("skipped"), 0)
                cbu = item.get("clean_baseline_url")
                if isinstance(cbu, str) and cbu.strip() and self._origin_of(cbu) == orig_key.strip():
                    st.clean_baseline_url = cbu.strip()
                cbs = item.get("clean_baseline_sig")
                if isinstance(cbs, dict):
                    st.clean_baseline_sig = {
                        "length": _safe_nonneg_int(cbs.get("length"), 0),
                        "has_challenge": bool(cbs.get("has_challenge")),
                    }
                rem_saved = _safe_nonneg_float(item.get("cooldown_remaining_sec"), 0.0)
                eff_rem = min(self._max_wait, max(0.0, rem_saved - elapsed_wall))
                if eff_rem > 0.0:
                    st.cooldown_until = max(st.cooldown_until, now_mono + eff_rem)
                orig_pidx = item.get("active_proxy_idx")
                if (
                    self._proxy_pool
                    and not isinstance(raw_pidx, int)
                    and not isinstance(orig_pidx, bool)
                    and isinstance(orig_pidx, int)
                    and 0 <= orig_pidx < len(self._proxy_pool)
                ):
                    self._active_proxy_idx = orig_pidx
                hc_raw = item.get("human_challenge_endpoints")
                if isinstance(hc_raw, list):
                    st.human_challenge_endpoints = [
                        str(x).strip() for x in hc_raw if isinstance(x, str) and x.strip()
                    ][:64]
                rlr_raw = item.get("rate_limited_routes")
                if isinstance(rlr_raw, list):
                    st.rate_limited_routes = [
                        str(x).strip() for x in rlr_raw if isinstance(x, str) and x.strip()
                    ][:64]
        return True

    def save_state(self) -> bool:
        """使用 NamedTemporaryFile + os.replace 原子持久化状态（绝不抛异常阻断主流程）。"""
        if not self._state_path or not unified_rate_guard_enabled():
            return False
        with self._lock:
            if not self._origins and not os.path.exists(self._state_path) and not self._proxy_pool:
                return False
            now_mono = float(self._clock())
            now_wall = float(self._wall_clock())
            pidx = self._active_proxy_idx
            origins_payload = {}
            for orig, st in self._origins.items():
                rem = max(0.0, float(st.cooldown_until) - now_mono)
                origins_payload[orig] = {
                    "throttled_single_slot": bool(st.throttled_single_slot),
                    "min_interval_sec": round(float(st.min_interval_sec), 4),
                    "waf_detected": bool(st.waf_detected),
                    "rate_limit_trips": int(st.rate_limit_trips),
                    "waf_hits": int(st.waf_hits),
                    "consecutive_waf_blocks": int(st.consecutive_waf_blocks),
                    "conn_errors": int(st.conn_errors),
                    "clean_streak": int(st.clean_streak),
                    "exhausted": bool(st.exhausted),
                    "last_reason": str(st.last_reason or ""),
                    "backoff_events": int(st.backoff_events),
                    "skipped": int(st.skipped),
                    "clean_baseline_url": str(st.clean_baseline_url or ""),
                    "clean_baseline_sig": dict(st.clean_baseline_sig) if isinstance(st.clean_baseline_sig, dict) else None,
                    "human_challenge_endpoints": list(st.human_challenge_endpoints or []),
                    "rate_limited_routes": list(st.rate_limited_routes or []),
                    "active_proxy_idx": int(pidx),
                    "cooldown_remaining_sec": round(min(self._max_wait, rem), 4),
                }
            payload = {
                "version": 1,
                "saved_wall_ts": round(now_wall, 4),
                "active_proxy_idx": int(pidx),
                "origins": origins_payload,
            }

        tmp_path = None
        try:
            parent = os.path.dirname(self._state_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", dir=(parent or "."), prefix=".rate_guard_state_", suffix=".tmp",
                delete=False, encoding="utf-8",
            ) as tf:
                tmp_path = tf.name
                json.dump(payload, tf, ensure_ascii=False, indent=2)
                tf.write("\n")
                tf.flush()
            os.replace(tmp_path, self._state_path)
            return True
        except OSError:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            return False

    def register_clean_baseline(self, url: str, status: int, headers=None, body: str = "") -> bool:
        """登记同源无软封禁的 GET 200 URL 作为干净基线探活锚点（优先无查询参数路径）。"""
        if not unified_rate_guard_enabled():
            return False
        try:
            st_code = int(status)
        except (TypeError, ValueError):
            return False
        if st_code != 200:
            return False
        raw_u = str(url or "").strip()
        if not raw_u or "{" in raw_u:
            return False
        sp = urlsplit(raw_u)
        if sp.scheme.lower() not in ("http", "https") or not sp.hostname:
            return False
        hdrs = headers if isinstance(headers, dict) or hasattr(headers, "items") else {}
        if is_attachment(hdrs):
            return False
        sig = classify_defense_signal(st_code, hdrs, body)
        if sig.get("blocked"):
            return False

        origin = self._origin_of(raw_u)
        clean_netloc = sp.netloc.rsplit("@", 1)[-1]
        clean_url = f"{sp.scheme.lower()}://{clean_netloc}{sp.path or '/'}"
        if sp.query:
            clean_url += f"?{sp.query}"
        has_query = bool(sp.query)
        body_len = len(str(body or ""))

        changed = False
        with self._lock:
            st = self._get_state(origin)
            if not st.clean_baseline_url:
                st.clean_baseline_url = clean_url
                st.clean_baseline_sig = {"length": body_len, "has_challenge": False}
                changed = True
            elif bool(urlsplit(st.clean_baseline_url).query) and not has_query:
                st.clean_baseline_url = clean_url
                st.clean_baseline_sig = {"length": body_len, "has_challenge": False}
                changed = True
            elif st.clean_baseline_url == clean_url and body_len > 0:
                prev_len = _safe_nonneg_int((st.clean_baseline_sig or {}).get("length"), 0)
                if prev_len == 0:
                    st.clean_baseline_sig = {"length": body_len, "has_challenge": False}
                    changed = True
        if changed:
            self.save_state()
        return changed

    def is_exhausted(self, url: str) -> bool:
        origin = self._origin_of(url)
        with self._lock:
            st = self._origins.get(origin)
            return bool(st and st.exhausted)

    def waf_observed(self, url: str) -> bool:
        origin = self._origin_of(url)
        with self._lock:
            st = self._origins.get(origin)
            return bool(st and st.waf_detected)

    def snapshot(self) -> dict[str, dict]:
        with self._lock:
            pidx = self._active_proxy_idx
            return {
                orig: {
                    "throttled_single_slot": st.throttled_single_slot,
                    "min_interval_sec": st.min_interval_sec,
                    "waf_detected": st.waf_detected,
                    "rate_limit_trips": st.rate_limit_trips,
                    "waf_hits": st.waf_hits,
                    "consecutive_waf_blocks": st.consecutive_waf_blocks,
                    "conn_errors": st.conn_errors,
                    "clean_streak": st.clean_streak,
                    "exhausted": st.exhausted,
                    "last_reason": st.last_reason,
                    "backoff_events": st.backoff_events,
                    "skipped": st.skipped,
                    "clean_baseline_url": st.clean_baseline_url,
                    "active_proxy_idx": pidx,
                }
                for orig, st in self._origins.items()
            }

    def is_origin_globally_throttled(self, url: str) -> bool:
        origin = self._origin_of(url)
        with self._lock:
            st = self._origins.get(origin)
            if st is None:
                return False
            if st.exhausted:
                return True
            if not st.throttled_single_slot:
                return False
            return bool(
                st.waf_detected
                or bool(st.human_challenge_endpoints)
                or st.conn_errors >= self._conn_after
                or len(st.rate_limited_routes) >= 2
                or not per_route_rate_guard_enabled()
            )

    @contextmanager
    def acquire_slot(self, url: str):
        origin = self._origin_of(url)
        rb = _route_bucket_of(url)
        with self._lock:
            st = self._get_state(origin)
            if st.exhausted:
                st.skipped += 1
                reason = st.last_reason or "hard_ban"
                raise RateLimitCircuitOpen(f"rate_guard_circuit_open:{reason}")
            route_isolated_bypass = (
                per_route_rate_guard_enabled()
                and not st.waf_detected
                and not st.human_challenge_endpoints
                and st.conn_errors < self._conn_after
                and 0 < len(st.rate_limited_routes) < 2
                and rb not in st.rate_limited_routes
            )
            need_serial = False if route_isolated_bypass else st.throttled_single_slot
            s_lock = st.serial_lock

        if route_isolated_bypass:
            yield origin
            return

        if need_serial:
            s_lock.acquire()
        try:
            wait_s = 0.0
            with self._lock:
                st = self._get_state(origin)
                if st.exhausted:
                    st.skipped += 1
                    reason = st.last_reason or "hard_ban"
                    raise RateLimitCircuitOpen(f"rate_guard_circuit_open:{reason}")
                now = self._clock()
                target_ts = max(st.cooldown_until, st.next_allowed_at)
                if target_ts > now:
                    wait_s = min(self._max_wait, target_ts - now)
                eff_base = max(now, now + wait_s)
                if st.min_interval_sec > 0:
                    step_iv = self._apply_jitter(st.min_interval_sec, floor_val=0.0)
                    st.next_allowed_at = eff_base + step_iv
            if wait_s > 0:
                self._sleeper(wait_s)
            yield origin
        finally:
            if need_serial:
                s_lock.release()

    def _default_baseline_probe(self, probe_url: str) -> tuple[int, dict, str]:
        try:
            if __package__:
                from . import tools as _tools
            else:
                import tools as _tools
            _tools.check_scope(probe_url)
            act_px = self.active_proxy_url() or _tools.get_active_proxy()
        except Exception as exc:
            if exc.__class__.__name__ == "OutOfScope":
                raise
            act_px = self.active_proxy_url()

        sess = requests.Session()
        sess.trust_env = False
        if act_px:
            sess.proxies = {"http": act_px, "https": act_px}
        try:
            resp = sess.get(
                probe_url,
                headers={"User-Agent": "PARALLAX/1.1 (+baseline-health-probe)"},
                timeout=5,
                allow_redirects=False,
                verify=False,
            )
            return int(resp.status_code), dict(resp.headers), (resp.text or "")[:8192]
        finally:
            sess.close()

    def _execute_ip_ban_probe(
        self,
        origin: str,
        probe_url: str,
        baseline_sig: dict | None,
        *,
        has_verified_baseline: bool = False,
    ) -> None:
        probe_clean_alive = False
        probe_status: int | None = None
        probe_err: str = ""
        try:
            if self._origin_of(probe_url) != origin:
                return
            if callable(self._baseline_probe_fn):
                raw_res = self._baseline_probe_fn(probe_url)
                if isinstance(raw_res, tuple) and len(raw_res) == 3:
                    p_st, p_hdrs, p_body = int(raw_res[0]), raw_res[1], str(raw_res[2] or "")[:8192]
                elif isinstance(raw_res, dict):
                    p_st = int(raw_res.get("status", 0))
                    p_hdrs = raw_res.get("headers") or {}
                    p_body = str(raw_res.get("body") or "")[:8192]
                else:
                    p_st = int(getattr(raw_res, "status_code", 0))
                    p_hdrs = getattr(raw_res, "headers", None) or {}
                    p_body = (getattr(raw_res, "text", "") or "")[:8192]
            else:
                p_st, p_hdrs, p_body = self._default_baseline_probe(probe_url)
            probe_status = p_st
            p_sig = classify_defense_signal(p_st, p_hdrs, p_body, baseline_sig=baseline_sig)
            if has_verified_baseline:
                # 已确认为匿名 GET 200 的干净基线：一旦变为 403/406/429/501/503 或命中软封禁即确认为 IP 级全局封禁
                if not p_sig.get("blocked") and p_st not in (403, 406, 429, 501, 503) and 200 <= p_st < 500:
                    probe_clean_alive = True
            else:
                # 尚未观测到匿名 200（回退探测 <origin>/）：若返回无 WAF 拦截特征的应用层 RBAC JSON 401/403/404，说明请求已穿透网关抵达业务层
                if not p_sig.get("blocked") and p_st not in (406, 429, 501, 503) and 200 <= p_st < 500:
                    probe_clean_alive = True
        except Exception as exc:                                  # noqa: BLE001
            if exc.__class__.__name__ == "OutOfScope":
                with self._lock:
                    st = self._get_state(origin)
                    st.probe_in_flight = False
                return
            probe_clean_alive = False
            probe_err = type(exc).__name__

        audit_event = None
        audit_fields: dict = {}
        new_proxy_to_apply: str | None = None
        should_apply_proxy = False

        with self._lock:
            st = self._get_state(origin)
            st.probe_in_flight = False
            if probe_clean_alive:
                st.waf_detected = True
                st.consecutive_waf_blocks = 0
                audit_event = "rate_guard_payload_waf_confirmed"
                audit_fields = {
                    "origin": origin,
                    "baseline_url": probe_url,
                    "baseline_status": probe_status,
                }
            else:
                if self._proxy_pool and (self._active_proxy_idx + 1) < len(self._proxy_pool):
                    self._active_proxy_idx += 1
                    new_proxy_to_apply = self._proxy_pool[self._active_proxy_idx]
                    should_apply_proxy = True
                    st.rate_limit_trips = 0
                    st.rate_limited_routes.clear()
                    st.waf_hits = 0
                    st.consecutive_waf_blocks = 0
                    st.conn_errors = 0
                    st.clean_streak = 0
                    st.exhausted = False
                    st.throttled_single_slot = False
                    st.min_interval_sec = 0.0
                    st.cooldown_until = 0.0
                    st.next_allowed_at = 0.0
                    st.last_reason = "proxy_rotated"
                    audit_event = "rate_guard_proxy_rotated"
                    audit_fields = {
                        "origin": origin,
                        "proxy_index": self._active_proxy_idx,
                        "proxy_endpoint": redact_proxy_url(new_proxy_to_apply),
                        "pool_size": len(self._proxy_pool),
                        "baseline_status": probe_status,
                        **({"probe_error": probe_err} if probe_err else {}),
                    }
                else:
                    st.exhausted = True
                    st.last_reason = "ip_global_ban"
                    audit_event = "rate_guard_tripped"
                    audit_fields = {
                        "origin": origin,
                        "reason": "ip_global_ban",
                        "baseline_url": probe_url,
                        "baseline_status": probe_status,
                        "waf_hits": st.waf_hits,
                        **({"probe_error": probe_err} if probe_err else {}),
                    }

        if should_apply_proxy:
            self._notify_proxy_rotate(new_proxy_to_apply)
        self.save_state()
        if audit_event:
            self._emit_audit(audit_event, **audit_fields)

    def is_human_challenge_paused(self, url: str) -> bool:
        """查询目标端点是否已命中人机挑战（CAPTCHA）并处于合规暂停态（0 自动重试）。"""
        origin = self._origin_of(url)
        ep_key = str(url or "").split("?", 1)[0].split("#", 1)[0]
        if not origin or not ep_key:
            return False
        with self._lock:
            st = self._origins.get(origin)
            if st is None:
                return False
            return ep_key in (st.human_challenge_endpoints or ())

    def clear_human_challenge(self, url: str) -> bool:
        """在操作者于可见浏览器人工完成人机验证并返回正常 200 后，解除该端点的暂停状态。"""
        origin = self._origin_of(url)
        ep_key = str(url or "").split("?", 1)[0].split("#", 1)[0]
        if not origin or not ep_key:
            return False
        removed = False
        with self._lock:
            st = self._origins.get(origin)
            if st is not None and ep_key in (st.human_challenge_endpoints or ()):
                st.human_challenge_endpoints = [x for x in st.human_challenge_endpoints if x != ep_key]
                if not st.human_challenge_endpoints and st.last_reason == "human_challenge_required":
                    st.last_reason = ""
                    if st.rate_limit_trips == 0 and st.waf_hits == 0:
                        st.throttled_single_slot = False
                removed = True
        if removed:
            self.save_state()
        return removed

    def list_human_challenge_endpoints(self) -> list[str]:
        """返回全部处于人机挑战合规暂停态的端点清单（去重有序）。"""
        out: list[str] = []
        with self._lock:
            for st in self._origins.values():
                for ep in (st.human_challenge_endpoints or ()):
                    if ep not in out:
                        out.append(ep)
        return out

    def record_response(self, url: str, status: int, headers=None, body: str = "") -> str | None:
        origin = self._origin_of(url)
        with self._lock:
            b_sig = dict(self._get_state(origin).clean_baseline_sig) if isinstance(
                self._get_state(origin).clean_baseline_sig, dict
            ) else None
        sig = classify_defense_signal(status, headers, body, baseline_sig=b_sig)
        audit_payload = None
        tripped_payload = None
        action: str | None = None
        state_dirty = False
        need_ip_ban_probe = False
        probe_url = ""
        probe_has_verified_baseline = False
        unified_on = unified_rate_guard_enabled()

        with self._lock:
            st = self._get_state(origin)
            now = self._clock()
            st.conn_errors = 0
            if sig.get("human_challenge_required") is True or sig["kind"] == "human_challenge":
                ep_key = str(url or "").split("?", 1)[0].split("#", 1)[0]
                if ep_key and ep_key not in st.human_challenge_endpoints:
                    st.human_challenge_endpoints.append(ep_key)
                    if len(st.human_challenge_endpoints) > 64:
                        del st.human_challenge_endpoints[:-64]
                st.last_reason = "human_challenge_required"
                st.throttled_single_slot = True
                action = "human_challenge"
                state_dirty = True
                audit_payload = {
                    "origin": origin, "kind": "human_challenge",
                    "reason": "human_challenge_required", "endpoint": ep_key,
                    "retry_allowed": False,
                }
            elif sig["kind"] == "rate_limit" or sig.get("rule") == "cf-mitigated:challenge":
                st.clean_streak = 0
                st.rate_limit_trips += 1
                rb = _route_bucket_of(url)
                if rb and rb not in st.rate_limited_routes:
                    st.rate_limited_routes.append(rb)
                    if len(st.rate_limited_routes) > 64:
                        del st.rate_limited_routes[:-64]
                st.throttled_single_slot = True
                st.last_reason = str(sig["rule"] or f"http_{status}")
                if sig["kind"] == "waf_block":
                    st.waf_detected = True
                    st.consecutive_waf_blocks += 1
                idx = min(st.rate_limit_trips, len(self._ladder)) - 1
                step_delay = self._ladder[idx]
                if sig["retry_after"] is not None:
                    ra_floor = min(self._max_wait, max(0.0, float(sig["retry_after"])))
                    delay = self._apply_jitter(max(step_delay, ra_floor), floor_val=ra_floor)
                else:
                    delay = self._apply_jitter(min(self._max_wait, step_delay), floor_val=0.0)
                p_idx = min(st.rate_limit_trips, len(self._pacing)) - 1
                st.min_interval_sec = max(st.min_interval_sec, self._pacing[p_idx])
                st.cooldown_until = max(st.cooldown_until, now + delay)
                st.backoff_events += 1
                action = "rate_limit"
                state_dirty = True
                if st.rate_limit_trips > self._hard_ban_trips:
                    st.exhausted = True
                    tripped_payload = {
                        "origin": origin, "reason": st.last_reason,
                        "trips": st.rate_limit_trips,
                    }
                else:
                    audit_payload = {
                        "origin": origin, "kind": sig["kind"], "reason": st.last_reason,
                        "wait_sec": round(delay, 3), "throttled_concurrency": 1,
                    }
            elif sig["kind"] == "waf_block":
                st.clean_streak = 0
                st.waf_detected = True
                if sig.get("rule") == "html_challenge_shell":
                    st.waf_hits = max(st.waf_hits + 1, self._waf_after)
                    delay = self._apply_jitter(min(self._max_wait, self._ladder[0]), floor_val=0.0)
                    st.cooldown_until = max(st.cooldown_until, now + delay)
                else:
                    st.waf_hits += 1
                st.consecutive_waf_blocks += 1
                st.last_reason = str(sig["rule"] or "waf_block")
                action = "waf_block"
                state_dirty = True
                if st.waf_hits >= self._waf_after:
                    st.throttled_single_slot = True
                    st.min_interval_sec = max(st.min_interval_sec, self._pacing[0])
                    st.backoff_events += 1
                    audit_payload = {
                        "origin": origin, "kind": "waf_block", "reason": st.last_reason,
                        "wait_sec": round(st.min_interval_sec, 3), "throttled_concurrency": 1,
                    }
                if (
                    unified_on
                    and not st.exhausted
                    and not st.probe_in_flight
                    and st.consecutive_waf_blocks >= self._ip_ban_probe_after
                ):
                    st.probe_in_flight = True
                    probe_has_verified_baseline = bool(st.clean_baseline_url)
                    probe_url = st.clean_baseline_url or f"{origin}/"
                    need_ip_ban_probe = True
            elif 200 <= int(status) < 400:
                if st.consecutive_waf_blocks > 0:
                    st.consecutive_waf_blocks = 0
                    state_dirty = True
                st.clean_streak += 1
                if not unified_on:
                    st.rate_limit_trips = 0
                    st.rate_limited_routes.clear()
                    if st.clean_streak >= 5:
                        st.throttled_single_slot = False
                        st.min_interval_sec = 0.0
                        st.waf_hits = 0
                else:
                    if st.rate_limit_trips == 0 and st.waf_hits == 0 and not st.throttled_single_slot:
                        st.clean_streak = 0
                    elif st.clean_streak >= self._step_down_streak:
                        st.clean_streak = 0
                        if st.rate_limit_trips > 0:
                            st.rate_limit_trips = max(0, st.rate_limit_trips - 1)
                            if st.rate_limit_trips == 0:
                                st.rate_limited_routes.clear()
                        elif st.waf_hits > 0:
                            st.waf_hits = max(0, st.waf_hits - self._waf_after)
                        self._recompute_pacing_locked(st)
                        state_dirty = True
            elif 400 <= int(status) < 500 and not sig.get("blocked"):
                if st.consecutive_waf_blocks > 0:
                    st.consecutive_waf_blocks = 0
                    state_dirty = True

        if state_dirty:
            self.save_state()
        if tripped_payload is not None:
            self._emit_audit("rate_guard_tripped", **tripped_payload)
        elif audit_payload is not None and audit_payload.get("kind") == "human_challenge":
            self._emit_audit("rate_guard_human_challenge_paused", **audit_payload)
        elif audit_payload is not None:
            self._emit_audit("rate_guard_backoff", **audit_payload)
        if need_ip_ban_probe:
            self._execute_ip_ban_probe(
                origin,
                probe_url,
                b_sig,
                has_verified_baseline=probe_has_verified_baseline,
            )
        return action

    def record_error(self, url: str, exc: BaseException) -> None:
        if isinstance(exc, RateLimitCircuitOpen):
            return
        if not isinstance(exc, (Timeout, HTTPConnectionError, ChunkedEncodingError, ConnectionError, TimeoutError, OSError)):
            return
        origin = self._origin_of(url)
        audit_payload = None
        tripped_payload = None
        state_dirty = False
        with self._lock:
            st = self._get_state(origin)
            now = self._clock()
            st.clean_streak = 0
            st.conn_errors += 1
            st.last_reason = "conn_reset"
            if st.conn_errors >= self._conn_after:
                st.rate_limit_trips += 1
                st.throttled_single_slot = True
                idx = min(st.rate_limit_trips, len(self._ladder)) - 1
                delay = self._apply_jitter(min(self._max_wait, self._ladder[idx]), floor_val=0.0)
                st.min_interval_sec = max(st.min_interval_sec, self._pacing[0])
                st.cooldown_until = max(st.cooldown_until, now + delay)
                st.backoff_events += 1
                state_dirty = True
                if st.rate_limit_trips > self._hard_ban_trips:
                    st.exhausted = True
                    tripped_payload = {
                        "origin": origin, "reason": "conn_reset_exhausted",
                        "trips": st.rate_limit_trips,
                    }
                else:
                    audit_payload = {
                        "origin": origin, "kind": "conn_reset", "reason": "conn_reset",
                        "wait_sec": round(delay, 3), "throttled_concurrency": 1,
                    }
        if state_dirty:
            self.save_state()
        if tripped_payload is not None:
            self._emit_audit("rate_guard_tripped", **tripped_payload)
        elif audit_payload is not None and audit_payload.get("kind") == "human_challenge":
            self._emit_audit("rate_guard_human_challenge_paused", **audit_payload)
        elif audit_payload is not None:
            self._emit_audit("rate_guard_backoff", **audit_payload)


_current_survival = ContextVar("survival_guard", default=None)
_PROCESS_SURVIVAL_LOCK = threading.Lock()
_PROCESS_SURVIVAL_GUARD: BlackboxSurvivalGuard | None = None


def current_run_guard() -> BlackboxSurvivalGuard | None:
    if not l2_rate_guard_enabled():
        return None
    ctx_g = _current_survival.get()
    if ctx_g is not None:
        return ctx_g
    with _PROCESS_SURVIVAL_LOCK:
        return _PROCESS_SURVIVAL_GUARD


@contextmanager
def use_run_guard(guard: BlackboxSurvivalGuard | None):
    global _PROCESS_SURVIVAL_GUARD
    token = _current_survival.set(guard)
    with _PROCESS_SURVIVAL_LOCK:
        prev_proc = _PROCESS_SURVIVAL_GUARD
        _PROCESS_SURVIVAL_GUARD = guard
    try:
        yield guard
    finally:
        with _PROCESS_SURVIVAL_LOCK:
            _PROCESS_SURVIVAL_GUARD = prev_proc
        _current_survival.reset(token)


def _make_rundir_audit_cb(rundir: str):
    rg_log = os.path.join(str(rundir), "logs", "rate_guard.jsonl")

    def _audit_cb(event_name, fields):
        try:
            os.makedirs(os.path.dirname(rg_log), exist_ok=True)
            ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            rec = {"event": event_name, "ts": ts, **(fields if isinstance(fields, dict) else {})}
            with open(rg_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError:
            pass

    return _audit_cb


def _prewarm_clean_baseline_from_rundir(guard: BlackboxSurvivalGuard, rundir: str) -> None:
    l0_path = os.path.join(str(rundir), "l0_endpoints.json")
    if not os.path.isfile(l0_path):
        return
    target_origin = ""
    meta_path = os.path.join(str(rundir), "meta.json")
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, encoding="utf-8", errors="replace") as mfh:
                meta = json.loads(mfh.read(262144))
            if isinstance(meta, dict) and isinstance(meta.get("target"), str) and meta["target"].strip():
                target_origin = BlackboxSurvivalGuard._origin_of(meta["target"].strip())
        except Exception:                                         # noqa: BLE001
            target_origin = ""
    try:
        with open(l0_path, encoding="utf-8", errors="replace") as fh:
            rows = json.loads(fh.read(1048576))
    except Exception:                                             # noqa: BLE001
        return
    if not isinstance(rows, list):
        return
    candidates: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if str(row.get("method") or "GET").strip().upper() != "GET":
            continue
        if row.get("status") != 200:
            continue
        if row.get("auth_required") is True:
            continue
        obs_by = row.get("observed_by")
        if isinstance(obs_by, list) and obs_by and "anonymous" not in obs_by:
            continue
        elif isinstance(obs_by, str) and obs_by.strip() and obs_by.strip() != "anonymous":
            continue
        raw_u = str(row.get("url") or row.get("endpoint") or "").strip()
        if not raw_u or "{" in raw_u:
            continue
        if target_origin and BlackboxSurvivalGuard._origin_of(raw_u) != target_origin:
            continue
        candidates.append(raw_u)
    # 优先无查询参数的根/静态公开 GET 200 URL
    candidates.sort(key=lambda u: (1 if bool(urlsplit(u).query) else 0, len(urlsplit(u).path or "/")))
    for u in candidates[:4]:
        if guard.register_clean_baseline(u, 200):
            break


def _resolve_rundir_proxy_pool(rundir: str, explicit_pool: list[str] | None = None) -> list[str]:
    if isinstance(explicit_pool, list):
        return [str(p).strip() for p in explicit_pool if isinstance(p, str) and str(p).strip()]
    meta_path = os.path.join(str(rundir), "meta.json")
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, encoding="utf-8", errors="replace") as fh:
                meta = json.loads(fh.read(262144))
            cfg = meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}
            raw_pp = cfg.get("proxy_pool")
            if isinstance(raw_pp, str) and raw_pp.strip():
                return load_proxy_pool_file(raw_pp.strip(), strict=False)
            if isinstance(raw_pp, list):
                out: list[str] = []
                for item in raw_pp:
                    if isinstance(item, str) and item.strip():
                        try:
                            out.append(validate_proxy_url(item))
                        except ValueError:
                            continue
                return out
        except Exception:                                         # noqa: BLE001
            pass
    env_pp = os.environ.get("FX_PROXY_POOL_FILE", "").strip()
    if env_pp:
        return load_proxy_pool_file(env_pp, strict=False)
    return []


@contextmanager
def open_rundir_guard(
    rundir: str | None,
    *,
    proxy_pool: list[str] | None = None,
    on_proxy_rotate=None,
    baseline_probe_fn=None,
    legacy_in_memory: bool = False,
):
    """打开与 <rundir>/rate_guard_state.json 绑定的跨阶段持久化生存护栏（已有同路径活跃实例则直接复用）。"""
    if not l2_rate_guard_enabled() or not rundir:
        yield None
        return

    if not unified_rate_guard_enabled():
        if legacy_in_memory:
            mem_guard = BlackboxSurvivalGuard(audit_callback=_make_rundir_audit_cb(str(rundir)))
            with use_run_guard(mem_guard):
                yield mem_guard
        else:
            yield current_run_guard()
        return

    state_path = os.path.abspath(os.path.join(str(rundir), "rate_guard_state.json"))
    existing = current_run_guard()
    if existing is not None and getattr(existing, "state_path", None) == state_path:
        yield existing
        return

    eff_rotate = on_proxy_rotate
    prev_proxy = None
    _tools_mod = None
    try:
        if __package__:
            from . import tools as _tools_mod  # type: ignore[no-redef]
        else:
            import tools as _tools_mod  # type: ignore[no-redef]
        prev_proxy = _tools_mod.get_active_proxy()
        if eff_rotate is None:
            eff_rotate = _tools_mod.set_active_proxy
    except Exception:                                             # noqa: BLE001
        _tools_mod = None

    eff_pool = _resolve_rundir_proxy_pool(str(rundir), proxy_pool)
    guard = BlackboxSurvivalGuard(
        state_path=state_path,
        audit_callback=_make_rundir_audit_cb(str(rundir)),
        proxy_pool=eff_pool,
        on_proxy_rotate=eff_rotate,
        baseline_probe_fn=baseline_probe_fn,
    )
    _prewarm_clean_baseline_from_rundir(guard, str(rundir))
    try:
        with use_run_guard(guard):
            yield guard
    finally:
        guard.save_state()
        if eff_pool and callable(eff_rotate):
            try:
                eff_rotate(prev_proxy)
            except Exception:                                     # noqa: BLE001
                pass


def read_origin_guard_state(url: str, *, log_path: str | None = None, rundir: str | None = None) -> dict:
    """只读查询某目标 URL 所在 origin 的当前限流/熔断状态（优先活跃内存实例，其次定位 rate_guard_state.json）。"""
    if not l2_rate_guard_enabled() or not unified_rate_guard_enabled():
        return {}
    origin = BlackboxSurvivalGuard._origin_of(url)
    if not origin or origin == "://":
        return {}
    live = current_run_guard()
    if live is not None:
        snap = live.snapshot().get(origin)
        if isinstance(snap, dict):
            return snap

    cand_dirs: list[str] = []
    if isinstance(rundir, str) and rundir.strip():
        cand_dirs.append(os.path.abspath(rundir.strip()))
    if isinstance(log_path, str) and log_path.strip():
        lp_dir = os.path.dirname(os.path.abspath(log_path.strip()))
        cand_dirs.append(lp_dir)
        cand_dirs.append(os.path.dirname(lp_dir))

    for d in cand_dirs:
        if not d:
            continue
        sp = os.path.join(d, "rate_guard_state.json")
        if not os.path.isfile(sp):
            continue
        try:
            with open(sp, encoding="utf-8", errors="replace") as fh:
                doc = json.loads(fh.read(524288))
        except Exception:                                         # noqa: BLE001
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("origins"), dict):
            continue
        item = doc["origins"].get(origin)
        if isinstance(item, dict):
            return {
                "exhausted": bool(item.get("exhausted")),
                "throttled_single_slot": bool(item.get("throttled_single_slot")),
                "min_interval_sec": _safe_nonneg_float(item.get("min_interval_sec"), 0.0),
                "waf_detected": bool(item.get("waf_detected")),
                "rate_limit_trips": _safe_nonneg_int(item.get("rate_limit_trips"), 0),
                "last_reason": str(item.get("last_reason") or ""),
            }
    return {}


def is_url_globally_throttled(url: str) -> bool:
    """查询当前活跃生存护栏是否处于源站级全局限流/硬封禁态。"""
    live = current_run_guard()
    if live is None:
        return False
    return bool(live.is_origin_globally_throttled(url))
