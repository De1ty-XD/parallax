"""Per-run, thread-safe admission control and adaptive survival guard for HTTP requests."""
from __future__ import annotations
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import timezone
from email.utils import parsedate_to_datetime
import json, math, os, random, re, tempfile, threading, time
from urllib.parse import urlsplit
import requests
from requests.exceptions import ChunkedEncodingError, ConnectionError as HTTPConnectionError, Timeout

if __package__:
    from .http_common import header_value, is_attachment
else:
    from http_common import header_value, is_attachment

def _import_tools():
    try:
        if __package__:
            from . import tools as _t  # type: ignore[no-redef]
        else:
            import tools as _t  # type: ignore[no-redef]
        return _t
    except Exception:
        return None

def is_limit_response(status, headers):
    return status in (429, 503) or header_value(headers, "cf-mitigated").strip().lower() == "challenge"

def parse_retry_after(headers, *, now_wall=None):
    value = header_value(headers, "Retry-After").strip()
    if re.fullmatch(r"[0-9]+", value):
        return float(value)
    try:
        date = parsedate_to_datetime(value)
        return max(0.0, (date.replace(tzinfo=timezone.utc) if date.tzinfo is None else date).timestamp() - (time.time() if now_wall is None else now_wall))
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
    host = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else (parts.hostname or "")
    if parts.port is not None and parts.port != {"http": 80, "https": 443}.get(parts.scheme):
        host += f":{parts.port}"
    origin = f"{parts.scheme}://{host}"
    return (origin, "/" + parts.path.strip("/").partition("/")[0]), (origin, "*")

class RateBreaker:
    def __init__(self, *, clock=time.monotonic, wall_clock=time.time, cooldown_ladder=(2.0, 6.0),
                 soft_trip_after=3, timeout_trip_after=5, origin_trip_prefixes=2):
        self._clock, self._wall_clock, self._ladder = clock, wall_clock, tuple(cooldown_ladder)
        if not self._ladder or any(not math.isfinite(s) or s <= 0 for s in self._ladder):
            raise ValueError("cooldown_ladder requires positive finite delays")
        if min(soft_trip_after, timeout_trip_after, origin_trip_prefixes) < 1:
            raise ValueError("thresholds must be positive")
        self._soft, self._timeouts, self._origin_prefixes = soft_trip_after, timeout_trip_after, origin_trip_prefixes
        self._states, self._lock = {}, threading.Lock()

    def _blocked(self, keys, now):
        return next((k for k in keys if (s := self._states.get(k)) and (s.exhausted or s.open_until > now or s.half_open_busy)), None)

    def can_attempt(self, url):
        keys = _keys(url)
        with self._lock:
            return (False, self._states[key].last_reason) if (key := self._blocked(keys, self._clock())) else (True, "")

    def acquire(self, url):
        keys = _keys(url)
        with self._lock:
            if blocked := self._blocked(keys, self._clock()):
                self._states[blocked].skipped += 1
                return None
            prefix, origin = (self._states.setdefault(key, BucketState()) for key in keys)
            prefix.half_open_busy, origin.half_open_busy = bool(prefix.open_until), bool(origin.open_until)
            return Lease(*keys, prefix.epoch, origin.epoch, prefix.half_open_busy, origin.half_open_busy)

    def snapshot(self):
        with self._lock:
            return {key: replace(state) for key, state in self._states.items()}

    def _trip(self, state, reason, now, delay):
        state.trips, state.epoch, state.half_open_busy, state.fails, state.last_reason = state.trips + 1, state.epoch + 1, False, 0, reason
        state.exhausted = state.trips > len(self._ladder)
        state.open_until = max(state.open_until, now + max(self._ladder[min(state.trips, len(self._ladder)) - 1], delay))

    @staticmethod
    def _extend(state, deadline):
        if state.open_until > 0 and deadline > state.open_until:
            state.open_until = deadline
            if state.half_open_busy:
                state.epoch, state.half_open_busy = state.epoch + 1, False

    @staticmethod
    def _pass(state):
        if state.open_until:
            state.epoch += 1
        state.fails, state.trips, state.open_until, state.half_open_busy, state.last_reason = 0, 0, 0.0, False, ""

    def _record(self, lease, reason, wait=None, immediate=False):
        with self._lock:
            if lease.settled:
                return
            lease.settled = True
            now, state, origin, tripped = self._clock(), self._states[lease.key], self._states[lease.origin_key], False
            if lease.epoch != state.epoch:
                if wait:
                    self._extend(state, now + wait)
            elif not reason:
                self._pass(state)
            else:
                same_class = bool(state.last_reason) and ((state.last_reason == "conn_error") == (reason == "conn_error"))
                state.fails, state.last_reason = (state.fails + 1 if same_class else 1), reason
                if immediate or lease.is_half_open or state.fails >= (self._timeouts if reason == "conn_error" else self._soft):
                    self._trip(state, reason, now, wait or 0.0)
                    tripped = True
            if lease.origin_epoch != origin.epoch:
                if wait:
                    self._extend(origin, now + wait)
            elif lease.is_origin_half_open:
                self._trip(origin, reason, now, wait or 0.0) if reason else self._pass(origin)
            elif tripped:
                active = [s for (host, pfx), s in self._states.items() if host == lease.key[0] and pfx != "*" and (s.open_until > now or s.exhausted)]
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
            if not lease.settled:
                for key, epoch, owned in ((lease.key, lease.epoch, lease.is_half_open), (lease.origin_key, lease.origin_epoch, lease.is_origin_half_open)):
                    if owned and epoch == self._states[key].epoch:
                        self._states[key].half_open_busy = False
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

class RateLimitCircuitOpen(HTTPConnectionError):
    """连续跨越全部退避阶梯仍被目标硬封禁时抛出的快速熔断异常。"""

_WAF_CHALLENGE_HEADERS = ("x-waf-event", "x-waf-block", "x-waf-status", "x-cdn-block", "x-sucuri-id", "x-sucuri-block", "x-datadome", "x-aliyun-waf-block", "x-tencent-waf-block", "x-f5-asm-block")
_WAF_BODY_SIGNATURES_RE = re.compile(
    r"(?:Attention Required!\s*\|\s*Cloudflare|cf-error-details|Request blocked\.\s*We can't connect to the server|Mod_Security|ModSecurity Action|blocked by (?:waf|firewall|security policy)|SafeLine|Ray ID:\s*[0-9a-f]{12,}"
    r"|Access Denied[\s\S]{0,160}?Reference\s*#[0-9a-f.]+|errors\.aliyun\.com|(?:aliyun|alicdn)[\s\S]{0,200}?(?:web\s*application\s*firewall|\bwaf\b|request\s+blocked|访问被拦截|很抱歉[，,]由于您访问的URL有可能对网站造成安全威胁)"
    r"|waf\.tencent\.com|Tencent\s+Cloud\s+WAF|腾讯云\s*WAF|/_Incapsula_Resource|Incapsula\s+incident\s+ID|The\s+requested\s+URL\s+was\s+rejected\.\s*Please\s+consult\s+with\s+your\s+administrator[\s\S]{0,240}?support\s+ID)", re.I)
_JSON_RULE_KEY_RE = re.compile(r'"rule"\s*:\s*"([^"]{1,120})"')
_HTML_TAG_RE = re.compile(r"<(?:!doctype|html|head|body|script|form|div|iframe|meta|title)\b", re.I)
_HTML_CHALLENGE_SHELL_RE = re.compile(
    r"(?:cf-turnstile|challenges\.cloudflare\.com/turnstile|cf-chl-bypass|/cdn-cgi/challenge-platform/|\b__cf_chl_opt\b|\binitGeetest\b|\bgeetest_challenge\b|static\.geetest\.com|AWSC\.use\(\s*[\"']nc[\"']|g\.alicdn\.com/sd/ncpc/nc\.js|\baliyunCaptcha\b|datadome\.co/captcha|/_Incapsula_Resource\?SWJIYLWA)", re.I)
_GENERIC_CHALLENGE_MUTATION_RE = re.compile(r"(?:captcha-delivery|verify\s+you\s+are\s+human|checking\s+your\s+browser\s+before\s+accessing|enable\s+javascript\s+and\s+cookies\s+to\s+continue)", re.I)
_EXPLICIT_CAPTCHA_WIDGET_RE = re.compile(r"(?:\bg-recaptcha\b|google\.com/recaptcha|\bh-captcha\b|hcaptcha\.com/1/api\.js|cf-turnstile|challenges\.cloudflare\.com/turnstile|\b__cf_chl_opt\b|\binitGeetest\b|\bgeetest_challenge\b|datadome\.co/captcha|verify\s+you\s+are\s+human)", re.I)
_JSON_CAPTCHA_ERRORS = frozenset({"captcha_required", "invalid_captcha", "human_verification_required", "challenge_required", "turnstile_required", "recaptcha_required"})
_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
_UUID_SEG_RE = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.I)

def l2_rate_guard_enabled() -> bool:
    return os.environ.get("FX_L2_RATE_GUARD", "1").strip() != "0"

def unified_rate_guard_enabled() -> bool:
    return os.environ.get("FX_UNIFIED_RATE_GUARD", "1").strip() != "0"

def per_route_rate_guard_enabled() -> bool:
    return os.environ.get("FX_PER_ROUTE_RATE_GUARD", "1").strip() != "0"

def _route_bucket_of(url: str) -> str:
    kept = [s.lower() for rs in (urlsplit(str(url or "")).path or "/").split("/") if (s := rs.strip()) and not s.isdigit() and not _UUID_SEG_RE.match(s)]
    return "/" + "/".join(kept[:3]) if kept else "/"

def _to_finite_float(val) -> float | None:
    if isinstance(val, bool) or val is None or not isinstance(val, (int, float, str)):
        return None
    try:
        f = float(str(val).strip()) if isinstance(val, str) else float(val)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError, OverflowError):
        return None

def _safe_nonneg_int(val, default: int = 0) -> int:
    if isinstance(val, bool) or val is None or (isinstance(val, float) and not math.isfinite(val)):
        return default
    try:
        return max(0, int(val))
    except (TypeError, ValueError, OverflowError):
        return default

def _safe_nonneg_float(val, default: float = 0.0) -> float:
    f = _to_finite_float(val)
    return f if (f is not None and f >= 0.0) else default

def _parse_positive_retry_val(val) -> float | None:
    f = _to_finite_float(val)
    return f if (f is not None and f > 0.0) else None

def _read_json_file(path: str, max_bytes: int = 524288):
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return json.loads(fh.read(max_bytes))
    except Exception:                                             # noqa: BLE001
        return None

def _push_capped(lst: list[str], item: str, cap: int = 64) -> None:
    if item and item not in lst:
        lst.append(item)
        if len(lst) > cap:
            del lst[:-cap]

def redact_proxy_url(proxy_url: str | None) -> str:
    if not (raw := str(proxy_url or "").strip()):
        return ""
    try:
        sp = urlsplit(raw)
        if host := (sp.hostname or ""):
            host_fmt = f"[{host}]" if (":" in host and not host.startswith("[")) else host
            return f"{(sp.scheme or 'http').lower()}://{host_fmt}{f':{sp.port}' if sp.port is not None else ''}"
    except Exception:                                             # noqa: BLE001
        pass
    if "@" in raw:
        scheme_pfx = (raw.split("://", 1)[0] + "://") if "://" in raw else ""
        return scheme_pfx + raw.split("://", 1)[-1].rsplit("@", 1)[-1].split("/", 1)[0]
    return "<redacted_proxy>"

def validate_proxy_url(raw_line: str) -> str:
    s = str(raw_line or "").strip()
    if not s or any(ch in s for ch in "\r\n\t\x00 "):
        raise ValueError("代理地址包含空白或控制字符")
    sp = urlsplit(s)
    if (scheme := (sp.scheme or "").lower()) not in _ALLOWED_PROXY_SCHEMES:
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
    if not (p := str(path or "").strip()):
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
                if (ln := raw_ln.strip()) and not ln.startswith("#"):
                    try:
                        if (valid_u := validate_proxy_url(ln)) not in out:
                            out.append(valid_u)
                    except ValueError as exc:
                        if strict:
                            raise ValueError(f"代理池文件第 {lineno} 行格式非法：{exc}") from exc
    except OSError as exc:
        if strict:
            raise ValueError(f"读取代理池文件失败：{exc}") from exc
        return []
    if strict and not out:
        raise ValueError(f"代理池文件未包含任何有效代理地址：{norm_p}")
    return out

def classify_defense_signal(status, headers=None, body: str = "", *, baseline_sig: dict | None = None) -> dict:
    out = {"blocked": False, "kind": "none", "rule": None, "retry_after": None, "source": "none", "soft_block": False}
    try:
        st = int(status)
    except (TypeError, ValueError):
        return out
    hdrs = headers if isinstance(headers, dict) or hasattr(headers, "items") else {}
    wait = parse_retry_after(hdrs) if st in (429, 503) else None
    if st == 429 or (st == 503 and wait is not None):
        return {**out, "blocked": True, "kind": "rate_limit", "rule": f"http_{st}", "retry_after": wait, "source": "status"}
    if header_value(hdrs, "cf-mitigated").strip().lower() == "challenge":
        return {**out, "blocked": True, "kind": "waf_block", "rule": "cf-mitigated:challenge", "retry_after": wait, "source": "header"}
    if st in (403, 406, 429, 501, 503):
        for hk in _WAF_CHALLENGE_HEADERS:
            if hv := header_value(hdrs, hk).strip():
                return {**out, "blocked": True, "kind": "waf_block", "rule": f"{hk}:{hv[:40]}", "source": "header"}
    raw_body = str(body or "")
    b_str = raw_body[:8192]
    if 200 <= st < 300 and unified_rate_guard_enabled() and b_str:
        if (stripped := b_str.lstrip()).startswith("{"):
            parsed = None
            for cand in (stripped, raw_body if len(raw_body) <= 32768 else ""):
                if cand:
                    try:
                        parsed = json.loads(cand)
                        break
                    except (TypeError, ValueError):
                        pass
            if isinstance(parsed, dict):
                parsed_retry = next((pr for rk in ("retry_after", "retryAfter") if (pr := _parse_positive_retry_val(parsed.get(rk))) is not None), None)
                code_is_429 = any(not isinstance(cv := parsed.get(ck), bool) and (cv == 429 or (isinstance(cv, str) and cv.strip() == "429")) for ck in ("code", "status", "errno", "statusCode", "error_code"))
                ev_lows = [ev.strip().lower() for ek in ("error", "type", "code", "message") if isinstance(ev := parsed.get(ek), str)]
                if parsed.get("captcha_required") is True or any(el in _JSON_CAPTCHA_ERRORS or "captcha_required" in el for el in ev_lows):
                    return {**out, "blocked": True, "kind": "human_challenge", "soft_block": True, "human_challenge_required": True, "rule": "json_human_challenge", "source": "body_json"}
                if code_is_429 or parsed_retry is not None or any(el in ("rate_limit_exceeded", "too_many_requests") for el in ev_lows):
                    return {**out, "blocked": True, "kind": "rate_limit", "soft_block": True, "rule": "json_soft_429", "retry_after": parsed_retry if parsed_retry is not None else parse_retry_after(hdrs), "source": "body_json"}
        if _HTML_TAG_RE.search(b_str):
            matched_shell = bool(_HTML_CHALLENGE_SHELL_RE.search(b_str)) or (
                isinstance(baseline_sig, dict) and _safe_nonneg_int(baseline_sig.get("length"), 0) >= 512 and not bool(baseline_sig.get("has_challenge"))
                and len(raw_body) < 4096 and "<script" in b_str.lower() and bool(_GENERIC_CHALLENGE_MUTATION_RE.search(b_str)))
            if matched_shell:
                return {**out, "blocked": True, "kind": "waf_block", "soft_block": True, "human_challenge_required": bool(_EXPLICIT_CAPTCHA_WIDGET_RE.search(b_str)), "rule": "html_challenge_shell", "source": "body_html"}
            if _EXPLICIT_CAPTCHA_WIDGET_RE.search(b_str):
                return {**out, "blocked": True, "kind": "human_challenge", "soft_block": True, "human_challenge_required": True, "rule": "html_captcha_widget", "source": "body_html"}
    if st in (403, 406, 501, 503) and b_str:
        if m_rule := _JSON_RULE_KEY_RE.search(b_str):
            return {**out, "blocked": True, "kind": "waf_block", "rule": m_rule.group(1), "source": "body"}
        if _WAF_BODY_SIGNATURES_RE.search(b_str):
            return {**out, "blocked": True, "kind": "waf_block", "rule": "waf_signature", "source": "body"}
        if st == 403 and not (b_str.lstrip().startswith("{") and '"rule"' not in (low := b_str.lower()) and "waf" not in low):
            low = b_str.lower()
            if not re.search(r"\bnot\s+blocked\b", low) and re.search(r"\b(?:waf|blocked|edge)\b", low):
                return {**out, "blocked": True, "kind": "waf_block", "rule": "body_keyword", "source": "body"}
    return out

_ORIGIN_BOOL_FIELDS = ("throttled_single_slot", "waf_detected", "exhausted")
_ORIGIN_INT_FIELDS = ("rate_limit_trips", "waf_hits", "consecutive_waf_blocks", "conn_errors", "clean_streak", "backoff_events", "skipped")
_ORIGIN_LIST_FIELDS = ("human_challenge_endpoints", "rate_limited_routes")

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
    human_challenge_endpoints: list[str] = field(default_factory=list)
    rate_limited_routes: list[str] = field(default_factory=list)
    exhausted_routes: list[str] = field(default_factory=list)
    serial_lock: threading.RLock = field(default_factory=threading.RLock)

class BlackboxSurvivalGuard:
    def __init__(self, *, clock=time.monotonic, wall_clock=time.time, sleeper=time.sleep, cooldown_ladder=(1.0, 3.0, 8.0),
                 pacing_ladder=(0.15, 0.4, 1.0), max_wait_sec=20.0, waf_throttle_after=2, conn_trip_after=4, hard_ban_after_trips=4,
                 audit_callback=None, state_path: str | None = None, step_down_streak: int = 8, jitter_ratio: float = 0.25, rng=None,
                 ip_ban_probe_after: int = 5, baseline_probe_fn=None, proxy_pool: list[str] | None = None, on_proxy_rotate=None):
        self._clock, self._wall_clock, self._sleeper = clock, wall_clock, sleeper
        self._ladder, self._pacing = tuple(float(x) for x in cooldown_ladder), tuple(float(x) for x in pacing_ladder)
        self._max_wait, self._waf_after = max(0.05, float(max_wait_sec)), max(1, int(waf_throttle_after))
        self._conn_after, self._hard_ban_trips = max(1, int(conn_trip_after)), max(1, int(hard_ban_after_trips))
        self._audit_cb, self._state_path = audit_callback, (os.path.abspath(str(state_path)) if state_path else None)
        self._step_down_streak, self._jitter_ratio = max(1, int(step_down_streak)), max(0.0, min(0.9, float(jitter_ratio)))
        self._rng, self._ip_ban_probe_after = (rng if rng is not None else random.Random()), max(1, int(ip_ban_probe_after))
        self._baseline_probe_fn, self._on_proxy_rotate = baseline_probe_fn, on_proxy_rotate
        self._proxy_pool = [str(p).strip() for p in (proxy_pool or ()) if isinstance(p, str) and str(p).strip()]
        self._active_proxy_idx = 0 if self._proxy_pool else -1
        self._origins, self._lock = {}, threading.Lock()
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
            return self._proxy_pool[self._active_proxy_idx] if (self._proxy_pool and 0 <= self._active_proxy_idx < len(self._proxy_pool)) else None

    def active_proxy_index(self) -> int:
        with self._lock:
            return self._active_proxy_idx

    def _apply_jitter(self, base_val: float, *, floor_val: float = 0.0) -> float:
        base, floor = max(0.0, float(base_val)), max(0.0, float(floor_val))
        if base <= 0.0 and floor <= 0.0:
            return 0.0
        factor = (1.0 + float(self._rng.uniform(-self._jitter_ratio, self._jitter_ratio))) if (unified_rate_guard_enabled() and self._jitter_ratio > 0.0) else 1.0
        return min(self._max_wait, max(floor, base * factor))

    def _recompute_pacing_locked(self, st: _SurvivalOriginState) -> None:
        if st.rate_limit_trips > 0:
            st.min_interval_sec, st.throttled_single_slot = self._pacing[min(st.rate_limit_trips, len(self._pacing)) - 1], True
        elif st.waf_hits >= self._waf_after:
            st.min_interval_sec, st.throttled_single_slot = self._pacing[0], True
        else:
            st.min_interval_sec, st.throttled_single_slot, st.waf_hits = 0.0, False, 0

    def _emit_audit(self, event: str, **fields) -> None:
        if callable(self._audit_cb):
            try:
                self._audit_cb(event, fields)
            except Exception:                                     # noqa: BLE001
                pass

    def _flush_events(self, state_dirty: bool, tripped: dict | None, audit_p: dict | None) -> None:
        if state_dirty:
            self.save_state()
        if tripped is not None:
            self._emit_audit("rate_guard_tripped", **tripped)
        elif audit_p is not None:
            self._emit_audit("rate_guard_human_challenge_paused" if audit_p.get("kind") == "human_challenge" else "rate_guard_backoff", **audit_p)

    def _get_state(self, origin: str) -> _SurvivalOriginState:
        return self._origins.setdefault(origin, _SurvivalOriginState())

    def load_state(self) -> bool:
        if not self._state_path or not unified_rate_guard_enabled():
            return False
        doc = _read_json_file(self._state_path, 524288)
        if not isinstance(doc, dict) or not isinstance(doc.get("origins"), dict):
            return False
        now_mono, now_wall = float(self._clock()), float(self._wall_clock())
        saved_wall = _safe_nonneg_float(doc.get("saved_wall_ts"), default=now_wall)
        elapsed_wall = max(0.0, now_wall - saved_wall) if now_wall >= saved_wall else 0.0
        with self._lock:
            raw_pidx = doc.get("active_proxy_idx")
            if self._proxy_pool and not isinstance(raw_pidx, bool) and isinstance(raw_pidx, int) and 0 <= raw_pidx < len(self._proxy_pool):
                self._active_proxy_idx = raw_pidx
            for orig_key, item in doc["origins"].items():
                if not isinstance(orig_key, str) or not (orig := orig_key.strip()) or not isinstance(item, dict):
                    continue
                st = self._get_state(orig)
                for bf in _ORIGIN_BOOL_FIELDS:
                    setattr(st, bf, bool(item.get(bf)))
                for inf in _ORIGIN_INT_FIELDS:
                    setattr(st, inf, _safe_nonneg_int(item.get(inf), 0))
                for lf in _ORIGIN_LIST_FIELDS:
                    if isinstance(raw_l := item.get(lf), list):
                        setattr(st, lf, [str(x).strip() for x in raw_l if isinstance(x, str) and x.strip()][:64])
                st.min_interval_sec, st.last_reason = min(self._max_wait, _safe_nonneg_float(item.get("min_interval_sec"), 0.0)), str(item.get("last_reason") or "")[:160]
                if isinstance(cbu := item.get("clean_baseline_url"), str) and cbu.strip() and self._origin_of(cbu) == orig:
                    st.clean_baseline_url = cbu.strip()
                if isinstance(cbs := item.get("clean_baseline_sig"), dict):
                    st.clean_baseline_sig = {"length": _safe_nonneg_int(cbs.get("length"), 0), "has_challenge": bool(cbs.get("has_challenge"))}
                if (eff_rem := min(self._max_wait, max(0.0, _safe_nonneg_float(item.get("cooldown_remaining_sec"), 0.0) - elapsed_wall))) > 0.0:
                    st.cooldown_until = max(st.cooldown_until, now_mono + eff_rem)
                orig_pidx = item.get("active_proxy_idx")
                if self._proxy_pool and not isinstance(raw_pidx, int) and not isinstance(orig_pidx, bool) and isinstance(orig_pidx, int) and 0 <= orig_pidx < len(self._proxy_pool):
                    self._active_proxy_idx = orig_pidx
        return True

    def save_state(self) -> bool:
        if not self._state_path or not unified_rate_guard_enabled():
            return False
        with self._lock:
            if not self._origins and not os.path.exists(self._state_path) and not self._proxy_pool:
                return False
            now_mono, now_wall, pidx = float(self._clock()), float(self._wall_clock()), self._active_proxy_idx
            origins_payload = {
                orig: {**{bf: bool(getattr(st, bf)) for bf in _ORIGIN_BOOL_FIELDS}, **{inf: int(getattr(st, inf)) for inf in _ORIGIN_INT_FIELDS},
                       **{lf: list(getattr(st, lf) or []) for lf in _ORIGIN_LIST_FIELDS}, "min_interval_sec": round(float(st.min_interval_sec), 4),
                       "last_reason": str(st.last_reason or ""), "clean_baseline_url": str(st.clean_baseline_url or ""),
                       "clean_baseline_sig": dict(st.clean_baseline_sig) if isinstance(st.clean_baseline_sig, dict) else None,
                       "active_proxy_idx": int(pidx), "cooldown_remaining_sec": round(min(self._max_wait, max(0.0, float(st.cooldown_until) - now_mono)), 4)}
                for orig, st in self._origins.items()
            }
            payload = {"version": 1, "saved_wall_ts": round(now_wall, 4), "active_proxy_idx": int(pidx), "origins": origins_payload}
        tmp_path = None
        try:
            if parent := os.path.dirname(self._state_path):
                os.makedirs(parent, exist_ok=True)
            with tempfile.NamedTemporaryFile("w", dir=(parent or "."), prefix=".rate_guard_state_", suffix=".tmp", delete=False, encoding="utf-8") as tf:
                tmp_path = tf.name
                json.dump(payload, tf, ensure_ascii=False, indent=2)
                tf.write("\n")
                tf.flush()
            os.replace(tmp_path, self._state_path)
            return True
        except OSError:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            return False

    def register_clean_baseline(self, url: str, status: int, headers=None, body: str = "") -> bool:
        if not unified_rate_guard_enabled():
            return False
        try:
            st_code = int(status)
        except (TypeError, ValueError):
            return False
        raw_u = str(url or "").strip()
        if st_code != 200 or not raw_u or "{" in raw_u:
            return False
        sp, hdrs = urlsplit(raw_u), (headers if isinstance(headers, dict) or hasattr(headers, "items") else {})
        if sp.scheme.lower() not in ("http", "https") or not sp.hostname or is_attachment(hdrs) or classify_defense_signal(st_code, hdrs, body).get("blocked"):
            return False
        origin = self._origin_of(raw_u)
        clean_url = f"{sp.scheme.lower()}://{sp.netloc.rsplit('@', 1)[-1]}{sp.path or '/'}{f'?{sp.query}' if sp.query else ''}"
        body_len, changed = len(str(body or "")), False
        with self._lock:
            st = self._get_state(origin)
            if not st.clean_baseline_url or (bool(urlsplit(st.clean_baseline_url).query) and not sp.query):
                st.clean_baseline_url, st.clean_baseline_sig, changed = clean_url, {"length": body_len, "has_challenge": False}, True
            elif st.clean_baseline_url == clean_url and body_len > 0 and _safe_nonneg_int((st.clean_baseline_sig or {}).get("length"), 0) == 0:
                st.clean_baseline_sig, changed = {"length": body_len, "has_challenge": False}, True
        if changed:
            self.save_state()
        return changed

    def is_exhausted(self, url: str) -> bool:
        with self._lock:
            return bool((st := self._origins.get(self._origin_of(url))) and st.exhausted)

    def waf_observed(self, url: str) -> bool:
        with self._lock:
            return bool((st := self._origins.get(self._origin_of(url))) and st.waf_detected)

    def snapshot(self) -> dict[str, dict]:
        with self._lock:
            pidx, snap_fields = self._active_proxy_idx, (_ORIGIN_BOOL_FIELDS + _ORIGIN_INT_FIELDS + ("min_interval_sec", "last_reason", "clean_baseline_url"))
            return {orig: {**{k: getattr(st, k) for k in snap_fields}, "active_proxy_idx": pidx} for orig, st in self._origins.items()}

    def is_origin_globally_throttled(self, url: str) -> bool:
        with self._lock:
            st = self._origins.get(self._origin_of(url))
            return False if st is None else (True if st.exhausted else bool(st.throttled_single_slot and (
                st.waf_detected or bool(st.human_challenge_endpoints) or st.conn_errors >= self._conn_after
                or len(st.rate_limited_routes) >= 2 or not per_route_rate_guard_enabled())))

    @contextmanager
    def acquire_slot(self, url: str):
        origin, rb = self._origin_of(url), _route_bucket_of(url)
        with self._lock:
            st = self._get_state(origin)
            if st.exhausted:
                st.skipped += 1
                raise RateLimitCircuitOpen(f"rate_guard_circuit_open:{st.last_reason or 'hard_ban'}")
            if per_route_rate_guard_enabled() and rb and rb in st.exhausted_routes:
                st.skipped += 1
                raise RateLimitCircuitOpen(f"rate_guard_route_circuit_open:{st.last_reason or 'route_rate_limit'}")
            route_isolated_bypass = (per_route_rate_guard_enabled() and not st.waf_detected and not st.human_challenge_endpoints
                                     and st.conn_errors < self._conn_after and 0 < len(st.rate_limited_routes) < 2 and rb not in st.rate_limited_routes)
            need_serial, s_lock = (False if route_isolated_bypass else st.throttled_single_slot), st.serial_lock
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
                    raise RateLimitCircuitOpen(f"rate_guard_circuit_open:{st.last_reason or 'hard_ban'}")
                now = self._clock()
                if (target_ts := max(st.cooldown_until, st.next_allowed_at)) > now:
                    wait_s = min(self._max_wait, target_ts - now)
                if st.min_interval_sec > 0:
                    st.next_allowed_at = max(now, now + wait_s) + self._apply_jitter(st.min_interval_sec, floor_val=0.0)
            if wait_s > 0:
                self._sleeper(wait_s)
            yield origin
        finally:
            if need_serial:
                s_lock.release()

    def _default_baseline_probe(self, probe_url: str) -> tuple[int, dict, str]:
        _tools, act_px = _import_tools(), self.active_proxy_url()
        if _tools is not None:
            try:
                _tools.check_scope(probe_url)
                act_px = act_px or _tools.get_active_proxy()
            except Exception as exc:
                if exc.__class__.__name__ == "OutOfScope":
                    raise
        sess = requests.Session()
        sess.trust_env = False
        if act_px:
            sess.proxies = {"http": act_px, "https": act_px}
        try:
            resp = sess.get(probe_url, headers={"User-Agent": "PARALLAX/1.1 (+baseline-health-probe)"}, timeout=5, allow_redirects=False, verify=False)
            return int(resp.status_code), dict(resp.headers), (resp.text or "")[:8192]
        finally:
            sess.close()

    def _execute_ip_ban_probe(self, origin: str, probe_url: str, baseline_sig: dict | None, *, has_verified_baseline: bool = False, isolated_route: str = "") -> None:
        probe_clean_alive, probe_status, probe_err = False, None, ""
        try:
            if self._origin_of(probe_url) != origin:
                return
            if callable(self._baseline_probe_fn):
                raw_res = self._baseline_probe_fn(probe_url)
                if isinstance(raw_res, tuple) and len(raw_res) == 3:
                    p_st, p_hdrs, p_body = int(raw_res[0]), raw_res[1], str(raw_res[2] or "")[:8192]
                elif isinstance(raw_res, dict):
                    p_st, p_hdrs, p_body = int(raw_res.get("status", 0)), (raw_res.get("headers") or {}), str(raw_res.get("body") or "")[:8192]
                else:
                    p_st, p_hdrs, p_body = int(getattr(raw_res, "status_code", 0)), (getattr(raw_res, "headers", None) or {}), (getattr(raw_res, "text", "") or "")[:8192]
            else:
                p_st, p_hdrs, p_body = self._default_baseline_probe(probe_url)
            probe_status = p_st
            p_sig = classify_defense_signal(p_st, p_hdrs, p_body, baseline_sig=baseline_sig)
            deny_codes = (403, 406, 429, 501, 503) if has_verified_baseline else (406, 429, 501, 503)
            probe_clean_alive = bool(not p_sig.get("blocked") and p_st not in deny_codes and 200 <= p_st < 500)
        except Exception as exc:                                  # noqa: BLE001
            if exc.__class__.__name__ == "OutOfScope":
                with self._lock:
                    self._get_state(origin).probe_in_flight = False
                return
            probe_err = type(exc).__name__
        audit_event, audit_fields, new_proxy, should_rotate = None, {}, None, False
        with self._lock:
            st = self._get_state(origin)
            st.probe_in_flight = False
            if probe_clean_alive:
                if isolated_route:
                    _push_capped(st.exhausted_routes, isolated_route, 256)
                    audit_event, audit_fields = "rate_guard_route_isolated", {"origin": origin, "route_bucket": isolated_route, "baseline_url": probe_url, "baseline_status": probe_status}
                else:
                    st.waf_detected, st.consecutive_waf_blocks = True, 0
                    audit_event, audit_fields = "rate_guard_payload_waf_confirmed", {"origin": origin, "baseline_url": probe_url, "baseline_status": probe_status}
            elif self._proxy_pool and (self._active_proxy_idx + 1) < len(self._proxy_pool):
                self._active_proxy_idx += 1
                new_proxy, should_rotate = self._proxy_pool[self._active_proxy_idx], True
                st.rate_limit_trips = st.waf_hits = st.consecutive_waf_blocks = st.conn_errors = st.clean_streak = 0
                st.rate_limited_routes.clear()
                st.exhausted_routes.clear()
                st.exhausted, st.throttled_single_slot, st.last_reason = False, False, "proxy_rotated"
                st.min_interval_sec = st.cooldown_until = st.next_allowed_at = 0.0
                audit_event = "rate_guard_proxy_rotated"
                audit_fields = {"origin": origin, "proxy_index": self._active_proxy_idx, "proxy_endpoint": redact_proxy_url(new_proxy),
                                "pool_size": len(self._proxy_pool), "baseline_status": probe_status, **({"probe_error": probe_err} if probe_err else {})}
            else:
                st.exhausted, st.last_reason, audit_event = True, "ip_global_ban", "rate_guard_tripped"
                audit_fields = {"origin": origin, "reason": "ip_global_ban", "baseline_url": probe_url,
                                "baseline_status": probe_status, "waf_hits": st.waf_hits, **({"probe_error": probe_err} if probe_err else {})}
        if should_rotate:
            self._notify_proxy_rotate(new_proxy)
        self.save_state()
        if audit_event:
            self._emit_audit(audit_event, **audit_fields)

    def is_human_challenge_paused(self, url: str) -> bool:
        origin, ep_key = self._origin_of(url), str(url or "").split("?", 1)[0].split("#", 1)[0]
        with self._lock:
            return bool(origin and ep_key and (st := self._origins.get(origin)) is not None and ep_key in (st.human_challenge_endpoints or ()))

    def clear_human_challenge(self, url: str) -> bool:
        origin, ep_key, removed = self._origin_of(url), str(url or "").split("?", 1)[0].split("#", 1)[0], False
        if not origin or not ep_key:
            return False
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
        with self._lock:
            return list(dict.fromkeys(ep for st in self._origins.values() for ep in (st.human_challenge_endpoints or ())))

    def record_response(self, url: str, status: int, headers=None, body: str = "") -> str | None:
        origin = self._origin_of(url)
        with self._lock:
            b_sig = dict(cbs) if isinstance(cbs := self._get_state(origin).clean_baseline_sig, dict) else None
        sig = classify_defense_signal(status, headers, body, baseline_sig=b_sig)
        audit_payload, tripped_payload, action = None, None, None
        state_dirty = need_ip_ban_probe = probe_has_verified = False
        probe_url, probe_isolated_route, unified_on = "", "", unified_rate_guard_enabled()
        with self._lock:
            st, now = self._get_state(origin), self._clock()
            st.conn_errors = 0
            if sig.get("human_challenge_required") is True or sig["kind"] == "human_challenge":
                ep_key = str(url or "").split("?", 1)[0].split("#", 1)[0]
                _push_capped(st.human_challenge_endpoints, ep_key, 64)
                st.last_reason, st.throttled_single_slot, action, state_dirty = "human_challenge_required", True, "human_challenge", True
                audit_payload = {"origin": origin, "kind": "human_challenge", "reason": "human_challenge_required", "endpoint": ep_key, "retry_allowed": False}
            elif sig["kind"] == "rate_limit" or sig.get("rule") == "cf-mitigated:challenge":
                st.clean_streak, st.throttled_single_slot, action, state_dirty = 0, True, "rate_limit", True
                st.rate_limit_trips += 1
                rb = _route_bucket_of(url)
                _push_capped(st.rate_limited_routes, rb, 64)
                st.last_reason = str(sig["rule"] or f"http_{status}")
                if sig["kind"] == "waf_block":
                    st.waf_detected, st.consecutive_waf_blocks = True, st.consecutive_waf_blocks + 1
                step_delay = self._ladder[min(st.rate_limit_trips, len(self._ladder)) - 1]
                ra_floor = min(self._max_wait, max(0.0, float(sig["retry_after"]))) if sig["retry_after"] is not None else None
                delay = self._apply_jitter(max(step_delay, ra_floor), floor_val=ra_floor) if ra_floor is not None else self._apply_jitter(min(self._max_wait, step_delay), floor_val=0.0)
                st.min_interval_sec = max(st.min_interval_sec, self._pacing[min(st.rate_limit_trips, len(self._pacing)) - 1])
                st.cooldown_until, st.backoff_events = max(st.cooldown_until, now + delay), st.backoff_events + 1
                if st.rate_limit_trips > self._hard_ban_trips:
                    if per_route_rate_guard_enabled() and not st.waf_detected and len(st.rate_limited_routes) < 2 and rb:
                        if not st.probe_in_flight:
                            st.probe_in_flight, probe_has_verified, probe_url, probe_isolated_route, need_ip_ban_probe = True, bool(st.clean_baseline_url), (st.clean_baseline_url or f"{origin}/"), rb, True
                        else:
                            _push_capped(st.exhausted_routes, rb, 256)
                    else:
                        st.exhausted, tripped_payload = True, {"origin": origin, "reason": st.last_reason, "trips": st.rate_limit_trips}
                else:
                    audit_payload = {"origin": origin, "kind": sig["kind"], "reason": st.last_reason, "wait_sec": round(delay, 3), "throttled_concurrency": 1}
            elif sig["kind"] == "waf_block":
                st.clean_streak, st.waf_detected, action, state_dirty = 0, True, "waf_block", True
                if sig.get("rule") == "html_challenge_shell":
                    st.waf_hits = max(st.waf_hits + 1, self._waf_after)
                    st.cooldown_until = max(st.cooldown_until, now + self._apply_jitter(min(self._max_wait, self._ladder[0]), floor_val=0.0))
                else:
                    st.waf_hits += 1
                st.consecutive_waf_blocks, st.last_reason = st.consecutive_waf_blocks + 1, str(sig["rule"] or "waf_block")
                if st.waf_hits >= self._waf_after:
                    st.throttled_single_slot, st.min_interval_sec, st.backoff_events = True, max(st.min_interval_sec, self._pacing[0]), st.backoff_events + 1
                    audit_payload = {"origin": origin, "kind": "waf_block", "reason": st.last_reason, "wait_sec": round(st.min_interval_sec, 3), "throttled_concurrency": 1}
                if unified_on and not st.exhausted and not st.probe_in_flight and st.consecutive_waf_blocks >= self._ip_ban_probe_after:
                    st.probe_in_flight, probe_has_verified, probe_url, need_ip_ban_probe = True, bool(st.clean_baseline_url), (st.clean_baseline_url or f"{origin}/"), True
            elif 200 <= int(status) < 400:
                if st.consecutive_waf_blocks > 0:
                    st.consecutive_waf_blocks, state_dirty = 0, True
                st.clean_streak += 1
                if not unified_on:
                    st.rate_limit_trips = 0
                    st.rate_limited_routes.clear()
                    if st.clean_streak >= 5:
                        st.throttled_single_slot, st.min_interval_sec, st.waf_hits = False, 0.0, 0
                elif st.rate_limit_trips == 0 and st.waf_hits == 0 and not st.throttled_single_slot:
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
            elif 400 <= int(status) < 500 and not sig.get("blocked") and st.consecutive_waf_blocks > 0:
                st.consecutive_waf_blocks, state_dirty = 0, True
        self._flush_events(state_dirty, tripped_payload, audit_payload)
        if need_ip_ban_probe:
            self._execute_ip_ban_probe(origin, probe_url, b_sig, has_verified_baseline=probe_has_verified, isolated_route=probe_isolated_route)
        return action

    def record_error(self, url: str, exc: BaseException) -> None:
        if isinstance(exc, RateLimitCircuitOpen) or not isinstance(exc, (Timeout, HTTPConnectionError, ChunkedEncodingError, ConnectionError, TimeoutError, OSError)):
            return
        origin, audit_payload, tripped_payload, state_dirty = self._origin_of(url), None, None, False
        with self._lock:
            st, now = self._get_state(origin), self._clock()
            st.clean_streak, st.last_reason, st.conn_errors = 0, "conn_reset", st.conn_errors + 1
            if st.conn_errors >= self._conn_after:
                st.rate_limit_trips, st.throttled_single_slot, state_dirty = st.rate_limit_trips + 1, True, True
                delay = self._apply_jitter(min(self._max_wait, self._ladder[min(st.rate_limit_trips, len(self._ladder)) - 1]), floor_val=0.0)
                st.min_interval_sec, st.cooldown_until, st.backoff_events = max(st.min_interval_sec, self._pacing[0]), max(st.cooldown_until, now + delay), st.backoff_events + 1
                if st.rate_limit_trips > self._hard_ban_trips:
                    st.exhausted, tripped_payload = True, {"origin": origin, "reason": "conn_reset_exhausted", "trips": st.rate_limit_trips}
                else:
                    audit_payload = {"origin": origin, "kind": "conn_reset", "reason": "conn_reset", "wait_sec": round(delay, 3), "throttled_concurrency": 1}
        self._flush_events(state_dirty, tripped_payload, audit_payload)

_current_survival = ContextVar("survival_guard", default=None)
_PROCESS_SURVIVAL_LOCK = threading.Lock()
_PROCESS_SURVIVAL_GUARD: BlackboxSurvivalGuard | None = None

def current_run_guard() -> BlackboxSurvivalGuard | None:
    if not l2_rate_guard_enabled():
        return None
    if (ctx_g := _current_survival.get()) is not None:
        return ctx_g
    with _PROCESS_SURVIVAL_LOCK:
        return _PROCESS_SURVIVAL_GUARD

@contextmanager
def use_run_guard(guard: BlackboxSurvivalGuard | None):
    global _PROCESS_SURVIVAL_GUARD
    token = _current_survival.set(guard)
    with _PROCESS_SURVIVAL_LOCK:
        prev_proc, _PROCESS_SURVIVAL_GUARD = _PROCESS_SURVIVAL_GUARD, guard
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
            with open(rg_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"event": event_name, "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **(fields if isinstance(fields, dict) else {})}, ensure_ascii=False) + "\n")
        except OSError:
            pass
    return _audit_cb

def _prewarm_clean_baseline_from_rundir(guard: BlackboxSurvivalGuard, rundir: str) -> None:
    if not isinstance(rows := _read_json_file(os.path.join(str(rundir), "l0_endpoints.json"), 1048576), list):
        return
    meta = _read_json_file(os.path.join(str(rundir), "meta.json"), 262144)
    target_origin = BlackboxSurvivalGuard._origin_of(meta["target"].strip()) if (isinstance(meta, dict) and isinstance(meta.get("target"), str) and meta["target"].strip()) else ""
    candidates: list[str] = []
    for row in rows:
        if not isinstance(row, dict) or str(row.get("method") or "GET").strip().upper() != "GET" or row.get("status") != 200 or row.get("auth_required") is True:
            continue
        obs_by = row.get("observed_by")
        if (isinstance(obs_by, list) and obs_by and "anonymous" not in obs_by) or (isinstance(obs_by, str) and obs_by.strip() not in ("", "anonymous")):
            continue
        if (raw_u := str(row.get("url") or row.get("endpoint") or "").strip()) and "{" not in raw_u and (not target_origin or BlackboxSurvivalGuard._origin_of(raw_u) == target_origin):
            candidates.append(raw_u)
    candidates.sort(key=lambda u: (1 if bool(urlsplit(u).query) else 0, len(urlsplit(u).path or "/")))
    for u in candidates[:4]:
        if guard.register_clean_baseline(u, 200):
            break

def _resolve_rundir_proxy_pool(rundir: str, explicit_pool: list[str] | None = None) -> list[str]:
    if isinstance(explicit_pool, list):
        return [str(p).strip() for p in explicit_pool if isinstance(p, str) and str(p).strip()]
    meta = _read_json_file(os.path.join(str(rundir), "meta.json"), 262144)
    raw_pp = (meta.get("config") if isinstance(meta, dict) and isinstance(meta.get("config"), dict) else {}).get("proxy_pool")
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
    return load_proxy_pool_file(env_pp, strict=False) if (env_pp := os.environ.get("FX_PROXY_POOL_FILE", "").strip()) else []

@contextmanager
def open_rundir_guard(rundir: str | None, *, proxy_pool: list[str] | None = None, on_proxy_rotate=None, baseline_probe_fn=None, legacy_in_memory: bool = False):
    if not l2_rate_guard_enabled() or not rundir:
        yield None
        return
    if not unified_rate_guard_enabled():
        if legacy_in_memory:
            with use_run_guard(BlackboxSurvivalGuard(audit_callback=_make_rundir_audit_cb(str(rundir)))) as mem_guard:
                yield mem_guard
        else:
            yield current_run_guard()
        return
    state_path = os.path.abspath(os.path.join(str(rundir), "rate_guard_state.json"))
    if (existing := current_run_guard()) is not None and getattr(existing, "state_path", None) == state_path:
        yield existing
        return
    _tools_mod = _import_tools()
    prev_proxy = _tools_mod.get_active_proxy() if _tools_mod is not None else None
    eff_rotate = on_proxy_rotate if on_proxy_rotate is not None else (getattr(_tools_mod, "set_active_proxy", None) if _tools_mod is not None else None)
    eff_pool = _resolve_rundir_proxy_pool(str(rundir), proxy_pool)
    guard = BlackboxSurvivalGuard(state_path=state_path, audit_callback=_make_rundir_audit_cb(str(rundir)),
                                  proxy_pool=eff_pool, on_proxy_rotate=eff_rotate, baseline_probe_fn=baseline_probe_fn)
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
    if not l2_rate_guard_enabled() or not unified_rate_guard_enabled() or not (origin := BlackboxSurvivalGuard._origin_of(url)) or origin == "://":
        return {}
    if (live := current_run_guard()) is not None and isinstance(snap := live.snapshot().get(origin), dict):
        return snap
    cand_dirs = ([os.path.abspath(rundir.strip())] if isinstance(rundir, str) and rundir.strip() else [])
    if isinstance(log_path, str) and log_path.strip():
        lp_dir = os.path.dirname(os.path.abspath(log_path.strip()))
        cand_dirs.extend([lp_dir, os.path.dirname(lp_dir)])
    for d in cand_dirs:
        doc = _read_json_file(os.path.join(d, "rate_guard_state.json"), 524288) if d else None
        if isinstance(doc, dict) and isinstance(doc.get("origins"), dict) and isinstance(item := doc["origins"].get(origin), dict):
            return {"exhausted": bool(item.get("exhausted")), "throttled_single_slot": bool(item.get("throttled_single_slot")),
                    "min_interval_sec": _safe_nonneg_float(item.get("min_interval_sec"), 0.0), "waf_detected": bool(item.get("waf_detected")),
                    "rate_limit_trips": _safe_nonneg_int(item.get("rate_limit_trips"), 0), "last_reason": str(item.get("last_reason") or "")}
    return {}

def is_url_globally_throttled(url: str) -> bool:
    return bool((live := current_run_guard()) is not None and live.is_origin_globally_throttled(url))
