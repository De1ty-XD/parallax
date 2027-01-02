#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""词表驱动的路径/目录枚举工具（run_pathscan）。"""
from __future__ import annotations

import json, os, time, urllib.parse, uuid
from collections import Counter, namedtuple
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from threading import Lock
import requests

if __package__:
    from . import rate_breaker
    from .http_common import is_attachment
else:
    import rate_breaker
    from http_common import is_attachment

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "knowledge", "wordlists", "common-paths.txt")
DEFAULT_MAX_PATHS, MAX_PATHS_CAP, WORKERS, REQ_TIMEOUT, RESULT_BUDGET = 500, 2000, 12, 5, 1200
PRIORITY = [
    "internal", "creds", "credentials", "metadata", "config", "configs", "debug", "routes", "admin", "backup",
    "backups", "keys", "secret", "secrets", "token", "tokens", "ping", "import", "export", "feedback", "reports",
    "documents", "users", "status", "health", "api", "v1", "v2", "login", "logout", "auth", "console", "portal",
    "dashboard", "manage", "management", "system", "server", "private", "dev", "test", "staging", "hidden",
    "secure", "access", "account", "accounts", "db", "database", "dump", "logs", "log", "old", "temp", "tmp",
    "env", "settings", "robots.txt", "sitemap.xml", ".git", ".env", "web.config",
]
_UA = {"User-Agent": "pathscan/1.0"}
_L2_PATHSCAN_SCOPE: ContextVar[bool] = ContextVar("l2_pathscan_scope", default=False)
_L2_PATHSCAN_MAX_PATHS, _L2_PATHSCAN_MAX_WORKERS, _L2_PATHSCAN_DEADLINE_SEC = 32, 4, 10.0
_method_hints: dict = {}
ProbeResult = namedtuple("ProbeResult", ("path", "status", "length", "http_status", "headers", "body_head", "error"))

@contextmanager
def l2_pathscan_budget_scope(active: bool = True):
    tok = _L2_PATHSCAN_SCOPE.set(bool(active) and (os.environ.get("FX_L2_BOUND_PATHSCAN", "1").strip() != "0"))
    try:
        yield
    finally:
        _L2_PATHSCAN_SCOPE.reset(tok)

def _load_wordlist() -> list[str]:
    with open(WORDLIST_PATH, encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip().startswith("/")]

def _ordered(words: list[str]) -> list[str]:
    by_word = {w.lstrip("/"): w for w in words}
    head = [by_word[w] for w in PRIORITY if w in by_word]
    head_set = set(head)
    return head + [w for w in words if w not in head_set]

def _robots_dirs(base: str, check_scope, *, fetch=None) -> list[str]:
    url = base + "/robots.txt"
    try:
        if fetch is None:
            check_scope(url)
            r = requests.get(url, headers=_UA, timeout=REQ_TIMEOUT, allow_redirects=False, verify=False)
        else:
            r, outcome, _ = fetch(url)
            if outcome or r is None:
                return []
    except Exception:
        return []
    if r.status_code != 200 or is_attachment(r.headers):
        return []
    dirs = []
    for ln in r.text.splitlines():
        k, sep, v = ln.partition(":")
        if sep and k.strip().lower() in ("disallow", "allow") and (p := v.strip()).startswith("/") and "*" not in p:
            if (p := p.rstrip("/$")) and p != "/":
                dirs.append(p)
    return list(dict.fromkeys(dirs))[:10]


def _active_proxy():
    try:
        if __package__:
            from . import tools as _t
        else:
            import tools as _t
        return _t.get_active_proxy()
    except Exception:                                             # noqa: BLE001
        return None


def _checked_response(url, *, scope_check=None, breaker=None, method="GET", timeout=REQ_TIMEOUT):
    if scope_check:
        try:
            scope_check(url)
        except Exception:
            return None, "out_of_scope", None
    lease = breaker.acquire(url) if breaker else None
    if breaker and lease is None:
        return None, "rate_limited_skipped", None
    surv_guard, act_px, outcome = rate_breaker.current_run_guard(), _active_proxy(), None

    def observe_headers(resp, **_kw):
        nonlocal outcome
        if rate_breaker.is_limit_response(resp.status_code, resp.headers):
            outcome = breaker.record_response(lease, resp.status_code, resp.headers)

    try:
        kwargs = {"headers": _UA, "timeout": timeout, "allow_redirects": False, "verify": False}
        if act_px:
            kwargs["proxies"] = {"http": act_px, "https": act_px}
        if breaker:
            kwargs["hooks"] = {"response": observe_headers}
        try:
            with (surv_guard.acquire_slot(url) if surv_guard is not None else nullcontext()):
                resp = requests.post(url, json={}, **kwargs) if method == "POST" else requests.get(url, **kwargs)
        except rate_breaker.RateLimitCircuitOpen:
            return None, "rate_limited_skipped", None
        if breaker and not lease.settled:
            outcome = breaker.record_response(lease, resp.status_code, resp.headers)
        if surv_guard is not None:
            sample = "" if is_attachment(resp.headers) else (resp.text or "")[:8192]
            sg_act = surv_guard.record_response(url, resp.status_code, resp.headers, sample)
            if sg_act in ("rate_limit", "waf_block") and not outcome:
                outcome = sg_act
            elif resp.status_code == 200 and sg_act is None and method == "GET" and not is_attachment(resp.headers) and "/zz-" not in url:
                surv_guard.register_clean_baseline(url, resp.status_code, resp.headers, sample)
        return resp, outcome, None
    except requests.RequestException as exc:
        if breaker:
            breaker.record_error(lease, exc)
        if surv_guard is not None:
            surv_guard.record_error(url, exc)
        return None, outcome, exc
    finally:
        if breaker:
            breaker.release_if_unsettled(lease)


def _probe_rich(url, *, scope_check=None, breaker=None, fetch=None):
    resp, outcome, error = _checked_response(url, scope_check=scope_check, breaker=breaker) if fetch is None else fetch(url)
    path = urllib.parse.urlsplit(url).path
    if resp is None:
        return ProbeResult(path, outcome, 0, None, {}, b"", error)
    head = b"" if is_attachment(resp.headers) else resp.content[:1024]
    return ProbeResult(path, outcome or resp.status_code, len(resp.content), resp.status_code, dict(resp.headers), head, error)


def _probe(url: str):
    r = _probe_rich(url)
    return r.path, r.status, r.length


def _baseline(base: str, n: int = 2, prefix: str = "", *, _probe_fn=None):
    out, nonce = [], uuid.uuid4().hex[:12]
    stem = base.rstrip("/") + ("/" + str(prefix).strip("/") if prefix else "")
    for i in range(n):
        _path, status, length = (_probe_fn or _probe)(f"{stem}/zz-{nonce}-{i}")
        if isinstance(status, int):
            out.append((status, length))
    return out


def _matches_baseline(status, length, baseline, tol=16):
    return any(bs == status and abs(bl - length) <= tol for bs, bl in baseline)


def _probe_post(url, *, fetch=_checked_response):
    resp, outcome, _ = fetch(url, method="POST")
    return (None, 0) if (resp is None or outcome) else (resp.status_code, len(resp.content))


def _confirm_5xx(cands5xx, baseline, *, probe_post=None):
    keep, drop = [], []
    if not cands5xx:
        return keep, drop
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        results = list(ex.map(lambda it: (probe_post or _probe_post)(it[2]), cands5xx))
    for (path, length, _url), (pst, plen) in zip(cands5xx, results):
        if pst in (None, 500) or (length is not None and pst == 404) or (baseline and _matches_baseline(pst, plen, baseline)):
            drop.append([path, length])
        else:
            keep.append([path, length])
            _method_hints[path] = pst
    return keep, drop


def _trim(result: dict) -> dict:
    while len(json.dumps(result, ensure_ascii=False)) > RESULT_BUDGET:
        hits = result.get("hits") or {}
        if not hits:
            break
        g = max(hits, key=lambda k: len(hits[k]))
        hits[g].pop()
        if not hits[g]:
            del hits[g]
        result["truncated"] = True
    return result


def run_pathscan(args: dict) -> dict:
    if not isinstance(args, dict):
        return {"error": "args 必须是 dict"}
    base = args.get("base_url")
    if not isinstance(base, str) or not base.strip() or any(c in base for c in "\x00\r\n"):
        return {"error": "base_url 含控制字符" if isinstance(base, str) and any(c in base for c in "\x00\r\n") else "缺少 base_url（字符串）"}
    base = base.strip().rstrip("/")
    prefix = args.get("prefix")
    if prefix is not None:
        if not isinstance(prefix, str) or any(c in prefix for c in "\x00\r\n"):
            return {"error": "prefix 必须是不含控制字符的字符串"}
        p_clean = prefix.strip()
        prefix = (("/" + p_clean.lstrip("/")).rstrip("/") or None) if p_clean else None
    max_paths = args.get("max_paths", DEFAULT_MAX_PATHS)
    if isinstance(max_paths, bool) or not isinstance(max_paths, int):
        return {"error": "max_paths 必须是整数"}
    max_paths = max(1, min(max_paths, MAX_PATHS_CAP))
    try:
        from tools import check_scope, normalize_url
        if callable(args.get("_scope_check")):
            check_scope = args["_scope_check"]
        base = normalize_url(base).rstrip("/")
        check_scope(base)
    except Exception as e:
        return {"error": f"作用域拒绝: {e}", "blocked": True}

    l2_scoped = bool(_L2_PATHSCAN_SCOPE.get())
    if l2_scoped:
        if rate_breaker.is_url_globally_throttled(base):
            return {"scanned": 0, "elapsed_ms": 0, "hits_total": 0, "hits": {}, "noise_total": 0,
                    "skipped_by_rate_guard": True, "note": "目标处于全局限流保护态，L2 跳过词表扫描"}
        max_paths, args = min(max_paths, _L2_PATHSCAN_MAX_PATHS), {**args, "_skip_write_confirm": True}
    try:
        words = _ordered(_load_wordlist())
    except OSError as e:
        return {"error": f"词表不可读: {e}"}

    breaker = args.get("_breaker")
    if not isinstance(breaker, rate_breaker.RateBreaker):
        breaker = rate_breaker.current_breaker() or rate_breaker.configured_breaker()
    counts, lock = Counter(), Lock()

    def fetch(url, method="GET"):
        resp, outcome, error = _checked_response(url, scope_check=check_scope, breaker=breaker, method=method)
        if outcome:
            with lock:
                counts[outcome] += 1
        return resp, outcome, error

    def probe(url):
        r = _probe_rich(url, fetch=fetch)
        return r.path, r.status, r.length

    override = args.get("paths")
    if isinstance(override, list) and override:
        cands = [str(x) for x in override if isinstance(x, str) and x.strip()]
    elif prefix:
        cands = [prefix, *(f"{prefix}{w}" for w in words[:max_paths - 1])]
    else:
        dirs = _robots_dirs(base, check_scope, fetch=fetch)
        per_dir = min(len(PRIORITY), max(30, (max_paths * 2 // 5) // max(1, len(dirs))))
        cands = [*words[:max_paths - len(dirs) * per_dir], *(x for d in dirs for x in (d, *(f"{d}{w}" for w in words[:per_dir])))]
    cands = list(dict.fromkeys(cands))[:max_paths]

    urls, blocked = [], 0
    for c in cands:
        try:
            check_scope(base + c)
            urls.append(base + c)
        except Exception:
            blocked += 1

    t0, hits, not_found, errors, over_deadline = time.time(), {}, [], 0, False
    with ThreadPoolExecutor(max_workers=min(WORKERS, _L2_PATHSCAN_MAX_WORKERS) if l2_scoped else WORKERS) as ex:
        futs = [ex.submit(probe, u) for u in urls]
        for idx_f, fut in enumerate(futs):
            if l2_scoped and (time.time() - t0) > _L2_PATHSCAN_DEADLINE_SEC:
                over_deadline = True
                for rem_fut in futs[idx_f:]:
                    rem_fut.cancel()
                break
            path, status, length = fut.result()
            if isinstance(status, str):
                continue
            if status is None:
                errors += 1
            elif status == 404:
                not_found.append([path, length])
            else:
                hits.setdefault(str(status), []).append([path, length])
    elapsed = int((time.time() - t0) * 1000)
    for g in hits.values():
        g.sort()

    if over_deadline:
        bl = []
    elif args.get("paths"):
        dirs = list(dict.fromkeys(("" if (h := (c.rsplit("/", 1)[0].rstrip("/") if c.startswith("/") else "")) in ("", "/") else h) for c in cands))[:3]
        bl = list(dict.fromkeys(it for d in dirs for it in _baseline(base, n=2, prefix=d, _probe_fn=probe)))
    else:
        bl = _baseline(base, prefix=prefix or "", _probe_fn=probe)

    noise = []
    if bl:
        for st in list(hits):
            keep = []
            for path, length in hits[st]:
                (noise if _matches_baseline(int(st) if str(st).isdigit() else st, length, bl) else keep).append([path, length])
            if keep:
                hits[st] = keep
            else:
                hits.pop(st, None)
    else:
        for k in [k for k in list(hits) if k in ("500", "502", "503", "504") or k.startswith("5")]:
            noise.extend(hits.pop(k, []))

    cands5xx = [
        *((p, ln, f"{base}{p}") for st in ("500", "502", "503", "504") for p, ln in hits.pop(st, [])),
        *[
            (p, ln, f"{base}{p}") for p, ln in not_found
            if "." not in p.rstrip("/").rsplit("/", 1)[-1] and len(p) >= 4
        ][:200],
    ]
    if args.get("_skip_write_confirm"):
        noise.extend([p, ln] for p, ln, _ in cands5xx)
    elif cands5xx:
        keep5, drop5 = _confirm_5xx(cands5xx, bl, probe_post=lambda url: _probe_post(url, fetch=fetch))
        noise.extend(drop5)
        if keep5:
            hits.setdefault("5xx-confirmed", []).extend(keep5)

    fallback_note = ""
    two_hundred = hits.get("200") or []
    if len(two_hundred) >= 8:
        by_len: dict[int, list] = {}
        for path, ln in two_hundred:
            by_len.setdefault(ln, []).append(path)
        dom_len, dom_items = max(by_len.items(), key=lambda kv: len(kv[1]))
        if len(dom_items) >= max(8, len(two_hundred) * 0.5):
            rem = [it for it in two_hundred if it[1] != dom_len]
            if rem:
                hits["200"] = rem
            else:
                hits.pop("200", None)
            noise.extend(dom_items)
            fallback_note = f"；另有 {len(dom_items)} 条返回 200 但长度恒为 {dom_len} 字节，疑似 SPA/错误页兜底，已一并排除"

    result = {
        "scanned": len(urls), "elapsed_ms": elapsed, "hits_total": sum(len(g) for g in hits.values()),
        "hits": {k: hits[k] for k in sorted(hits)}, "noise_total": len(noise),
    }
    if noise:
        result["5xx_noise_note"] = f"另有 {len(noise)} 条返回 5xx，已排除在 hits 之外 —— 5xx 通常表示路由未匹配后抛错" + fallback_note
    blocked += counts["out_of_scope"]
    eff_rl = counts["rate_limited"] + counts["rate_limit"]
    if eff_rl or counts["rate_limited_skipped"]:
        result.update(
            rate_limited=eff_rl, rate_limited_skipped=counts["rate_limited_skipped"],
            circuit_open_buckets=sum(bool(s.open_until) for s in breaker.snapshot().values()) if breaker else 0,
        )
    if counts["waf_block"]:
        result["waf_blocked"] = counts["waf_block"]
    if blocked:
        result["blocked_out_of_scope"] = blocked
    if errors:
        result["conn_errors"] = errors
    if args.get("no_trim"):
        result["trimmed"] = False
        if bl:
            result["baseline"] = [[int(bs), int(blen)] for bs, blen in bl if type(bs) is int and type(blen) is int]
        return result
    return _trim(result)


PATHSCAN_SPEC = {"type": "function", "function": {
    "name": "run_pathscan",
    "description": "用内置词表做路径/目录枚举（默认 500 条约 0.2s）。两阶段探根目录 + robots.txt 目录再探叶子，返回发现路径及状态码。",
    "parameters": {"type": "object", "properties": {
        "base_url": {"type": "string", "description": "目标基址，如 http://127.0.0.1:8094"},
        "prefix": {"type": "string", "description": "可选路径前缀，如 /internal（只枚举该目录下）"},
        "max_paths": {"type": "integer", "description": "本次最多探测多少条（默认 500，上限 2000）"},
    }, "required": ["base_url"]}}}
SPECS = [PATHSCAN_SPEC]
HANDLERS = {"run_pathscan": run_pathscan}
