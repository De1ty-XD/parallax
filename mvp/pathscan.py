#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""词表驱动的路径/目录枚举工具（run_pathscan）。

未指定 prefix 时先读取 robots.txt 目录再分两阶段探测；返回 JSON 压缩至 RESULT_BUDGET 以内。
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse
import uuid
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from threading import Lock
from concurrent.futures import ThreadPoolExecutor

import requests

if __package__:
    from . import rate_breaker
    from .http_common import is_attachment
else:
    import rate_breaker
    from http_common import is_attachment

WORDLIST_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "knowledge", "wordlists", "common-paths.txt")

DEFAULT_MAX_PATHS = 500
MAX_PATHS_CAP = 2000
WORKERS = 12
REQ_TIMEOUT = 5
RESULT_BUDGET = 1200

# 高价值词优先于字典序词表探测。
PRIORITY = [
    "internal", "creds", "credentials", "metadata", "config", "configs",
    "debug", "routes", "admin", "backup", "backups", "keys", "secret",
    "secrets", "token", "tokens", "ping", "import", "export", "feedback",
    "reports", "documents", "users", "status", "health", "api", "v1", "v2",
    "login", "logout", "auth", "console", "portal", "dashboard", "manage",
    "management", "system", "server", "private", "dev", "test", "staging",
    "hidden", "secure", "access", "account", "accounts", "db", "database",
    "dump", "logs", "log", "old", "temp", "tmp", "env", "settings",
    "robots.txt", "sitemap.xml", ".git", ".env", "web.config",
]

_UA = {"User-Agent": "pathscan/1.0"}
_L2_PATHSCAN_SCOPE: ContextVar[bool] = ContextVar("l2_pathscan_scope", default=False)
_L2_PATHSCAN_MAX_PATHS = 32
_L2_PATHSCAN_MAX_WORKERS = 4
_L2_PATHSCAN_DEADLINE_SEC = 10.0


@contextmanager
def l2_pathscan_budget_scope(active: bool = True):
    """在 L2 任务执行内收敛 run_pathscan 预算，避免单次全表扫描吞噬时间预算。"""
    enabled = bool(active) and (os.environ.get("FX_L2_BOUND_PATHSCAN", "1").strip() != "0")
    tok = _L2_PATHSCAN_SCOPE.set(enabled)
    try:
        yield
    finally:
        _L2_PATHSCAN_SCOPE.reset(tok)


def _load_wordlist() -> list[str]:
    with open(WORDLIST_PATH, encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip().startswith("/")]


def _ordered(words: list[str]) -> list[str]:
    """按 PRIORITY 序排前高价值词，其余保持词表序。"""
    by_word = {w.lstrip("/"): w for w in words}
    head = [by_word[w] for w in PRIORITY if w in by_word]
    head_set = set(head)
    return head + [w for w in words if w not in head_set]


def _robots_dirs(base: str, check_scope, *, fetch=None) -> list[str]:
    """提取 robots.txt 的 Disallow/Allow 裸目录，失败返回 []。"""
    url = base + "/robots.txt"
    try:
        if fetch is None:
            check_scope(url)
            r = requests.get(url, headers=_UA, timeout=REQ_TIMEOUT,
                             allow_redirects=False, verify=False)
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
        if ":" not in ln:
            continue
        k, _, v = ln.partition(":")
        if k.strip().lower() not in ("disallow", "allow"):
            continue
        p = v.strip()
        if not p.startswith("/") or "*" in p:
            continue
        p = p.rstrip("/$")
        if p and p != "/":
            dirs.append(p)
    seen, out = set(), []
    for d in dirs:
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out[:10]


def _checked_response(url, *, scope_check=None, breaker=None, method="GET", timeout=REQ_TIMEOUT):
    """Return (response, admission/limiting outcome, network exception)."""
    if scope_check:
        try:
            scope_check(url)
        except Exception:
            return None, "out_of_scope", None
    lease = breaker.acquire(url) if breaker else None
    if breaker and lease is None:
        return None, "rate_limited_skipped", None
    surv_guard = rate_breaker.current_run_guard()
    act_px = None
    try:
        if __package__:
            from . import tools as _tools
        else:
            import tools as _tools
        act_px = _tools.get_active_proxy()
    except Exception:                                             # noqa: BLE001
        act_px = None
    outcome = None

    def observe_headers(resp, **kwargs):
        nonlocal outcome
        if rate_breaker.is_limit_response(resp.status_code, resp.headers):
            outcome = breaker.record_response(lease, resp.status_code, resp.headers)

    try:
        kwargs = dict(headers=_UA, timeout=timeout, allow_redirects=False, verify=False)
        if act_px:
            kwargs["proxies"] = {"http": act_px, "https": act_px}
        if breaker:
            # requests invokes response hooks before downloading a potentially slow body.
            kwargs["hooks"] = {"response": observe_headers}
        if surv_guard is not None:
            try:
                with surv_guard.acquire_slot(url):
                    if method == "POST":
                        resp = requests.post(url, json={}, **kwargs)
                    else:
                        resp = requests.get(url, **kwargs)
            except rate_breaker.RateLimitCircuitOpen:
                return None, "rate_limited_skipped", None
        else:
            if method == "POST":
                resp = requests.post(url, json={}, **kwargs)
            else:
                resp = requests.get(url, **kwargs)
        if breaker and not lease.settled:
            outcome = breaker.record_response(lease, resp.status_code, resp.headers)
        if surv_guard is not None:
            body_sample = "" if is_attachment(resp.headers) else (resp.text or "")[:8192]
            sg_act = surv_guard.record_response(url, resp.status_code, resp.headers, body_sample)
            if sg_act in ("rate_limit", "waf_block") and not outcome:
                outcome = sg_act
            elif (
                resp.status_code == 200
                and sg_act is None
                and method == "GET"
                and not is_attachment(resp.headers)
                and "/zz-" not in url
            ):
                surv_guard.register_clean_baseline(url, resp.status_code, resp.headers, body_sample)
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


@dataclass
class ProbeResult:
    path: str
    status: int | str | None
    length: int
    http_status: int | None
    headers: dict
    body_head: bytes
    error: Exception | None


def _probe_rich(url, *, scope_check=None, breaker=None, fetch=None):
    if fetch is None:
        resp, outcome, error = _checked_response(url, scope_check=scope_check, breaker=breaker)
    else:
        resp, outcome, error = fetch(url)
    path = urllib.parse.urlsplit(url).path
    if resp is None:
        return ProbeResult(path, outcome, 0, None, {}, b"", error)
    head = b"" if is_attachment(resp.headers) else resp.content[:1024]
    return ProbeResult(path, outcome or resp.status_code, len(resp.content),
                       resp.status_code, dict(resp.headers), head, error)


def _probe(url: str):
    result = _probe_rich(url)
    return result.path, result.status, result.length


def _baseline(base: str, n: int = 2, prefix: str = "", *, _probe_fn=None):
    """探测 2-3 个随机不存在路径采集软 404 兜底指纹（目录下钻时按 prefix 采样）。

    返回 [(status, length), ...]；失败返回 []。
    """
    out = []
    nonce = uuid.uuid4().hex[:12]
    stem = base.rstrip("/")
    if prefix:
        stem += "/" + str(prefix).strip("/")
    for i in range(n):
        url = "%s/zz-%s-%d" % (stem, nonce, i)
        _path, status, length = (_probe_fn or _probe)(url)
        if isinstance(status, int):
            out.append((status, length))
    return out


def _matches_baseline(status, length, baseline, tol=16):
    """判断 (status, length) 是否匹配基线（允许 ±tol 字节误差）。"""
    for bs, bl in baseline:
        if bs == status and abs(bl - length) <= tol:
            return True
    return False


def _probe_post(url, *, fetch=_checked_response):
    resp, outcome, _ = fetch(url, method="POST")
    if resp is None or outcome:
        return None, 0
    return resp.status_code, len(resp.content)


def _confirm_5xx(cands5xx, baseline, *, probe_post=None):
    """对未匹配基线的 5xx 及接口形态 404 补发 POST，区分 POST-only 真实端点与软报错。"""
    keep, drop = [], []
    if not cands5xx:
        return keep, drop
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        results = list(ex.map(lambda it: (probe_post or _probe_post)(it[2]), cands5xx))
    for (path, length, url), (pst, plen) in zip(cands5xx, results):
        if pst is None or pst == 500:
            drop.append([path, length])
        elif length is not None and pst == 404:
            # GET 与 POST 均 404 时视为不存在
            drop.append([path, length])
        elif baseline and _matches_baseline(pst, plen, baseline):
            drop.append([path, length])
        else:
            keep.append([path, length])
            _method_hints[path] = pst
    return keep, drop


# GET 5xx 但 POST 响应不同的路径（供调用方改用 POST 探测）
_method_hints: dict = {}


def _trim(result: dict) -> dict:
    """从最大状态组尾部裁剪 hits 至 RESULT_BUDGET 以内（hits_total 保留真值）。"""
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
    """路径枚举工具入口：失败返回 {"error": ...}，不抛异常。"""
    # 参数校验
    if not isinstance(args, dict):
        return {"error": "args 必须是 dict"}
    base = args.get("base_url")
    if not isinstance(base, str) or not base.strip():
        return {"error": "缺少 base_url（字符串）"}
    if any(c in base for c in "\x00\r\n"):
        return {"error": "base_url 含控制字符"}
    base = base.strip().rstrip("/")
    prefix = args.get("prefix")
    if prefix is not None:
        if not isinstance(prefix, str) or any(c in prefix for c in "\x00\r\n"):
            return {"error": "prefix 必须是不含控制字符的字符串"}
        prefix = prefix.strip()
        if prefix and not prefix.startswith("/"):
            prefix = "/" + prefix
        prefix = prefix.rstrip("/") or None
    max_paths = args.get("max_paths", DEFAULT_MAX_PATHS)
    if isinstance(max_paths, bool) or not isinstance(max_paths, int):
        return {"error": "max_paths 必须是整数"}
    max_paths = max(1, min(max_paths, MAX_PATHS_CAP))

    # 作用域校验（延迟导入避免循环依赖）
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
            return {
                "scanned": 0,
                "elapsed_ms": 0,
                "hits_total": 0,
                "hits": {},
                "noise_total": 0,
                "skipped_by_rate_guard": True,
                "note": "目标处于全局限流保护态，L2 跳过词表扫描",
            }
        max_paths = min(max_paths, _L2_PATHSCAN_MAX_PATHS)
        args = {**args, "_skip_write_confirm": True}

    try:
        words = _ordered(_load_wordlist())
    except OSError as e:
        return {"error": f"词表不可读: {e}"}

    breaker = args.get("_breaker")
    if not isinstance(breaker, rate_breaker.RateBreaker):
        breaker = rate_breaker.current_breaker() or rate_breaker.configured_breaker()
    counts = Counter()
    lock = Lock()

    def fetch(url, method="GET"):
        resp, outcome, error = _checked_response(
            url, scope_check=check_scope, breaker=breaker, method=method)
        if outcome:
            with lock:
                counts[outcome] += 1
        return resp, outcome, error

    def probe(url):
        result = _probe_rich(url, fetch=fetch)
        return result.path, result.status, result.length

    # 候选构造（总量不超过 max_paths；传入 paths 时跳过 robots 逻辑）
    override = args.get("paths")
    if isinstance(override, list) and override:
        cands = [str(x) for x in override if isinstance(x, str) and x.strip()]
    elif prefix:
        cands = [prefix] + [f"{prefix}{w}" for w in words[:max_paths - 1]]
    else:
        dirs = _robots_dirs(base, check_scope, fetch=fetch)
        per_dir = min(len(PRIORITY), max(30, (max_paths * 2 // 5) // max(1, len(dirs))))
        n_root = max_paths - len(dirs) * per_dir
        cands = [w for w in words[:n_root]]
        for d in dirs:
            cands.append(d)
            cands += [f"{d}{w}" for w in words[:per_dir]]
    seen, uniq = set(), []
    for c in cands:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    cands = uniq[:max_paths]

    # 并发探测（每个候选 URL 逐一校验作用域）
    urls, blocked = [], 0
    for c in cands:
        u = base + c
        try:
            check_scope(u)
            urls.append(u)
        except Exception:
            blocked += 1

    t0 = time.time()
    hits: dict[str, list] = {}
    not_found: list = []
    paths_override = bool(args.get("paths"))
    errors = 0
    over_deadline = False
    eff_workers = min(WORKERS, _L2_PATHSCAN_MAX_WORKERS) if l2_scoped else WORKERS
    with ThreadPoolExecutor(max_workers=eff_workers) as ex:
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
                # 暂存 404 接口形态路径，末尾统一用 POST 区分 POST-only 端点。
                not_found.append([path, length])
            else:
                hits.setdefault(str(status), []).append([path, length])
    elapsed = int((time.time() - t0) * 1000)

    for g in hits.values():
        g.sort()

    # 软 404 基线比对：按前缀采集随机不存在路径以过滤兜底页噪声。
    if over_deadline:
        bl = []
    elif paths_override:
        _dirs = []
        for _c in cands:
            _head = _c.rsplit("/", 1)[0] if _c.startswith("/") else ""
            _head = _head.rstrip("/")
            if _head in ("", "/"):
                _head = ""
            if _head not in _dirs:
                _dirs.append(_head)
        bl = []
        for _d in _dirs[:3]:
            for _item in _baseline(base, n=2, prefix=_d, _probe_fn=probe):
                if _item not in bl:
                    bl.append(_item)
    else:
        bl = _baseline(base, prefix=prefix or "", _probe_fn=probe)
    noise = []
    if bl:
        removed = 0
        for st in list(hits.keys()):
            keep = []
            for path, length in hits[st]:
                if _matches_baseline(int(st) if str(st).isdigit() else st, length, bl):
                    noise.append([path, length]); removed += 1
                else:
                    keep.append([path, length])
            if keep: hits[st] = keep
            else: hits.pop(st, None)
        if removed:
            print("[pathscan] baseline matched %d paths (%s)" % (removed, bl))
    else:
        # 基线采样失败时回退为丢弃 5xx。
        noise = hits.pop("500", []) + hits.pop("502", []) + hits.pop("503", []) + hits.pop("504", [])
        for k in [k for k in hits if k.startswith("5")]:
            noise += hits.pop(k)

    # 对未匹配基线的 5xx 与接口形态 404（上限 200 条）补发 POST。
    cands5xx = []
    for st in ("500", "502", "503", "504"):
        for path, length in hits.pop(st, []):
            cands5xx.append((path, length, "%s%s" % (base, path)))
    _nf_checked = 0
    for path, length in not_found:
        seg = path.rstrip("/").rsplit("/", 1)[-1]
        if ("." in seg) or len(path) < 4:
            continue
        if _nf_checked >= 200:          # 硬上限，防止超出探测预算
            break
        _nf_checked += 1
        cands5xx.append((path, length, "%s%s" % (base, path)))
    if args.get("_skip_write_confirm"):
        noise.extend([path, length] for path, length, _ in cands5xx)
    elif cands5xx:
        keep5, drop5 = _confirm_5xx(cands5xx, bl, probe_post=lambda url: _probe_post(url, fetch=fetch))
        noise += drop5
        if keep5:
            hits.setdefault("5xx-confirmed", []).extend(keep5)
    # 按长度聚簇识别同长度占比过半的 200 兜底壳并移入 noise 桶。
    fallback_note = ""
    two_hundred = hits.get("200") or []
    if len(two_hundred) >= 8:
        by_len = {}
        for path, ln in two_hundred:
            by_len.setdefault(ln, []).append(path)
        dom_len, dom_items = max(by_len.items(), key=lambda kv: len(kv[1]))
        if len(dom_items) >= max(8, len(two_hundred) * 0.5):
            hits["200"] = [it for it in two_hundred if it[1] != dom_len]
            if not hits["200"]:
                hits.pop("200", None)
            noise += dom_items
            fallback_note = (
                "；另有 %d 条返回 200 但长度恒为 %d 字节，疑似 SPA/错误页兜底"
                "（真端点的长度通常不同），已一并排除"
                % (len(dom_items), dom_len))
    # 须在 hits["200"] 重新绑定后再构造 result。
    result = {
        "scanned": len(urls),
        "elapsed_ms": elapsed,
        "hits_total": sum(len(g) for g in hits.values()),
        "hits": {k: hits[k] for k in sorted(hits)},
        "noise_total": len(noise),
    }
    if noise:
        result["5xx_noise_note"] = (
            "另有 %d 条返回 5xx，已排除在 hits 之外 —— 5xx 通常表示路由未匹配后抛错，"
            "不代表资源存在。如果 5xx 数量接近 scanned，说明这个目标用错误页兜底，"
            "路径爆破基本无效，改用其他手段（读 JS bundle / robots / sitemap / 目录列表）"
            % len(noise) + fallback_note)
    # 内部全量调用时跳过 RESULT_BUDGET 裁剪，避免丢失尾部真实端点。
    blocked += counts["out_of_scope"]
    eff_rl = counts["rate_limited"] + counts["rate_limit"]
    if eff_rl or counts["rate_limited_skipped"]:
        result["rate_limited"] = eff_rl
        result["rate_limited_skipped"] = counts["rate_limited_skipped"]
        result["circuit_open_buckets"] = (
            sum(bool(state.open_until) for state in breaker.snapshot().values())
            if breaker else 0
        )
    if counts["waf_block"]:
        result["waf_blocked"] = counts["waf_block"]
    if args.get("no_trim"):
        result["trimmed"] = False
        if blocked:
            result["blocked_out_of_scope"] = blocked
        if errors:
            result["conn_errors"] = errors
        return result

    if blocked:
        result["blocked_out_of_scope"] = blocked
    if errors:
        result["conn_errors"] = errors
    return _trim(result)


PATHSCAN_SPEC = {
    "type": "function",
    "function": {
        "name": "run_pathscan",
        "description": "用内置词表做路径/目录枚举，**很快**（默认 500 条约 0.2 秒）。"
                       "**摸路径的第一步用它**；它没扫出来再考虑全量的 run_ffuf。"
                       "两阶段：先探根目录 + robots.txt 里的目录，再探各目录下的叶子。"
                       "返回发现的路径及其状态码。",
        "parameters": {"type": "object", "properties": {
            "base_url": {"type": "string",
                         "description": "目标基址，如 http://127.0.0.1:8094"},
            "prefix": {"type": "string",
                       "description": "可选路径前缀，如 /internal（只枚举该目录下）"},
            "max_paths": {"type": "integer",
                          "description": "本次最多探测多少条（默认 500，上限 2000）"},
        }, "required": ["base_url"]},
    },
}
