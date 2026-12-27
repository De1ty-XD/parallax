#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""审计日志 —— append-only JSONL。只记录发生的事实，不记录模型的声称。"""
import fcntl
import json
import os
import re
import sys
import threading
import time

LOG_PATH = None

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.RLock] = {}
_SENSITIVE_KEYS = frozenset({
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-api-key", "x-auth-token", "password", "bearer", "token", "secret",
})
_BEARER_RE = re.compile(r"(?i)Bearer\s+[A-Za-z0-9._~+/-]+=*")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")


def _path_lock(path: str) -> threading.RLock:
    canon = os.path.realpath(path)
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(canon)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[canon] = lock
        return lock


def redact_value(val):
    """单一真相源脱敏兜底：优先委托已加载的 auth.redact，未加载 pipeline 时按通用凭据规则脱敏。"""
    auth_mod = sys.modules.get("auth") or sys.modules.get("pipeline.auth")
    if auth_mod is not None and hasattr(auth_mod, "redact"):
        try:
            return auth_mod.redact(val)
        except Exception:                                         # noqa: BLE001
            return "[redact_error]" if isinstance(val, str) else "<redacted>"
    if isinstance(val, dict):
        return {
            k: ("<redacted>" if str(k).lower() in _SENSITIVE_KEYS else redact_value(v))
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [redact_value(x) for x in val]
    if isinstance(val, str):
        return _JWT_RE.sub("<redacted>", _BEARER_RE.sub("Bearer <redacted>", val))
    return val


def normalize_evidence_ref(rundir, log_path, lineno) -> str:
    """单一真相源：若 log_path 位于 <rundir>/logs/ 内，规范化为 `log:logs/<rel>#L<n>`。"""
    ln = int(lineno)
    lp = str(log_path or "").strip()
    if rundir and lp:
        try:
            logs_dir = os.path.realpath(os.path.join(str(rundir), "logs"))
            log_real = os.path.realpath(lp)
            if os.path.commonpath([log_real, logs_dir]) == logs_dir and log_real != logs_dir:
                rel = os.path.relpath(log_real, logs_dir).replace(os.sep, "/")
                return f"log:logs/{rel}#L{ln}"
        except (OSError, ValueError):
            pass
    return f"log:{lp}#L{ln}"


def append_jsonl_atomic(
    path: str,
    rec: dict,
    *,
    rundir: str | None = None,
    set_evidence_ref: bool = False,
) -> tuple[str, int]:
    """单一真相源：线程锁 + flock 互斥计算物理行号并原子追加 JSONL，返回 (evidence_ref, lineno)。"""
    if not path or not isinstance(rec, dict):
        return "", 0
    abs_path = os.path.abspath(str(path))
    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    with _path_lock(abs_path), open(abs_path, "a+", encoding="utf-8") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            f.seek(0)
            lineno = sum(1 for _ in f) + 1
            ref = normalize_evidence_ref(rundir, abs_path, lineno)
            out = dict(rec)
            if set_evidence_ref and ref:
                out["evidence_ref"] = ref
            f.seek(0, os.SEEK_END)
            f.write(json.dumps(out, ensure_ascii=False) + "\n")
            f.flush()
            return ref, lineno
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def append_jsonl_with_lineno(path: str, rec: dict) -> int:
    """兼容入口：原子追加 JSONL 并返回 1-based 行号。"""
    return append_jsonl_atomic(path, rec)[1]


def init(path):
    global LOG_PATH
    LOG_PATH = path
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    log("job_start", path=os.path.abspath(path))


def log(event, **fields):
    if not LOG_PATH:
        return
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, **fields}
    append_jsonl_with_lineno(LOG_PATH, rec)


def tail(n=20):
    if not LOG_PATH or not os.path.exists(LOG_PATH):
        return []
    with open(LOG_PATH, encoding="utf-8") as f:
        return [json.loads(l) for l in f.readlines()[-n:] if l.strip()]
