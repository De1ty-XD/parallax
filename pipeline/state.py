#!/usr/bin/env python3
"""流水线落盘契约：run 目录布局、原子读写、跨进程锁更新、证据引用解析与私密状态存储。"""
import datetime
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse

LAYERS = ["l0", "l1", "l2", "l25", "l4", "l5"]
FILES = {
    "meta": "meta.json", "l0": "l0_endpoints.json", "l1": "l1_tasks.json",
    "l2_attempts": "l2_attempts.json", "l2_findings": "l2_findings.json", "l2_discovered": "l2_discovered.json",
    "l25": "l25_decisions.json", "l4": "l4_decisions.json", "l5_meta": "l5_meta.json",
    "authz_queue": "authz_review_queue.json", "working_memory": "l25_working_memory.json",
    "site_blackboard": "site_blackboard.json", "checkpoint": "run_checkpoint.json",
    "fp_samples": "fp_regression_samples.json", "resource_graph": "resource_graph.json",
    "copilot_state": "copilot_state.json",
}
_PRIVATE_MODE_FILES = frozenset({"working_memory", "site_blackboard", "resource_graph", "copilot_state"})
REPORT_FILE, AUTHZ_CARDS_FILE = "report.md", "authz_review_cards.md"
DERIVED_ARTIFACTS_FILE, HOT_HINTS_FILE, LIVE_TRAFFIC_FILE = "derived_artifacts.json", "hot_hints.json", "live_traffic.jsonl"

_EVIDENCE_REF_RE = re.compile(r"^(?:log:)?(.+\.jsonl)#L([1-9][0-9]*)$")
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MVP_DIR = os.path.join(_REPO_ROOT, "mvp")
if _MVP_DIR not in sys.path:
    sys.path.insert(0, _MVP_DIR)
import audit as _audit  # noqa: E402
import checklist as _checklist  # noqa: E402
import compute as _compute  # noqa: E402
import parsers as _parsers  # noqa: E402
import slot_asserts as _slot_asserts  # noqa: E402

try:
    from . import contracts as _contracts
except ImportError:
    import contracts as _contracts  # type: ignore[no-redef]

_SKIP_WRITE = object()
_STORE_RAW_CACHE_LOCK = threading.Lock()
_STORE_RAW_CACHE: dict[str, tuple[tuple[int, int], dict]] = {}


def dedupe_str_list(items) -> list[str]:
    out, seen = [], set()
    for x in items or ():
        if isinstance(x, str) and (s := x.strip()) and s not in seen:
            seen.add(s)
            out.append(s)
    return out

def safe_nonneg_int(value, default: int = 0) -> int:
    if isinstance(value, bool) or value is None or (isinstance(value, float) and not math.isfinite(value)):
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return default

class LayerError(RuntimeError):
    """预期内的层失败（前置产物缺失、目标不可达等）。"""

def now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")

def _ensure_dirs(rundir):
    for sub in ("", "logs", "errors"):
        os.makedirs(os.path.join(rundir, sub) if sub else rundir, exist_ok=True)

def _atomic_write(path, text, *, mode=None):
    """同目录 tmp + fsync + os.replace 原子写，可选强制文件权限（如 0o600）。"""
    abs_p = os.path.abspath(path)
    d = os.path.dirname(abs_p) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, path)
        with _STORE_RAW_CACHE_LOCK:
            _STORE_RAW_CACHE.pop(path, None)
            _STORE_RAW_CACHE.pop(abs_p, None)
        dfd = None
        try:
            dfd = os.open(d, os.O_RDONLY)
            os.fsync(dfd)
        except OSError:
            pass
        finally:
            if dfd is not None:
                os.close(dfd)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

def _read_json_file(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:                                             # noqa: BLE001
        return default

def _lock_path(rundir, layer):
    return os.path.join(rundir, f".{layer}.lock")

def _update_json_file(rundir, path, lock_path, mutate_fn, *, default=None, private=False):
    """统一的 fcntl.flock + 原子读-改-写（private=True 时强制 0o600）。"""
    _ensure_dirs(rundir)
    with open(lock_path, "a+", encoding="utf-8") as lfh:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
        try:
            cur = _read_json_file(path)
            new_val = mutate_fn(default if cur is None else cur)
            if new_val is not _SKIP_WRITE:
                _atomic_write(path, json.dumps(new_val, ensure_ascii=False, indent=2) + "\n", mode=(0o600 if private else None))
            return new_val
        finally:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

def _layer_path(rundir, layer) -> str:
    if layer not in FILES:
        raise KeyError(f"未知的产物名：{layer!r}（可用：{sorted(FILES)}）")
    return os.path.join(rundir, FILES[layer])

def write(rundir, layer, obj) -> None:
    _atomic_write(_layer_path(rundir, layer), json.dumps(obj, ensure_ascii=False, indent=2) + "\n",
                  mode=(0o600 if layer in _PRIVATE_MODE_FILES else None))

def read(rundir, layer):
    return _read_json_file(_layer_path(rundir, layer))

def update(rundir, layer, mutate_fn, default=None):
    return _update_json_file(rundir, _layer_path(rundir, layer), _lock_path(rundir, layer),
                             mutate_fn, default=default, private=(layer in _PRIVATE_MODE_FILES))

def new_run(rundir, target, scope, **config) -> None:
    _ensure_dirs(rundir)
    meta = read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    prev_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    write(rundir, "meta", {
        "target": target, "scope": list(scope), "created_at": meta.get("created_at") or now(),
        "updated_at": now(), "config": {**prev_cfg, **config},
    })

def update_meta_config(rundir, **updates):
    def _mutate(cur):
        meta = dict(cur) if isinstance(cur, dict) else {}
        cfg = dict(meta.get("config")) if isinstance(meta.get("config"), dict) else {}
        cfg.update({k: v for k, v in updates.items() if v is not None})
        return {**meta, "config": cfg, "updated_at": now()}
    return update(rundir, "meta", _mutate, default={})

def write_authz_cards(rundir, text) -> None:
    _atomic_write(os.path.join(rundir, AUTHZ_CARDS_FILE), str(text or ""))

def update_checkpoint(rundir, **fields):
    def _mutate(cur):
        cp = dict(cur) if isinstance(cur, dict) else {}
        cp.setdefault("schema_version", 1)
        cp.setdefault("started_at", now())
        return {**cp, **fields, "updated_at": now()}
    return update(rundir, "checkpoint", _mutate, default={})

def write_report(rundir, text) -> None:
    _atomic_write(os.path.join(rundir, REPORT_FILE), text)

def read_report(rundir):
    try:
        with open(os.path.join(rundir, REPORT_FILE), encoding="utf-8") as f:
            return f.read()
    except Exception:                                             # noqa: BLE001
        return None

def record_error(rundir, layer, exc) -> None:
    _ensure_dirs(rundir)
    if isinstance(exc, BaseException):
        payload = {"layer": layer, "at": now(), "error_type": type(exc).__name__,
                   "message": str(exc), "traceback": "" if isinstance(exc, LayerError) else traceback.format_exc()}
    else:
        payload = {"layer": layer, "at": now(), "error_type": "LayerError", "message": str(exc), "traceback": ""}
    _atomic_write(os.path.join(rundir, "errors", f"{layer}.error.json"), json.dumps(payload, ensure_ascii=False, indent=2) + "\n")

def clear_error(rundir, layer) -> None:
    try:
        os.remove(os.path.join(rundir, "errors", f"{layer}.error.json"))
    except OSError:
        pass

def read_error(rundir, layer):
    return _read_json_file(os.path.join(rundir, "errors", f"{layer}.error.json"))

def run_log_path(rundir, tag) -> str:
    _ensure_dirs(rundir)
    return os.path.join(rundir, "logs", f"{tag}-{time.strftime('%Y%m%d-%H%M%S')}-{int(time.time() * 1000) % 1000:03d}.jsonl")

def read_jsonl_with_lineno(path):
    """按物理行号读取 JSONL，畸形或非 dict 行跳过但保留真实物理行号。"""
    out = []
    if not path or not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            if line := raw.strip():
                try:
                    rec = json.loads(line)
                except Exception:                                 # noqa: BLE001
                    continue
                if isinstance(rec, dict):
                    out.append((lineno, rec))
    return out

def summarize(rundir):
    out = {"meta": read(rundir, "meta")}
    for name in ("l0", "l1", "l2_attempts", "l2_findings", "l25", "l4", "authz_queue"):
        obj = read(rundir, name)
        out[name] = {
            "done": obj is not None,
            "count": len(obj) if isinstance(obj, (list, dict)) else None,
            "error": read_error(rundir, "l2" if name.startswith("l2_") else name),
        }
    out["checkpoint"] = read(rundir, "checkpoint")
    report = read_report(rundir)
    out["l5"] = {"done": report is not None, "count": (report.count("\n") + 1) if report else None, "error": read_error(rundir, "l5")}
    return out


def append_live_traffic(rundir, record) -> dict:
    """以 fcntl.flock + 0o600 原子追加脱敏同源伴随流量事件至 live_traffic.jsonl。"""
    if not rundir or not isinstance(record, dict):
        return {"ok": False, "seq": 0}
    _ensure_dirs(rundir)
    path = os.path.join(rundir, LIVE_TRAFFIC_FILE)
    entry = {"ts": now(), **record}
    with open(_lock_path(rundir, "live_traffic"), "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            seq = 1
            if os.path.isfile(path):
                with open(path, "rb") as rf:
                    seq += sum(1 for raw_line in rf if raw_line.strip())
            if not isinstance(entry.get("seq"), int) or entry["seq"] <= 0:
                entry["seq"] = seq
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            return {"ok": True, "seq": entry["seq"], "path": path}
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

def read_live_traffic_after(rundir, after_seq: int = 0, *, limit: int = 200) -> list[dict]:
    if not rundir or not os.path.isfile(path := os.path.join(rundir, LIVE_TRAFFIC_FILE)):
        return []
    out, min_seq, max_n = [], safe_nonneg_int(after_seq, 0), max(1, safe_nonneg_int(limit, 200) or 200)
    try:
        with open(path, encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, 1):
                if not (line := raw.strip()):
                    continue
                try:
                    rec = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if isinstance(rec, dict) and (rseq := safe_nonneg_int(rec.get("seq"), lineno)) > min_seq:
                    if not rec.get("seq"):
                        rec["seq"] = rseq
                    out.append(rec)
                    if len(out) >= max_n:
                        break
    except OSError:
        return out
    return out


_DERIVED_UI_PLACEHOLDER_VALUES = frozenset({
    "submit", "login", "sign in", "signin", "register", "search", "reset", "cancel", "button", "ok", "send", "query",
    "true", "false", "null", "none", "undefined", "<redacted>", "text", "html", "json", "xml", "plain", "utf-8",
    "utf8", "charset", "password", "username", "email", "hidden", "number", "checkbox", "radio", "file", "same-origin",
    "cross-origin", "include", "omit", "cors", "no-cors", "authorization", "bearer", "basic", "digest", "localhost",
})
_UPPER_ENUM_CONST_RE = re.compile(r"^[A-Z]{2,}(?:_[A-Z]{2,})+$")
_PURE_PATH_VALUE_RE = re.compile(r"^/[A-Za-z0-9_./\-{}<>:]{1,180}$")
_JS_SYNTAX_NOISE_RE = re.compile(
    r"(?:createElement\s*\(|\bfunction\s*\(|=>|\.prototype\.|\{\$ref:|this\.[A-Za-z_$]|[)};]\s*(?:return|var|let|const|if|for)\b)"
)

def _is_ip_literal(text: str) -> bool:
    if not (s := str(text or "").strip().strip("[]")):
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False

def is_derived_placeholder_value(value) -> bool:
    if not isinstance(value, str) or not (vs := value.strip()):
        return True
    vl = vs.lower()
    if vl in _DERIVED_UI_PLACEHOLDER_VALUES or (len(vl) < 3 and vl.isalpha()):
        return True
    if _PURE_PATH_VALUE_RE.fullmatch(vs) or _is_ip_literal(vs) or _UPPER_ENUM_CONST_RE.fullmatch(vs) or _JS_SYNTAX_NOISE_RE.search(vs):
        return True
    return any(ch in vs for ch in ("(", ")", "{", "}", ";")) and (
        vs.count("(") != vs.count(")") or vs.count("{") != vs.count("}") or ";" in vs
    )

def classify_derived_artifact_kind(name, value):
    if is_derived_placeholder_value(value):
        return None
    nl, vs = str(name or "").strip().lower(), str(value or "").strip()
    if vs.startswith("eyJ") and vs.count(".") == 2:
        return "bearer_jwt"
    if (any(k in nl for k in ("jwt", "signing", "hmac")) and any(k in nl for k in ("secret", "key"))) or "token_secret" in nl or "token.secret" in nl:
        return "jwt_secret"
    if "reset" in nl and "token" in nl:
        return "reset_token"
    if "cookie" in nl or "session" in nl:
        return "session_cookie"
    if "api_key" in nl or "access_key" in nl or "backup_key" in nl:
        return "api_key"
    if any(k in nl for k in ("password", "passwd", "pwd", "credential")):
        return "credential"
    return "secret" if any(k in nl for k in ("secret", "token", "private_key", "dsn", "connection_string")) else None

def derived_artifacts_path(rundir):
    return os.path.join(rundir, DERIVED_ARTIFACTS_FILE)

def _norm_derived_store(obj) -> dict:
    if not isinstance(obj, dict):
        return {"version": 1, "origin": "", "items": []}
    items = obj.get("items")
    try:
        ver = int(obj.get("version") or 1)
    except (TypeError, ValueError):
        ver = 1
    return {"version": ver, "origin": str(obj.get("origin") or ""),
            "items": [x for x in items if isinstance(x, dict)] if isinstance(items, list) else []}

def load_derived_artifacts(rundir):
    return _norm_derived_store(_read_json_file(derived_artifacts_path(rundir)))

def record_derived_artifact(rundir, artifact, *, target_origin=None):
    """以 0o600 原子写入跨任务派生材料，严格同源且注册脱敏。"""
    if not rundir or not isinstance(artifact, dict):
        raise ValueError("invalid derived artifact payload")
    meta = read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    want_origin = _contracts.url_origin(target_origin or meta.get("target") or "")
    art_origin = _contracts.url_origin(artifact.get("origin") or want_origin or "")
    if not want_origin or not art_origin or art_origin != want_origin:
        raise ValueError("derived artifact origin mismatch: %r != %r" % (art_origin, want_origin))
    kind, name, val = str(artifact.get("kind") or "secret").strip().lower(), str(artifact.get("name") or "").strip(), artifact.get("value")
    if not name or not isinstance(val, str) or not (val_clean := val.strip()):
        raise ValueError("derived artifact requires non-empty name and string value")
    if is_derived_placeholder_value(val_clean):
        raise ValueError("derived artifact value rejected as UI control or placeholder")
    if (_is_ip_literal(name) or name.lower() == "localhost") and val_clean.isdigit():
        raise ValueError("derived artifact rejected as host:port pair")
    fp = hashlib.sha256(val_clean.encode("utf-8")).hexdigest()[:16]
    try:
        import auth as _auth
        _auth._remember({"name": name, "value": val_clean, "secret": val_clean})
    except Exception:                                             # noqa: BLE001
        pass
    rec = {"kind": kind, "name": name, "value": val_clean, "fingerprint": fp, "origin": want_origin,
           "source_ref": str(artifact.get("source_ref") or ""), "source_task_id": str(artifact.get("source_task_id") or ""), "recorded_at": now()}
    if isinstance(artifact.get("meta"), dict) and artifact["meta"]:
        rec["meta"] = dict(artifact["meta"])

    def _mutate(raw):
        store = _norm_derived_store(raw)
        if store.get("origin") and store["origin"] != want_origin:
            raise ValueError("derived_artifacts.json origin mismatch")
        items = list(store.get("items") or [])
        dedup_key = (want_origin, kind, name, fp)
        for idx, ex in enumerate(items):
            if (ex.get("origin"), ex.get("kind"), ex.get("name"), ex.get("fingerprint")) == dedup_key:
                items[idx] = rec
                break
        else:
            items.append(rec)
        return {**store, "origin": want_origin, "items": items}

    path = derived_artifacts_path(rundir)
    _update_json_file(rundir, path, path + ".lock", _mutate, private=True)
    return rec

def list_derived_artifacts(rundir, *, origin=None, kind=None):
    store = load_derived_artifacts(rundir)
    want_origin = _contracts.url_origin(origin or store.get("origin") or "")
    if origin and not want_origin:
        return []
    want_kind = str(kind).lower() if kind else ""
    return [
        item for item in store.get("items") or ()
        if (not want_origin or _contracts.url_origin(item.get("origin") or "") == want_origin)
        and (not want_kind or str(item.get("kind") or "").lower() == want_kind)
    ]

def derived_artifacts_summary(rundir, *, origin=None):
    keys = ("kind", "name", "fingerprint", "origin", "source_ref", "source_task_id")
    return [{k: r.get(k) for k in keys} for r in list_derived_artifacts(rundir, origin=origin)]


def parse_evidence_ref(ref):
    if not isinstance(ref, str) or not (m := _EVIDENCE_REF_RE.fullmatch(ref.strip())) or not (raw_path := m.group(1).strip()):
        return None
    lineno = safe_nonneg_int(m.group(2), 0)
    return (raw_path, lineno) if lineno >= 1 else None

normalize_evidence_ref = _audit.normalize_evidence_ref

def append_jsonl_with_ref(rundir: str | None, log_path: str, rec: dict, *, set_evidence_ref: bool = True) -> tuple[str, int]:
    return _audit.append_jsonl_atomic(log_path, rec, rundir=rundir, set_evidence_ref=set_evidence_ref)

def resolve_evidence_ref(rundir, ref):
    """将证据指针解析为本批次 logs/ 内的真实 JSONL 行；永不信任跨目录/越界/损坏引用。"""
    if not isinstance(ref, str) or not (s := ref.strip()):
        return {"ok": False, "reason": "empty", "ref": ""}
    if (parsed := parse_evidence_ref(s)) is None:
        return {"ok": False, "reason": "non_log_ref", "ref": s}
    raw_path, lineno = parsed
    if not rundir:
        return {"ok": False, "reason": "file_missing", "ref": s}

    batch_real = os.path.realpath(rundir)
    logs_dir = os.path.join(batch_real, "logs")
    saw_inside, existing_path = False, None
    for cand in (os.path.join(batch_real, raw_path), os.path.join(logs_dir, raw_path), os.path.join(_REPO_ROOT, raw_path)):
        try:
            cand_real = os.path.realpath(cand)
            in_logs = os.path.commonpath([cand_real, logs_dir]) == logs_dir and cand_real != logs_dir
        except (OSError, ValueError):
            in_logs = False
        if in_logs:
            saw_inside = True
            if os.path.isfile(cand_real):
                existing_path = cand_real
                break
    if existing_path is None:
        return {"ok": False, "reason": "file_missing" if saw_inside else "outside_batch_logs", "ref": s}

    target_line = None
    try:
        with open(existing_path, encoding="utf-8", errors="replace") as fh:
            for idx, raw_line in enumerate(fh, 1):
                if idx == lineno:
                    target_line = raw_line
                    break
    except OSError:
        return {"ok": False, "reason": "file_missing", "ref": s}

    err_ctx = {"ok": False, "ref": s, "path": existing_path, "line": lineno}
    if target_line is None or not target_line.strip():
        return {**err_ctx, "reason": "line_out_of_range"}
    try:
        rec = json.loads(target_line)
    except Exception:                                             # noqa: BLE001
        return {**err_ctx, "reason": "invalid_json"}
    if not isinstance(rec, dict):
        return {**err_ctx, "reason": "invalid_json"}
    return {"ok": True, "ref": normalize_evidence_ref(rundir, existing_path, lineno),
            "raw_ref": s, "path": existing_path, "line": lineno, "record": rec}

def resolve_evidence_refs(rundir, refs):
    raw_items = [refs] if isinstance(refs, str) else (list(refs) if isinstance(refs, (list, tuple, set)) else [])
    items, seen_raw = [], set()
    for item in raw_items:
        if (key := (item.strip() if isinstance(item, str) else item)) not in seen_raw:
            seen_raw.add(key)
            items.append(item)
    if not items:
        return {"ok": False, "valid": [], "invalid": [{"ok": False, "reason": "empty", "ref": ""}], "primary_ref": "", "refs": []}
    valid, invalid, seen_norm = [], [], set()
    for item in items:
        res = resolve_evidence_ref(rundir, item)
        if res.get("ok"):
            if res["ref"] not in seen_norm:
                seen_norm.add(res["ref"])
                valid.append(res)
        else:
            invalid.append(res)
    return {"ok": bool(valid), "valid": valid, "invalid": invalid,
            "primary_ref": valid[0]["ref"] if valid else "", "refs": [v["ref"] for v in valid]}


def _read_cached_dict_store(rundir: str, name: str) -> dict | None:
    if not rundir or not isinstance(rundir, str):
        return None
    path = os.path.join(rundir, FILES[name])
    try:
        st = os.stat(path)
    except OSError:
        return None
    sig = (st.st_mtime_ns, st.st_size)
    with _STORE_RAW_CACHE_LOCK:
        if (hit := _STORE_RAW_CACHE.get(path)) is not None and hit[0] == sig:
            return hit[1]
    if not isinstance(raw := read(rundir, name), dict):
        return None
    with _STORE_RAW_CACHE_LOCK:
        if len(_STORE_RAW_CACHE) >= 32:
            _STORE_RAW_CACHE.clear()
        _STORE_RAW_CACHE[path] = (sig, raw)
    return raw

def _load_keyed_store(rundir: str, layer: str, bucket: str, key_fn, norm_fn, *, merge_dups: bool = False) -> dict:
    if not isinstance(raw := _read_cached_dict_store(rundir, layer), dict):
        return {"schema_version": 1, "updated_at": "", bucket: {}}
    items: dict[str, dict] = {}
    if isinstance(raw_map := raw.get(bucket), dict):
        for k, v in raw_map.items():
            if isinstance(k, str) and isinstance(v, dict) and (nk := key_fn(k)):
                items[nk] = norm_fn(nk, items[nk], v) if (merge_dups and nk in items) else norm_fn(nk, v)
                if isinstance(v.get("updated_at"), str) and v["updated_at"]:
                    items[nk]["updated_at"] = v["updated_at"]
    return {"schema_version": safe_nonneg_int(raw.get("schema_version"), 1) or 1,
            "updated_at": str(raw.get("updated_at") or ""), bucket: items}

def _get_keyed_entry(rundir: str, layer: str, bucket: str, target_key: str, key_fn, norm_fn, *, merge_dups: bool = False) -> dict | None:
    if not target_key or not isinstance(raw := _read_cached_dict_store(rundir, layer), dict) or not isinstance(raw_map := raw.get(bucket), dict):
        return None
    if not merge_dups and isinstance(direct := raw_map.get(target_key), dict):
        matches = [direct]
    else:
        matches = [v for k, v in raw_map.items() if isinstance(k, str) and isinstance(v, dict) and key_fn(k) == target_key]
        if not merge_dups:
            matches = matches[:1]
    if not matches:
        return None
    out, last_upd = None, ""
    for v in matches:
        out = norm_fn(target_key, out, v) if out is not None else norm_fn(target_key, v)
        if isinstance(v.get("updated_at"), str) and v["updated_at"]:
            last_upd = v["updated_at"]
    if out is not None and last_upd:
        out["updated_at"] = last_upd
    return out

def _update_keyed_entry(rundir: str, layer: str, bucket: str, target_key: str, patch: dict, key_fn, norm_fn, *, merge_dups: bool = False) -> dict:
    def _mutate(cur):
        items: dict[str, dict] = {}
        target_prev = None
        if isinstance(cur, dict) and isinstance(raw_map := cur.get(bucket), dict):
            for k, v in raw_map.items():
                if not isinstance(k, str) or not isinstance(v, dict) or not (nk := key_fn(k)):
                    continue
                if nk == target_key:
                    target_prev = norm_fn(nk, target_prev, v) if (merge_dups and target_prev is not None) else v
                elif merge_dups and nk in items:
                    items[nk] = norm_fn(nk, items[nk], v)
                else:
                    items[nk] = v
        items[target_key] = norm_fn(target_key, target_prev, patch)
        return {"schema_version": 1, "updated_at": now(), bucket: items}

    store = update(rundir, layer, _mutate, default={"schema_version": 1, "updated_at": "", bucket: {}})
    return dict((store.get(bucket) or {}).get(target_key) or {})

def _iter_merged_dicts(a, b):
    for seq in (a, b):
        if isinstance(seq, (list, tuple)):
            for item in seq:
                if isinstance(item, dict):
                    yield item


_ESC_SUFFIX_RE = re.compile(r"(?:-(?:esc|piv)\d+)+\Z")
WORKING_MEMORY_LIMITS = {
    "strong_signals": 16, "known_params": 24, "known_paths": 24, "filtered_chars": 24,
    "derived_artifacts": 16, "excluded_hypotheses": 20, "tool_runs": 12, "oob_tokens": 16, "deep_verify_history": 16,
}
SITE_BLACKBOARD_LIMITS = {
    "xml_skeletons": 8, "observed_params": 48, "state_cookies": 12, "carrier_fingerprints": 32,
    "structural_clues": 16, "role_enums": 16, "auth_headers": 12, "discovered_routes": 24,
}
_DERIVED_WM_ALLOWED_KEYS = ("kind", "name", "fingerprint", "origin", "source_ref", "source_task_id")
_CONFIRMED_VECTOR_KEYS = ("attack", "param", "separator", "space_bypass", "close_prefix", "close_suffix", "payload_sample", "source_ref")

def root_task_id_of(task_or_id) -> str:
    if isinstance(task_or_id, dict):
        if isinstance(raw_root := task_or_id.get("root_task_id"), str) and raw_root.strip():
            return _ESC_SUFFIX_RE.sub("", raw_root.strip()) or raw_root.strip()
        raw_id = task_or_id.get("task_id")
        s = str(raw_id if raw_id is not None else "").strip()
    else:
        s = str(task_or_id if task_or_id is not None else "").strip()
    return (_ESC_SUFFIX_RE.sub("", s) or s) if s else ""

def _wm_redact_str(value, *, max_len=0) -> str:
    if not (s := str(value if value is not None else "").strip()):
        return ""
    red = _audit.redact_value(s)
    s = red if isinstance(red, str) else "[redact_error]"
    return s[:max_len] if (max_len and len(s) > max_len) else s

def _wm_merge_str_list(existing, incoming, *, limit, max_len=64, uppercase=False) -> list:
    out, seen = [], set()
    for seq in (existing, incoming):
        if isinstance(seq, (list, tuple, set)):
            for item in seq:
                if isinstance(item, str) and (s := _wm_redact_str(item, max_len=max_len)):
                    s = s.upper() if uppercase else s
                    if s not in seen:
                        seen.add(s)
                        out.append(s)
    return out[:limit]

# 统一表驱动字典列表归并规格：(条数上限, 字段表, 准入谓词, 去重键函数, 重复时更新字段, 是否保留尾部)
_DICT_MERGE_SPECS = {
    "strong_signals": (WORKING_MEMORY_LIMITS["strong_signals"], (("kind", 48), ("detail", 240), ("source_ref", 160)),
                       lambda r: bool(r["kind"] or r["detail"]), lambda r: (r["kind"], r["detail"] or r["source_ref"]), ("source_ref",), False),
    "derived_artifacts": (WORKING_MEMORY_LIMITS["derived_artifacts"], tuple((k, 160 if k in ("origin", "source_ref") else 80) for k in _DERIVED_WM_ALLOWED_KEYS),
                          lambda r: bool(r["kind"] or r["name"]), lambda r: (r["kind"], r["name"], r["fingerprint"], r["origin"]), (), False),
    "excluded_hypotheses": (WORKING_MEMORY_LIMITS["excluded_hypotheses"], (("hypothesis", 120), ("reason", 200)),
                            lambda r: bool(r["hypothesis"]), lambda r: r["hypothesis"], ("reason",), False),
    "tool_runs": (WORKING_MEMORY_LIMITS["tool_runs"], (("tool", 48), ("status", 32), ("reason", 200), ("summary", 600)),
                  lambda r: bool(r["tool"]), lambda r: (r["tool"], r["status"], r["reason"], r["summary"]), (), True),
    "deep_verify_history": (WORKING_MEMORY_LIMITS["deep_verify_history"], (("kind", 48), ("mode", 32), ("outcome", 48), ("reason", 200), ("clues_sig", 64)),
                            lambda r: bool(r["kind"] or r["outcome"]), lambda r: (r["kind"], r["mode"], r["outcome"], r["reason"], r["clues_sig"], tuple(r["evidence_refs"])), (), True),
    "structural_clues": (SITE_BLACKBOARD_LIMITS["structural_clues"], (("kind", 40), ("detail", 120), ("source_ref", 200)),
                         lambda r: bool(r["kind"] and r["detail"]), lambda r: (r["kind"], r["detail"]), (), False),
}

def _merge_dict_records(name: str, existing, incoming) -> list:
    limit, fields, valid_fn, key_fn, upd_fields, keep_tail = _DICT_MERGE_SPECS[name]
    out, idx_by_key = [], {}
    for item in _iter_merged_dicts(existing, incoming):
        rec = {k: (str(item.get(k) or "").strip()[:ml] if (name == "structural_clues" and k == "kind") else _wm_redact_str(item.get(k), max_len=ml)) for k, ml in fields}
        if name == "deep_verify_history":
            rec["evidence_refs"] = _wm_merge_str_list(item.get("evidence_refs"), (), limit=8, max_len=160)
        if not valid_fn(rec):
            continue
        key = key_fn(rec)
        if key in idx_by_key:
            prev = out[idx_by_key[key]]
            for uk in upd_fields:
                if rec[uk] and (uk == "reason" or not prev.get(uk)):
                    prev[uk] = rec[uk]
        else:
            idx_by_key[key] = len(out)
            out.append(rec)
    return out[-limit:] if keep_tail else out[:limit]

def _wm_merge_oob_tokens(existing, incoming) -> list:
    out, idx_by_tok = [], {}
    for item in _iter_merged_dicts(existing, incoming):
        tok = str(item.get("token") or "").strip()[:96]
        if not tok or tok == "<redacted>":
            continue
        cb, hit_cnt = _wm_redact_str(item.get("callback_url"), max_len=256), safe_nonneg_int(item.get("hit_count"), 0)
        hit = (item.get("hit") is True) or hit_cnt > 0
        if tok in idx_by_tok:
            prev = out[idx_by_tok[tok]]
            if cb:
                prev["callback_url"] = cb
            prev["hit_count"] = max(prev["hit_count"], hit_cnt)
            prev["hit"] = bool(prev["hit"] or hit or prev["hit_count"] > 0)
        else:
            idx_by_tok[tok] = len(out)
            out.append({"token": tok, "callback_url": cb, "hit": hit, "hit_count": hit_cnt})
    return out[-WORKING_MEMORY_LIMITS["oob_tokens"]:]

def _wm_merge_confirmed_vector(base_val, upd_val) -> dict:
    out: dict[str, str] = {}
    for raw_d in (base_val, upd_val):
        if isinstance(raw_d, dict):
            for k in _CONFIRMED_VECTOR_KEYS:
                if isinstance(v := raw_d.get(k), str):
                    if k in ("separator", "space_bypass"):
                        if v and len(v) <= 24:
                            out[k] = v
                    elif s := (_wm_redact_str(v, max_len=120) if k in ("payload_sample", "source_ref") else v.strip()[:64]):
                        out[k] = s
    return out

_WM_STATUS_RANK = {"active": 0, "exhausted": 1, "stopped_t3": 2, "stopped_ctf_flag": 3}

def _normalize_working_memory_entry(root_id: str, raw: dict | None, patch: dict | None = None) -> dict:
    base, upd = (raw if isinstance(raw, dict) else {}), (patch if isinstance(patch, dict) else {})

    def _pick(key, default="", *, upper=False, lower=False, redact=False, max_len=256):
        val = upd.get(key)
        if val is None or (isinstance(val, str) and not val.strip()):
            val = base.get(key)
        s = default if val is None else str(val).strip()
        s = (_wm_redact_str(s, max_len=max_len) if redact else s[:max_len]) or default
        return s.upper() if upper else (s.lower() if lower else s)

    rb = upd.get("round_budget") if upd.get("round_budget") is not None else base.get("round_budget")
    round_budget, base_used = safe_nonneg_int(rb, 16), safe_nonneg_int(base.get("rounds_used"), 0)
    if "rounds_delta" in upd and upd.get("rounds_used") is None:
        rounds_used = base_used + safe_nonneg_int(upd.get("rounds_delta"), 0)
    elif upd.get("rounds_used") is not None:
        rounds_used = safe_nonneg_int(upd.get("rounds_used"), 0)
    else:
        rounds_used = base_used

    base_st = str(base.get("status") or "active").strip().lower() or "active"
    upd_st = str(upd.get("status") or "").strip().lower()
    if upd.get("reopen_for_relay") is True and base_st == "exhausted":
        eff_status = "active"
        if rounds_used >= round_budget:
            round_budget = min(25, max(round_budget, rounds_used + 4))
    elif not upd_st or _WM_STATUS_RANK.get(base_st, 0) > _WM_STATUS_RANK.get(upd_st, 0):
        eff_status = base_st
    else:
        eff_status = upd_st
    if eff_status == "active" and round_budget > 0 and rounds_used >= round_budget:
        eff_status = "exhausted"

    out = {
        "root_task_id": root_id, "endpoint": _pick("endpoint", "", redact=True, max_len=300),
        "method": _pick("method", "GET", upper=True, max_len=16), "attack": _pick("attack", "", lower=True, max_len=48),
        "profile": _parsers.normalize_profile(_pick("profile", "blackbox", lower=True, max_len=24)),
        "status": eff_status, "round_budget": round_budget, "rounds_used": rounds_used,
    }
    for dkey in ("strong_signals", "derived_artifacts", "excluded_hypotheses", "tool_runs", "deep_verify_history"):
        out[dkey] = _merge_dict_records(dkey, base.get(dkey), upd.get(dkey))
    for skey, lim, ml in (("known_params", 24, 64), ("known_paths", 24, 160), ("filtered_chars", 24, 48), ("relay_hints", 8, 240)):
        out[skey] = _wm_merge_str_list(base.get(skey), upd.get(skey), limit=WORKING_MEMORY_LIMITS.get(skey, lim), max_len=ml)
    out.update(oob_tokens=_wm_merge_oob_tokens(base.get("oob_tokens"), upd.get("oob_tokens")),
               confirmed_vector=_wm_merge_confirmed_vector(base.get("confirmed_vector"), upd.get("confirmed_vector")), updated_at=now())
    return out

def load_working_memory(rundir: str) -> dict:
    return _load_keyed_store(rundir, "working_memory", "tasks", root_task_id_of, _normalize_working_memory_entry)

def get_task_working_memory(rundir: str, root_task_id: str) -> dict | None:
    return _get_keyed_entry(rundir, "working_memory", "tasks", root_task_id_of(root_task_id), root_task_id_of, _normalize_working_memory_entry)

def update_task_working_memory(rundir: str, root_task_id: str, patch: dict) -> dict:
    rid, safe_patch = root_task_id_of(root_task_id), (patch if isinstance(patch, dict) else {})
    if not rundir or not rid:
        return _normalize_working_memory_entry(rid or "", None, safe_patch)
    try:
        return _update_keyed_entry(rundir, "working_memory", "tasks", rid, safe_patch, root_task_id_of, _normalize_working_memory_entry)
    except Exception:                                             # noqa: BLE001
        return _normalize_working_memory_entry(rid, None, safe_patch)

def render_working_memory_block(entry: dict | None, *, max_chars: int = 1800) -> str:
    if not isinstance(entry, dict) or not entry or max_chars <= 0:
        return ""
    ru, rb = safe_nonneg_int(entry.get("rounds_used"), 0), safe_nonneg_int(entry.get("round_budget"), 16)
    lines = [f"[工作记忆] root={str(entry.get('root_task_id') or '').strip()} status={str(entry.get('status') or 'active').strip()} rounds={ru}/{rb} profile={str(entry.get('profile') or 'blackbox').strip()}"]
    _dicts = lambda k: [x for x in (entry.get(k) or ()) if isinstance(x, dict)]  # noqa: E731
    _strs = lambda k: [x for x in (entry.get(k) or ()) if isinstance(x, str) and x.strip()]  # noqa: E731
    for prefix, sep, vals in (
        ("强异常信号: ", " | ", [f"{s.get('kind', '')}:{s.get('detail', '')}" for s in _dicts("strong_signals")[:6] if s.get("kind") or s.get("detail")]),
        ("已知参数: ", ", ", _strs("known_params")[:16]), ("已知路径: ", ", ", _strs("known_paths")[:12]), ("过滤特征: ", ", ", _strs("filtered_chars")[:16]),
        ("派生摘要(无明文): ", ", ", [f"{d.get('kind', '')}:{d.get('name', '')}#{d.get('fingerprint', '')}" for d in _dicts("derived_artifacts")[:6]]),
        ("已排除假设: ", " | ", [f"{h.get('hypothesis', '')}({h.get('reason', '')})" for h in _dicts("excluded_hypotheses")[:6]]),
        ("外部工具摘要: ", " | ", [f"{t.get('tool', '')}[{t.get('status', '')}]: {t.get('summary') or t.get('reason', '')}" for t in _dicts("tool_runs")[-4:]]),
        ("OOB回调: ", ", ", [f"{str(o.get('token', ''))[:16]}(hits={safe_nonneg_int(o.get('hit_count'), 0)})" for o in _dicts("oob_tokens")[-4:]]),
        ("深层验证历史: ", " | ", [f"{d.get('kind', '')}[{d.get('mode', '')}]={d.get('outcome', '')}({d.get('reason', '')})" for d in _dicts("deep_verify_history")[-4:]]),
        ("接力指引: ", " | ", _strs("relay_hints")[-3:]),
    ):
        if vals:
            lines.append(prefix + sep.join(vals))
    text = _wm_redact_str("\n".join(lines))
    return text if len(text) <= max_chars else (text[:max_chars] if max_chars <= 3 else text[: max_chars - 3] + "...")


def hot_hints_path(rundir: str) -> str:
    return os.path.join(rundir, HOT_HINTS_FILE)

def record_hot_hint(rundir: str, hint_item: dict) -> dict:
    if not rundir or not isinstance(hint_item, dict):
        raise ValueError("rundir 与 hint_item 必须有效")
    entry = {
        "hint_id": f"hint-{int(time.time() * 1000)}", "task_id": str(hint_item.get("task_id") or "").strip()[:80],
        "kind": "raw_http" if str(hint_item.get("kind") or "") == "raw_http" else "direction",
        "text": str(hint_item.get("text") or "").strip()[:16384], "raw_http": str(hint_item.get("raw_http") or "").strip()[:32768],
        "consumed": False, "recorded_at": now(),
    }
    if not entry["text"] and not entry["raw_http"]:
        raise ValueError("接力提示内容不能为空")

    def _mutate(cur):
        doc = cur if (isinstance(cur, dict) and isinstance(cur.get("items"), list)) else {"version": 1, "items": []}
        doc["items"].append(entry)
        return doc

    path = hot_hints_path(rundir)
    _update_json_file(rundir, path, path + ".lock", _mutate, private=True)
    return entry

def consume_hot_hints(rundir: str) -> list[dict]:
    if not rundir or not isinstance(rundir, str) or not os.path.isfile(path := hot_hints_path(rundir)):
        return []
    pending: list[dict] = []

    def _mutate(loaded):
        if not isinstance(loaded, dict) or not isinstance(loaded.get("items"), list):
            return _SKIP_WRITE
        for it in loaded["items"]:
            if isinstance(it, dict) and not it.get("consumed"):
                pending.append(dict(it))
                it["consumed"], it["consumed_at"] = True, now()
        return loaded if pending else _SKIP_WRITE

    _update_json_file(rundir, path, path + ".lock", _mutate, private=True)
    return pending


_OPAQUE_FRAMEWORK_COOKIE_NAMES = frozenset({
    "phpsessid", "jsessionid", "asp.net_sessionid", "aspsessionid", "connect.sid",
    "csrftoken", "xsrf-token", "_csrf", "_xsrf", "__host-session", "__secure-session", "laravel_session",
})
_SESSION_LIKE_COOKIE_RE = re.compile(r"(?i)(sess|sid|token|auth|jwt|login|csrf|remember)")
_COOKIE_NAME_SAFE_RE = re.compile(r"\A[A-Za-z0-9_.\-]{1,64}\Z")
_ROLE_ENUM_SAFE_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_:-]{1,31}\Z")
_MAX_BB_XML_TMPL_LEN = 2048
_CLEARING_COOKIE_VALS = frozenset({"", "deleted", "none", "null", "<redacted>"})
_SKIP_XML_DOC_BASENAMES = frozenset({"sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml"})
_FORM_FIELD_NAME_RE = re.compile(r"<(?:input|textarea|select)\b[^>]{0,240}?\bname\s*=\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-\[\]]{0,47})[\"\']", re.I)
_SRC_PARAM_RE = re.compile(
    r"(?:\$_(?:GET|POST|REQUEST)\s*\[\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']\s*\]"
    r"|\b(?:req\.query|req\.body|request\.args|request\.form)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]{0,47})|\.\s*get\s*\(\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']))"
)
_SCRIPT_TAG_BLOCK_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)
_JS_XML_CONCAT_RE = re.compile(r"([\"\'])\s*\+\s*[^+;\r\n]{1,100}?\s*\+\s*\1")
_JS_TPL_INTERP_RE = re.compile(r"\$\{[^}\r\n]{1,80}\}")
_INLINE_XML_SNIPPET_RE = re.compile(
    r"<(?!(?:html|head|body|div|span|p|a|script|style|svg|urlset|sitemapindex|table|tr|td|form|input|ul|ol|li|nav|section|header|footer|main|meta|link|title|img|br|hr)\b)"
    r"([A-Za-z_][A-Za-z0-9_.-]{1,32})>\s*<[A-Za-z_][A-Za-z0-9_.-]{0,32}>.*?</\1>",
    re.I | re.S,
)
_STRUCTURAL_CLUE_PATTERNS = (
    ("xor_crypto", re.compile(r"\bxor_(?:encrypt|decrypt)\b|\bord\s*\([^)\r\n]{1,40}\)\s*\^\s*ord\b", re.I)),
    ("loose_compare", re.compile(r"\bstrcmp\s*\(|\b(?:md5|sha1)\s*\([^)\r\n]{1,60}\)\s*==(?!=)", re.I)),
    ("xml_parser", re.compile(r"\bsimplexml_load_(?:string|file)\b|\bDOMDocument\b|\bXMLReader\b|\blibxml_disable_entity_loader\b|\betree\.fromstring\b", re.I)),
    ("template_eval", re.compile(r"\brender_template_string\b|\bTwig_Environment\b|\bfreemarker\.template\b|\bmako\.template\b", re.I)),
    ("unsafe_deserialize", re.compile(r"\bunserialize\s*\(|\bpickle\.loads\b|\byaml\.(?:unsafe_)?load\s*\(", re.I)),
)

def site_blackboard_enabled() -> bool:
    return os.environ.get("FX_SITE_BLACKBOARD", "1").strip() != "0"

def _empty_origin_blackboard(origin: str = "") -> dict:
    return {"origin": str(origin or ""), "xml_skeletons": [], "observed_params": [], "state_cookies": [],
            "carrier_fingerprints": {}, "structural_clues": [], "role_enums": [], "auth_headers": [], "discovered_routes": [], "updated_at": ""}

def _bb_ready_origin(rundir, origin_or_url) -> tuple[str, bool]:
    norm_o = (_contracts.url_origin(origin_or_url) if isinstance(origin_or_url, str) else None) or ""
    return norm_o, bool(norm_o and rundir and isinstance(rundir, str) and site_blackboard_enabled())

def extract_xml_skeleton(raw_xml: str, *, source_ref: str = "", allow_html_roots: bool = False) -> dict | None:
    if not isinstance(skel := _compute.extract_xml_skeleton(raw_xml, allow_html_roots=allow_html_roots), dict):
        return None
    if len(raw_skel_xml := str(skel.get("skeleton_xml") or "").strip()) > _MAX_BB_XML_TMPL_LEN:
        return None
    valid_tmpls = [str(t).strip() for t in (skel.get("templates") or ()) if isinstance(t, str) and "{entity_ref}" in t and len(str(t).strip()) <= _MAX_BB_XML_TMPL_LEN][:4]
    if not (root := str(skel.get("root") or "")) or not valid_tmpls:
        return None
    return {"root": root, "leaf_paths": [str(x)[:64] for x in (skel.get("leaf_paths") or ()) if isinstance(x, str) and x],
            "skeleton_xml": raw_skel_xml, "templates": valid_tmpls, "source_ref": str(source_ref or "")[:200]}

def _build_cookie_shape_entry(cname: str, info: dict, *, raw_len: int = 0, source_ref: str = "", redact_ref: bool = False) -> dict | None:
    if not _COOKIE_NAME_SAFE_RE.fullmatch(cname) or cname.lower() in _OPAQUE_FRAMEWORK_COOKIE_NAMES:
        return None
    clean_kvs, is_json = _contracts.sanitize_param_names(info.get("kv_keys") or (), max_items=8), bool(info.get("is_json_like"))
    if _SESSION_LIKE_COOKIE_RE.search(cname) and not is_json and not clean_kvs:
        return None
    entry = {
        "name": cname, "encoding": str(info.get("encoding") or ("unknown" if redact_ref else "plain")).strip()[:32],
        "decoded_len": safe_nonneg_int(info.get("decoded_len"), 0), "raw_len": safe_nonneg_int(info.get("raw_len"), raw_len),
        "is_json_like": is_json, "block_align": safe_nonneg_int(info.get("block_align"), 1) or 1,
        "source_ref": (_wm_redact_str(source_ref) if redact_ref else str(source_ref or ""))[:200],
    }
    if clean_kvs:
        entry["kv_keys"] = clean_kvs
    return entry

def classify_state_cookie_shape(name: str, raw_value: str, *, source_ref: str = "") -> dict | None:
    if not isinstance(name, str) or not isinstance(raw_value, str):
        return None
    cname, cval = name.strip(), raw_value.strip()
    if not cname or not cval or cval.lower() in _CLEARING_COOKIE_VALS or not isinstance(info := _compute.inspect_token_value(cval), dict):
        return None
    return _build_cookie_shape_entry(cname, info, raw_len=len(cval), source_ref=source_ref, redact_ref=False)

def _merge_xml_skeletons(base_list, upd_list) -> list[dict]:
    limit = SITE_BLACKBOARD_LIMITS["xml_skeletons"]
    out, seen = [], set()
    for raw in _iter_merged_dicts(base_list, upd_list):
        root = str(raw.get("root") or "").strip()
        if not root or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,48}", root):
            continue
        leaves = tuple(str(x).strip()[:64] for x in (raw.get("leaf_paths") or ()) if isinstance(x, str) and x.strip())[:6]
        tmpls = [str(t).strip() for t in (raw.get("templates") or ()) if isinstance(t, str) and "{entity_ref}" in t and len(str(t).strip()) <= _MAX_BB_XML_TMPL_LEN][:4]
        raw_skel_s = str(raw.get("skeleton_xml") or "").strip()
        skel_xml = raw_skel_s if len(raw_skel_s) <= _MAX_BB_XML_TMPL_LEN else ""
        if not tmpls and skel_xml and (rep := extract_xml_skeleton(skel_xml, source_ref=str(raw.get("source_ref") or ""))):
            leaves, tmpls, skel_xml = tuple(rep["leaf_paths"]), rep["templates"], rep["skeleton_xml"]
        if tmpls and (sig := (root, leaves)) not in seen:
            seen.add(sig)
            out.append({"root": root, "leaf_paths": list(leaves), "skeleton_xml": skel_xml, "templates": tmpls, "source_ref": _wm_redact_str(raw.get("source_ref") or "")[:200]})
            if len(out) >= limit:
                break
    return out

def _merge_state_cookies(base_list, upd_list) -> list[dict]:
    limit = SITE_BLACKBOARD_LIMITS["state_cookies"]
    by_name, order = {}, []
    for raw in _iter_merged_dicts(base_list, upd_list):
        cname = str(raw.get("name") or "").strip()
        if (item := _build_cookie_shape_entry(cname, raw, raw_len=0, source_ref=str(raw.get("source_ref") or ""), redact_ref=True)) is None:
            continue
        key_low = cname.lower()
        if (prev := by_name.get(key_low)) is None:
            if len(order) < limit:
                order.append(key_low)
                by_name[key_low] = item
        elif prev.get("encoding") in ("", "unknown") or (item["decoded_len"] > 0 and prev.get("decoded_len", 0) == 0):
            by_name[key_low] = item
    return [by_name[k] for k in order]

def _merge_carrier_fingerprints(base_map, upd_map) -> dict:
    limit = SITE_BLACKBOARD_LIMITS["carrier_fingerprints"]
    merged: dict[str, dict] = {}
    for src in (base_map, upd_map):
        if not isinstance(src, dict):
            continue
        for raw_k, raw_v in src.items():
            if not isinstance(raw_k, str) or not isinstance(raw_v, dict):
                continue
            parts = raw_k.split("|", 1)
            meth = (parts[0] if len(parts) == 2 else str(raw_v.get("method") or "GET")).strip().upper() or "GET"
            path = (parts[1] if len(parts) == 2 else str(raw_v.get("path") or raw_k)).strip() or "/"
            if meth not in _contracts.HTTP_METHODS or not path.startswith("/"):
                continue
            norm_k = f"{meth}|{path[:160]}"
            if norm_k not in merged and len(merged) >= limit:
                continue
            cur = merged.get(norm_k) or {"method": meth, "path": path[:160], "tested_params": [], "reflects": [], "unescaped_chars": {},
                                         "bimodal_params": [], "arithmetic_eval_params": [], "error_kinds": [], "source_ref": ""}
            for pfield in ("tested_params", "reflects", "bimodal_params", "arithmetic_eval_params"):
                cur[pfield] = _contracts.sanitize_param_names(list(cur.get(pfield) or ()) + list(raw_v.get(pfield) if isinstance(raw_v.get(pfield), list) else ()), max_items=16)
            if isinstance(raw_ue := raw_v.get("unescaped_chars"), dict):
                ue_map = dict(cur.get("unescaped_chars") or {})
                for pk, chars in raw_ue.items():
                    if (clean_p := _contracts.sanitize_param_names([pk], max_items=1)) and isinstance(chars, list):
                        if cset := list(dict.fromkeys(list(ue_map.get(clean_p[0]) or ()) + [str(c)[:4] for c in chars if isinstance(c, str) and c]))[:8]:
                            ue_map[clean_p[0]] = cset
                cur["unescaped_chars"] = ue_map
            cur["error_kinds"] = _wm_merge_str_list(cur.get("error_kinds"), raw_v.get("error_kinds"), limit=8, max_len=40)
            if isinstance(raw_v.get("source_ref"), str) and raw_v["source_ref"].strip():
                cur["source_ref"] = _wm_redact_str(raw_v["source_ref"].strip())[:200]
            merged[norm_k] = cur
    return merged

def _merge_role_enums(base_list, upd_list) -> list[str]:
    limit = SITE_BLACKBOARD_LIMITS["role_enums"]
    out, seen = [], set()
    for seq in (base_list, upd_list):
        if isinstance(seq, list):
            for raw in seq:
                if isinstance(raw, str) and _ROLE_ENUM_SAFE_RE.fullmatch(tok := raw.strip()) and (low := tok.lower()) not in seen:
                    seen.add(low)
                    out.append(tok)
                    if len(out) >= limit:
                        return out
    return out

def _merge_discovered_routes(origin: str, base_list, upd_list) -> list[dict]:
    limit = SITE_BLACKBOARD_LIMITS["discovered_routes"]
    out, seen = [], set()
    for raw in _iter_merged_dicts(base_list, upd_list):
        raw_u = str(raw.get("url") or "").strip()
        if not raw_u or _contracts.url_origin(raw_u) != origin:
            continue
        meth = str(raw.get("method") or "GET").strip().upper()
        meth = meth if meth in _contracts.HTTP_METHODS else "GET"
        clean_u = _wm_redact_str(raw_u)[:240]
        if (sig := (meth, clean_u)) in seen:
            continue
        seen.add(sig)
        item = {
            "url": clean_u, "method": meth, "request_content_type": str(raw.get("request_content_type") or "").split(";")[0].strip().lower()[:80],
            "query_params": _contracts.sanitize_param_names(raw.get("query_params") or ()),
            "body_params": _contracts.sanitize_param_names(raw.get("body_params") or ()) if meth in _contracts.WRITE_METHODS else [],
            "source_ref": _wm_redact_str(raw.get("source_ref") or "")[:200],
        }
        if p_types := _contracts.sanitize_param_types(raw.get("param_types")):
            item["param_types"] = p_types
        out.append(item)
        if len(out) >= limit:
            break
    return out

def _normalize_origin_blackboard(origin: str, existing: dict | None, patch: dict | None = None) -> dict:
    base, upd = (existing if isinstance(existing, dict) else {}), (patch if isinstance(patch, dict) else {})
    _cat = lambda k: list(base.get(k) if isinstance(base.get(k), list) else ()) + list(upd.get(k) if isinstance(upd.get(k), list) else ())  # noqa: E731
    return {
        "origin": origin,
        "xml_skeletons": _merge_xml_skeletons(base.get("xml_skeletons"), upd.get("xml_skeletons")),
        "observed_params": _contracts.sanitize_param_names(_cat("observed_params"), max_items=SITE_BLACKBOARD_LIMITS["observed_params"]),
        "state_cookies": _merge_state_cookies(base.get("state_cookies"), upd.get("state_cookies")),
        "carrier_fingerprints": _merge_carrier_fingerprints(base.get("carrier_fingerprints"), upd.get("carrier_fingerprints")),
        "structural_clues": _merge_dict_records("structural_clues", base.get("structural_clues"), upd.get("structural_clues")),
        "role_enums": _merge_role_enums(base.get("role_enums"), upd.get("role_enums")),
        "auth_headers": _contracts.sanitize_header_names(_cat("auth_headers"), max_items=SITE_BLACKBOARD_LIMITS["auth_headers"]),
        "discovered_routes": _merge_discovered_routes(origin, base.get("discovered_routes"), upd.get("discovered_routes")),
        "updated_at": now(),
    }

def load_site_blackboard(rundir: str) -> dict:
    return _load_keyed_store(rundir, "site_blackboard", "origins", _contracts.url_origin, _normalize_origin_blackboard, merge_dups=True)

def get_origin_blackboard(rundir: str, origin_or_url: str) -> dict:
    norm_o, ok = _bb_ready_origin(rundir, origin_or_url)
    if not ok:
        return _empty_origin_blackboard(norm_o)
    hit = _get_keyed_entry(rundir, "site_blackboard", "origins", norm_o, _contracts.url_origin, _normalize_origin_blackboard, merge_dups=True)
    return hit if isinstance(hit, dict) else _empty_origin_blackboard(norm_o)

def update_site_blackboard(rundir: str, origin_or_url: str, patch: dict) -> dict:
    norm_o, ok = _bb_ready_origin(rundir, origin_or_url)
    safe_patch = patch if isinstance(patch, dict) else {}
    if not ok:
        return _empty_origin_blackboard(norm_o)
    try:
        return _update_keyed_entry(rundir, "site_blackboard", "origins", norm_o, safe_patch, _contracts.url_origin, _normalize_origin_blackboard, merge_dups=True) or _empty_origin_blackboard(norm_o)
    except Exception:                                             # noqa: BLE001
        return _normalize_origin_blackboard(norm_o, None, safe_patch)

def _extract_js_xml_skeletons(text: str, source_ref: str) -> list[dict]:
    if not isinstance(text, str) or "<" not in text or "</" not in text:
        return []
    script_blocks = [m.group(1) for m in _SCRIPT_TAG_BLOCK_RE.finditer(text[:65536])]
    found: list[dict] = []
    for chunk in (script_blocks or [text[:32768]])[:8]:
        norm = _JS_TPL_INTERP_RE.sub("1", _JS_XML_CONCAT_RE.sub("1", chunk[:32768]))
        for m in _INLINE_XML_SNIPPET_RE.finditer(norm):
            if len(snippet := m.group(0)) <= 4096 and (sk := extract_xml_skeleton(snippet, source_ref=source_ref, allow_html_roots=False)) is not None:
                found.append(sk)
                if len(found) >= 4:
                    return found
    return found

def _harvest_body_text_facts(ev_body: str, *, rec_path: str, ct: str, ev_ref: str, xml_skels: list[dict], params: list[str], clues: list[dict]) -> None:
    if not isinstance(ev_body, str) or not ev_body:
        return
    base_name = rec_path.rsplit("/", 1)[-1].lower()
    if ("xml" in ct or base_name.endswith(".xml")) and base_name not in _SKIP_XML_DOC_BASENAMES:
        if (sk := extract_xml_skeleton(ev_body, source_ref=ev_ref, allow_html_roots=False)) is not None:
            xml_skels.append(sk)
    elif "javascript" in ct or base_name.endswith(".js") or "<script" in ev_body.lower():
        xml_skels.extend(_extract_js_xml_skeletons(ev_body, ev_ref))
    sample = ev_body[:16384]
    params.extend(fm.group(1) for fm in _FORM_FIELD_NAME_RE.finditer(sample))
    params.extend(pname for sm in _SRC_PARAM_RE.finditer(sample) if (pname := (sm.group(1) or sm.group(2) or sm.group(3))))
    for clue_kind, clue_rx in _STRUCTURAL_CLUE_PATTERNS:
        if cm := clue_rx.search(sample):
            clues.append({"kind": clue_kind, "detail": cm.group(0).strip()[:80], "source_ref": ev_ref})

def _maybe_ingest_leaked_body(body: str, source_url: str, norm_o: str, rundir: str, source_ref: str, *, check_ct: str | None = None) -> None:
    try:
        import artifact_ingest as _aing
        if _aing.artifact_ingest_enabled() and (check_ct is None or "text/html" not in check_ct or "<?php" in body or "SECRET" in body.upper()):
            _aing.ingest_leaked_artifact(body, source_url=source_url, target_origin=norm_o, rundir=rundir, source_ref=source_ref)
    except Exception:                                             # noqa: BLE001
        pass

def harvest_crawl_to_blackboard(rundir: str, crawl: dict | None, target_origin: str) -> dict:
    norm_o, ok = _bb_ready_origin(rundir, target_origin)
    if not ok or not isinstance(crawl, dict):
        return _empty_origin_blackboard(norm_o)
    xml_skels, params, clues = [], [], []
    for bucket_name, default_ct in (("bodies", "text/html"), ("script_bodies", "application/javascript")):
        if not isinstance(bmap := crawl.get(bucket_name), dict):
            continue
        for raw_u, raw_body in list(bmap.items())[:48]:
            if not isinstance(raw_u, str) or not isinstance(raw_body, str) or not raw_body or _contracts.url_origin(raw_u) != norm_o:
                continue
            u_path = _contracts.url_path(raw_u)
            try:
                if q_str := urllib.parse.urlsplit(raw_u).query:
                    params.extend(_contracts.extract_named_query_keys(q_str))
            except Exception:                                     # noqa: BLE001
                pass
            ev_ref = f"l0_crawl:{u_path[:80]}"
            _harvest_body_text_facts(raw_body, rec_path=u_path, ct=("application/xml" if u_path.lower().endswith(".xml") else default_ct),
                                     ev_ref=ev_ref, xml_skels=xml_skels, params=params, clues=clues)
            _maybe_ingest_leaked_body(raw_body, raw_u, norm_o, rundir, ev_ref)
    for f_entry in crawl.get("forms") or ():
        if isinstance(f_entry, dict) and _contracts.url_origin(str(f_entry.get("url") or "")) == norm_o:
            for fk in ("fields", "params", "body_params"):
                if isinstance(f_entry.get(fk), list):
                    params.extend(str(x) for x in f_entry[fk] if isinstance(x, str))
    if not (xml_skels or params or clues):
        return get_origin_blackboard(rundir, norm_o)
    return update_site_blackboard(rundir, norm_o, {"xml_skeletons": xml_skels, "observed_params": params, "structural_clues": clues})

def harvest_log_to_blackboard(rundir: str, log_path: str, target_origin: str) -> dict:
    norm_o, ok = _bb_ready_origin(rundir, target_origin)
    if not ok:
        return _empty_origin_blackboard(norm_o)
    if not isinstance(log_path, str) or not log_path or not os.path.isfile(log_path):
        return get_origin_blackboard(rundir, norm_o)
    try:
        records = read_jsonl_with_lineno(log_path)
    except Exception:                                             # noqa: BLE001
        return get_origin_blackboard(rundir, norm_o)

    xml_skels, params, cookies, clues = [], [], [], []
    for lineno, rec in records:
        if not isinstance(rec, dict) or rec.get("event") != "tool_call":
            continue
        try:
            tool_name = str(rec.get("tool") or "").strip()
            args = _checklist._parse_args(rec.get("args"))
            args = args if isinstance(args, dict) else {}
            rec_url = str(rec.get("url") or args.get("url") or "").strip()
            if not rec_url or _contracts.url_origin(rec_url) != norm_o:
                continue
            ev_ref, rec_path = normalize_evidence_ref(rundir, log_path, lineno), _contracts.url_path(rec_url)
            if q_str := urllib.parse.urlsplit(rec_url).query:
                params.extend(_contracts.extract_named_query_keys(q_str))
            if isinstance(req_data := args.get("data"), dict):
                params.extend(str(k) for k in req_data.keys())
            elif isinstance(req_data, str) and (sd := req_data.strip()):
                if sd.startswith("{") and sd.endswith("}"):
                    try:
                        if isinstance(jd := json.loads(sd), dict):
                            params.extend(str(k) for k in jd.keys())
                    except ValueError:
                        pass
                elif "=" in sd and not sd.startswith("<"):
                    params.extend(k for k, _ in urllib.parse.parse_qsl(sd, keep_blank_values=True) if k)

            rh_raw = rec.get("result_head")
            if isinstance(rh_raw, dict):
                rh = rh_raw
            elif isinstance(rh_raw, str) and rh_raw:
                rh = _checklist._decode_result_head(rh_raw) or _checklist._partial_head_fields(rh_raw)
                if "content_type" not in rh and (m_ct := re.search(r'"content_type"\s*:\s*"([^"\\]{1,120})"', rh_raw)):
                    rh["content_type"] = m_ct.group(1)
            else:
                rh = {}

            if tool_name == "check_cookies" and isinstance(rh.get("cookies"), list):
                for ck in rh["cookies"]:
                    if isinstance(ck, dict) and isinstance(anon_v := ck.get("anonymous_value"), str) and anon_v:
                        if (cshape := classify_state_cookie_shape(str(ck.get("name") or ""), anon_v, source_ref=ev_ref)) is not None:
                            cookies.append(cshape)
            if tool_name != "http_request":
                continue

            status = _slot_asserts.extract_audit_status(rec)
            resp_h = rec.get("resp_headers") if isinstance(rec.get("resp_headers"), dict) else {}
            raw_ct = rh.get("content_type") or next((hv for hk, hv in resp_h.items() if isinstance(hk, str) and hk.strip().lower() == "content-type" and isinstance(hv, str)), "")
            ct = str(raw_ct or "").split(";")[0].strip().lower()
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            if not ev_body and isinstance(rh.get("body_head"), str):
                ev_body = rh["body_head"]

            for hk, hv in resp_h.items():
                if isinstance(hk, str) and hk.strip().lower() == "set-cookie" and isinstance(hv, str) and "=" in (first_seg := hv.split(";", 1)[0].strip()):
                    cn, cv = [x.strip() for x in first_seg.split("=", 1)]
                    if cv and cv.lower() not in _CLEARING_COOKIE_VALS:
                        if (cshape := classify_state_cookie_shape(cn, cv, source_ref=ev_ref)) is not None:
                            cookies.append(cshape)
                    elif cn and cn.lower() not in _OPAQUE_FRAMEWORK_COOKIE_NAMES and not _SESSION_LIKE_COOKIE_RE.search(cn):
                        cookies.append({"name": cn, "encoding": "unknown", "decoded_len": 0, "raw_len": 0, "is_json_like": False, "block_align": 1, "source_ref": ev_ref})

            if ev_body and not (isinstance(status, int) and (status < 0 or status >= 400)):
                _harvest_body_text_facts(ev_body, rec_path=rec_path, ct=ct, ev_ref=ev_ref, xml_skels=xml_skels, params=params, clues=clues)
                _maybe_ingest_leaked_body(ev_body, rec_url, norm_o, rundir, ev_ref, check_ct=ct)
        except Exception:                                         # noqa: BLE001
            continue

    if not (xml_skels or params or cookies or clues):
        return get_origin_blackboard(rundir, norm_o)
    return update_site_blackboard(rundir, norm_o, {"xml_skeletons": xml_skels, "observed_params": params, "state_cookies": cookies, "structural_clues": clues})

def harvest_rundir_to_blackboard(rundir: str, target_origin: str) -> dict:
    norm_o, ok = _bb_ready_origin(rundir, target_origin)
    if not ok:
        return _empty_origin_blackboard(norm_o)
    if os.path.isdir(logs_dir := os.path.join(rundir, "logs")):
        try:
            names = sorted(f for f in os.listdir(logs_dir) if f.endswith(".jsonl"))
        except OSError:
            names = []
        for fn in names[:40]:
            harvest_log_to_blackboard(rundir, os.path.join(logs_dir, fn), norm_o)
    return get_origin_blackboard(rundir, norm_o)

def render_blackboard_brief(bb: dict | None, *, attack: str = "", task_method: str = "", task_path: str = "", max_chars: int = 420) -> str:
    if not isinstance(bb, dict) or max_chars <= 0 or not site_blackboard_enabled():
        return ""
    bits, atk = [], str(attack or "").strip().lower()
    meth, tpath = str(task_method or "GET").strip().upper(), str(task_path or "/").strip() or "/"
    cf_map = bb.get("carrier_fingerprints") if isinstance(bb.get("carrier_fingerprints"), dict) else {}
    if isinstance(cf := (cf_map.get(f"{meth}|{tpath}") or cf_map.get(f"GET|{tpath}") or cf_map.get(f"POST|{tpath}")), dict):
        fp_items = [f"{lbl}={','.join(cf[fk][:cap])}" for fk, lbl, cap in (("reflects", "反射参数", 6), ("bimodal_params", "二元响应簇", 6), ("arithmetic_eval_params", "算术求值线索", 4), ("error_kinds", "异常特征", 4)) if cf.get(fk)]
        if fp_items:
            bits.append("载体测绘(" + "；".join(fp_items) + ")")
    if (skels := [s for s in (bb.get("xml_skeletons") or ()) if isinstance(s, dict) and s.get("root")]) and (atk in ("xxe", "ssrf", "") or len(bits) < 3):
        bits.append("同源XML骨架=" + ", ".join(f"<{s['root']}>(叶:{','.join((s.get('leaf_paths') or [])[:4])})" for s in skels[:2]))
    if cks := [c for c in (bb.get("state_cookies") or ()) if isinstance(c, dict) and c.get("name")]:
        c_desc = [f"{c['name']}[{c.get('encoding') or 'unknown'}" + (f",{dlen}B" if (dlen := safe_nonneg_int(c.get("decoded_len"), 0)) else "") + (",JSON" if c.get("is_json_like") else "") + "]" for c in cks[:4]]
        bits.append("状态Cookie=" + ", ".join(c_desc))
    if clues := [c for c in (bb.get("structural_clues") or ()) if isinstance(c, dict) and c.get("kind")]:
        bits.append("结构线索=" + ", ".join(f"{c['kind']}:{str(c.get('detail') or '')[:28]}" for c in clues[:3]))
    if (roles_bb := [r for r in (bb.get("role_enums") or ()) if isinstance(r, str) and r]) and (atk in ("auth_bypass", "jwt_alg_none", "idor", "func_authz", "") or len(bits) < 3):
        bits.append("角色枚举=" + ",".join(roles_bb[:6]))
    if (hdrs_bb := [h for h in (bb.get("auth_headers") or ()) if isinstance(h, str) and h]) and len(bits) < 4:
        bits.append("鉴权头=" + ",".join(hdrs_bb[:4]))
    if (obs_p := [p for p in (bb.get("observed_params") or ()) if isinstance(p, str) and p]) and len(bits) < 3:
        bits.append("同源已见参数=" + ",".join(obs_p[:10]))
    if not bits:
        return ""
    text = "；".join(bits)
    return text if len(text) <= max_chars else (text[: max(0, max_chars - 3)] + "...")
