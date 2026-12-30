#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""五层流水线的落盘契约：run 目录布局、原子读写、跨进程更新与错误快照。

主要文件：meta.json、l0_endpoints.json、l1_tasks.json、l2_attempts.json、l2_findings.json、
l25_decisions.json、l4_decisions.json、report.md、logs/、errors/。
`write()` 使用同目录 tmp + fsync + os.replace 保证单次原子写；
多进程并发读-改-写使用基于 `fcntl.flock` 的 `update()`。
"""
import datetime
import fcntl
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

# 逻辑名 → 文件名。比 LAYERS 细一档——L2 对应两个文件（attempts/findings），
# L5 是纯文本（走 write_report/read_report，不走这张表）。
FILES = {
    "meta": "meta.json",
    "l0": "l0_endpoints.json",
    "l1": "l1_tasks.json",
    "l2_attempts": "l2_attempts.json",
    "l2_findings": "l2_findings.json",
    "l2_discovered": "l2_discovered.json",
    "l25": "l25_decisions.json",
    "l4": "l4_decisions.json",
    "l5_meta": "l5_meta.json",
    "authz_queue": "authz_review_queue.json",
    "working_memory": "l25_working_memory.json",
    "site_blackboard": "site_blackboard.json",
    "checkpoint": "run_checkpoint.json",
    "fp_samples": "fp_regression_samples.json",
    "resource_graph": "resource_graph.json",
    "copilot_state": "copilot_state.json",
}
_PRIVATE_MODE_FILES = frozenset({
    "working_memory",
    "site_blackboard",
    "resource_graph",
    "copilot_state",
})
REPORT_FILE = "report.md"
AUTHZ_CARDS_FILE = "authz_review_cards.md"
DERIVED_ARTIFACTS_FILE = "derived_artifacts.json"
HOT_HINTS_FILE = "hot_hints.json"
LIVE_TRAFFIC_FILE = "live_traffic.jsonl"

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


def dedupe_str_list(items) -> list[str]:
    """单一真相源：按首次出现顺序去重并裁剪空白字符串。"""
    out, seen = [], set()
    for x in items or ():
        if isinstance(x, str):
            s = x.strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
    return out


def safe_nonneg_int(value, default: int = 0) -> int:
    """单一真相源：安全转换为非负有限整数，排除 bool/None/NaN/Inf。"""
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, float) and not math.isfinite(value):
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return default


class LayerError(RuntimeError):
    """预期内的层失败（前置产物缺失、目标不可达等）；与未捕获异常区分以便在错误快照中保持干净消息。"""


def now() -> str:
    """ISO8601 本地时区时间戳，精确到秒。"""
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def _ensure_dirs(rundir):
    os.makedirs(rundir, exist_ok=True)
    os.makedirs(os.path.join(rundir, "logs"), exist_ok=True)
    os.makedirs(os.path.join(rundir, "errors"), exist_ok=True)


def _atomic_write(path, text):
    """tmp + os.replace —— 同目录临时文件，replace 在同一文件系统上是原子操作。"""
    d = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            # fsync 文件与目录项，避免崩溃或断电后 os.replace 留下截断文件。
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        # 目录项本身也要同步，否则 rename 可能在崩溃后丢失
        try:
            dfd = os.open(d, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass     # 某些文件系统不支持对目录 fsync，不因此失败
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def new_run(rundir, target, scope, **config) -> None:
    """初始化一个 run 目录。重复调用是安全的——只更新 meta，不清空已有产物
    （方便"跑到一半想改配置，重新 new 一次刷新 meta"这种用法）。
    """
    _ensure_dirs(rundir)
    meta = read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    created_at = meta.get("created_at") or now()
    prev_cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    merged_cfg = dict(prev_cfg)
    merged_cfg.update(config)
    write(rundir, "meta", {
        "target": target,
        "scope": list(scope),
        "created_at": created_at,
        "updated_at": now(),
        "config": merged_cfg,
    })


def update_meta_config(rundir, **updates):
    """原子更新 meta.json["config"] 中的配置项（保留已有 target/scope/config）。"""
    def _mutate(cur):
        meta = dict(cur) if isinstance(cur, dict) else {}
        cfg = dict(meta.get("config")) if isinstance(meta.get("config"), dict) else {}
        for k, v in updates.items():
            if v is not None:
                cfg[k] = v
        meta["config"] = cfg
        meta["updated_at"] = now()
        return meta

    return update(rundir, "meta", _mutate, default={})


def write_authz_cards(rundir, text) -> None:
    """将越权人工确认卡 Markdown 原子落盘。"""
    _atomic_write(os.path.join(rundir, AUTHZ_CARDS_FILE), str(text or ""))


def update_checkpoint(rundir, **fields):
    """跨进程安全地更新运行检查点（供中断恢复、限时收尾与耗时统计复用）。"""
    def _mutate(cur):
        cp = dict(cur) if isinstance(cur, dict) else {}
        cp.setdefault("schema_version", 1)
        cp.setdefault("started_at", now())
        for k, v in fields.items():
            cp[k] = v
        cp["updated_at"] = now()
        return cp

    return update(rundir, "checkpoint", _mutate, default={})


# 跨任务派生材料私密存储（derived_artifacts.json，强制同源 + 0600）
_DERIVED_UI_PLACEHOLDER_VALUES = frozenset({
    "submit", "login", "sign in", "signin", "register", "search",
    "reset", "cancel", "button", "ok", "send", "query",
    "true", "false", "null", "none", "undefined", "<redacted>",
    "text", "html", "json", "xml", "plain", "utf-8", "utf8", "charset",
    "password", "username", "email", "hidden", "number", "checkbox", "radio", "file",
    "same-origin", "cross-origin", "include", "omit", "cors", "no-cors",
    "authorization", "bearer", "basic", "digest", "localhost",
})
_UPPER_ENUM_CONST_RE = re.compile(r"^[A-Z]{2,}(?:_[A-Z]{2,})+$")
_PURE_PATH_VALUE_RE = re.compile(r"^/[A-Za-z0-9_./\-{}<>:]{1,180}$")
_JS_SYNTAX_NOISE_RE = re.compile(
    r"(?:createElement\s*\(|\bfunction\s*\(|=>|\.prototype\.|\{\$ref:|this\.[A-Za-z_$]|[)};]\s*(?:return|var|let|const|if|for)\b)"
)


def _is_ip_literal(text: str) -> bool:
    s = str(text or "").strip().strip("[]")
    if not s:
        return False
    try:
        import ipaddress
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_derived_placeholder_value(value) -> bool:
    """判断派生材料值是否为通用 UI 控件文案、协议保留词、代码残片或占位字面量（零靶场词）。"""
    if not isinstance(value, str):
        return True
    vs = value.strip()
    if not vs:
        return True
    vl = vs.lower()
    if vl in _DERIVED_UI_PLACEHOLDER_VALUES:
        return True
    if len(vl) < 3 and vl.isalpha():
        return True
    if _PURE_PATH_VALUE_RE.fullmatch(vs) or _is_ip_literal(vs):
        return True
    if _UPPER_ENUM_CONST_RE.fullmatch(vs):
        return True
    if _JS_SYNTAX_NOISE_RE.search(vs):
        return True
    if any(ch in vs for ch in ("(", ")", "{", "}", ";")):
        if vs.count("(") != vs.count(")") or vs.count("{") != vs.count("}") or ";" in vs:
            return True
    return False


def classify_derived_artifact_kind(name, value):
    """单一真相源：按通用键名与格式将捕获材料归类为标准 derived_artifacts 类型（零靶场词）。"""
    if is_derived_placeholder_value(value):
        return None
    nl = str(name or "").strip().lower()
    vs = str(value or "").strip()
    if vs.startswith("eyJ") and vs.count(".") == 2:
        return "bearer_jwt"
    if any(k in nl for k in ("jwt", "signing", "hmac")) and any(k in nl for k in ("secret", "key")):
        return "jwt_secret"
    if "token_secret" in nl or "token.secret" in nl:
        return "jwt_secret"
    if "reset" in nl and "token" in nl:
        return "reset_token"
    if "cookie" in nl or "session" in nl:
        return "session_cookie"
    if "api_key" in nl or "access_key" in nl or "backup_key" in nl:
        return "api_key"
    if any(k in nl for k in ("password", "passwd", "pwd", "credential")):
        return "credential"
    if any(k in nl for k in ("secret", "token", "private_key", "dsn", "connection_string")):
        return "secret"
    return None


def derived_artifacts_path(rundir):
    return os.path.join(rundir, DERIVED_ARTIFACTS_FILE)


def load_derived_artifacts(rundir):
    """读取 <rundir>/derived_artifacts.json；缺失返回标准空结构。"""
    path = derived_artifacts_path(rundir)
    if not os.path.isfile(path):
        return {"version": 1, "origin": "", "items": []}
    try:
        with open(path, encoding="utf-8") as fh:
            obj = json.load(fh)
        if not isinstance(obj, dict):
            return {"version": 1, "origin": "", "items": []}
        items = obj.get("items")
        return {
            "version": int(obj.get("version") or 1),
            "origin": str(obj.get("origin") or ""),
            "items": [x for x in items if isinstance(x, dict)] if isinstance(items, list) else [],
        }
    except Exception:                                             # noqa: BLE001
        return {"version": 1, "origin": "", "items": []}


def record_derived_artifact(rundir, artifact, *, target_origin=None):
    """以 0600 原子写入跨任务派生材料（密钥/凭据/重置令牌/会话令牌），严格同源且注册脱敏。

    artifact 字段：
      - kind: 如 jwt_secret / credential_pair / api_key / reset_token / bearer_jwt / session_cookie / secret
      - name: 字段或键名
      - value: 原始值（字符串；不写进公开报告/日志）
      - origin: 来源 URL 或 origin（缺省回退 target_origin / meta.target；跨源一律拒绝）
      - source_ref / source_task_id / meta: 可选溯源元数据
    """
    if not rundir or not isinstance(artifact, dict):
        raise ValueError("invalid derived artifact payload")
    import hashlib as _hashlib
    import contracts as _contracts
    meta = read(rundir, "meta")
    meta = meta if isinstance(meta, dict) else {}
    want_origin = _contracts.url_origin(target_origin or meta.get("target") or "")
    art_origin = _contracts.url_origin(artifact.get("origin") or want_origin or "")
    if not want_origin or not art_origin or art_origin != want_origin:
        raise ValueError("derived artifact origin mismatch: %r != %r" % (art_origin, want_origin))

    kind = str(artifact.get("kind") or "secret").strip().lower()
    name = str(artifact.get("name") or "").strip()
    val = artifact.get("value")
    if not name or not isinstance(val, str) or not val.strip():
        raise ValueError("derived artifact requires non-empty name and string value")
    val_clean = val.strip()
    if is_derived_placeholder_value(val_clean):
        raise ValueError("derived artifact value rejected as UI control or placeholder")
    if (_is_ip_literal(name) or name.lower() == "localhost") and val_clean.isdigit():
        raise ValueError("derived artifact rejected as host:port pair")
    fp = _hashlib.sha256(val_clean.encode("utf-8")).hexdigest()[:16]

    try:
        import auth as _auth
        _auth._remember({"name": name, "value": val_clean, "secret": val_clean})
    except Exception:                                             # noqa: BLE001
        pass

    rec = {
        "kind": kind,
        "name": name,
        "value": val_clean,
        "fingerprint": fp,
        "origin": want_origin,
        "source_ref": str(artifact.get("source_ref") or ""),
        "source_task_id": str(artifact.get("source_task_id") or ""),
        "recorded_at": now(),
    }
    if isinstance(artifact.get("meta"), dict) and artifact["meta"]:
        rec["meta"] = dict(artifact["meta"])

    _ensure_dirs(rundir)
    path = derived_artifacts_path(rundir)
    lock_path = path + ".lock"
    with open(lock_path, "a+", encoding="utf-8") as lfh:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
        try:
            store = load_derived_artifacts(rundir)
            if store.get("origin") and store["origin"] != want_origin:
                raise ValueError("derived_artifacts.json origin mismatch")
            store["origin"] = want_origin
            items = list(store.get("items") or [])
            dedup_key = (want_origin, kind, name, fp)
            replaced = False
            for idx, ex in enumerate(items):
                if (ex.get("origin"), ex.get("kind"), ex.get("name"), ex.get("fingerprint")) == dedup_key:
                    items[idx] = rec
                    replaced = True
                    break
            if not replaced:
                items.append(rec)
            store["items"] = items
            _atomic_write(path, json.dumps(store, ensure_ascii=False, indent=2) + "\n")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        finally:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
    return rec


def list_derived_artifacts(rundir, *, origin=None, kind=None):
    """按严格同源与可选 kind 过滤读取派生材料；跨源一律返回空。"""
    import contracts as _contracts
    store = load_derived_artifacts(rundir)
    want_origin = _contracts.url_origin(origin or store.get("origin") or "")
    if origin and not want_origin:
        return []
    out = []
    for item in store.get("items") or ():
        item_o = _contracts.url_origin(item.get("origin") or "")
        if want_origin and item_o != want_origin:
            continue
        if kind and str(item.get("kind") or "").lower() != str(kind).lower():
            continue
        out.append(item)
    return out


def derived_artifacts_summary(rundir, *, origin=None):
    """返回可安全写入公开日志/报告的脱敏摘要（不含任何明文 value）。"""
    rows = list_derived_artifacts(rundir, origin=origin)
    return [
        {
            "kind": r.get("kind"),
            "name": r.get("name"),
            "fingerprint": r.get("fingerprint"),
            "origin": r.get("origin"),
            "source_ref": r.get("source_ref"),
            "source_task_id": r.get("source_task_id"),
        }
        for r in rows
    ]


def write(rundir, layer, obj) -> None:
    """原子写一个逻辑产物（layer 取 FILES 的 key）；私密文件强制 0o600 权限。"""
    if layer not in FILES:
        raise KeyError(f"未知的产物名：{layer!r}（可用：{sorted(FILES)}）")
    path = os.path.join(rundir, FILES[layer])
    _atomic_write(path, json.dumps(obj, ensure_ascii=False, indent=2) + "\n")
    if layer in _PRIVATE_MODE_FILES:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def append_live_traffic(rundir, record) -> dict:
    """以 fcntl.flock + 0o600 原子追加脱敏同源伴随流量事件至 live_traffic.jsonl。"""
    if not rundir or not isinstance(record, dict):
        return {"ok": False, "seq": 0}
    _ensure_dirs(rundir)
    path = os.path.join(rundir, LIVE_TRAFFIC_FILE)
    lock_path = _lock_path(rundir, "live_traffic")
    entry = dict(record)
    entry.setdefault("ts", now())
    with open(lock_path, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            seq = 1
            if os.path.isfile(path):
                with open(path, "rb") as rf:
                    for raw_line in rf:
                        if raw_line.strip():
                            seq += 1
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
    """容错读取 seq > after_seq 的伴随流量记录（单行损坏自动跳过）。"""
    if not rundir:
        return []
    path = os.path.join(rundir, LIVE_TRAFFIC_FILE)
    if not os.path.isfile(path):
        return []
    out = []
    min_seq = safe_nonneg_int(after_seq, 0)
    max_n = max(1, safe_nonneg_int(limit, 200) or 200)
    try:
        with open(path, encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, 1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if not isinstance(rec, dict):
                    continue
                rseq = safe_nonneg_int(rec.get("seq"), lineno)
                if rseq <= min_seq:
                    continue
                if not rec.get("seq"):
                    rec["seq"] = rseq
                out.append(rec)
                if len(out) >= max_n:
                    break
    except OSError:
        return out
    return out


def read(rundir, layer):
    """读一个逻辑产物。文件不存在、或内容损坏（非法 JSON）都返回 None，不抛——
    "还没跑到这一层"和"这一层跑崩了"由调用方按业务含义处理，这一层不越权判断。
    """
    if layer not in FILES:
        raise KeyError(f"未知的产物名：{layer!r}（可用：{sorted(FILES)}）")
    path = os.path.join(rundir, FILES[layer])
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def write_report(rundir, text) -> None:
    """L5 的产物是 Markdown 正文，不走 JSON 序列化——单独一对函数。"""
    _atomic_write(os.path.join(rundir, REPORT_FILE), text)


def read_report(rundir):
    path = os.path.join(rundir, REPORT_FILE)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except Exception:
        return None


def _lock_path(rundir, layer):
    return os.path.join(rundir, f".{layer}.lock")


def update(rundir, layer, mutate_fn, default=None):
    """跨进程安全的读-改-写：锁 + 读 + mutate_fn(当前值) + 写。

    用 `fcntl.flock`（POSIX advisory lock）而不是"自己写一个锁文件再检查存不存
    在"——后者本身就是一次竞态。flock 排队在同一把锁的 inode 上，锁文件内容
    不重要，只借它做互斥点，不会残留垃圾数据影响 read()/write()。
    """
    _ensure_dirs(rundir)
    lock_fp = open(_lock_path(rundir, layer), "a+")
    try:
        fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX)
        cur = read(rundir, layer)
        if cur is None:
            cur = default
        new_val = mutate_fn(cur)
        write(rundir, layer, new_val)
        return new_val
    finally:
        fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)
        lock_fp.close()


def record_error(rundir, layer, exc) -> None:
    """写 errors/<layer>.error.json。exc 可以是异常实例，也可以是一句话
    （有些失败不是异常，是"前置产物不存在"这类业务性结论）。
    覆盖写——只保留最近一次失败，重跑的意图本来就是盖掉旧错误。
    """
    _ensure_dirs(rundir)
    if isinstance(exc, BaseException):
        payload = {
            "layer": layer, "at": now(),
            "error_type": type(exc).__name__, "message": str(exc),
            "traceback": "" if isinstance(exc, LayerError) else traceback.format_exc(),
        }
    else:
        payload = {"layer": layer, "at": now(),
                   "error_type": "LayerError", "message": str(exc), "traceback": ""}
    path = os.path.join(rundir, "errors", f"{layer}.error.json")
    _atomic_write(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def clear_error(rundir, layer) -> None:
    """一层重跑成功后清掉上一次的失败快照——否则 status 会一直显示"上次失败"。"""
    path = os.path.join(rundir, "errors", f"{layer}.error.json")
    try:
        os.remove(path)
    except OSError:
        pass


def read_error(rundir, layer):
    path = os.path.join(rundir, "errors", f"{layer}.error.json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def run_log_path(rundir, tag) -> str:
    """logs/<tag>-<时间戳>.jsonl。时间戳到秒还不够——同一秒内可能起好几个
    L2 子任务，加三位毫秒唯一化，避免两份日志互相覆盖。
    """
    _ensure_dirs(rundir)
    ts = time.strftime("%Y%m%d-%H%M%S") + "-%03d" % (int(time.time() * 1000) % 1000)
    return os.path.join(rundir, "logs", f"{tag}-{ts}.jsonl")


def read_jsonl_with_lineno(path):
    """按物理行号读 JSONL——给证据指针用（`log:<path>#L<n>` 要对得上
    `sed -n 'Np' <path>` 看到的那一行）。畸形行跳过，但行号仍按文件实际行数走，
    不能用"已解析条数"当行号，否则指针会越读越偏。
    """
    out = []
    if not path or not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if isinstance(rec, dict):
                out.append((lineno, rec))
    return out


def summarize(rundir):
    """给 `status` 子命令用：每层是否有产物、条数、是否有未清的错误快照。"""
    out = {"meta": read(rundir, "meta")}
    for name in ("l0", "l1", "l2_attempts", "l2_findings", "l25", "l4", "authz_queue"):
        obj = read(rundir, name)
        err_layer = "l2" if name.startswith("l2_") else name
        count = len(obj) if isinstance(obj, (list, dict)) else None
        out[name] = {
            "done": obj is not None,
            "count": count,
            "error": read_error(rundir, err_layer),
        }
    out["checkpoint"] = read(rundir, "checkpoint")
    report = read_report(rundir)
    out["l5"] = {"done": report is not None,
                 "count": (report.count("\n") + 1) if report else None,
                 "error": read_error(rundir, "l5")}
    return out


def parse_evidence_ref(ref):
    """解析日志证据指针 `log:<path>.jsonl#L<n>` → (raw_path, lineno) 或 None。

    显式拒绝空串、占位符（如 `—`）与非日志标签（如 `harness:*`）。
    """
    if not isinstance(ref, str):
        return None
    s = ref.strip()
    if not s:
        return None
    m = _EVIDENCE_REF_RE.fullmatch(s)
    if not m:
        return None
    raw_path = m.group(1).strip()
    if not raw_path:
        return None
    try:
        lineno = int(m.group(2))
    except ValueError:
        return None
    if lineno < 1:
        return None
    return raw_path, lineno


normalize_evidence_ref = _audit.normalize_evidence_ref


def resolve_evidence_ref(rundir, ref):
    """将证据指针解析为本批次 logs/ 内的真实 JSONL 行；永不信任跨目录/越界/损坏引用。"""
    if ref is None or not isinstance(ref, str) or not ref.strip():
        return {"ok": False, "reason": "empty", "ref": ""}
    s = ref.strip()
    parsed = parse_evidence_ref(s)
    if parsed is None:
        return {"ok": False, "reason": "non_log_ref", "ref": s}
    raw_path, lineno = parsed
    if not rundir:
        return {"ok": False, "reason": "file_missing", "ref": s}

    batch_real = os.path.realpath(rundir)
    logs_dir = os.path.join(batch_real, "logs")
    candidates = [
        os.path.join(batch_real, raw_path),
        os.path.join(logs_dir, raw_path),
        os.path.join(_REPO_ROOT, raw_path),
    ]
    saw_inside = False
    existing_path = None
    for cand in candidates:
        try:
            cand_real = os.path.realpath(cand)
            in_logs = (
                os.path.commonpath([cand_real, logs_dir]) == logs_dir
                and cand_real != logs_dir
            )
        except (OSError, ValueError):
            in_logs = False
        if not in_logs:
            continue
        saw_inside = True
        if os.path.isfile(cand_real):
            existing_path = cand_real
            break

    if existing_path is None:
        reason = "file_missing" if saw_inside else "outside_batch_logs"
        return {"ok": False, "reason": reason, "ref": s}

    target_line = None
    try:
        with open(existing_path, encoding="utf-8", errors="replace") as fh:
            for idx, raw_line in enumerate(fh, 1):
                if idx == lineno:
                    target_line = raw_line
                    break
    except OSError:
        return {"ok": False, "reason": "file_missing", "ref": s}

    if target_line is None or not target_line.strip():
        return {
            "ok": False,
            "reason": "line_out_of_range",
            "ref": s,
            "path": existing_path,
            "line": lineno,
        }

    try:
        rec = json.loads(target_line)
    except Exception:                                             # noqa: BLE001
        return {
            "ok": False,
            "reason": "invalid_json",
            "ref": s,
            "path": existing_path,
            "line": lineno,
        }
    if not isinstance(rec, dict):
        return {
            "ok": False,
            "reason": "invalid_json",
            "ref": s,
            "path": existing_path,
            "line": lineno,
        }

    return {
        "ok": True,
        "ref": normalize_evidence_ref(rundir, existing_path, lineno),
        "raw_ref": s,
        "path": existing_path,
        "line": lineno,
        "record": rec,
    }


def resolve_evidence_refs(rundir, refs):
    """批量校验一组证据指针，返回汇总结果与去重后的规范指针列表。"""
    if isinstance(refs, str):
        raw_items = [refs]
    elif isinstance(refs, (list, tuple, set)):
        raw_items = list(refs)
    else:
        raw_items = []

    seen_raw = set()
    items = []
    for item in raw_items:
        key = item.strip() if isinstance(item, str) else item
        if key in seen_raw:
            continue
        seen_raw.add(key)
        items.append(item)

    if not items:
        return {
            "ok": False,
            "valid": [],
            "invalid": [{"ok": False, "reason": "empty", "ref": ""}],
            "primary_ref": "",
            "refs": [],
        }

    valid = []
    invalid = []
    seen_norm = set()
    for item in items:
        res = resolve_evidence_ref(rundir, item)
        if res.get("ok"):
            norm = res["ref"]
            if norm not in seen_norm:
                seen_norm.add(norm)
                valid.append(res)
        else:
            invalid.append(res)

    return {
        "ok": bool(valid),
        "valid": valid,
        "invalid": invalid,
        "primary_ref": valid[0]["ref"] if valid else "",
        "refs": [v["ref"] for v in valid],
    }


# L2.5 焦点深挖跨轮工作记忆（l25_working_memory.json，强制 0600 + 脱敏）
_ESC_SUFFIX_RE = re.compile(r"(?:-(?:esc|piv)\d+)+\Z")
WORKING_MEMORY_LIMITS = {
    "strong_signals": 16,
    "known_params": 24,
    "known_paths": 24,
    "filtered_chars": 24,
    "derived_artifacts": 16,
    "excluded_hypotheses": 20,
    "tool_runs": 12,
    "oob_tokens": 16,
    "deep_verify_history": 16,
}
_DERIVED_WM_ALLOWED_KEYS = (
    "kind", "name", "fingerprint", "origin", "source_ref", "source_task_id",
)


def root_task_id_of(task_or_id) -> str:
    """单一真相源：提取任务族根 ID（优先读 task['root_task_id']，否则剥离末尾 `-esc\\d+`）。"""
    if isinstance(task_or_id, dict):
        raw_root = task_or_id.get("root_task_id")
        if isinstance(raw_root, str) and raw_root.strip():
            stripped_root = _ESC_SUFFIX_RE.sub("", raw_root.strip())
            return stripped_root or raw_root.strip()
        raw_id = task_or_id.get("task_id")
        s = str(raw_id if raw_id is not None else "").strip()
    elif isinstance(task_or_id, str):
        s = task_or_id.strip()
    else:
        s = str(task_or_id if task_or_id is not None else "").strip()
    if not s:
        return ""
    stripped = _ESC_SUFFIX_RE.sub("", s)
    return stripped or s


def append_jsonl_with_ref(
    rundir: str | None,
    log_path: str,
    rec: dict,
    *,
    set_evidence_ref: bool = True,
) -> tuple[str, int]:
    """委托 mvp/audit.append_jsonl_atomic 单一真相源，原子计算行号并追加 JSONL。"""
    return _audit.append_jsonl_atomic(
        log_path, rec, rundir=rundir, set_evidence_ref=set_evidence_ref,
    )


def _wm_redact_str(value, *, max_len=0) -> str:
    """用统一脱敏器对工作记忆字符串脱敏；异常时 fail-closed 返回占位符。"""
    s = str(value if value is not None else "").strip()
    if not s:
        return ""
    red = _audit.redact_value(s)
    s = red if isinstance(red, str) else "[redact_error]"
    return s[:max_len] if (max_len and len(s) > max_len) else s


_wm_safe_int = safe_nonneg_int


def _wm_merge_str_list(existing, incoming, *, limit, max_len=64, uppercase=False) -> list:
    out, seen = [], set()
    for seq in (existing, incoming):
        if not isinstance(seq, (list, tuple, set)):
            continue
        for item in seq:
            if not isinstance(item, str):
                continue
            s = _wm_redact_str(item, max_len=max_len)
            if not s:
                continue
            if uppercase:
                s = s.upper()
            if s not in seen:
                seen.add(s)
                out.append(s)
    return out[:limit]


# 表驱动工作记忆字典列表归并规格：(字段上限表, 必填任一键, 去重键函数, 重复时更新字段, 是否保留尾部)
_WM_DICT_MERGE_SPECS = {
    "strong_signals": (
        (("kind", 48), ("detail", 240), ("source_ref", 160)),
        ("kind", "detail"),
        lambda r: (r["kind"], r["detail"] or r["source_ref"]),
        ("source_ref",),
        False,
    ),
    "derived_artifacts": (
        tuple((k, 160 if k in ("origin", "source_ref") else 80) for k in _DERIVED_WM_ALLOWED_KEYS),
        ("kind", "name"),
        lambda r: (r["kind"], r["name"], r["fingerprint"], r["origin"]),
        (),
        False,
    ),
    "excluded_hypotheses": (
        (("hypothesis", 120), ("reason", 200)),
        ("hypothesis",),
        lambda r: r["hypothesis"],
        ("reason",),
        False,
    ),
    "tool_runs": (
        (("tool", 48), ("status", 32), ("reason", 200), ("summary", 600)),
        ("tool",),
        lambda r: (r["tool"], r["status"], r["reason"], r["summary"]),
        (),
        True,
    ),
    "deep_verify_history": (
        (("kind", 48), ("mode", 32), ("outcome", 48), ("reason", 200), ("clues_sig", 64)),
        ("kind", "outcome"),
        lambda r: (r["kind"], r["mode"], r["outcome"], r["reason"], r["clues_sig"], tuple(r["evidence_refs"])),
        (),
        True,
    ),
}


def _wm_merge_dict_records(name: str, existing, incoming) -> list:
    fields, req_any, key_fn, upd_fields, keep_tail = _WM_DICT_MERGE_SPECS[name]
    limit = WORKING_MEMORY_LIMITS[name]
    out, idx_by_key = [], {}
    for seq in (existing, incoming):
        if not isinstance(seq, (list, tuple)):
            continue
        for item in seq:
            if not isinstance(item, dict):
                continue
            rec = {k: _wm_redact_str(item.get(k), max_len=ml) for k, ml in fields}
            if name == "deep_verify_history":
                rec["evidence_refs"] = _wm_merge_str_list(item.get("evidence_refs"), (), limit=8, max_len=160)
            if not any(rec[rk] for rk in req_any):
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
    for seq in (existing, incoming):
        if not isinstance(seq, (list, tuple)):
            continue
        for item in seq:
            if not isinstance(item, dict):
                continue
            tok = str(item.get("token") or "").strip()[:96]
            if not tok or tok == "<redacted>":
                continue
            cb = _wm_redact_str(item.get("callback_url"), max_len=256)
            hit_cnt = safe_nonneg_int(item.get("hit_count"), 0)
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


_CONFIRMED_VECTOR_KEYS = (
    "attack", "param", "separator", "space_bypass",
    "close_prefix", "close_suffix", "payload_sample", "source_ref",
)


def _wm_merge_confirmed_vector(base_val, upd_val) -> dict:
    """归一化合并已证实注入通道向量（仅保留白名单标量字符串键，防非法类型与凭据外泄）。"""
    out: dict[str, str] = {}
    for raw_d in (base_val, upd_val):
        if not isinstance(raw_d, dict):
            continue
        for k in _CONFIRMED_VECTOR_KEYS:
            v = raw_d.get(k)
            if not isinstance(v, str):
                continue
            if k in ("separator", "space_bypass"):
                # 保留精确分隔符/空白符（如 '\n' 或 ' '），不做 .strip() 破坏
                if v and len(v) <= 24:
                    out[k] = v
            else:
                s = _wm_redact_str(v, max_len=120) if k in ("payload_sample", "source_ref") else v.strip()[:64]
                if s:
                    out[k] = s
    return out


def _normalize_working_memory_entry(root_id: str, raw: dict | None, patch: dict | None = None) -> dict:
    base = raw if isinstance(raw, dict) else {}
    upd = patch if isinstance(patch, dict) else {}

    def _pick_str(key, default="", *, upper=False, lower=False, redact=False, max_len=256):
        val = upd.get(key)
        if val is None or (isinstance(val, str) and not val.strip()):
            val = base.get(key)
        if val is None:
            s = default
        else:
            s = str(val).strip()
        if redact:
            s = _wm_redact_str(s, max_len=max_len)
        elif max_len and len(s) > max_len:
            s = s[:max_len]
        if not s:
            s = default
        if upper:
            s = s.upper()
        elif lower:
            s = s.lower()
        return s

    rb = upd.get("round_budget") if upd.get("round_budget") is not None else base.get("round_budget")
    round_budget = _wm_safe_int(rb, 16)
    base_used = _wm_safe_int(base.get("rounds_used"), 0)
    if "rounds_delta" in upd and upd.get("rounds_used") is None:
        rounds_used = base_used + _wm_safe_int(upd.get("rounds_delta"), 0)
    elif upd.get("rounds_used") is not None:
        rounds_used = _wm_safe_int(upd.get("rounds_used"), 0)
    else:
        rounds_used = base_used

    _STATUS_RANK = {"active": 0, "exhausted": 1, "stopped_t3": 2, "stopped_ctf_flag": 3}
    base_st = str(base.get("status") or "active").strip().lower() or "active"
    upd_st = str(upd.get("status") or "").strip().lower()
    if upd.get("reopen_for_relay") is True and base_st == "exhausted":
        eff_status = "active"
        if rounds_used >= round_budget:
            round_budget = min(25, max(round_budget, rounds_used + 4))
    elif not upd_st:
        eff_status = base_st
    elif _STATUS_RANK.get(base_st, 0) > _STATUS_RANK.get(upd_st, 0):
        eff_status = base_st
    else:
        eff_status = upd_st
    if eff_status == "active" and round_budget > 0 and rounds_used >= round_budget:
        eff_status = "exhausted"

    return {
        "root_task_id": root_id,
        "endpoint": _pick_str("endpoint", "", redact=True, max_len=300),
        "method": _pick_str("method", "GET", upper=True, max_len=16),
        "attack": _pick_str("attack", "", lower=True, max_len=48),
        "profile": _parsers.normalize_profile(_pick_str("profile", "blackbox", lower=True, max_len=24)),
        "status": eff_status,
        "round_budget": round_budget,
        "rounds_used": rounds_used,
        "strong_signals": _wm_merge_dict_records("strong_signals", base.get("strong_signals"), upd.get("strong_signals")),
        "known_params": _wm_merge_str_list(
            base.get("known_params"), upd.get("known_params"),
            limit=WORKING_MEMORY_LIMITS["known_params"], max_len=64,
        ),
        "known_paths": _wm_merge_str_list(
            base.get("known_paths"), upd.get("known_paths"),
            limit=WORKING_MEMORY_LIMITS["known_paths"], max_len=160,
        ),
        "filtered_chars": _wm_merge_str_list(
            base.get("filtered_chars"), upd.get("filtered_chars"),
            limit=WORKING_MEMORY_LIMITS["filtered_chars"], max_len=48,
        ),
        "relay_hints": _wm_merge_str_list(
            base.get("relay_hints"), upd.get("relay_hints"),
            limit=8, max_len=240,
        ),
        "derived_artifacts": _wm_merge_dict_records("derived_artifacts", base.get("derived_artifacts"), upd.get("derived_artifacts")),
        "excluded_hypotheses": _wm_merge_dict_records("excluded_hypotheses", base.get("excluded_hypotheses"), upd.get("excluded_hypotheses")),
        "tool_runs": _wm_merge_dict_records("tool_runs", base.get("tool_runs"), upd.get("tool_runs")),
        "oob_tokens": _wm_merge_oob_tokens(base.get("oob_tokens"), upd.get("oob_tokens")),
        "deep_verify_history": _wm_merge_dict_records("deep_verify_history", base.get("deep_verify_history"), upd.get("deep_verify_history")),
        "confirmed_vector": _wm_merge_confirmed_vector(base.get("confirmed_vector"), upd.get("confirmed_vector")),
        "updated_at": now(),
    }


_STORE_RAW_CACHE_LOCK = threading.Lock()
_STORE_RAW_CACHE: dict[str, tuple[tuple[int, int], dict]] = {}


def _read_cached_dict_store(rundir: str, name: str) -> dict | None:
    """按文件 (mtime_ns, size) 缓存只读顶层 JSON 字典，避免单轮 N 个任务重复解析全量状态文件。"""
    if not rundir or not isinstance(rundir, str):
        return None
    path = os.path.join(rundir, FILES[name])
    try:
        st = os.stat(path)
    except OSError:
        return None
    sig = (st.st_mtime_ns, st.st_size)
    with _STORE_RAW_CACHE_LOCK:
        hit = _STORE_RAW_CACHE.get(path)
        if hit is not None and hit[0] == sig:
            return hit[1]
    try:
        raw = read(rundir, name)
    except Exception:                                             # noqa: BLE001
        return None
    if not isinstance(raw, dict):
        return None
    with _STORE_RAW_CACHE_LOCK:
        if len(_STORE_RAW_CACHE) >= 32:
            _STORE_RAW_CACHE.clear()
        _STORE_RAW_CACHE[path] = (sig, raw)
    return raw


def load_working_memory(rundir: str) -> dict:
    """读取并清洗 working_memory；文件缺失、损坏或顶层非 dict 时返回空结构，永不抛异常。"""
    empty = {"schema_version": 1, "updated_at": "", "tasks": {}}
    raw = _read_cached_dict_store(rundir, "working_memory")
    if not isinstance(raw, dict):
        return empty
    raw_tasks = raw.get("tasks")
    tasks = {}
    if isinstance(raw_tasks, dict):
        for k, v in raw_tasks.items():
            if not isinstance(k, str) or not isinstance(v, dict):
                continue
            rid = root_task_id_of(k)
            if not rid:
                continue
            tasks[rid] = _normalize_working_memory_entry(rid, v)
            if isinstance(v.get("updated_at"), str) and v.get("updated_at"):
                tasks[rid]["updated_at"] = v["updated_at"]
    return {
        "schema_version": _wm_safe_int(raw.get("schema_version"), 1) or 1,
        "updated_at": str(raw.get("updated_at") or ""),
        "tasks": tasks,
    }


def get_task_working_memory(rundir: str, root_task_id: str) -> dict | None:
    """按单键 O(1) 读取指定 root_task_id 的归一化工作记忆字典，避免对全部任务重复正则脱敏。"""
    rid = root_task_id_of(root_task_id)
    if not rid:
        return None
    raw = _read_cached_dict_store(rundir, "working_memory")
    if not isinstance(raw, dict):
        return None
    raw_tasks = raw.get("tasks")
    if not isinstance(raw_tasks, dict):
        return None
    matched = raw_tasks.get(rid)
    if not isinstance(matched, dict):
        for k, v in raw_tasks.items():
            if isinstance(k, str) and isinstance(v, dict) and root_task_id_of(k) == rid:
                matched = v
                break
    if not isinstance(matched, dict):
        return None
    norm = _normalize_working_memory_entry(rid, matched)
    if isinstance(matched.get("updated_at"), str) and matched["updated_at"]:
        norm["updated_at"] = matched["updated_at"]
    return norm


def update_task_working_memory(rundir: str, root_task_id: str, patch: dict) -> dict:
    """经 state.update (fcntl.flock) 跨进程互斥合并单个 root_task_id，强制 0o600 落盘；永不抛异常。"""
    rid = root_task_id_of(root_task_id)
    safe_patch = patch if isinstance(patch, dict) else {}
    if not rundir or not rid:
        return _normalize_working_memory_entry(rid or "", None, safe_patch)

    def _mutate(cur):
        base = cur if isinstance(cur, dict) else {}
        raw_tasks = base.get("tasks")
        tasks = {
            root_task_id_of(k): v
            for k, v in (raw_tasks.items() if isinstance(raw_tasks, dict) else ())
            if isinstance(k, str) and isinstance(v, dict) and root_task_id_of(k)
        }
        tasks[rid] = _normalize_working_memory_entry(rid, tasks.get(rid), safe_patch)
        return {"schema_version": 1, "updated_at": now(), "tasks": tasks}

    try:
        store = update(
            rundir,
            "working_memory",
            _mutate,
            default={"schema_version": 1, "updated_at": "", "tasks": {}},
        )
        wm_path = os.path.join(rundir, FILES["working_memory"])
        if os.path.isfile(wm_path):
            os.chmod(wm_path, 0o600)
        return dict((store.get("tasks") or {}).get(rid) or {})
    except Exception:                                             # noqa: BLE001
        return _normalize_working_memory_entry(rid, None, safe_patch)


def render_working_memory_block(entry: dict | None, *, max_chars: int = 1800) -> str:
    """将工作记忆压成紧凑提示词块，总长度硬截断 <= max_chars。"""
    if not isinstance(entry, dict) or not entry or max_chars <= 0:
        return ""
    rid = str(entry.get("root_task_id") or "").strip()
    status = str(entry.get("status") or "active").strip()
    ru = _wm_safe_int(entry.get("rounds_used"), 0)
    rb = _wm_safe_int(entry.get("round_budget"), 16)
    profile = str(entry.get("profile") or "blackbox").strip()

    lines = [
        f"[工作记忆] root={rid} status={status} rounds={ru}/{rb} profile={profile}",
    ]
    sigs = [s for s in (entry.get("strong_signals") or ()) if isinstance(s, dict)]
    if sigs:
        items = [f"{s.get('kind', '')}:{s.get('detail', '')}" for s in sigs[:6]]
        lines.append("强异常信号: " + " | ".join(x for x in items if x != ":"))
    kparams = [str(p) for p in (entry.get("known_params") or ()) if isinstance(p, str) and p]
    if kparams:
        lines.append("已知参数: " + ", ".join(kparams[:16]))
    kpaths = [str(p) for p in (entry.get("known_paths") or ()) if isinstance(p, str) and p]
    if kpaths:
        lines.append("已知路径: " + ", ".join(kpaths[:12]))
    fchars = [str(c) for c in (entry.get("filtered_chars") or ()) if isinstance(c, str) and c]
    if fchars:
        lines.append("过滤特征: " + ", ".join(fchars[:16]))
    darts = [d for d in (entry.get("derived_artifacts") or ()) if isinstance(d, dict)]
    if darts:
        d_items = [f"{d.get('kind', '')}:{d.get('name', '')}#{d.get('fingerprint', '')}" for d in darts[:6]]
        lines.append("派生摘要(无明文): " + ", ".join(d_items))
    hyps = [h for h in (entry.get("excluded_hypotheses") or ()) if isinstance(h, dict)]
    if hyps:
        h_items = [f"{h.get('hypothesis', '')}({h.get('reason', '')})" for h in hyps[:6]]
        lines.append("已排除假设: " + " | ".join(h_items))
    truns = [t for t in (entry.get("tool_runs") or ()) if isinstance(t, dict)]
    if truns:
        t_items = [f"{t.get('tool', '')}[{t.get('status', '')}]: {t.get('summary') or t.get('reason', '')}" for t in truns[-4:]]
        lines.append("外部工具摘要: " + " | ".join(t_items))
    oobs = [o for o in (entry.get("oob_tokens") or ()) if isinstance(o, dict)]
    if oobs:
        o_items = [f"{str(o.get('token', ''))[:16]}(hits={_wm_safe_int(o.get('hit_count'), 0)})" for o in oobs[-4:]]
        lines.append("OOB回调: " + ", ".join(o_items))
    dv = [d for d in (entry.get("deep_verify_history") or ()) if isinstance(d, dict)]
    if dv:
        dv_items = [f"{d.get('kind', '')}[{d.get('mode', '')}]={d.get('outcome', '')}({d.get('reason', '')})" for d in dv[-4:]]
        lines.append("深层验证历史: " + " | ".join(dv_items))
    rhints = [str(h) for h in (entry.get("relay_hints") or ()) if isinstance(h, str) and h.strip()]
    if rhints:
        lines.append("接力指引: " + " | ".join(rhints[-3:]))

    text = _wm_redact_str("\n".join(lines))
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[:max_chars - 3] + "..."


def hot_hints_path(rundir: str) -> str:
    return os.path.join(rundir, HOT_HINTS_FILE)


def record_hot_hint(rundir: str, hint_item: dict) -> dict:
    """以 0o600 原子追加一条人机接力提示（方向文本或原始 HTTP 报文）供 L2.5/resume 消费。"""
    if not rundir or not isinstance(hint_item, dict):
        raise ValueError("rundir 与 hint_item 必须有效")
    _ensure_dirs(rundir)
    path = hot_hints_path(rundir)
    lock_p = path + ".lock"
    entry = {
        "hint_id": f"hint-{int(time.time() * 1000)}",
        "task_id": str(hint_item.get("task_id") or "").strip()[:80],
        "kind": "raw_http" if str(hint_item.get("kind") or "") == "raw_http" else "direction",
        "text": str(hint_item.get("text") or "").strip()[:16384],
        "raw_http": str(hint_item.get("raw_http") or "").strip()[:32768],
        "consumed": False,
        "recorded_at": now(),
    }
    if not entry["text"] and not entry["raw_http"]:
        raise ValueError("接力提示内容不能为空")
    with open(lock_p, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            cur = {"version": 1, "items": []}
            if os.path.isfile(path):
                try:
                    loaded = json.loads(open(path, encoding="utf-8").read())
                    if isinstance(loaded, dict) and isinstance(loaded.get("items"), list):
                        cur = loaded
                except Exception:                                 # noqa: BLE001
                    pass
            cur["items"].append(entry)
            _atomic_write(path, json.dumps(cur, ensure_ascii=False, indent=2) + "\n")
            os.chmod(path, 0o600)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return entry


def consume_hot_hints(rundir: str) -> list[dict]:
    """幂等取出尚未消费的 hot_hints 条目并标记 consumed=True（保持 0o600）。"""
    if not rundir or not isinstance(rundir, str):
        return []
    path = hot_hints_path(rundir)
    if not os.path.isfile(path):
        return []
    lock_p = path + ".lock"
    pending: list[dict] = []
    with open(lock_p, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            try:
                loaded = json.loads(open(path, encoding="utf-8").read())
            except Exception:                                     # noqa: BLE001
                return []
            if not isinstance(loaded, dict) or not isinstance(loaded.get("items"), list):
                return []
            changed = False
            for it in loaded["items"]:
                if isinstance(it, dict) and not it.get("consumed"):
                    pending.append(dict(it))
                    it["consumed"] = True
                    it["consumed_at"] = now()
                    changed = True
            if changed:
                _atomic_write(path, json.dumps(loaded, ensure_ascii=False, indent=2) + "\n")
                os.chmod(path, 0o600)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return pending


# 同源全局事实黑板（site_blackboard.json，按 canonical origin 严格隔离）
SITE_BLACKBOARD_LIMITS = {
    "xml_skeletons": 8,
    "observed_params": 48,
    "state_cookies": 12,
    "carrier_fingerprints": 32,
    "structural_clues": 16,
    "role_enums": 16,
    "auth_headers": 12,
    "discovered_routes": 24,
}

_OPAQUE_FRAMEWORK_COOKIE_NAMES = frozenset({
    "phpsessid", "jsessionid", "asp.net_sessionid", "aspsessionid",
    "connect.sid", "csrftoken", "xsrf-token", "_csrf", "_xsrf",
    "__host-session", "__secure-session", "laravel_session",
})
_SESSION_LIKE_COOKIE_RE = re.compile(r"(?i)(sess|sid|token|auth|jwt|login|csrf|remember)")
_MAX_BB_XML_TMPL_LEN = 2048
_CLEARING_COOKIE_VALS = frozenset({"", "deleted", "none", "null", "<redacted>"})
_SKIP_XML_DOC_BASENAMES = frozenset({"sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml"})
_FORM_FIELD_NAME_RE = re.compile(
    r"<(?:input|textarea|select)\b[^>]{0,240}?\bname\s*=\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-\[\]]{0,47})[\"\']",
    re.I,
)
_SRC_PARAM_RE = re.compile(
    r"(?:\$_(?:GET|POST|REQUEST)\s*\[\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']\s*\]"
    r"|\b(?:req\.query|req\.body|request\.args|request\.form)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]{0,47})"
    r"|\.\s*get\s*\(\s*[\"\']([A-Za-z_][A-Za-z0-9_.\-]{0,47})[\"\']))"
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
    return {
        "origin": str(origin or ""),
        "xml_skeletons": [],
        "observed_params": [],
        "state_cookies": [],
        "carrier_fingerprints": {},
        "structural_clues": [],
        "role_enums": [],
        "auth_headers": [],
        "discovered_routes": [],
        "updated_at": "",
    }


def extract_xml_skeleton(raw_xml: str, *, source_ref: str = "", allow_html_roots: bool = False) -> dict | None:
    """单一真相源委托 compute.extract_xml_skeleton 提取纯标签树骨架（超长整条丢弃，绝不腰斩 XML）。"""
    skel = _compute.extract_xml_skeleton(raw_xml, allow_html_roots=allow_html_roots)
    if not isinstance(skel, dict):
        return None
    raw_skel_xml = str(skel.get("skeleton_xml") or "").strip()
    if len(raw_skel_xml) > _MAX_BB_XML_TMPL_LEN:
        return None
    valid_tmpls = [
        str(t).strip()
        for t in (skel.get("templates") or ())
        if isinstance(t, str) and "{entity_ref}" in t and len(str(t).strip()) <= _MAX_BB_XML_TMPL_LEN
    ][:4]
    out = {
        "root": str(skel.get("root") or ""),
        "leaf_paths": [str(x)[:64] for x in (skel.get("leaf_paths") or ()) if isinstance(x, str) and x],
        "skeleton_xml": raw_skel_xml,
        "templates": valid_tmpls,
        "source_ref": str(source_ref or "")[:200],
    }
    return out if (out["root"] and out["templates"]) else None


def classify_state_cookie_shape(name: str, raw_value: str, *, source_ref: str = "") -> dict | None:
    """提取非标准会话状态 Cookie 的编码与字节结构摘要（绝不落盘原始敏感值）。"""
    if not isinstance(name, str) or not isinstance(raw_value, str):
        return None
    cname = name.strip()
    cval = raw_value.strip()
    if not cname or len(cname) > 64 or not re.fullmatch(r"[A-Za-z0-9_.\-]+", cname):
        return None
    if not cval or cval.lower() in _CLEARING_COOKIE_VALS:
        return None
    if cname.lower() in _OPAQUE_FRAMEWORK_COOKIE_NAMES:
        return None
    info = _compute.inspect_token_value(cval)
    if not isinstance(info, dict):
        return None
    clean_kvs = _contracts.sanitize_param_names(info.get("kv_keys") or (), max_items=8)
    # 若名称命中会话/认证凭据正则且并非明文 JSON 或合法键值对，按不透明会话凭据跳过
    if _SESSION_LIKE_COOKIE_RE.search(cname) and not info.get("is_json_like") and not clean_kvs:
        return None
    entry = {
        "name": cname,
        "encoding": str(info.get("encoding") or "plain")[:32],
        "decoded_len": safe_nonneg_int(info.get("decoded_len"), 0),
        "raw_len": safe_nonneg_int(info.get("raw_len"), len(cval)),
        "is_json_like": bool(info.get("is_json_like")),
        "block_align": safe_nonneg_int(info.get("block_align"), 1) or 1,
        "source_ref": str(source_ref or "")[:200],
    }
    if clean_kvs:
        entry["kv_keys"] = clean_kvs
    return entry


def _merge_xml_skeletons(base_list, upd_list) -> list[dict]:
    limit = SITE_BLACKBOARD_LIMITS["xml_skeletons"]
    out: list[dict] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for raw in list(base_list if isinstance(base_list, list) else ()) + list(upd_list if isinstance(upd_list, list) else ()):
        if not isinstance(raw, dict):
            continue
        root = str(raw.get("root") or "").strip()
        if not root or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,48}", root):
            continue
        leaves = tuple(str(x).strip()[:64] for x in (raw.get("leaf_paths") or ()) if isinstance(x, str) and x.strip())[:6]
        tmpls = [
            str(t).strip()
            for t in (raw.get("templates") or ())
            if isinstance(t, str) and "{entity_ref}" in t and len(str(t).strip()) <= _MAX_BB_XML_TMPL_LEN
        ][:4]
        raw_skel_s = str(raw.get("skeleton_xml") or "").strip()
        skel_xml = raw_skel_s if len(raw_skel_s) <= _MAX_BB_XML_TMPL_LEN else ""
        if not tmpls and skel_xml:
            rep = extract_xml_skeleton(skel_xml, source_ref=str(raw.get("source_ref") or ""))
            if rep:
                leaves = tuple(rep["leaf_paths"])
                tmpls = rep["templates"]
                skel_xml = rep["skeleton_xml"]
        if not tmpls:
            continue
        sig = (root, leaves)
        if sig in seen:
            continue
        seen.add(sig)
        out.append({
            "root": root,
            "leaf_paths": list(leaves),
            "skeleton_xml": skel_xml,
            "templates": tmpls,
            "source_ref": _wm_redact_str(raw.get("source_ref") or "")[:200],
        })
        if len(out) >= limit:
            break
    return out


def _merge_state_cookies(base_list, upd_list) -> list[dict]:
    limit = SITE_BLACKBOARD_LIMITS["state_cookies"]
    by_name: dict[str, dict] = {}
    order: list[str] = []
    for raw in list(base_list if isinstance(base_list, list) else ()) + list(upd_list if isinstance(upd_list, list) else ()):
        if not isinstance(raw, dict):
            continue
        cname = str(raw.get("name") or "").strip()
        if not cname or len(cname) > 64 or not re.fullmatch(r"[A-Za-z0-9_.\-]+", cname):
            continue
        if cname.lower() in _OPAQUE_FRAMEWORK_COOKIE_NAMES:
            continue
        enc = str(raw.get("encoding") or "unknown").strip()[:32]
        dlen = safe_nonneg_int(raw.get("decoded_len"), 0)
        rlen = safe_nonneg_int(raw.get("raw_len"), 0)
        clean_kvs = _contracts.sanitize_param_names(raw.get("kv_keys") or (), max_items=8)
        if _SESSION_LIKE_COOKIE_RE.search(cname) and not bool(raw.get("is_json_like")) and not clean_kvs:
            continue
        item = {
            "name": cname,
            "encoding": enc,
            "decoded_len": dlen,
            "raw_len": rlen,
            "is_json_like": bool(raw.get("is_json_like")),
            "block_align": safe_nonneg_int(raw.get("block_align"), 1) or 1,
            "source_ref": _wm_redact_str(raw.get("source_ref") or "")[:200],
        }
        if clean_kvs:
            item["kv_keys"] = clean_kvs
        key_low = cname.lower()
        prev = by_name.get(key_low)
        if prev is None:
            if len(order) >= limit:
                continue
            order.append(key_low)
            by_name[key_low] = item
        else:
            # 用信息量更完整的新条目升级 unknown 占位条目
            if prev.get("encoding") in ("", "unknown") or (dlen > 0 and prev.get("decoded_len", 0) == 0):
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
            if len(parts) == 2:
                meth = parts[0].strip().upper() or "GET"
                path = parts[1].strip() or "/"
            else:
                meth = str(raw_v.get("method") or "GET").strip().upper() or "GET"
                path = str(raw_v.get("path") or raw_k).strip() or "/"
            if meth not in _contracts.HTTP_METHODS or not path.startswith("/"):
                continue
            norm_k = f"{meth}|{path[:160]}"
            if norm_k not in merged and len(merged) >= limit:
                continue
            cur = merged.get(norm_k) or {
                "method": meth,
                "path": path[:160],
                "tested_params": [],
                "reflects": [],
                "unescaped_chars": {},
                "bimodal_params": [],
                "arithmetic_eval_params": [],
                "error_kinds": [],
                "source_ref": "",
            }
            for pfield in ("tested_params", "reflects", "bimodal_params", "arithmetic_eval_params"):
                cur[pfield] = _contracts.sanitize_param_names(
                    list(cur.get(pfield) or ()) + list(raw_v.get(pfield) if isinstance(raw_v.get(pfield), list) else ()),
                    max_items=16,
                )
            raw_ue = raw_v.get("unescaped_chars")
            if isinstance(raw_ue, dict):
                ue_map = dict(cur.get("unescaped_chars") or {})
                for pk, chars in raw_ue.items():
                    clean_p = _contracts.sanitize_param_names([pk], max_items=1)
                    if not clean_p or not isinstance(chars, list):
                        continue
                    pname = clean_p[0]
                    cset = list(dict.fromkeys(
                        list(ue_map.get(pname) or ()) + [str(c)[:4] for c in chars if isinstance(c, str) and c]
                    ))[:8]
                    if cset:
                        ue_map[pname] = cset
                cur["unescaped_chars"] = ue_map
            cur["error_kinds"] = _wm_merge_str_list(
                cur.get("error_kinds"), raw_v.get("error_kinds"), limit=8, max_len=40,
            )
            if isinstance(raw_v.get("source_ref"), str) and raw_v["source_ref"].strip():
                cur["source_ref"] = _wm_redact_str(raw_v["source_ref"].strip())[:200]
            merged[norm_k] = cur
    return merged


def _merge_structural_clues(base_list, upd_list) -> list[dict]:
    limit = SITE_BLACKBOARD_LIMITS["structural_clues"]
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for raw in list(base_list if isinstance(base_list, list) else ()) + list(upd_list if isinstance(upd_list, list) else ()):
        if not isinstance(raw, dict):
            continue
        kind = str(raw.get("kind") or "").strip()[:40]
        detail = _wm_redact_str(str(raw.get("detail") or "").strip())[:120]
        if not kind or not detail:
            continue
        sig = (kind, detail)
        if sig in seen:
            continue
        seen.add(sig)
        out.append({
            "kind": kind,
            "detail": detail,
            "source_ref": _wm_redact_str(raw.get("source_ref") or "")[:200],
        })
        if len(out) >= limit:
            break
    return out


_ROLE_ENUM_SAFE_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_:-]{1,31}\Z")


def _merge_role_enums(base_list, upd_list) -> list[str]:
    limit = SITE_BLACKBOARD_LIMITS["role_enums"]
    out: list[str] = []
    seen: set[str] = set()
    for raw in list(base_list if isinstance(base_list, list) else ()) + list(upd_list if isinstance(upd_list, list) else ()):
        if not isinstance(raw, str):
            continue
        tok = raw.strip()
        if not _ROLE_ENUM_SAFE_RE.fullmatch(tok):
            continue
        low = tok.lower()
        if low not in seen:
            seen.add(low)
            out.append(tok)
            if len(out) >= limit:
                break
    return out


def _merge_discovered_routes(origin: str, base_list, upd_list) -> list[dict]:
    limit = SITE_BLACKBOARD_LIMITS["discovered_routes"]
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for raw in list(base_list if isinstance(base_list, list) else ()) + list(upd_list if isinstance(upd_list, list) else ()):
        if not isinstance(raw, dict):
            continue
        raw_u = str(raw.get("url") or "").strip()
        if not raw_u or _contracts.url_origin(raw_u) != origin:
            continue
        meth = str(raw.get("method") or "GET").strip().upper()
        if meth not in _contracts.HTTP_METHODS:
            meth = "GET"
        clean_u = _wm_redact_str(raw_u)[:240]
        sig = (meth, clean_u)
        if sig in seen:
            continue
        seen.add(sig)
        q_params = _contracts.sanitize_param_names(raw.get("query_params") or ())
        b_params = _contracts.sanitize_param_names(raw.get("body_params") or ()) if meth in _contracts.WRITE_METHODS else []
        p_types = _contracts.sanitize_param_types(raw.get("param_types"))
        req_ct = str(raw.get("request_content_type") or "").split(";")[0].strip().lower()[:80]
        item = {
            "url": clean_u,
            "method": meth,
            "request_content_type": req_ct,
            "query_params": q_params,
            "body_params": b_params,
            "source_ref": _wm_redact_str(raw.get("source_ref") or "")[:200],
        }
        if p_types:
            item["param_types"] = p_types
        out.append(item)
        if len(out) >= limit:
            break
    return out


def _normalize_origin_blackboard(origin: str, existing: dict | None, patch: dict | None = None) -> dict:
    base = existing if isinstance(existing, dict) else {}
    upd = patch if isinstance(patch, dict) else {}
    obs_params = _contracts.sanitize_param_names(
        list(base.get("observed_params") if isinstance(base.get("observed_params"), list) else ())
        + list(upd.get("observed_params") if isinstance(upd.get("observed_params"), list) else ()),
        max_items=SITE_BLACKBOARD_LIMITS["observed_params"],
    )
    auth_hdrs = _contracts.sanitize_header_names(
        list(base.get("auth_headers") if isinstance(base.get("auth_headers"), list) else ())
        + list(upd.get("auth_headers") if isinstance(upd.get("auth_headers"), list) else ()),
        max_items=SITE_BLACKBOARD_LIMITS["auth_headers"],
    )
    return {
        "origin": origin,
        "xml_skeletons": _merge_xml_skeletons(base.get("xml_skeletons"), upd.get("xml_skeletons")),
        "observed_params": obs_params,
        "state_cookies": _merge_state_cookies(base.get("state_cookies"), upd.get("state_cookies")),
        "carrier_fingerprints": _merge_carrier_fingerprints(
            base.get("carrier_fingerprints"), upd.get("carrier_fingerprints"),
        ),
        "structural_clues": _merge_structural_clues(
            base.get("structural_clues"), upd.get("structural_clues"),
        ),
        "role_enums": _merge_role_enums(base.get("role_enums"), upd.get("role_enums")),
        "auth_headers": auth_hdrs,
        "discovered_routes": _merge_discovered_routes(
            origin, base.get("discovered_routes"), upd.get("discovered_routes"),
        ),
        "updated_at": now(),
    }


def load_site_blackboard(rundir: str) -> dict:
    """读取并清洗 site_blackboard.json；缺失、损坏或非 dict 时返回空结构，永不抛异常。"""
    empty = {"schema_version": 1, "updated_at": "", "origins": {}}
    raw = _read_cached_dict_store(rundir, "site_blackboard")
    if not isinstance(raw, dict):
        return empty
    raw_origins = raw.get("origins")
    origins: dict[str, dict] = {}
    if isinstance(raw_origins, dict):
        for k, v in raw_origins.items():
            if not isinstance(k, str) or not isinstance(v, dict):
                continue
            norm_o = _contracts.url_origin(k)
            if not norm_o:
                continue
            origins[norm_o] = _normalize_origin_blackboard(norm_o, origins.get(norm_o), v)
            if isinstance(v.get("updated_at"), str) and v["updated_at"]:
                origins[norm_o]["updated_at"] = v["updated_at"]
    return {
        "schema_version": safe_nonneg_int(raw.get("schema_version"), 1) or 1,
        "updated_at": str(raw.get("updated_at") or ""),
        "origins": origins,
    }


def get_origin_blackboard(rundir: str, origin_or_url: str) -> dict:
    """按 canonical origin O(1) 读取同源黑板快照；非法或跨源绝不串用。"""
    norm_o = _contracts.url_origin(origin_or_url) if isinstance(origin_or_url, str) else None
    if not norm_o or not site_blackboard_enabled():
        return _empty_origin_blackboard(norm_o or "")
    raw = _read_cached_dict_store(rundir, "site_blackboard")
    if not isinstance(raw, dict):
        return _empty_origin_blackboard(norm_o)
    raw_origins = raw.get("origins")
    if not isinstance(raw_origins, dict):
        return _empty_origin_blackboard(norm_o)
    merged: dict | None = None
    last_upd = ""
    for k, v in raw_origins.items():
        if not isinstance(k, str) or not isinstance(v, dict):
            continue
        if _contracts.url_origin(k) == norm_o:
            merged = _normalize_origin_blackboard(norm_o, merged, v)
            if isinstance(v.get("updated_at"), str) and v["updated_at"]:
                last_upd = v["updated_at"]
    if merged is None:
        return _empty_origin_blackboard(norm_o)
    if last_upd:
        merged["updated_at"] = last_upd
    return merged


def update_site_blackboard(rundir: str, origin_or_url: str, patch: dict) -> dict:
    """经 state.update (fcntl.flock) 跨进程原子归并同源黑板，强制 0o600 落盘；永不抛异常。"""
    norm_o = _contracts.url_origin(origin_or_url) if isinstance(origin_or_url, str) else None
    safe_patch = patch if isinstance(patch, dict) else {}
    if not norm_o or not rundir or not isinstance(rundir, str) or not site_blackboard_enabled():
        return _empty_origin_blackboard(norm_o or "")

    def _mutate(cur):
        base = cur if isinstance(cur, dict) else {}
        raw_origins = base.get("origins")
        origins: dict[str, dict] = {}
        existing_target: dict | None = None
        if isinstance(raw_origins, dict):
            for k, v in raw_origins.items():
                if not isinstance(k, str) or not isinstance(v, dict):
                    continue
                ko = _contracts.url_origin(k)
                if not ko:
                    continue
                if ko == norm_o:
                    existing_target = _normalize_origin_blackboard(ko, existing_target, v)
                elif ko not in origins:
                    origins[ko] = v
                else:
                    origins[ko] = _normalize_origin_blackboard(ko, origins[ko], v)
        origins[norm_o] = _normalize_origin_blackboard(norm_o, existing_target, safe_patch)
        return {"schema_version": 1, "updated_at": now(), "origins": origins}

    try:
        store = update(
            rundir,
            "site_blackboard",
            _mutate,
            default={"schema_version": 1, "updated_at": "", "origins": {}},
        )
        bb_path = os.path.join(rundir, FILES["site_blackboard"])
        if os.path.isfile(bb_path):
            os.chmod(bb_path, 0o600)
        return dict((store.get("origins") or {}).get(norm_o) or _empty_origin_blackboard(norm_o))
    except Exception:                                             # noqa: BLE001
        return _normalize_origin_blackboard(norm_o, None, safe_patch)


def _extract_js_xml_skeletons(text: str, source_ref: str) -> list[dict]:
    if not isinstance(text, str) or "<" not in text or "</" not in text:
        return []
    script_blocks = [m.group(1) for m in _SCRIPT_TAG_BLOCK_RE.finditer(text[:65536])]
    chunks = script_blocks if script_blocks else [text[:32768]]
    found: list[dict] = []
    for chunk in chunks[:8]:
        norm = _JS_XML_CONCAT_RE.sub("1", chunk[:32768])
        norm = _JS_TPL_INTERP_RE.sub("1", norm)
        for m in _INLINE_XML_SNIPPET_RE.finditer(norm):
            snippet = m.group(0)
            if len(snippet) > 4096:
                continue
            sk = extract_xml_skeleton(snippet, source_ref=source_ref, allow_html_roots=False)
            if sk is not None:
                found.append(sk)
                if len(found) >= 4:
                    return found
    return found


def _harvest_body_text_facts(
    ev_body: str,
    *,
    rec_path: str,
    ct: str,
    ev_ref: str,
    xml_skels: list[dict],
    params: list[str],
    clues: list[dict],
) -> None:
    if not isinstance(ev_body, str) or not ev_body:
        return
    base_name = rec_path.rsplit("/", 1)[-1].lower()
    is_xml_doc = ("xml" in ct or base_name.endswith(".xml")) and base_name not in _SKIP_XML_DOC_BASENAMES
    if is_xml_doc:
        sk = extract_xml_skeleton(ev_body, source_ref=ev_ref, allow_html_roots=False)
        if sk is not None:
            xml_skels.append(sk)
    elif "javascript" in ct or base_name.endswith(".js") or "<script" in ev_body.lower():
        xml_skels.extend(_extract_js_xml_skeletons(ev_body, ev_ref))

    sample = ev_body[:16384]
    for fm in _FORM_FIELD_NAME_RE.finditer(sample):
        params.append(fm.group(1))
    for sm in _SRC_PARAM_RE.finditer(sample):
        pname = sm.group(1) or sm.group(2) or sm.group(3)
        if pname:
            params.append(pname)
    for clue_kind, clue_rx in _STRUCTURAL_CLUE_PATTERNS:
        cm = clue_rx.search(sample)
        if cm:
            clues.append({"kind": clue_kind, "detail": cm.group(0).strip()[:80], "source_ref": ev_ref})


def harvest_crawl_to_blackboard(rundir: str, crawl: dict | None, target_origin: str) -> dict:
    """将 L0 确定性预扫缓存（crawl['bodies'] / crawl['script_bodies']）中同源正文归并入黑板。"""
    norm_o = _contracts.url_origin(target_origin) if isinstance(target_origin, str) else None
    if not norm_o or not rundir or not isinstance(crawl, dict) or not site_blackboard_enabled():
        return _empty_origin_blackboard(norm_o or "")
    xml_skels: list[dict] = []
    params: list[str] = []
    clues: list[dict] = []
    for bucket_name, default_ct in (("bodies", "text/html"), ("script_bodies", "application/javascript")):
        bmap = crawl.get(bucket_name)
        if not isinstance(bmap, dict):
            continue
        for raw_u, raw_body in list(bmap.items())[:48]:
            if not isinstance(raw_u, str) or not isinstance(raw_body, str) or not raw_body:
                continue
            if _contracts.url_origin(raw_u) != norm_o:
                continue
            u_path = _contracts.url_path(raw_u)
            try:
                q_str = urllib.parse.urlsplit(raw_u).query
                if q_str:
                    params.extend(_contracts.extract_named_query_keys(q_str))
            except Exception:                                     # noqa: BLE001
                pass
            eff_ct = "application/xml" if u_path.lower().endswith(".xml") else default_ct
            _harvest_body_text_facts(
                raw_body,
                rec_path=u_path,
                ct=eff_ct,
                ev_ref=f"l0_crawl:{u_path[:80]}",
                xml_skels=xml_skels,
                params=params,
                clues=clues,
            )
            try:
                import artifact_ingest as _aing
                if _aing.artifact_ingest_enabled():
                    _aing.ingest_leaked_artifact(
                        raw_body,
                        source_url=raw_u,
                        target_origin=norm_o,
                        rundir=rundir,
                        source_ref=f"l0_crawl:{u_path[:80]}",
                    )
            except Exception:                                     # noqa: BLE001
                pass
    for f_entry in (crawl.get("forms") or ()):
        if isinstance(f_entry, dict) and _contracts.url_origin(str(f_entry.get("url") or "")) == norm_o:
            for fk in ("fields", "params", "body_params"):
                if isinstance(f_entry.get(fk), list):
                    params.extend(str(x) for x in f_entry[fk] if isinstance(x, str))
    if not (xml_skels or params or clues):
        return get_origin_blackboard(rundir, norm_o)
    return update_site_blackboard(
        rundir,
        norm_o,
        {"xml_skeletons": xml_skels, "observed_params": params, "structural_clues": clues},
    )


def harvest_log_to_blackboard(rundir: str, log_path: str, target_origin: str) -> dict:
    """Settlement 确定性回收：从单份审计 JSONL 提取同源 XML 骨架、参数、状态 Cookie 与结构线索。"""
    norm_o = _contracts.url_origin(target_origin) if isinstance(target_origin, str) else None
    if not norm_o or not rundir or not site_blackboard_enabled():
        return _empty_origin_blackboard(norm_o or "")
    if not isinstance(log_path, str) or not log_path or not os.path.isfile(log_path):
        return get_origin_blackboard(rundir, norm_o)

    xml_skels: list[dict] = []
    params: list[str] = []
    cookies: list[dict] = []
    clues: list[dict] = []

    try:
        records = read_jsonl_with_lineno(log_path)
    except Exception:                                             # noqa: BLE001
        return get_origin_blackboard(rundir, norm_o)

    for lineno, rec in records:
        if not isinstance(rec, dict) or rec.get("event") != "tool_call":
            continue
        try:
            tool_name = str(rec.get("tool") or "").strip()
            args = _checklist._parse_args(rec.get("args"))
            if not isinstance(args, dict):
                args = {}
            rec_url = str(rec.get("url") or args.get("url") or "").strip()
            if not rec_url or _contracts.url_origin(rec_url) != norm_o:
                continue
            ev_ref = normalize_evidence_ref(rundir, log_path, lineno)
            rec_path = _contracts.url_path(rec_url)

            # 1. URL query 与请求体参数名回收（复用 contracts / checklist 单一真相源）
            q_str = urllib.parse.urlsplit(rec_url).query
            if q_str:
                params.extend(_contracts.extract_named_query_keys(q_str))
            req_data = args.get("data")
            if isinstance(req_data, dict):
                params.extend(str(k) for k in req_data.keys())
            elif isinstance(req_data, str) and req_data.strip():
                sd = req_data.strip()
                if sd.startswith("{") and sd.endswith("}"):
                    try:
                        jd = json.loads(sd)
                        if isinstance(jd, dict):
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
                if "content_type" not in rh:
                    m_ct = re.search(r'"content_type"\s*:\s*"([^"\\]{1,120})"', rh_raw)
                    if m_ct:
                        rh["content_type"] = m_ct.group(1)
            else:
                rh = {}

            # 2. check_cookies 匿名状态 Cookie 回收
            if tool_name == "check_cookies" and isinstance(rh.get("cookies"), list):
                for ck in rh["cookies"]:
                    if not isinstance(ck, dict):
                        continue
                    anon_v = ck.get("anonymous_value")
                    if isinstance(anon_v, str) and anon_v:
                        cshape = classify_state_cookie_shape(str(ck.get("name") or ""), anon_v, source_ref=ev_ref)
                        if cshape is not None:
                            cookies.append(cshape)

            if tool_name != "http_request":
                continue

            status = _slot_asserts.extract_audit_status(rec)
            resp_h = rec.get("resp_headers") if isinstance(rec.get("resp_headers"), dict) else {}
            raw_ct = rh.get("content_type")
            if not raw_ct and resp_h:
                for hk, hv in resp_h.items():
                    if isinstance(hk, str) and hk.strip().lower() == "content-type" and isinstance(hv, str):
                        raw_ct = hv
                        break
            ct = str(raw_ct or "").split(";")[0].strip().lower()
            ev_body = rec.get("evidence_body") if isinstance(rec.get("evidence_body"), str) else ""
            if not ev_body and isinstance(rh.get("body_head"), str):
                ev_body = rh["body_head"]

            # 3. 响应头 Set-Cookie 线索（仅提取非会话状态 Cookie 结构摘要，绝不存原值）
            for hk, hv in resp_h.items():
                if not isinstance(hk, str) or hk.strip().lower() != "set-cookie" or not isinstance(hv, str):
                    continue
                first_seg = hv.split(";", 1)[0].strip()
                if "=" not in first_seg:
                    continue
                cn, cv = [x.strip() for x in first_seg.split("=", 1)]
                if cv and cv.lower() not in _CLEARING_COOKIE_VALS:
                    cshape = classify_state_cookie_shape(cn, cv, source_ref=ev_ref)
                    if cshape is not None:
                        cookies.append(cshape)
                elif (
                    cn
                    and cn.lower() not in _OPAQUE_FRAMEWORK_COOKIE_NAMES
                    and not _SESSION_LIKE_COOKIE_RE.search(cn)
                ):
                    cookies.append({
                        "name": cn, "encoding": "unknown", "decoded_len": 0, "raw_len": 0,
                        "is_json_like": False, "block_align": 1, "source_ref": ev_ref,
                    })

            # status 为 -1（截断/非法 fail-closed）或 >= 400 时不将错误页当正常业务正文抽骨架
            if not ev_body or (isinstance(status, int) and (status < 0 or status >= 400)):
                continue

            # 4~6. XML 骨架、表单/源码参数与算法结构线索回收
            _harvest_body_text_facts(
                ev_body,
                rec_path=rec_path,
                ct=ct,
                ev_ref=ev_ref,
                xml_skels=xml_skels,
                params=params,
                clues=clues,
            )
            try:
                import artifact_ingest as _aing
                if _aing.artifact_ingest_enabled() and ("text/html" not in ct or "<?php" in ev_body or "SECRET" in ev_body.upper()):
                    _aing.ingest_leaked_artifact(
                        ev_body,
                        source_url=rec_url,
                        target_origin=norm_o,
                        rundir=rundir,
                        source_ref=ev_ref,
                    )
            except Exception:                                     # noqa: BLE001
                pass
        except Exception:                                         # noqa: BLE001
            continue

    if not (xml_skels or params or cookies or clues):
        return get_origin_blackboard(rundir, norm_o)

    return update_site_blackboard(
        rundir,
        norm_o,
        {
            "xml_skeletons": xml_skels,
            "observed_params": params,
            "state_cookies": cookies,
            "structural_clues": clues,
        },
    )


def harvest_rundir_to_blackboard(rundir: str, target_origin: str) -> dict:
    """扫描 rundir/logs 下所有 jsonl 归并至指定同源黑板（幂等兜底）。"""
    norm_o = _contracts.url_origin(target_origin) if isinstance(target_origin, str) else None
    if not norm_o or not rundir or not isinstance(rundir, str) or not site_blackboard_enabled():
        return _empty_origin_blackboard(norm_o or "")
    logs_dir = os.path.join(rundir, "logs")
    if os.path.isdir(logs_dir):
        try:
            names = sorted(f for f in os.listdir(logs_dir) if f.endswith(".jsonl"))
        except OSError:
            names = []
        for fn in names[:40]:
            harvest_log_to_blackboard(rundir, os.path.join(logs_dir, fn), norm_o)
    return get_origin_blackboard(rundir, norm_o)


def render_blackboard_brief(
    bb: dict | None,
    *,
    attack: str = "",
    task_method: str = "",
    task_path: str = "",
    max_chars: int = 420,
) -> str:
    """将同源黑板事实压成单行/双行高信噪比摘要供 L2 简报消费。"""
    if not isinstance(bb, dict) or max_chars <= 0 or not site_blackboard_enabled():
        return ""
    bits: list[str] = []
    atk = str(attack or "").strip().lower()
    meth = str(task_method or "GET").strip().upper()
    tpath = str(task_path or "/").strip() or "/"

    cf_map = bb.get("carrier_fingerprints") if isinstance(bb.get("carrier_fingerprints"), dict) else {}
    cf = cf_map.get(f"{meth}|{tpath}") or cf_map.get(f"GET|{tpath}") or cf_map.get(f"POST|{tpath}")
    if isinstance(cf, dict):
        fp_items = []
        if cf.get("reflects"):
            fp_items.append("反射参数=" + ",".join(cf["reflects"][:6]))
        if cf.get("bimodal_params"):
            fp_items.append("二元响应簇=" + ",".join(cf["bimodal_params"][:6]))
        if cf.get("arithmetic_eval_params"):
            fp_items.append("算术求值线索=" + ",".join(cf["arithmetic_eval_params"][:4]))
        if cf.get("error_kinds"):
            fp_items.append("异常特征=" + ",".join(cf["error_kinds"][:4]))
        if fp_items:
            bits.append("载体测绘(" + "；".join(fp_items) + ")")

    skels = [s for s in (bb.get("xml_skeletons") or ()) if isinstance(s, dict) and s.get("root")]
    if skels and (atk in ("xxe", "ssrf", "") or len(bits) < 3):
        s_desc = [
            f"<{s['root']}>(叶:{','.join((s.get('leaf_paths') or [])[:4])})"
            for s in skels[:2]
        ]
        bits.append("同源XML骨架=" + ", ".join(s_desc))

    cks = [c for c in (bb.get("state_cookies") or ()) if isinstance(c, dict) and c.get("name")]
    if cks:
        c_desc = []
        for c in cks[:4]:
            enc = c.get("encoding") or "unknown"
            dlen = safe_nonneg_int(c.get("decoded_len"), 0)
            tag = f"{c['name']}[{enc}" + (f",{dlen}B" if dlen else "") + (",JSON" if c.get("is_json_like") else "") + "]"
            c_desc.append(tag)
        bits.append("状态Cookie=" + ", ".join(c_desc))

    clues = [c for c in (bb.get("structural_clues") or ()) if isinstance(c, dict) and c.get("kind")]
    if clues:
        bits.append("结构线索=" + ", ".join(f"{c['kind']}:{str(c.get('detail') or '')[:28]}" for c in clues[:3]))

    roles_bb = [r for r in (bb.get("role_enums") or ()) if isinstance(r, str) and r]
    if roles_bb and (atk in ("auth_bypass", "jwt_alg_none", "idor", "func_authz", "") or len(bits) < 3):
        bits.append("角色枚举=" + ",".join(roles_bb[:6]))

    hdrs_bb = [h for h in (bb.get("auth_headers") or ()) if isinstance(h, str) and h]
    if hdrs_bb and len(bits) < 4:
        bits.append("鉴权头=" + ",".join(hdrs_bb[:4]))

    obs_p = [p for p in (bb.get("observed_params") or ()) if isinstance(p, str) and p]
    if obs_p and len(bits) < 3:
        bits.append("同源已见参数=" + ",".join(obs_p[:10]))

    if not bits:
        return ""
    text = "；".join(bits)
    return text if len(text) <= max_chars else (text[:max(0, max_chars - 3)] + "...")
