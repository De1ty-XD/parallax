#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按 run 生命周期启停的本地轻量 OOB 回调接收器。

边界：
1. 仅绑定配置端口或内核分配空闲端口（port=0），禁绑 11434 / 11435 推理保留端口。
2. token 与 task_id 严格绑定校验；未知 token 或路径返回 404 且不分配事件列表。
3. 回调有界脱敏（<= 4096 字节、摘要 <= 512 字符、敏感头置 <redacted>），产出 log:logs/oob_callbacks.jsonl#L<n> 指针。
4. stop() 完整关闭并释放端口，WeakSet atexit 兜底清理。
"""
from __future__ import annotations

import atexit
import hashlib
import http.server
import ipaddress
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref

try:
    from . import auth, state
except ImportError:
    import auth
    import state

RESERVED_SELF_SERVICE_PORTS = frozenset({11434, 11435})
_SENSITIVE_HEADER_NAMES = frozenset({
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
})
_MAX_BODY_READ_BYTES = 4096
_MAX_BODY_PREVIEW_CHARS = 512

_ACTIVE_LISTENERS: "weakref.WeakSet[OOBListener]" = weakref.WeakSet()
_ACTIVE_LOCK = threading.Lock()


def oob_enabled() -> bool:
    """全局开关：FX_OOB_LISTENER=0 时关闭本地 OOB 回调接收器。"""
    return os.environ.get("FX_OOB_LISTENER", "1").strip() != "0"


def _format_url_host(host: str) -> str:
    h = str(host or "").strip()
    if not h:
        return "127.0.0.1"
    stripped = h.strip("[]")
    try:
        ip = ipaddress.ip_address(stripped)
        if ip.version == 6:
            return f"[{ip.compressed}]"
        return ip.compressed
    except ValueError:
        return stripped


def _cleanup_all_listeners() -> None:
    with _ACTIVE_LOCK:
        items = list(_ACTIVE_LISTENERS)
    for listener in items:
        try:
            listener.stop()
        except Exception:                                         # noqa: BLE001
            pass


atexit.register(_cleanup_all_listeners)


def normalize_oast_provider_url(raw=None) -> str:
    """校验并规范化可选外部 OAST 轮询服务基址；空值表示保持默认纯本地零外联。"""
    if raw is None:
        raw = os.environ.get("FX_OAST_PROVIDER") or os.environ.get("FX_OAST_POLL_URL") or ""
    if not isinstance(raw, str):
        raise ValueError("invalid OAST provider URL type")
    text = raw.strip()
    if not text:
        return ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in text):
        raise ValueError("invalid OAST provider URL characters")
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise ValueError("invalid OAST provider URL") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("OAST provider URL must be http(s) with hostname")
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or ""):
        raise ValueError("OAST provider URL must not contain userinfo")
    if parts.query or parts.fragment:
        raise ValueError("OAST provider URL must not contain query or fragment")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid OAST provider port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("OAST provider port out of range")
    if port in RESERVED_SELF_SERVICE_PORTS:
        raise ValueError("OAST provider port collides with reserved self-service port")
    path = (parts.path or "").rstrip("/")
    for suffix in ("/issue_token", "/poll_token", "/poll_hits"):
        if path.endswith(suffix):
            path = path[: -len(suffix)].rstrip("/")
            break
    if ".." in path.split("/"):
        raise ValueError("invalid OAST provider path")
    return urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, "", ""))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_DIRECT_OAST_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


class _QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class OOBListener:
    """按 run 生命周期启停的本地 HTTP 回调监听器。"""

    def __init__(
        self,
        *,
        bind_host: str | None = None,
        port: int | None = None,
        callback_host: str | None = None,
        rundir: str | None = None,
        profile: str | None = None,
        flag_regex: str | None = None,
        max_events_per_token: int = 64,
        max_tokens: int = 512,
        provider_url: str | None = None,
    ) -> None:
        raw_bind = bind_host if bind_host is not None else (os.environ.get("FX_OOB_BIND_HOST") or "127.0.0.1")
        self._bind_host = str(raw_bind).strip() or "127.0.0.1"

        if port is None:
            raw_port = os.environ.get("FX_OOB_PORT", "").strip()
            req_port = int(raw_port) if raw_port else 0
        else:
            if isinstance(port, bool):
                raise ValueError("invalid OOB listener port")
            req_port = int(port)
        if not (0 <= req_port <= 65535):
            raise ValueError(f"OOB listener port out of range: {req_port}")
        if req_port in RESERVED_SELF_SERVICE_PORTS:
            raise ValueError(f"OOB listener port {req_port} is reserved for self-service")
        self._requested_port = req_port

        raw_cb = callback_host if callback_host is not None else os.environ.get("FX_OOB_CALLBACK_HOST")
        if raw_cb and str(raw_cb).strip():
            self._callback_host = str(raw_cb).strip()
        elif self._bind_host in ("0.0.0.0", "::", "[::]"):
            self._callback_host = "127.0.0.1"
        else:
            self._callback_host = self._bind_host

        self._rundir = str(rundir).strip() if rundir else None
        meta_cfg = {}
        if self._rundir:
            try:
                raw_meta = state.read(self._rundir, "meta")
                if isinstance(raw_meta, dict) and isinstance(raw_meta.get("config"), dict):
                    meta_cfg = raw_meta["config"]
            except Exception:                                     # noqa: BLE001
                meta_cfg = {}
        raw_prof = profile if profile is not None else (auth._parsers.get_local_runtime_profile() or meta_cfg.get("profile"))
        self._profile = auth._parsers.normalize_profile(raw_prof)
        raw_freg = flag_regex if flag_regex is not None else (auth._parsers.get_local_runtime_flag_regex() or meta_cfg.get("flag_regex"))
        self._flag_regex = (str(raw_freg).strip() if isinstance(raw_freg, str) and raw_freg.strip() else None) if self._profile == "ctf" else None
        self._log_path = (
            os.path.join(self._rundir, "logs", "oob_callbacks.jsonl")
            if self._rundir else None
        )
        self._max_events_per_token = max(1, int(max_events_per_token))
        self._max_tokens = max(1, int(max_tokens))

        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._tokens: dict[str, dict] = {}
        self._token_order: list[str] = []
        self._total_valid_hits = 0
        self._unknown_hits = 0
        self._isolation_rejections = 0

        self._server: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._thread_started: bool = False
        self._actual_port: int | None = None
        self._provider_base = normalize_oast_provider_url(provider_url)
        self._external_started = False
        self._external_last_error = ""

    def _append_log_record(self, ev: dict) -> str:
        if not self._log_path:
            return ""
        ref, _lineno = state.append_jsonl_with_ref(
            self._rundir, self._log_path, ev, set_evidence_ref=True,
        )
        return ref

    def _make_handler_class(self):
        listener = self

        class _OOBHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 2.0

            def log_message(self, format, *args):                  # noqa: A002
                return

            def _handle_any(self, *, send_body: bool = True):
                parsed = urllib.parse.urlsplit(self.path or "/")
                path = parsed.path or "/"
                tok = ""
                is_jwks_req = False
                if path.startswith("/oob/"):
                    rest = path[len("/oob/"):]
                    if rest and "/" not in rest:
                        tok = rest.strip()
                elif path.startswith("/.well-known/jwks-") and path.endswith(".json"):
                    rest = path[len("/.well-known/jwks-"):-len(".json")]
                    if rest and "/" not in rest:
                        tok = rest.strip()
                        is_jwks_req = True

                raw_cl = self.headers.get("Content-Length") if self.headers else None
                try:
                    cl = int(raw_cl) if raw_cl is not None else 0
                except (TypeError, ValueError):
                    cl = 0
                to_read = min(_MAX_BODY_READ_BYTES, max(0, cl))
                raw_body = b""
                if to_read > 0:
                    try:
                        raw_body = self.rfile.read(to_read)
                    except Exception:                               # noqa: BLE001
                        raw_body = b""

                if not tok:
                    with listener._lock:
                        listener._unknown_hits += 1
                    self._send_json(404, {"ok": False, "error": "unknown_token"}, send_body=send_body)
                    return

                with auth._parsers.runtime_profile(listener._profile, flag_regex=listener._flag_regex):
                    safe_headers = {}
                    if self.headers:
                        for hk, hv in self.headers.items():
                            hl = str(hk).strip().lower()
                            if hl == "cookie" and listener._profile == "ctf":
                                safe_headers[str(hk)] = auth._sanitize_cookie_header(
                                    str(hv), profile="ctf", flag_regex=listener._flag_regex,
                                )[:256]
                            elif hl in _SENSITIVE_HEADER_NAMES:
                                safe_headers[str(hk)] = "<redacted>"
                            else:
                                safe_headers[str(hk)] = str(
                                    auth.redact(str(hv), profile=listener._profile, flag_regex=listener._flag_regex) or ""
                                )[:256]

                    body_text = raw_body.decode("utf-8", errors="replace") if raw_body else ""
                    body_preview = str(
                        auth.redact(body_text, profile=listener._profile, flag_regex=listener._flag_regex) or ""
                    )[:_MAX_BODY_PREVIEW_CHARS]

                    safe_query = str(
                        auth.redact(parsed.query, profile=listener._profile, flag_regex=listener._flag_regex) or ""
                    )[:256]

                with listener._lock:
                    meta = listener._tokens.get(tok)
                    if meta is None:
                        listener._unknown_hits += 1
                        known = False
                    else:
                        known = True
                        jwks_doc = meta.get("jwks_doc") if is_jwks_req else None
                        ev_to_store = {
                            "ts": state.now(),
                            "event": ("oob_jwks_fetch" if is_jwks_req else "oob_callback"),
                            "token": tok,
                            "task_id": meta["task_id"],
                            "kind": meta["kind"],
                            "method": str(self.command or "GET").upper(),
                            "path": path[:256],
                            "query": safe_query,
                            "remote_addr": self.client_address[0] if self.client_address else "",
                            "headers": safe_headers,
                            "body_preview": body_preview,
                            "body_bytes": len(raw_body),
                        }

                if not known:
                    self._send_json(404, {"ok": False, "error": "unknown_token"}, send_body=send_body)
                    return

                ref = listener._append_log_record(ev_to_store)
                if ref:
                    ev_to_store["evidence_ref"] = ref

                with listener._cond:
                    meta2 = listener._tokens.get(tok)
                    if meta2 is not None:
                        meta2["hit_count"] += 1
                        if len(meta2["events"]) >= listener._max_events_per_token:
                            meta2["events"].pop(0)
                        meta2["events"].append(ev_to_store)
                        listener._total_valid_hits += 1
                    listener._cond.notify_all()

                if is_jwks_req and isinstance(jwks_doc, dict):
                    self._send_json(200, jwks_doc, send_body=send_body)
                else:
                    self._send_json(200, {"ok": True, "token": tok}, send_body=send_body)

            def _send_json(self, code: int, payload: dict, *, send_body: bool = True):
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(raw)

            def do_GET(self):
                self._handle_any(send_body=True)

            def do_HEAD(self):
                self._handle_any(send_body=False)

            def do_POST(self):
                self._handle_any(send_body=True)

            def do_PUT(self):
                self._handle_any(send_body=True)

            def do_DELETE(self):
                self._handle_any(send_body=True)

            def do_OPTIONS(self):
                self._handle_any(send_body=True)

        return _OOBHandler

    def start(self) -> tuple[str, int]:
        with self._lock:
            if self._provider_base:
                self._external_started = True
                return (None, None)
            if self._server is not None and self._actual_port is not None:
                return (self._callback_host, self._actual_port)
            if self._requested_port in RESERVED_SELF_SERVICE_PORTS:
                raise ValueError(f"OOB listener port {self._requested_port} is reserved")
            server = _QuietThreadingHTTPServer((self._bind_host, self._requested_port), self._make_handler_class())
            actual_port = int(server.server_address[1])
            if actual_port in RESERVED_SELF_SERVICE_PORTS:
                try:
                    server.server_close()
                except Exception:                                   # noqa: BLE001
                    pass
                raise ValueError(f"OOB listener bound reserved port {actual_port}")
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.1},
                name=f"parallax-oob-{actual_port}",
                daemon=True,
            )
            try:
                thread.start()
            except BaseException:
                try:
                    server.server_close()
                except Exception:                                   # noqa: BLE001
                    pass
                raise
            self._server = server
            self._thread = thread
            self._thread_started = True
            self._actual_port = actual_port
            with _ACTIVE_LOCK:
                _ACTIVE_LISTENERS.add(self)
            return (self._callback_host, actual_port)

    def stop(self) -> None:
        with self._cond:
            self._external_started = False
            server = self._server
            thread = self._thread
            thread_started = self._thread_started
            self._server = None
            self._thread = None
            self._thread_started = False
            self._actual_port = None
            self._cond.notify_all()
        if server is not None:
            if thread_started:
                try:
                    server.shutdown()
                except Exception:                                   # noqa: BLE001
                    pass
            try:
                server.server_close()
            except Exception:                                       # noqa: BLE001
                pass
        if thread is not None and thread.is_alive():
            try:
                thread.join(timeout=3.0)
            except Exception:                                       # noqa: BLE001
                pass

    def __enter__(self) -> "OOBListener":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.stop()
        return False

    def endpoint_info(self) -> tuple[str | None, int | None]:
        """返回本地回调 (effective_callback_host, actual_port)；外部 OAST 模式返回 (None, None)。"""
        with self._lock:
            if self._server is None or self._actual_port is None:
                return (None, None)
            return (self._callback_host, self._actual_port)

    def external_enabled(self) -> bool:
        return bool(self._provider_base)

    def is_available(self) -> bool:
        """本地监听或外部 OAST 适配器处于可用状态时返回 True。"""
        with self._lock:
            return bool(
                (self._server is not None and self._actual_port is not None)
                or (self._provider_base and self._external_started)
            )

    def _external_json_call(self, path: str, *, payload: dict | None = None, timeout: float = 3.0):
        """调用外部 OAST HTTP 轮询接口；强制直连禁重定向，先 POST JSON，404/405 时尝试 GET query。"""
        base = self._provider_base
        if not base:
            return None, "no_provider"
        q = urllib.parse.urlencode({k: v for k, v in (payload or {}).items() if v is not None})
        url_post = base + path
        url_get = url_post + (("?" + q) if q else "")
        attempts = []
        if payload is not None:
            try:
                req = urllib.request.Request(
                    url_post,
                    data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                    method="POST",
                )
                with _DIRECT_OAST_OPENER.open(req, timeout=timeout) as resp:
                    raw = resp.read(262144).decode("utf-8", "replace")
                    try:
                        return json.loads(raw), ""
                    except ValueError:
                        return None, "invalid_json"
            except urllib.error.HTTPError as exc:
                attempts.append(f"POST:{exc.code}")
                try:
                    exc.close()
                except Exception:                                 # noqa: BLE001
                    pass
                if exc.code not in (404, 405):
                    return None, ",".join(attempts)
            except Exception as exc:                              # noqa: BLE001
                attempts.append(f"POST:{type(exc).__name__}")
                return None, ",".join(attempts)
        try:
            req_get = urllib.request.Request(url_get, headers={"Accept": "application/json"}, method="GET")
            with _DIRECT_OAST_OPENER.open(req_get, timeout=timeout) as resp:
                raw = resp.read(262144).decode("utf-8", "replace")
                try:
                    return json.loads(raw), ""
                except ValueError:
                    return None, "invalid_json"
        except urllib.error.HTTPError as exc:
            attempts.append(f"GET:{exc.code}")
            try:
                exc.close()
            except Exception:                                     # noqa: BLE001
                pass
            return None, ",".join(attempts)
        except Exception as exc:                                  # noqa: BLE001
            attempts.append(f"GET:{type(exc).__name__}")
            return None, ",".join(attempts)

    def _external_call_with_fallback(self, paths: tuple[str, ...], payload: dict, timeout: float):
        last_err = ""
        for path in paths:
            data, err = self._external_json_call(path, payload=payload, timeout=timeout)
            if isinstance(data, (dict, list)):
                return data, ""
            last_err = err or last_err
        return None, last_err or "external_oast_unavailable"

    def _normalize_external_poll_payload(self, raw_payload, token: str, meta: dict) -> dict:
        payload = raw_payload
        if isinstance(payload, dict):
            for wrap_key in ("data", "result", "response"):
                inner = payload.get(wrap_key)
                if isinstance(inner, dict) and any(
                    k in inner for k in ("hit", "events", "hits", "hit_count", "callbacks", "matched")
                ):
                    payload = inner
                    break
        raw_events = []
        if isinstance(payload, list):
            raw_events = list(payload)
            declared_hit = None
            declared_count = None
        elif isinstance(payload, dict):
            declared_hit = payload.get("hit")
            declared_count = payload.get("hit_count")
            for k in ("events", "hits", "callbacks", "matches", "results"):
                v = payload.get(k)
                if isinstance(v, list):
                    raw_events = list(v)
                    break
                if isinstance(v, dict):
                    raw_events = [v]
                    break
        else:
            return {"token": token, "task_id": meta["task_id"], "kind": meta["kind"],
                    "hit": False, "hit_count": 0, "events": [], "evidence_refs": [],
                    "external_provider": True}
        events = []
        with self._lock:
            live_meta = self._tokens.get(token)
            seen_refs = dict((live_meta or {}).get("seen_event_refs") or {})
        new_seen_refs: dict[str, str] = {}
        for idx, ev in enumerate(raw_events[:self._max_events_per_token]):
            if isinstance(ev, dict):
                item = {
                    str(k)[:64]: v for k, v in ev.items()
                    if str(k) not in ("evidence_ref", "evidence_refs")
                }
            elif isinstance(ev, str):
                item = {"summary": ev[:512]}
            else:
                continue
            try:
                item = auth.redact(item)
            except Exception:                                     # noqa: BLE001
                pass
            item.setdefault("event", "oob_callback_external")
            item["token"] = token
            item["task_id"] = meta["task_id"]
            item["kind"] = meta["kind"]
            item["external_provider"] = True
            ev_sig = hashlib.sha1(
                json.dumps(
                    {"idx": idx, "item": item},
                    sort_keys=True, ensure_ascii=False, default=str,
                ).encode("utf-8")
            ).hexdigest()
            ref = seen_refs.get(ev_sig) or new_seen_refs.get(ev_sig) or ""
            if not ref:
                ref = self._append_log_record(item)
                if ref:
                    new_seen_refs[ev_sig] = ref
            if ref:
                item["evidence_ref"] = ref
            events.append(item)
        hit = bool(declared_hit) if isinstance(declared_hit, bool) else False
        try:
            count_int = int(declared_count) if declared_count is not None and not isinstance(declared_count, bool) else 0
        except (TypeError, ValueError):
            count_int = 0
        if count_int > 0 or events:
            hit = True
        if isinstance(payload, dict) and payload.get("matched") is True:
            hit = True
        if hit and not events:
            synth_sig = f"synth:{token}:{meta['task_id']}:{meta['kind']}"
            ref = seen_refs.get(synth_sig) or new_seen_refs.get(synth_sig) or ""
            synth = {
                "ts": state.now(),
                "event": "oob_callback_external",
                "token": token,
                "task_id": meta["task_id"],
                "kind": meta["kind"],
                "external_provider": True,
            }
            if not ref:
                ref = self._append_log_record(synth)
                if ref:
                    new_seen_refs[synth_sig] = ref
            if ref:
                synth["evidence_ref"] = ref
            events.append(synth)
        if new_seen_refs:
            with self._lock:
                live_meta = self._tokens.get(token)
                if live_meta is not None:
                    merged_refs = dict(live_meta.get("seen_event_refs") or {})
                    merged_refs.update(new_seen_refs)
                    live_meta["seen_event_refs"] = merged_refs
        hit_count = count_int if count_int > 0 else (len(events) if events else 0)
        if hit and hit_count <= 0:
            hit_count = 1
        refs = []
        for e in events:
            r = e.get("evidence_ref") if isinstance(e, dict) else None
            if isinstance(r, str) and r and r not in refs:
                refs.append(r)
        return {
            "token": token,
            "task_id": meta["task_id"],
            "kind": meta["kind"],
            "hit": bool(hit),
            "hit_count": int(hit_count),
            "events": events,
            "evidence_refs": refs,
            "external_provider": True,
        }

    def _external_poll_token(self, token: str, meta: dict, wait_sec: float) -> dict:
        empty = {"token": token, "task_id": meta["task_id"], "kind": meta["kind"],
                 "hit": False, "hit_count": 0, "events": [], "evidence_refs": [],
                 "external_provider": True}
        try:
            wait = max(0.0, float(wait_sec or 0.0))
        except (TypeError, ValueError):
            wait = 0.0
        deadline = time.monotonic() + min(wait, 10.0)
        payload_base = {
            "token": token,
            "token_id": token,
            "task_id": meta["task_id"],
            "kind": meta["kind"],
        }
        last_norm = empty
        while True:
            remaining = max(0.0, deadline - time.monotonic())
            req_payload = dict(payload_base, wait_sec=round(remaining, 3))
            timeout = max(1.0, min(5.0, remaining + 1.5))
            raw_data, err = self._external_call_with_fallback(
                ("/poll_token", "/poll_hits"), req_payload, timeout,
            )
            if raw_data is None:
                self._external_last_error = str(err or "external_oast_poll_failed")
            else:
                self._external_last_error = ""
                last_norm = self._normalize_external_poll_payload(raw_data, token, meta)
                if last_norm.get("hit"):
                    break
            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.12, max(0.01, deadline - time.monotonic())))
        if last_norm.get("hit") or last_norm.get("events"):
            with self._lock:
                meta_cur = self._tokens.get(token)
                if meta_cur is not None:
                    prev_hits = int(meta_cur.get("hit_count") or 0)
                    new_hits = max(prev_hits, int(last_norm.get("hit_count") or 0))
                    meta_cur["hit_count"] = new_hits
                    meta_cur["events"] = list(last_norm.get("events") or [])[:self._max_events_per_token]
                    self._total_valid_hits += max(0, new_hits - prev_hits)
        return last_norm

    def issue_token(self, task_id: str, *, kind: str = "generic") -> dict:
        """返回 {token, task_id, kind, callback_url, created_at, hit_count: 0}。"""
        tid = str(task_id or "").strip()
        if not tid:
            raise ValueError("issue_token requires non-empty task_id")
        if self._provider_base:
            if not self._external_started:
                raise RuntimeError("OOBListener is not running")
            data, err = self._external_json_call(
                "/issue_token",
                payload={"task_id": tid, "kind": str(kind or "generic").strip() or "generic"},
                timeout=3.0,
            )
            if not isinstance(data, dict):
                raise RuntimeError(f"external OAST issue_token failed: {err or 'invalid_response'}")
            if isinstance(data.get("data"), dict):
                data = data["data"]
            tok = str(data.get("token") or data.get("token_id") or data.get("id") or "").strip()
            cb_url = str(
                data.get("callback_url") or data.get("callbackUrl") or data.get("url")
                or data.get("callback") or ""
            ).strip()
            if not tok:
                raise RuntimeError("external OAST issue_token returned no token")
            if not cb_url and isinstance(data.get("domain"), str) and data["domain"].strip():
                cb_url = f"http://{tok}.{data['domain'].strip().lstrip('.')}"
            if (
                not cb_url
                or any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "\"'<>\\" for ch in cb_url)
            ):
                raise RuntimeError("external OAST issue_token returned no valid callback_url")
            try:
                cb_parts = urllib.parse.urlsplit(cb_url)
            except ValueError as exc:
                raise RuntimeError("external OAST issue_token returned malformed callback_url") from exc
            if cb_parts.scheme.lower() not in ("http", "https") or not cb_parts.hostname:
                raise RuntimeError("external OAST callback_url must be http(s) with hostname")
            with self._lock:
                if len(self._tokens) >= self._max_tokens and self._token_order:
                    oldest = self._token_order.pop(0)
                    self._tokens.pop(oldest, None)
                created_at = state.now()
                self._tokens[tok] = {
                    "token": tok,
                    "task_id": tid,
                    "kind": str(kind or "generic").strip() or "generic",
                    "callback_url": cb_url,
                    "created_at": created_at,
                    "hit_count": 0,
                    "events": [],
                    "external": True,
                }
                self._token_order.append(tok)
                return {
                    "token": tok,
                    "task_id": tid,
                    "kind": self._tokens[tok]["kind"],
                    "callback_url": cb_url,
                    "alt_callback_urls": [],
                    "created_at": created_at,
                    "hit_count": 0,
                }
        with self._lock:
            if self._server is None or self._actual_port is None:
                raise RuntimeError("OOBListener is not running")
            if len(self._tokens) >= self._max_tokens and self._token_order:
                oldest = self._token_order.pop(0)
                self._tokens.pop(oldest, None)
            tok = "tok_" + secrets.token_urlsafe(18)
            host_fmt = _format_url_host(self._callback_host)
            cb_url = f"http://{host_fmt}:{self._actual_port}/oob/{tok}"
            created_at = state.now()
            alt_cb_urls = (
                [f"http://host.docker.internal:{self._actual_port}/oob/{tok}"]
                if self._bind_host in ("0.0.0.0", "::", "[::]")
                and self._callback_host in ("127.0.0.1", "localhost")
                else []
            )
            self._tokens[tok] = {
                "token": tok,
                "task_id": tid,
                "kind": str(kind or "generic").strip() or "generic",
                "callback_url": cb_url,
                "alt_callback_urls": alt_cb_urls,
                "created_at": created_at,
                "hit_count": 0,
                "events": [],
                "claimed": False,
                "probe_meta": None,
            }
            self._token_order.append(tok)
            return {
                "token": tok,
                "task_id": tid,
                "kind": self._tokens[tok]["kind"],
                "callback_url": cb_url,
                "alt_callback_urls": list(alt_cb_urls),
                "created_at": created_at,
                "hit_count": 0,
            }

    def issue_jwks_token(self, task_id: str, *, alg: str = "RS256", kid: str | None = None) -> dict:
        """D11: 生成临时 RSA-2048 密钥对并在本地 OOB 监听器托管 /.well-known/jwks-<tok>.json。"""
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        tid = str(task_id or "").strip()
        if not tid:
            raise ValueError("issue_jwks_token requires non-empty task_id")
        if self._provider_base:
            raise RuntimeError("issue_jwks_token requires local OOB listener")

        def _b64u_int(n: int) -> str:
            raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_nums = priv.public_key().public_numbers()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        tok = "jwk_" + secrets.token_urlsafe(14)
        kid_val = str(kid or f"parallax-{tok[-8:]}")
        pub_jwk = {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid_val,
            "n": _b64u_int(pub_nums.n),
            "e": _b64u_int(pub_nums.e),
        }
        jwks_doc = {"keys": [pub_jwk]}
        with self._lock:
            if self._server is None or self._actual_port is None:
                raise RuntimeError("OOBListener is not running")
            if len(self._tokens) >= self._max_tokens and self._token_order:
                oldest = self._token_order.pop(0)
                self._tokens.pop(oldest, None)
            host_fmt = _format_url_host(self._callback_host)
            jwks_url = f"http://{host_fmt}:{self._actual_port}/.well-known/jwks-{tok}.json"
            created_at = state.now()
            self._tokens[tok] = {
                "token": tok,
                "task_id": tid,
                "kind": "jwt_jku_jwks",
                "callback_url": jwks_url,
                "jwks_doc": jwks_doc,
                "created_at": created_at,
                "hit_count": 0,
                "events": [],
            }
            self._token_order.append(tok)
            return {
                "token": tok,
                "task_id": tid,
                "kid": kid_val,
                "jwks_url": jwks_url,
                "callback_url": jwks_url,
                "public_jwk": pub_jwk,
                "private_pem": priv_pem,
                "created_at": created_at,
            }

    def poll_hits(self, token: str, *, task_id: str | None = None, wait_sec: float = 0.0) -> list[dict]:
        """按 token 查询命中记录；若传入 task_id 且与颁发时记录不一致，拒绝返回（记入 isolation_rejections）。"""
        tok = str(token or "").strip()
        if not tok:
            return []
        if self._provider_base and tok in self._tokens:
            return list((self.poll_token(tok, task_id=task_id, wait_sec=wait_sec) or {}).get("events") or [])
        wait = max(0.0, float(wait_sec or 0.0))
        with self._cond:
            meta = self._tokens.get(tok)
            if meta is None:
                return []
            if task_id is not None and str(task_id).strip() != meta["task_id"]:
                self._isolation_rejections += 1
                return []
            if wait > 0.0 and not meta["events"]:
                self._cond.wait(timeout=wait)
                meta = self._tokens.get(tok)
                if meta is None:
                    return []
                if task_id is not None and str(task_id).strip() != meta["task_id"]:
                    self._isolation_rejections += 1
                    return []
            return [dict(ev) for ev in meta["events"]]

    def poll_token(self, token_id: str, *, task_id: str | None = None, wait_sec: float = 0.3) -> dict:
        """按 token 短轮询结构化命中结果；若传入 task_id 且与颁发时记录不一致，拒绝返回并记入 isolation_rejections。"""
        tok = (
            token_id.strip()
            if isinstance(token_id, str)
            else ("" if isinstance(token_id, (list, dict, tuple, set, bool)) else str(token_id or "").strip())
        )
        empty = {"token": tok, "hit": False, "hit_count": 0, "events": [], "evidence_refs": []}
        if not tok:
            return empty
        try:
            wait = max(0.0, float(wait_sec or 0.0))
        except (TypeError, ValueError):
            wait = 0.0
        with self._cond:
            meta = self._tokens.get(tok)
            if meta is None:
                return empty
            if task_id is not None and str(task_id).strip() != meta["task_id"]:
                self._isolation_rejections += 1
                return empty
            if meta.get("external") is True and self._provider_base:
                meta_copy = dict(meta)
                external_mode = True
            else:
                meta_copy = None
                external_mode = False
        if external_mode and meta_copy is not None:
            return self._external_poll_token(tok, meta_copy, wait)
        with self._cond:
            meta = self._tokens.get(tok)
            if meta is None:
                return empty
            if task_id is not None and str(task_id).strip() != meta["task_id"]:
                self._isolation_rejections += 1
                return empty
            if wait > 0.0 and not meta["events"]:
                deadline = time.monotonic() + wait
                while not meta["events"] and self._server is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        break
                    self._cond.wait(timeout=rem)
                    meta = self._tokens.get(tok)
                    if meta is None:
                        return empty
                    if task_id is not None and str(task_id).strip() != meta["task_id"]:
                        self._isolation_rejections += 1
                        return empty
            events = [dict(ev) for ev in meta["events"] if isinstance(ev, dict)]
            return {
                "token": tok,
                "task_id": meta["task_id"],
                "kind": meta["kind"],
                "hit": len(events) > 0,
                "hit_count": len(events),
                "events": events,
                "evidence_refs": [
                    e["evidence_ref"]
                    for e in events
                    if isinstance(e, dict) and e.get("evidence_ref")
                ],
            }

    def token_summary(self, token: str, *, task_id: str | None = None) -> dict | None:
        """查询单个 token 的摘要；校验 task_id 防止跨任务串证。"""
        tok = str(token or "").strip()
        if not tok:
            return None
        with self._lock:
            meta = self._tokens.get(tok)
            if meta is None:
                return None
            if task_id is not None and str(task_id).strip() != meta["task_id"]:
                self._isolation_rejections += 1
                return None
            return {
                "token": tok,
                "task_id": meta["task_id"],
                "kind": meta["kind"],
                "callback_url": meta["callback_url"],
                "created_at": meta["created_at"],
                "hit": meta["hit_count"] > 0,
                "hit_count": meta["hit_count"],
                "evidence_refs": [e["evidence_ref"] for e in meta["events"] if e.get("evidence_ref")],
            }

    def record_probe_context(self, token: str, meta: dict) -> None:
        """关联已发 OOB 探针上下文，供延迟异步回调在 run 结束前通过 sweep 回收成 T3 finding。"""
        tok = str(token or "").strip()
        if not tok or not isinstance(meta, dict):
            return
        with self._lock:
            entry = self._tokens.get(tok)
            if entry is not None:
                entry["probe_meta"] = dict(meta)

    def mark_token_claimed(self, token: str) -> None:
        """标记 token 命中已被同步轮询或晚到回收处理，防止重复登记。"""
        tok = str(token or "").strip()
        if not tok:
            return
        with self._lock:
            entry = self._tokens.get(tok)
            if entry is not None:
                entry["claimed"] = True

    def list_unclaimed_hits(self) -> list[dict]:
        """列出已收到回调、尚未被消费且带有探针上下文的 token 命中记录。"""
        out: list[dict] = []
        with self._lock:
            for tok in self._token_order:
                entry = self._tokens.get(tok)
                if not isinstance(entry, dict):
                    continue
                if entry.get("claimed") or int(entry.get("hit_count") or 0) <= 0:
                    continue
                events = [dict(ev) for ev in (entry.get("events") or ()) if isinstance(ev, dict)]
                p_meta = entry.get("probe_meta")
                if not events or not isinstance(p_meta, dict):
                    continue
                out.append({
                    "token": tok,
                    "task_id": entry.get("task_id") or "",
                    "kind": entry.get("kind") or "generic",
                    "callback_url": entry.get("callback_url") or "",
                    "hit_count": len(events),
                    "events": events,
                    "evidence_refs": [e["evidence_ref"] for e in events if e.get("evidence_ref")],
                    "probe_meta": dict(p_meta),
                })
        return out

    def snapshot(self) -> dict:
        """返回监听器状态快照。"""
        with self._lock:
            return {
                "running": self._server is not None and self._actual_port is not None,
                "bind_host": self._bind_host,
                "callback_host": self._callback_host,
                "port": self._actual_port,
                "tokens_issued": len(self._tokens),
                "total_valid_hits": self._total_valid_hits,
                "unknown_hits": self._unknown_hits,
                "isolation_rejections": self._isolation_rejections,
                "log_path": self._log_path,
                "external_provider": bool(self._provider_base),
                "external_started": bool(self._external_started),
                "provider_base": self._provider_base,
                "external_last_error": self._external_last_error,
            }
