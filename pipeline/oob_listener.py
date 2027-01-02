#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按 run 生命周期启停的本地轻量 OOB 回调接收器与可选外部 OAST 适配器。"""
from __future__ import annotations

import atexit, hashlib, http.server, ipaddress, json, os, secrets, threading, time
import urllib.error, urllib.parse, urllib.request, weakref

try:
    from . import auth, state
except ImportError:
    import auth, state

RESERVED_SELF_SERVICE_PORTS = frozenset({11434, 11435})
_SENSITIVE_HEADER_NAMES = frozenset({"authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token"})
_MAX_BODY_READ_BYTES = 4096
_MAX_BODY_PREVIEW_CHARS = 512
_ACTIVE_LISTENERS: "weakref.WeakSet[OOBListener]" = weakref.WeakSet()
_ACTIVE_LOCK = threading.Lock()


def _quiet_call(fn, *args, **kw):
    try:
        return fn(*args, **kw)
    except Exception:  # noqa: BLE001
        return None


def oob_enabled() -> bool:
    return os.environ.get("FX_OOB_LISTENER", "1").strip() != "0"

def _norm_tok(token_id) -> str:
    return token_id.strip() if isinstance(token_id, str) else ("" if isinstance(token_id, (list, dict, tuple, set, bool)) else str(token_id or "").strip())

def _cleanup_all_listeners() -> None:
    with _ACTIVE_LOCK:
        items = list(_ACTIVE_LISTENERS)
    for listener in items:
        _quiet_call(listener.stop)

atexit.register(_cleanup_all_listeners)


def _format_url_host(host: str) -> str:
    stripped = (str(host or "").strip() or "127.0.0.1").strip("[]")
    ip = _quiet_call(ipaddress.ip_address, stripped)
    return (f"[{ip.compressed}]" if ip.version == 6 else ip.compressed) if ip is not None else stripped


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
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid OAST provider URL") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("OAST provider URL must be http(s) with hostname")
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or "") or parts.query or parts.fragment:
        raise ValueError("OAST provider URL must not contain userinfo, query, or fragment")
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


_DIRECT_OAST_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


class _QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class OOBListener:
    """按 run 生命周期启停的本地 HTTP 回调监听器。"""

    def __init__(
        self, *, bind_host: str | None = None, port: int | None = None, callback_host: str | None = None,
        rundir: str | None = None, profile: str | None = None, flag_regex: str | None = None,
        max_events_per_token: int = 64, max_tokens: int = 512, provider_url: str | None = None,
    ) -> None:
        raw_bind = bind_host if bind_host is not None else (os.environ.get("FX_OOB_BIND_HOST") or "127.0.0.1")
        self._bind_host = str(raw_bind).strip() or "127.0.0.1"
        if port is None:
            raw_port = os.environ.get("FX_OOB_PORT", "").strip()
            req_port = int(raw_port) if raw_port else 0
        elif isinstance(port, bool):
            raise ValueError("invalid OOB listener port")
        else:
            req_port = int(port)
        if not (0 <= req_port <= 65535) or req_port in RESERVED_SELF_SERVICE_PORTS:
            raise ValueError(f"OOB listener port invalid or reserved: {req_port}")
        self._requested_port = req_port

        raw_cb = callback_host if callback_host is not None else os.environ.get("FX_OOB_CALLBACK_HOST")
        self._callback_host = (
            str(raw_cb).strip() if (raw_cb and str(raw_cb).strip())
            else ("127.0.0.1" if self._bind_host in ("0.0.0.0", "::", "[::]") else self._bind_host)
        )
        self._rundir = str(rundir).strip() if rundir else None
        raw_meta = _quiet_call(state.read, self._rundir, "meta") if self._rundir else None
        meta_cfg = raw_meta["config"] if (isinstance(raw_meta, dict) and isinstance(raw_meta.get("config"), dict)) else {}
        raw_prof = profile if profile is not None else (auth._parsers.get_local_runtime_profile() or meta_cfg.get("profile"))
        self._profile = auth._parsers.normalize_profile(raw_prof)
        raw_freg = flag_regex if flag_regex is not None else (auth._parsers.get_local_runtime_flag_regex() or meta_cfg.get("flag_regex"))
        self._flag_regex = (str(raw_freg).strip() if isinstance(raw_freg, str) and raw_freg.strip() else None) if self._profile == "ctf" else None
        self._log_path = os.path.join(self._rundir, "logs", "oob_callbacks.jsonl") if self._rundir else None
        self._max_events_per_token, self._max_tokens = max(1, int(max_events_per_token)), max(1, int(max_tokens))

        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._tokens: dict[str, dict] = {}
        self._token_order: list[str] = []
        self._total_valid_hits = self._unknown_hits = self._isolation_rejections = 0
        self._server: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._thread_started = False
        self._actual_port: int | None = None
        self._provider_base = normalize_oast_provider_url(provider_url)
        self._external_started = False
        self._external_last_error = ""

    def _append_log_record(self, ev: dict) -> str:
        return state.append_jsonl_with_ref(self._rundir, self._log_path, ev, set_evidence_ref=True)[0] if self._log_path else ""

    def _make_handler_class(self):
        listener = self

        class _OOBHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 2.0

            def log_message(self, format, *args):  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict, *, send_body: bool = True):
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                if send_body:
                    self.wfile.write(raw)

            def _handle_any(self, *, send_body: bool = True):
                parsed = urllib.parse.urlsplit(self.path or "/")
                path, tok, is_jwks_req = (parsed.path or "/"), "", False
                if path.startswith("/oob/") and "/" not in path[5:]:
                    tok = path[5:].strip()
                elif path.startswith("/.well-known/jwks-") and path.endswith(".json") and "/" not in path[18:-5]:
                    tok, is_jwks_req = path[18:-5].strip(), True

                try:
                    cl = int(self.headers.get("Content-Length") or 0) if self.headers else 0
                except (TypeError, ValueError):
                    cl = 0
                to_read = min(_MAX_BODY_READ_BYTES, max(0, cl))
                raw_body = (_quiet_call(self.rfile.read, to_read) or b"") if to_read > 0 else b""
                if not tok:
                    with listener._lock:
                        listener._unknown_hits += 1
                    return self._send_json(404, {"ok": False, "error": "unknown_token"}, send_body=send_body)

                prof, freg = listener._profile, listener._flag_regex
                with auth._parsers.runtime_profile(prof, flag_regex=freg):
                    safe_headers = {}
                    for hk, hv in (self.headers.items() if self.headers else ()):
                        hl = str(hk).strip().lower()
                        if hl == "cookie" and prof == "ctf":
                            safe_headers[str(hk)] = auth._sanitize_cookie_header(str(hv), profile="ctf", flag_regex=freg)[:256]
                        elif hl in _SENSITIVE_HEADER_NAMES:
                            safe_headers[str(hk)] = "<redacted>"
                        else:
                            safe_headers[str(hk)] = str(auth.redact(str(hv), profile=prof, flag_regex=freg) or "")[:256]
                    body_text = raw_body.decode("utf-8", errors="replace") if raw_body else ""
                    body_preview = str(auth.redact(body_text, profile=prof, flag_regex=freg) or "")[:_MAX_BODY_PREVIEW_CHARS]
                    safe_query = str(auth.redact(parsed.query, profile=prof, flag_regex=freg) or "")[:256]

                with listener._lock:
                    meta = listener._tokens.get(tok)
                    if meta is None:
                        listener._unknown_hits += 1
                        return self._send_json(404, {"ok": False, "error": "unknown_token"}, send_body=send_body)
                    jwks_doc = meta.get("jwks_doc") if is_jwks_req else None
                    ev_to_store = {
                        "ts": state.now(), "event": "oob_jwks_fetch" if is_jwks_req else "oob_callback",
                        "token": tok, "task_id": meta["task_id"], "kind": meta["kind"],
                        "method": str(self.command or "GET").upper(), "path": path[:256], "query": safe_query,
                        "remote_addr": self.client_address[0] if self.client_address else "",
                        "headers": safe_headers, "body_preview": body_preview, "body_bytes": len(raw_body),
                    }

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
                self._send_json(200, jwks_doc if (is_jwks_req and isinstance(jwks_doc, dict)) else {"ok": True, "token": tok}, send_body=send_body)

            def do_HEAD(self):
                self._handle_any(send_body=False)

            do_GET = do_POST = do_PUT = do_DELETE = do_OPTIONS = lambda self: self._handle_any(send_body=True)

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
                _quiet_call(server.server_close)
                raise ValueError(f"OOB listener bound reserved port {actual_port}")
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, name=f"parallax-oob-{actual_port}", daemon=True)
            try:
                thread.start()
            except BaseException:
                _quiet_call(server.server_close)
                raise
            self._server, self._thread, self._thread_started, self._actual_port = server, thread, True, actual_port
            with _ACTIVE_LOCK:
                _ACTIVE_LISTENERS.add(self)
            return (self._callback_host, actual_port)

    def stop(self) -> None:
        with self._cond:
            self._external_started = False
            server, thread, thread_started = self._server, self._thread, self._thread_started
            self._server = self._thread = self._actual_port = None
            self._thread_started = False
            self._cond.notify_all()
        if server is not None:
            if thread_started:
                _quiet_call(server.shutdown)
            _quiet_call(server.server_close)
        if thread is not None and thread.is_alive():
            _quiet_call(thread.join, timeout=3.0)

    def __enter__(self) -> "OOBListener":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.stop()
        return False

    def endpoint_info(self) -> tuple[str | None, int | None]:
        with self._lock:
            return (None, None) if (self._server is None or self._actual_port is None) else (self._callback_host, self._actual_port)

    def external_enabled(self) -> bool:
        return bool(self._provider_base)

    def is_available(self) -> bool:
        with self._lock:
            return bool((self._server is not None and self._actual_port is not None) or (self._provider_base and self._external_started))

    def _external_json_call(self, path: str, *, payload: dict | None = None, timeout: float = 3.0):
        if not self._provider_base:
            return None, "no_provider"
        q = urllib.parse.urlencode({k: v for k, v in (payload or {}).items() if v is not None})
        url_post, attempts = self._provider_base + path, []

        def _send(method: str, url: str, body: bytes | None = None):
            hdrs = {"Accept": "application/json", **({"Content-Type": "application/json"} if body is not None else {})}
            try:
                with _DIRECT_OAST_OPENER.open(urllib.request.Request(url, data=body, headers=hdrs, method=method), timeout=timeout) as resp:
                    return json.loads(resp.read(262144).decode("utf-8", "replace")), "", 200
            except ValueError:
                return None, "invalid_json", 0
            except urllib.error.HTTPError as exc:
                attempts.append(f"{method}:{exc.code}")
                _quiet_call(exc.close)
                return None, ",".join(attempts), exc.code
            except Exception as exc:  # noqa: BLE001
                attempts.append(f"{method}:{type(exc).__name__}")
                return None, ",".join(attempts), 0

        if payload is not None:
            data, err, code = _send("POST", url_post, json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            if err == "" or code not in (404, 405):
                return data, err
        data, err, _code = _send("GET", url_post + (("?" + q) if q else ""))
        return data, err

    @staticmethod
    def _ext_result(token: str, meta: dict, *, hit: bool = False, hit_count: int = 0, events=None, refs=None) -> dict:
        return {"token": token, "task_id": meta["task_id"], "kind": meta["kind"], "hit": bool(hit), "hit_count": int(hit_count), "events": list(events or ()), "evidence_refs": list(refs or ()), "external_provider": True}

    def _normalize_external_poll_payload(self, raw_payload, token: str, meta: dict) -> dict:
        payload = raw_payload
        if isinstance(payload, dict):
            for wrap_key in ("data", "result", "response"):
                inner = payload.get(wrap_key)
                if isinstance(inner, dict) and any(k in inner for k in ("hit", "events", "hits", "hit_count", "callbacks", "matched")):
                    payload = inner
                    break
        raw_events, declared_hit, declared_count = [], None, None
        if isinstance(payload, list):
            raw_events = list(payload)
        elif isinstance(payload, dict):
            declared_hit, declared_count = payload.get("hit"), payload.get("hit_count")
            for k in ("events", "hits", "callbacks", "matches", "results"):
                v = payload.get(k)
                if isinstance(v, (list, dict)):
                    raw_events = list(v) if isinstance(v, list) else [v]
                    break
        else:
            return self._ext_result(token, meta)

        with self._lock:
            seen_refs = dict((self._tokens.get(token) or {}).get("seen_event_refs") or {})
        new_seen_refs: dict[str, str] = {}

        def _attach_ext_ref(sig: str, item: dict) -> None:
            ref = seen_refs.get(sig) or new_seen_refs.get(sig) or ""
            if not ref:
                ref = self._append_log_record(item)
                if ref:
                    new_seen_refs[sig] = ref
            if ref:
                item["evidence_ref"] = ref

        events = []
        for idx, ev in enumerate(raw_events[:self._max_events_per_token]):
            if isinstance(ev, dict):
                item = {str(k)[:64]: v for k, v in ev.items() if str(k) not in ("evidence_ref", "evidence_refs")}
            elif isinstance(ev, str):
                item = {"summary": ev[:512]}
            else:
                continue
            red = _quiet_call(auth.redact, item)
            if isinstance(red, dict):
                item = red
            item.setdefault("event", "oob_callback_external")
            item.update({"token": token, "task_id": meta["task_id"], "kind": meta["kind"], "external_provider": True})
            _attach_ext_ref(hashlib.sha1(json.dumps({"idx": idx, "item": item}, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest(), item)
            events.append(item)

        count_int = int(declared_count) if isinstance(declared_count, int) and not isinstance(declared_count, bool) else 0
        if not count_int and isinstance(declared_count, str) and declared_count.strip().isdigit():
            count_int = int(declared_count.strip())
        hit = bool((isinstance(declared_hit, bool) and declared_hit) or count_int > 0 or events or (isinstance(payload, dict) and payload.get("matched") is True))
        if hit and not events:
            synth = {"ts": state.now(), "event": "oob_callback_external", "token": token, "task_id": meta["task_id"], "kind": meta["kind"], "external_provider": True}
            _attach_ext_ref(f"synth:{token}:{meta['task_id']}:{meta['kind']}", synth)
            events.append(synth)
        if new_seen_refs:
            with self._lock:
                live_meta = self._tokens.get(token)
                if live_meta is not None:
                    live_meta["seen_event_refs"] = {**(live_meta.get("seen_event_refs") or {}), **new_seen_refs}
        hit_count = count_int if count_int > 0 else (len(events) if events else (1 if hit else 0))
        refs = list(dict.fromkeys(e["evidence_ref"] for e in events if isinstance(e, dict) and isinstance(e.get("evidence_ref"), str) and e["evidence_ref"]))
        return self._ext_result(token, meta, hit=hit, hit_count=hit_count, events=events, refs=refs)

    def _external_poll_token(self, token: str, meta: dict, wait_sec: float) -> dict:
        last_norm = self._ext_result(token, meta)
        try:
            wait = max(0.0, float(wait_sec or 0.0))
        except (TypeError, ValueError):
            wait = 0.0
        deadline = time.monotonic() + min(wait, 10.0)
        payload_base = {"token": token, "token_id": token, "task_id": meta["task_id"], "kind": meta["kind"]}
        while True:
            rem = max(0.0, deadline - time.monotonic())
            req_payload, timeout = dict(payload_base, wait_sec=round(rem, 3)), max(1.0, min(5.0, rem + 1.5))
            raw_data, err = None, ""
            for p in ("/poll_token", "/poll_hits"):
                d, e = self._external_json_call(p, payload=req_payload, timeout=timeout)
                if isinstance(d, (dict, list)):
                    raw_data, err = d, ""
                    break
                err = e or err
            if raw_data is None:
                self._external_last_error = str(err or "external_oast_unavailable")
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

    def _build_alt_callback_urls(self, rel_path: str) -> list[str]:
        if self._actual_port is not None and self._bind_host in ("0.0.0.0", "::", "[::]") and self._callback_host in ("127.0.0.1", "localhost"):
            return [f"http://host.docker.internal:{self._actual_port}{rel_path}"]
        return []

    def _register_token_locked(self, tok: str, tid: str, kind: str, cb_url: str, alt_urls: list[str], **extra) -> dict:
        if len(self._tokens) >= self._max_tokens and self._token_order:
            self._tokens.pop(self._token_order.pop(0), None)
        entry = {
            "token": tok, "task_id": tid, "kind": str(kind or "generic").strip() or "generic",
            "callback_url": cb_url, "alt_callback_urls": list(alt_urls), "created_at": state.now(),
            "hit_count": 0, "events": [], "claimed": False, "probe_meta": None, **extra,
        }
        self._tokens[tok] = entry
        self._token_order.append(tok)
        return entry

    def _local_urls_locked(self, rel_path: str) -> tuple[str, list[str]]:
        if self._server is None or self._actual_port is None:
            raise RuntimeError("OOBListener is not running")
        return f"http://{_format_url_host(self._callback_host)}:{self._actual_port}{rel_path}", self._build_alt_callback_urls(rel_path)

    def issue_token(self, task_id: str, *, kind: str = "generic") -> dict:
        tid, eff_kind = str(task_id or "").strip(), (str(kind or "generic").strip() or "generic")
        if not tid:
            raise ValueError("issue_token requires non-empty task_id")
        if self._provider_base:
            if not self._external_started:
                raise RuntimeError("OOBListener is not running")
            data, err = self._external_json_call("/issue_token", payload={"task_id": tid, "kind": eff_kind}, timeout=3.0)
            if not isinstance(data, dict):
                raise RuntimeError(f"external OAST issue_token failed: {err or 'invalid_response'}")
            data = data["data"] if isinstance(data.get("data"), dict) else data
            tok = str(data.get("token") or data.get("token_id") or data.get("id") or "").strip()
            cb_url = str(data.get("callback_url") or data.get("callbackUrl") or data.get("url") or data.get("callback") or "").strip()
            if not tok:
                raise RuntimeError("external OAST issue_token returned no token")
            if not cb_url and isinstance(data.get("domain"), str) and data["domain"].strip():
                cb_url = f"http://{tok}.{data['domain'].strip().lstrip('.')}"
            if not cb_url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "\"'<>\\" for ch in cb_url):
                raise RuntimeError("external OAST issue_token returned no valid callback_url")
            try:
                cb_parts = urllib.parse.urlsplit(cb_url)
            except ValueError as exc:
                raise RuntimeError("external OAST issue_token returned malformed callback_url") from exc
            if cb_parts.scheme.lower() not in ("http", "https") or not cb_parts.hostname:
                raise RuntimeError("external OAST callback_url must be http(s) with hostname")
            with self._lock:
                ent = self._register_token_locked(tok, tid, eff_kind, cb_url, [], external=True)
                return {"token": tok, "task_id": tid, "kind": ent["kind"], "callback_url": cb_url, "alt_callback_urls": [], "created_at": ent["created_at"], "hit_count": 0}
        with self._lock:
            tok = "tok_" + secrets.token_urlsafe(18)
            cb_url, alt_urls = self._local_urls_locked(f"/oob/{tok}")
            ent = self._register_token_locked(tok, tid, eff_kind, cb_url, alt_urls)
            return {"token": tok, "task_id": tid, "kind": ent["kind"], "callback_url": cb_url, "alt_callback_urls": list(alt_urls), "created_at": ent["created_at"], "hit_count": 0}

    def issue_jwks_token(self, task_id: str, *, alg: str = "RS256", kid: str | None = None) -> dict:
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        tid = str(task_id or "").strip()
        if not tid:
            raise ValueError("issue_jwks_token requires non-empty task_id")
        if self._provider_base:
            raise RuntimeError("issue_jwks_token requires local OOB listener")
        b64u = lambda n: base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode("ascii")
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = priv.public_key().public_numbers()
        priv_pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        tok = "jwk_" + secrets.token_urlsafe(14)
        kid_val = str(kid or f"parallax-{tok[-8:]}")
        pub_jwk = {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid_val, "n": b64u(nums.n), "e": b64u(nums.e)}
        with self._lock:
            jwks_url, alt_urls = self._local_urls_locked(f"/.well-known/jwks-{tok}.json")
            ent = self._register_token_locked(tok, tid, "jwt_jku_jwks", jwks_url, alt_urls, jwks_doc={"keys": [pub_jwk]})
            return {
                "token": tok, "task_id": tid, "kid": kid_val, "jwks_url": jwks_url, "callback_url": jwks_url,
                "alt_jwks_urls": list(alt_urls), "alt_callback_urls": list(alt_urls),
                "public_jwk": pub_jwk, "private_pem": priv_pem, "created_at": ent["created_at"],
            }

    def _get_token_meta_locked(self, tok: str, task_id: str | None) -> dict | None:
        meta = self._tokens.get(tok)
        if meta is None:
            return None
        if task_id is not None and str(task_id).strip() != meta["task_id"]:
            self._isolation_rejections += 1
            return None
        return meta

    def poll_hits(self, token: str, *, task_id: str | None = None, wait_sec: float = 0.0) -> list[dict]:
        return list(self.poll_token(token, task_id=task_id, wait_sec=wait_sec).get("events") or [])

    def poll_token(self, token_id: str, *, task_id: str | None = None, wait_sec: float = 0.3) -> dict:
        tok = _norm_tok(token_id)
        empty = {"token": tok, "hit": False, "hit_count": 0, "events": [], "evidence_refs": []}
        if not tok:
            return empty
        try:
            wait = max(0.0, float(wait_sec or 0.0))
        except (TypeError, ValueError):
            wait = 0.0
        with self._cond:
            meta = self._get_token_meta_locked(tok, task_id)
            if meta is None:
                return empty
            meta_ext = dict(meta) if (meta.get("external") is True and self._provider_base) else None
        if meta_ext is not None:
            return self._external_poll_token(tok, meta_ext, wait)
        with self._cond:
            meta = self._get_token_meta_locked(tok, task_id)
            if meta is None:
                return empty
            if wait > 0.0 and not meta["events"]:
                deadline = time.monotonic() + wait
                while not meta["events"] and self._server is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        break
                    self._cond.wait(timeout=rem)
                    meta = self._get_token_meta_locked(tok, task_id)
                    if meta is None:
                        return empty
            events = [dict(ev) for ev in meta["events"] if isinstance(ev, dict)]
            return {
                "token": tok, "task_id": meta["task_id"], "kind": meta["kind"], "hit": len(events) > 0, "hit_count": len(events),
                "events": events, "evidence_refs": [e["evidence_ref"] for e in events if isinstance(e, dict) and e.get("evidence_ref")],
            }

    def token_summary(self, token: str, *, task_id: str | None = None) -> dict | None:
        tok = _norm_tok(token)
        if not tok:
            return None
        with self._lock:
            meta = self._get_token_meta_locked(tok, task_id)
            if meta is None:
                return None
            return {
                "token": tok, "task_id": meta["task_id"], "kind": meta["kind"], "callback_url": meta["callback_url"],
                "created_at": meta["created_at"], "hit": meta["hit_count"] > 0, "hit_count": meta["hit_count"],
                "evidence_refs": [e["evidence_ref"] for e in meta["events"] if e.get("evidence_ref")],
            }

    def record_probe_context(self, token: str, meta: dict) -> None:
        tok = _norm_tok(token)
        if tok and isinstance(meta, dict):
            with self._lock:
                if tok in self._tokens:
                    self._tokens[tok]["probe_meta"] = dict(meta)

    def mark_token_claimed(self, token: str) -> None:
        tok = _norm_tok(token)
        if tok:
            with self._lock:
                if tok in self._tokens:
                    self._tokens[tok]["claimed"] = True

    def list_unclaimed_hits(self) -> list[dict]:
        out: list[dict] = []
        with self._lock:
            for tok in self._token_order:
                entry = self._tokens.get(tok)
                if not isinstance(entry, dict) or entry.get("claimed") or int(entry.get("hit_count") or 0) <= 0:
                    continue
                events = [dict(ev) for ev in (entry.get("events") or ()) if isinstance(ev, dict)]
                p_meta = entry.get("probe_meta")
                if events and isinstance(p_meta, dict):
                    out.append({"token": tok, "task_id": entry.get("task_id") or "", "kind": entry.get("kind") or "generic", "callback_url": entry.get("callback_url") or "", "hit_count": len(events), "events": events, "evidence_refs": [e["evidence_ref"] for e in events if e.get("evidence_ref")], "probe_meta": dict(p_meta)})
        return out

    def snapshot(self) -> dict:
        with self._lock:
            return {"running": self._server is not None and self._actual_port is not None, "bind_host": self._bind_host, "callback_host": self._callback_host, "port": self._actual_port, "tokens_issued": len(self._tokens), "total_valid_hits": self._total_valid_hits, "unknown_hits": self._unknown_hits, "isolation_rejections": self._isolation_rejections, "log_path": self._log_path, "external_provider": bool(self._provider_base), "external_started": bool(self._external_started), "provider_base": self._provider_base, "external_last_error": self._external_last_error}
