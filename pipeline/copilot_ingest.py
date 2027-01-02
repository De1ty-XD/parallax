#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""红队副驾驶同源流式摄取网关（Local HTTP/CONNECT 代理 + Burp MCP + HAR 监听）。"""
from __future__ import annotations

import hashlib, http.client, http.server, json, os, re, select, socket, socketserver, threading, urllib.parse

try:
    from . import auth, burp_mcp, contracts, resource_graph, state
except ImportError:
    import auth, burp_mcp, contracts, resource_graph, state  # type: ignore[no-redef]

import guard, http_common, rate_breaker  # noqa: E402

SHADOW_HEADER = "X-Parallax-Shadow"
_SELF_SERVICE_PORTS = frozenset({11434, 11435})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SKIP_REQ_HEADERS = frozenset({"proxy-connection", "proxy-authorization", "keep-alive", "transfer-encoding", "te", "trailers", "upgrade", "connection"})
_CONDITIONAL_HEADERS = frozenset({"if-none-match", "if-modified-since"})
_SENSITIVE_LOG_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key", "x-auth-token"})
_STATIC_SKIP_EXT_RE = re.compile(r"\.(?:css|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|map)$", re.I)
_SESSION_COOKIE_HINT_RE = re.compile(r"(?:session|sess|sid|auth|token|jwt|user|login|phpsessid|jsessionid|connect\.sid)", re.I)
_MAX_CAPTURE_BODY = 131_072

def _is_self_service_target(host: str, port: int | None) -> bool:
    h = str(host or "").strip().strip("[]").lower()
    try:
        p = int(port) if port is not None else None
    except (TypeError, ValueError):
        p = None
    return h in _LOOPBACK_HOSTS and p in _SELF_SERVICE_PORTS

def _slug(val: str, max_len: int = 24) -> str:
    s = re.sub(r"[^a-z0-9_]+", "_", str(val or "").strip().lower()).strip("_")
    return (s[:max_len] or "user").strip("_") or "user"

def _extract_auth_credentials(req_headers: dict, resp_body: str = "") -> dict | None:
    """从同源已认证请求中提取 Bearer JWT 或会话 Cookie 指纹及可选 claims。"""
    hdrs_low = {str(k).lower(): str(v) for k, v in (req_headers or {}).items() if isinstance(k, str)}
    authz = hdrs_low.get("authorization", "").strip()
    if authz.lower().startswith("bearer ") and len(tok := authz.split(None, 1)[1].strip()) >= 12:
        parts = tok.split(".")
        pl = (http_common.b64url_decode_json_dict(parts[1]) if len(parts) == 3 else None) or {}
        sub = str(pl.get("sub") or pl.get("email") or pl.get("username") or pl.get("user_id") or pl.get("uid") or "").strip()
        role = str(pl.get("role") or pl.get("user_role") or "").strip().lower()
        team = str(pl.get("team") or pl.get("tenant") or pl.get("tenant_id") or pl.get("org") or "").strip()
        fp = hashlib.sha256(tok.encode("utf-8")).hexdigest()[:8]
        label = f"copilot_{_slug(sub.split('@', 1)[0])}" if sub else f"copilot_jwt_{fp}"
        claims = {k: v for k, v in (("role", role), ("team", team), ("sub", sub)) if v}
        return {"kind": "bearer", "identity_id": label, "fingerprint": f"jwt:{fp}", "bearer": tok, "cookie": "", "claims": claims}

    if not (cookie_hdr := hdrs_low.get("cookie", "").strip()):
        return None
    pairs, has_sess = [], False
    for seg in cookie_hdr.split(";"):
        if "=" in seg:
            k, v = (x.strip() for x in seg.split("=", 1))
            if k and v:
                pairs.append((k, v))
                has_sess = has_sess or bool(_SESSION_COOKIE_HINT_RE.search(k))
    if not (pairs and has_sess):
        return None
    norm_cookie = "; ".join(f"{k}={v}" for k, v in pairs)
    fp = hashlib.sha256(norm_cookie.encode("utf-8")).hexdigest()[:8]
    alias, role, team = "", "", ""
    if isinstance(resp_body, str) and resp_body.lstrip().startswith("{"):
        try:
            jobj = json.loads(resp_body[:16384])
        except (ValueError, TypeError):
            jobj = None
        src = (jobj.get("user") if isinstance(jobj.get("user"), dict) else jobj) if isinstance(jobj, dict) else None
        if isinstance(src, dict):
            if isinstance(raw_u := (src.get("username") or src.get("email") or src.get("login") or ""), str) and raw_u.strip():
                alias = _slug(raw_u.split("@", 1)[0])
            if isinstance(src.get("role"), str) and src["role"].strip():
                role = src["role"].strip().lower()
            if isinstance(t_val := (src.get("team") or src.get("tenant") or src.get("tenant_id")), str) and t_val.strip():
                team = t_val.strip()
    label = f"copilot_{alias}_{fp[:4]}" if alias else f"copilot_sess_{fp}"
    return {"kind": "cookie", "identity_id": label, "fingerprint": f"ck:{fp}", "bearer": "", "cookie": norm_cookie, "claims": {k: v for k, v in (("role", role), ("team", team)) if v}}

def _norm_template_and_ids(url: str, resp_body: str, resp_headers: dict) -> tuple[str, str, list[str]]:
    tpl, res_fam = resource_graph._template_path(url), resource_graph._resource_family_from_path(url)
    oid, _ = resource_graph.extract_object_id_from_response(resp_body, resp_headers, resource=res_fam)
    extracted = [oid] if oid else []
    for seg in resource_graph._norm_path_segments(url):
        if contracts.ID_SEG_RE.fullmatch(seg) and seg not in extracted:
            extracted.append(seg)
    return tpl, res_fam, extracted[:8]

def _redact_headers_for_log(headers: dict | None) -> dict:
    return {k: ("<redacted>" if k.lower() in _SENSITIVE_LOG_HEADERS else str(auth.redact(str(v)))[:240]) for k, v in (headers or {}).items() if isinstance(k, str)}


class CopilotEventSink:
    """统一的同源流量标准化、去重聚类与 0o600 落盘接收器。"""

    def __init__(self, rundir: str, target_origin: str, scope_hosts: list[str], *, scope_ports: list[int] | None = None, scope_wildcard: bool = False):
        self.rundir, self.target_origin = rundir, (contracts.url_origin(target_origin) or target_origin.rstrip("/"))
        self.scope_hosts, self.scope_ports, self.scope_wildcard = list(scope_hosts or []), (list(scope_ports) if scope_ports else None), bool(scope_wildcard)
        self._lock, self._known_actors = threading.Lock(), {}
        self.captured_count = self.skipped_out_of_scope = 0

    def _guard_ok(self, fn, *args) -> bool:
        try:
            return bool(fn(*args, scope_hosts=self.scope_hosts, scope_ports=self.scope_ports, wildcard=self.scope_wildcard)[0])
        except Exception:                                         # noqa: BLE001
            return False

    def in_scope(self, url: str) -> bool:
        return self._guard_ok(guard.check_scope_url, url)

    def host_port_in_scope(self, host: str, port: int) -> bool:
        return self._guard_ok(guard.check_scope_host_port, host, port)

    def _cluster_and_register_actor(self, req_headers: dict, resp_status: int, resp_body: str) -> str:
        if not (200 <= int(resp_status or 0) < 400) or not (cred := _extract_auth_credentials(req_headers, resp_body)):
            return ""
        fp = cred["fingerprint"]
        with self._lock:
            if existing := self._known_actors.get(fp):
                return existing
            iid = cred["identity_id"]
            if iid in self._known_actors.values():
                iid = f"{iid}_{fp.split(':', 1)[-1][:4]}"
        spec: dict = {"identity_id": iid, "origin": self.target_origin, "claims": cred["claims"]}
        if cred["bearer"]:
            spec["bearer"] = cred["bearer"]
        if cred["cookie"]:
            spec["headers"] = {"Cookie": cred["cookie"]}
        try:
            auth.register_derived_identity(self.rundir, spec, target_origin=self.target_origin, reopen_blocked=False)
        except Exception:                                         # noqa: BLE001
            return ""
        with self._lock:
            self._known_actors[fp] = iid
        return iid

    def ingest_exchange(self, *, method: str, url: str, req_headers: dict | None = None, req_body: str = "",
                        status: int = 0, resp_headers: dict | None = None, resp_body: str = "", source: str = "copilot_proxy") -> dict | None:
        if not url or not self.in_scope(url):
            with self._lock:
                self.skipped_out_of_scope += 1
            return None
        rh = dict(req_headers or {})
        if any(str(k).lower() == SHADOW_HEADER.lower() for k in rh) or _STATIC_SKIP_EXT_RE.search(contracts.url_path(url)):
            return None
        meth, st, rsh = str(method or "GET").upper(), int(status or 0), dict(resp_headers or {})
        rbody_txt, qbody_txt = str(resp_body or "")[:_MAX_CAPTURE_BODY], str(req_body or "")[:_MAX_CAPTURE_BODY]
        actor_id = self._cluster_and_register_actor(rh, st, rbody_txt)
        req_ct = next((str(v) for k, v in rh.items() if isinstance(k, str) and k.lower() == "content-type"), "")
        body_skeleton = None
        if qbody_txt.strip() and "json" in req_ct.lower():
            try:
                if isinstance(parsed_req := json.loads(qbody_txt), (dict, list)):
                    body_skeleton = contracts.build_body_skeleton(parsed_req)
            except (ValueError, TypeError):
                pass

        tpl, res_fam, extracted_ids = _norm_template_and_ids(url, rbody_txt, rsh)
        def_sig = rate_breaker.classify_defense_signal(st, rsh, rbody_txt)
        hc_pending = bool(def_sig.get("human_challenge_required") or def_sig.get("kind") == "human_challenge")
        cur_g = rate_breaker.current_run_guard()
        if hc_pending and cur_g is not None:
            cur_g.record_response(url, st, rsh, rbody_txt)
        elif 200 <= st < 300 and cur_g is not None and hasattr(cur_g, "clear_human_challenge"):
            cur_g.clear_human_challenge(url)
        if 200 <= st < 300 and res_fam and extracted_ids:
            for oid in extracted_ids[:2]:
                resource_graph.register_live_binding(self.rundir, resource=res_fam, object_id=oid, owner_identity=(actor_id if meth == "POST" else ""), created_by_test=False, source_ref=source, endpoint=url.split("?", 1)[0])

        rec = {
            "source": source, "method": meth, "url": str(auth.redact(url))[:600], "norm_endpoint_key": f"{meth} {tpl}",
            "resource_family": res_fam, "actor_fingerprint": actor_id or "anonymous", "status": st, "req_content_type": req_ct[:120],
            "redacted_headers": _redact_headers_for_log(rh), "body_skeleton": body_skeleton, "extracted_ids": extracted_ids, "human_challenge_pending": hc_pending,
        }
        res = state.append_live_traffic(self.rundir, rec)
        if res.get("ok"):
            rec["seq"] = res["seq"]
            with self._lock:
                self.captured_count += 1
        return rec

    def known_actors(self) -> list[str]:
        with self._lock:
            return sorted(set(self._known_actors.values()))


class _ThreadingProxyServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class LocalCopilotProxy:
    """轻量本地 HTTP/CONNECT 伴随代理（默认仅绑 127.0.0.1），支持可选上游代理串联 Burp。"""

    def __init__(self, sink: CopilotEventSink, *, host: str = "127.0.0.1", port: int = 8088, upstream_proxy: str | None = None):
        self.sink, self.host, self.port = sink, host, int(port)
        self.upstream_proxy = str(upstream_proxy or "").strip() or None
        self._server: _ThreadingProxyServer | None = None
        self._thread: threading.Thread | None = None

    def _tunnel_tcp(self, client_sock, host: str, port: int) -> None:
        remote = None
        try:
            remote = socket.create_connection((host, port), timeout=10)
            client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            sockets = [client_sock, remote]
            while True:
                rlist, _, xlist = select.select(sockets, [], sockets, 30.0)
                if xlist or not rlist:
                    break
                for s in rlist:
                    if not (data := s.recv(16384)):
                        return
                    (remote if s is client_sock else client_sock).sendall(data)
        except OSError:
            pass
        finally:
            if remote is not None:
                try:
                    remote.close()
                except OSError:
                    pass

    def start(self) -> tuple[str, int]:
        proxy_self = self

        class ProxyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_CONNECT(self):
                target = self.path.strip()
                if ":" in target:
                    h, p_s = target.rsplit(":", 1)
                    if not p_s.isdigit():
                        return self.send_error(400)
                    p = int(p_s)
                else:
                    h, p = target, 443
                h = h.strip("[]")
                if _is_self_service_target(h, p):
                    return self.send_error(403, "Forbidden: self-service port protected")
                if not proxy_self.sink.host_port_in_scope(h, p):
                    with proxy_self.sink._lock:
                        proxy_self.sink.skipped_out_of_scope += 1
                proxy_self._tunnel_tcp(self.connection, h, p)

            def _handle_http(self):
                full_url = self.path if self.path.startswith(("http://", "https://")) else f"http://{self.headers.get('Host') or ''}{self.path}"
                sp = urllib.parse.urlsplit(full_url)
                if not sp.hostname:
                    return self.send_error(400)
                port = sp.port or (443 if sp.scheme == "https" else 80)
                if _is_self_service_target(sp.hostname, port):
                    return self.send_error(403, "Forbidden: self-service port protected")
                length = int(self.headers.get("Content-Length") or "0")
                req_body = self.rfile.read(length) if length > 0 else b""
                req_hdrs = dict(self.headers.items())
                in_sc = proxy_self.sink.in_scope(full_url)
                fwd_hdrs = {k: v for k, v in req_hdrs.items() if k.lower() not in _SKIP_REQ_HEADERS and (not in_sc or k.lower() not in _CONDITIONAL_HEADERS)}
                fwd_hdrs["Connection"] = "close"

                conn = None
                try:
                    if proxy_self.upstream_proxy:
                        up = urllib.parse.urlsplit(proxy_self.upstream_proxy)
                        conn = http.client.HTTPConnection(up.hostname or "127.0.0.1", up.port or 8080, timeout=20)
                        conn.request(self.command, full_url, body=req_body, headers=fwd_hdrs)
                    else:
                        conn = (http.client.HTTPSConnection if sp.scheme == "https" else http.client.HTTPConnection)(sp.hostname, port, timeout=20)
                        conn.request(self.command, urllib.parse.urlunsplit(("", "", sp.path or "/", sp.query, "")), body=req_body, headers=fwd_hdrs)
                    resp = conn.getresponse()
                    rbody, rhdrs, status = resp.read(), dict(resp.getheaders()), resp.status
                except Exception as exc:                          # noqa: BLE001
                    msg = f"proxy_upstream_error: {type(exc).__name__}".encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                    return
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:                         # noqa: BLE001
                            pass

                if in_sc:
                    try:
                        proxy_self.sink.ingest_exchange(
                            method=self.command, url=full_url, req_headers=req_hdrs, req_body=req_body.decode("utf-8", errors="ignore"),
                            status=status, resp_headers=rhdrs, resp_body=rbody.decode("utf-8", errors="ignore"), source="copilot_proxy",
                        )
                    except Exception:                             # noqa: BLE001
                        pass
                else:
                    with proxy_self.sink._lock:
                        proxy_self.sink.skipped_out_of_scope += 1

                self.send_response(status)
                for hk, hv in rhdrs.items():
                    if hk.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(rbody)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(rbody)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle_http

        self._server = _ThreadingProxyServer((self.host, self.port), ProxyHandler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.host, self.port

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:                                     # noqa: BLE001
                pass
            self._server = None

def _split_http_msg(raw: str) -> tuple[str, dict, str]:
    lines = str(raw or "").replace("\r\n", "\n").split("\n")
    if not lines:
        return "", {}, ""
    hdrs, split_i = {}, len(lines)
    for i in range(1, len(lines)):
        if not lines[i].strip():
            split_i = i
            break
        if ":" in lines[i]:
            k, v = lines[i].split(":", 1)
            hdrs[k.strip()] = v.strip()
    return lines[0].strip(), hdrs, "\n".join(lines[split_i + 1:])

def _parse_raw_http_block(raw_req: str, raw_resp: str = "") -> tuple[str, str, dict, str, int, dict, str]:
    req_first, req_hdrs, req_body = _split_http_msg(raw_req)
    parts = req_first.split()
    method, url = (parts[0].upper(), parts[1]) if len(parts) >= 2 else ("GET", "")
    if url and not url.startswith(("http://", "https://")) and (host_v := next((v for k, v in req_hdrs.items() if k.lower() == "host"), "")):
        url = f"http://{host_v}{url}"
    resp_first, resp_hdrs, resp_body = _split_http_msg(raw_resp)
    rparts = resp_first.split() if resp_first.startswith("HTTP/") else []
    return method, url, req_hdrs, req_body, (int(rparts[1]) if len(rparts) >= 2 and rparts[1].isdigit() else 0), resp_hdrs, resp_body


class BurpMcpIngestor:
    """正式接线 pipeline/burp_mcp.py 的增量只读代理历史摄取器。"""

    def __init__(self, sink: CopilotEventSink, *, url: str | None = None, client=None):
        self.sink = sink
        self.client = client if client is not None else burp_mcp.BurpMcp(url=url)
        self.offset = 0

    def poll_once(self, *, count: int = 50) -> int:
        try:
            raw = self.client.http_history(count=count, offset=self.offset)
        except Exception:                                         # noqa: BLE001
            return 0
        items: list = []
        if isinstance(raw, str) and (s := raw.strip()):
            if s.startswith(("[", "{")):
                try:
                    p = json.loads(s)
                    items = p if isinstance(p, list) else ((p.get("items") or p.get("entries") or [p]) if isinstance(p, dict) else [])
                except (ValueError, TypeError):
                    items = []
            for line in (() if items else s.splitlines()):
                if (ln := line.strip()).startswith("{"):
                    try:
                        if isinstance(obj := json.loads(ln), dict):
                            items.append(obj)
                    except (ValueError, TypeError):
                        continue
        ingested = 0
        for item in items:
            self.offset += 1
            if not isinstance(item, dict):
                continue
            m, u, rh, rb, st, rsh, rsb = _parse_raw_http_block(item.get("request") or "", item.get("response") or "")
            if not u and isinstance(item.get("url"), str):
                u, m, st = item["url"], str(item.get("method") or m or "GET").upper(), int(item.get("status") or st or 0)
            if u and self.sink.ingest_exchange(method=m, url=u, req_headers=rh, req_body=rb, status=st, resp_headers=rsh, resp_body=rsb, source="burp_mcp"):
                ingested += 1
        return ingested


class HarDirectoryWatcher:
    """增量监听目录中的 .har 文件，过滤非 Scope 流量后合入 live_traffic.jsonl。"""

    def __init__(self, sink: CopilotEventSink, watch_dir: str):
        self.sink, self.watch_dir = sink, os.path.abspath(watch_dir)
        self._seen_files: dict[str, int] = {}

    def poll_once(self) -> int:
        if not os.path.isdir(self.watch_dir):
            return 0
        ingested = 0
        for fn in sorted(os.listdir(self.watch_dir)):
            full = os.path.join(self.watch_dir, fn)
            if not fn.lower().endswith(".har") or not os.path.isfile(full):
                continue
            try:
                if os.path.getsize(full) == 0:
                    continue
                with open(full, encoding="utf-8", errors="replace") as fh:
                    doc = json.load(fh)
            except (OSError, ValueError, TypeError):
                continue
            entries = doc.get("log", {}).get("entries") if isinstance(doc, dict) and isinstance(doc.get("log"), dict) else None
            prev_n = self._seen_files.get(full, 0)
            if not isinstance(entries, list) or len(entries) <= prev_n:
                continue
            for entry in entries[prev_n:]:
                if not isinstance(entry, dict):
                    continue
                req, resp = (entry.get("request") if isinstance(entry.get("request"), dict) else {}), (entry.get("response") if isinstance(entry.get("response"), dict) else {})
                _hdr_map = lambda hs: {h.get("name", ""): h.get("value", "") for h in (hs or ()) if isinstance(h, dict) and h.get("name")}  # noqa: E731
                pd, rc = (req.get("postData") if isinstance(req.get("postData"), dict) else {}), (resp.get("content") if isinstance(resp.get("content"), dict) else {})
                if self.sink.ingest_exchange(method=str(req.get("method") or "GET"), url=str(req.get("url") or ""), req_headers=_hdr_map(req.get("headers")), req_body=str(pd.get("text") or ""), status=int(resp.get("status") or 0), resp_headers=_hdr_map(resp.get("headers")), resp_body=str(rc.get("text") or ""), source="watch_har"):
                    ingested += 1
            self._seen_files[full] = len(entries)
        return ingested
