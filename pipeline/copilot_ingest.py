#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""红队副驾驶同源流式摄取网关（Local HTTP/CONNECT 代理 + Burp MCP + HAR 监听）。

设计要点：
- 边缘 Scope 零落盘：非授权域 HTTP/CONNECT 流量直接透传或丢弃，0 字节写入队列与 rundir；
- 防自环与防 304：自动跳过带 X-Parallax-Shadow 头的自身影子请求；按需剥离 If-None-Match/If-Modified-Since；
- 多角色零配置自动聚类：识别 JWT claims（sub/role/team）与会话 Cookie 指纹，经 auth.register_derived_identity
  实时以 0o600 合入 l0_auth.json，落盘 live_traffic.jsonl 全量经 auth.redact() 脱敏；
- 人机挑战联动：检测到 CAPTCHA 响应标记 human_challenge_pending=True，待人类浏览器同端点 200 正常业务响应后自动解除。
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import os
import re
import select
import socket
import socketserver
import threading
import time
import urllib.parse

try:
    from . import auth, burp_mcp, contracts, resource_graph, state
except ImportError:
    import auth
    import burp_mcp
    import contracts
    import resource_graph
    import state

import guard         # noqa: E402
import http_common   # noqa: E402
import rate_breaker  # noqa: E402

SHADOW_HEADER = "X-Parallax-Shadow"
_SELF_SERVICE_PORTS = frozenset({11434, 11435})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_self_service_target(host: str, port: int | None) -> bool:
    h = str(host or "").strip().strip("[]").lower()
    try:
        p = int(port) if port is not None else None
    except (TypeError, ValueError):
        p = None
    return h in _LOOPBACK_HOSTS and p in _SELF_SERVICE_PORTS
_SKIP_REQ_HEADERS = frozenset({
    "proxy-connection", "proxy-authorization", "keep-alive",
    "transfer-encoding", "te", "trailers", "upgrade", "connection",
})
_CONDITIONAL_HEADERS = frozenset({"if-none-match", "if-modified-since"})
_STATIC_SKIP_EXT_RE = re.compile(
    r"\.(?:css|png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|map)$",
    re.I,
)
_SESSION_COOKIE_HINT_RE = re.compile(
    r"(?:session|sess|sid|auth|token|jwt|user|login|phpsessid|jsessionid|connect\.sid)",
    re.I,
)
_MAX_CAPTURE_BODY = 131_072


def _slug(val: str, max_len: int = 24) -> str:
    s = re.sub(r"[^a-z0-9_]+", "_", str(val or "").strip().lower()).strip("_")
    return (s[:max_len] or "user").strip("_") or "user"


def _decode_jwt_payload(token: str) -> dict | None:
    parts = str(token or "").strip().split(".")
    if len(parts) != 3:
        return None
    raw = http_common.b64url_decode_bytes(parts[1])
    if not raw:
        return None
    try:
        obj = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _extract_auth_credentials(req_headers: dict, resp_body: str = "") -> dict | None:
    """从同源已认证请求中提取 Bearer JWT 或会话 Cookie 指纹及可选 claims。"""
    hdrs_low = {str(k).lower(): str(v) for k, v in (req_headers or {}).items() if isinstance(k, str)}
    authz = hdrs_low.get("authorization", "").strip()
    if authz.lower().startswith("bearer "):
        tok = authz.split(None, 1)[1].strip()
        if len(tok) >= 12:
            pl = _decode_jwt_payload(tok) or {}
            sub = str(
                pl.get("sub") or pl.get("email") or pl.get("username")
                or pl.get("user_id") or pl.get("uid") or ""
            ).strip()
            role = str(pl.get("role") or pl.get("user_role") or "").strip().lower()
            team = str(pl.get("team") or pl.get("tenant") or pl.get("tenant_id") or pl.get("org") or "").strip()
            fp = hashlib.sha256(tok.encode("utf-8")).hexdigest()[:8]
            label = f"copilot_{_slug(sub.split('@', 1)[0])}" if sub else f"copilot_jwt_{fp}"
            claims = {}
            if role:
                claims["role"] = role
            if team:
                claims["team"] = team
            if sub:
                claims["sub"] = sub
            return {
                "kind": "bearer",
                "identity_id": label,
                "fingerprint": f"jwt:{fp}",
                "bearer": tok,
                "cookie": "",
                "claims": claims,
            }

    cookie_hdr = hdrs_low.get("cookie", "").strip()
    if cookie_hdr:
        pairs = []
        has_sess_name = False
        for seg in cookie_hdr.split(";"):
            if "=" not in seg:
                continue
            k, v = seg.split("=", 1)
            k = k.strip()
            v = v.strip()
            if not k or not v:
                continue
            pairs.append((k, v))
            if _SESSION_COOKIE_HINT_RE.search(k):
                has_sess_name = True
        if pairs and has_sess_name:
            norm_cookie = "; ".join(f"{k}={v}" for k, v in pairs)
            fp = hashlib.sha256(norm_cookie.encode("utf-8")).hexdigest()[:8]
            alias = ""
            team = ""
            role = ""
            # 若响应 JSON 自报当前登录用户字段，用于赋予可读别名
            if isinstance(resp_body, str) and resp_body.lstrip().startswith("{"):
                try:
                    jobj = json.loads(resp_body[:16384])
                except (ValueError, TypeError):
                    jobj = None
                if isinstance(jobj, dict):
                    src = jobj.get("user") if isinstance(jobj.get("user"), dict) else jobj
                    if isinstance(src, dict):
                        raw_u = src.get("username") or src.get("email") or src.get("login") or ""
                        if isinstance(raw_u, str) and raw_u.strip():
                            alias = _slug(raw_u.split("@", 1)[0])
                        r_val = src.get("role")
                        if isinstance(r_val, str) and r_val.strip():
                            role = r_val.strip().lower()
                        t_val = src.get("team") or src.get("tenant") or src.get("tenant_id")
                        if isinstance(t_val, str) and t_val.strip():
                            team = t_val.strip()
            label = f"copilot_{alias}_{fp[:4]}" if alias else f"copilot_sess_{fp}"
            claims = {}
            if role:
                claims["role"] = role
            if team:
                claims["team"] = team
            return {
                "kind": "cookie",
                "identity_id": label,
                "fingerprint": f"ck:{fp}",
                "bearer": "",
                "cookie": norm_cookie,
                "claims": claims,
            }
    return None


def _norm_template_and_ids(url: str, resp_body: str, resp_headers: dict) -> tuple[str, str, list[str]]:
    tpl = resource_graph._template_path(url)
    res_fam = resource_graph._resource_family_from_path(url)
    extracted: list[str] = []
    oid, _ = resource_graph.extract_object_id_from_response(resp_body, resp_headers, resource=res_fam)
    if oid:
        extracted.append(oid)
    # 亦提取路径段里的真实对象 ID
    for seg in resource_graph._norm_path_segments(url):
        if contracts.ID_SEG_RE.fullmatch(seg) and seg not in extracted:
            extracted.append(seg)
    return tpl, res_fam, extracted[:8]


def _redact_headers_for_log(headers: dict | None) -> dict:
    out = {}
    for k, v in (headers or {}).items():
        if not isinstance(k, str):
            continue
        kl = k.lower()
        if kl in ("authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key", "x-auth-token"):
            out[k] = "<redacted>"
        else:
            out[k] = str(auth.redact(str(v)))[:240]
    return out


class CopilotEventSink:
    """统一的同源流量标准化、去重聚类与 0o600 落盘接收器。"""

    def __init__(self, rundir: str, target_origin: str, scope_hosts: list[str], *,
                 scope_ports: list[int] | None = None, scope_wildcard: bool = False):
        self.rundir = rundir
        self.target_origin = contracts.url_origin(target_origin) or target_origin.rstrip("/")
        self.scope_hosts = list(scope_hosts or [])
        self.scope_ports = list(scope_ports) if scope_ports else None
        self.scope_wildcard = bool(scope_wildcard)
        self._lock = threading.Lock()
        self._known_actors: dict[str, str] = {}
        self.captured_count = 0
        self.skipped_out_of_scope = 0

    def in_scope(self, url: str) -> bool:
        try:
            ok, _reason = guard.check_scope_url(
                url,
                scope_hosts=self.scope_hosts,
                scope_ports=self.scope_ports,
                wildcard=self.scope_wildcard,
            )
            return bool(ok)
        except Exception:                                         # noqa: BLE001
            return False

    def host_port_in_scope(self, host: str, port: int) -> bool:
        try:
            ok, _reason = guard.check_scope_host_port(
                host, port,
                scope_hosts=self.scope_hosts,
                scope_ports=self.scope_ports,
                wildcard=self.scope_wildcard,
            )
            return bool(ok)
        except Exception:                                         # noqa: BLE001
            return False

    def _cluster_and_register_actor(self, req_headers: dict, resp_status: int, resp_body: str, url: str) -> str:
        if not (200 <= int(resp_status or 0) < 400):
            return ""
        cred = _extract_auth_credentials(req_headers, resp_body)
        if not cred:
            return ""
        fp = cred["fingerprint"]
        with self._lock:
            existing_id = self._known_actors.get(fp)
            if existing_id:
                return existing_id
            iid = cred["identity_id"]
            # 若已有同名但不同指纹的会话，追加短哈希区分避免覆盖
            if iid in self._known_actors.values():
                iid = f"{iid}_{fp.split(':', 1)[-1][:4]}"
        spec: dict = {
            "identity_id": iid,
            "origin": self.target_origin,
            "claims": cred["claims"],
        }
        if cred["bearer"]:
            spec["bearer"] = cred["bearer"]
        if cred["cookie"]:
            spec.setdefault("headers", {})["Cookie"] = cred["cookie"]
        try:
            auth.register_derived_identity(
                self.rundir,
                spec,
                target_origin=self.target_origin,
                reopen_blocked=False,
            )
        except Exception:                                         # noqa: BLE001
            return ""
        with self._lock:
            self._known_actors[fp] = iid
        return iid

    def ingest_exchange(
        self,
        *,
        method: str,
        url: str,
        req_headers: dict | None = None,
        req_body: str = "",
        status: int = 0,
        resp_headers: dict | None = None,
        resp_body: str = "",
        source: str = "copilot_proxy",
    ) -> dict | None:
        """处理单条 HTTP 往返；非授权 Scope 立即丢弃、0 字节落盘。"""
        if not url or not self.in_scope(url):
            with self._lock:
                self.skipped_out_of_scope += 1
            return None
        rh = dict(req_headers or {})
        if any(str(k).lower() == SHADOW_HEADER.lower() for k in rh):
            return None
        meth = str(method or "GET").upper()
        path = contracts.url_path(url)
        if _STATIC_SKIP_EXT_RE.search(path):
            return None
        st = int(status or 0)
        rsh = dict(resp_headers or {})
        rbody_txt = str(resp_body or "")[:_MAX_CAPTURE_BODY]
        qbody_txt = str(req_body or "")[:_MAX_CAPTURE_BODY]

        # 1. 自动识别与聚类多身份会话（明文凭据仅进 0o600 l0_auth.json）
        actor_id = self._cluster_and_register_actor(rh, st, rbody_txt, url)

        # 2. 提取脱敏请求体骨架与对象 ID
        req_ct = ""
        for k, v in rh.items():
            if isinstance(k, str) and k.lower() == "content-type":
                req_ct = str(v)
                break
        body_skeleton = None
        if qbody_txt.strip() and "json" in req_ct.lower():
            try:
                parsed_req = json.loads(qbody_txt)
                if isinstance(parsed_req, (dict, list)):
                    body_skeleton = contracts.build_body_skeleton(parsed_req)
            except (ValueError, TypeError):
                body_skeleton = None

        tpl, res_fam, extracted_ids = _norm_template_and_ids(url, rbody_txt, rsh)
        # 3. 人机挑战感知与人工过盾自动恢复
        def_sig = rate_breaker.classify_defense_signal(st, rsh, rbody_txt)
        hc_pending = bool(def_sig.get("human_challenge_required") or def_sig.get("kind") == "human_challenge")
        if hc_pending:
            cur_g = rate_breaker.current_run_guard()
            if cur_g is not None:
                cur_g.record_response(url, st, rsh, rbody_txt)
        elif 200 <= st < 300:
            cur_g = rate_breaker.current_run_guard()
            if cur_g is not None and hasattr(cur_g, "clear_human_challenge"):
                cur_g.clear_human_challenge(url)

        # 4. 登记实时对象归属绑定到 resource_graph.json（仅对含明确 ID 的 2xx 业务响应）
        if 200 <= st < 300 and res_fam and extracted_ids:
            for oid in extracted_ids[:2]:
                resource_graph.register_live_binding(
                    self.rundir,
                    resource=res_fam,
                    object_id=oid,
                    owner_identity=actor_id if meth == "POST" else "",
                    created_by_test=False,
                    source_ref=source,
                    endpoint=url.split("?", 1)[0],
                )

        # 5. 写入脱敏 live_traffic.jsonl（绝不写明文 Authorization/Cookie）
        rec = {
            "source": source,
            "method": meth,
            "url": str(auth.redact(url))[:600],
            "norm_endpoint_key": f"{meth} {tpl}",
            "resource_family": res_fam,
            "actor_fingerprint": actor_id or "anonymous",
            "status": st,
            "req_content_type": req_ct[:120],
            "redacted_headers": _redact_headers_for_log(rh),
            "body_skeleton": body_skeleton,
            "extracted_ids": extracted_ids,
            "human_challenge_pending": hc_pending,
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

    def __init__(self, sink: CopilotEventSink, *, host: str = "127.0.0.1", port: int = 8088,
                 upstream_proxy: str | None = None):
        self.sink = sink
        self.host = host
        self.port = int(port)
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
                    data = s.recv(16384)
                    if not data:
                        return
                    dst = remote if s is client_sock else client_sock
                    dst.sendall(data)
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
                    try:
                        p = int(p_s)
                    except ValueError:
                        self.send_error(400)
                        return
                else:
                    h, p = target, 443
                h = h.strip("[]")
                if _is_self_service_target(h, p):
                    self.send_error(403, "Forbidden: self-service port protected")
                    return
                # 无论是授权还是非授权域，CONNECT 默认原始盲隧道透传（非 Scope 绝不记录/解密/落盘）
                if not proxy_self.sink.host_port_in_scope(h, p):
                    with proxy_self.sink._lock:
                        proxy_self.sink.skipped_out_of_scope += 1
                proxy_self._tunnel_tcp(self.connection, h, p)

            def _handle_http(self):
                raw_path = self.path
                if raw_path.startswith(("http://", "https://")):
                    full_url = raw_path
                else:
                    host_hdr = self.headers.get("Host") or ""
                    full_url = f"http://{host_hdr}{raw_path}"
                sp = urllib.parse.urlsplit(full_url)
                if not sp.hostname:
                    self.send_error(400)
                    return
                port = sp.port or (443 if sp.scheme == "https" else 80)
                if _is_self_service_target(sp.hostname, port):
                    self.send_error(403, "Forbidden: self-service port protected")
                    return
                length = int(self.headers.get("Content-Length") or "0")
                req_body = self.rfile.read(length) if length > 0 else b""
                req_hdrs = {k: v for k, v in self.headers.items()}
                in_sc = proxy_self.sink.in_scope(full_url)

                fwd_hdrs = {
                    k: v for k, v in req_hdrs.items()
                    if k.lower() not in _SKIP_REQ_HEADERS
                    and (not in_sc or k.lower() not in _CONDITIONAL_HEADERS)
                }
                fwd_hdrs["Connection"] = "close"

                conn = None
                try:
                    if proxy_self.upstream_proxy:
                        up = urllib.parse.urlsplit(proxy_self.upstream_proxy)
                        conn = http.client.HTTPConnection(up.hostname or "127.0.0.1", up.port or 8080, timeout=20)
                        conn.request(self.command, full_url, body=req_body, headers=fwd_hdrs)
                    else:
                        cls = http.client.HTTPSConnection if sp.scheme == "https" else http.client.HTTPConnection
                        target_path = urllib.parse.urlunsplit(("", "", sp.path or "/", sp.query, ""))
                        conn = cls(sp.hostname, port, timeout=20)
                        conn.request(self.command, target_path, body=req_body, headers=fwd_hdrs)
                    resp = conn.getresponse()
                    rbody = resp.read()
                    rhdrs = dict(resp.getheaders())
                    status = resp.status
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
                            method=self.command,
                            url=full_url,
                            req_headers=req_hdrs,
                            req_body=req_body.decode("utf-8", errors="ignore"),
                            status=status,
                            resp_headers=rhdrs,
                            resp_body=rbody.decode("utf-8", errors="ignore"),
                            source="copilot_proxy",
                        )
                    except Exception:                             # noqa: BLE001
                        pass
                else:
                    with proxy_self.sink._lock:
                        proxy_self.sink.skipped_out_of_scope += 1

                self.send_response(status)
                for hk, hv in rhdrs.items():
                    if hk.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(rbody)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(rbody)

            do_GET = _handle_http
            do_POST = _handle_http
            do_PUT = _handle_http
            do_PATCH = _handle_http
            do_DELETE = _handle_http
            do_HEAD = _handle_http
            do_OPTIONS = _handle_http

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


def _parse_raw_http_block(raw_req: str, raw_resp: str = "") -> tuple[str, str, dict, str, int, dict, str]:
    """容错解析 Burp MCP 返回的原始 HTTP 请求/响应文本。"""
    req_lines = str(raw_req or "").replace("\r\n", "\n").split("\n")
    method, url, req_hdrs, req_body = "GET", "", {}, ""
    if req_lines:
        parts = req_lines[0].strip().split()
        if len(parts) >= 2:
            method, url = parts[0].upper(), parts[1]
        split_i = len(req_lines)
        for i in range(1, len(req_lines)):
            if not req_lines[i].strip():
                split_i = i
                break
            if ":" in req_lines[i]:
                k, v = req_lines[i].split(":", 1)
                req_hdrs[k.strip()] = v.strip()
        req_body = "\n".join(req_lines[split_i + 1:])
        if url and not url.startswith(("http://", "https://")):
            host_v = next((v for k, v in req_hdrs.items() if k.lower() == "host"), "")
            if host_v:
                url = f"http://{host_v}{url}"
    status, resp_hdrs, resp_body = 0, {}, ""
    resp_lines = str(raw_resp or "").replace("\r\n", "\n").split("\n")
    if resp_lines and resp_lines[0].startswith("HTTP/"):
        parts = resp_lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
        split_i = len(resp_lines)
        for i in range(1, len(resp_lines)):
            if not resp_lines[i].strip():
                split_i = i
                break
            if ":" in resp_lines[i]:
                k, v = resp_lines[i].split(":", 1)
                resp_hdrs[k.strip()] = v.strip()
        resp_body = "\n".join(resp_lines[split_i + 1:])
    return method, url, req_hdrs, req_body, status, resp_hdrs, resp_body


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
        items = []
        if isinstance(raw, str) and raw.strip():
            # 支持 JSON 数组/对象或逐行 JSON 帧
            s = raw.strip()
            if s.startswith(("[", "{")):
                try:
                    parsed = json.loads(s)
                    if isinstance(parsed, list):
                        items = parsed
                    elif isinstance(parsed, dict):
                        items = parsed.get("items") or parsed.get("entries") or [parsed]
                except (ValueError, TypeError):
                    items = []
            if not items:
                for line in s.splitlines():
                    ln = line.strip()
                    if ln.startswith("{"):
                        try:
                            obj = json.loads(ln)
                            if isinstance(obj, dict):
                                items.append(obj)
                        except (ValueError, TypeError):
                            continue
        ingested = 0
        for item in items:
            self.offset += 1
            if not isinstance(item, dict):
                continue
            m, u, rh, rb, st, rsh, rsb = _parse_raw_http_block(
                item.get("request") or "", item.get("response") or ""
            )
            if not u and isinstance(item.get("url"), str):
                u = item["url"]
                m = str(item.get("method") or m or "GET").upper()
                st = int(item.get("status") or st or 0)
            if u and self.sink.ingest_exchange(
                method=m, url=u, req_headers=rh, req_body=rb,
                status=st, resp_headers=rsh, resp_body=rsb,
                source="burp_mcp",
            ):
                ingested += 1
        return ingested


class HarDirectoryWatcher:
    """增量监听目录中的 .har 文件，过滤非 Scope 流量后合入 live_traffic.jsonl。"""

    def __init__(self, sink: CopilotEventSink, watch_dir: str):
        self.sink = sink
        self.watch_dir = os.path.abspath(watch_dir)
        self._seen_files: dict[str, int] = {}

    def poll_once(self) -> int:
        if not os.path.isdir(self.watch_dir):
            return 0
        ingested = 0
        for fn in sorted(os.listdir(self.watch_dir)):
            if not fn.lower().endswith(".har"):
                continue
            full = os.path.join(self.watch_dir, fn)
            if not os.path.isfile(full):
                continue
            try:
                sz = os.path.getsize(full)
            except OSError:
                continue
            prev_n = self._seen_files.get(full, 0)
            if sz == 0:
                continue
            try:
                with open(full, encoding="utf-8", errors="replace") as fh:
                    doc = json.load(fh)
            except (OSError, ValueError, TypeError):
                continue
            entries = ((doc.get("log") or {}).get("entries") if isinstance(doc, dict) and isinstance(doc.get("log"), dict) else None)
            if not isinstance(entries, list) or len(entries) <= prev_n:
                continue
            for entry in entries[prev_n:]:
                if not isinstance(entry, dict):
                    continue
                req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
                resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
                rh = {h.get("name", ""): h.get("value", "") for h in (req.get("headers") or ()) if isinstance(h, dict) and h.get("name")}
                rsh = {h.get("name", ""): h.get("value", "") for h in (resp.get("headers") or ()) if isinstance(h, dict) and h.get("name")}
                pd = req.get("postData") if isinstance(req.get("postData"), dict) else {}
                rc = resp.get("content") if isinstance(resp.get("content"), dict) else {}
                if self.sink.ingest_exchange(
                    method=str(req.get("method") or "GET"),
                    url=str(req.get("url") or ""),
                    req_headers=rh,
                    req_body=str(pd.get("text") or ""),
                    status=int(resp.get("status") or 0),
                    resp_headers=rsh,
                    resp_body=str(rc.get("text") or ""),
                    source="watch_har",
                ):
                    ingested += 1
            self._seen_files[full] = len(entries)
        return ingested
