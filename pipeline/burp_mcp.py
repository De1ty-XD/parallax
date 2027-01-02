"""Burp MCP 只读客户端（默认端口 9876，仅封装只读查询操作）。"""
import json, os, requests

DEFAULT_URL = os.environ.get("FX_BURP_MCP_URL", "http://127.0.0.1:9876/mcp")
TIMEOUT = 20


class BurpMcpError(RuntimeError):
    """MCP 调用失败（区分连接异常与服务端拒绝）。"""


class BurpMcp:
    """一次会话一个实例；内部维护 Mcp-Session-Id。"""

    def __init__(self, url=None):
        self.url = url or DEFAULT_URL
        self._http = requests.Session()
        self._session_id = None
        self._seq = 0
        self._headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

    def _post(self, payload):
        headers = {**self._headers, **({"Mcp-Session-Id": self._session_id} if self._session_id else {})}
        try:
            resp = self._http.post(self.url, json=payload, headers=headers, timeout=TIMEOUT)
        except requests.RequestException as exc:
            raise BurpMcpError("连不上 Burp MCP（%s）：%s" % (self.url, type(exc).__name__)) from exc
        if self._session_id is None:
            self._session_id = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
        text = resp.text
        if text.lstrip().startswith("event:") or "\ndata:" in text:
            for line in text.split("\n"):
                if line.startswith("data:"):
                    text = line[5:].strip()
                    break
        if not text.strip():
            return {}
        try:
            return json.loads(text)
        except ValueError:
            raise BurpMcpError("MCP 返回非 JSON：%r" % text[:160]) from None

    def _rpc(self, method, params=None):
        self._seq += 1
        return self._post({"jsonrpc": "2.0", "id": self._seq, "method": method, **({"params": params} if params is not None else {})})

    def connect(self):
        if self._session_id:
            return self
        res = self._rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "parallax", "version": "1.1"}})
        if "error" in res:
            raise BurpMcpError("initialize 失败：%s" % res["error"])
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return self

    def tools(self):
        self.connect()
        return (self._rpc("tools/list").get("result") or {}).get("tools") or []

    def call(self, name, arguments=None):
        self.connect()
        res = self._rpc("tools/call", {"name": name, "arguments": arguments or {}})
        if "error" in res:
            raise BurpMcpError("%s 失败：%s" % (name, res["error"]))
        return "\n".join(str(b.get("text") if isinstance(b, dict) else b) for b in ((res.get("result") or {}).get("content") or []))

    def _paged(self, base, count=50, regex=None, offset=0):
        args = {"offset": 0, "count": count} if not offset else {"offset": int(offset), "count": count}
        if regex:
            args["regex"] = regex
        return self.call(f"{base}_regex" if regex else base, args)

    def http_history(self, count=50, regex=None, offset=0):
        return self._paged("get_proxy_http_history", count, regex, offset)

    def websocket_history(self, count=50, regex=None, offset=0):
        return self._paged("get_proxy_websocket_history", count, regex, offset)

    def organizer(self, regex=None, count=50, offset=0):
        return self._paged("get_organizer_items", count, regex, offset)

    def ping(self):
        try:
            self.connect()
            return True, "burp-mcp 可用，%d 个工具" % len([t.get("name") for t in self.tools()])
        except BurpMcpError as exc:
            return False, str(exc)
