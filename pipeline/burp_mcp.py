"""Burp MCP 只读客户端。

Burp MCP 服务默认要求逐请求人工批准，因此仅封装读与查证操作，默认不发请求。
依赖 Burp 启用 MCP 服务（默认端口 9876）。
"""

import json
import os

import requests

DEFAULT_URL = os.environ.get("FX_BURP_MCP_URL", "http://127.0.0.1:9876/mcp")
TIMEOUT = 20


class BurpMcpError(RuntimeError):
    """MCP 调用失败。区分「连不上」和「Burp 那边拒绝了」两种情况。"""


class BurpMcp:
    """一次会话一个实例；内部维护 Mcp-Session-Id。"""

    def __init__(self, url=None):
        self.url = url or DEFAULT_URL
        self._http = requests.Session()
        self._session_id = None
        self._seq = 0
        self._headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }


    def _post(self, payload):
        headers = dict(self._headers)
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        try:
            response = self._http.post(self.url, json=payload, headers=headers,
                                       timeout=TIMEOUT)
        except requests.RequestException as exc:
            raise BurpMcpError("连不上 Burp MCP（%s）：%s"
                               % (self.url, type(exc).__name__)) from exc
        # 首次 initialize 的响应头里带会话 ID
        if self._session_id is None:
            self._session_id = (response.headers.get("Mcp-Session-Id")
                                or response.headers.get("mcp-session-id"))
        text = response.text
        # Streamable HTTP 可能用 SSE 帧包一层
        if text.lstrip().startswith("event:") or "\ndata:" in text:
            for line in text.split("\n"):
                if line.startswith("data:"):
                    text = line[5:].strip()
                    break
        # 通知（notifications/*）返回 202 且 body 为空是正常响应，仅带 id 的请求要求返回 JSON。
        if not text.strip():
            return {}
        try:
            return json.loads(text)
        except ValueError:
            raise BurpMcpError("MCP 返回非 JSON：%r" % text[:160]) from None

    def _rpc(self, method, params=None):
        self._seq += 1
        payload = {"jsonrpc": "2.0", "id": self._seq, "method": method}
        if params is not None:
            payload["params"] = params
        return self._post(payload)

    def connect(self):
        """initialize + notifications/initialized。重复调用安全。"""
        if self._session_id:
            return self
        result = self._rpc("initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "parallax", "version": "1.1"},
        })
        if "error" in result:
            raise BurpMcpError("initialize 失败：%s" % result["error"])
        # 通知没有 id，发完不检查结果
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return self

    def tools(self):
        self.connect()
        result = self._rpc("tools/list")
        return (result.get("result") or {}).get("tools") or []

    def call(self, name, arguments=None):
        """调一个工具，返回文本内容。失败抛 BurpMcpError。"""
        self.connect()
        result = self._rpc("tools/call", {"name": name,
                                          "arguments": arguments or {}})
        if "error" in result:
            raise BurpMcpError("%s 失败：%s" % (name, result["error"]))
        content = (result.get("result") or {}).get("content") or []
        parts = []
        for block in content:
            # 只取文本块；其它类型原样带出，不猜语义
            parts.append(str(block.get("text") if isinstance(block, dict) else block))
        return "\n".join(parts)


    def http_history(self, count=50, regex=None, offset=0):
        """读代理 HTTP 历史。regex 走 Burp 侧过滤，省带宽。"""
        # 分页工具要求必填 offset。
        off = 0 if not offset else int(offset)
        if regex:
            return self.call("get_proxy_http_history_regex",
                             {"regex": regex, "offset": off, "count": count})
        return self.call("get_proxy_http_history", {"offset": 0, "count": count} if not off else {"offset": off, "count": count})

    def websocket_history(self, count=50, regex=None, offset=0):
        off = 0 if not offset else int(offset)
        if regex:
            return self.call("get_proxy_websocket_history_regex",
                             {"regex": regex, "offset": off, "count": count})
        return self.call("get_proxy_websocket_history", {"offset": off, "count": count})

    def organizer(self, regex=None, count=50, offset=0):
        off = 0 if not offset else int(offset)
        if regex:
            return self.call("get_organizer_items_regex",
                             {"regex": regex, "offset": off, "count": count})
        return self.call("get_organizer_items", {"offset": off, "count": count})


    def ping(self):
        """返回 (ok, 说明)。给心跳或自检用，不抛异常。"""
        try:
            self.connect()
            names = [t.get("name") for t in self.tools()]
            return True, "burp-mcp 可用，%d 个工具" % len(names)
        except BurpMcpError as exc:
            return False, str(exc)
