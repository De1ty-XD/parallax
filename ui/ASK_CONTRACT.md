# ask 模式接口契约

## CLI
mvp/ask.py "问题"                 # 人读文本
mvp/ask.py "问题" --json          # 机器读 JSON

## JSON 输出结构
{
  "question": "...",
  "answer": "...",                # markdown 文本
  "tool_calls": [                 # 本次为回答问题调了哪些工具
    {"tool": "cve_lookup", "args": {...}, "ok": true, "summary": "nginx 1.18.0 → 6 条 CVE"}
  ],
  "evidence": [
    {"kind": "cve", "ref": "CVE-2021-23017"},
    {"kind": "kb",  "ref": "knowledge/payloads-.../SQL Injection/README.md"},
    {"kind": "http","ref": "GET http://.../api/v1/debug/config → 200"},
    {"kind": "calc","ref": "run_python: HMAC-SHA256"}
  ],
  "latency_ms": 1234,
  "error": null                    # 失败时为字符串
}

## HTTP（给 UI 用）
ui/server.py --port 8095
  POST /ask   {"question": "..."}  → 上面的 JSON
  GET  /                            → index.html
