# ui/ — 本地安全测试助手 Web UI

单文件页面 + 标准库服务，无外部依赖（无 npm / pip / CDN）。

## 启动

```bash
# 开发（不依赖后端，返回 mock 数据）
python3 ui/server.py --mock

# 接真实后端（转发到 127.0.0.1:8095/ask）
python3 ui/server.py

# 换端口
python3 ui/server.py --mock --port 9000
```

浏览器打开 `http://127.0.0.1:8096/`。

## 端口

| 端口 | 用途 |
| --- | --- |
| 8095 | 后端 `/ask`（由 mvp 提供，UI 只转发） |
| 8096 | UI 本身（默认，`--port` 可改） |

## 文件

- `server.py` — `http.server` 实现；`GET /` 返回 `index.html`，`POST /ask` 转发或 mock。后端不可达时返回 502 + 契约结构的 `error` 字段。
- `index.html` — 单文件前端（内联 CSS/JS）：多行输入（Enter 发送 / Shift+Enter 换行）、自写迷你 markdown 渲染（代码块/行内代码/粗体/列表/表格/标题/引用）、工具调用与证据折叠、代码块复制按钮、会话内历史。
- `ASK_CONTRACT.md` — `/ask` 接口契约。
