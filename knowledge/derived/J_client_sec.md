## 客户端安全（WSTG-11）

客户端问题几乎全在响应头与页面 JS 里，读一次成本极低：每次拿到 HTML 响应都该顺手扫响应头；登录/认证响应看 `Set-Cookie`；读 JS 时静态找 source→sink。

### 四个工具（只审计，不发攻击载荷）

| 工具 | 查什么 | 判什么 |
|---|---|---|
| `check_headers` | HSTS / CSP / X-Frame-Options / X-Content-Type-Options / Referrer-Policy / Permissions-Policy | `missing`＝没配；`weak`＝配了但弱（如 `ALLOW-FROM`、CSP 含 `unsafe-inline`） |
| `check_cors` | 带 `Origin: https://evil.example` 请求 | 反射 / 通配 / 固定白名单 |
| `check_cookies` | `Set-Cookie` 的 Secure / HttpOnly / SameSite | 逐个 Cookie 报缺失；登录是 POST 时用 `method=POST`+`data` |
| `check_clickjacking` | XFO 与 CSP `frame-ancestors` 综合 | 有效防护 / 疑似可嵌套 |

### 判读红线（别把配置缺失一律写成漏洞）

- **ACAO 回显我们的 Origin + `Allow-Credentials: true`**＝高危 CORS（跨站可读登录用户数据）；只回显无凭据＝中危；**`ACAO: *` 单独出现不算漏洞**；固定白名单＝正常，不报。
- **缺 `X-Frame-Options` 先看 `CSP frame-ancestors`**：有 `'none'` 或固定白名单＝有兜底，不算点击劫持；两者都无＝疑似点击劫持（中危，且需页面有高价值操作）。
- 响应头缺失只是**事实**：写"缺失 X 头（建议补）"；工具输出的 `risk`/`verdict` 是提示，不是裁决。本地 HTTP 环境缺 `Secure`、`Server` 露版本时如实说明前提。
- Cookie 缺 `HttpOnly` 对**会话类**（名字含 sess/sid/token/auth）才升风险；普通偏好 Cookie 最多低危。

### DOM XSS 静态识别（不跑浏览器）

找 **source → sink** 的未净化数据流：

- source：`location.hash` / `location.search` / `location.href` / `document.referrer` / `window.name` / `postMessage` 的 `event.data` / `localStorage`
- sink：`innerHTML` / `outerHTML` / `document.write` / `insertAdjacentHTML` / `eval` / `setTimeout(字符串)` / `new Function`

两者在同一数据流且中间无编码/白名单 → **疑似 DOM XSS**：报 source、sink 与 URL，证据贴代码。只有 `innerHTML` 而无可控 source ＝ 不算。

### 边界

不跑浏览器、不执行 JS、不模拟 CSP 绕过；CORS 只测 GET+Origin；点击劫持不检查 frame-busting JS。结论用"疑似/需人工确认"口径，除非有浏览器实测。
