## JS 分析：前端 bundle 里的接口与凭据

**现代 Web 应用的真实攻击面常只写在 JS 里。** HTML 只剩 `<div id="root">` 时，
API 路由、测试账号、内部端点都在 bundle 中 —— 只读 HTML 会误判「没有入口」。

### 何时跑 `run_js_scan`

- 页面是 SPA / HTML 只有空容器、`<script src>` 指向 bundle
- 首页看不到 API 链接，但页面能登录、能加载数据
- 想找隐藏端点：JS 路由表常比页面链接多一个数量级
- 已知 JS 地址时直接传 `js_url`（更快）

返回 `endpoints`（含 `{id}` 占位、`${id}` 模板、注释里的调试路由）、
`credentials`（已分类：username/password、api_key、AKIA、Bearer、私钥）、
`storage`、`comments`。`truncated=true` 表示超上限，`*_dropped` 是未列出的条数 ——
**别把截断当作全集**。测试顺序：注释里的内部路径（`/api/v1/debug/*`、`/internal/*`，
常无鉴权）→ 带 `{id}` 的端点（IDOR 高发）→ 页面可见接口。

### 硬编码凭据：先于暴力猜解

服务端认证测不动时，先看 JS 有没有把测试账号写进去。常见形态：

```js
const DEMO_LOGIN = { username: 'demo', password: 'demo123' };
const API_KEY = 'sk-live-...';      // api_key / token / secret
const AWS_KEY = 'AKIA...';          // AKIA + 16 位以上
// Authorization: 'Bearer eyJ...'   // JWT
// -----BEGIN PRIVATE KEY-----      // 私钥
```

### ★ 判读纪律：凭据不是发现，**登录后的越权才是**

拿到 username/password 后不要直接写进报告，按这条链走：

```
run_js_scan 拿到账号 → 调 /auth/token 登录换 token
  → 用新身份重测「只该看自己数据」的端点
  → 改用别人的资源 id（不是自己刚拿到的那个）重测同一个端点
```

- JS 里的凭据可能是示例键/公开演示账号（服务端一律 401），
  **不验证就报「硬编码凭据」是假阳性**。登录成功 = 凭据确认。
- 读到非本人资源才是越权确认。只登录、不换 id 重测 = 链断在第一步：
  读自己的 id 永远 200，换成别人的 id 才能证明 IDOR。
- 两步都要有本次工具输出；报告里凭据必须脱敏。
