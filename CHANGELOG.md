# Changelog

All notable changes to **Parallax** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release versions follow [Semantic Versioning](https://semver.org/).

---

## [0.5.0] - 2027-01-03

### Added

- **无种子 HTML 表单自注册与传统 SSR 会话核验补爬**：支持在无 OpenAPI 规范的传统服务端渲染（SSR）站点上，通过 HTML 表单（`application/x-www-form-urlencoded` + `302` 重定向）零种子自注册并登录最多 2 个隔离普通测试身份（受 `--strict-readonly` 约束）；新增客户端脚本跳转与框架页（Frameset / 后台壳页）登录态核验，会话就绪后自动触发 L0 认证态重爬并公平调度独立外链脚本首抓。
- **有状态资源图与现代协议全链路生产合龙**：打通 L0/L1/L2/OOB 跨层生产接线，支持有状态 `resource_graph` 对象自建与消费任务动态注参、单端点多 GraphQL 操作契约并发验证、读写 Schema 特权字段差分命中时自动提级 `mass_assignment` 调度优先级，以及容器桥接网络下的 OOB JWKS 回调地址可达性适配。

### Changed

- **全栈运行时架构收敛与 44% 代码瘦身（零功能裁减）**：在完整保留全部扫描档位、红队副驾驶模式、分层系统提示词与 21 项工具契约（`TOOL_SPECS` 保持 100% 逐字节兼容）的前提下，将核心运行时代码量（`pipeline/` + `mvp/` + `parallax` CLI）从 `87,654` 行精简至 `49,046` 行（`-44.05%`）：
  - **公共底座单一真相源（SSOT）**：将 `pipeline/path_utils.py` 合入 `pipeline/contracts.py`，统一 URL/路径归一化、跨进程 `fcntl.flock` 文件锁与 JSON 状态缓存、`log:` 证据指针解析及全局敏感值脱敏入口。
  - **断言、机密性与工具沙箱内核合并**：合并 `evidence_assert.py` 与 `slot_asserts.py` 平行对照辅助逻辑，表驱动化 `confidentiality.py` 与 `entities.py` 敏感凭据/PII 识别规则；去重 `tools.py`、`client_sec.py`、`server_sec.py`、`rate_breaker.py` 的逐跳同源重定向、Set-Cookie 拆分与自适应限流退避实现。
  - **六层流水线与 CLI 表驱动折叠**：表驱动重构 `L0` 侦查/认证自举/制品提取、`L1` 端点建模与配额调度、`D0` 载体指纹；统一 `L2` 执行原语与 `deep_verify` 主动差分发包/审计底座及 `L2.5` 跨类派生内核；收敛 `L4` 复核、`L5` 报告、副驾驶（`copilot_*`）与 CLI 共享参数编排。
- **随机路径 Catch-all 非 `2xx` 降噪与枚举折叠优化**：基于同源随机路径探测建立非 `2xx`（如网关全局 `403`）Catch-all 基线，过滤盲探伪端点并对路径探测双轨执行自适应降级；将静态目录折叠范围收敛至文档后缀，折叠非路由筛选参数枚举并保护插件式路由分发键。

### Fixed

- **脱敏边界与产出净化修复**：修复 URL 路径段高熵凭据漏脱敏问题，同时保护无协议头相对 URL 静态路由段、Query 参数键名与全角标点不被误掩码；修复预脱敏占位符导致的断言误拒及 `outputs` 伪密钥污染。
- **规划软上限与认证门控稳定性硬化**：强制 L1 耗时软上限下的单次模型调用超时边界以防止重试击穿；拦截 SSR 登录页错误口令 `200` 假阳性会话；抑制后置后台表单误挂匿名 `auth_bypass` 及单管理员身份场景下的无效 `func_authz` 派发；修复早停去重与单路由限流保护边界。

### Security

- **全通道只读与破坏性动作护栏统一**：统一 L0/L1/D0/L2 全通道破坏性 URL 与动作词干识别规则，严禁向注销入口及非标准破坏性 `GET` 删除/重置链接派生主动探针或预扫请求，防止污染目标业务状态或导致认证会话自毁。

---

## [0.4.1] - 2026-12-30

### Added

- **无种子黑盒契约自注册与双身份自举**：在无外部种子凭据场景下，支持基于已发现的 OpenAPI/Swagger 注册与登录契约安全自举最多 2 个隔离测试身份（受 `--strict-readonly` 约束），自动对齐主键/登录字段与鉴权头（`Bearer`、`Cookie` 及自定义 Token 头），并在双身份就绪后自动提级待执行的 `idor` / `func_authz` / `mass_assignment` 越权验证任务。
- **多形态 API 规范提取与关联 OIDC 发现**：支持 ReDoc 内联规范、Fastify/Nest 文档子路径与 `pathscan` 命中文档门户的同源 OpenAPI 提取，支持 OpenAPI 3.0 从 `example` / `examples` 回退提取请求体字段骨架；支持显式 `--scope` 授权范围内的跨源关联 OIDC Identity Provider 元数据发现（仅派发匿名 `oauth_redirect` 检测，屏蔽本地推理保留端口）。
- **二阶存储验证与容器桥接延迟 OOB 回收**：`deep_verify` 新增写后独立 `GET` 读回的跨端点二阶存储型 SSTI / SQLi 验证闭环；本地 OOB 监听器支持容器桥接回调地址及收尾前未认领延迟回连统一对账回收。
- **焦点盲注自适应续提与非 2xx 差分闭环**：扩增焦点验证脚本单轮请求配额至 `220`（`bisect_ascii` 默认单次提取上限提升至 `24` 字符），检测到部分提取进展时支持单次自适应续提；SQLi 布尔差分支持非 `2xx` 状态码下同关键字双对稳定差分闭环，并支持活跃探测期间顺带捕获服务端物理路径与堆栈详细报错（`verbose_error`）。

### Changed

- **大攻击面规划与跨家族公平调度**：新增 L1 模型规划耗时软上限与超时分片确定性回退，折叠同构 `pathscan` 错误壳页、静态子目录簇、同路径 `405` 冗余 `GET` 及同路由模板重复对象 ID 任务；提升 `config_disclosure` 调度梯队并引入 Wave-1 公平配额、二阶段跨漏洞家族轮询（Round-Robin）与前置零信号快速结案；收敛 L2 `run_pathscan` 预算并对纯 API `404/405/410` 根路径执行静态 JS 扫描短路。
- **发布镜像与展示清理**：`sync_release.py` 自动清理仅残留 `.DS_Store` 的空目录；修复 L2.5 升级摘要中长 URL 尾部截断导致协议头残缺的展示问题。

### Fixed

- **单路由限流退避隔离**：将单端点业务级 `429` 限流按路由前缀隔离退避，防止单点防爆破策略误触发整站全局熔断。
- **误报收敛与死凭据隔离**：识别第三方 API 文档与前端框架 Vendor 脚本以阻断 `token_storage` 误报；排除显式认证失败 JSON 的 `auth_bypass` 伪信号；收紧 `dir_listing` 目录结构特征以过滤普通 HTML 导航页；隔离探活失败的自动提取无效凭据并拦截零有效身份下 `403` 越权任务的空转。

### Security

- **被动敏感配置匿名优先探测**：`config_disclosure`、`sensitive_file` 与 `dir_listing` 被动审计在携带会话时默认优先使用隔离匿名通道复核，防止已登录会话遮蔽未授权配置泄露。
- **云与平台特征前缀密钥脱敏**：扩展证据断言与报告全局脱敏规则，自动识别并掩码 Google API Key（`AIza...`，含响应摘要截断场景）、AWS Access Key（`AKIA`/`ASIA`）、GitHub PAT、OpenAI `sk-`、Slack `xox*-`、GitLab `glpat-` 与 SendGrid `SG.` 等高危前缀密钥，确保真实凭据零明文落盘。

---

## [0.4.0] - 2026-12-29

### Added

- **复杂黑盒有状态底座**
  - 新增 `Producer -> Consumer` 资源依赖图（`resource_graph.json`，`0600` 权限），支持安全自建对象绑定与跨阶段复用；每资源族默认自建配额 `<= 2`，结果以脱敏台账附录写入 L5 报告。
  - 新增 `--strict-readonly` 开关（支持 `scan` 及底层 `new`/`all`），启用后彻底禁止一切资源自建写入。
  - 新增依赖闭包保活预算裁剪与同族只读无差分退火机制，避免因删剪上游 Producer 导致下游 Consumer 断链。
  - 新增 `refresh_token` 授权续票与幂等请求头（Idempotency-Key）自动更新机制。
  - 新增人机验证（CAPTCHA）合规暂停状态（`human_challenge_required`）：命中挑战页时冻结对应端点（零自动重试、零绕过），支持审计留痕与人工解除恢复。
- **红队副驾驶（`parallax copilot`）**
  - 新增本地回环 HTTP/CONNECT 伴随代理（`--listen`）、Burp MCP 增量拉取（`--burp-mcp` / `--burp-url`）与 HAR 目录监听（`--watch-har`）三路流式摄取网关，事件原子追加至 `live_traffic.jsonl`（`0600`）。
  - 新增 JWT 与会话 Cookie 多角色自动聚类，动态写入 `l0_auth.json`（`0600`）。
  - 新增 `<= 2 req/s` 低速三向影子越权对账（自动附带 `X-Parallax-Shadow` 防自环头及身份自隔离降噪），命中观察推送至 `authz_review_queue.json`，并在低噪 `safe_proof` 通道下确认 B 档技术证据。
  - 新增写操作停放机制（`pending_write_approval` / `copilot_state.json`）：默认零自动写重放，仅在操作者显式执行 `parallax review --approve-probe <card_id>` 后放行单次受控重放。
  - 新增 `rich` 实时终端副驾驶看板，支持 TTY 实时刷新与非 TTY 简洁摘要输出（支持 `--duration` 定时优雅收尾）。
- **两大现代 Web 深度验证**
  - **JSON / NoSQL 运算符注入**：三向对照与强制正交第二验证，消除「后端忽略未知 dict 返回默认集合」的假阳性；严禁 `$where` 等高危执行运算符；支持 JSON 请求体与 GET 下标查询参数语法。
  - **GraphQL 三源盲 Schema 重构与安全检测**：整合 `__schema` 内省、前端 JS `gql` / `graphql` 模板操作提取与硬封顶 `<= 10` 次探测的 `Did you mean` 盲 Schema 建议推断；支持 `<= 3` Alias 批量检测与数组批量查询验证；深度变异严格限定 `/variables/...` 叶子节点，避免污染 `/query` 字符串，并支持嵌套 `data.<field>` 列表提取。
  - **读写 Schema 特权字段差分 Mass Assignment**：自动对比 GET JSON 读模型与写接口契约中未声明的特权字段，强制要求写前快照与写后独立 `GET` 读回持久化变更（拒绝仅凭写响应回显定案），并归入 A 档人工复核卡。
  - **JWT 高级密钥链验证**：本地 OOB 监听器支持临时 RSA-2048 密钥对与 `/.well-known/jwks-<token>.json` 托管及回连审计；覆盖 `kid`（`/dev/null` 空密钥与 SQLi 注入特征）、`jku`（需 OOB 回连确认）、内嵌 `jwk`、`RS256 -> HS256` 同源 JWKS 公钥混淆；离线 `check_jwt` 同步识别内嵌 `jwk` 与可疑 `kid`；确认 T3 后自动派生并写回 `0600 l0_auth.json`。
  - **OAuth2 / OIDC 状态机验证**：自动发现同源 `/.well-known/openid-configuration` 与 `oauth-authorization-server`（提取授权/令牌/用户信息端点、`jwks_uri` 及 PKCE `code_challenge_methods_supported`）；覆盖安全 `redirect_uri` 白名单绕过（仅使用 `.invalid` 测试域且零真实凭据外发）、缺失 `state` 直接签发 `code`、以及声明 `S256` 后的 PKCE 降级检查。

### Changed

- 完善 L0 到 L1 的通用现代 Web 协议接线：自动合并 JS 提取的 GraphQL 操作契约至 POST 端点、透传 OIDC `code_challenge_methods` 至验证任务、扩展 JSON/GET 过滤参数 `type_confusion` 规划，并在存在 `/.well-known/jwks.json` 或 OIDC 发现端点时自动立项 JWT 密钥链检测。
- 更新 `README.md`，补充 `parallax copilot`、`--strict-readonly`、`review --approve-probe`、有状态依赖图与现代 Web 能力说明及新增运行产物拓扑。

### Fixed

- 修复 `parallax copilot` 启动时 `open_rundir_guard` 上下文管理器误用导致的 `TypeError`。
- 修复 Cookie 会话在副驾驶多角色自动聚类时写入 `l0_auth.json` 的规范字段契约（改为 `headers.Cookie`）。
- 修复 OIDC 元数据发现仅探测根路径的问题，兼容 RFC 8414 路径前缀 issuer（如 `/default/.well-known/openid-configuration`、`/realms/*` 等多租户场景）。
- 修复 `sync_release.py --check` 对运行时 `__pycache__` 字节码缓存的误报。

### Security

- 副驾驶伴随代理强制仅绑定本地回环地址，保护本地推理与嵌入端口（`11434` / `11435`）返回 `403`，对非授权 Scope 流量执行零字节落盘。
- JWT 高级密钥链验证强制双基线门槛（匿名与篡改签名对照均须返回 `401`/`403`），避免对完全不验签端点产生误归因。
- OAuth2/OIDC 断言严格限定 `3xx` 响应及 `Location` 中无 `error=` 的真实 `code=` 签发，彻底过滤 `200` 登录页 HTML 与 `302 ?error=...` 误报。
- `resource_graph.json`、`copilot_state.json`、`live_traffic.jsonl` 与 `l0_auth.json` 均强制以 `0600` 权限原子落盘；安全自建严格禁止管理面、认证面与 `DELETE` 写操作。

---

## [0.3.0] - 2026-12-28

### Added

- 物理剥离 CTF 专属提取模块 `ctf_extract.py`，进一步加固默认 `--blackbox` 与显式 `--ctf` 双档隔离边界。
- 引入幂等发布镜像同步与 SHA-256 逐文件一致性校验流程。

### Changed

- 性能与状态读写重构：消除工作记忆与同源黑板 `O(N^2)` 重复归一化、L0/L2.5 重复扫描日志以及 L5 多遍读盘开销。
- 收口证据指针（`log:`）、Base64URL 解码与易变键解析至单一权威公共函数。
- 固化常驻灰度开关，精简下线早期单机遗留架构、零暴露工具与死代码分支，保持精简的 L2 工具白名单。

### Fixed

- 修复 `auth_bypass` 原语漏映射、缺失控制肯定词误拒及工具作用域与证据契约不一致问题。
- 拦截压缩 JS 代码残片与协议保留词污染派生凭据与全局脱敏集合。
- 隔离跨轮会话记忆污染，消除无锁重写 JSONL 日志问题。

---

## [0.2.0] - 2026-12-27

### Added

- **全新 `Parallax` CLI 与交互体验**
  - 重构 `rich` 终端仪表盘与快捷命令集：`scan`、`resume --add-time`、`status`、`review --decide`、`auth`、`hint`、`doctor`。
- **全阶段统一限流与 WAF 生存护栏**
  - 跨层共享持久化 `rate_guard_state.json`，支持 HTTP `200` 软封禁识别、渐进退阶、干净基线探活双路径对照、JSON Unicode 转义协商与 `--proxy-pool` 脱敏热切换。
- **结构保真探测与会话自愈**
  - 新增 JSON Pointer 结构保真参数变异，支持嵌套对象、数组、GraphQL 与 Multipart 表单载体。
  - 新增 401 会话单锁自动续期、动态反 CSRF 令牌跟随、外部 OAST 适配、高权派生增量重爬与认证态 SPA 按需原生表单登录自举。
- **暴露产物与大体积 JS 深度分析**
  - 单包 JS 分析扩容至 `3MB` 并支持懒加载 Chunk 递归、双窗缓存、模板基址前缀还原、Swagger-UI 内嵌规范提取、SourceMap 响应头扩容及纯内存 `.git` 对象还原。
- **现代 Web 基础协议诊断与断言闭环**
  - 新增 GraphQL 内省、OAuth `redirect_uri`、弱重置令牌、类型混淆、原型键隔离与反序列化侧信道诊断原语，并闭环 `mass_assignment`、`stale_session`、`state_change` 与 XXE 无害实体差分断言。
- **卡点人机接力**
  - 支持运行中 `parallax hint` 注入方向提示或同源原始 HTTP 契约，支持 `parallax auth --reopen-auth-blocked` 热补凭据重开受阻任务。

### Changed

- 项目与探针标识统一重命名为 **Parallax**，补充 `kb/` 与 `tools/` 父目录自动回退及发布版默认安全配置。

### Fixed

- 修复 SQLi 闭合风格格式化、跨源凭据与反 CSRF 隔离、外部 `--auth` 自定义登录字段覆写、验证脚本输出截断以及 URL 纯词法路由段误脱敏问题。

---

## [0.1.0] - 2026-12-23

### Added

- 建立解耦的六层黑盒安全评估流水线（`L0` 侦查 / `L1` 规划 / `L2` 执行 / `L2.5` 进阶 / `L4` 复核 / `L5` 报告），跨层通过 `fcntl.flock` 互斥与敏感文件 `0600` 权限的 JSON 状态总线通信。
- 落地五档结构化断言契约（`T3 / T2 / T1 / explained / unimplemented`）与 A/B 双轨证据分流机制：B 档技术漏洞满足确定性证据自动确认，A 档对象/功能越权与状态变更沉淀为双身份 1 分钟人工复核卡。
- 支持 Playwright 只读自适应 SPA 交互测绘、OpenAPI/GraphQL 强类型契约解析与离线 Burp XML / W3C HAR 导入。
- 集成作用域与同源护栏、AST 受限验证脚本沙箱及本地离线知识库/CVE 混合检索。
