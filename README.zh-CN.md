# Parallax

**Web Security Assessment Workbench**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](https://www.python.org/)

[English](README.md) | **简体中文**

Parallax 是一个面向**授权黑盒 Web 安全评估**与 **CTF 验证**的本地智能安全工作台。它采用「**本地模型负责上下文推理与假设生成，确定性代码（Harness）负责协议探测、载荷变异、多身份对照与证据断言**」的协同架构，覆盖从侦查、规划、验证、进阶分析、人工越权复核到结构化脱敏报告的完整闭环。

> 仅限在已获得明确书面授权的目标上使用。默认纯本地离线运行，零外部数据回传。

---

## 核心特性

| 能力维度 | 说明 |
| --- | --- |
| **混合侦查与 SPA 测绘** | 并发静态爬取、超大前端 JS Bundle 分析与路由提取、按需 Playwright 只读动态流量捕获、支持导入离线 Burp XML / W3C HAR / JSON 与 Burp MCP 历史。 |
| **多角色认证与热补录** | 支持表单登录、JSON 登录、Cookie 与 Bearer Token 四类配方，支持无种子场景下基于 OpenAPI/Swagger 契约安全自注册最多 2 个隔离测试身份（受 `--strict-readonly` 约束）；支持中途 `parallax auth` 热补同源新账号并重开鉴权受阻任务。 |
| **确定性验证原语** | 内置结构保真参数变异、SQLi 布尔/报错/UNION 差分、XSS 浏览器执行证明、XXE 无害内部实体差分、算术与跨端点二阶存储型 SSTI/SQLi 验证、命令注入、文件上传与路径穿越等确定性探测。 |
| **A/B 双轨证据分流** | 高置信技术漏洞（B 档）自动确认；缺乏公开业务规格的对象/功能级越权（A 档）强制沉淀为双身份对照复核卡，杜绝把正常业务共享误判为高危。 |
| **断点续跑与方向接力** | 全状态以 `rundir` JSON 文件落盘并经 `fcntl.flock` 互斥；支持 `resume --add-time` 增量追加预算，以及 `parallax hint` 注入测试方向或同源原始 HTTP 抓包。 |
| **生存护栏与脚本沙箱** | 跨层共享限流/WAF 自适应退避（支持单路由前缀 `429` 隔离）与熔断器；验证脚本经 AST 白名单校验、作用域与平滑速率限制在隔离沙箱内执行。 |
| **有状态黑盒资源图谱** | 构建 `resource_graph.json`（`Producer -> Consumer`），支持受控安全自建（每族 `<= 2` 个对象；`--strict-readonly` 彻底禁写）、依赖闭包保活预算裁剪、`refresh_token` 续票与 CAPTCHA 合规暂停（`human_challenge_required`）。 |
| **红队副驾驶（`parallax copilot`）** | 仅绑定回环的本地 HTTP/CONNECT 伴随代理、Burp MCP 增量拉取与 `.har` 目录监听，支持 JWT/Cookie 多角色自动聚类（`0600 l0_auth.json`）、低速影子越权对账与写探针单次人工放行（`review --approve-probe`）。 |
| **现代 Web 深度验证（D08–D12）** | JSON/NoSQL 三向正交差分（禁用 `$where`）、GraphQL 盲 Schema 重构（`<= 10` 次探测、`<= 3` Alias）与前端 `gql` 提取、读写 Schema 差分 Mass Assignment、JWT 密钥链（`kid`/`jku` OOB JWKS/`jwk`/HS256 混淆，双基线门槛）及 OAuth2/OIDC 状态机（`state`/安全 `redirect_uri`/PKCE）。 |
| **纯黑盒与 CTF 双档位** | `--blackbox`（默认）全链路脱敏且严守只读/非破坏边界；`--ctf` 启用独立只读 CTF 提取器（`ctf_extract.py`）、自定义旗标匹配与命旗早停。 |

---

## 系统架构

### 1. 全局分层流水线与支撑底座

各层职责严格解耦，所有跨层通信均经由 `rundir` 下的持久化 JSON 工件流转，不依赖易失的内存状态。

```mermaid
flowchart TD
    subgraph Inputs["输入与外部上下文"]
        T["目标 URL (--target / 位置参数)"]
        A["多角色认证种子 (--auth accounts.json)"]
        B["离线抓包与代理历史 (--burp-file / --import-burp)"]
        H["热补凭据与方向提示 (auth / hint)"]
    end

    CLI["parallax CLI 与调度器 (pipeline/run.py + cli_ui.py)"]

    subgraph Core["核心分层流水线 (rundir JSON 文件通信)"]
        L0["L0 侦查层 (l0_recon.py + l0_dynamic.py)"]
        L1["L1 规划层 (l1_plan.py + contracts.py)"]
        L2["L2 执行层 (l2_execute.py + l2_primitives.py + deep_verify.py)"]
        L25["L2.5 进阶层 (l25_escalate.py + tactical_skills.py)"]
        L4["L4 复核层 (l4_review.py + authz_queue.py)"]
        L5["L5 报告层 (l5_report.py)"]
    end

    subgraph Runtime["执行引擎与安全底座 (mvp/)"]
        ENG["单作业 Agent 引擎 (agent.py + tools.py)"]
        GRD["作用域与同源守卫 (guard.py + http_common.py)"]
        RL["自适应限流与 WAF 熔断 (rate_breaker.py)"]
        SBX["AST 受限脚本沙箱 (codeexec.py)"]
        EA["证据断言与脱敏 (evidence_assert.py + parsers.py + confidentiality.py)"]
    end

    subgraph Local["本地模型与可选工具底座"]
        LLM["本地 / OpenAI 兼容推理服务 (127.0.0.1:11434)"]
        EXT["可选外部安全工具 (tools/)"]
    end

    OUT["最终产物 (report.md / l5_meta.json / authz_review_cards.md)"]

    T --> CLI
    A --> CLI
    B --> CLI
    H --> CLI
    CLI --> L0
    L0 --> L1
    L1 --> L2
    L2 --> L25
    L25 -- "派生升级任务与失败记忆" --> L2
    L2 --> L4
    L25 --> L4
    L4 --> L5
    L5 --> OUT

    L0 --> GRD
    L0 --> RL
    L2 --> ENG
    L2 --> SBX
    L2 --> EA
    ENG --> GRD
    ENG --> RL
    ENG --> LLM
    L25 --> LLM
    ENG --> EXT
```

### 2. 证据验证分级与 A/B 双轨分流

Parallax 对技术型漏洞与业务逻辑/权限类问题采用不同的确认标准，避免缺乏业务规则时产生系统性误报。

```mermaid
flowchart LR
    P["L2 探测尝试与确定性原语输出"] --> C{"证据分类与断言"}

    C -- "B 档: 技术型漏洞" --> B1{"满足确定性证据 (T3 正负对照 / 回显 / 回调)"}
    B1 -- "是" --> B_AUTO["自动确认发现 (主报告确认区)"]
    B1 -- "否, 弱信号 (T2)" --> B_PEND["待进一步验证 (隔离展示)"]

    C -- "低危配置响应头" --> CFG{"--include-info"}
    CFG -- "默认关闭" --> CFG_ADV["低危配置提示 (不混入高危统计)"]
    CFG -- "显式开启" --> B_AUTO

    C -- "A 档: 对象/功能越权与状态变更" --> A1["三向对照 (Actor A vs Actor B vs Anonymous)"]
    A1 --> A_Q["写入 authz_review_queue.json 与双身份复核卡"]
    A_Q --> A_REV["人工裁决 (parallax review --decide)"]
    A_REV -- "confirm" --> A_HC["人工确认业务权限问题 (自动刷新 L5)"]
    A_REV -- "legitimate" --> A_FP["剔除主报告 (可 export-fp 导出反例样本)"]
    A_REV -- "insufficient" --> A_INS["保留待补证队列"]
```

### 3. 断点续跑、热补凭据与卡点接力时序

```mermaid
sequenceDiagram
    participant U as 操作者
    participant CLI as parallax CLI
    participant RD as rundir 状态总线
    participant PL as pipeline/run.py

    U->>CLI: parallax scan URL --auth accounts.json --auto
    CLI->>PL: new + all (固化 scope / profile / 0600 凭据种子)
    PL->>RD: 写入 l0_endpoints / l1_tasks / l2_findings / authz_review_queue / report.md
    PL-->>U: 汇总面板 (已确认数 / 待复核卡 / 延后任务)

    opt 中途获取新角色凭据
        U->>CLI: parallax auth --identity member_b --bearer TOKEN --reopen-auth-blocked
        CLI->>RD: 0600 合入 l0_auth.json 并重开鉴权受阻任务
    end

    opt 复杂卡点提供线索或抓包
        U->>CLI: parallax hint --text "..." 或 --raw-http req.http
        CLI->>RD: 校验同源、脱敏敏感头并写入 hot_hints.json (0600)
    end

    opt 预算耗尽或需消费新凭据/提示
        U->>CLI: parallax resume --add-time 10m --auto
        CLI->>PL: 按 elapsed_sec + 600s 续跑
        PL->>RD: 跳过已完成 L0/L1 与已 proven 任务，仅执行新增或重开任务
        PL-->>U: 更新 report.md 与汇总面板
    end

    opt 1 分钟越权卡片裁决
        U->>CLI: parallax review
        CLI-->>U: 展示待审卡片表格与对比身份
        U->>CLI: parallax review --decide CARD_ID confirm --severity high
        CLI->>PL: 执行 l4 裁决并自动联动执行 l5
        PL->>RD: 刷新 l4_decisions.json / authz_review_queue.json / report.md
    end
```

### 4. `rundir` 文件态通信契约与权限拓扑

全部状态文件统一经由 `pipeline/state.py` 的 `state.update()`（带 `fcntl.flock` 文件锁）原子读写；含凭据或原始线索的文件强制以 `0600` 权限落盘：

```text
<rundir>/
├── meta.json                  目标 URL、scope、scope_ports、运行档位与开关配置
├── run_checkpoint.json        当前状态、累计 elapsed_sec、auth_revision、延后任务计数
├── rate_guard_state.json      跨阶段持久化的限流与 WAF 退避状态
│
├── l0_endpoints.json          L0 静态/动态枚举端点清单（含来源与参数契约）
├── l0_headers.json            L0 响应头基线审计
├── l0_auth.json        [0600] 已建立的多角色会话上下文与脱敏 claims
├── l0_auth_seed.json   [0600] 外部传入的原始账号/凭据种子
├── resource_graph.json [0600] 有状态 Producer->Consumer 资源依赖图与安全自建台账
├── copilot_state.json  [0600] 副驾驶游标、去重键与待放行写探针模板
├── live_traffic.jsonl  [0600] 脱敏后的同源伴随代理 / Burp MCP / HAR 实时事件流
├── derived_artifacts.json [0600] 同源派生制品（配置泄露、接口清单、签名线索等）
├── site_blackboard.json [0600] 跨任务共享的同源探测记忆黑板
├── hot_hints.json      [0600] 热注入测试方向与同源原始 HTTP 抓包契约
│
├── l1_tasks.json              L1 任务队列与状态 (pending / proven / exhausted / budget_deferred)
├── l2_attempts.json           L2 全部探测尝试记录（脱敏请求/响应、失败分层归因）
├── l2_findings.json           L2 断言通过或待确认的发现记录
├── l25_decisions.json         L2.5 失败分析、跨类派生与升级重派决策
├── l25_working_memory.json [0600] 任务级失败记忆与接力指引
│
├── authz_review_queue.json    A 档业务越权待人工复核结构化队列
├── authz_review_cards.md      双身份对照 1 分钟人工复核卡片摘要
├── l4_decisions.json          L4 自动路由与人工裁决记录
├── fp_regression_samples.json [0600] 人工裁决 legitimate 后导出的反例样本
│
├── l5_meta.json               L5 报告统计计数与健康校验摘要
├── report.md                  最终结构化评估报告（确认 / 人工确认 / 待验证 / 配置提示）
├── logs/*.jsonl               每轮模型交互与工具调用完整审计日志
└── errors/*.error.json        单层异常隔离快照与 traceback
```

---

## 快速部署与环境准备

### 1. 基础依赖

- **Python**：3.11+（推荐在项目根目录创建 `.venv/` 或使用 `hfenv/`；`./parallax` 入口会自动探测并切换至虚拟环境解释器）
- **Python 包**：通过 `requirements.txt` 安装核心依赖；如需 Playwright 动态 SPA 测绘与浏览器 XSS 证明，再额外安装 Chromium：

```bash
pip install -r requirements.txt

# 可选：启用 Playwright 动态 SPA 测绘与浏览器 XSS 验证
pip install playwright && playwright install chromium
```

- **推理服务（支持 llama-server、Ollama 或任意 OpenAI 兼容 API）**：
  - 主推理服务：任意兼容 `/v1/chat/completions` 的端点，通过 `FX_BASE`（默认 `http://127.0.0.1:11434`）、`FX_ALIAS`（模型名）及可选的 `FX_API_KEY` / `FX_API_KEY_FILE` 指定：

```bash
# 方式 A：接入 Ollama（默认在 :11434 原生提供 /v1/chat/completions）
export FX_BASE=http://127.0.0.1:11434
export FX_ALIAS=qwen2.5:32b

# 方式 B：接入任意 OpenAI 兼容 API（vLLM / LM Studio / llama-server / 远端接口）
export FX_BASE=https://api.example.com
export FX_ALIAS=your-model-name
export FX_API_KEY=sk-...

# 方式 C：使用内置脚本拉起本机 llama-server
MODEL_PATH=/path/to/your-model.gguf ./parallax serve
```

- **可选外部安全工具**：
  - 外部安全工具（如 `ffuf`、`sqlmap`、`jsluice` 等）放在 `./tools/` 或通过 `PARALLAX_TOOLS_DIR` 指定；当本地 `./tools/bin` 缺失时，会自动回退探测 `../tools/`。

### 2. 启动服务与自检

```bash
# 若使用内置 llama-server 脚本（如已通过 FX_BASE 对接 Ollama 或远端 API 可跳过）
MODEL_PATH=/path/to/model.gguf ./parallax serve
./parallax serve status
./parallax serve stop

# 检查模型服务、活跃工具注册（21 项）与 L0/L2 系统提示词是否就绪
./parallax doctor
```

### 3. 常用环境变量

| 变量 | 说明 |
| --- | --- |
| `FX_BASE` | OpenAI 兼容推理服务基础地址（默认 `http://127.0.0.1:11434`，自动请求 `${FX_BASE}/v1/chat/completions`） |
| `FX_ALIAS` | 请求推理服务时携带的模型名/别名 |
| `FX_API_KEY` | 外部或带鉴权 OpenAI 兼容 API 的 Bearer 密钥（留空则不带鉴权） |
| `FX_API_KEY_FILE` | 存放 API 密钥的文件路径（仅在 `FX_API_KEY` 未设置且显式指定时读取） |
| `LLAMA_BIN` / `MODEL_PATH` | 内置 `serve/run-fx-prod.sh` 启动 `llama-server` 时使用的可执行文件与 GGUF 模型路径 |
| `PARALLAX_PYTHON` | 显式指定 `./parallax` 自动切换的 Python 解释器路径 |
| `PARALLAX_NO_REEXEC=1` | 禁用虚拟环境自动重执行 |
| `PARALLAX_TOOLS_DIR` | 指定外部安全工具根目录（下含 `bin/`、`sqlmap/`、`pylib/` 等） |
| `PARALLAX_LAST_RUN_FILE` | 覆盖默认记录最近一次 `rundir` 的指针文件路径（默认 `./.parallax-last-run`） |
| `FX_PROXY` | 显式为公网查询/更新工具指定代理（默认为空，且对本机目标禁用代理） |
| `FX_ALLOW_EXEC` | 控制 `run_python` 验证沙箱开关（扫描命令默认开启，显式设 `0` 时尊重调用方） |
| `NO_COLOR=1` | 禁用终端 ANSI 颜色与富文本边框 |

---

## 实战工作流

### 1. 一键黑盒扫描

```bash
# 默认纯黑盒模式：自动推导 scope 与端口，输出目录为 runs/<host>-<YYYYmmdd-HHMMSS>
./parallax scan http://127.0.0.1:8080 --auto

# 严格只读模式（禁用受控资源自建与无种子自注册）
./parallax scan http://127.0.0.1:8080 --strict-readonly --auto

# 显式指定作用域、多端口与总时间预算（秒或分钟）
./parallax scan https://app.example.com \
  --scope app.example.com,api.example.com \
  --scope-ports 443 \
  --time-budget 1800 \
  --auto

# 显式启用/关闭 Playwright 动态 SPA 测绘，或导入离线 Burp XML / W3C HAR / JSON
./parallax scan http://127.0.0.1:8080 --browser-recon --burp-file traffic.har --auto
./parallax scan http://127.0.0.1:8080 --no-browser-recon --auto
```

`parallax run <URL> ...` 与 `parallax scan <URL> ...` 等价，同时保留分层子命令能力。

### 2. 多角色认证配置（`--auth`）

认证文件顶层 `origin` **必须与 `--target` 同源**，可直接复制 [examples/accounts.example.json](examples/accounts.example.json) 作为模板修改；口令在表单/JSON 登录配方中以 `"<ref>"` 占位，实际值仅在内存中引用并由 `l0_auth_seed.json`（`0600`）隔离保存。

```json
{
  "origin": "http://127.0.0.1:8080",
  "accounts": [
    {
      "identity_id": "alice",
      "password": "alice-password",
      "login": {
        "url": "/api/auth/login",
        "method": "POST",
        "encoding": "json",
        "fields": { "email": "alice@example.com", "password": "<ref>" },
        "password_key": "password"
      }
    },
    {
      "identity_id": "bob",
      "password": "bob-password",
      "login": {
        "url": "/login",
        "method": "POST",
        "fields": { "username": "bob", "password": "<ref>" },
        "password_key": "password"
      }
    },
    {
      "identity_id": "admin",
      "bearer": "eyJhbGciOi..."
    },
    {
      "identity_id": "auditor",
      "cookies": [{ "name": "sid", "value": "session-value" }]
    }
  ]
}
```

带认证启动扫描：

```bash
chmod 600 accounts.json
./parallax scan http://127.0.0.1:8080 --auth accounts.json --auto
```

### 3. 进度看板、热补凭据、线索接力与增量续跑

未指定目录时，以下命令均自动定位最近一次运行的 `rundir`：

```bash
# 查看各层完成度、耗时、任务状态分布与产出摘要
./parallax status

# 中途热注入同源新账号会话，并重开因 401/403 受阻的任务
./parallax auth --identity member_b --role member --bearer "<TOKEN>" --reopen-auth-blocked
./parallax auth --auth new_accounts.json --reopen-auth-blocked

# 中途注入一句方向提示或同源原始 HTTP 报文（自动校验同源并剥离敏感 Cookie）
./parallax hint --text "优先验证导出接口的 JSON 过滤表达式"
./parallax hint --task t-0012 --raw-http captured_request.http

# 在已耗时间基础上增量追加 10 分钟并无损续跑（跳过已 proven/exhausted 任务）
./parallax resume --add-time 10m --auto

# 可选：续跑时对卡点任务启用双重脱敏外部假设分流（默认关闭，无工具执行权）
./parallax resume --add-time 10m --escalate-model http://127.0.0.1:18080/v1 --auto
```

### 4. 一分钟人工越权复核与反例导出

```bash
# 查看待审卡片表格（方法、路径、对比身份与当前裁决状态）
./parallax review

# 记录裁决后自动联动刷新 L5 report.md（支持 confirm / legitimate / insufficient）
./parallax review --decide az-001 confirm --severity high --note "跨租户读取私密账单"
./parallax review --decide az-002 legitimate --note "公开公告接口预期可读"

# 放行副驾驶停放的单次受控写探针重放
./parallax review --approve-probe wp-001

# 导出人工裁决为 legitimate 的反例样本
./parallax review --export-fp fp_samples.json
```

### 5. 红队副驾驶（`parallax copilot`）

在人工浏览测试期间并行运行回环伴随代理、Burp MCP 增量拉取或 HAR 目录监听。Parallax 会自动聚类 JWT/Cookie 多角色会话写入 `l0_auth.json`（`0600`），低速执行三向影子越权对账，并将写操作停放至人工通过 `parallax review --approve-probe` 单次放行：

```bash
# 启动本地回环伴随代理（可选级联上游代理或监听 HAR 目录）
./parallax copilot https://app.example.com --listen 127.0.0.1:8088 --duration 1800
./parallax copilot https://app.example.com --burp-mcp --watch-har ./captures
```

### 6. CTF 夺旗模式

```bash
./parallax scan http://127.0.0.1:9001 --ctf --time-budget 600 --auto
./parallax scan http://127.0.0.1:9001 --ctf --flag-regex 'CTF\{[0-9a-f]{32}\}' --auto
```

`--ctf` 与 `--blackbox` 互斥；默认 `--blackbox` 模式下严禁豁免形似 `flag{...}` 的敏感字段脱敏，且不会输出任何 CTF 旗标字段或触发命旗早停。

### 7. 分层精细控制

```bash
# 逐层执行与重跑
./parallax run new --target http://127.0.0.1:8080 --scope 127.0.0.1 --rundir runs/demo
./parallax run l0  --rundir runs/demo --rounds 3
./parallax run l1  --rundir runs/demo --top-n 60
./parallax run l2  --rundir runs/demo --only t-0001,t-0002
./parallax run l25 --rundir runs/demo --auto
./parallax run l4  --rundir runs/demo --auto
./parallax run l5  --rundir runs/demo --include-info
```

---

## CLI 命令速查

| 命令 | 用途 | 常用参数 |
| --- | --- | --- |
| `parallax scan <URL>` | 一键初始化并运行完整流水线 | `--auth`、`--scope`、`--scope-ports`、`--blackbox` / `--ctf`、`--flag-regex`、`--strict-readonly`、`--time-budget`、`--burp-file`、`--browser-recon` / `--no-browser-recon`、`--include-info`、`--allow-state-probe`、`--oast-provider`、`--proxy-pool`、`--auto` |
| `parallax copilot <URL>` | 实时伴随式红队副驾（代理/MCP/HAR 摄取与影子越权） | `--rundir`、`--listen`、`--upstream-proxy`、`--burp-mcp`、`--watch-har`、`--duration` |
| `parallax run <URL\|子命令>` | 快捷扫描或单层调用 | `new`、`l0`、`l1`、`l2`、`l25`、`l4`、`l5`、`all`、`resume`、`inject-auth`、`inject-hint`、`export-fp`、`status` |
| `parallax status [RUNDIR]` | 运行进度看板 | 省略目录时自动定位最近一次 `rundir` |
| `parallax review [RUNDIR]` | 查看/裁决越权卡、放行副驾写探针并刷新报告 | `--decide <CARD_ID> <confirm\|legitimate\|insufficient>`、`--approve-probe <CARD_ID>`、`--severity`、`--note`、`--export-fp [OUT]`、`--include-info` |
| `parallax resume [RUNDIR]` | 断点无损续跑 | `--add-time <600\|300s\|10m\|1h>`、`--inject-auth`、`--reopen-auth-blocked`、`--hint-file`、`--escalate-model`、`--auto` |
| `parallax auth [RUNDIR]` | 热注入同源账号/会话 | `--auth`、`--identity`、`--bearer`、`--cookie`、`--role`、`--team`、`--verify`、`--reopen-auth-blocked` |
| `parallax hint [RUNDIR]` | 注入方向提示或同源 HTTP 抓包 | `--task`、`--text`、`--raw-http` |
| `parallax serve [操作]` | 启停本地模型推理服务 | `start`、`stop`、`restart`、`status` |
| `parallax doctor` | 环境、提示词与活跃工具就绪自检 | 无 |

---

## 目录结构

```text
parallax/
├── parallax                  统一 CLI 入口（支持虚拟环境自动切换与快捷命令）
├── CHANGELOG.md              版本演进变更日志（Keep a Changelog）
├── requirements.txt          Python 运行依赖清单
├── examples/
│   └── accounts.example.json 多角色认证配置示例模板
├── pipeline/                 分层流水线与公共原语
│   ├── run.py                命令行子命令调度、预算策略、续跑编排
│   ├── cli_ui.py             终端横幅、分组帮助、状态看板与复核卡渲染
│   ├── state.py              rundir 文件契约与 fcntl.flock 并发原子读写
│   ├── l0_recon.py           静态侦查、JS/OpenAPI 提取与认证配方发现
│   ├── l0_dynamic.py         只读 Playwright SPA 动态流量捕获与表单自举
│   ├── l1_plan.py            端点语义建模与任务队列规划
│   ├── l2_execute.py         并发作业执行、跨任务黑板与浏览器验证联动
│   ├── l2_primitives.py      确定性漏洞验证与多身份对照原语
│   ├── l2_guards.py          写操作、只读任务与作用域执行守卫
│   ├── deep_verify.py        深度差分验证与结构化载荷探测
│   ├── ctf_extract.py        CTF 专属只读提取器与旗标审计（仅 --ctf 生效）
│   ├── l25_escalate.py       失败分层归因、跨类派生与升级重派
│   ├── l4_review.py          极性护栏、A/B 轨道分流与人工裁决落盘
│   ├── l5_report.py          确定性报告拼装、指纹归并与健康校验
│   ├── auth.py               多角色会话管理、自动续期、热注入与脱敏
│   ├── authz_queue.py        A 档越权复核卡队列与反例导出
│   ├── artifact_ingest.py    派生制品与敏感配置线索入库
│   ├── burp_mcp.py           Burp MCP / 离线抓包导入
│   ├── copilot_ingest.py     本地回环 HTTP/CONNECT 伴随代理、Burp MCP 拉取与 HAR 监听
│   ├── copilot_worker.py     多角色会话自动聚类、影子越权对账与写探针停放调度
│   ├── resource_graph.py     有状态 Producer->Consumer 资源依赖图与安全自建台账
│   ├── contracts.py          结构化请求/响应契约与保真变异骨架
│   ├── d0_fingerprint.py     无害载体反射与解析上下文指纹
│   ├── budget.py             统一任务排序键与墙钟预算守卫
│   ├── checks.py             通用 HTTP 请求与逐字/状态比对原语
│   ├── dedup.py              跨任务与跨端点发现去重
│   ├── oob_listener.py       本地带外回调监听（可选对接外部 OAST）
│   ├── outputs.py            产出规范化与证据指针校验
│   ├── path_utils.py         URL / 路径归一化纯标准库工具
│   └── tactical_skills.py    基于协议语义的战术状态提示卡
├── mvp/                      单作业执行引擎、工具注册与断言核心
│   ├── agent.py              工具调用循环、上下文预算与审计落盘
│   ├── tools.py              21 项活跃工具注册表与 HTTP 会话管理
│   ├── codeexec.py           AST 受限的隔离 Python 验证脚本沙箱
│   ├── guard.py              作用域校验、协议门禁与危险调用拦截
│   ├── http_common.py        禁重定向逐跳同源检查共享实现
│   ├── rate_breaker.py       限流/WAF 自适应退避与熔断器
│   ├── evidence_assert.py    分类型确定性证据断言
│   ├── slot_asserts.py       通用断言槽位与对照评估
│   ├── confidentiality.py    秘密字段与敏感数据泄漏判定
│   ├── ownership.py          多主体对象归属索引与隔离判定
│   ├── entities.py           响应体对象实体提取
│   ├── js_analysis.py        前端 JS 静态分析与路由/存储键提取
│   ├── pathscan.py           并发路径探测
│   ├── sec_tools.py          可选外部安全工具封装
│   ├── client_sec.py         客户端安全检查工具
│   ├── server_sec.py         服务端配置与响应头安全检查
│   ├── parsers.py            工具输出解析、运行档位与敏感值脱敏
│   ├── compute.py            哈希、HMAC 与编码确定性计算工具
│   ├── validate.py           证据链引用校验
│   ├── checklist.py          审计日志结构化覆盖清单重建
│   ├── audit.py              JSONL 审计日志写入器
│   └── prompts/              分层 L0/L2 系统提示词模板（system-l0.md、system-l2.md）
├── knowledge/wordlists/      通用路径与操作枚举词表
└── serve/                    参数化本地 llama-server 启动脚本
```

---

## 安全与授权边界

- **严格作用域闭环**：所有发包（含认证登录、动态测绘与验证脚本）均经 `--scope` 与 `--scope-ports` 校验；重定向逐跳复核同源，严禁跨源携带凭据。
- **破坏性操作默认关闭**：状态变更写探针与破坏性动作默认拦截，仅在隔离环境中显式传入 `--allow-state-probe`（或在副驾驶模式下显式执行 `parallax review --approve-probe <card_id>` 单次放行）后开放；传入 `--strict-readonly` 时进一步禁止一切受控资源自建与无种子自注册。
- **人工越权兜底**：缺乏公开业务规则的对象/功能级越权默认进入 `authz_review_queue.json`，不自动作为高危漏洞定案。
- **最小权限与全链路脱敏**：`l0_auth.json`、`l0_auth_seed.json`、`resource_graph.json`、`copilot_state.json`、`live_traffic.jsonl`、`derived_artifacts.json`、`site_blackboard.json`、`l25_working_memory.json`、`hot_hints.json` 与 `fp_regression_samples.json` 强制 `0600` 权限落盘，并在日志、卡片与报告中自动脱敏凭据及常见云/平台密钥前缀；副驾驶伴随代理仅绑定回环并屏蔽本地推理端口（`11434`/`11435`）。
- **可选外部增强默认关闭**：外部 OAST（`--oast-provider`）、代理池（`--proxy-pool`）、Burp MCP（`--import-burp`）与强模型假设分流（`--escalate-model`）均默认关闭，未显式配置时不产生任何外部连接。

---

## 常见问题排查

1. **`./parallax doctor` 提示模型服务未启动**：启动 Ollama 或 OpenAI 兼容服务（或运行 `MODEL_PATH=/path/to/model.gguf ./parallax serve` 并查看 `serve/parallax-model.log`），确认 `FX_BASE` 与 `FX_ALIAS` 配置正确。
2. **动态 SPA 测绘未捕获到前端接口**：确认当前 Python 虚拟环境已安装 `playwright` 及 Chromium，并在扫描时显式传入 `--browser-recon`。
3. **某层运行报错中断**：执行 `./parallax status` 定位失败阶段，按 `errors/<layer>.error.json` → `logs/*.jsonl` → `l2_attempts.json` 顺序排查，修复后用 `./parallax resume --add-time 10m --auto` 无损续跑。
4. **时间预算提前结束并存在 `budget_deferred` 任务**：使用 `./parallax resume --add-time 15m --auto` 直接在已耗时间上追加预算续跑，已 `proven` 任务不会重复执行。

---

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 开源。
