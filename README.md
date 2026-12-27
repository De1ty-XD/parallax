# Parallax

**Web Security Assessment Workbench**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](https://www.python.org/)

**English** | [简体中文](README.zh-CN.md)

Parallax is a local, intelligent security workbench designed for **authorized black-box web security assessments** and **CTF validation**. Built on a collaborative architecture where **local LLMs handle contextual reasoning and hypothesis generation while deterministic code (a harness) performs protocol probing, payload mutation, multi-identity comparison, and evidence assertion**, Parallax covers the entire assessment loop: reconnaissance, planning, verification, escalation, human-in-the-loop authorization review, and structured redacted reporting.

> **Authorization Notice**: Use only against targets for which you have obtained explicit written authorization. Parallax runs completely offline and locally by default, with zero external telemetry or data exfiltration.

---

## Key Capabilities

| Capability | Description |
| --- | --- |
| **Hybrid Recon & SPA Mapping** | Concurrent static crawling, large frontend JS bundle analysis & route extraction, on-demand read-only Playwright dynamic traffic capture, plus offline Burp XML / W3C HAR / JSON and Burp MCP history import. |
| **Multi-Role Auth & Hot Injection** | Supports Form Login, JSON Login, Cookie, and Bearer Token recipes; supports mid-run `parallax auth` hot injection of same-origin credentials and automatically reopens auth-blocked tasks. |
| **Deterministic Verification Primitives** | Built-in structure-preserving parameter mutation, boolean/error/UNION differential SQLi probing, browser-executed XSS proof, benign internal-entity XXE differential checks, arithmetic SSTI echo, command injection, file upload, and path traversal checks. |
| **Dual-Track (A/B) Evidence Triage** | High-confidence technical vulnerabilities (Track B) are auto-confirmed; object/function-level authorization issues lacking a public business specification (Track A) are routed into dual-identity human review cards, eliminating false highs on legitimate shared data. |
| **Lossless Resume & Tactical Hints** | Full run state is persisted as JSON artifacts in `rundir` under `fcntl.flock` mutual exclusion; supports incremental budget extension via `resume --add-time` and mid-run direction or same-origin raw HTTP injection via `parallax hint`. |
| **Survival Guardrails & Script Sandbox** | Cross-layer shared adaptive rate-limit / WAF backoff and circuit breaker; verification scripts run in an isolated sandbox with AST allowlist validation, scope enforcement, and smooth rate limiting. |
| **Offline Knowledge & CVE Retrieval** | Hybrid BM25 + vector retrieval (RRF fusion) and offline local CVE / Exploit-DB / CISA KEV lookup, with automatic parent-directory asset fallback. |
| **Black-Box & CTF Profiles** | `--blackbox` (default) enforces end-to-end redaction and strict read-only/non-destructive boundaries; `--ctf` enables custom flag regex matching and early stop on capture. |

---

## System Architecture

### 1. Layered Pipeline & Runtime Foundation

Each layer is strictly decoupled. All cross-layer communication passes through durable JSON artifacts inside `rundir` rather than volatile in-memory state.

```mermaid
flowchart TD
    subgraph Inputs["Inputs & External Context"]
        T["Target URL (--target / positional)"]
        A["Multi-Role Auth Seed (--auth accounts.json)"]
        B["Offline Captures & Proxy History (--burp-file / --import-burp)"]
        H["Hot Credentials & Tactical Hints (auth / hint)"]
    end

    CLI["parallax CLI & Orchestrator (pipeline/run.py + cli_ui.py)"]

    subgraph Core["Layered Pipeline (rundir JSON Artifact Bus)"]
        L0["L0 Recon (l0_recon.py + l0_dynamic.py)"]
        L1["L1 Planning (l1_plan.py + contracts.py)"]
        L2["L2 Execution (l2_execute.py + l2_primitives.py + deep_verify.py)"]
        L25["L2.5 Escalation (l25_escalate.py + tactical_skills.py)"]
        L4["L4 Review (l4_review.py + authz_queue.py)"]
        L5["L5 Reporting (l5_report.py)"]
    end

    subgraph Runtime["Execution Engine & Security Guardrails (mvp/)"]
        ENG["Single-Job Agent Engine (agent.py + tools.py)"]
        GRD["Scope & Same-Origin Guard (guard.py + http_common.py)"]
        RL["Adaptive Rate Limiter & WAF Breaker (rate_breaker.py)"]
        SBX["AST-Restricted Script Sandbox (codeexec.py)"]
        EA["Evidence Assertion & Redaction (evidence_assert.py + parsers.py + confidentiality.py)"]
    end

    subgraph Local["Local Models & Offline Knowledge"]
        LLM["Local Inference Server (127.0.0.1:11434)"]
        EMB["Embedding Server (127.0.0.1:11435)"]
        KB["Offline KB & CVE Databases (kb.sqlite + cve.sqlite + vectors.npy)"]
        EXT["Optional External Security Tools (tools/)"]
    end

    OUT["Final Artifacts (report.md / l5_meta.json / authz_review_cards.md)"]

    T --> CLI
    A --> CLI
    B --> CLI
    H --> CLI
    CLI --> L0
    L0 --> L1
    L1 --> L2
    L2 --> L25
    L25 -- "Derived escalation tasks & failure memory" --> L2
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
    ENG --> KB
    KB --> EMB
    ENG --> EXT
```

### 2. Evidence Tiering & Dual-Track (A/B) Triage

Parallax applies distinct confirmation criteria to technical vulnerabilities versus business-logic/authorization issues so that missing business specifications never produce systematic false positives.

```mermaid
flowchart LR
    P["L2 Probing Attempts & Deterministic Primitives"] --> C{"Evidence Classification & Assertion"}

    C -- "Track B: Technical Vulnerabilities" --> B1{"Deterministic Proof? (T3 control diff / echo / OOB callback)"}
    B1 -- "Yes" --> B_AUTO["Auto-Confirmed Finding (Main Report)"]
    B1 -- "No, Weak Signal (T2)" --> B_PEND["Pending Verification (Isolated Section)"]

    C -- "Low-Severity Header Config" --> CFG{"--include-info"}
    CFG -- "Off by default" --> CFG_ADV["Informational Advisory (Excluded from High-Risk Stats)"]
    CFG -- "Explicitly enabled" --> B_AUTO

    C -- "Track A: Object/Function AuthZ & State Change" --> A1["3-Way Comparison (Actor A vs Actor B vs Anonymous)"]
    A1 --> A_Q["Queue in authz_review_queue.json & Dual-Identity Review Cards"]
    A_Q --> A_REV["Human Adjudication (parallax review --decide)"]
    A_REV -- "confirm" --> A_HC["Human-Confirmed AuthZ Issue (Auto-Refreshes L5)"]
    A_REV -- "legitimate" --> A_FP["Excluded from Main Report (Exportable via export-fp)"]
    A_REV -- "insufficient" --> A_INS["Retained in Pending Evidence Queue"]
```

### 3. Resume, Hot Credential Injection & Relay Sequence

```mermaid
sequenceDiagram
    participant U as Operator
    participant CLI as parallax CLI
    participant RD as rundir State Bus
    participant PL as pipeline/run.py

    U->>CLI: parallax scan URL --auth accounts.json --auto
    CLI->>PL: new + all (lock scope / profile / 0600 credential seed)
    PL->>RD: Write l0_endpoints / l1_tasks / l2_findings / authz_review_queue / report.md
    PL-->>U: Summary Panel (confirmed / pending cards / deferred tasks)

    opt Mid-run new role credentials acquired
        U->>CLI: parallax auth --identity member_b --bearer TOKEN --reopen-auth-blocked
        CLI->>RD: Merge into l0_auth.json (0600) & reopen auth-blocked tasks
    end

    opt Stuck task needs guidance or captured traffic
        U->>CLI: parallax hint --text "..." or --raw-http req.http
        CLI->>RD: Validate same-origin, strip sensitive headers, write hot_hints.json (0600)
    end

    opt Budget exhausted or consuming new auth/hints
        U->>CLI: parallax resume --add-time 10m --auto
        CLI->>PL: Resume with elapsed_sec + 600s budget
        PL->>RD: Skip completed L0/L1 & proven tasks; run only new/reopened tasks
        PL-->>U: Refresh report.md & summary panel
    end

    opt 1-minute AuthZ card adjudication
        U->>CLI: parallax review
        CLI-->>U: Display pending card table & compared identities
        U->>CLI: parallax review --decide CARD_ID confirm --severity high
        CLI->>PL: Record L4 verdict & automatically trigger L5 refresh
        PL->>RD: Update l4_decisions.json / authz_review_queue.json / report.md
    end
```

### 4. `rundir` File-Based Contract & Permission Topology

All state files are atomically read and written through `state.update()` in `pipeline/state.py` (guarded by `fcntl.flock`). Any file containing credentials or raw traffic hints is written strictly with `0600` permissions:

```text
<rundir>/
├── meta.json                     Target URL, scope, scope_ports, profile, and feature flags
├── run_checkpoint.json           Current phase, cumulative elapsed_sec, auth_revision, deferred counts
├── rate_guard_state.json         Cross-phase persisted rate-limit and WAF backoff state
│
├── l0_endpoints.json             L0 static/dynamic enumerated endpoints (source & param contracts)
├── l0_headers.json               L0 response header baseline audit
├── l0_auth.json           [0600] Active multi-role sessions and redacted claims
├── l0_auth_seed.json      [0600] Raw externally supplied account/credential seeds
├── derived_artifacts.json [0600] Same-origin derived artifacts (config leaks, API specs, signature clues)
├── site_blackboard.json   [0600] Cross-task shared same-origin probing blackboard
├── hot_hints.json         [0600] Hot-injected tactical hints and same-origin raw HTTP contracts
│
├── l1_tasks.json                 L1 task queue & states (pending / proven / exhausted / budget_deferred)
├── l2_attempts.json              All L2 probing attempts (redacted req/resp, layered failure attribution)
├── l2_findings.json              L2 asserted or pending findings
├── l25_decisions.json            L2.5 failure analysis, cross-class derivations, and escalation decisions
├── l25_working_memory.json [0600] Task-level failure memory and relay guidance
│
├── authz_review_queue.json       Structured queue for Track A authorization human review
├── authz_review_cards.md         1-minute dual-identity human review cards
├── l4_decisions.json             L4 automated routing and human adjudication records
├── fp_regression_samples.json [0600] Negative samples exported after human "legitimate" verdicts
│
├── l5_meta.json                  L5 report statistics and health check summary
├── report.md                     Final structured report (Confirmed / Human-Confirmed / Pending / Advisory)
├── logs/*.jsonl                  Full per-turn LLM interaction and tool-call audit logs
└── errors/*.error.json           Isolated per-layer exception snapshots and tracebacks
```

---

## Quick Start & Setup

### 1. Prerequisites

- **Python**: 3.11+ (creating `.venv/` or `hfenv/` at the repo root is recommended; `./parallax` automatically detects and re-executes using the virtual environment interpreter).
- **Python packages**: Install core dependencies via `requirements.txt`. Dynamic SPA mapping additionally requires `playwright` and Chromium:

```bash
pip install -r requirements.txt

# Optional: enable Playwright dynamic SPA recon & browser XSS proof
pip install playwright && playwright install chromium
```

- **LLM & Embedding Backends (llama-server, Ollama, or any OpenAI-compatible API)**:
  - Primary inference server: Any OpenAI-compatible `/v1/chat/completions` endpoint configured via `FX_BASE` (default `http://127.0.0.1:11434`), `FX_ALIAS` (model name), and optional `FX_API_KEY` / `FX_API_KEY_FILE`:

```bash
# Option A: Ollama (already exposes /v1/chat/completions on :11434)
export FX_BASE=http://127.0.0.1:11434
export FX_ALIAS=qwen2.5:32b

# Option B: Any OpenAI-compatible API (vLLM, LM Studio, llama-server, or remote endpoint)
export FX_BASE=https://api.example.com
export FX_ALIAS=your-model-name
export FX_API_KEY=sk-...

# Option C: Launch local llama-server via bundled scripts
MODEL_PATH=/path/to/your-model.gguf ./parallax serve model
```

  - Embedding server (optional, for vector KB retrieval): Any OpenAI-compatible `/v1/embeddings` endpoint configured via `EMBED_BASE` (default `http://127.0.0.1:11435`, e.g., `MODEL_PATH=/path/to/bge-m3.gguf ./parallax serve embed`).
- **Offline Knowledge Base & Optional Security Tools**:
  - Place offline databases under `./kb/` (`kb.sqlite`, `cve.sqlite`, `vectors.npy`, `vector_index.json`) or set `PARALLAX_KB_DIR`. If `./kb/` is missing, Parallax automatically falls back to `../kb/`.
  - Place optional external security tools (e.g., `ffuf`, `sqlmap`, `jsluice`) under `./tools/` or set `PARALLAX_TOOLS_DIR`. If `./tools/bin` is missing, Parallax automatically falls back to `../tools/`.

### 2. Start Services & Health Check

```bash
# If using local llama-server scripts (skip if pointing FX_BASE at Ollama or a remote API)
MODEL_PATH=/path/to/model.gguf ./parallax serve model
MODEL_PATH=/path/to/bge-m3.gguf ./parallax serve embed
./parallax serve status
./parallax serve stop

# Verify inference services, KB, CVE DB, tool registry (39 tools), and system prompts
./parallax doctor
```

To build or incrementally update offline CVE / Exploit-DB / CISA KEV datasets:

```bash
./parallax update --check
./parallax update           # Incremental update
./parallax update --full    # Full rebuild
```

### 3. Environment Variables

| Variable | Description |
| --- | --- |
| `FX_BASE` | Base URL of the OpenAI-compatible inference server (default `http://127.0.0.1:11434`; Parallax posts to `${FX_BASE}/v1/chat/completions`) |
| `FX_ALIAS` | Model name/alias sent in chat completion requests |
| `FX_API_KEY` | Optional Bearer API key for external/authenticated OpenAI-compatible endpoints |
| `FX_API_KEY_FILE` | Optional path to a file containing the API key (used when `FX_API_KEY` is unset) |
| `EMBED_BASE` | Base URL of the OpenAI-compatible embedding server (default `http://127.0.0.1:11435`) |
| `LLAMA_BIN` / `MODEL_PATH` | Optional binary & GGUF model path for the bundled `serve/*.sh` `llama-server` launchers |
| `PARALLAX_PYTHON` | Explicitly specify the Python interpreter `./parallax` switches to |
| `PARALLAX_NO_REEXEC=1` | Disable automatic virtual environment re-execution |
| `PARALLAX_KB_DIR` | Directory containing `kb.sqlite`, `cve.sqlite`, and `vectors.npy` |
| `PARALLAX_TOOLS_DIR` | Root directory for external security tools (`bin/`, `sqlmap/`, `pylib/`, etc.) |
| `PARALLAX_LAST_RUN_FILE` | Override the pointer file tracking the most recent `rundir` (default `./.parallax-last-run`) |
| `FX_PROXY` | Optional proxy for public lookup/update tools (empty by default; proxies are disabled for localhost targets) |
| `FX_ALLOW_EXEC` | Toggle the `run_python` verification sandbox (enabled by default during scans; respected if explicitly set to `0`) |
| `NO_COLOR=1` | Disable ANSI terminal colors and rich borders |

---

## Workflows

### 1. One-Command Black-Box Scan

```bash
# Default pure black-box mode: auto-derives scope & ports, outputs to runs/<host>-<YYYYmmdd-HHMMSS>
./parallax scan http://127.0.0.1:8080 --auto

# Explicit scope, allowed ports, and total wall-clock budget (seconds or minutes)
./parallax scan https://app.example.com \
  --scope app.example.com,api.example.com \
  --scope-ports 443 \
  --time-budget 1800 \
  --auto

# Toggle Playwright dynamic SPA recon or import offline Burp XML / W3C HAR / JSON captures
./parallax scan http://127.0.0.1:8080 --browser-recon --burp-file traffic.har --auto
./parallax scan http://127.0.0.1:8080 --no-browser-recon --auto
```

`parallax run <URL> ...` is equivalent to `parallax scan <URL> ...`, while also providing individual layer subcommands.

### 2. Multi-Role Authentication (`--auth`)

The top-level `origin` **must match `--target`'s origin**. Copy [examples/accounts.example.json](examples/accounts.example.json) as a starting template. Passwords in Form/JSON login recipes use the `"<ref>"` placeholder; actual values are referenced only in memory and isolated inside `l0_auth_seed.json` (`0600`).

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

Launch an authenticated scan:

```bash
chmod 600 accounts.json
./parallax scan http://127.0.0.1:8080 --auth accounts.json --auto
```

### 3. Status Dashboard, Hot Auth, Hints & Incremental Resume

When no directory is passed, these commands automatically target the most recent `rundir`:

```bash
# Inspect layer completion, elapsed time, task breakdown, and artifact summary
./parallax status

# Hot-inject a same-origin session mid-run and reopen tasks blocked by 401/403
./parallax auth --identity member_b --role member --bearer "<TOKEN>" --reopen-auth-blocked
./parallax auth --auth new_accounts.json --reopen-auth-blocked

# Inject a tactical hint or same-origin raw HTTP capture (same-origin verified, sensitive cookies stripped)
./parallax hint --text "Prioritize testing the JSON filter expression on the export endpoint"
./parallax hint --task t-0012 --raw-http captured_request.http

# Extend the budget by 10 minutes on top of elapsed time and resume losslessly (skips proven/exhausted tasks)
./parallax resume --add-time 10m --auto

# Optional: enable doubly-redacted external hypothesis escalation for stalled tasks (off by default; no tool execution rights)
./parallax resume --add-time 10m --escalate-model http://127.0.0.1:18080/v1 --auto
```

### 4. One-Minute Human AuthZ Review & False-Positive Export

```bash
# View pending review cards (HTTP method, path, compared identities, and current verdict)
./parallax review

# Record a verdict and automatically refresh L5 report.md (confirm / legitimate / insufficient)
./parallax review --decide az-001 confirm --severity high --note "Cross-tenant read of private billing records"
./parallax review --decide az-002 legitimate --note "Public announcement endpoint is intentionally readable"

# Export "legitimate" verdicts as regression negative samples
./parallax review --export-fp fp_samples.json
```

### 5. CTF Mode

```bash
./parallax scan http://127.0.0.1:9001 --ctf --time-budget 600 --auto
./parallax scan http://127.0.0.1:9001 --ctf --flag-regex 'CTF\{[0-9a-f]{32}\}' --auto
```

`--ctf` and `--blackbox` are mutually exclusive. In default `--blackbox` mode, strings resembling `flag{...}` are never exempted from redaction, no CTF flag fields are emitted, and flag-based early stopping is disabled.

### 6. Fine-Grained Layer Control & Utilities

```bash
# Execute or re-run individual pipeline layers
./parallax run new --target http://127.0.0.1:8080 --scope 127.0.0.1 --rundir runs/demo
./parallax run l0  --rundir runs/demo --rounds 3
./parallax run l1  --rundir runs/demo --top-n 60
./parallax run l2  --rundir runs/demo --only t-0001,t-0002
./parallax run l25 --rundir runs/demo --auto
./parallax run l4  --rundir runs/demo --auto
./parallax run l5  --rundir runs/demo --include-info

# Local security knowledge & CVE Q&A
./parallax ask "What known high-severity CVEs affect nginx 1.18.0?"

# Start the zero-dependency local Web UI (forwards to http://127.0.0.1:8095/ask by default)
./parallax ui --port 8096

# Generate a Markdown report from a single-job JSONL audit log
./parallax report mvp/logs/<session>.jsonl --out report.md
```

---

## CLI Reference

| Command | Purpose | Common Flags |
| --- | --- | --- |
| `parallax scan <URL>` | Initialize and run the full assessment pipeline | `--auth`, `--scope`, `--scope-ports`, `--blackbox` / `--ctf`, `--flag-regex`, `--time-budget`, `--burp-file`, `--browser-recon` / `--no-browser-recon`, `--include-info`, `--allow-state-probe`, `--oast-provider`, `--proxy-pool`, `--auto` |
| `parallax run <URL\|subcmd>` | Shortcut scan or per-layer invocation | `new`, `l0`, `l1`, `l2`, `l25`, `l4`, `l5`, `all`, `resume`, `inject-auth`, `inject-hint`, `export-fp`, `status` |
| `parallax status [RUNDIR]` | Progress & task dashboard | Defaults to the most recent `rundir` when omitted |
| `parallax review [RUNDIR]` | View/adjudicate AuthZ review cards & refresh report | `--decide <CARD_ID> <confirm\|legitimate\|insufficient>`, `--severity`, `--note`, `--export-fp [OUT]`, `--include-info` |
| `parallax resume [RUNDIR]` | Lossless checkpoint resume | `--add-time <600\|300s\|10m\|1h>`, `--inject-auth`, `--reopen-auth-blocked`, `--hint-file`, `--escalate-model`, `--auto` |
| `parallax auth [RUNDIR]` | Hot-inject same-origin account/session | `--auth`, `--identity`, `--bearer`, `--cookie`, `--role`, `--team`, `--verify`, `--reopen-auth-blocked` |
| `parallax hint [RUNDIR]` | Inject direction hint or same-origin HTTP capture | `--task`, `--text`, `--raw-http` |
| `parallax serve [action]` | Manage local inference & UI services | `start`, `stop`, `restart`, `status`, `--all`, `model`, `embed`, `backend` |
| `parallax doctor` | Environment, KB, and tool readiness self-check | None |
| `parallax ui` | Launch local Web UI | `--port`, `--mock` |
| `parallax ask "question"` | Local security KB & CVE Q&A | `--json`, `--serve`, `--port` |
| `parallax report <log>` | Export report from a single-job audit log | `--out` |
| `parallax update` | Update offline CVE / Exploit-DB / KEV databases | `--check`, `--full` |

---

## Directory Structure

```text
parallax/
├── parallax                  Unified CLI entry point (auto venv switching & shortcuts)
├── pipeline/                 Layered pipeline & shared primitives
│   ├── run.py                Subcommand dispatch, budget policy, resume orchestration
│   ├── cli_ui.py             Terminal banners, grouped help, status & review card rendering
│   ├── state.py              rundir file contract & fcntl.flock atomic concurrency
│   ├── l0_recon.py           Static recon, JS/OpenAPI extraction, auth recipe discovery
│   ├── l0_dynamic.py         Read-only Playwright SPA dynamic capture & form bootstrapping
│   ├── l1_plan.py            Endpoint semantic modeling & task queue planning
│   ├── l2_execute.py         Concurrent job execution, cross-task blackboard, browser verification
│   ├── l2_primitives.py      Deterministic vulnerability verification & multi-identity diffing
│   ├── l2_guards.py          Write-operation, read-only task, and scope execution guards
│   ├── deep_verify.py        Deep differential verification & structured payload probing
│   ├── l25_escalate.py       Layered failure attribution, cross-class derivation, escalation
│   ├── l4_review.py          Polarity guardrails, A/B track routing, human verdict persistence
│   ├── l5_report.py          Deterministic report assembly, fingerprint dedup, health checks
│   ├── auth.py               Multi-role session management, auto-renewal, hot injection, redaction
│   ├── authz_queue.py        Track A AuthZ review card queue & negative sample export
│   ├── artifact_ingest.py    Derived artifacts & sensitive configuration clue ingestion
│   ├── burp_mcp.py           Burp MCP & offline traffic capture importer
│   ├── contracts.py          Structured request/response contracts & fidelity-preserving mutation
│   ├── d0_fingerprint.py     Benign reflection & parsing-context fingerprinting
│   ├── budget.py             Unified task priority sorting & wall-clock budget guard
│   ├── checks.py             Common HTTP request & verbatim/status comparison primitives
│   ├── dedup.py              Cross-task and cross-endpoint finding deduplication
│   ├── oob_listener.py       Local OOB callback listener (optional external OAST bridge)
│   ├── outputs.py            Output normalization & evidence pointer verification
│   ├── path_utils.py         Standard-library URL/path normalization utilities
│   ├── payloads.py           Layered generic probing payload sets
│   └── tactical_skills.py    Protocol-semantic tactical hint cards
├── mvp/                      Single-job execution engine, tool registry & assertion core
│   ├── agent.py              Tool-calling loop, context budgeting, audit logging
│   ├── tools.py              39-tool registry & HTTP session management
│   ├── codeexec.py           AST-restricted isolated Python verification script sandbox
│   ├── guard.py              Scope enforcement, protocol gates, dangerous-call blocking
│   ├── http_common.py        No-redirect hop-by-hop same-origin validation
│   ├── rate_breaker.py       Adaptive rate-limit / WAF backoff and circuit breaker
│   ├── evidence_assert.py    Category-specific deterministic evidence assertions
│   ├── slot_asserts.py       Generic assertion slots & control-group evaluation
│   ├── confidentiality.py    Secret field & sensitive data leakage classification
│   ├── ownership.py          Multi-subject object ownership indexing & isolation checks
│   ├── entities.py           Response body entity extraction
│   ├── js_analysis.py        Frontend JS static analysis & route/storage key extraction
│   ├── pathscan.py           Concurrent path enumeration
│   ├── sec_tools.py          Optional external security tool wrappers
│   ├── client_sec.py         Client-side security checks
│   ├── server_sec.py         Server-side configuration & response header checks
│   ├── kbtools.py            Read-only knowledge base & technique ID lookup
│   ├── parsers.py            Tool output parsing, run profiles & secret redaction
│   ├── compute.py            Deterministic hashing, HMAC & encoding utilities
│   ├── validate.py           Evidence-chain reference validation
│   ├── verdict.py            Verdict status enums & consistency validation
│   ├── checklist.py          Structured coverage checklist reconstruction from audit logs
│   ├── taskcard.py           Human task card & adjudication record management
│   ├── governance.py         Finding governance & redaction helpers
│   ├── audit.py              JSONL audit log writer
│   ├── report.py             Single-job Markdown report generator
│   ├── ask.py                Security Q&A CLI & lightweight HTTP backend
│   ├── goals.py / tactics.py Goal decomposition & endpoint vulnerability heuristics
│   ├── run_state.py          Single-job state persistence
│   ├── engagement/           Cross-job asset & finding database modules
│   ├── experience/           Experience recall & verification modules
│   ├── findings/             Finding ledger & checkpoint modules
│   └── prompts/ / system.md  Layered prompt templates
├── kb/                       Knowledge base, CVE, hybrid vector retrieval & build scripts
├── knowledge/                Generic enumeration wordlists & derived prompt chunks
├── serve/                    Local inference & embedding server launch scripts
└── ui/                       Zero-dependency local Web UI & lightweight forwarding server
```

---

## Security & Authorization Boundaries

- **Strict Scope Closure**: Every outbound request (including login flows, dynamic browser recon, and sandboxed verification scripts) is validated against `--scope` and `--scope-ports`. Redirects are checked hop-by-hop for same-origin compliance; credentials are never forwarded cross-origin.
- **Non-Destructive by Default**: State-changing write probes and destructive actions are blocked by default and only enabled in isolated environments via an explicit `--allow-state-probe` flag.
- **Human-in-the-Loop AuthZ Safety Net**: Object- and function-level authorization findings without a published business rule are queued in `authz_review_queue.json` rather than auto-confirmed as high-severity vulnerabilities.
- **Least Privilege & End-to-End Redaction**: `l0_auth.json`, `l0_auth_seed.json`, `derived_artifacts.json`, `site_blackboard.json`, `l25_working_memory.json`, `hot_hints.json`, and `fp_regression_samples.json` are persisted with `0600` permissions, and credentials are automatically redacted across logs, review cards, and reports.
- **Optional External Integrations Off by Default**: External OAST (`--oast-provider`), proxy pools (`--proxy-pool`), Burp MCP (`--import-burp`), and remote hypothesis escalation (`--escalate-model`) are disabled by default; no external network connections occur unless explicitly configured.

---

## Troubleshooting

1. **`./parallax doctor` reports inference or embedding server offline**: Run `./parallax serve`, then check `serve/parallax-model.log` or `serve/parallax-embed.log`.
2. **`./parallax doctor` reports missing KB or CVE databases**: Ensure offline databases exist under `./kb/` or `../kb/`, or set `export PARALLAX_KB_DIR=/path/to/kb`.
3. **Dynamic SPA recon captures no frontend API routes**: Verify `playwright` and Chromium are installed in the active virtual environment and pass `--browser-recon` explicitly.
4. **A pipeline layer fails and exits**: Run `./parallax status` to locate the failed stage, inspect `errors/<layer>.error.json` -> `logs/*.jsonl` -> `l2_attempts.json`, fix the cause, and resume losslessly with `./parallax resume --add-time 10m --auto`.
5. **Time budget expires with `budget_deferred` tasks remaining**: Run `./parallax resume --add-time 15m --auto` to append budget on top of elapsed time; already `proven` tasks are never re-executed.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
