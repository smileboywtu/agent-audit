# Agent Audit (OSS Lite)

[English](README.md) | [简体中文](README.zh-CN.md)

**Lightweight, single-binary runtime guardrail & audit engine for AI Coding Agents** — Claude Code, Cursor, Windsurf, OpenCode, Pi, and any MCP server.

Zero external database, zero Docker required, sub-millisecond Shell AST blocking, embedded WebUI, and universal one-time bypass grants.

![Agent Audit Demo](assets/demo.gif)

## WebUI Preview

| Dashboard Overview | High-Risk Blocked Calls | Trace Detail & One-Time Allow |
| :---: | :---: | :---: |
| ![Dashboard Overview](assets/screenshots/01-dashboard.png) | ![High-Risk Blocked Calls](assets/screenshots/02-high-risk.png) | ![Trace Detail](assets/screenshots/03-trace-detail.png) |
| **Ingress Policy Bindings** | **List & CEL Policy Management** | **Policy Hit Monitor** |
| ![Ingress Policy Bindings](assets/screenshots/04-ingress.png) | ![Policy Management](assets/screenshots/05-policies.png) | ![Policy Monitor](assets/screenshots/06-policy-monitor.png) |

---

## Features

- **Single Static Binary (`CGO_ENABLED=0`)**: Embedded SQLite (`~/.agent-audit/audit.db`, `0600`) and embedded bilingual (`en` / `zh-CN`) WebUI. No PostgreSQL or Docker required.
- **Sub-Millisecond Behavior Risk Engine (`command-risk-v4`)**: Deterministic Shell AST analyzer catches destructive commands (`rm -rf /`), remote code execution (`curl ... | sh`), reverse shells, privilege escalation, and credential access in < 1 ms. See **[RULES.md](RULES.md)** for the full rule catalog and sensitive-file boundaries.
- **Custom Policies (`off | shadow | enforce`)**:
  - **List policies**: Allowlists / denylists across `tool`, `skill`, `content`, `llm_model`, and `file_operation` targets.
  - **CEL expression policies (`expr-v1`)**: Fine-grained rules with built-in syntax reference and dry-run testing.
- **Universal Agent Coverage**:
  - **Claude Code**: Native `PreToolUse` real-time blocking + `PostToolUse` audit (`agent-audit hook claude-code --enforce`).
  - **Any MCP Client (Cursor / Windsurf / Claude Desktop / OpenCode)**: Transparent stdio proxy (`agent-audit mcp-proxy --enforce -- <cmd>`).
  - **Pi & OpenCode**: Lightweight extension hooks in `integrations/pi` and `integrations/opencode`.
- **Universal False-Positive Bypass**: Human-approved one-time allow grants via CLI (`agent-audit allow <trace_prefix>`) or one click in the WebUI detail page — never exposed to MCP tools so agents cannot self-approve.
- **Built-in MCP Management Server**: Manage policies, bindings, and trace queries directly from your agent via loopback Streamable HTTP (`127.0.0.1:8769/mcp`, protected by a dedicated MCP token).
- **Shared Config File**: Configure `listen`, `mcp_listen`, `db`, and tokens once in `~/.agent-audit/config.yaml`; shared automatically by `serve`, `allow`, `hook`, and `mcp-proxy`.

---

## Architecture & Modules

```mermaid
flowchart LR
  subgraph Agents["AI Coding Agents"]
    CC["Claude Code<br/>(Pre/PostToolUse Hook)"]
    MCP["Cursor / Windsurf / Claude<br/>(agent-audit mcp-proxy)"]
    PI["Pi / OpenCode<br/>(Extension Hook)"]
  end

  subgraph Engine["agent-audit (Single Go Binary)"]
    API["HTTP API & Embedded WebUI<br/>127.0.0.1:8767"]
    GRANT["One-Time Allow Grants<br/>(Human CLI / WebUI only)"]
    BEH["Behavior Risk Engine<br/>(Shell AST · < 1 ms)"]
    POL["List & CEL (expr-v1)<br/>Policy Engine"]
    DEC["Decision Aggregator<br/>(allow / block / unknown)"]
    DB[("Embedded SQLite<br/>~/.agent-audit/audit.db")]
    MCPS["MCP Management Server<br/>127.0.0.1:8769/mcp"]
  end

  CLOUD["Optional Cloud Sensitive-Content API<br/>(Free 500/day · Zero Retention)"]

  CC -->|sync| API
  MCP -->|sync| API
  PI -->|async inline| API
  API --> GRANT --> POL --> BEH --> DEC --> DB
  DEC -. optional .-> CLOUD
  MCPS --> DB
```

| Module | Path | Responsibility |
|---|---|---|
| CLI & Runtime | `cmd/agent-audit/` | `serve`, `check`, `allow`, `hook claude-code`, `mcp-proxy`, `init`, `~/.agent-audit/config.yaml` loader |
| Behavior Engine | `internal/v2/policy/behavior/` & `facts/` | Shell AST parsing (`mvdan.cc/sh/v3`), file-op extraction, deterministic risk rules |
| List & CEL Policies | `internal/v2/policy/list/` & `expr/` | Allowlist/denylist matcher & sandboxed CEL (`expr-v1`) compiler/evaluator |
| Decision Core | `internal/v2/decision/` & `app/` | Precedence aggregation (`allow-grant` > `allowlist` > `denylist` > detectors) |
| Storage | `internal/v2/store/sqlite/` | Pure-Go SQLite (`modernc.org/sqlite`) WAL store for traces, policies, bindings, and allow grants |
| WebUI & API | `internal/v2/httpapi/` & `webui/` | REST API, loopback-safe auth gate, and embedded Vue 3 + Element Plus console |
| MCP Control Plane | `internal/v2/mcp/` | Loopback Streamable HTTP MCP tools for trace lookup and policy administration |

---

## Quick Start

### 1. Build

```bash
go build -trimpath -ldflags='-s -w' -o agent-audit ./cmd/agent-audit
```

Or rebuild both WebUI and binary with `mise`:

```bash
mise run oss-build
```

### 2. Test a Command Locally (No Daemon Needed)

```bash
./agent-audit check --command "git status"
# ALLOW  (no behavior risk matched)

./agent-audit check --command "rm -rf /"
# BLOCK  destructive (rm_recursive_force_root)
```

### 3. Generate Config & Start the Daemon

```bash
./agent-audit init --write-config   # creates ~/.agent-audit/config.yaml (0600)
./agent-audit serve                 # WebUI: http://127.0.0.1:8767
```

### 4. Connect Your Agent

Run `./agent-audit init` to print copy-paste configs, or use:

**Claude Code (`~/.claude/settings.json`)**

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [
          { "type": "command", "command": "agent-audit hook claude-code --enforce" }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          { "type": "command", "command": "agent-audit hook claude-code --enforce" }
        ]
      }
    ]
  }
}
```

**Any MCP Client (Cursor / Windsurf / Claude Desktop / OpenCode)**

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "agent-audit",
      "args": ["mcp-proxy", "--enforce", "--app", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

### 5. Unblock a False Positive

When a tool call is blocked, the message includes an 8-character `trace` prefix:

```bash
agent-audit allow <trace_prefix>           # grants 1 retry (valid for 5m)
agent-audit allow --uses 3 --ttl 10m <id>  # custom uses & TTL
```

Or click **Allow once** on the trace detail page in the WebUI (`http://127.0.0.1:8767`).

---

## Managing Policies via MCP

`agent-audit serve` runs a built-in **MCP Streamable HTTP** server on `http://127.0.0.1:8769/mcp` (loopback-only, configurable via `--mcp-listen` or `mcp_listen` in `config.yaml`, pass `off` to disable). You can connect your AI Coding Agent to it and manage allowlists, denylists, CEL rules, and bindings in natural language.

### 1. Configure MCP Token & Client

Generate or copy your **MCP token** in the WebUI (`/system/settings` → **MCP token**) or set `mcp_token` in `~/.agent-audit/config.yaml`, then add the server to your MCP client (e.g. Claude Code / Cursor / OpenCode):

```json
{
  "mcpServers": {
    "agent-audit": {
      "type": "http",
      "url": "http://127.0.0.1:8769/mcp",
      "headers": {
        "Authorization": "Bearer <your-mcp-token>"
      }
    }
  }
}
```

### 2. Built-in MCP Tools

| Domain | Tools |
|---|---|
| **List Policies** | `audit_policy_list`, `audit_policy_get`, `audit_policy_create`, `audit_policy_update`, `audit_policy_archive`, `audit_binding_list`, `audit_binding_set` |
| **CEL Expression Policies (`expr-v1`)** | `audit_expression_help`, `audit_expression_policy_validate`, `audit_expression_policy_list`, `audit_expression_policy_get`, `audit_expression_policy_create`, `audit_expression_policy_update`, `audit_expression_policy_archive`, `audit_expression_binding_list`, `audit_expression_binding_set` |
| **Traces & Ingresses (Read-Only)** | `audit_trace_search`, `audit_trace_get`, `audit_ingress_list`, `audit_ingress_stats` |

### 3. Example Prompts

- *"Create a `file_operation` denylist blocking `read` on `**/.env` and `**/*.pem`, and bind it globally in `enforce` mode."*
- *"Call `audit_expression_help`, write a CEL denylist blocking `bash` commands targeting `prod.internal`, validate it, and bind it in `shadow` mode."*
- *"Search recent blocked traces and explain which rules matched."*

> **Safety boundary**: MCP write tools use optimistic locking (`expected_revision`), only allow archiving (never hard-deleting), and deliberately exclude one-time `allow` grants.

---

## Optional Cloud Sensitive-Content API

By default, `sensitive-content` stays `off` when no endpoint is configured.

You can plug in our hosted, low-false-positive **307M semantic sensitive-content detection & redaction API** (`v1.8-unified-dual-head-span`), which in a single forward pass distinguishes real credentials / identity / financial / health secrets from `.env.example` placeholders, Git hashes, and test fixtures, and returns **character-level sensitive `spans`** together with **redacted `safe_content`** (replacing secrets with `[REDACTED]`) — **Zero Data Retention** (request payloads are never logged or stored):

- **Online Playground (no login required)** & **Free API Key (500 calls/day)**: **[https://www.zhisoft.top/agent-audit](https://www.zhisoft.top/agent-audit)**
- **Accuracy, Masking & Latency Benchmarks**: See **[BENCHMARKS.md](BENCHMARKS.md)** (`96.58%` holdout F1, `1.55%` FPR, `0%` FPR on hard contrastive hashes/UUIDs/placeholders, `94.77%` effective secret masking).
- **On-premise deployment & enterprise customization**: Contact us from the page above for self-hosted deployments, custom rules, or higher daily quotas.

Add two lines to `~/.agent-audit/config.yaml` (or pass `--sensitive-url` / `--sensitive-api-key` to `agent-audit serve`) and `sensitive-content` will be **automatically enabled**. By default, **high-risk behavior (Shell AST / denylists / CEL) always blocks for human approval** (`agent-audit allow <trace>`), while **sensitive tool responses default to `mask` (in-place `[REDACTED]` redaction across Claude Code `PostToolUse` `updatedToolOutput`, `mcp-proxy`, and OpenCode/Pi with `AGENT_AUDIT_SENSITIVE_ACTION=mask`)** so your agent workflow isn't interrupted — configurable via `sensitive_action: mask | block | shadow | off`:

```yaml
# ~/.agent-audit/config.yaml
sensitive_url: "https://www.zhisoft.top/v1/chat/completions"
sensitive_api_key: "aa_live_..."
sensitive_action: mask   # mask (default: in-place [REDACTED]) | block | shadow | off
```

Or start directly via CLI:

```bash
agent-audit serve \
  --sensitive-url https://www.zhisoft.top/v1/chat/completions \
  --sensitive-api-key aa_live_... \
  --sensitive-action mask
```

### Direct REST API & Redaction Output (`safe_content` / `spans`)

You can also call `POST https://www.zhisoft.top/v1/sensitive/check` directly in your own pipeline to obtain both the allow/block verdict and the redacted text (the OpenAI-compatible `/v1/chat/completions` endpoint returns the same JSON fields inside `choices[0].message.content`):

```bash
curl -X POST https://www.zhisoft.top/v1/sensitive/check \
  -H "Authorization: Bearer aa_live_..." \
  -H "Content-Type: application/json" \
  -d '{"text": "export AWS_ACCESS_KEY_ID=AKIA4X9M2Q7P8L3K6N5R"}'
```

```json
{
  "code": 0,
  "data": {
    "action": "block",
    "categories": ["credentials"],
    "spans": [{ "category": "credentials", "start": 25, "end": 45 }],
    "span_status": "complete",
    "safe_content": "export AWS_ACCESS_KEY_ID=[REDACTED]",
    "role": { "verdict": "keep", "score": 0.924, "threshold": 0.5 }
  }
}
```

---

## Security

- Binds to `127.0.0.1` by default; refuses `--no-auth` or MCP binding on non-loopback interfaces.
- Creates `~/.agent-audit/audit.db` and `config.yaml` with `0700` directory / `0600` file permissions.
- Validates remote `--sensitive-url` against SSRF (HTTP/HTTPS only; blocks link-local and cloud metadata IPs).
- One-time allow grants are human-only (CLI / WebUI) and never exposed as MCP tools.

See [SECURITY.md](SECURITY.md) for details.

## License

Licensed under the [Apache License 2.0](LICENSE).
