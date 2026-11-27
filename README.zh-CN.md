# Agent Audit (OSS Lite)

[English](README.md) | [简体中文](README.zh-CN.md)

**面向 AI Coding Agent 的轻量级单文件运行时风控与审计引擎** —— 支持 Claude Code、Cursor、Windsurf、OpenCode、Pi 以及任意 MCP Server。

零外部数据库、无需 Docker、毫秒级 Shell AST 高危命令拦截、内置中英双语 WebUI、跨所有 Agent 通用的单次放行凭证。

![Agent Audit 演示](assets/demo.gif)

## WebUI 界面预览

| 审核概况（Dashboard） | 高风险拦截列表 | 审核详情与单次放行 |
| :---: | :---: | :---: |
| ![审核概况](assets/screenshots/01-dashboard.png) | ![高风险拦截](assets/screenshots/02-high-risk.png) | ![审核详情](assets/screenshots/03-trace-detail.png) |
| **接入点策略绑定** | **名单与 CEL 策略管理** | **策略命中监控** |
| ![接入点策略](assets/screenshots/04-ingress.png) | ![策略管理](assets/screenshots/05-policies.png) | ![策略监控](assets/screenshots/06-policy-monitor.png) |

---

## 功能特点

- **单文件静态二进制（`CGO_ENABLED=0`）**：内置纯 Go SQLite（`~/.agent-audit/audit.db`，`0600` 权限）与内置中英双语 WebUI，无需 PostgreSQL 和 Docker，开箱即用。
- **毫秒级行为风险引擎（`command-risk-v4`）**：基于 Shell AST 的确定性检测，1 毫秒内识别破坏性删除（`rm -rf /`）、远程代码执行（`curl ... | sh`）、反弹 Shell、权限提升与凭据读取。完整拦截清单与敏感文件边界见 **[RULES.zh-CN.md](RULES.zh-CN.md)**。
- **灵活的本地策略体系（`off | shadow | enforce`）**：
  - **黑白名单策略**：支持 `tool`、`skill`、`content`、`llm_model`、`file_operation` 五个维度与全局/接入点覆盖；
  - **CEL 条件表达式策略（`expr-v1`）**：支持精细条件组合、内置语法参考与历史记录试跑。
- **全主流 Agent 覆盖**：
  - **Claude Code**：原生 `PreToolUse` 实时阻断 + `PostToolUse` 审计（`agent-audit hook claude-code --enforce`）；
  - **任意 MCP 客户端（Cursor / Windsurf / Claude Desktop / OpenCode）**：透明 stdio 代理（`agent-audit mcp-proxy --enforce -- <原命令>`）；
  - **Pi / OpenCode**：提供轻量扩展脚本（`integrations/pi`、`integrations/opencode`）。
- **通用误报单次放行机制**：被拦下时提示 8 位 `trace` 前缀，由**人**在终端运行 `agent-audit allow <前缀>` 或在 WebUI 详情页点「单次放行」即可重试通过；不暴露给 MCP 工具，防止 Agent 自我放行。
- **内置 MCP 策略管理面**：支持在回环地址（`127.0.0.1:8769/mcp`，独立 MCP token 鉴权）让 Agent 直接查询审计记录与管理策略。
- **统一配置文件**：在 `~/.agent-audit/config.yaml` 配置一次端口、数据库路径与 Token，`serve`、`allow`、`hook`、`mcp-proxy` 全部自动共享。

---

## 运行逻辑与核心模块

```mermaid
flowchart LR
  subgraph Agents["AI Coding Agents"]
    CC["Claude Code<br/>(Pre/PostToolUse Hook)"]
    MCP["Cursor / Windsurf / Claude<br/>(agent-audit mcp-proxy)"]
    PI["Pi / OpenCode<br/>(扩展 Hook)"]
  end

  subgraph Engine["agent-audit（单文件 Go 引擎）"]
    API["HTTP API & 内置 WebUI<br/>127.0.0.1:8767"]
    GRANT["单次放行凭证 allow_grants<br/>（仅人工 CLI / WebUI 可创建）"]
    BEH["行为风险引擎<br/>(Shell AST · < 1 ms)"]
    POL["黑白名单 & CEL (expr-v1)<br/>策略引擎"]
    DEC["决策聚合器<br/>(allow / block / unknown)"]
    DB[("内置 SQLite<br/>~/.agent-audit/audit.db")]
    MCPS["MCP 管理服务<br/>127.0.0.1:8769/mcp"]
  end

  CLOUD["可选：云端敏感内容检测 API<br/>（每日免费 500 次 · 零正文留存）"]

  CC -->|sync| API
  MCP -->|sync| API
  PI -->|async 内联| API
  API --> GRANT --> POL --> BEH --> DEC --> DB
  DEC -. 可选 .-> CLOUD
  MCPS --> DB
```

| 模块 | 路径 | 职责说明 |
|---|---|---|
| CLI 与运行入口 | `cmd/agent-audit/` | `serve`、`check`、`allow`、`hook claude-code`、`mcp-proxy`、`init` 及 `~/.agent-audit/config.yaml` 加载 |
| 行为风险引擎 | `internal/v2/policy/behavior/` & `facts/` | Shell AST 解析（`mvdan.cc/sh/v3`）、文件操作事实提取与高危命令规则集 |
| 名单与 CEL 策略 | `internal/v2/policy/list/` & `expr/` | 多维度黑白名单匹配、沙箱化 CEL（`expr-v1`）编译与求值 |
| 决策聚合核心 | `internal/v2/decision/` & `app/` | 按优先级汇总最终结论（`allow-grant` > 白名单 > 黑名单 > 检测引擎） |
| 嵌入式存储 | `internal/v2/store/sqlite/` | 纯 Go SQLite（`modernc.org/sqlite`）WAL 持久化审计记录、策略、绑定与放行凭证 |
| WebUI 与接口层 | `internal/v2/httpapi/` & `webui/` | REST API、本机安全鉴权门禁与内嵌 Vue 3 + Element Plus 管理台 |
| MCP 控制面 | `internal/v2/mcp/` | 本机 Streamable HTTP MCP 服务，供 Agent 查询日志与编排策略 |

---

## 快速上手

### 1. 编译单文件二进制

```bash
go build -trimpath -ldflags='-s -w' -o agent-audit ./cmd/agent-audit
```

或使用 `mise` 一并重编前端与二进制：

```bash
mise run oss-build
```

### 2. 1 秒本地测试命令拦截（无需启动服务）

```bash
./agent-audit check --command "git status"
# ALLOW  (no behavior risk matched)

./agent-audit check --command "rm -rf /"
# BLOCK  destructive (rm_recursive_force_root)
```

### 3. 生成配置并启动本机服务

```bash
./agent-audit init --write-config   # 生成 ~/.agent-audit/config.yaml (0600)
./agent-audit serve                 # 管理台：http://127.0.0.1:8767
```

### 4. 接入你的 Coding Agent

运行 `./agent-audit init` 可直接打印完整配置片段：

**Claude Code（`~/.claude/settings.json`）**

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

**任意 MCP 客户端（Cursor / Windsurf / Claude Desktop / OpenCode）**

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

### 5. 误报单次放行

高危拦截时提示里会附带 8 位 `trace` 前缀：

```bash
agent-audit allow <trace前8位>              # 单次放行（默认 5 分钟有效）
agent-audit allow --uses 3 --ttl 10m <id>  # 自定义次数与有效期
```

或者直接在 WebUI（`http://127.0.0.1:8767`）的「审核详情」页点击 **「单次放行」**，再让 Agent 重试即可。

---

## 通过 MCP 管理风控规则与黑白名单

`agent-audit serve` 默认同时启动内置 **MCP Streamable HTTP** 服务（`http://127.0.0.1:8769/mcp`，仅限回环地址；可通过 `--mcp-listen` 或 `config.yaml` 的 `mcp_listen` 修改，设为 `off` 关闭）。接入后，你可以直接用自然语言让 Coding Agent 帮你查审计日志、增删改黑白名单、编写并校验 CEL 条件策略、切换绑定模式。

### 1. 获取 MCP Token 并接入客户端

在 WebUI「系统设置 → **MCP token**」生成/复制 token（或在 `~/.agent-audit/config.yaml` 预设 `mcp_token`），然后配置到支持 Streamable HTTP 的 MCP 客户端（如 Claude Code / Cursor / OpenCode）：

```json
{
  "mcpServers": {
    "agent-audit": {
      "type": "http",
      "url": "http://127.0.0.1:8769/mcp",
      "headers": {
        "Authorization": "Bearer <你的-MCP-token>"
      }
    }
  }
}
```

### 2. 内置 MCP 工具清单

| 功能域 | 工具名 |
|---|---|
| **黑白名单策略管理** | `audit_policy_list`、`audit_policy_get`、`audit_policy_create`、`audit_policy_update`、`audit_policy_archive`、`audit_binding_list`、`audit_binding_set` |
| **CEL 条件策略管理（`expr-v1`）** | `audit_expression_help`（语法参考）、`audit_expression_policy_validate`（编译校验与试跑）、`audit_expression_policy_list`、`audit_expression_policy_get`、`audit_expression_policy_create`、`audit_expression_policy_update`、`audit_expression_policy_archive`、`audit_expression_binding_list`、`audit_expression_binding_set` |
| **审计记录与接入点查询（只读）** | `audit_trace_search`、`audit_trace_get`、`audit_ingress_list`、`audit_ingress_stats` |

### 3. 自然语言操作示例

- *“帮我新建一条 `file_operation` 黑名单，禁止读取 `**/.env` 和 `**/*.pem`，并全局绑定为 `enforce`。”*
- *“先看下 `audit_expression_help`，再帮我写一条 CEL 规则拦截访问 `prod.internal` 的 `bash` 命令，校验通过后以 `shadow` 模式上线。”*
- *“查一下最近 10 条被拦截的审计记录，总结下主要命中了哪些规则。”*

> **安全边界**：MCP 写操作全部带 `expected_revision` 乐观锁，只支持归档（不提供物理删除），且**刻意不暴露单次放行（`allow`）接口**，避免被审计的 Agent 自我放行。

---

## 云端敏感内容检测 API 接入

未配置敏感内容检测地址时，`sensitive-content` 策略默认保持关闭（`off`），不会产生虚假安全感。

现已开放面向 AI Agent 工具返回内容的**低误报语义级敏感内容检测与脱敏 API**（`v1.8-unified-dual-head-span` 模型）：单次前向推理即可区分真实凭据/身份/金融/医疗敏感数据与 `.env.example` 占位符、Git 哈希、测试夹具，并同步返回**字符级敏感区间（`spans`）**与**脱敏后安全文本（`safe_content`，自动将敏感值替换为 `[REDACTED]`）**，全程 **Zero Data Retention 零正文留存**（不落盘、不写日志）：

- **免登录在线 Playground & 免费 API Key（每日 500 次）**：**[https://www.zhisoft.top/agent-audit](https://www.zhisoft.top/agent-audit)**
- **模型准确率、脱敏效果与耗时评测**：详见 **[BENCHMARKS.zh-CN.md](BENCHMARKS.zh-CN.md)**（留出集 F1 `96.58%`、FPR `1.55%`、困难哈希/占位符对照集误报率 `0%`、密钥有效掩码率 `94.77%`）。
- **私有化部署 & 企业定制**：如需内网独立部署、行业规则微调或更高每日额度，可通过上述页面联系我们获取方案。

只需在 `~/.agent-audit/config.yaml` 填入两行（或启动时传 `--sensitive-url` / `--sensitive-api-key`），`sensitive-content` 策略即会自动启用。默认策略分工明确：**高危 Shell / 行为风险一律拦截等待人工审批**（`agent-audit allow <trace>` 或 WebUI 单次放行），**敏感内容默认走 `mask` 原地脱敏**（完整支持 Claude Code `PostToolUse` `updatedToolOutput`、`mcp-proxy`，以及在 OpenCode/Pi 中通过 `AGENT_AUDIT_SENSITIVE_ACTION=mask` 开启，自动将真实密钥替换为 `[REDACTED]` 后放行，不打断 Agent 工作流），也可通过 `sensitive_action` 自由切换为 `block` / `shadow` / `off`：

```yaml
# ~/.agent-audit/config.yaml
sensitive_url: "https://www.zhisoft.top/v1/chat/completions"
sensitive_api_key: "aa_live_..."
sensitive_action: mask   # mask（默认：原地 [REDACTED] 脱敏） | block（整段拦截） | shadow | off
```

也可直接通过命令行启动：

```bash
agent-audit serve \
  --sensitive-url https://www.zhisoft.top/v1/chat/completions \
  --sensitive-api-key aa_live_... \
  --sensitive-action mask
```

### REST API 直接调用与脱敏结果（`safe_content` / `spans`）

也可以在自定义工作流中直接调用 `POST https://www.zhisoft.top/v1/sensitive/check`，一次请求同时拿到拦截判定、敏感区间定位与脱敏后安全文本（OpenAI 兼容接口 `/v1/chat/completions` 同样在 `choices[0].message.content` 中返回相同字段）：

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

## 安全设计

- 默认仅监听 `127.0.0.1`，非回环地址强制拒绝 `--no-auth` 与 MCP 服务绑定；
- `~/.agent-audit/audit.db` 与 `config.yaml` 自动以 `0700` 目录 / `0600` 文件权限创建；
- 远程 `--sensitive-url` 内置 SSRF 校验（仅限 HTTP/HTTPS，禁止链路本地与云元数据 IP）；
- 单次放行凭证仅允许人工经由本机 CLI 或 WebUI 创建，不暴露给 MCP 工具。

详见 [SECURITY.md](SECURITY.md)。

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 开源。
