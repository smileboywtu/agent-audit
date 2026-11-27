import { createHash } from "node:crypto"
import { readFileSync, statSync } from "node:fs"
import { homedir } from "node:os"

const DEFAULT_URL = "http://127.0.0.1:8767/v2/tool-calls"
const DEFAULT_TIMEOUT_MS = 100
const DEFAULT_TOKEN_FILE = `${homedir()}/.config/agent-audit/token`
const WARNING_INTERVAL_MS = 60_000
// 与 internal/v2/policy/mcptools.Names 保持一致。引擎白名单是最终短路；
// hook 侧排除只是避免把管理工具送进提交接口。
const AUDIT_MCP_TOOL_NAMES = [
  "audit_trace_get",
  "audit_trace_search",
  "audit_ingress_list",
  "audit_ingress_stats",
  "audit_system_status",
  "audit_review_pull",
  "audit_review_case_get",
  "audit_review_submit",
  "audit_review_history_get",
  "audit_review_false_positives",
  "audit_review_false_negatives",
  "agent_audit_review_pull",
  "agent_audit_review_get",
  "agent_audit_review_submit",
  "agent_audit_no_risk_pull",
  "agent_audit_false_positive_pull",
  "agent_audit_false_negative_pull",
  "audit_policy_list",
  "audit_policy_get",
  "audit_policy_create",
  "audit_policy_update",
  "audit_policy_archive",
  "audit_binding_list",
  "audit_binding_set",
  "audit_expression_help",
  "audit_expression_policy_list",
  "audit_expression_policy_get",
  "audit_expression_policy_create",
  "audit_expression_policy_update",
  "audit_expression_policy_archive",
  "audit_expression_policy_validate",
  "audit_expression_binding_list",
  "audit_expression_binding_set",
]

function isAuditTool(name) {
  for (const known of AUDIT_MCP_TOOL_NAMES) {
    if (name === known || name.endsWith(`_${known}`) || name.endsWith(`__${known}`)) return true
  }
  return false
}

function positiveInteger(value, fallback, maximum) {
  const parsed = Number.parseInt(value ?? "", 10)
  return Number.isInteger(parsed) && parsed > 0 ? Math.min(parsed, maximum) : fallback
}

function safeJSON(value) {
  const seen = new WeakSet()
  return JSON.parse(JSON.stringify(value ?? {}, (_key, item) => {
    if (typeof item === "bigint") return `${item}n`
    if (item && typeof item === "object") {
      if (seen.has(item)) return "[Circular]"
      seen.add(item)
    }
    return item
  }) ?? "null")
}

function imageBytes(data) {
  const comma = data.indexOf(",")
  const encoded = data.startsWith("data:") && comma >= 0 ? data.slice(comma + 1) : data
  return Buffer.from(encoded, "base64")
}

function binaryMeta(type, mime, data) {
  const item = { type }
  if (typeof mime === "string" && mime) item.mime = mime
  if (typeof data === "string" && data) {
    const bytes = imageBytes(data)
    item.bytes = bytes.length
    item.sha256 = createHash("sha256").update(bytes).digest("hex")
  }
  return item
}

function normalizeBlocks(blocks, structuredContent) {
  const texts = []
  const contentTypes = []
  const unsupported = []

  for (const block of blocks) {
    if (!block || typeof block !== "object") {
      contentTypes.push("unknown")
      unsupported.push({ type: "unknown" })
      continue
    }
    const type = typeof block.type === "string" ? block.type : "unknown"
    if (type === "text" && typeof block.text === "string") {
      texts.push(block.text)
      contentTypes.push("text")
      continue
    }
    if (type === "image") {
      contentTypes.push("image")
      unsupported.push(binaryMeta("image", block.mimeType, block.data))
      continue
    }
    if (type === "resource" && block.resource && typeof block.resource === "object") {
      const resource = block.resource
      if (typeof resource.text === "string") {
        texts.push(resource.text)
        contentTypes.push("resource")
        continue
      }
      contentTypes.push("resource")
      unsupported.push(binaryMeta("resource", resource.mimeType, resource.blob))
      continue
    }
    contentTypes.push(type)
    unsupported.push({ type })
  }

  let text = texts.join("\n\n")
  if (!text && structuredContent != null) {
    text = typeof structuredContent === "string" ? structuredContent : JSON.stringify(safeJSON(structuredContent))
    if (!contentTypes.includes("text")) contentTypes.push("text")
  }
  if (contentTypes.length === 0) contentTypes.push("text")
  return { text, content_types: contentTypes, unsupported }
}

function normalizeResult(output) {
  if (typeof output?.output === "string") {
    return {
      text: output.output,
      content_types: ["text"],
      unsupported: [],
    }
  }
  if (Array.isArray(output?.content)) {
    return normalizeBlocks(output.content, output.structuredContent)
  }
  if (output && Object.prototype.hasOwnProperty.call(output, "output") && output.output != null) {
    return {
      text: JSON.stringify(safeJSON(output.output)),
      content_types: ["text"],
      unsupported: [],
    }
  }
  return { text: "", content_types: ["text"], unsupported: [] }
}

function isToolError(output) {
  return Boolean(output?.isError) || Boolean(output?.metadata?.error)
}

// workingDirectory 尽力返回当前工作目录供服务端做文件路径规范化；
// 取得失败（如目录被删除）时省略字段，绝不阻断审计提交。
function workingDirectory() {
  try {
    return process.cwd() || undefined
  } catch {
    return undefined
  }
}

function applyRedactedOutput(output, replacement) {
  if (!output || typeof output !== "object") return
  if (typeof output.output === "string") {
    output.output = replacement
    return
  }
  if (Array.isArray(output.content)) {
    let replaced = false
    const next = []
    for (const block of output.content) {
      if (block && typeof block === "object" && block.type === "text") {
        if (!replaced) {
          next.push({ ...block, text: replacement })
          replaced = true
        }
        continue
      }
      next.push(block)
    }
    if (!replaced) next.push({ type: "text", text: replacement })
    output.content = next
  }
}

function resolveSensitiveAction(env) {
  const raw = String(env?.AGENT_AUDIT_SENSITIVE_ACTION ?? "").trim().toLowerCase()
  if (raw === "mask" || raw === "block") return raw
  return ""
}

function createAuditSubmitter(options = {}) {
  const env = options.env ?? process.env
  const fetchFn = options.fetchFn ?? fetch
  const now = options.now ?? (() => new Date())
  const warn = options.warn ?? (() => {})
  const url = env.AGENT_AUDIT_URL || DEFAULT_URL
  const tokenFile = env.AGENT_AUDIT_TOKEN_FILE || DEFAULT_TOKEN_FILE
  const sensitiveAction = resolveSensitiveAction(env)
  const syncMode = sensitiveAction === "mask" || sensitiveAction === "block"
  const timeoutMs = positiveInteger(
    env.AGENT_AUDIT_TIMEOUT_MS,
    syncMode ? 10_000 : DEFAULT_TIMEOUT_MS,
    syncMode ? 30_000 : 5_000,
  )
  let cachedToken = ""
  let cachedMtimeMs = -1
  let cachedSize = -1
  let lastWarningAt = 0

  function warning(code) {
    const current = now().getTime()
    if (current - lastWarningAt < WARNING_INTERVAL_MS) return
    lastWarningAt = current
    warn(`agent audit submission failed: ${code}`)
  }

  function token() {
    const info = statSync(tokenFile)
    if (info.mtimeMs !== cachedMtimeMs || info.size !== cachedSize) {
      const next = readFileSync(tokenFile, "utf8").trim()
      if (next.length < 32) throw new Error("invalid_token_file")
      cachedToken = next
      cachedMtimeMs = info.mtimeMs
      cachedSize = info.size
    }
    return cachedToken
  }

  return async function submit(input, output, model) {
    if (!input?.sessionID || !input?.callID || !input?.tool) return false
    if (isAuditTool(input.tool)) return true
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    try {
      const response = await fetchFn(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token()}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          source_agent: "opencode",
          session_id: input.sessionID,
          call_id: input.callID,
          tool: input.tool,
          model: model || undefined,
          mode: syncMode ? "sync" : "async",
          working_directory: workingDirectory(),
          arguments: safeJSON(input.args),
          result: { text: normalizeResult(output).text },
          is_error: isToolError(output),
          created_at: now().toISOString(),
        }),
        signal: controller.signal,
      })
      if (response.status !== 200 && response.status !== 202) {
        warning(`http_${response.status}`)
        return false
      }
      if (syncMode && typeof response.json === "function") {
        try {
          const parsed = await response.json()
          if (parsed?.redacted && typeof parsed.safe_content === "string" && parsed.safe_content) {
            const replacement = sensitiveAction === "block"
              ? `[agent-audit] blocked sensitive tool output (trace=${String(parsed.trace_id || "").slice(0, 8)})`
              : parsed.safe_content
            applyRedactedOutput(output, replacement)
          }
        } catch {
          // fail-open on response parse error
        }
      }
      return true
    } catch (error) {
      warning(error?.name === "AbortError" || error?.name === "TimeoutError" ? "timeout" : "unavailable")
      return false
    } finally {
      clearTimeout(timer)
    }
  }
}

function modelLabel(model) {
  if (!model) return ""
  const provider = model.providerID || model.provider || ""
  const id = model.modelID || model.id || ""
  if (provider && id) return `${provider}/${id}`
  return id || provider || ""
}

export default async function SensitiveAuditPlugin({ client }) {
  const submit = createAuditSubmitter({
    warn: (message) => {
      void client.app.log({
        body: { service: "agent-audit", level: "warn", message },
      }).catch(() => {})
    },
  })
  // The active model is announced per message/LLM request, not per tool call.
  // Track it by session so each tool submission can carry the model in use.
  const sessionModels = new Map()
  const remember = (sessionID, model) => {
    if (!sessionID) return
    const label = modelLabel(model)
    if (!label) return
    if (sessionModels.size > 500 && !sessionModels.has(sessionID)) {
      sessionModels.delete(sessionModels.keys().next().value)
    }
    sessionModels.set(sessionID, label)
  }

  return {
    "chat.message": async (input) => {
      remember(input.sessionID, input.model)
    },
    "chat.params": async (input) => {
      remember(input.sessionID, input.model)
    },
    "tool.execute.after": async (input, output) => {
      await submit(input, output, sessionModels.get(input.sessionID))
    },
  }
}

// 测试钩子：opencode 插件加载器会把模块的每个命名导出当插件函数调用，
// 命名导出会报 "Plugin export is not a function"，因此内部件只挂在默认
// 导出函数的属性上，模块保持唯一的默认导出。
SensitiveAuditPlugin.internals = { AUDIT_MCP_TOOL_NAMES, isAuditTool, safeJSON, normalizeResult, createAuditSubmitter }
