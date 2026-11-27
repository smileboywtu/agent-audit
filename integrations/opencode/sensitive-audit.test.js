import assert from "node:assert/strict"
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import test from "node:test"

import { createHash } from "node:crypto"

import SensitiveAuditPlugin from "./sensitive-audit.js"

// 插件文件只能有默认导出（opencode 加载器把命名导出当插件函数），
// 内部件通过默认导出函数的 internals 属性取用。
const { createAuditSubmitter, normalizeResult, safeJSON } = SensitiveAuditPlugin.internals

const pluginSource = readFileSync(new URL("./sensitive-audit.js", import.meta.url), "utf8")

function installSource(source) {
  return source.replace(/^export (?!default)/gm, "")
}

function tokenFile() {
  const path = join(mkdtempSync(join(tmpdir(), "agent-audit-hook-")), "token")
  writeFileSync(path, "0123456789abcdef0123456789abcdef\n", { mode: 0o600 })
  return path
}

test("submits the OpenCode mapping and leaves values unchanged", async () => {
  const input = { sessionID: "session", callID: "call", tool: "read", args: { path: "/tmp/file" } }
  const output = { title: "file", output: "contents" }
  let request
  const submit = createAuditSubmitter({
    env: { AGENT_AUDIT_TOKEN_FILE: tokenFile() },
    now: () => new Date("2026-10-02T00:00:00Z"),
    fetchFn: async (url, options) => {
      request = { url, options }
      return { status: 202 }
    },
  })

  assert.equal(await submit(input, output), true)
  assert.deepEqual(input.args, { path: "/tmp/file" })
  assert.equal(output.output, "contents")
  const body = JSON.parse(request.options.body)
  assert.equal(request.url, "http://127.0.0.1:8767/v2/tool-calls")
  assert.equal(request.options.headers.Authorization, "Bearer 0123456789abcdef0123456789abcdef")
  assert.deepEqual(body, {
    source_agent: "opencode",
    session_id: "session",
    call_id: "call",
    tool: "read",
    mode: "async",
    working_directory: process.cwd(),
    arguments: { path: "/tmp/file" },
    result: { text: "contents" },
    is_error: false,
    created_at: "2026-10-02T00:00:00.000Z",
  })
})

test("omits working_directory when process.cwd fails instead of blocking submission", async () => {
  const originalCwd = process.cwd
  process.cwd = () => {
    throw new Error("removed")
  }
  try {
    let request
    const submit = createAuditSubmitter({
      env: { AGENT_AUDIT_TOKEN_FILE: tokenFile() },
      fetchFn: async (url, options) => {
        request = { url, options }
        return { status: 202 }
      },
    })
    const input = { sessionID: "session", callID: "call", tool: "bash", args: { command: "true" } }
    assert.equal(await submit(input, { output: "ok" }), true)
    const body = JSON.parse(request.options.body)
    assert.equal(body.working_directory, undefined)
    assert.equal(body.tool, "bash")
  } finally {
    process.cwd = originalCwd
  }
})

test("includes the active model when the plugin provides one", async () => {
  let request
  const submit = createAuditSubmitter({
    env: { AGENT_AUDIT_TOKEN_FILE: tokenFile() },
    fetchFn: async (url, options) => {
      request = { url, options }
      return { status: 202 }
    },
  })
  const input = { sessionID: "session", callID: "call", tool: "bash", args: {} }
  assert.equal(await submit(input, { output: "ok" }, "anthropic/claude-sonnet-4"), true)
  assert.equal(JSON.parse(request.options.body).model, "anthropic/claude-sonnet-4")
})

test("extracts MCP CallToolResult content instead of serializing undefined output as {}", async () => {
  const mcpOutput = {
    content: [
      { type: "text", text: "first chunk" },
      { type: "text", text: "second chunk" },
    ],
    structuredContent: { ignored: true },
    isError: false,
  }
  const original = structuredClone(mcpOutput)
  let request
  const submit = createAuditSubmitter({
    env: { AGENT_AUDIT_TOKEN_FILE: tokenFile() },
    now: () => new Date("2026-10-02T00:00:00Z"),
    fetchFn: async (url, options) => {
      request = { url, options }
      return { status: 202 }
    },
  })
  const input = { sessionID: "session", callID: "mcp-call", tool: "codegraph_codegraph_explore", args: { query: "review" } }
  assert.equal(await submit(input, mcpOutput), true)
  assert.deepEqual(mcpOutput, original)
  const body = JSON.parse(request.options.body)
  assert.equal(body.tool, "codegraph_codegraph_explore")
  assert.equal(body.is_error, false)
  assert.deepEqual(body.result, { text: "first chunk\n\nsecond chunk" })
})

test("keeps MCP isError and does not put image or resource blobs into result text", () => {
  const image = Buffer.from("fake-image-bytes")
  const blob = Buffer.from("binary-resource")
  const normalized = normalizeResult({
    content: [
      { type: "text", text: "visible" },
      { type: "image", mimeType: "image/png", data: image.toString("base64") },
      { type: "resource", resource: { uri: "mcp://file", mimeType: "application/octet-stream", blob: blob.toString("base64") } },
      { type: "future-block", secret: "must-not-leak" },
    ],
    isError: true,
  })
  assert.equal(normalized.text, "visible")
  assert.deepEqual(normalized.content_types, ["text", "image", "resource", "future-block"])
  assert.deepEqual(normalized.unsupported, [
    { type: "image", mime: "image/png", bytes: image.length, sha256: createHash("sha256").update(image).digest("hex") },
    { type: "resource", mime: "application/octet-stream", bytes: blob.length, sha256: createHash("sha256").update(blob).digest("hex") },
    { type: "future-block" },
  ])
  const encoded = JSON.stringify(normalized)
  assert.ok(!encoded.includes(image.toString("base64")))
  assert.ok(!encoded.includes(blob.toString("base64")))
  assert.ok(!encoded.includes("must-not-leak"))
})

test("falls back to structuredContent when MCP content has no text", () => {
  assert.deepEqual(
    normalizeResult({
      content: [{ type: "image", mimeType: "image/png", data: Buffer.from("x").toString("base64") }],
      structuredContent: { rows: 2 },
    }),
    {
      text: JSON.stringify({ rows: 2 }),
      content_types: ["image", "text"],
      unsupported: [{
        type: "image",
        mime: "image/png",
        bytes: 1,
        sha256: createHash("sha256").update(Buffer.from("x")).digest("hex"),
      }],
    },
  )
})

test("marks MCP isError without requiring metadata.error", async () => {
  let request
  const submit = createAuditSubmitter({
    env: { AGENT_AUDIT_TOKEN_FILE: tokenFile() },
    fetchFn: async (_url, options) => {
      request = options
      return { status: 202 }
    },
  })
  assert.equal(await submit(
    { sessionID: "session", callID: "err", tool: "cnequity-market-data_run_sql", args: {} },
    { content: [{ type: "text", text: "query failed" }], isError: true },
  ), true)
  assert.equal(JSON.parse(request.body).is_error, true)
  assert.equal(JSON.parse(request.body).result.text, "query failed")
})

test("prefers the native string output used by builtin OpenCode tools", () => {
  assert.deepEqual(
    normalizeResult({ title: "file", output: "contents", metadata: {} }),
    { text: "contents", content_types: ["text"], unsupported: [] },
  )
})

test("empty MCP content submits empty text instead of {}", () => {
  assert.deepEqual(
    normalizeResult({ content: [], isError: false }),
    { text: "", content_types: ["text"], unsupported: [] },
  )
  assert.deepEqual(
    normalizeResult({}),
    { text: "", content_types: ["text"], unsupported: [] },
  )
})

test("serializes bigint and circular values without throwing", () => {
  const value = { count: 1n }
  value.self = value
  assert.deepEqual(safeJSON(value), { count: "1n", self: "[Circular]" })
})

test("does not recursively audit dedicated review tools", async () => {
  let called = false
  const submit = createAuditSubmitter({
    fetchFn: async () => { called = true; return { status: 202 } },
  })
  assert.equal(await submit({ sessionID: "session", callID: "call", tool: "agent_audit_review_pull", args: {} }, { output: "sensitive case" }), true)
  assert.equal(await submit({ sessionID: "session", callID: "call", tool: "audit_trace_get", args: {} }, { output: "sensitive case" }), true)
  assert.equal(await submit({ sessionID: "session", callID: "call", tool: "mcp__agent-audit__audit_review_submit", args: {} }, { output: "sensitive case" }), true)
  assert.equal(await submit({ sessionID: "session", callID: "call", tool: "agent-audit_audit_system_status", args: {} }, { output: "sensitive case" }), true)
  assert.equal(called, false)
})

test("fails open when the service is unavailable", async () => {
  const warnings = []
  const submit = createAuditSubmitter({
    env: { AGENT_AUDIT_TOKEN_FILE: tokenFile() },
    warn: (message) => warnings.push(message),
    fetchFn: async () => { throw new Error("connection refused") },
  })
  const input = { sessionID: "session", callID: "call", tool: "bash", args: { command: "true" } }
  const output = { output: "ok" }
  assert.equal(await submit(input, output), false)
  assert.deepEqual(input.args, { command: "true" })
  assert.equal(output.output, "ok")
  assert.deepEqual(warnings, ["agent audit submission failed: unavailable"])
})

test("aborts within the configured timeout and rate limits warnings", async () => {
  const warnings = []
  const submit = createAuditSubmitter({
    env: { AGENT_AUDIT_TOKEN_FILE: tokenFile(), AGENT_AUDIT_TIMEOUT_MS: "20" },
    warn: (message) => warnings.push(message),
    fetchFn: async (_url, options) => new Promise((_resolve, reject) => {
      options.signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")))
    }),
  })
  const started = performance.now()
  const input = { sessionID: "session", callID: "call", tool: "read", args: {} }
  assert.equal(await submit(input, { output: "ok" }), false)
  const elapsed = performance.now() - started
  assert.ok(elapsed < 100, `elapsed ${elapsed}ms`)
  assert.equal(await submit({ ...input, callID: "call-2" }, { output: "ok" }), false)
  assert.deepEqual(warnings, ["agent audit submission failed: timeout"])
})

test("installed plugin exports only the default function", async () => {
  const installed = installSource(pluginSource)
  assert.equal(installed.includes("export function"), false)
  assert.equal(installed.includes("export const"), false)
  assert.equal(installed.includes("export {"), false)
  const mod = await import(`data:text/javascript,${encodeURIComponent(installed)}`)
  assert.deepEqual(Object.keys(mod), ["default"])
  assert.equal(typeof mod.default, "function")
  const hooks = await mod.default({ client: { app: { log: async () => {} } } })
  assert.equal(typeof hooks["tool.execute.after"], "function")
  assert.equal(typeof hooks["chat.message"], "function")
  assert.equal(typeof hooks["chat.params"], "function")
})

test("attaches the session model captured from chat hooks to tool submissions", async () => {
  const installed = installSource(pluginSource)
  const mod = await import(`data:text/javascript,${encodeURIComponent(installed)}`)
  const requests = []
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (_url, options) => {
    requests.push(JSON.parse(options.body))
    return { status: 202 }
  }
  try {
    const hooks = await mod.default({ client: { app: { log: async () => {} } } })
    await hooks["chat.message"]({ sessionID: "s1", model: { providerID: "openai", modelID: "gpt-5" } })
    await hooks["tool.execute.after"](
      { tool: "bash", sessionID: "s1", callID: "c1", args: {} },
      { title: "t", output: "ok", metadata: {} },
    )
    assert.equal(requests.length, 1)
    assert.equal(requests[0].model, "openai/gpt-5")
  } finally {
    globalThis.fetch = originalFetch
  }
})


test("masks tool output in-place when AGENT_AUDIT_SENSITIVE_ACTION=mask", async () => {
  const requests = []
  const submit = createAuditSubmitter({
    env: { AGENT_AUDIT_TOKEN_FILE: tokenFile(), AGENT_AUDIT_SENSITIVE_ACTION: "mask" },
    fetchFn: async (_url, options) => {
      requests.push(JSON.parse(options.body))
      return {
        status: 200,
        json: async () => ({
          trace_id: "aa11223344556677",
          decision: "block",
          redacted: true,
          safe_content: "secret=[REDACTED]",
        }),
      }
    },
  })
  const output = { title: "t", output: "secret=AKIA4X9M2Q7P8L3K6N5R", metadata: {} }
  const ok = await submit({ tool: "bash", sessionID: "s1", callID: "c-mask", args: {} }, output)
  assert.equal(ok, true)
  assert.equal(requests[0].mode, "sync")
  assert.equal(output.output, "secret=[REDACTED]")
})
