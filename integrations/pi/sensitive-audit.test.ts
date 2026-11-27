import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import extension, { createAuditSubmitter, modelLabel, normalizeContent, TEXT_BLOCK_BOUNDARY } from "./sensitive-audit.ts";

function tokenFile(): string {
	const path = join(mkdtempSync(join(tmpdir(), "agent-audit-pi-")), "token");
	writeFileSync(path, "0123456789abcdef0123456789abcdef\n", { mode: 0o600 });
	return path;
}

test("normalizes text boundaries and image metadata without retaining base64", () => {
	const image = Buffer.from("fake-image-bytes");
	const normalized = normalizeContent([
		{ type: "text", text: "first" },
		{ type: "image", data: image.toString("base64"), mimeType: "image/png" },
		{ type: "text", text: "second" },
		{ type: "future-block", secret: "must-not-leak" },
	]);
	assert.equal(normalized.text, `first${TEXT_BLOCK_BOUNDARY}second`);
	assert.deepEqual(normalized.content_types, ["text", "image", "text", "future-block"]);
	assert.deepEqual(normalized.unsupported, [
		{ type: "image", mime: "image/png", bytes: image.length, sha256: createHash("sha256").update(image).digest("hex") },
		{ type: "future-block" },
	]);
	assert.ok(!JSON.stringify(normalized).includes(image.toString("base64")));
	assert.ok(!JSON.stringify(normalized).includes("must-not-leak"));
});

test("submits Pi identity and does not mutate the event", async () => {
	const event = {
		type: "tool_result",
		toolCallId: "call",
		toolName: "read",
		input: { path: "/tmp/file" },
		content: [{ type: "text", text: "contents" }],
		details: { truncated: false },
		isError: false,
	};
	const original = structuredClone(event);
	let request: any;
	const submit = createAuditSubmitter({
		env: { AGENT_AUDIT_TOKEN_FILE: tokenFile() },
		now: () => new Date("2026-10-02T00:00:00Z"),
		fetchFn: async (url, options) => {
			request = { url, options };
			return { status: 202 } as Response;
		},
	});
	assert.equal(await submit(event, "session"), true);
	assert.deepEqual(event, original);
	const body = JSON.parse(request.options.body);
	assert.equal(body.source_agent, "pi");
	assert.equal(body.session_id, "session");
	assert.equal(body.call_id, "call");
	assert.deepEqual(body.result, { text: "contents" });
	assert.equal(body.mode, "async");
});

test("includes the active model when Pi provides one", async () => {
	let request: any;
	const submit = createAuditSubmitter({
		env: { AGENT_AUDIT_TOKEN_FILE: tokenFile() },
		fetchFn: async (url, options) => {
			request = { url, options };
			return { status: 202 } as Response;
		},
	});
	const event = { toolCallId: "call", toolName: "read", input: {}, content: [{ type: "text", text: "ok" }], isError: false };
	assert.equal(await submit(event, "session", undefined, "anthropic/claude-sonnet-4"), true);
	assert.equal(JSON.parse(request.options.body).model, "anthropic/claude-sonnet-4");
	assert.equal(modelLabel({ provider: "openai", id: "gpt-5" }), "openai/gpt-5");
	assert.equal(modelLabel(undefined), "");
});

test("extension handler returns undefined and leaves the tool result unchanged", async () => {
	let handler: any;
	const pi = { on(name: string, value: any) { assert.equal(name, "tool_result"); handler = value; } };
	const originalFetch = globalThis.fetch;
	globalThis.fetch = async () => ({ status: 202 }) as Response;
	const path = tokenFile();
	const previousTokenFile = process.env.AGENT_AUDIT_TOKEN_FILE;
	process.env.AGENT_AUDIT_TOKEN_FILE = path;
	try {
		extension(pi);
		const event = { toolCallId: "call", toolName: "bash", input: { command: "true" }, content: [{ type: "text", text: "ok" }], isError: false };
		const original = structuredClone(event);
		const result = await handler(event, { sessionManager: { getSessionId: () => "session" }, signal: undefined });
		assert.equal(result, undefined);
		assert.deepEqual(event, original);
	} finally {
		globalThis.fetch = originalFetch;
		if (previousTokenFile === undefined) delete process.env.AGENT_AUDIT_TOKEN_FILE;
		else process.env.AGENT_AUDIT_TOKEN_FILE = previousTokenFile;
	}
});

test("fails open within the timeout", async () => {
	const submit = createAuditSubmitter({
		env: { AGENT_AUDIT_TOKEN_FILE: tokenFile(), AGENT_AUDIT_TIMEOUT_MS: "20" },
		warn: () => {},
		fetchFn: async (_url, options) => new Promise((_resolve, reject) => {
			options?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
		}),
	});
	const started = performance.now();
	assert.equal(await submit({ toolCallId: "call", toolName: "read", input: {}, content: [], isError: false }, "session"), false);
	assert.ok(performance.now() - started < 100);
});

test("does not recursively audit dedicated review tools", async () => {
	let called = false;
	const submit = createAuditSubmitter({
		fetchFn: async () => { called = true; return { status: 202 } as Response; },
	});
	assert.equal(await submit({ toolCallId: "call", toolName: "agent_audit_review_pull", input: {}, content: [{ type: "text", text: "sensitive" }] }, "session"), true);
	assert.equal(await submit({ toolCallId: "call", toolName: "audit_review_pull", input: {}, content: [{ type: "text", text: "sensitive" }] }, "session"), true);
	assert.equal(await submit({ toolCallId: "call", toolName: "mcp__agent-audit__audit_review_case_get", input: {}, content: [{ type: "text", text: "sensitive" }] }, "session"), true);
	assert.equal(called, false);
});


test("patches Pi tool_result content in-place when AGENT_AUDIT_SENSITIVE_ACTION=mask", async () => {
	const originalFetch = globalThis.fetch;
	const previousTokenFile = process.env.AGENT_AUDIT_TOKEN_FILE;
	const previousAction = process.env.AGENT_AUDIT_SENSITIVE_ACTION;
	process.env.AGENT_AUDIT_TOKEN_FILE = tokenFile();
	process.env.AGENT_AUDIT_SENSITIVE_ACTION = "mask";
	const bodies: any[] = [];
	globalThis.fetch = (async (_url: any, options: any) => {
		bodies.push(JSON.parse(String(options?.body ?? "{}")));
		return {
			status: 200,
			json: async () => ({
				trace_id: "aa11223344556677",
				decision: "block",
				redacted: true,
				safe_content: "key=[REDACTED]",
			}),
		} as unknown as Response;
	}) as typeof fetch;
	try {
		let handler: any;
		extension({ on: (name: string, fn: any) => { if (name === "tool_result") handler = fn; } });
		const event = { toolCallId: "call-mask", toolName: "read", input: { path: ".env" }, content: [{ type: "text", text: "key=AKIA4X9M2Q7P8L3K6N5R" }], isError: false };
		const patched = await handler(event, { sessionManager: { getSessionId: () => "session" }, signal: undefined });
		assert.equal(bodies[0].mode, "sync");
		assert.deepEqual(patched, { content: [{ type: "text", text: "key=[REDACTED]" }] });
	} finally {
		globalThis.fetch = originalFetch;
		if (previousTokenFile === undefined) delete process.env.AGENT_AUDIT_TOKEN_FILE;
		else process.env.AGENT_AUDIT_TOKEN_FILE = previousTokenFile;
		if (previousAction === undefined) delete process.env.AGENT_AUDIT_SENSITIVE_ACTION;
		else process.env.AGENT_AUDIT_SENSITIVE_ACTION = previousAction;
	}
});
