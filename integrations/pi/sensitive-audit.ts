import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";

const DEFAULT_URL = "http://127.0.0.1:8767/v2/tool-calls";
const DEFAULT_TIMEOUT_MS = 100;
const DEFAULT_TOKEN_FILE = `${homedir()}/.config/agent-audit/token`;
const WARNING_INTERVAL_MS = 60_000;
export const TEXT_BLOCK_BOUNDARY = "\n\n[PI_TEXT_BLOCK_BOUNDARY]\n\n";
// 与 internal/v2/policy/mcptools.Names 保持一致。引擎白名单是最终短路；
// hook 侧排除只是避免把管理工具送进提交接口。
export const AUDIT_MCP_TOOL_NAMES = [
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
];

export function isAuditTool(name: string): boolean {
	for (const known of AUDIT_MCP_TOOL_NAMES) {
		if (name === known || name.endsWith(`_${known}`) || name.endsWith(`__${known}`)) return true;
	}
	return false;
}

function positiveInteger(value: string | undefined, fallback: number, maximum: number): number {
	const parsed = Number.parseInt(value ?? "", 10);
	return Number.isInteger(parsed) && parsed > 0 ? Math.min(parsed, maximum) : fallback;
}

export function safeJSON(value: unknown): unknown {
	const seen = new WeakSet<object>();
	return JSON.parse(JSON.stringify(value ?? {}, (_key, item) => {
		if (typeof item === "bigint") return `${item}n`;
		if (item && typeof item === "object") {
			if (seen.has(item)) return "[Circular]";
			seen.add(item);
		}
		return item;
	}) ?? "null");
}

export function modelLabel(model: any): string {
	if (!model) return "";
	const provider = model.provider ?? "";
	const id = model.id ?? model.modelID ?? "";
	if (provider && id) return `${provider}/${id}`;
	return id || provider || "";
}

function imageBytes(data: string): Buffer {
	const comma = data.indexOf(",");
	const encoded = data.startsWith("data:") && comma >= 0 ? data.slice(comma + 1) : data;
	return Buffer.from(encoded, "base64");
}

export function normalizeContent(content: unknown): {
	text: string;
	content_types: string[];
	unsupported: Array<{ type: string; mime?: string; bytes?: number; sha256?: string }>;
} {
	const blocks = Array.isArray(content) ? content : [];
	const texts: string[] = [];
	const contentTypes: string[] = [];
	const unsupported: Array<{ type: string; mime?: string; bytes?: number; sha256?: string }> = [];

	for (const block of blocks) {
		if (!block || typeof block !== "object") {
			contentTypes.push("unknown");
			unsupported.push({ type: "unknown" });
			continue;
		}
		const value = block as Record<string, unknown>;
		if (value.type === "text" && typeof value.text === "string") {
			texts.push(value.text);
			contentTypes.push("text");
			continue;
		}
		if (value.type === "image" && typeof value.data === "string") {
			const bytes = imageBytes(value.data);
			contentTypes.push("image");
			unsupported.push({
				type: "image",
				mime: typeof value.mimeType === "string" ? value.mimeType : "application/octet-stream",
				bytes: bytes.length,
				sha256: createHash("sha256").update(bytes).digest("hex"),
			});
			continue;
		}
		const type = typeof value.type === "string" ? value.type : "unknown";
		contentTypes.push(type);
		unsupported.push({ type });
	}

	return { text: texts.join(TEXT_BLOCK_BOUNDARY), content_types: contentTypes, unsupported };
}

type SubmitterOptions = {
	env?: NodeJS.ProcessEnv;
	fetchFn?: typeof fetch;
	now?: () => Date;
	warn?: (message: string) => void;
};

// workingDirectory 尽力返回当前工作目录供服务端做文件路径规范化；
// 取得失败（如目录被删除）时省略字段，绝不阻断审计提交。
export function workingDirectory(): string | undefined {
	try {
		return process.cwd() || undefined;
	} catch {
		return undefined;
	}
}

function resolveSensitiveAction(env: NodeJS.ProcessEnv): "" | "mask" | "block" {
	const raw = String(env.AGENT_AUDIT_SENSITIVE_ACTION ?? "").trim().toLowerCase();
	if (raw === "mask" || raw === "block") return raw;
	return "";
}

function patchContentBlocks(content: unknown, replacement: string): Array<Record<string, unknown>> {
	const blocks = Array.isArray(content) ? content : [];
	let replaced = false;
	const next: Array<Record<string, unknown>> = [];
	for (const block of blocks) {
		if (block && typeof block === "object" && (block as Record<string, unknown>).type === "text") {
			if (!replaced) {
				next.push({ ...(block as Record<string, unknown>), text: replacement });
				replaced = true;
			}
			continue;
		}
		if (block && typeof block === "object") {
			next.push(block as Record<string, unknown>);
		}
	}
	if (!replaced) {
		next.push({ type: "text", text: replacement });
	}
	return next;
}

export function createAuditSubmitter(options: SubmitterOptions = {}) {
	const env = options.env ?? process.env;
	const fetchFn = options.fetchFn ?? fetch;
	const now = options.now ?? (() => new Date());
	const warn = options.warn ?? ((message: string) => console.warn(message));
	const url = env.AGENT_AUDIT_URL || DEFAULT_URL;
	const tokenFile = env.AGENT_AUDIT_TOKEN_FILE || DEFAULT_TOKEN_FILE;
	const sensitiveAction = resolveSensitiveAction(env);
	const syncMode = sensitiveAction === "mask" || sensitiveAction === "block";
	const timeoutMs = positiveInteger(
		env.AGENT_AUDIT_TIMEOUT_MS,
		syncMode ? 10_000 : DEFAULT_TIMEOUT_MS,
		syncMode ? 30_000 : 5_000,
	);
	let cachedToken = "";
	let cachedMtimeMs = -1;
	let cachedSize = -1;
	let lastWarningAt = 0;

	function warning(code: string) {
		const current = now().getTime();
		if (current - lastWarningAt < WARNING_INTERVAL_MS) return;
		lastWarningAt = current;
		warn(`agent audit submission failed: ${code}`);
	}

	function token(): string {
		const info = statSync(tokenFile);
		if (info.mtimeMs !== cachedMtimeMs || info.size !== cachedSize) {
			const next = readFileSync(tokenFile, "utf8").trim();
			if (next.length < 32) throw new Error("invalid_token_file");
			cachedToken = next;
			cachedMtimeMs = info.mtimeMs;
			cachedSize = info.size;
		}
		return cachedToken;
	}

	const submit = async function submit(event: Record<string, any>, sessionID: string, outerSignal?: AbortSignal, model?: string): Promise<boolean> {
		if (!sessionID || !event?.toolCallId || !event?.toolName) return false;
		if (isAuditTool(event.toolName)) return true;
		const controller = new AbortController();
		const abort = () => controller.abort();
		outerSignal?.addEventListener("abort", abort, { once: true });
		const timer = setTimeout(abort, timeoutMs);
		try {
			const response = await fetchFn(url, {
				method: "POST",
				headers: {
					Authorization: `Bearer ${token()}`,
					"Content-Type": "application/json",
				},
			body: JSON.stringify({
				source_agent: "pi",
				session_id: sessionID,
				call_id: event.toolCallId,
				tool: event.toolName,
				model: model || undefined,
				mode: syncMode ? "sync" : "async",
				working_directory: workingDirectory(),
				arguments: safeJSON(event.input),
				result: { text: normalizeContent(event.content).text },
				is_error: Boolean(event.isError),
				created_at: now().toISOString(),
			}),
			signal: controller.signal,
		});
		if (response.status !== 200 && response.status !== 202) {
			warning(`http_${response.status}`);
			return false;
		}
		if (syncMode && typeof response.json === "function") {
			try {
				const parsed: any = await response.json();
				if (parsed?.redacted && typeof parsed.safe_content === "string" && parsed.safe_content) {
					const replacement = sensitiveAction === "block"
						? `[agent-audit] blocked sensitive tool output (trace=${String(parsed.trace_id || "").slice(0, 8)})`
						: parsed.safe_content;
					(submit as any).lastReplacement = replacement;
				} else {
					(submit as any).lastReplacement = undefined;
				}
			} catch {
				(submit as any).lastReplacement = undefined;
			}
		} else {
			(submit as any).lastReplacement = undefined;
		}
			return true;
		} catch (error: any) {
			(submit as any).lastReplacement = undefined;
			warning(error?.name === "AbortError" || error?.name === "TimeoutError" ? "timeout" : "unavailable");
			return false;
		} finally {
			clearTimeout(timer);
			outerSignal?.removeEventListener("abort", abort);
		}
	};
	return submit;
}

export default function sensitiveAuditExtension(pi: any) {
	const submit = createAuditSubmitter();
	pi.on("tool_result", async (event: Record<string, any>, ctx: any) => {
		await submit(event, ctx.sessionManager.getSessionId(), ctx.signal, modelLabel(ctx.model));
		const replacement = (submit as any).lastReplacement;
		if (typeof replacement === "string" && replacement) {
			return { content: patchContentBlocks(event.content, replacement) };
		}
		// Default async mode: return undefined so Pi's tool result is not patched.
	});
}
