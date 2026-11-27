package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/behavior"
)

// claudeCodeHookInput matches Claude Code's PreToolUse and PostToolUse stdin JSON.
type claudeCodeHookInput struct {
	SessionID     string          `json:"session_id"`
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolUseID     string          `json:"tool_use_id"`
	CWD           string          `json:"cwd"`
	ToolInput     json.RawMessage `json:"tool_input"`
	ToolResponse  json.RawMessage `json:"tool_response"`
}

type claudeCodeHookOutput struct {
	HookSpecificOutput *claudeCodeHookSpecificOutput `json:"hookSpecificOutput,omitempty"`
}

type claudeCodeHookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
	UpdatedToolOutput        any    `json:"updatedToolOutput,omitempty"`
}

type auditSubmitResponse struct {
	TraceID     string `json:"trace_id"`
	Decision    string `json:"decision"`
	SafeContent string `json:"safe_content"`
	Redacted    bool   `json:"redacted"`
	Categories  []struct {
		Type     string   `json:"type"`
		Code     string   `json:"code"`
		Evidence []string `json:"evidence"`
	} `json:"categories"`
}

type evalOutcome struct {
	Decision    string
	Reasons     []string
	TraceID     string
	SafeContent string
	Redacted    bool
}

func runHook(args []string) {
	if len(args) < 1 || args[0] != "claude-code" {
		fmt.Fprintf(os.Stderr, "usage: agent-audit hook claude-code [--enforce] [--server http://127.0.0.1:8767] [--app default]\n")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("hook claude-code", flag.ExitOnError)
	configPath := fs.String("config", "", "Config file path (default ~/.agent-audit/config.yaml)")
	enforce := fs.Bool("enforce", false, "Block high-risk tool calls on PreToolUse and mask/block sensitive outputs on PostToolUse")
	serverURL := fs.String("server", "", "Local agent-audit daemon URL (defaults to config.yaml or http://127.0.0.1:8767)")
	token := fs.String("token", "", "Optional Bearer token (defaults to env/config.yaml)")
	appKey := fs.String("app", envOr("AGENT_AUDIT_APP", "default"), "App key for ingress grouping")
	timeout := fs.Duration("timeout", 2*time.Second, "Daemon request timeout for PreToolUse (falls back to local evaluation)")
	sensitiveAction := fs.String("sensitive-action", "", "Action for sensitive PostToolUse outputs: mask (default) | block | shadow | off")
	sensitiveTimeout := fs.Duration("sensitive-timeout", 0, "Daemon timeout for synchronous PostToolUse masking/blocking (default 10s)")
	_ = fs.Parse(args[1:])

	cfg, _ := loadConfig(*configPath)
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return // fail-open
	}
	out, err := handleClaudeCodeHook(context.Background(), raw, hookOptions{
		Enforce:          *enforce,
		ServerURL:        effectiveServerURL(*serverURL, cfg),
		Token:            firstNonEmpty(*token, os.Getenv("AGENT_AUDIT_API_TOKEN"), cfg.APIToken),
		AppKey:           *appKey,
		Timeout:          *timeout,
		SensitiveAction:  effectiveSensitiveAction(*sensitiveAction, cfg),
		SensitiveTimeout: effectiveSensitiveTimeout(*sensitiveTimeout, cfg, 10*time.Second),
	})
	if err != nil {
		return // fail-open
	}
	if len(out) > 0 {
		_, _ = os.Stdout.Write(out)
		_, _ = os.Stdout.Write([]byte("\n"))
	}
}

type hookOptions struct {
	Enforce          bool
	ServerURL        string
	Token            string
	AppKey           string
	Timeout          time.Duration
	SensitiveAction  string
	SensitiveTimeout time.Duration
}

func handleClaudeCodeHook(ctx context.Context, stdinJSON []byte, opts hookOptions) ([]byte, error) {
	var in claudeCodeHookInput
	if err := json.Unmarshal(stdinJSON, &in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.ToolName) == "" {
		return nil, nil
	}
	argsJSON := in.ToolInput
	if len(bytes.TrimSpace(argsJSON)) == 0 || !json.Valid(argsJSON) {
		argsJSON = json.RawMessage(`{}`)
	}
	sessionID := in.SessionID
	if sessionID == "" {
		sessionID = "claude-code-local"
	}
	callID := in.ToolUseID
	if callID == "" {
		callID = uuid.NewString()
	}
	isPost := strings.EqualFold(in.HookEventName, "PostToolUse")
	if isPost {
		// Use distinct call_id suffix for PostToolUse so it does not conflict with PreToolUse.
		callID += ":post"
	}

	resultText := extractResultText(in.ToolResponse)
	var resPayload *evalResultPayload
	if resultText != "" {
		resPayload = &evalResultPayload{Text: resultText}
	}
	evalOpts := opts
	action := opts.SensitiveAction
	if action == "" {
		action = "mask"
	}
	if isPost && opts.Enforce && resultText != "" && (action == "mask" || action == "block") {
		if evalOpts.SensitiveTimeout > 0 {
			evalOpts.Timeout = evalOpts.SensitiveTimeout
		} else if evalOpts.Timeout < 10*time.Second {
			evalOpts.Timeout = 10 * time.Second
		}
	}
	outcome := evaluateWithDaemonFallback(ctx, evalOpts, evalRequest{
		SourceAgent:      "claude_code",
		App:              opts.AppKey,
		SessionID:        sessionID,
		CallID:           callID,
		Tool:             normalizeClaudeToolName(in.ToolName),
		WorkingDirectory: in.CWD,
		Arguments:        argsJSON,
		Result:           resPayload,
	})

	if !isPost && opts.Enforce && outcome.Decision == string(domain.DecisionBlock) {
		reason := formatBlockMessage("blocked high-risk tool call", outcome.Reasons, outcome.TraceID)
		resp := claudeCodeHookOutput{
			HookSpecificOutput: &claudeCodeHookSpecificOutput{
				HookEventName:            "PreToolUse",
				PermissionDecision:       "deny",
				PermissionDecisionReason: reason,
			},
		}
		return json.Marshal(resp)
	}
	if isPost && opts.Enforce && outcome.Redacted && outcome.SafeContent != "" && (action == "mask" || action == "block") {
		replacement := outcome.SafeContent
		if action == "block" {
			replacement = formatBlockMessage("blocked sensitive tool output", outcome.Reasons, outcome.TraceID)
		}
		resp := claudeCodeHookOutput{
			HookSpecificOutput: &claudeCodeHookSpecificOutput{
				HookEventName:     "PostToolUse",
				UpdatedToolOutput: rewriteClaudeToolResponse(in.ToolResponse, replacement),
			},
		}
		return json.Marshal(resp)
	}
	return nil, nil
}

func formatBlockMessage(prefix string, reasons []string, traceID string) string {
	msg := "[agent-audit] " + prefix
	if len(reasons) > 0 {
		msg = fmt.Sprintf("[agent-audit] blocked: %s", strings.Join(reasons, ", "))
	}
	if len(traceID) >= 8 {
		shortID := traceID[:8]
		msg += fmt.Sprintf(" (trace=%s; if false positive, run: agent-audit allow %s)", shortID, shortID)
	}
	return msg
}

type evalResultPayload struct {
	Text string `json:"text"`
}

type evalRequest struct {
	SourceAgent      string             `json:"source_agent"`
	App              string             `json:"app"`
	SessionID        string             `json:"session_id"`
	CallID           string             `json:"call_id"`
	Tool             string             `json:"tool"`
	Mode             string             `json:"mode"`
	WorkingDirectory string             `json:"working_directory,omitempty"`
	Arguments        json.RawMessage    `json:"arguments"`
	Result           *evalResultPayload `json:"result,omitempty"`
}

func evaluateWithDaemonFallback(ctx context.Context, opts hookOptions, req evalRequest) evalOutcome {
	req.Mode = "sync"
	if opts.ServerURL != "" {
		if out, ok := submitToDaemon(ctx, opts.ServerURL, opts.Token, opts.Timeout, req); ok {
			return out
		}
	}
	// Fallback to in-process Shell AST behavior-risk evaluation so blocking works
	// even if the local daemon is not running.
	outcome := behavior.AnalyzeInput(behavior.Input{
		Tool:             req.Tool,
		WorkingDirectory: req.WorkingDirectory,
		Arguments:        req.Arguments,
	})
	_, matchedPtr, _, _ := outcome.Evaluation()
	if matchedPtr != nil && *matchedPtr {
		return evalOutcome{
			Decision: string(domain.DecisionBlock),
			Reasons:  outcome.Hit.Categories,
		}
	}
	return evalOutcome{Decision: string(domain.DecisionAllow)}
}

func submitToDaemon(ctx context.Context, baseURL, token string, timeout time.Duration, payload evalRequest) (evalOutcome, bool) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return evalOutcome{}, false
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/v2/tool-calls"
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return evalOutcome{}, false
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(httpReq)
	if err != nil {
		return evalOutcome{}, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return evalOutcome{}, false
	}
	var parsed auditSubmitResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return evalOutcome{}, false
	}
	reasons := make([]string, 0, len(parsed.Categories))
	for _, c := range parsed.Categories {
		if c.Code != "" {
			reasons = append(reasons, c.Code)
		}
	}
	return evalOutcome{
		Decision:    parsed.Decision,
		Reasons:     reasons,
		TraceID:     parsed.TraceID,
		SafeContent: parsed.SafeContent,
		Redacted:    parsed.Redacted,
	}, true
}

func normalizeClaudeToolName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash":
		return "bash"
	case "read":
		return "read"
	case "write":
		return "write"
	case "edit", "multiedit":
		return "edit"
	default:
		return strings.TrimSpace(name)
	}
}

func extractResultText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return s
	}
	var obj map[string]any
	if json.Unmarshal(trimmed, &obj) == nil {
		// Claude Code Bash tool_response: {"stdout":"...","stderr":"..."}
		_, hasStdout := obj["stdout"]
		_, hasStderr := obj["stderr"]
		if hasStdout || hasStderr {
			var parts []string
			if out, ok := obj["stdout"].(string); ok && out != "" {
				parts = append(parts, out)
			}
			if errOut, ok := obj["stderr"].(string); ok && errOut != "" {
				parts = append(parts, errOut)
			}
			return strings.Join(parts, "\n")
		}
		// Claude Code Read tool_response: {"file":{"content":"..."}}
		if fileObj, ok := obj["file"].(map[string]any); ok {
			if content, ok := fileObj["content"].(string); ok {
				return content
			}
		}
		// MCP CallToolResult: {"content":[{"type":"text","text":"..."}]}
		if blocks, ok := obj["content"].([]any); ok {
			var texts []string
			for _, item := range blocks {
				if blk, ok := item.(map[string]any); ok && blk["type"] == "text" {
					if t, ok := blk["text"].(string); ok {
						texts = append(texts, t)
					}
				}
			}
			if len(texts) > 0 {
				return strings.Join(texts, "\n\n")
			}
		}
		if content, ok := obj["content"].(string); ok {
			return content
		}
		if text, ok := obj["text"].(string); ok {
			return text
		}
	}
	return string(trimmed)
}

// rewriteClaudeToolResponse preserves the incoming Claude Code tool_response JSON shape
// while replacing text content with the redacted/blocked replacement string.
func rewriteClaudeToolResponse(raw json.RawMessage, replacement string) any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return replacement
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return replacement
	}
	var obj map[string]any
	if json.Unmarshal(trimmed, &obj) != nil {
		return replacement
	}
	_, hasStdout := obj["stdout"]
	_, hasStderr := obj["stderr"]
	if hasStdout || hasStderr {
		obj["stdout"] = replacement
		if hasStderr {
			obj["stderr"] = ""
		}
		return obj
	}
	if fileObj, ok := obj["file"].(map[string]any); ok {
		if _, ok := fileObj["content"].(string); ok {
			fileObj["content"] = replacement
			obj["file"] = fileObj
			return obj
		}
	}
	if blocks, ok := obj["content"].([]any); ok {
		replaced := false
		filtered := make([]any, 0, len(blocks))
		for _, item := range blocks {
			blk, isMap := item.(map[string]any)
			if isMap && blk["type"] == "text" {
				if !replaced {
					blk["text"] = replacement
					filtered = append(filtered, blk)
					replaced = true
				}
				continue
			}
			filtered = append(filtered, item)
		}
		if !replaced {
			filtered = append(filtered, map[string]any{"type": "text", "text": replacement})
		}
		obj["content"] = filtered
		return obj
	}
	if _, ok := obj["content"].(string); ok {
		obj["content"] = replacement
		return obj
	}
	if _, ok := obj["text"].(string); ok {
		obj["text"] = replacement
		return obj
	}
	return replacement
}
