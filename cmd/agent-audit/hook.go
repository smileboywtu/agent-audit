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
	HookSpecificOutput *claudeCodePreToolOutput `json:"hookSpecificOutput,omitempty"`
}

type claudeCodePreToolOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

type auditSubmitResponse struct {
	TraceID    string `json:"trace_id"`
	Decision   string `json:"decision"`
	Categories []struct {
		Type     string   `json:"type"`
		Code     string   `json:"code"`
		Evidence []string `json:"evidence"`
	} `json:"categories"`
}

func runHook(args []string) {
	if len(args) < 1 || args[0] != "claude-code" {
		fmt.Fprintf(os.Stderr, "usage: agent-audit hook claude-code [--enforce] [--server http://127.0.0.1:8767] [--app default]\n")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("hook claude-code", flag.ExitOnError)
	configPath := fs.String("config", "", "Config file path (default ~/.agent-audit/config.yaml)")
	enforce := fs.Bool("enforce", false, "Block high-risk tool calls during PreToolUse")
	serverURL := fs.String("server", "", "Local agent-audit daemon URL (defaults to config.yaml or http://127.0.0.1:8767)")
	token := fs.String("token", "", "Optional Bearer token (defaults to env/config.yaml)")
	appKey := fs.String("app", envOr("AGENT_AUDIT_APP", "default"), "App key for ingress grouping")
	timeout := fs.Duration("timeout", 2*time.Second, "Daemon request timeout (falls back to local evaluation)")
	_ = fs.Parse(args[1:])

	cfg, _ := loadConfig(*configPath)
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return // fail-open
	}
	out, err := handleClaudeCodeHook(context.Background(), raw, hookOptions{
		Enforce:   *enforce,
		ServerURL: effectiveServerURL(*serverURL, cfg),
		Token:     firstNonEmpty(*token, os.Getenv("AGENT_AUDIT_API_TOKEN"), cfg.APIToken),
		AppKey:    *appKey,
		Timeout:   *timeout,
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
	Enforce   bool
	ServerURL string
	Token     string
	AppKey    string
	Timeout   time.Duration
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
	decision, reasons, traceID := evaluateWithDaemonFallback(ctx, opts, evalRequest{
		SourceAgent:      "claude_code",
		App:              opts.AppKey,
		SessionID:        sessionID,
		CallID:           callID,
		Tool:             normalizeClaudeToolName(in.ToolName),
		WorkingDirectory: in.CWD,
		Arguments:        argsJSON,
		Result:           resultText,
	})

	if !isPost && opts.Enforce && decision == string(domain.DecisionBlock) {
		reason := formatBlockMessage("blocked high-risk tool call", reasons, traceID)
		resp := claudeCodeHookOutput{
			HookSpecificOutput: &claudeCodePreToolOutput{
				HookEventName:            "PreToolUse",
				PermissionDecision:       "deny",
				PermissionDecisionReason: reason,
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

type evalRequest struct {
	SourceAgent      string          `json:"source_agent"`
	App              string          `json:"app"`
	SessionID        string          `json:"session_id"`
	CallID           string          `json:"call_id"`
	Tool             string          `json:"tool"`
	Mode             string          `json:"mode"`
	WorkingDirectory string          `json:"working_directory,omitempty"`
	Arguments        json.RawMessage `json:"arguments"`
	Result           string          `json:"result,omitempty"`
}

func evaluateWithDaemonFallback(ctx context.Context, opts hookOptions, req evalRequest) (string, []string, string) {
	req.Mode = "sync"
	if opts.ServerURL != "" {
		if dec, reasons, traceID, ok := submitToDaemon(ctx, opts.ServerURL, opts.Token, opts.Timeout, req); ok {
			return dec, reasons, traceID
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
		return string(domain.DecisionBlock), outcome.Hit.Categories, ""
	}
	return string(domain.DecisionAllow), nil, ""
}

func submitToDaemon(ctx context.Context, baseURL, token string, timeout time.Duration, payload evalRequest) (string, []string, string, bool) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", nil, "", false
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/v2/tool-calls"
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", nil, "", false
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(httpReq)
	if err != nil {
		return "", nil, "", false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, "", false
	}
	var parsed auditSubmitResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return "", nil, "", false
	}
	reasons := make([]string, 0, len(parsed.Categories))
	for _, c := range parsed.Categories {
		if c.Code != "" {
			reasons = append(reasons, c.Code)
		}
	}
	return parsed.Decision, reasons, parsed.TraceID, true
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
	return string(trimmed)
}
