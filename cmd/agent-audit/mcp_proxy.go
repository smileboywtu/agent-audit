package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

type jsonRPCEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type pendingMCPCall struct {
	Tool      string
	Arguments json.RawMessage
	CallID    string
}

func runMCPProxy(args []string) {
	// Split flags before "--" and upstream MCP command after "--".
	flagArgs := args
	var cmdArgs []string
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			cmdArgs = args[i+1:]
			break
		}
	}
	fs := flag.NewFlagSet("mcp-proxy", flag.ExitOnError)
	configPath := fs.String("config", "", "Config file path (default ~/.agent-audit/config.yaml)")
	enforce := fs.Bool("enforce", false, "Block high-risk MCP tools/call requests before forwarding")
	serverURL := fs.String("server", "", "Local agent-audit daemon URL (defaults to config.yaml or http://127.0.0.1:8767)")
	token := fs.String("token", "", "Optional Bearer token (defaults to env/config.yaml)")
	appKey := fs.String("app", envOr("AGENT_AUDIT_APP", "default"), "App key for ingress grouping")
	timeout := fs.Duration("timeout", 2*time.Second, "Daemon request timeout for pre-call checks")
	sensitiveAction := fs.String("sensitive-action", "", "Action for sensitive MCP tool responses: mask (default) | block | shadow | off")
	sensitiveTimeout := fs.Duration("sensitive-timeout", 0, "Daemon timeout for synchronous response masking/blocking (default 10s)")
	_ = fs.Parse(flagArgs)

	cfg, _ := loadConfig(*configPath)

	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintf(os.Stderr, "usage: agent-audit mcp-proxy [--enforce] [--server URL] [--app NAME] -- <mcp-server-cmd> [args...]\n")
		os.Exit(2)
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stderr = os.Stderr
	childIn, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-proxy stdin pipe: %v\n", err)
		os.Exit(1)
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-proxy stdout pipe: %v\n", err)
		os.Exit(1)
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "mcp-proxy start %q: %v\n", cmdArgs[0], err)
		os.Exit(1)
	}

	cwd, _ := os.Getwd()
	opts := hookOptions{
		Enforce:          *enforce,
		ServerURL:        effectiveServerURL(*serverURL, cfg),
		Token:            firstNonEmpty(*token, os.Getenv("AGENT_AUDIT_API_TOKEN"), cfg.APIToken),
		AppKey:           *appKey,
		Timeout:          *timeout,
		SensitiveAction:  effectiveSensitiveAction(*sensitiveAction, cfg),
		SensitiveTimeout: effectiveSensitiveTimeout(*sensitiveTimeout, cfg, 10*time.Second),
	}
	proxyStdio(context.Background(), os.Stdin, os.Stdout, childIn, childOut, cwd, opts)
	_ = childIn.Close()
	if err := cmd.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}

func proxyStdio(ctx context.Context, clientIn io.Reader, clientOut io.Writer, serverIn io.Writer, serverOut io.Reader, cwd string, opts hookOptions) {
	sessionID := "mcp-" + uuid.NewString()[:8]
	var (
		outMu   sync.Mutex
		pendMu  sync.Mutex
		pending = map[string]pendingMCPCall{}
		wg      sync.WaitGroup
	)
	writeClient := func(line []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = clientOut.Write(line)
		_, _ = clientOut.Write([]byte("\n"))
	}

	// Goroutine: forward MCP server stdout -> client stdout, auditing / masking tool responses.
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)

			var env jsonRPCEnvelope
			var call pendingMCPCall
			var matchedCall bool
			if json.Unmarshal(line, &env) == nil && len(env.ID) > 0 && env.Method == "" {
				idKey := string(env.ID)
				pendMu.Lock()
				call, matchedCall = pending[idKey]
				if matchedCall {
					delete(pending, idKey)
				}
				pendMu.Unlock()
			}

			if !matchedCall || opts.ServerURL == "" {
				writeClient(line)
				continue
			}

			resText := extractResultText(env.Result)
			action := opts.SensitiveAction
			if action == "" {
				action = "mask"
			}
			syncRedact := opts.Enforce && resText != "" && (action == "mask" || action == "block")
			if syncRedact {
				respOpts := opts
				if respOpts.SensitiveTimeout > 0 {
					respOpts.Timeout = respOpts.SensitiveTimeout
				} else if respOpts.Timeout < 10*time.Second {
					respOpts.Timeout = 10 * time.Second
				}
				outcome := evaluateWithDaemonFallback(ctx, respOpts, evalRequest{
					SourceAgent:      "mcp_proxy",
					App:              opts.AppKey,
					SessionID:        sessionID,
					CallID:           call.CallID + ":post",
					Tool:             call.Tool,
					WorkingDirectory: cwd,
					Arguments:        call.Arguments,
					Result:           &evalResultPayload{Text: resText},
				})
				if outcome.Redacted && outcome.SafeContent != "" {
					if action == "block" {
						msg := formatBlockMessage("MCP tool response blocked (sensitive content)", outcome.Reasons, outcome.TraceID)
						errResp, _ := json.Marshal(map[string]any{
							"jsonrpc": "2.0",
							"id":      env.ID,
							"error": map[string]any{
								"code":    -32001,
								"message": msg,
							},
						})
						writeClient(errResp)
						continue
					}
					if rewritten, ok := rewriteMCPResultLine(line, outcome.SafeContent); ok {
						writeClient(rewritten)
						continue
					}
				}
				writeClient(line)
				continue
			}

			writeClient(line)
			if resText != "" {
				go func(c pendingMCPCall, res string) {
					_ = evaluateWithDaemonFallback(ctx, opts, evalRequest{
						SourceAgent:      "mcp_proxy",
						App:              opts.AppKey,
						SessionID:        sessionID,
						CallID:           c.CallID + ":post",
						Tool:             c.Tool,
						WorkingDirectory: cwd,
						Arguments:        c.Arguments,
						Result:           &evalResultPayload{Text: res},
					})
				}(call, resText)
			}
		}
	}()

	// Main loop: forward client stdin -> MCP server stdin, intercepting tools/call.
	sc := bufio.NewScanner(clientIn)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var env jsonRPCEnvelope
		if json.Unmarshal(line, &env) == nil && env.Method == "tools/call" {
			var params mcpToolCallParams
			if json.Unmarshal(env.Params, &params) == nil && params.Name != "" {
				argsJSON := params.Arguments
				if len(argsJSON) == 0 || !json.Valid(argsJSON) {
					argsJSON = json.RawMessage(`{}`)
				}
				callID := uuid.NewString()
				outcome := evaluateWithDaemonFallback(ctx, opts, evalRequest{
					SourceAgent:      "mcp_proxy",
					App:              opts.AppKey,
					SessionID:        sessionID,
					CallID:           callID,
					Tool:             params.Name,
					WorkingDirectory: cwd,
					Arguments:        argsJSON,
				})
				if opts.Enforce && outcome.Decision == string(domain.DecisionBlock) {
					msg := formatBlockMessage("MCP tool call blocked", outcome.Reasons, outcome.TraceID)
					errResp, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      env.ID,
						"error": map[string]any{
							"code":    -32001,
							"message": msg,
						},
					})
					writeClient(errResp)
					continue
				}
				if len(env.ID) > 0 {
					pendMu.Lock()
					pending[string(env.ID)] = pendingMCPCall{
						Tool: params.Name, Arguments: argsJSON, CallID: callID,
					}
					pendMu.Unlock()
				}
			}
		}
		_, _ = serverIn.Write(line)
		_, _ = serverIn.Write([]byte("\n"))
	}
	if closer, ok := serverIn.(io.Closer); ok {
		_ = closer.Close()
	}
	wg.Wait()
}

// rewriteMCPResultLine replaces text payload(s) inside a JSON-RPC MCP CallToolResult
// with safeContent while preserving jsonrpc/id/isError and non-text content blocks.
func rewriteMCPResultLine(line []byte, safeContent string) ([]byte, bool) {
	var envelope map[string]any
	if err := json.Unmarshal(line, &envelope); err != nil {
		return nil, false
	}
	resObj, ok := envelope["result"].(map[string]any)
	if !ok {
		envelope["result"] = safeContent
		out, err := json.Marshal(envelope)
		return out, err == nil
	}
	if blocks, ok := resObj["content"].([]any); ok {
		replaced := false
		filtered := make([]any, 0, len(blocks))
		for _, item := range blocks {
			blk, isMap := item.(map[string]any)
			if isMap && blk["type"] == "text" {
				if !replaced {
					blk["text"] = safeContent
					filtered = append(filtered, blk)
					replaced = true
				}
				// Drop extra text blocks because safeContent already represents the joined text.
				continue
			}
			filtered = append(filtered, item)
		}
		if !replaced {
			filtered = append(filtered, map[string]any{"type": "text", "text": safeContent})
		}
		resObj["content"] = filtered
		envelope["result"] = resObj
		out, err := json.Marshal(envelope)
		return out, err == nil
	}
	resObj["text"] = safeContent
	envelope["result"] = resObj
	out, err := json.Marshal(envelope)
	return out, err == nil
}
