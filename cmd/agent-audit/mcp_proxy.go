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
	timeout := fs.Duration("timeout", 2*time.Second, "Daemon request timeout")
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
		Enforce:   *enforce,
		ServerURL: effectiveServerURL(*serverURL, cfg),
		Token:     firstNonEmpty(*token, os.Getenv("AGENT_AUDIT_API_TOKEN"), cfg.APIToken),
		AppKey:    *appKey,
		Timeout:   *timeout,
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

	// Goroutine: forward MCP server stdout -> client stdout, auditing tool responses.
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			writeClient(line)

			var env jsonRPCEnvelope
			if json.Unmarshal(line, &env) == nil && len(env.ID) > 0 && env.Method == "" {
				idKey := string(env.ID)
				pendMu.Lock()
				call, ok := pending[idKey]
				if ok {
					delete(pending, idKey)
				}
				pendMu.Unlock()
				if ok && opts.ServerURL != "" {
					resText := extractResultText(env.Result)
					go func(c pendingMCPCall, res string) {
						_, _, _ = evaluateWithDaemonFallback(ctx, opts, evalRequest{
							SourceAgent:      "mcp_proxy",
							App:              opts.AppKey,
							SessionID:        sessionID,
							CallID:           c.CallID + ":post",
							Tool:             c.Tool,
							WorkingDirectory: cwd,
							Arguments:        c.Arguments,
							Result:           res,
						})
					}(call, resText)
				}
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
				dec, reasons, traceID := evaluateWithDaemonFallback(ctx, opts, evalRequest{
					SourceAgent:      "mcp_proxy",
					App:              opts.AppKey,
					SessionID:        sessionID,
					CallID:           callID,
					Tool:             params.Name,
					WorkingDirectory: cwd,
					Arguments:        argsJSON,
				})
				if opts.Enforce && dec == string(domain.DecisionBlock) {
					msg := formatBlockMessage("MCP tool call blocked", reasons, traceID)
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
