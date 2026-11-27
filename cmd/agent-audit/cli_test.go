package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func TestValidateRemoteURL(t *testing.T) {
	valid := []string{
		"https://api.example.com/v1/sensitive/check",
		"http://127.0.0.1:8766/v1/chat/completions",
	}
	for _, u := range valid {
		if err := validateRemoteURL(u); err != nil {
			t.Fatalf("expected valid URL %q, got %v", u, err)
		}
	}
	invalid := []string{
		"file:///etc/passwd",
		"ftp://example.com/x",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"http://0.0.0.0:8000/",
	}
	for _, u := range invalid {
		if err := validateRemoteURL(u); err == nil {
			t.Fatalf("expected invalid URL %q to be rejected", u)
		}
	}
}

func TestClaudeCodeHookPreToolUse(t *testing.T) {
	ctx := context.Background()
	opts := hookOptions{Enforce: true, ServerURL: "", AppKey: "default", Timeout: time.Second}

	// Safe command -> no deny output.
	safeIn := []byte(`{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"u1","tool_input":{"command":"git status"}}`)
	out, err := handleClaudeCodeHook(ctx, safeIn, opts)
	if err != nil {
		t.Fatalf("safe hook error: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("expected empty output for safe command, got %s", string(out))
	}

	// Dangerous command -> PreToolUse deny JSON.
	badIn := []byte(`{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"u2","tool_input":{"command":"rm -rf /"}}`)
	out, err = handleClaudeCodeHook(ctx, badIn, opts)
	if err != nil {
		t.Fatalf("bad hook error: %v", err)
	}
	var parsed claudeCodeHookOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal deny output: %v (raw=%s)", err, string(out))
	}
	if parsed.HookSpecificOutput == nil || parsed.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("expected deny decision, got %+v", parsed)
	}
}

func TestMCPProxyBlocksDangerousAndForwardsSafe(t *testing.T) {
	clientLines := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bash","arguments":{"command":"rm -rf /"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bash","arguments":{"command":"echo hello"}}}`,
	}, "\n") + "\n"

	var clientOut bytes.Buffer
	serverInReader, serverInWriter := io.Pipe()
	serverOutReader, serverOutWriter := io.Pipe()

	// Mock upstream MCP server: echo back a JSON-RPC result for every forwarded request.
	var forwarded []string
	doneMock := make(chan struct{})
	go func() {
		defer close(doneMock)
		defer func() { _ = serverOutWriter.Close() }()
		dec := json.NewDecoder(serverInReader)
		for {
			var env jsonRPCEnvelope
			if err := dec.Decode(&env); err != nil {
				return
			}
			forwarded = append(forwarded, string(env.ID))
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      env.ID,
				"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": "hello"}}},
			})
			_, _ = serverOutWriter.Write(append(resp, '\n'))
		}
	}()

	opts := hookOptions{Enforce: true, ServerURL: "", AppKey: "test", Timeout: time.Second}
	proxyStdio(context.Background(), strings.NewReader(clientLines), &clientOut, serverInWriter, serverOutReader, "/tmp", opts)
	<-doneMock

	if len(forwarded) != 1 || forwarded[0] != "2" {
		t.Fatalf("expected only safe id=2 forwarded to upstream, got %v", forwarded)
	}
	outLines := strings.Split(strings.TrimSpace(clientOut.String()), "\n")
	if len(outLines) != 2 {
		t.Fatalf("expected 2 responses (1 blocked error + 1 forwarded result), got %d: %s", len(outLines), clientOut.String())
	}
	if !strings.Contains(outLines[0], "-32001") || !strings.Contains(outLines[0], "blocked") {
		t.Fatalf("expected id=1 to be blocked with -32001, got %s", outLines[0])
	}
	if !strings.Contains(outLines[1], `"hello"`) {
		t.Fatalf("expected id=2 to return upstream hello result, got %s", outLines[1])
	}
}
