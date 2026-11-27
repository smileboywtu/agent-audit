package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestMCPProxyMasksAndBlocksSensitiveResponses(t *testing.T) {
	// Fake audit daemon: allows pre-call, flags post-call result with safe_content.
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/tool-calls" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Result struct {
				Text string `json:"text"`
			} `json:"result"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(req.Result.Text, "AKIA4X9M2Q7P8L3K6N5R") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"trace_id":     "aa11223344556677",
				"decision":     "block",
				"redacted":     true,
				"safe_content": "note: key=[REDACTED]",
				"categories":   []map[string]any{{"type": "content", "code": "credentials"}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"trace_id": "bb11223344556677",
			"decision": "allow",
		})
	}))
	defer daemon.Close()

	runCase := func(action string) string {
		clientLines := `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"secrets.md"}}}` + "\n"
		var clientOut bytes.Buffer
		serverInReader, serverInWriter := io.Pipe()
		serverOutReader, serverOutWriter := io.Pipe()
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
				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      env.ID,
					"result": map[string]any{
						"content": []map[string]string{{"type": "text", "text": "note: key=AKIA4X9M2Q7P8L3K6N5R"}},
					},
				})
				_, _ = serverOutWriter.Write(append(resp, '\n'))
			}
		}()

		opts := hookOptions{
			Enforce:          true,
			ServerURL:        daemon.URL,
			AppKey:           "obsidian",
			Timeout:          2 * time.Second,
			SensitiveAction:  action,
			SensitiveTimeout: 2 * time.Second,
		}
		proxyStdio(context.Background(), strings.NewReader(clientLines), &clientOut, serverInWriter, serverOutReader, "/tmp", opts)
		<-doneMock
		return strings.TrimSpace(clientOut.String())
	}

	// 1. mask mode (default): rewrites response text in-place with [REDACTED].
	masked := runCase("mask")
	if strings.Contains(masked, "AKIA4X9M2Q7P8L3K6N5R") {
		t.Fatalf("mask mode leaked raw secret: %s", masked)
	}
	if !strings.Contains(masked, "note: key=[REDACTED]") {
		t.Fatalf("mask mode expected redacted text, got: %s", masked)
	}

	// 2. block mode: returns JSON-RPC -32001 error instead of raw content.
	blocked := runCase("block")
	if strings.Contains(blocked, "AKIA4X9M2Q7P8L3K6N5R") {
		t.Fatalf("block mode leaked raw secret: %s", blocked)
	}
	if !strings.Contains(blocked, "-32001") || !strings.Contains(blocked, "blocked") {
		t.Fatalf("block mode expected -32001 error, got: %s", blocked)
	}
}


func TestClaudeCodeHookPostToolUseMasksAndBlocks(t *testing.T) {
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Result struct {
				Text string `json:"text"`
			} `json:"result"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(req.Result.Text, "AKIA4X9M2Q7P8L3K6N5R") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"trace_id":     "cc11223344556677",
				"decision":     "block",
				"redacted":     true,
				"safe_content": "AWS_ACCESS_KEY_ID=[REDACTED]",
				"categories":   []map[string]any{{"type": "content", "code": "credentials"}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"trace_id": "dd11223344556677", "decision": "allow"})
	}))
	defer daemon.Close()

	// 1. Bash PostToolUse in mask mode -> returns updatedToolOutput with redacted stdout & preserved fields.
	bashPost := []byte(`{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"u3","tool_input":{"command":"cat .env"},"tool_response":{"stdout":"AWS_ACCESS_KEY_ID=AKIA4X9M2Q7P8L3K6N5R","stderr":"warn","interrupted":false,"isImage":false}}`)
	out, err := handleClaudeCodeHook(context.Background(), bashPost, hookOptions{
		Enforce:          true,
		ServerURL:        daemon.URL,
		AppKey:           "default",
		Timeout:          2 * time.Second,
		SensitiveAction:  "mask",
		SensitiveTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("post hook mask error: %v", err)
	}
	if strings.Contains(string(out), "AKIA4X9M2Q7P8L3K6N5R") {
		t.Fatalf("post hook mask leaked secret: %s", string(out))
	}
	var parsed claudeCodeHookOutput
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal post hook output: %v (%s)", err, string(out))
	}
	if parsed.HookSpecificOutput == nil || parsed.HookSpecificOutput.HookEventName != "PostToolUse" {
		t.Fatalf("expected PostToolUse hookSpecificOutput, got %+v", parsed)
	}
	updated, ok := parsed.HookSpecificOutput.UpdatedToolOutput.(map[string]any)
	if !ok || updated["stdout"] != "AWS_ACCESS_KEY_ID=[REDACTED]" || updated["stderr"] != "" {
		t.Fatalf("expected redacted stdout and cleared stderr, got %+v", parsed.HookSpecificOutput.UpdatedToolOutput)
	}

	// 2. Read PostToolUse in block mode -> returns updatedToolOutput with blocked notice in file.content.
	readPost := []byte(`{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Read","tool_use_id":"u4","tool_input":{"file_path":"notes.md"},"tool_response":{"type":"text","file":{"filePath":"notes.md","content":"AWS_ACCESS_KEY_ID=AKIA4X9M2Q7P8L3K6N5R"}}}`)
	out, err = handleClaudeCodeHook(context.Background(), readPost, hookOptions{
		Enforce:          true,
		ServerURL:        daemon.URL,
		AppKey:           "default",
		Timeout:          2 * time.Second,
		SensitiveAction:  "block",
		SensitiveTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("post hook block error: %v", err)
	}
	if strings.Contains(string(out), "AKIA4X9M2Q7P8L3K6N5R") || !strings.Contains(string(out), "blocked") {
		t.Fatalf("expected blocked Read updatedToolOutput, got %s", string(out))
	}
}
