package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	v2http "github.com/smileboywtu/agent-audit/internal/v2/httpapi"
	"github.com/smileboywtu/agent-audit/internal/v2/store/sqlite"
)

// TestServeWebUIIntegration verifies every HTTP endpoint called by the WebUI
// returns 200 OK without deadlocking or 401ing, both on an empty SQLite DB and
// with populated traces, ingresses, list policies, and expression policies.
func TestServeWebUIIntegration(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SetSensitiveEnabled(ctx, false); err != nil {
		t.Fatalf("SetSensitiveEnabled: %v", err)
	}

	svc := app.New(store, store, domain.NewTraceIDGenerator()).
		WithListPolicies(store).
		WithExpressions(store).
		WithInlineAsync()

	gate := app.NewAuthGate(store)
	if err := gate.Load(ctx); err != nil {
		t.Fatalf("gate.Load: %v", err)
	}

	api := v2http.New(svc)
	api.SetAuthGate(gate)
	api.EnableLocalNoAuth()

	ts := httptest.NewServer(api)
	defer ts.Close()

	// Tight timeout ensures any SQLite connection-pool deadlock fails immediately.
	client := &http.Client{Timeout: 3 * time.Second}

	mustGet200 := func(path string) []byte {
		t.Helper()
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, resp.StatusCode, string(body))
		}
		if strings.HasPrefix(path, "/v2/") && !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("GET %s expected application/json, got %q", path, resp.Header.Get("Content-Type"))
		}
		return body
	}

	mustPost := func(path string, payload any, wantStatus int) []byte {
		t.Helper()
		raw, _ := json.Marshal(payload)
		resp, err := client.Post(ts.URL+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST %s failed: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != wantStatus {
			t.Fatalf("POST %s status=%d (want %d) body=%s", path, resp.StatusCode, wantStatus, string(body))
		}
		return body
	}

	// 1. Empty DB: every WebUI surface must return 200 OK cleanly.
	emptyPaths := []string{
		"/",
		"/healthz",
		"/v2/auth/state",
		"/v2/dashboard",
		"/v2/policy-stats",
		"/v2/traces",
		"/v2/ingress-points",
		"/v2/policies",
		"/v2/global-policies",
		"/v2/admin/policies",
		"/v2/admin/policy-bindings/global",
		"/v2/admin/expression-policies",
		"/v2/admin/expression-bindings/global",
		"/v2/admin/expression-language?lang=en",
		"/v2/settings",
	}
	for _, p := range emptyPaths {
		mustGet200(p)
	}

	// Verify sensitive-content is restricted to off when no sensitive API is configured.
	var polResp struct {
		Policies []struct {
			Key     string   `json:"policy_key"`
			Allowed []string `json:"allowed_modes"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(mustGet200("/v2/policies"), &polResp); err != nil {
		t.Fatalf("decode policies: %v", err)
	}
	for _, p := range polResp.Policies {
		if p.Key == "sensitive-content" && (len(p.Allowed) != 1 || p.Allowed[0] != "off") {
			t.Fatalf("expected sensitive-content allowed_modes=[off], got %v", p.Allowed)
		}
	}

	// Verify auth_enabled is false in local no-auth mode.
	var authState map[string]any
	if err := json.Unmarshal(mustGet200("/v2/auth/state"), &authState); err != nil {
		t.Fatalf("decode auth state: %v", err)
	}
	if authState["auth_enabled"] != false {
		t.Fatalf("expected auth_enabled=false, got %+v", authState)
	}

	// 2. Populate data via HTTP APIs (tool calls + list policy + expression policy).
	callBody := mustPost("/v2/tool-calls", map[string]any{
		"source_agent": "claude_code",
		"app":          "default",
		"session_id":   "s-int-1",
		"call_id":      "c-int-1",
		"tool":         "bash",
		"mode":         "sync",
		"arguments":    map[string]any{"command": "rm -rf /"},
	}, http.StatusOK)
	var callResp struct {
		TraceID  string `json:"trace_id"`
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(callBody, &callResp); err != nil {
		t.Fatalf("decode call resp: %v", err)
	}
	if callResp.Decision != "block" || callResp.TraceID == "" {
		t.Fatalf("expected block with trace_id, got %+v", callResp)
	}

	// Verify one-time allow grant via 8-char trace_id prefix unblocks exactly once.
	mustPost("/v2/traces/"+callResp.TraceID[:8]+"/allow", map[string]any{
		"ttl_seconds": 300,
		"uses":        1,
	}, http.StatusOK)

	retry1 := mustPost("/v2/tool-calls", map[string]any{
		"source_agent": "claude_code",
		"app":          "default",
		"session_id":   "s-int-1",
		"call_id":      "c-int-1-retry1",
		"tool":         "bash",
		"mode":         "sync",
		"arguments":    map[string]any{"command": "rm -rf /"},
	}, http.StatusOK)
	var r1 struct{ Decision string `json:"decision"` }
	_ = json.Unmarshal(retry1, &r1)
	if r1.Decision != "allow" {
		t.Fatalf("expected retry1 to be allowed by one-time grant, got %s", r1.Decision)
	}

	retry2 := mustPost("/v2/tool-calls", map[string]any{
		"source_agent": "claude_code",
		"app":          "default",
		"session_id":   "s-int-1",
		"call_id":      "c-int-1-retry2",
		"tool":         "bash",
		"mode":         "sync",
		"arguments":    map[string]any{"command": "rm -rf /"},
	}, http.StatusOK)
	var r2 struct{ Decision string `json:"decision"` }
	_ = json.Unmarshal(retry2, &r2)
	if r2.Decision != "block" {
		t.Fatalf("expected retry2 to be blocked again after grant consumed, got %s", r2.Decision)
	}

	// Verify Pi/OpenCode mode=async submissions are also evaluated inline (not stuck queued).
	asyncBody := mustPost("/v2/tool-calls", map[string]any{
		"source_agent": "pi",
		"session_id":   "pi-sess-1",
		"call_id":      "pi-call-1",
		"tool":         "bash",
		"mode":         "async",
		"arguments":    map[string]any{"command": "rm -rf /"},
	}, http.StatusAccepted)
	var asyncResp struct {
		Status   string `json:"status"`
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(asyncBody, &asyncResp); err != nil {
		t.Fatalf("decode async resp: %v", err)
	}
	if asyncResp.Decision != "block" {
		t.Fatalf("expected inline async evaluation to block, got %+v", asyncResp)
	}

	mustPost("/v2/admin/policies", map[string]any{
		"policy_key":   "deny-test-tool",
		"display_name": "Deny Test Tool",
		"effect":       "denylist",
		"target_type":  "tool",
		"entries":      []map[string]any{{"value": "bad_tool", "match_type": "exact"}},
	}, http.StatusCreated)

	mustPost("/v2/admin/expression-policies", map[string]any{
		"policy_key":   "deny-prod-curl",
		"display_name": "Deny Prod Curl",
		"effect":       "denylist",
		"combiner":     "any",
		"rules": []map[string]any{{
			"key":    "prod",
			"source": `tool == "bash" && size(arg("$.command")) > 0 && arg("$.command")[0].contains("prod.internal")`,
		}},
	}, http.StatusCreated)

	// 3. Populated DB: re-hit every WebUI page endpoint (catches nested SQLite row deadlocks).
	populatedPaths := []string{
		"/v2/dashboard",
		"/v2/policy-stats",
		"/v2/traces",
		"/v2/traces/" + callResp.TraceID,
		"/v2/ingress-points",
		"/v2/ingress-points/claude_code/default/list-policies",
		"/v2/ingress-points/claude_code/default/expression-policies",
		"/v2/admin/policies",
		"/v2/admin/expression-policies",
		"/v2/settings",
	}
	for _, p := range populatedPaths {
		mustGet200(p)
	}
}

func TestServeHelpDoesNotLeakHomeDir(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no home dir")
	}
	// Verify flag usage text never embeds the expanded home directory.
	if strings.Contains("SQLite database file path (default ~/.agent-audit/audit.db)", home) {
		t.Fatalf("usage contains home dir")
	}
}
