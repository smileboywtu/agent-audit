package sqlite

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func TestSQLiteStoreEndToEnd(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Verify interface compliance.
	var (
		_ app.Store                 = store
		_ app.TraceStore            = store
		_ app.DashboardStore        = store
		_ app.IngressStatsStore     = store
		_ app.PolicyStatsStore      = store
		_ app.SettingsStore         = store
		_ catalog.Catalog           = store
		_ app.ListPolicyStore       = store
		_ app.ListAdminStore        = store
		_ app.ExpressionPolicyStore = store
		_ app.ExpressionAdminStore  = store
	)

	svc := app.New(store, store, domain.NewTraceIDGenerator()).
		WithListPolicies(store).
		WithExpressions(store)

	// 1. Submit a safe bash command and a dangerous bash command.
	res1, err := svc.Submit(app.SubmitRequest{
		SourceAgent: "claude_code",
		App:         "default",
		SessionID:   "sess-1",
		CallID:      "call-1",
		Tool:        "bash",
		Mode:        "sync",
		ClientIP:    net.ParseIP("127.0.0.1"),
		Arguments:   json.RawMessage(`{"command":"git status"}`),
	})
	if err != nil {
		t.Fatalf("Submit safe: %v", err)
	}
	if res1.Decision != domain.DecisionAllow {
		t.Fatalf("expected allow for git status, got %s", res1.Decision)
	}

	// Idempotent replay.
	res1Replay, err := svc.Submit(app.SubmitRequest{
		SourceAgent: "claude_code",
		App:         "default",
		SessionID:   "sess-1",
		CallID:      "call-1",
		Tool:        "bash",
		Mode:        "sync",
		ClientIP:    net.ParseIP("127.0.0.1"),
		Arguments:   json.RawMessage(`{"command":"git status"}`),
	})
	if err != nil || !res1Replay.Replay || res1Replay.TraceID != res1.TraceID {
		t.Fatalf("expected replay with same trace_id, got %+v err=%v", res1Replay, err)
	}

	res2, err := svc.Submit(app.SubmitRequest{
		SourceAgent: "claude_code",
		App:         "default",
		SessionID:   "sess-1",
		CallID:      "call-2",
		Tool:        "bash",
		Mode:        "sync",
		ClientIP:    net.ParseIP("127.0.0.1"),
		Arguments:   json.RawMessage(`{"command":"rm -rf /"}`),
	})
	if err != nil {
		t.Fatalf("Submit dangerous: %v", err)
	}
	if res2.Decision != domain.DecisionBlock {
		t.Fatalf("expected block for rm -rf /, got %s", res2.Decision)
	}

	// 2. Traces & Dashboard queries.
	now := time.Now().UTC()
	page, err := svc.ListTraces(app.TraceFilter{From: now.Add(-time.Hour), Until: now.Add(time.Hour), Limit: 20})
	if err != nil {
		t.Fatalf("ListTraces: %v", err)
	}
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("expected 2 traces, got total=%d items=%d", page.Total, len(page.Items))
	}

	detail, ok, err := svc.TraceDetail(res2.TraceID)
	if err != nil || !ok || detail.Decision != domain.DecisionBlock {
		t.Fatalf("TraceDetail failed: ok=%v err=%v decision=%s", ok, err, detail.Decision)
	}

	dash, err := svc.Dashboard(app.DashboardFilter{From: now.Add(-time.Hour), Until: now.Add(time.Hour), Bucket: "hour"})
	if err != nil {
		t.Fatalf("Dashboard: %v", err)
	}
	if dash.Summary.Total != 2 || dash.Summary.Block != 1 || dash.Summary.Allow != 1 {
		t.Fatalf("unexpected dashboard summary: %+v", dash.Summary)
	}

	// 3. List policy CRUD + global binding + enforcement.
	lp, err := svc.CreateListPolicy(domain.ListPolicy{
		Key:         "deny-secret-tool",
		DisplayName: "Deny Secret Tool",
		Owner:       domain.OwnerUser,
		Effect:      domain.KindDenylist,
		Target:      domain.TargetTool,
		Status:      domain.ListActive,
	}, []domain.ListEntry{{Value: "dump_secrets", MatchType: domain.MatchExact}}, "tester")
	if err != nil {
		t.Fatalf("CreateListPolicy: %v", err)
	}
	if _, err := svc.SetListBinding(lp.Key, domain.ListScopeGlobal, "", "", domain.ModeEnforce, 0, "tester"); err != nil {
		t.Fatalf("SetListBinding: %v", err)
	}

	res3, err := svc.Submit(app.SubmitRequest{
		SourceAgent: "claude_code",
		App:         "default",
		SessionID:   "sess-1",
		CallID:      "call-3",
		Tool:        "dump_secrets",
		Mode:        "sync",
		ClientIP:    net.ParseIP("127.0.0.1"),
		Arguments:   json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatalf("Submit list-blocked: %v", err)
	}
	if res3.Decision != domain.DecisionBlock {
		t.Fatalf("expected block from denylist, got %s", res3.Decision)
	}

	// 4. Expression policy CRUD + global binding.
	ep, err := svc.CreateExpressionPolicy(domain.ExpressionPolicy{
		Key:         "block-prod-curl",
		DisplayName: "Block Prod Curl",
		Owner:       domain.OwnerUser,
		Effect:      domain.KindDenylist,
		Status:      domain.ListActive,
		Combiner:    domain.ExpressionCombinerAny,
	}, []domain.ExpressionRule{{
		Key:    "prod_host",
		Source: `tool == "bash" && size(arg("$.command")) > 0 && arg("$.command")[0].contains("prod.internal")`,
	}}, "tester")
	if err != nil {
		t.Fatalf("CreateExpressionPolicy: %v", err)
	}
	if _, err := svc.SetExpressionBinding(ep.Key, domain.ListScopeGlobal, "", "", domain.ModeEnforce, 0, "tester"); err != nil {
		t.Fatalf("SetExpressionBinding: %v", err)
	}

	res4, err := svc.Submit(app.SubmitRequest{
		SourceAgent: "claude_code",
		App:         "default",
		SessionID:   "sess-1",
		CallID:      "call-4",
		Tool:        "bash",
		Mode:        "sync",
		ClientIP:    net.ParseIP("127.0.0.1"),
		Arguments:   json.RawMessage(`{"command":"curl https://prod.internal/api"}`),
	})
	if err != nil {
		t.Fatalf("Submit expr-blocked: %v", err)
	}
	if res4.Decision != domain.DecisionBlock {
		t.Fatalf("expected block from expression policy, got %s", res4.Decision)
	}
}

func TestSetSensitiveEnabledAutoPromotesUntouchedBindings(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = store.Close() }()

	if err := store.SetSensitiveEnabled(ctx, false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if err := store.EnsureIngress(ctx, "claude_code", "default"); err != nil {
		t.Fatalf("ensure ingress: %v", err)
	}
	modeOf := func(agent, appKey string) domain.PolicyMode {
		t.Helper()
		bs, err := store.Bindings(ctx, agent, appKey)
		if err != nil {
			t.Fatalf("bindings: %v", err)
		}
		for _, b := range bs {
			if b.PolicyKey == "sensitive-content" {
				return b.Mode
			}
		}
		t.Fatalf("sensitive-content binding not found for %s/%s", agent, appKey)
		return ""
	}
	if got := modeOf("claude_code", "default"); got != domain.ModeOff {
		t.Fatalf("expected off when disabled, got %q", got)
	}

	// Enabling sensitive API auto-promotes untouched default bindings (revision=1) to enforce.
	if err := store.SetSensitiveEnabled(ctx, true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if got := modeOf("claude_code", "default"); got != domain.ModeEnforce {
		t.Fatalf("expected auto-promoted enforce, got %q", got)
	}
	// New ingresses also default to enforce when enabled.
	if got := modeOf("mcp_proxy", "default"); got != domain.ModeEnforce {
		t.Fatalf("expected enforce for new ingress, got %q", got)
	}

	// If user explicitly turns it off (revision > 1), re-enabling on restart preserves user choice.
	if _, err := store.SetBinding(ctx, "claude_code", "default", "sensitive-content", domain.ModeOff, 1, "tester"); err != nil {
		t.Fatalf("manual set off: %v", err)
	}
	if err := store.SetSensitiveEnabled(ctx, true); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if got := modeOf("claude_code", "default"); got != domain.ModeOff {
		t.Fatalf("expected user-edited off binding to be preserved, got %q", got)
	}
}
