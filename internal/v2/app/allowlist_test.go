package app

import (
	"testing"

	"net"

	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/mcptools"
)

func TestSubmitMCPToolShortCircuitsDetectors(t *testing.T) {
	store := NewMemory()
	service := New(store, catalog.NewMemory(), domain.NewTraceIDGenerator())
	for _, tool := range []string{
		"audit_trace_get",
		"mcp__agent-audit__audit_review_submit",
		"agent_audit_review_pull",
		"agent_audit_false_negative_pull",
	} {
		resp, err := service.Submit(SubmitRequest{
			SourceAgent: "opencode", SessionID: "s-" + tool, CallID: "c1",
			Tool: tool, Mode: "sync", Arguments: []byte(`{"trace_id":"abc"}`),
			ResultText: "sensitive credential material", ClientIP: net.IPv4(127, 0, 0, 1),
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Decision != domain.DecisionAllow || resp.DecisionSource != domain.SourceOverride {
			t.Fatalf("%s decision=%s source=%s", tool, resp.Decision, resp.DecisionSource)
		}
		evals := store.Evals(resp.TraceID)
		if len(evals) != 1 || evals[0].PolicyKey != mcptools.PolicyKey || evals[0].Effect != "allow" {
			t.Fatalf("%s evals=%+v", tool, evals)
		}
	}
}

func TestSubmitOrdinaryToolDoesNotUseAllowlist(t *testing.T) {
	store := NewMemory()
	service := New(store, catalog.NewMemory(), domain.NewTraceIDGenerator())
	resp, err := service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s", CallID: "c1",
		Tool: "bash", Mode: "sync", Arguments: []byte(`{"command":"echo hi"}`),
		ResultText: "ok", ClientIP: net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.DecisionSource == domain.SourceOverride {
		t.Fatalf("ordinary tool used allowlist: %+v", resp)
	}
	for _, eval := range store.Evals(resp.TraceID) {
		if eval.PolicyKey == mcptools.PolicyKey {
			t.Fatalf("ordinary tool recorded allowlist: %+v", eval)
		}
	}
}
