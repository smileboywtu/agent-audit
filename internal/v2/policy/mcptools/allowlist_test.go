package mcptools

import "testing"

func TestMatchAcceptsExactAndPrefixedNames(t *testing.T) {
	for _, name := range []string{
		"audit_trace_get",
		"mcp__agent-audit__audit_trace_get",
		"mcp__agent_audit__audit_review_submit",
		"agent-audit_audit_system_status",
		"agent_audit_review_pull",
		"agent_audit_no_risk_pull",
		"agent_audit_false_negative_pull",
	} {
		if !Match(name) {
			t.Fatalf("expected match: %s", name)
		}
	}
}

func TestMatchRejectsUnrelatedTools(t *testing.T) {
	for _, name := range []string{
		"",
		"bash",
		"Bash",
		"mcp__codegraph__codegraph_explore",
		"audit_trace_get_extra",
		"review_api.mjs",
	} {
		if Match(name) {
			t.Fatalf("unexpected match: %s", name)
		}
	}
}
