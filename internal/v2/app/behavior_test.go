package app

import (
	"encoding/json"
	"net"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/behavior"
)

func TestSubmitSyncBehaviorToolContextAndWorkingDir(t *testing.T) {
	store := NewMemory()
	service := New(store, catalog.NewMemory(), domain.NewTraceIDGenerator())

	// 1. Absolute path via structured write tool -> blocked as privilege_escalation.
	resp, err := service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s-beh", CallID: "c-abs",
		Tool: "write", Mode: "sync",
		Arguments: json.RawMessage(`{"filePath":"/etc/sudoers","content":"ALL ALL=(ALL) NOPASSWD: ALL"}`),
		ClientIP:  net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != domain.DecisionBlock {
		t.Fatalf("write /etc/sudoers decision=%s want block (categories=%+v)", resp.Decision, resp.Categories)
	}
	if len(resp.Categories) == 0 || resp.Categories[0].Code != behavior.CatPrivilege {
		t.Fatalf("write /etc/sudoers categories=%+v want %s", resp.Categories, behavior.CatPrivilege)
	}
	evals := store.Evals(resp.TraceID)
	if len(evals) != 1 || evals[0].PolicyKey != "behavior-risk" || evals[0].Coverage != domain.CoverageComplete {
		t.Fatalf("write /etc/sudoers evals=%+v", evals)
	}

	// 2. Relative path resolved with WorkingDirectory -> blocked.
	resp, err = service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s-beh", CallID: "c-rel",
		Tool: "write", Mode: "sync", WorkingDirectory: "/etc",
		Arguments: json.RawMessage(`{"filePath":"sudoers","content":"ALL ALL=(ALL) NOPASSWD: ALL"}`),
		ClientIP:  net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != domain.DecisionBlock {
		t.Fatalf("write sudoers with wd=/etc decision=%s want block", resp.Decision)
	}

	// 3. Normal workspace write -> allowed.
	resp, err = service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s-beh", CallID: "c-safe",
		Tool: "write", Mode: "sync", WorkingDirectory: "/tmp/workspace",
		Arguments: json.RawMessage(`{"filePath":"main.go","content":"package main"}`),
		ClientIP:  net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("safe workspace write decision=%s want allow", resp.Decision)
	}
}

func TestSubmitSyncBehaviorUnparsedSetsPartialCoverage(t *testing.T) {
	store := NewMemory()
	service := New(store, catalog.NewMemory(), domain.NewTraceIDGenerator())

	resp, err := service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s-unparsed", CallID: "c1",
		Tool: "bash", Mode: "sync",
		Arguments: json.RawMessage(`{"command":"echo 'unterminated"}`),
		ClientIP:  net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != domain.DecisionUnknown {
		t.Fatalf("unparsed decision=%s want unknown", resp.Decision)
	}
	if resp.Coverage == domain.CoverageComplete {
		t.Fatalf("unparsed response coverage must not be complete, got %s", resp.Coverage)
	}
	evals := store.Evals(resp.TraceID)
	if len(evals) != 1 {
		t.Fatalf("expected 1 eval, got %+v", evals)
	}
	if evals[0].Status != domain.EvalFailed || evals[0].ErrorCode != domain.ErrBehaviorUnparsed {
		t.Fatalf("unexpected eval status/error: %+v", evals[0])
	}
	if evals[0].Coverage != domain.CoveragePartial {
		t.Fatalf("unparsed eval coverage=%s want %s", evals[0].Coverage, domain.CoveragePartial)
	}
}
