package catalog

import (
	"context"
	"errors"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func TestSetBindingRequiresMatchingRevision(t *testing.T) {
	mem := NewMemory()
	ctx := context.Background()
	if err := mem.EnsureIngress(ctx, "custom", "finance-bot"); err != nil {
		t.Fatal(err)
	}
	changed, err := mem.SetBinding(ctx, "custom", "finance-bot", "behavior-risk", domain.ModeShadow, 1, "web")
	if err != nil {
		t.Fatal(err)
	}
	if changed.Binding.Mode != domain.ModeShadow || changed.Binding.Revision != 2 || !changed.Recorded {
		t.Fatalf("change=%+v", changed)
	}
	if _, err := mem.SetBinding(ctx, "custom", "finance-bot", "behavior-risk", domain.ModeOff, 1, "web"); !isConflict(err) {
		t.Fatalf("stale revision err=%v", err)
	}
	items, err := mem.Bindings(ctx, "custom", "finance-bot")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.PolicyKey == "behavior-risk" && item.Mode != domain.ModeShadow {
			t.Fatalf("stale write changed mode to %s", item.Mode)
		}
	}
	audit := mem.Audit()
	if len(audit) != 1 || audit[0].OldMode != domain.ModeEnforce || audit[0].NewRev != 2 {
		t.Fatalf("audit=%+v", audit)
	}
}

func TestSetBindingRejectsUnknownPolicy(t *testing.T) {
	mem := NewMemory()
	_, err := mem.SetBinding(context.Background(), "opencode", "default", "missing", domain.ModeOff, 1, "web")
	if !errors.Is(err, domain.ErrInvalidRequestError) {
		t.Fatalf("err=%v", err)
	}
	if len(mem.Audit()) != 0 {
		t.Fatal("invalid binding wrote an audit event")
	}
}

func TestDefaultBindingsExcludeGlobalAllowlist(t *testing.T) {
	for _, item := range DefaultBindings("opencode", "default") {
		if item.PolicyKey == "mcp-tool-allowlist" {
			t.Fatal("global allowlist must not be an ingress binding")
		}
	}
	if _, err := NewMemory().SetBinding(context.Background(), "opencode", "default", "mcp-tool-allowlist", domain.ModeOff, 1, "web"); !errors.Is(err, domain.ErrInvalidRequestError) {
		t.Fatalf("err=%v", err)
	}
}

func isConflict(err error) bool {
	var coded domain.ErrorCodeError
	return errors.As(err, &coded) && coded.Code == domain.ErrRevisionConflict
}

func TestSetIngressStatus(t *testing.T) {
	mem := NewMemory()
	ctx := context.Background()
	if err := mem.EnsureIngress(ctx, "custom", "finance-bot"); err != nil {
		t.Fatal(err)
	}

	// 关闭：revision 自增并写审计。
	change, err := mem.SetIngressStatus(ctx, "custom", "finance-bot", domain.IngressDisabled, 1, "web")
	if err != nil || !change.Recorded || change.Revision != 2 || change.OldStatus != domain.IngressDiscovered {
		t.Fatalf("disable change=%+v err=%v", change, err)
	}
	list, err := mem.ListIngress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Status != domain.IngressDisabled || list[0].Revision != 2 {
		t.Fatalf("list=%+v", list)
	}
	audit := mem.Audit()
	if len(audit) != 1 || audit[0].Action != "set_ingress_status" || audit[0].NewRev != 2 {
		t.Fatalf("audit=%+v", audit)
	}

	// 过期 revision 冲突（状态不变更时才写）。
	if _, err := mem.SetIngressStatus(ctx, "custom", "finance-bot", domain.IngressActive, 1, "web"); !isConflict(err) {
		t.Fatalf("stale revision err=%v", err)
	}
	// 同状态幂等短路：不写审计、revision 不变。
	replay, err := mem.SetIngressStatus(ctx, "custom", "finance-bot", domain.IngressDisabled, 1, "web")
	if err != nil || replay.Recorded || replay.Revision != 2 {
		t.Fatalf("replay change=%+v err=%v", replay, err)
	}
	if len(mem.Audit()) != 1 {
		t.Fatalf("idempotent switch wrote an audit event: %+v", mem.Audit())
	}
	// 重新开启。
	enable, err := mem.SetIngressStatus(ctx, "custom", "finance-bot", domain.IngressActive, 2, "web")
	if err != nil || !enable.Recorded || enable.Status != domain.IngressActive || enable.Revision != 3 {
		t.Fatalf("enable change=%+v err=%v", enable, err)
	}

	// 非法输入。
	if _, err := mem.SetIngressStatus(ctx, "custom", "finance-bot", domain.IngressStatus("bogus"), 3, "web"); !errors.Is(err, domain.ErrInvalidRequestError) {
		t.Fatalf("bogus status err=%v", err)
	}
	if _, err := mem.SetIngressStatus(ctx, "custom", "finance-bot", domain.IngressActive, 3, ""); !errors.Is(err, domain.ErrInvalidRequestError) {
		t.Fatalf("empty actor err=%v", err)
	}
}
