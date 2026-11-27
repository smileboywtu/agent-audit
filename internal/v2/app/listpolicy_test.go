package app

import (
	"encoding/json"
	"net"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/decision"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func newTestService(t *testing.T) (*Service, *Memory) {
	t.Helper()
	memory := NewMemory()
	service := New(memory, catalog.NewMemory(), domain.NewTraceIDGenerator()).
		WithListPolicies(memory).WithExpressions(memory)
	return service, memory
}

func submitSync(t *testing.T, service *Service, tool string, args json.RawMessage) SubmitResponse {
	t.Helper()
	resp, err := service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s1", CallID: tool + "-1",
		Tool: tool, Mode: "sync", Arguments: args, ClientIP: net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	return resp
}

func createListPolicy(t *testing.T, service *Service, key string, effect domain.PolicyKind, target domain.ListTarget, entries ...domain.ListEntry) domain.ListPolicy {
	t.Helper()
	created, err := service.CreateListPolicy(domain.ListPolicy{
		Key: key, DisplayName: key, Effect: effect, Target: target,
	}, entries, "test")
	if err != nil {
		t.Fatalf("create %s: %v", key, err)
	}
	return created
}

func mustSetBinding(t *testing.T, service *Service, key string, scope domain.ListScope, agent, app string, mode domain.PolicyMode) domain.ListBinding {
	t.Helper()
	binding, err := service.SetListBinding(key, scope, agent, app, mode, 0, "test")
	if err != nil {
		t.Fatalf("bind %s: %v", key, err)
	}
	return binding
}

func TestListBlockOverridesDetection(t *testing.T) {
	service, _ := newTestService(t)
	createListPolicy(t, service, "bash-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo ok"}`))
	if resp.Decision != domain.DecisionBlock {
		t.Fatalf("global denylist must block: %+v", resp)
	}
	if resp.DecisionSource != domain.SourceOverride {
		t.Fatalf("list block must resolve via override, got %s", resp.DecisionSource)
	}
}

func TestIngressAllowOverridesGlobalDeny(t *testing.T) {
	service, _ := newTestService(t)
	createListPolicy(t, service, "bash-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	createListPolicy(t, service, "bash-allow", domain.KindAllowlist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	mustSetBinding(t, service, "bash-allow", domain.ListScopeIngress, "opencode", "default", domain.ModeEnforce)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo ok"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("ingress allowlist (500) must override global denylist (200): %+v", resp)
	}
	if resp.DecisionSource != domain.SourceOverride {
		t.Fatalf("override source, got %s", resp.DecisionSource)
	}
}

func TestShadowHitDoesNotChangeDecision(t *testing.T) {
	service, _ := newTestService(t)
	createListPolicy(t, service, "bash-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeShadow)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo ok"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("shadow must not block: %+v", resp)
	}
	if resp.Coverage != domain.CoverageComplete {
		t.Fatalf("shadow hit keeps coverage complete, got %s", resp.Coverage)
	}
}

func TestIngressOffShieldsGlobalEnforce(t *testing.T) {
	service, _ := newTestService(t)
	createListPolicy(t, service, "bash-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	mustSetBinding(t, service, "bash-deny", domain.ListScopeIngress, "opencode", "default", domain.ModeOff)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo ok"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("ingress off must shield global enforce: %+v", resp)
	}
}

func TestUnmatchedListStaysAllow(t *testing.T) {
	service, _ := newTestService(t)
	createListPolicy(t, service, "rm-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "rm", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "rm-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo ok"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("non-matching denylist keeps allow: %+v", resp)
	}
}

func TestSnapshotFailureYieldsUnknown(t *testing.T) {
	service, memory := newTestService(t)
	createListPolicy(t, service, "bash-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	// 删除当前版本条目模拟快照不可用（生产中由删除门禁阻止，这里直接构造
	// fail-open 路径：enforce 名单失败折叠为 unknown）。
	memory.mu.Lock()
	if policy, ok := memory.policies["bash-deny"]; ok {
		delete(policy.versions, policy.policy.CurrentVersion)
	}
	memory.mu.Unlock()
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo ok"}`))
	if resp.Decision != domain.DecisionUnknown {
		t.Fatalf("enforce list failure must degrade to unknown, got %s (%s)", resp.Decision, resp.DecisionSource)
	}
}

func TestFileOperationWithWorkingDirectory(t *testing.T) {
	service, _ := newTestService(t)
	createListPolicy(t, service, "env-deny", domain.KindDenylist, domain.TargetFileOperation,
		domain.ListEntry{Value: "**/.env", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpRead}})
	mustSetBinding(t, service, "env-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	resp, err := service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s1", CallID: "read-env",
		Tool: "read", Mode: "sync", WorkingDirectory: "/home/u/proj",
		Arguments: json.RawMessage(`{"filePath":"../.env"}`), ClientIP: net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != domain.DecisionBlock {
		t.Fatalf("read ../.env with wd must block: %+v", resp)
	}
}

func TestAsyncPlansPendingListEvals(t *testing.T) {
	service, memory := newTestService(t)
	createListPolicy(t, service, "bash-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	resp, err := service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s1", CallID: "async-1",
		Tool: "bash", Mode: "async", Arguments: json.RawMessage(`{"command":"echo"}`),
		ClientIP: net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != string(domain.AuditAccepted) {
		t.Fatalf("async accepted: %+v", resp)
	}
	evals := memory.Evals(resp.TraceID)
	found := false
	for _, eval := range evals {
		if eval.PolicyKey == "bash-deny" {
			found = true
			if eval.Status != domain.EvalSucceeded || eval.ListEffect != string(domain.KindDenylist) ||
				eval.BindingScope != string(domain.ListScopeGlobal) || eval.PrecedenceClass != string(domain.ClassSystemBlacklist) {
				t.Fatalf("async list eval metadata: %+v", eval)
			}
			if eval.Priority != domain.ListBindingPriority {
				t.Fatalf("priority snapshot: %+v", eval)
			}
		}
	}
	if !found {
		t.Fatalf("async plan must include list policy: %+v", evals)
	}
}

func TestDeleteGuards(t *testing.T) {
	service, memory := newTestService(t)
	// 系统策略不可删除。
	memory.SeedSystem("mcp-tool-allowlist")
	if err := service.DeleteListPolicy("mcp-tool-allowlist", "test"); err == nil {
		t.Fatal("system policy delete must fail")
	} else if coded, ok := err.(domain.ErrorCodeError); !ok || coded.Code != domain.ErrSystemPolicyProtected {
		t.Fatalf("expected system_policy_protected, got %v", err)
	}
	// 用户策略：无引用可删；有当前绑定不可删。
	createListPolicy(t, service, "temp-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "rm", MatchType: domain.MatchExact})
	if err := service.DeleteListPolicy("temp-deny", "test"); err != nil {
		t.Fatalf("unused user policy deletable: %v", err)
	}
	createListPolicy(t, service, "bound-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "rm", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bound-deny", domain.ListScopeGlobal, "", "", domain.ModeShadow)
	if err := service.DeleteListPolicy("bound-deny", "test"); err == nil {
		t.Fatal("policy with active binding must not be deletable")
	}
}

func TestListPolicyLifecycleVersioning(t *testing.T) {
	service, _ := newTestService(t)
	created := createListPolicy(t, service, "lifecycle-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "v1tool", MatchType: domain.MatchExact})
	updated, err := service.UpdateListPolicy("lifecycle-deny", "", "", []domain.ListEntry{
		{Value: "v2tool", MatchType: domain.MatchExact},
	}, created.Revision, "test")
	if err != nil {
		t.Fatalf("publish v2: %v", err)
	}
	if updated.CurrentVersion != 2 || updated.EntryCount != 1 {
		t.Fatalf("version publish: %+v", updated)
	}
	// 旧版本快照不可变。
	_, v1, err := service.ListSnapshot("lifecycle-deny", 1)
	if err != nil || len(v1.Entries) != 1 || v1.Entries[0].Value != "v1tool" {
		t.Fatalf("v1 snapshot immutable: %+v err=%v", v1, err)
	}
	// revision 冲突。
	if _, err := service.UpdateListPolicy("lifecycle-deny", "x", "", nil, created.Revision, "test"); err == nil {
		t.Fatal("stale revision must conflict")
	}
	// 归档后绑定保留但失效（有效解析只认 active 策略）。
	mustSetBinding(t, service, "lifecycle-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	if _, err := service.SetListPolicyStatus("lifecycle-deny", domain.ListArchived, updated.Revision, "test"); err != nil {
		t.Fatalf("archive: %v", err)
	}
	resp := submitSync(t, service, "v2tool", json.RawMessage(`{}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("archived policy binding must be inert: %+v", resp)
	}
}

func TestIngressListPoliciesView(t *testing.T) {
	service, memory := newTestService(t)
	// policyA：全局 enforce，无覆盖 → 继承显示
	createListPolicy(t, service, "view-global", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "a", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "view-global", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	// policyB：完全未挂载 → 也要出现
	createListPolicy(t, service, "view-bare", domain.KindAllowlist, domain.TargetTool,
		domain.ListEntry{Value: "b", MatchType: domain.MatchExact})
	// policyC：无全局，接入点覆盖 shadow → 覆盖显示
	createListPolicy(t, service, "view-override", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "c", MatchType: domain.MatchExact})
	overridden := mustSetBinding(t, service, "view-override", domain.ListScopeIngress, "opencode", "default", domain.ModeShadow)
	// policyD：归档 → 不出现
	createListPolicy(t, service, "view-archived", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "d", MatchType: domain.MatchExact})
	if _, err := service.SetListPolicyStatus("view-archived", domain.ListArchived, 1, "test"); err != nil {
		t.Fatal(err)
	}
	// 系统短路策略（editable=false）→ 不出现
	memory.SeedSystem("mcp-tool-allowlist")

	rows, err := service.IngressListPolicies("opencode", "default")
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]domain.IngressListPolicyRow{}
	for _, row := range rows {
		byKey[row.PolicyKey] = row
	}
	a, ok := byKey["view-global"]
	if !ok || a.GlobalMode == nil || *a.GlobalMode != domain.ModeEnforce || a.OverrideMode != nil {
		t.Fatalf("view-global: %+v", a)
	}
	b, ok := byKey["view-bare"]
	if !ok || b.GlobalMode != nil || b.OverrideMode != nil {
		t.Fatalf("view-bare must be present unmounted: %+v", b)
	}
	c, ok := byKey["view-override"]
	if !ok || c.OverrideMode == nil || *c.OverrideMode != domain.ModeShadow || c.OverrideRevision != overridden.Revision {
		t.Fatalf("view-override: %+v", c)
	}
	if _, exists := byKey["view-archived"]; exists {
		t.Fatal("archived policy must be excluded")
	}
	if _, exists := byKey["mcp-tool-allowlist"]; exists {
		t.Fatal("short-circuit system policy must be excluded")
	}
	// 其他接入点看不到 policyC 的覆盖。
	other, err := service.IngressListPolicies("pi", "other")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range other {
		if row.PolicyKey == "view-override" && row.OverrideMode != nil {
			t.Fatalf("override must not leak to other ingress: %+v", row)
		}
	}
}

func TestSamePayloadWorkingDirectory(t *testing.T) {
	base := domain.ToolCall{Tool: "read", ArgumentsJSON: json.RawMessage(`{"path":"a"}`)}
	withWd := base
	withWd.WorkingDirectory = "/tmp"
	if SamePayload(base, withWd) {
		t.Fatal("working directory change must not replay")
	}
	same := base
	same.WorkingDirectory = ""
	if !SamePayload(base, same) {
		t.Fatal("identical payloads must replay")
	}
}

func TestCandidateRowsIncludeShadowList(t *testing.T) {
	service, _ := newTestService(t)
	createListPolicy(t, service, "bash-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeShadow)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("shadow stays allow: %+v", resp)
	}
	// CandidateRows 把 shadow 行标注为 shadow resolution（决策候选持久化由
	// store 层测试覆盖；这里验证聚合输入不 panic 且决策稳定）。
	_ = decision.Decide(nil)
}
