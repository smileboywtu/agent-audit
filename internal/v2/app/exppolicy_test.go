package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func createExpressionPolicy(t *testing.T, service *Service, key string, effect domain.PolicyKind, rules ...domain.ExpressionRule) domain.ExpressionPolicy {
	t.Helper()
	created, err := service.CreateExpressionPolicy(domain.ExpressionPolicy{
		Key: key, DisplayName: key, Effect: effect, Combiner: domain.ExpressionCombinerAny,
	}, rules, "test")
	if err != nil {
		t.Fatalf("create expression policy %s: %v", key, err)
	}
	return created
}

func mustSetExpressionBinding(t *testing.T, service *Service, key string, scope domain.ListScope, agent, app string, mode domain.PolicyMode) domain.ExpressionBinding {
	t.Helper()
	binding, err := service.SetExpressionBinding(key, scope, agent, app, mode, 0, "test")
	if err != nil {
		t.Fatalf("bind expression policy %s: %v", key, err)
	}
	return binding
}

func bashSecretRule() domain.ExpressionRule {
	// 规格示例的可判定变体：bash 的 shell 提取器把 touch 映射为 create
	// 行为（file_op("write") 对 bash 无事实，写路径工具才有 write）。
	return domain.ExpressionRule{
		Key:    "bash-secret",
		Source: `tool == "bash" && file_op("create") && files[0].path.startsWith("/secrets/")`,
	}
}

// TestExpressionBlockOverridesDetection 覆盖规格 2.1：接入点条件黑名单
// （ingress_blacklist 300）压过 behavior（detection 100），决断 block 且
// decision_source=override。
func TestExpressionBlockOverridesDetection(t *testing.T) {
	service, _ := newTestService(t)
	createExpressionPolicy(t, service, "secret-write", domain.KindDenylist, bashSecretRule())
	mustSetExpressionBinding(t, service, "secret-write", domain.ListScopeIngress, "opencode", "default", domain.ModeEnforce)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"touch /secrets/key.pem"}`))
	if resp.Decision != domain.DecisionBlock {
		t.Fatalf("ingress expression denylist must block: %+v", resp)
	}
	if resp.DecisionSource != domain.SourceOverride {
		t.Fatalf("expression block must resolve via override, got %s", resp.DecisionSource)
	}
	var hit *Category
	for i := range resp.Categories {
		if resp.Categories[i].Type == "expression" {
			hit = &resp.Categories[i]
		}
	}
	if hit == nil {
		t.Fatalf("expression hit category missing: %+v", resp.Categories)
	}
	if hit.Code != "expression_hit" || len(hit.Evidence) != 1 || hit.Evidence[0] != "rule:bash-secret" {
		t.Fatalf("expression category = %+v, want rule:bash-secret evidence", hit)
	}
}

// TestExpressionHitEvidenceCategory 证明未命中不写类别、不产生候选效果。
func TestExpressionMissStaysAllow(t *testing.T) {
	service, _ := newTestService(t)
	createExpressionPolicy(t, service, "secret-write", domain.KindDenylist, bashSecretRule())
	mustSetExpressionBinding(t, service, "secret-write", domain.ListScopeIngress, "opencode", "default", domain.ModeEnforce)
	resp := submitSync(t, service, "read", json.RawMessage(`{"filePath":"/secrets/key.pem"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("expression miss must stay allow: %+v", resp)
	}
	for _, category := range resp.Categories {
		if category.Type == "expression" {
			t.Fatalf("miss must not write expression category: %+v", resp.Categories)
		}
	}
}

// TestIngressExpressionAllowOverridesGlobalListDeny 覆盖规格 2.1 第一例：
// 接入点条件白名单命中（500）+ 全局名单黑名单命中（200）+ behavior 判
// block → 决断 allow，override，其余 overridden。
func TestIngressExpressionAllowOverridesGlobalListDeny(t *testing.T) {
	service, _ := newTestService(t)
	createExpressionPolicy(t, service, "bash-allow", domain.KindAllowlist,
		domain.ExpressionRule{Key: "is-bash", Source: `tool == "bash"`})
	mustSetExpressionBinding(t, service, "bash-allow", domain.ListScopeIngress, "opencode", "default", domain.ModeEnforce)
	createListPolicy(t, service, "bash-deny", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"rm -rf /"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("ingress expression allowlist (500) must override list deny (200): %+v", resp)
	}
	if resp.DecisionSource != domain.SourceOverride {
		t.Fatalf("override source, got %s", resp.DecisionSource)
	}
}

// TestListAllowShortCircuitsExpressionDeny 覆盖规格 2.1 第三例：优先级更高
// 的名单白名单命中时，条件黑名单为 overridden；表达式不读取名单。
func TestListAllowShortCircuitsExpressionDeny(t *testing.T) {
	service, _ := newTestService(t)
	createExpressionPolicy(t, service, "bash-deny-expr", domain.KindDenylist,
		domain.ExpressionRule{Key: "is-bash", Source: `tool == "bash"`})
	mustSetExpressionBinding(t, service, "bash-deny-expr", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	createListPolicy(t, service, "bash-allow-list", domain.KindAllowlist, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact})
	mustSetBinding(t, service, "bash-allow-list", domain.ListScopeIngress, "opencode", "default", domain.ModeEnforce)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo ok"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("ingress list allowlist (500) must override global expression deny (200): %+v", resp)
	}
}

// TestExpressionPublishRejects 覆盖验收：list() / 非常量 matches / exists 宏 /
// 规则数 51 / file.path 全部拒绝发布。
func TestExpressionPublishRejects(t *testing.T) {
	service, _ := newTestService(t)
	cases := []struct {
		name  string
		rules []domain.ExpressionRule
		code  string
	}{
		{"list 引用", []domain.ExpressionRule{{Key: "r", Source: `list() != []`}}, domain.ErrExpressionInvalid},
		{"非常量 matches", []domain.ExpressionRule{{Key: "r", Source: `tool.matches(model)`}}, domain.ErrExpressionInvalid},
		{"exists 宏", []domain.ExpressionRule{{Key: "r", Source: `arg("$.x").exists(c, c.contains("y"))`}}, domain.ErrExpressionInvalid},
		{"file 单数", []domain.ExpressionRule{{Key: "r", Source: `file.path == "x"`}}, domain.ErrExpressionInvalid},
	}
	for _, tc := range cases {
		_, err := service.CreateExpressionPolicy(domain.ExpressionPolicy{
			Key: "reject-" + tc.name, DisplayName: "reject " + tc.name,
			Effect: domain.KindDenylist, Combiner: domain.ExpressionCombinerAny,
		}, tc.rules, "test")
		if err == nil || !strings.Contains(err.Error(), tc.code) {
			t.Errorf("%s: CreateExpressionPolicy = %v, want %s", tc.name, err, tc.code)
		}
	}
	tooMany := make([]domain.ExpressionRule, domain.MaxExpressionRules+1)
	for i := range tooMany {
		tooMany[i] = domain.ExpressionRule{Key: "r", Source: "true"}
	}
	if _, err := service.CreateExpressionPolicy(domain.ExpressionPolicy{
		Key: "reject-many", DisplayName: "reject many",
		Effect: domain.KindDenylist, Combiner: domain.ExpressionCombinerAny,
	}, tooMany, "test"); err == nil || !strings.Contains(err.Error(), domain.ErrExpressionLimitExceeded) {
		t.Errorf("51 rules: %v, want %s", err, domain.ErrExpressionLimitExceeded)
	}
	if views, _ := service.ListExpressionPolicies(false); len(views) != 0 {
		t.Fatalf("rejected publishes must not create policies, got %d", len(views))
	}
}

// TestExpressionSnapshotMissingYieldsUnknown 覆盖验收：enforce 条件策略快照
// 缺失时评估行 failed、调用决策 unknown。
func TestExpressionSnapshotMissingYieldsUnknown(t *testing.T) {
	service, memory := newTestService(t)
	createExpressionPolicy(t, service, "secret-write", domain.KindDenylist, bashSecretRule())
	mustSetExpressionBinding(t, service, "secret-write", domain.ListScopeIngress, "opencode", "default", domain.ModeEnforce)
	memory.mu.Lock()
	memory.ExprMemory.mu.Lock()
	if policy, ok := memory.ExprMemory.exprPolicies["secret-write"]; ok {
		delete(policy.versions, policy.policy.CurrentVersion)
	}
	memory.ExprMemory.mu.Unlock()
	memory.mu.Unlock()
	resp := submitSync(t, service, "bash", json.RawMessage(`{"filePath":"/secrets/key.pem"}`))
	if resp.Decision != domain.DecisionUnknown {
		t.Fatalf("enforce expression failure must degrade to unknown, got %s (%s)", resp.Decision, resp.DecisionSource)
	}
	evals := memory.Evals(resp.TraceID)
	for _, eval := range evals {
		if eval.PolicyKey == "secret-write" {
			if eval.Status != domain.EvalFailed || eval.ErrorCode != domain.ErrExpressionSnapshotUnavailable {
				t.Fatalf("eval = %+v, want failed/%s", eval, domain.ErrExpressionSnapshotUnavailable)
			}
			if eval.PolicyKind != string(domain.KindExpressionGroup) {
				t.Fatalf("policy_kind = %q, want expression_group", eval.PolicyKind)
			}
			if eval.Coverage != domain.CoverageNone {
				t.Fatalf("failed coverage = %q, want none", eval.Coverage)
			}
		}
	}
}

// TestExpressionBindingFailureFailOpen 覆盖验收：绑定解析失败不使 Submit
// 返回错误。
type failingExpressionStore struct {
	inner ExpressionPolicyStore
}

func (f failingExpressionStore) EffectiveExpressionBindings(context.Context, string, string) ([]domain.EffectiveExpressionBinding, error) {
	return nil, errors.New("binding lookup failed")
}

func (f failingExpressionStore) ExpressionSnapshot(ctx context.Context, key string, version int64) (domain.ExpressionPolicy, domain.ExpressionVersion, error) {
	return f.inner.ExpressionSnapshot(ctx, key, version)
}

func (f failingExpressionStore) IngressExpressionPolicies(ctx context.Context, agent, app string) ([]domain.IngressExpressionPolicyRow, error) {
	return f.inner.IngressExpressionPolicies(ctx, agent, app)
}

func TestExpressionBindingFailureFailOpen(t *testing.T) {
	service, memory := newTestService(t)
	createExpressionPolicy(t, service, "secret-write", domain.KindDenylist, bashSecretRule())
	mustSetExpressionBinding(t, service, "secret-write", domain.ListScopeIngress, "opencode", "default", domain.ModeEnforce)
	degraded := service.WithExpressions(failingExpressionStore{inner: memory})
	resp := submitSync(t, degraded, "bash", json.RawMessage(`{"command":"touch /secrets/key.pem"}`))
	if resp.Decision == "" {
		t.Fatalf("binding failure must fail-open, got %+v", resp)
	}
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("binding failure must not invent risk, got %s", resp.Decision)
	}
}

// TestExpressionEditAdvancesBinding 覆盖验收：发布后立刻再提交使用新版本。
func TestExpressionEditAdvancesBinding(t *testing.T) {
	service, _ := newTestService(t)
	createExpressionPolicy(t, service, "bash-deny", domain.KindDenylist,
		domain.ExpressionRule{Key: "is-bash", Source: `tool == "bash"`})
	mustSetExpressionBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo"}`))
	if resp.Decision != domain.DecisionBlock {
		t.Fatalf("v1 must block bash: %+v", resp)
	}
	updated, err := service.UpdateExpressionPolicy("bash-deny", "", "",
		"", []domain.ExpressionRule{{Key: "never", Source: `tool == "python"`}}, 1, "test")
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.CurrentVersion != 2 || updated.Revision != 2 {
		t.Fatalf("update = v%d r%d, want v2 r2", updated.CurrentVersion, updated.Revision)
	}
	// 不同 CallID 触发真实提交（同身份会是 replay）。
	resp, err = service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s1", CallID: "bash-2",
		Tool: "bash", Mode: "sync", Arguments: json.RawMessage(`{"command":"echo"}`),
		ClientIP: net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("v2 must allow bash: %+v", resp)
	}
	if _, err := service.UpdateExpressionPolicy("bash-deny", "", "", "", nil, 1, "test"); err == nil ||
		!strings.Contains(err.Error(), domain.ErrRevisionConflict) {
		t.Fatalf("stale revision must conflict, got %v", err)
	}
	if _, err := service.UpdateExpressionPolicy("bash-deny", "新名字", "", "", nil, 2, "test"); err != nil {
		t.Fatalf("rename at current revision: %v", err)
	}
	// 改名不改版本：规则未提交，current_version 仍是 2。
	policy, rules, err := service.GetExpressionPolicy("bash-deny")
	if err != nil {
		t.Fatal(err)
	}
	if policy.CurrentVersion != 2 || policy.DisplayName != "新名字" || len(rules) != 1 {
		t.Fatalf("rename must not publish version: %+v", policy)
	}
}

// TestExpressionAsyncEvalsAreTerminal 覆盖规格 2：async 汇合时条件策略行
// status 必须已是 succeeded/failed，不得 pending。
func TestExpressionAsyncEvalsAreTerminal(t *testing.T) {
	service, memory := newTestService(t)
	createExpressionPolicy(t, service, "bash-deny", domain.KindDenylist,
		domain.ExpressionRule{Key: "is-bash", Source: `tool == "bash"`})
	mustSetExpressionBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	resp, err := service.Submit(SubmitRequest{
		SourceAgent: "opencode", SessionID: "s1", CallID: "async-1",
		Tool: "bash", Mode: "async", Arguments: json.RawMessage(`{"command":"echo"}`),
		ClientIP: net.IPv4(127, 0, 0, 1),
	})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, eval := range memory.Evals(resp.TraceID) {
		if eval.PolicyKey == "bash-deny" {
			found = true
			if eval.Status == domain.EvalPending {
				t.Fatalf("expression eval must not be pending: %+v", eval)
			}
			if eval.Status != domain.EvalSucceeded {
				t.Fatalf("expression eval = %s, want succeeded", eval.Status)
			}
			if eval.PolicyKind != string(domain.KindExpressionGroup) {
				t.Fatalf("policy_kind = %q", eval.PolicyKind)
			}
		}
	}
	if !found {
		t.Fatal("async admission must include expression eval row")
	}
}

// TestExpressionIdentityConflicts 覆盖规格 5.3：条件策略与名单策略不得互抢
// key 或用户展示名。
func TestExpressionIdentityConflicts(t *testing.T) {
	service, _ := newTestService(t)
	createListPolicy(t, service, "shared-key", domain.KindDenylist, domain.TargetTool,
		domain.ListEntry{Value: "rm", MatchType: domain.MatchExact})
	if _, err := service.CreateExpressionPolicy(domain.ExpressionPolicy{
		Key: "shared-key", DisplayName: "expr-shared", Effect: domain.KindDenylist,
		Combiner: domain.ExpressionCombinerAny,
	}, []domain.ExpressionRule{{Key: "r", Source: "true"}}, "test"); err == nil ||
		!strings.Contains(err.Error(), domain.ErrPolicyKeyConflict) {
		t.Fatalf("same key must conflict, got %v", err)
	}
	if _, err := service.CreateExpressionPolicy(domain.ExpressionPolicy{
		Key: "expr-name", DisplayName: "shared-key", Effect: domain.KindDenylist,
		Combiner: domain.ExpressionCombinerAny,
	}, []domain.ExpressionRule{{Key: "r", Source: "true"}}, "test"); err == nil ||
		!strings.Contains(err.Error(), domain.ErrPolicyNameConflict) {
		t.Fatalf("same user display name must conflict, got %v", err)
	}
	// 反向：条件策略先建，名单后建同 key。
	if _, err := service.CreateExpressionPolicy(domain.ExpressionPolicy{
		Key: "expr-first", DisplayName: "expr-first", Effect: domain.KindDenylist,
		Combiner: domain.ExpressionCombinerAny,
	}, []domain.ExpressionRule{{Key: "r", Source: "true"}}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateListPolicy(domain.ListPolicy{
		Key: "expr-first", DisplayName: "expr-first-other", Effect: domain.KindDenylist,
		Target: domain.TargetTool,
	}, []domain.ListEntry{{Value: "rm", MatchType: domain.MatchExact}}, "test"); err == nil ||
		!strings.Contains(err.Error(), domain.ErrPolicyKeyConflict) {
		t.Fatalf("list must not take expression key, got %v", err)
	}
}

// TestValidateExpressionDoesNotWriteEvals 覆盖验收：试跑不产生评估行。
func TestValidateExpressionDoesNotWriteEvals(t *testing.T) {
	service, memory := newTestService(t)
	createExpressionPolicy(t, service, "bash-deny", domain.KindDenylist,
		domain.ExpressionRule{Key: "is-bash", Source: `tool == "bash"`})
	mustSetExpressionBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	submitted := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo"}`))
	before := len(memory.Evals(submitted.TraceID))
	verdicts, err := service.ValidateExpression(ValidateExpressionRequest{
		Combiner:      domain.ExpressionCombinerAny,
		Rules:         []domain.ExpressionRule{{Key: "again", Source: `tool == "bash"`}},
		SampleTraceID: submitted.TraceID,
	})
	if err != nil {
		t.Fatalf("validate with trace: %v", err)
	}
	if len(verdicts) != 1 || !verdicts[0].Matched {
		t.Fatalf("verdicts = %+v, want matched", verdicts)
	}
	if after := len(memory.Evals(submitted.TraceID)); after != before {
		t.Fatalf("validate must not write evals: before=%d after=%d", before, after)
	}
	// 无 trace：只做编译校验。
	if _, err := service.ValidateExpression(ValidateExpressionRequest{
		Combiner: domain.ExpressionCombinerAny,
		Rules:    []domain.ExpressionRule{{Key: "bad", Source: `list() != []`}},
	}); err == nil || !strings.Contains(err.Error(), domain.ErrExpressionInvalid) {
		t.Fatalf("validate compile-only = %v, want expression_invalid", err)
	}
	if _, err := service.ValidateExpression(ValidateExpressionRequest{
		Combiner:      domain.ExpressionCombinerAny,
		Rules:         []domain.ExpressionRule{{Key: "r", Source: "true"}},
		SampleTraceID: "ffffffffffffffffffffffffffffffff",
	}); err == nil {
		t.Fatal("missing trace must 404")
	}
}

// TestExpressionArchivedPolicyStopsEvaluating 覆盖归档后有效绑定失效。
func TestExpressionArchivedPolicyStopsEvaluating(t *testing.T) {
	service, _ := newTestService(t)
	createExpressionPolicy(t, service, "bash-deny", domain.KindDenylist,
		domain.ExpressionRule{Key: "is-bash", Source: `tool == "bash"`})
	mustSetExpressionBinding(t, service, "bash-deny", domain.ListScopeGlobal, "", "", domain.ModeEnforce)
	if _, err := service.SetExpressionPolicyStatus("bash-deny", domain.ListArchived, 1, "test"); err != nil {
		t.Fatal(err)
	}
	resp := submitSync(t, service, "bash", json.RawMessage(`{"command":"echo"}`))
	if resp.Decision != domain.DecisionAllow {
		t.Fatalf("archived policy must not evaluate: %+v", resp)
	}
	// 归档策略有活跃绑定，删除必须拒绝 policy_in_use。
	if err := service.DeleteExpressionPolicy("bash-deny", "test"); err == nil ||
		!strings.Contains(err.Error(), domain.ErrPolicyInUse) {
		t.Fatalf("delete with active binding must be policy_in_use, got %v", err)
	}
}
