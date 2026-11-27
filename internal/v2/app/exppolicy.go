// 条件表达式策略（expr-v1）的提交路径求值与管理入口。
// 求值与名单并列进入 admission：绑定解析失败整组缺席（fail-open），
// 单条失败折叠为 failed 评估行，由 decision.Decide 按优先级聚合。
package app

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/decision"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/expr"
)

// ExpressionPolicyStore 是提交路径对条件策略的最小读取需求，由
// store/postgres 实现，测试用 ExprMemory 实现共享同一接口。
type ExpressionPolicyStore interface {
	EffectiveExpressionBindings(ctx context.Context, agentType, appKey string) ([]domain.EffectiveExpressionBinding, error)
	ExpressionSnapshot(ctx context.Context, policyKey string, version int64) (domain.ExpressionPolicy, domain.ExpressionVersion, error)
	// IngressExpressionPolicies 是接入点页的合并读视图：活跃条件策略 ×
	// 全局绑定 × 该接入点覆盖。
	IngressExpressionPolicies(ctx context.Context, agentType, appKey string) ([]domain.IngressExpressionPolicyRow, error)
}

// WithExpressions 注入条件策略存储；不注入时条件策略维度保持关闭，行为
// 与既有引擎完全一致。
func (s *Service) WithExpressions(store ExpressionPolicyStore) *Service {
	s.expressions = store
	return s
}

// expressionOutcome 是一次提交中全部条件策略评估的汇总。
type expressionOutcome struct {
	planned    []decision.PlannedPolicy
	evals      []EvalRecord
	categories []RoutedCategory
}

// evaluateExpressions 对一次 Tool Call 执行全部有效条件策略绑定。绑定解析
// 失败视为无条件策略（fail-open，不阻断提交）；单条评估失败折叠为 failed。
func (s *Service) evaluateExpressions(ctx context.Context, call domain.ToolCall) expressionOutcome {
	var out expressionOutcome
	if s.expressions == nil {
		return out
	}
	bindings, err := s.expressions.EffectiveExpressionBindings(ctx, call.AgentTypeSnapshot, call.AppKeySnapshot)
	if err != nil {
		return out
	}
	for _, binding := range bindings {
		if binding.Mode != domain.ModeShadow && binding.Mode != domain.ModeEnforce {
			continue
		}
		planned, eval, category := s.evaluateExpressionBinding(ctx, binding, call)
		if planned.Status == domain.EvalNotApplicable {
			// 与 behavior/名单路径一致：not_applicable 不产生评估行与候选。
			continue
		}
		out.planned = append(out.planned, planned)
		out.evals = append(out.evals, eval)
		if category != nil {
			out.categories = append(out.categories, *category)
		}
	}
	return out
}

// evaluateExpressionBinding 执行一条有效条件策略绑定：读取版本快照、校验
// 源码完整性、按 (version_id, sha) 缓存编译、组内求值并投影为标准计划/
// 评估/风险发现。
func (s *Service) evaluateExpressionBinding(ctx context.Context, binding domain.EffectiveExpressionBinding, call domain.ToolCall) (decision.PlannedPolicy, EvalRecord, *RoutedCategory) {
	versionLabel := strconv.FormatInt(binding.Version, 10)
	precedence := domain.ListPrecedenceClass(binding.Effect, binding.Scope)
	planned := decision.PlannedPolicy{
		PolicyKey:       binding.PolicyKey,
		PolicyVersion:   versionLabel,
		Kind:            binding.Effect,
		Mode:            binding.Mode,
		PrecedenceClass: precedence,
		Priority:        binding.Priority,
		Required:        binding.Mode == domain.ModeEnforce,
		Status:          domain.EvalSucceeded,
	}
	eval := EvalRecord{
		PolicyKey:       binding.PolicyKey,
		PolicyVersion:   versionLabel,
		PolicyKind:      string(domain.KindExpressionGroup),
		Mode:            binding.Mode,
		Status:          domain.EvalSucceeded,
		Coverage:        domain.CoverageComplete,
		Attempts:        1,
		ListEffect:      string(binding.Effect),
		BindingScope:    string(binding.Scope),
		PrecedenceClass: string(precedence),
		Priority:        binding.Priority,
	}
	fail := func(code string) (decision.PlannedPolicy, EvalRecord, *RoutedCategory) {
		planned.Status = domain.EvalFailed
		eval.Status = domain.EvalFailed
		eval.Coverage = domain.CoverageNone
		eval.ErrorCode = code
		return planned, eval, nil
	}
	_, version, err := s.expressions.ExpressionSnapshot(ctx, binding.PolicyKey, binding.Version)
	if err != nil {
		return fail(domain.ErrExpressionSnapshotUnavailable)
	}
	// 快照完整性：重算哈希与版本行存储值比对，不一致按数据损坏处理。
	if version.LanguageVersion != domain.ExpressionLanguageVersion ||
		domain.ExpressionSourceSha256(version.Combiner, version.Rules) != version.SHA256 {
		return fail(domain.ErrExpressionInvalid)
	}
	programs, err := expr.LookupOrCompile(version.ID, version.SHA256, version.Rules)
	if err != nil {
		return fail(expressionErrorCode(err))
	}
	started := time.Now()
	activation := expr.BuildActivation(call.Tool, call.AgentModel, call.ResultText, call.ArgumentsJSON, call.WorkingDirectory)
	matched, hits, errCode := expr.EvaluatePolicy(programs, version.Combiner, activation)
	eval.LatencyMS = time.Since(started).Milliseconds()
	if errCode != "" {
		return fail(errCode)
	}
	planned.Matched = &matched
	eval.Matched = &matched
	if !matched {
		return planned, eval, nil
	}
	if binding.Effect == domain.KindAllowlist {
		planned.Effect = domain.EffectAllow
		eval.Effect = string(domain.EffectAllow)
		planned.ReasonCode = "expression_allow_hit"
	} else {
		planned.Effect = domain.EffectBlock
		eval.Effect = string(domain.EffectBlock)
		planned.ReasonCode = "expression_block_hit"
	}
	category := &RoutedCategory{
		Category: Category{
			Type:     "expression",
			Code:     "expression_hit",
			Evidence: ruleEvidence(hits),
		},
		PolicyKey: binding.PolicyKey,
	}
	return planned, eval, category
}

// ruleEvidence 把命中规则折算成证据码数组：只含 rule:<key>，按组内求值
// 顺序（规格 4.6），不写源码与正文。
func ruleEvidence(hits []string) []string {
	out := make([]string, 0, len(hits))
	for _, key := range hits {
		out = append(out, "rule:"+key)
	}
	return out
}

// expressionErrorCode 把编译期错误折叠成稳定错误码。
func expressionErrorCode(err error) string {
	var coded domain.ErrorCodeError
	if errors.As(err, &coded) {
		return coded.Code
	}
	return domain.ErrExpressionInvalid
}
