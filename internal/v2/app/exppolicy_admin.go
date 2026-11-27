// 条件表达式策略的管理入口：CRUD、绑定与试跑。发布前在应用层完成规则
// 编译校验（语法/类型/禁止算子/限额），存储只落库。
package app

import (
	"context"
	"fmt"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/expr"
)

// ExpressionAdminStore 是管理面对条件策略持久化的需求，生产实现为
// store/postgres，测试实现为 ExprMemory。
type ExpressionAdminStore interface {
	CreateExpressionPolicy(ctx context.Context, policy domain.ExpressionPolicy, rules []domain.ExpressionRule, actor string) (domain.ExpressionPolicy, error)
	UpdateExpressionPolicy(ctx context.Context, policyKey, displayName, description string, combiner domain.ExpressionCombiner, rules []domain.ExpressionRule, expectedRevision int64, actor string) (domain.ExpressionPolicy, error)
	SetExpressionPolicyStatus(ctx context.Context, policyKey string, status domain.ListStatus, expectedRevision int64, actor string) (domain.ExpressionPolicy, error)
	DeleteExpressionPolicy(ctx context.Context, policyKey string, actor string) error
	ListExpressionPolicies(ctx context.Context, includeArchived bool) ([]domain.ExpressionPolicyView, error)
	GetExpressionPolicy(ctx context.Context, policyKey string) (domain.ExpressionPolicy, []domain.ExpressionRule, error)
	ExpressionPolicyVersions(ctx context.Context, policyKey string) ([]domain.ExpressionVersion, error)
	ExpressionVersionDetail(ctx context.Context, policyKey string, version int64) (domain.ExpressionVersion, error)
	SetExpressionBinding(ctx context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, mode domain.PolicyMode, expectedRevision int64, actor string) (domain.ExpressionBinding, error)
	DeleteExpressionBinding(ctx context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, expectedRevision int64, actor string) error
	ListGlobalExpressionBindings(ctx context.Context) ([]domain.ExpressionBinding, error)
	ListIngressExpressionBindings(ctx context.Context, agentType, appKey string) ([]domain.ExpressionBinding, error)
}

func (s *Service) expressionAdminStore() (ExpressionAdminStore, error) {
	store, ok := s.store.(ExpressionAdminStore)
	if !ok {
		return nil, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	return store, nil
}

// validateExpressionRules 是发布门禁：形状限额 + 逐条编译 + AST 总量。
func validateExpressionRules(rules []domain.ExpressionRule) error {
	if err := domain.ValidateExpressionRules(rules); err != nil {
		return err
	}
	return expr.ValidateRules(rules)
}

// ExpressionKeyFromName 处理 policy_key 为空时的服务端生成：展示名转
// slug（中文落成 policy-<时间戳>），生成结果满足 key 形状约束。Web 与
// MCP 创建通道共用，调用方不需要操心唯一性。
func ExpressionKeyFromName(name, provided string) string {
	if provided != "" {
		return provided
	}
	slug := ""
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			slug += string(r)
		case r >= 'A' && r <= 'Z':
			slug += string(r + ('a' - 'A'))
		}
	}
	base := slug
	if base == "" {
		base = "policy"
	}
	if len(base) > 96 {
		base = base[:96]
	}
	return fmt.Sprintf("%s-%d", base, time.Now().UnixNano())
}

// CreateExpressionPolicy 创建用户条件策略并发布版本 1。
func (s *Service) CreateExpressionPolicy(policy domain.ExpressionPolicy, rules []domain.ExpressionRule, actor string) (domain.ExpressionPolicy, error) {
	if policy.Combiner == "" {
		policy.Combiner = domain.ExpressionCombinerAny
	}
	store, err := s.expressionAdminStore()
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if err := validateExpressionRules(rules); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	return store.CreateExpressionPolicy(context.Background(), policy, rules, actor)
}

// UpdateExpressionPolicy 改名/说明，或提交 rules 发布新版本。提交 rules 时
// 可携带 combiner 一起变更为新版本的组合方式。
func (s *Service) UpdateExpressionPolicy(policyKey, displayName, description string, combiner domain.ExpressionCombiner, rules []domain.ExpressionRule, expectedRevision int64, actor string) (domain.ExpressionPolicy, error) {
	store, err := s.expressionAdminStore()
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if rules != nil {
		if err := validateExpressionRules(rules); err != nil {
			return domain.ExpressionPolicy{}, err
		}
	}
	return store.UpdateExpressionPolicy(context.Background(), policyKey, displayName, description, combiner, rules, expectedRevision, actor)
}

// SetExpressionPolicyStatus 归档或恢复条件策略。
func (s *Service) SetExpressionPolicyStatus(policyKey string, status domain.ListStatus, expectedRevision int64, actor string) (domain.ExpressionPolicy, error) {
	store, err := s.expressionAdminStore()
	if err != nil {
		return domain.ExpressionPolicy{}, err
	}
	return store.SetExpressionPolicyStatus(context.Background(), policyKey, status, expectedRevision, actor)
}

// DeleteExpressionPolicy 受限删除：无活跃绑定且无评估引用。
func (s *Service) DeleteExpressionPolicy(policyKey, actor string) error {
	store, err := s.expressionAdminStore()
	if err != nil {
		return err
	}
	return store.DeleteExpressionPolicy(context.Background(), policyKey, actor)
}

// ListExpressionPolicies 返回列表视图（含全局模式与接入点覆盖数）。
func (s *Service) ListExpressionPolicies(includeArchived bool) ([]domain.ExpressionPolicyView, error) {
	store, err := s.expressionAdminStore()
	if err != nil {
		return nil, err
	}
	return store.ListExpressionPolicies(context.Background(), includeArchived)
}

// GetExpressionPolicy 返回定义与当前规则。
func (s *Service) GetExpressionPolicy(policyKey string) (domain.ExpressionPolicy, []domain.ExpressionRule, error) {
	store, err := s.expressionAdminStore()
	if err != nil {
		return domain.ExpressionPolicy{}, nil, err
	}
	return store.GetExpressionPolicy(context.Background(), policyKey)
}

// ExpressionPolicyVersions 返回版本历史（不含 source）。
func (s *Service) ExpressionPolicyVersions(policyKey string) ([]domain.ExpressionVersion, error) {
	store, err := s.expressionAdminStore()
	if err != nil {
		return nil, err
	}
	return store.ExpressionPolicyVersions(context.Background(), policyKey)
}

// ExpressionVersionDetail 返回一个版本的规则。
func (s *Service) ExpressionVersionDetail(policyKey string, version int64) (domain.ExpressionVersion, error) {
	store, err := s.expressionAdminStore()
	if err != nil {
		return domain.ExpressionVersion{}, err
	}
	return store.ExpressionVersionDetail(context.Background(), policyKey, version)
}

// SetExpressionBinding 挂载或更新一条作用域绑定。
func (s *Service) SetExpressionBinding(policyKey string, scope domain.ListScope, agentType, appKey string, mode domain.PolicyMode, expectedRevision int64, actor string) (domain.ExpressionBinding, error) {
	store, err := s.expressionAdminStore()
	if err != nil {
		return domain.ExpressionBinding{}, err
	}
	if scope == domain.ListScopeIngress {
		if agentType, err = domain.NormalizeAgentType(agentType); err != nil {
			return domain.ExpressionBinding{}, err
		}
		if appKey, _, err = domain.NormalizeAppKey(appKey); err != nil {
			return domain.ExpressionBinding{}, err
		}
	} else if scope != domain.ListScopeGlobal {
		return domain.ExpressionBinding{}, domain.ErrorCodeError{Code: domain.ErrInvalidBindingScope}
	}
	return store.SetExpressionBinding(context.Background(), policyKey, scope, agentType, appKey, mode, expectedRevision, actor)
}

// DeleteExpressionBinding 删除一条作用域绑定，恢复继承全局。
func (s *Service) DeleteExpressionBinding(policyKey string, scope domain.ListScope, agentType, appKey string, expectedRevision int64, actor string) error {
	store, err := s.expressionAdminStore()
	if err != nil {
		return err
	}
	if scope == domain.ListScopeIngress {
		if agentType, err = domain.NormalizeAgentType(agentType); err != nil {
			return err
		}
		if appKey, _, err = domain.NormalizeAppKey(appKey); err != nil {
			return err
		}
	} else if scope != domain.ListScopeGlobal {
		return domain.ErrorCodeError{Code: domain.ErrInvalidBindingScope}
	}
	return store.DeleteExpressionBinding(context.Background(), policyKey, scope, agentType, appKey, expectedRevision, actor)
}

// ListGlobalExpressionBindings 返回全部全局条件策略绑定。
func (s *Service) ListGlobalExpressionBindings() ([]domain.ExpressionBinding, error) {
	store, err := s.expressionAdminStore()
	if err != nil {
		return nil, err
	}
	return store.ListGlobalExpressionBindings(context.Background())
}

// ListIngressExpressionBindings 返回某接入点的条件策略绑定。
func (s *Service) ListIngressExpressionBindings(agentType, appKey string) ([]domain.ExpressionBinding, error) {
	agent, err := domain.NormalizeAgentType(agentType)
	if err != nil {
		return nil, err
	}
	appKey, _, err = domain.NormalizeAppKey(appKey)
	if err != nil {
		return nil, err
	}
	store, err := s.expressionAdminStore()
	if err != nil {
		return nil, err
	}
	return store.ListIngressExpressionBindings(context.Background(), agent, appKey)
}

// IngressExpressionPolicies 是接入点页的合并读视图。
func (s *Service) IngressExpressionPolicies(agentType, appKey string) ([]domain.IngressExpressionPolicyRow, error) {
	agent, err := domain.NormalizeAgentType(agentType)
	if err != nil {
		return nil, err
	}
	appKey, _, err = domain.NormalizeAppKey(appKey)
	if err != nil {
		return nil, err
	}
	if s.expressions == nil {
		return nil, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	return s.expressions.IngressExpressionPolicies(context.Background(), agent, appKey)
}

// ToolCallFacts 是按 trace 试跑所需的宿主事实输入。
type ToolCallFacts struct {
	Tool             string
	Model            string
	Arguments        []byte
	ResultText       string
	WorkingDirectory string
}

// RuleVerdict 是试跑返回的单条规则结果：只含 key 与布尔，不回显正文。
type RuleVerdict struct {
	Key     string `json:"key"`
	Matched bool   `json:"matched"`
	Error   string `json:"error,omitempty"`
}

// ValidateExpressionRequest 是 validate 端点请求：combiner + rules 必填，
// sample_trace_id 可选。
type ValidateExpressionRequest struct {
	Combiner      domain.ExpressionCombiner `json:"combiner"`
	Rules         []domain.ExpressionRule   `json:"rules"`
	SampleTraceID string                    `json:"sample_trace_id,omitempty"`
}

// ValidateExpression 只校验不落库：编译检查必做；携带 sample_trace_id 时
// 用该调用的已存证据试跑，返回每条规则的布尔（规格 7）。试跑不写评估、
// 不写 finding、不进审核队列。
func (s *Service) ValidateExpression(req ValidateExpressionRequest) ([]RuleVerdict, error) {
	if req.Combiner == "" {
		req.Combiner = domain.ExpressionCombinerAny
	}
	if !req.Combiner.Valid() {
		return nil, domain.ErrInvalidRequestError
	}
	if err := validateExpressionRules(req.Rules); err != nil {
		return nil, err
	}
	if req.SampleTraceID == "" {
		return nil, nil
	}
	factsStore, ok := s.store.(interface {
		ToolCallFactsByTrace(ctx context.Context, traceID string) (ToolCallFacts, bool, error)
	})
	if !ok {
		return nil, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	facts, found, err := factsStore.ToolCallFactsByTrace(context.Background(), req.SampleTraceID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	activation := expr.BuildActivation(facts.Tool, facts.Model, facts.ResultText, facts.Arguments, facts.WorkingDirectory)
	verdicts := make([]RuleVerdict, 0, len(req.Rules))
	for _, rule := range req.Rules {
		program, err := expr.Compile(rule)
		if err != nil {
			return nil, err
		}
		matched, _, errCode := expr.EvaluatePolicy([]*expr.RuleProgram{program}, domain.ExpressionCombinerAny, activation)
		verdicts = append(verdicts, RuleVerdict{Key: rule.Key, Matched: matched, Error: errCode})
	}
	return verdicts, nil
}
