// ExprMemory 是条件策略的内存测试双体：实现 app.ExpressionPolicyStore 与
// app.ExpressionAdminStore，语义对齐 store/postgres（版本不可变、revision
// 乐观锁、覆盖解析、受限删除）。身份表与 ListMemory 共享，保证 key 与用户
// 展示名跨种类唯一。
package app

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

type memExprPolicy struct {
	policy   domain.ExpressionPolicy
	versions map[int64]domain.ExpressionVersion
	nextVer  int64
}

type memExprBinding struct {
	binding domain.ExpressionBinding
	retired bool
}

// ExprMemory 并发安全的条件策略内存实现。
type ExprMemory struct {
	mu       sync.Mutex
	lists    *ListMemory
	exprPolicies map[string]*memExprPolicy
	exprBindings map[string]*memExprBinding // key: policy\x00scope\x00agent\x00app
}

func NewExprMemory(lists *ListMemory) *ExprMemory {
	return &ExprMemory{
		lists:    lists,
		exprPolicies: map[string]*memExprPolicy{},
		exprBindings: map[string]*memExprBinding{},
	}
}

func exprBindingKey(policyKey string, scope domain.ListScope, agent, app string) string {
	return policyKey + "\x00" + string(scope) + "\x00" + agent + "\x00" + app
}

func (m *ExprMemory) CreateExpressionPolicy(_ context.Context, policy domain.ExpressionPolicy, rules []domain.ExpressionRule, _ string) (domain.ExpressionPolicy, error) {
	policy.DisplayName = strings.TrimSpace(policy.DisplayName)
	policy.Owner = domain.OwnerUser
	policy.Editable = true
	policy.Status = domain.ListActive
	policy.Revision = 1
	policy.CurrentVersion = 1
	policy.RuleCount = len(rules)
	if policy.Combiner == "" {
		policy.Combiner = domain.ExpressionCombinerAny
	}
	if err := policy.Validate(); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	if err := domain.ValidateExpressionRules(rules); err != nil {
		return domain.ExpressionPolicy{}, err
	}
	m.lists.mu.Lock()
	if err := m.lists.identityEnsure(policy.Key, policy.DisplayName, "expression", domain.OwnerUser); err != nil {
		m.lists.mu.Unlock()
		return domain.ExpressionPolicy{}, err
	}
	m.lists.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.exprPolicies[policy.Key]; exists {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyKeyConflict}
	}
	m.exprPolicies[policy.Key] = &memExprPolicy{
		policy: policy,
		versions: map[int64]domain.ExpressionVersion{
			1: {ID: policy.Key + ":v1", PolicyKey: policy.Key, Version: 1,
				LanguageVersion: domain.ExpressionLanguageVersion, Combiner: policy.Combiner,
				Rules: cloneRules(rules), RuleCount: len(rules),
				SHA256: domain.ExpressionSourceSha256(policy.Combiner, rules)},
		},
		nextVer: 2,
	}
	return policy, nil
}

func (m *ExprMemory) UpdateExpressionPolicy(_ context.Context, policyKey, displayName, description string, combiner domain.ExpressionCombiner, rules []domain.ExpressionRule, expectedRevision int64, _ string) (domain.ExpressionPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.exprPolicies[policyKey]
	if !ok {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if policy.policy.Owner != domain.OwnerUser {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrSystemPolicyProtected}
	}
	if policy.policy.Revision != expectedRevision {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	displayName = strings.TrimSpace(displayName)
	if displayName != "" {
		m.lists.mu.Lock()
		err := m.lists.identityRename(policyKey, displayName)
		m.lists.mu.Unlock()
		if err != nil {
			return domain.ExpressionPolicy{}, err
		}
		policy.policy.DisplayName = displayName
	}
	if description != "" {
		policy.policy.Description = description
	}
	if rules != nil {
		if !policy.policy.Editable {
			return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotEditable}
		}
		if combiner != "" {
			if !combiner.Valid() {
				return domain.ExpressionPolicy{}, domain.ErrInvalidRequestError
			}
			policy.policy.Combiner = combiner
		}
		if err := domain.ValidateExpressionRules(rules); err != nil {
			return domain.ExpressionPolicy{}, err
		}
		version := policy.nextVer
		policy.versions[version] = domain.ExpressionVersion{
			ID: policyKey + ":v" + strconv.FormatInt(version, 10), PolicyKey: policyKey, Version: version,
			LanguageVersion: domain.ExpressionLanguageVersion, Combiner: policy.policy.Combiner,
			Rules: cloneRules(rules), RuleCount: len(rules),
			SHA256: domain.ExpressionSourceSha256(policy.policy.Combiner, rules),
		}
		policy.nextVer++
		policy.policy.CurrentVersion = version
		policy.policy.RuleCount = len(rules)
		// 编辑即生效：发布新版本时推进该策略的全部活跃绑定。
		for _, held := range m.exprBindings {
			if !held.retired && held.binding.PolicyKey == policyKey {
				held.binding.Version = version
			}
		}
	}
	policy.policy.Revision++
	return policy.policy, nil
}

func (m *ExprMemory) SetExpressionPolicyStatus(_ context.Context, policyKey string, status domain.ListStatus, expectedRevision int64, _ string) (domain.ExpressionPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.exprPolicies[policyKey]
	if !ok {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if policy.policy.Revision != expectedRevision {
		return domain.ExpressionPolicy{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	policy.policy.Status = status
	policy.policy.Revision++
	return policy.policy, nil
}

func (m *ExprMemory) DeleteExpressionPolicy(_ context.Context, policyKey string, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.exprPolicies[policyKey]
	if !ok {
		return domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if policy.policy.Owner == domain.OwnerSystem {
		return domain.ErrorCodeError{Code: domain.ErrSystemPolicyProtected}
	}
	for _, held := range m.exprBindings {
		if held.binding.PolicyKey == policyKey && !held.retired {
			return domain.ErrorCodeError{Code: domain.ErrPolicyInUse}
		}
	}
	delete(m.exprPolicies, policyKey)
	for key, held := range m.exprBindings {
		if held.binding.PolicyKey == policyKey {
			delete(m.exprBindings, key)
		}
	}
	m.lists.mu.Lock()
	m.lists.identityDrop(policyKey)
	m.lists.mu.Unlock()
	return nil
}

func (m *ExprMemory) ListExpressionPolicies(_ context.Context, includeArchived bool) ([]domain.ExpressionPolicyView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.exprPolicies))
	for key := range m.exprPolicies {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]domain.ExpressionPolicyView, 0, len(keys))
	for _, key := range keys {
		policy := m.exprPolicies[key]
		if !includeArchived && policy.policy.Status == domain.ListArchived {
			continue
		}
		view := domain.ExpressionPolicyView{Policy: policy.policy}
		for _, held := range m.exprBindings {
			if held.retired || held.binding.PolicyKey != key {
				continue
			}
			switch held.binding.Scope {
			case domain.ListScopeGlobal:
				mode := held.binding.Mode
				view.GlobalMode = &mode
			case domain.ListScopeIngress:
				view.IngressOverrides++
			}
		}
		out = append(out, view)
	}
	return out, nil
}

func (m *ExprMemory) ExpressionSnapshot(_ context.Context, policyKey string, version int64) (domain.ExpressionPolicy, domain.ExpressionVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.exprPolicies[policyKey]
	if !ok {
		return domain.ExpressionPolicy{}, domain.ExpressionVersion{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if version <= 0 {
		version = policy.policy.CurrentVersion
	}
	ver, ok := policy.versions[version]
	if !ok {
		return domain.ExpressionPolicy{}, domain.ExpressionVersion{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	return policy.policy, ver, nil
}

func (m *ExprMemory) GetExpressionPolicy(ctx context.Context, policyKey string) (domain.ExpressionPolicy, []domain.ExpressionRule, error) {
	policy, version, err := m.ExpressionSnapshot(ctx, policyKey, 0)
	if err != nil {
		return domain.ExpressionPolicy{}, nil, err
	}
	return policy, version.Rules, nil
}

func (m *ExprMemory) ExpressionPolicyVersions(_ context.Context, policyKey string) ([]domain.ExpressionVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.exprPolicies[policyKey]
	if !ok {
		return nil, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	versions := make([]int64, 0, len(policy.versions))
	for version := range policy.versions {
		versions = append(versions, version)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] > versions[j] })
	out := make([]domain.ExpressionVersion, 0, len(versions))
	for _, version := range versions {
		out = append(out, policy.versions[version])
	}
	return out, nil
}

func (m *ExprMemory) ExpressionVersionDetail(ctx context.Context, policyKey string, version int64) (domain.ExpressionVersion, error) {
	_, snapshot, err := m.ExpressionSnapshot(ctx, policyKey, version)
	return snapshot, err
}

func (m *ExprMemory) EffectiveExpressionBindings(_ context.Context, agentType, appKey string) ([]domain.EffectiveExpressionBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ingress := map[string]domain.EffectiveExpressionBinding{}
	global := map[string]domain.EffectiveExpressionBinding{}
	for _, held := range m.exprBindings {
		if held.retired {
			continue
		}
		policy, ok := m.exprPolicies[held.binding.PolicyKey]
		if !ok || policy.policy.Status != domain.ListActive {
			continue
		}
		eff := domain.EffectiveExpressionBinding{
			PolicyKey: held.binding.PolicyKey, Version: held.binding.Version,
			Mode: held.binding.Mode, Scope: held.binding.Scope,
			Effect: policy.policy.Effect,
			Priority: domain.ListBindingPriority,
		}
		switch held.binding.Scope {
		case domain.ListScopeIngress:
			if held.binding.AgentType == agentType && held.binding.AppKey == appKey {
				ingress[eff.PolicyKey] = eff
			}
		case domain.ListScopeGlobal:
			global[eff.PolicyKey] = eff
		}
	}
	keys := map[string]bool{}
	for key := range ingress {
		keys[key] = true
	}
	for key := range global {
		if !keys[key] {
			keys[key] = true
		}
	}
	out := make([]domain.EffectiveExpressionBinding, 0, len(keys))
	for key := range keys {
		if eff, ok := ingress[key]; ok {
			out = append(out, eff)
			continue
		}
		out = append(out, global[key])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PolicyKey < out[j].PolicyKey })
	return out, nil
}

func (m *ExprMemory) SetExpressionBinding(_ context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, mode domain.PolicyMode, expectedRevision int64, _ string) (domain.ExpressionBinding, error) {
	if !mode.Valid() || !scope.Valid() || expectedRevision < 0 {
		return domain.ExpressionBinding{}, domain.ErrInvalidRequestError
	}
	if scope == domain.ListScopeIngress && (agentType == "" || appKey == "") {
		return domain.ExpressionBinding{}, domain.ErrorCodeError{Code: domain.ErrInvalidBindingScope}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.exprPolicies[policyKey]
	if !ok {
		return domain.ExpressionBinding{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if policy.policy.Status != domain.ListActive || policy.policy.CurrentVersion < 1 {
		return domain.ExpressionBinding{}, domain.ErrInvalidRequestError
	}
	binding := domain.ExpressionBinding{
		PolicyKey: policyKey, Version: policy.policy.CurrentVersion, Scope: scope,
		AgentType: agentType, AppKey: appKey, Mode: mode,
	}
	key := exprBindingKey(policyKey, scope, agentType, appKey)
	if expectedRevision == 0 {
		if held, exists := m.exprBindings[key]; exists && !held.retired {
			return domain.ExpressionBinding{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
		}
		binding.Revision = 1
	} else {
		held, exists := m.exprBindings[key]
		if !exists || held.retired || held.binding.Revision != expectedRevision {
			return domain.ExpressionBinding{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
		}
		held.binding = binding
		held.binding.Revision = expectedRevision + 1
		return held.binding, nil
	}
	m.exprBindings[key] = &memExprBinding{binding: binding}
	return binding, nil
}

func (m *ExprMemory) DeleteExpressionBinding(_ context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, expectedRevision int64, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	held, exists := m.exprBindings[exprBindingKey(policyKey, scope, agentType, appKey)]
	if !exists || held.retired {
		return domain.ErrorCodeError{Code: domain.ErrBindingNotFound}
	}
	if expectedRevision > 0 && held.binding.Revision != expectedRevision {
		return domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	held.retired = true
	return nil
}

func (m *ExprMemory) listBindings(match func(domain.ExpressionBinding) bool) []domain.ExpressionBinding {
	out := []domain.ExpressionBinding{}
	for _, held := range m.exprBindings {
		if held.retired {
			continue
		}
		if match(held.binding) {
			out = append(out, held.binding)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PolicyKey != out[j].PolicyKey {
			return out[i].PolicyKey < out[j].PolicyKey
		}
		return out[i].Revision < out[j].Revision
	})
	return out
}

func (m *ExprMemory) ListGlobalExpressionBindings(context.Context) ([]domain.ExpressionBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listBindings(func(binding domain.ExpressionBinding) bool {
		return binding.Scope == domain.ListScopeGlobal
	}), nil
}

func (m *ExprMemory) ListIngressExpressionBindings(_ context.Context, agentType, appKey string) ([]domain.ExpressionBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listBindings(func(binding domain.ExpressionBinding) bool {
		return binding.Scope == domain.ListScopeIngress && binding.AgentType == agentType && binding.AppKey == appKey
	}), nil
}

func (m *ExprMemory) IngressExpressionPolicies(_ context.Context, agentType, appKey string) ([]domain.IngressExpressionPolicyRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.exprPolicies))
	for key := range m.exprPolicies {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]domain.IngressExpressionPolicyRow, 0, len(keys))
	for _, key := range keys {
		policy := m.exprPolicies[key]
		if policy.policy.Status != domain.ListActive {
			continue
		}
		row := domain.IngressExpressionPolicyRow{
			PolicyKey:   policy.policy.Key,
			DisplayName: policy.policy.DisplayName,
			Description: policy.policy.Description,
			Effect:      policy.policy.Effect,
			Combiner:    policy.policy.Combiner,
			RuleCount:   policy.policy.RuleCount,
		}
		for _, held := range m.exprBindings {
			if held.retired || held.binding.PolicyKey != key {
				continue
			}
			switch held.binding.Scope {
			case domain.ListScopeGlobal:
				mode := held.binding.Mode
				row.GlobalMode = &mode
			case domain.ListScopeIngress:
				if held.binding.AgentType == agentType && held.binding.AppKey == appKey {
					mode := held.binding.Mode
					row.OverrideMode = &mode
					row.OverrideRevision = held.binding.Revision
				}
			}
		}
		out = append(out, row)
	}
	return out, nil
}

func cloneRules(rules []domain.ExpressionRule) []domain.ExpressionRule {
	out := make([]domain.ExpressionRule, 0, len(rules))
	out = append(out, rules...)
	return out
}
