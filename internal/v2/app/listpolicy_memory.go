// ListMemory 是名单策略的内存测试双体：实现 app.ListPolicyStore 与
// app.ListAdminStore，语义对齐 store/postgres（版本不可变、revision 乐观锁、
// 覆盖解析、受限删除）。进程内使用，不持久化。
package app

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

type memListPolicy struct {
	policy   domain.ListPolicy
	versions map[int64]domain.ListVersion
	nextVer  int64
}

type memListBinding struct {
	binding domain.ListBinding
	retired bool
}

// memIdentity 是 managed_policy_identities 的内存对应物：名单与条件策略
// 共用，保证 key 与用户展示名跨种类唯一。
type memIdentity struct {
	displayName string
	kind        string
	owner       domain.ListOwner
}

// ListMemory 并发安全的名单策略内存实现。
type ListMemory struct {
	mu         sync.Mutex
	policies   map[string]*memListPolicy
	bindings   map[string]*memListBinding // key: policy\x00scope\x00agent\x00app
	identities map[string]memIdentity
}

// reservedSystemIdentities 与生产库 013 回填/种子路径保持一致：占住内置
// 策略 key，防止测试里创建同名名单或条件策略。
var reservedSystemIdentities = map[string]memIdentity{
	"behavior-risk":     {displayName: "行为风险", kind: "list", owner: domain.OwnerSystem},
	"sensitive-content": {displayName: "敏感内容", kind: "list", owner: domain.OwnerSystem},
}

func NewListMemory() *ListMemory {
	identities := map[string]memIdentity{}
	for key, ident := range reservedSystemIdentities {
		identities[key] = ident
	}
	return &ListMemory{
		policies:   map[string]*memListPolicy{},
		bindings:   map[string]*memListBinding{},
		identities: identities,
	}
}

// identityConflicts 检查身份表占用：key 已存在返回 key 冲突；用户展示名
// 被其他身份占用返回名称冲突。
func (m *ListMemory) identityConflicts(key, displayName string, owner domain.ListOwner) string {
	if _, exists := m.identities[key]; exists {
		return domain.ErrPolicyKeyConflict
	}
	if owner == domain.OwnerUser {
		for existing, ident := range m.identities {
			if existing != key && ident.owner == domain.OwnerUser && ident.displayName == displayName {
				return domain.ErrPolicyNameConflict
			}
		}
	}
	return ""
}

// 以下身份辅助方法要求调用方已持有 m.mu；ExprMemory 经它们维护同一张
// 身份表（规格 5.3：内存测试仓库也要维护同一张身份表）。

func (m *ListMemory) identityEnsure(key, displayName, kind string, owner domain.ListOwner) error {
	if conflict := m.identityConflicts(key, displayName, owner); conflict != "" {
		return domain.ErrorCodeError{Code: conflict}
	}
	m.identities[key] = memIdentity{displayName: displayName, kind: kind, owner: owner}
	return nil
}

func (m *ListMemory) identityRename(key, displayName string) error {
	ident, ok := m.identities[key]
	if !ok {
		return domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	// 改名只查展示名冲突（key 是自己，不应判 key 冲突）。
	if ident.owner == domain.OwnerUser {
		for existing, other := range m.identities {
			if existing != key && other.owner == domain.OwnerUser && other.displayName == displayName {
				return domain.ErrorCodeError{Code: domain.ErrPolicyNameConflict}
			}
		}
	}
	ident.displayName = displayName
	m.identities[key] = ident
	return nil
}

func (m *ListMemory) identityDrop(key string) {
	delete(m.identities, key)
}

// SeedSystem 登记一个系统策略（默认 mcp-tool-allowlist 形态：tool allow）。
func (m *ListMemory) SeedSystem(key string, entries ...domain.ListEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.policies[key]; ok {
		return
	}
	m.policies[key] = &memListPolicy{
		policy: domain.ListPolicy{
			Key: key, DisplayName: key, Owner: domain.OwnerSystem,
			Effect: domain.KindAllowlist, Target: domain.TargetTool,
			Editable: false, Status: domain.ListActive, Revision: 1,
			CurrentVersion: 1, EntryCount: len(entries),
		},
		versions: map[int64]domain.ListVersion{1: {PolicyKey: key, Version: 1, Entries: entries}},
		nextVer:  2,
	}
	if _, exists := m.identities[key]; !exists {
		m.identities[key] = memIdentity{displayName: key, kind: "list", owner: domain.OwnerSystem}
	}
}

func bindingKey(policyKey string, scope domain.ListScope, agent, app string) string {
	return policyKey + "\x00" + string(scope) + "\x00" + agent + "\x00" + app
}

func (m *ListMemory) EffectiveListBindings(_ context.Context, agentType, appKey string) ([]domain.EffectiveListBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ingress := map[string]domain.EffectiveListBinding{}
	global := map[string]domain.EffectiveListBinding{}
	for _, held := range m.bindings {
		if held.retired {
			continue
		}
		policy, ok := m.policies[held.binding.PolicyKey]
		if !ok || policy.policy.Status != domain.ListActive {
			continue
		}
		eff := domain.EffectiveListBinding{
			PolicyKey: held.binding.PolicyKey, Version: held.binding.Version,
			Mode: held.binding.Mode, Scope: held.binding.Scope,
			Effect: policy.policy.Effect, Target: policy.policy.Target,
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
	out := make([]domain.EffectiveListBinding, 0, len(keys))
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

func (m *ListMemory) ListSnapshot(_ context.Context, policyKey string, version int64) (domain.ListPolicy, domain.ListVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.policies[policyKey]
	if !ok {
		return domain.ListPolicy{}, domain.ListVersion{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if version <= 0 {
		version = policy.policy.CurrentVersion
	}
	ver, ok := policy.versions[version]
	if !ok {
		return domain.ListPolicy{}, domain.ListVersion{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	return policy.policy, ver, nil
}

func (m *ListMemory) CreateListPolicy(_ context.Context, policy domain.ListPolicy, entries []domain.ListEntry, _ string) (domain.ListPolicy, error) {
	policy.DisplayName = strings.TrimSpace(policy.DisplayName)
	policy.Owner = domain.OwnerUser
	policy.Editable = true
	policy.Status = domain.ListActive
	policy.Revision = 1
	policy.CurrentVersion = 1
	policy.EntryCount = len(entries)
	if err := policy.Validate(); err != nil {
		return domain.ListPolicy{}, err
	}
	if err := domain.ValidateListEntries(policy.Target, entries); err != nil {
		return domain.ListPolicy{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if conflict := m.identityConflicts(policy.Key, policy.DisplayName, domain.OwnerUser); conflict != "" {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: conflict}
	}
	if _, exists := m.policies[policy.Key]; exists {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyKeyConflict}
	}
	m.policies[policy.Key] = &memListPolicy{
		policy:   policy,
		versions: map[int64]domain.ListVersion{1: {PolicyKey: policy.Key, Version: 1, Entries: entries}},
		nextVer:  2,
	}
	m.identities[policy.Key] = memIdentity{displayName: policy.DisplayName, kind: "list", owner: domain.OwnerUser}
	return policy, nil
}

func (m *ListMemory) UpdateListPolicy(_ context.Context, policyKey, displayName, description string, entries []domain.ListEntry, expectedRevision int64, _ string) (domain.ListPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.policies[policyKey]
	if !ok {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if policy.policy.Owner != domain.OwnerUser {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrSystemPolicyProtected}
	}
	if policy.policy.Revision != expectedRevision {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	displayName = strings.TrimSpace(displayName)
	if displayName != "" {
		if conflict := m.identityConflicts(policyKey, displayName, domain.OwnerUser); conflict != "" {
			return domain.ListPolicy{}, domain.ErrorCodeError{Code: conflict}
		}
		policy.policy.DisplayName = displayName
		m.identities[policyKey] = memIdentity{displayName: displayName, kind: "list", owner: domain.OwnerUser}
	}
	if description != "" {
		policy.policy.Description = description
	}
	if entries != nil {
		if !policy.policy.Editable {
			return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotEditable}
		}
		if err := domain.ValidateListEntries(policy.policy.Target, entries); err != nil {
			return domain.ListPolicy{}, err
		}
		version := policy.nextVer
		policy.versions[version] = domain.ListVersion{PolicyKey: policyKey, Version: version, Entries: entries}
		policy.nextVer++
		policy.policy.CurrentVersion = version
		policy.policy.EntryCount = len(entries)
		// 编辑即生效：发布新版本时推进该策略的全部活跃绑定。
		for _, held := range m.bindings {
			if !held.retired && held.binding.PolicyKey == policyKey {
				held.binding.Version = version
			}
		}
	}
	policy.policy.Revision++
	return policy.policy, nil
}

func (m *ListMemory) SetListPolicyStatus(_ context.Context, policyKey string, status domain.ListStatus, expectedRevision int64, _ string) (domain.ListPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.policies[policyKey]
	if !ok {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if policy.policy.Revision != expectedRevision {
		return domain.ListPolicy{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	policy.policy.Status = status
	policy.policy.Revision++
	return policy.policy, nil
}

func (m *ListMemory) DeleteListPolicy(_ context.Context, policyKey string, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.policies[policyKey]
	if !ok {
		return domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	if policy.policy.Owner == domain.OwnerSystem {
		return domain.ErrorCodeError{Code: domain.ErrSystemPolicyProtected}
	}
	for _, held := range m.bindings {
		if held.binding.PolicyKey == policyKey && !held.retired {
			return domain.ErrorCodeError{Code: domain.ErrPolicyInUse}
		}
	}
	delete(m.policies, policyKey)
	for key, held := range m.bindings {
		if held.binding.PolicyKey == policyKey {
			delete(m.bindings, key)
		}
	}
	delete(m.identities, policyKey)
	return nil
}

func (m *ListMemory) ListPolicies(_ context.Context, includeArchived bool) ([]domain.ListPolicyView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.policies))
	for key := range m.policies {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []domain.ListPolicyView
	for _, key := range keys {
		policy := m.policies[key]
		if policy.policy.Status != domain.ListActive && !includeArchived {
			continue
		}
		view := domain.ListPolicyView{Policy: policy.policy}
		for _, held := range m.bindings {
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

func (m *ListMemory) GetListPolicy(_ context.Context, policyKey string) (domain.ListPolicy, []domain.ListEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.policies[policyKey]
	if !ok {
		return domain.ListPolicy{}, nil, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	ver := policy.versions[policy.policy.CurrentVersion]
	return policy.policy, ver.Entries, nil
}

func (m *ListMemory) ListPolicyVersions(_ context.Context, policyKey string) ([]domain.ListVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.policies[policyKey]
	if !ok {
		return nil, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	var out []domain.ListVersion
	for version := policy.nextVer - 1; version >= 1; version-- {
		ver := policy.versions[version]
		ver.Entries = nil
		out = append(out, ver)
	}
	return out, nil
}

func (m *ListMemory) SetListBinding(_ context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, mode domain.PolicyMode, expectedRevision int64, _ string) (domain.ListBinding, error) {
	if scope == domain.ListScopeIngress && (agentType == "" || appKey == "") {
		return domain.ListBinding{}, domain.ErrorCodeError{Code: domain.ErrInvalidBindingScope}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	policy, ok := m.policies[policyKey]
	if !ok || policy.policy.Status != domain.ListActive || policy.policy.CurrentVersion < 1 {
		return domain.ListBinding{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	key := bindingKey(policyKey, scope, agentType, appKey)
	held, exists := m.bindings[key]
	if expectedRevision == 0 {
		if exists && !held.retired {
			return domain.ListBinding{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
		}
		binding := domain.ListBinding{
			PolicyKey: policyKey, Version: policy.policy.CurrentVersion,
			Scope: scope, AgentType: agentType, AppKey: appKey,
			Mode: mode, Revision: 1,
		}
		m.bindings[key] = &memListBinding{binding: binding}
		return binding, nil
	}
	if !exists || held.retired || held.binding.Revision != expectedRevision {
		return domain.ListBinding{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	held.binding.Mode = mode
	held.binding.Version = policy.policy.CurrentVersion
	held.binding.Revision++
	return held.binding, nil
}

func (m *ListMemory) DeleteListBinding(_ context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, expectedRevision int64, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := bindingKey(policyKey, scope, agentType, appKey)
	held, exists := m.bindings[key]
	if !exists || held.retired {
		return domain.ErrorCodeError{Code: domain.ErrBindingNotFound}
	}
	if expectedRevision > 0 && held.binding.Revision != expectedRevision {
		return domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	held.retired = true
	return nil
}

func (m *ListMemory) ListGlobalListBindings(_ context.Context) ([]domain.ListBinding, error) {
	return m.listBindings(domain.ListScopeGlobal, "", "")
}

func (m *ListMemory) ListIngressListBindings(_ context.Context, agentType, appKey string) ([]domain.ListBinding, error) {
	return m.listBindings(domain.ListScopeIngress, agentType, appKey)
}

// IngressListPolicies 合并活跃名单策略与全局/接入点绑定，供接入点页展示。
func (m *ListMemory) IngressListPolicies(_ context.Context, agentType, appKey string) ([]domain.IngressListPolicyRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.policies))
	for key := range m.policies {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []domain.IngressListPolicyRow
	for _, key := range keys {
		policy := m.policies[key]
		if policy.policy.Status != domain.ListActive {
			continue
		}
		if policy.policy.Owner == domain.OwnerSystem && !policy.policy.Editable {
			continue // 防递归短路系统策略不参与挂载
		}
		row := domain.IngressListPolicyRow{
			PolicyKey:   key,
			DisplayName: policy.policy.DisplayName,
			Description: policy.policy.Description,
			Effect:      policy.policy.Effect,
			Target:      policy.policy.Target,
		}
		if held, ok := m.bindings[bindingKey(key, domain.ListScopeGlobal, "", "")]; ok && !held.retired {
			mode := held.binding.Mode
			row.GlobalMode = &mode
		}
		if held, ok := m.bindings[bindingKey(key, domain.ListScopeIngress, agentType, appKey)]; ok && !held.retired {
			mode := held.binding.Mode
			row.OverrideMode = &mode
			row.OverrideRevision = held.binding.Revision
		}
		out = append(out, row)
	}
	return out, nil
}

func (m *ListMemory) listBindings(scope domain.ListScope, agentType, appKey string) ([]domain.ListBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.bindings))
	for key := range m.bindings {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []domain.ListBinding
	for _, key := range keys {
		held := m.bindings[key]
		if held.retired || held.binding.Scope != scope {
			continue
		}
		if scope == domain.ListScopeIngress && (held.binding.AgentType != agentType || held.binding.AppKey != appKey) {
			continue
		}
		out = append(out, held.binding)
	}
	return out, nil
}
