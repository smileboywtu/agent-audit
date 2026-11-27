// 名单策略管理接口：HTTP handler 通过 Service 的这些方法完成策略 CRUD、
// 版本读取、作用域绑定与受限删除。Service 只做规范化与校验，不持有名单
// 业务状态；持久化语义（乐观锁、版本不可变、删除门禁）在 Store 层实现。
package app

import (
	"context"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// ListAdminStore 是管理面对名单策略持久化的需求，生产实现为 store/postgres，
// 测试实现为 ListMemory。
type ListAdminStore interface {
	CreateListPolicy(ctx context.Context, policy domain.ListPolicy, entries []domain.ListEntry, actor string) (domain.ListPolicy, error)
	UpdateListPolicy(ctx context.Context, policyKey, displayName, description string, entries []domain.ListEntry, expectedRevision int64, actor string) (domain.ListPolicy, error)
	SetListPolicyStatus(ctx context.Context, policyKey string, status domain.ListStatus, expectedRevision int64, actor string) (domain.ListPolicy, error)
	DeleteListPolicy(ctx context.Context, policyKey string, actor string) error
	ListPolicies(ctx context.Context, includeArchived bool) ([]domain.ListPolicyView, error)
	GetListPolicy(ctx context.Context, policyKey string) (domain.ListPolicy, []domain.ListEntry, error)
	ListPolicyVersions(ctx context.Context, policyKey string) ([]domain.ListVersion, error)
	SetListBinding(ctx context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, mode domain.PolicyMode, expectedRevision int64, actor string) (domain.ListBinding, error)
	DeleteListBinding(ctx context.Context, policyKey string, scope domain.ListScope, agentType, appKey string, expectedRevision int64, actor string) error
	ListGlobalListBindings(ctx context.Context) ([]domain.ListBinding, error)
	ListIngressListBindings(ctx context.Context, agentType, appKey string) ([]domain.ListBinding, error)
}

func (s *Service) listAdminStore() (ListAdminStore, error) {
	store, ok := s.store.(ListAdminStore)
	if !ok {
		return nil, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	return store, nil
}

func (s *Service) CreateListPolicy(policy domain.ListPolicy, entries []domain.ListEntry, actor string) (domain.ListPolicy, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return domain.ListPolicy{}, err
	}
	return store.CreateListPolicy(context.Background(), policy, entries, actor)
}

func (s *Service) UpdateListPolicy(policyKey, displayName, description string, entries []domain.ListEntry, expectedRevision int64, actor string) (domain.ListPolicy, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return domain.ListPolicy{}, err
	}
	return store.UpdateListPolicy(context.Background(), policyKey, displayName, description, entries, expectedRevision, actor)
}

func (s *Service) SetListPolicyStatus(policyKey string, status domain.ListStatus, expectedRevision int64, actor string) (domain.ListPolicy, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return domain.ListPolicy{}, err
	}
	return store.SetListPolicyStatus(context.Background(), policyKey, status, expectedRevision, actor)
}

func (s *Service) DeleteListPolicy(policyKey, actor string) error {
	store, err := s.listAdminStore()
	if err != nil {
		return err
	}
	return store.DeleteListPolicy(context.Background(), policyKey, actor)
}

func (s *Service) ListPolicies(includeArchived bool) ([]domain.ListPolicyView, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return nil, err
	}
	return store.ListPolicies(context.Background(), includeArchived)
}

func (s *Service) GetListPolicy(policyKey string) (domain.ListPolicy, []domain.ListEntry, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return domain.ListPolicy{}, nil, err
	}
	return store.GetListPolicy(context.Background(), policyKey)
}

func (s *Service) ListPolicyVersions(policyKey string) ([]domain.ListVersion, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return nil, err
	}
	return store.ListPolicyVersions(context.Background(), policyKey)
}

// ListSnapshot 读取一个策略定义与指定版本的不可变条目（version<=0 为当前）。
// 供管理端版本详情展示。
func (s *Service) ListSnapshot(policyKey string, version int64) (domain.ListPolicy, domain.ListVersion, error) {
	if s.lists == nil {
		return domain.ListPolicy{}, domain.ListVersion{}, domain.ErrorCodeError{Code: domain.ErrPolicyNotFound}
	}
	return s.lists.ListSnapshot(context.Background(), policyKey, version)
}

func (s *Service) SetListBinding(policyKey string, scope domain.ListScope, agentType, appKey string, mode domain.PolicyMode, expectedRevision int64, actor string) (domain.ListBinding, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return domain.ListBinding{}, err
	}
	if scope == domain.ListScopeIngress {
		if agentType, err = domain.NormalizeAgentType(agentType); err != nil {
			return domain.ListBinding{}, err
		}
		if appKey, _, err = domain.NormalizeAppKey(appKey); err != nil {
			return domain.ListBinding{}, err
		}
	} else if scope != domain.ListScopeGlobal {
		return domain.ListBinding{}, domain.ErrorCodeError{Code: domain.ErrInvalidBindingScope}
	}
	return store.SetListBinding(context.Background(), policyKey, scope, agentType, appKey, mode, expectedRevision, actor)
}

func (s *Service) DeleteListBinding(policyKey string, scope domain.ListScope, agentType, appKey string, expectedRevision int64, actor string) error {
	store, err := s.listAdminStore()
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
	return store.DeleteListBinding(context.Background(), policyKey, scope, agentType, appKey, expectedRevision, actor)
}

func (s *Service) ListGlobalListBindings() ([]domain.ListBinding, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return nil, err
	}
	return store.ListGlobalListBindings(context.Background())
}

func (s *Service) ListIngressListBindings(agentType, appKey string) ([]domain.ListBinding, error) {
	store, err := s.listAdminStore()
	if err != nil {
		return nil, err
	}
	agent, err := domain.NormalizeAgentType(agentType)
	if err != nil {
		return nil, err
	}
	key, _, err := domain.NormalizeAppKey(appKey)
	if err != nil {
		return nil, err
	}
	return store.ListIngressListBindings(context.Background(), agent, key)
}

// IngressListPolicies 是接入点页的名单策略合并视图：
// 生效模式 = 本接入点覆盖（若有）否则全局绑定（若有）否则未评估。
func (s *Service) IngressListPolicies(agentType, appKey string) ([]domain.IngressListPolicyRow, error) {
	if s.lists == nil {
		return nil, nil
	}
	agent, err := domain.NormalizeAgentType(agentType)
	if err != nil {
		return nil, err
	}
	key, _, err := domain.NormalizeAppKey(appKey)
	if err != nil {
		return nil, err
	}
	return s.lists.IngressListPolicies(context.Background(), agent, key)
}
