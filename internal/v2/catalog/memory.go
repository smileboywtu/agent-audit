package catalog

// 内存实现：仅用于测试与本地开发，不持久化。

import (
	"context"
	"strings"
	"sync"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// AuditEvent 是管理写入的最小审计事实。不保存 token 或工具正文。
type AuditEvent struct {
	Actor     string
	Action    string
	AgentType string
	AppKey    string
	PolicyKey string
	OldMode   domain.PolicyMode
	NewMode   domain.PolicyMode
	OldRev    int64
	NewRev    int64
}

// Memory 是 Catalog 的并发安全内存底座：以 agent_type\x00app_key 为键保存绑定。
type Memory struct {
	mu       sync.Mutex
	bindings map[string][]Binding
	status   map[string]domain.IngressStatus
	reviews  map[string]int64
	audit    []AuditEvent
}

func NewMemory() *Memory {
	return &Memory{
		bindings: map[string][]Binding{},
		status:   map[string]domain.IngressStatus{},
		reviews:  map[string]int64{},
	}
}

func key(agentType, appKey string) string {
	return agentType + "\x00" + appKey
}

// EnsureIngress 幂等地发现接入点；首次发现时挂上默认绑定。
func (m *Memory) EnsureIngress(_ context.Context, agentType, appKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := key(agentType, appKey)
	if _, ok := m.bindings[id]; ok {
		return nil
	}
	m.bindings[id] = DefaultBindings(agentType, appKey)
	m.status[id] = domain.IngressDiscovered
	m.reviews[id] = 1
	return nil
}

func (m *Memory) Bindings(_ context.Context, agentType, appKey string) ([]Binding, error) {
	if err := m.EnsureIngress(context.Background(), agentType, appKey); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	items := m.bindings[key(agentType, appKey)]
	return append([]Binding(nil), items...), nil
}

// SetBinding 在 expectedRevision 匹配时更新模式并自增 revision。
// 不匹配返回 revision_conflict，不覆盖已有绑定。
func (m *Memory) SetBinding(ctx context.Context, agentType, appKey, policyKey string, mode domain.PolicyMode, expectedRevision int64, actor string) (BindingChange, error) {
	if err := ValidateBinding(policyKey, mode); err != nil {
		return BindingChange{}, err
	}
	if actor == "" {
		return BindingChange{}, domain.ErrInvalidRequestError
	}
	if err := m.EnsureIngress(ctx, agentType, appKey); err != nil {
		return BindingChange{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	items := m.bindings[key(agentType, appKey)]
	for i := range items {
		if items[i].PolicyKey != policyKey {
			continue
		}
		if items[i].Revision != expectedRevision {
			return BindingChange{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
		}
		oldMode, oldRev := items[i].Mode, items[i].Revision
		items[i].Mode = mode
		items[i].Revision++
		m.bindings[key(agentType, appKey)] = items
		m.audit = append(m.audit, AuditEvent{
			Actor: actor, Action: "set_binding", AgentType: agentType, AppKey: appKey,
			PolicyKey: policyKey, OldMode: oldMode, NewMode: mode, OldRev: oldRev, NewRev: items[i].Revision,
		})
		return BindingChange{Binding: items[i], OldMode: oldMode, OldRev: oldRev, Recorded: true}, nil
	}
	return BindingChange{}, domain.ErrInvalidRequestError
}

// SetIngressStatus 在 expectedRevision 匹配时切换接入点状态并自增 revision。
// 状态相同为幂等短路，不写审计；不匹配返回 revision_conflict。
func (m *Memory) SetIngressStatus(_ context.Context, agentType, appKey string, status domain.IngressStatus, expectedRevision int64, actor string) (IngressChange, error) {
	if !status.Valid() || actor == "" || expectedRevision < 1 {
		return IngressChange{}, domain.ErrInvalidRequestError
	}
	if err := m.EnsureIngress(context.Background(), agentType, appKey); err != nil {
		return IngressChange{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id := key(agentType, appKey)
	current := m.status[id]
	currentRevision := m.reviews[id]
	if current != status && currentRevision != expectedRevision {
		return IngressChange{}, domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	}
	change := IngressChange{
		AgentType: agentType, AppKey: appKey, Status: status, OldStatus: current,
		Revision: currentRevision, Recorded: false,
	}
	if current == status {
		return change, nil
	}
	m.status[id] = status
	m.reviews[id] = currentRevision + 1
	change.Revision = m.reviews[id]
	change.Recorded = true
	m.audit = append(m.audit, AuditEvent{
		Actor: actor, Action: "set_ingress_status", AgentType: agentType, AppKey: appKey,
		OldRev: currentRevision, NewRev: change.Revision,
	})
	return change, nil
}

func (m *Memory) Audit() []AuditEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AuditEvent(nil), m.audit...)
}

func (m *Memory) ListIngress(_ context.Context) ([]Ingress, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Ingress, 0, len(m.bindings))
	for id, items := range m.bindings {
		parts := strings.SplitN(id, "\x00", 2)
		out = append(out, Ingress{
			AgentType: parts[0], AppKey: parts[1],
			Status: m.status[id], Revision: m.reviews[id],
			Bindings: append([]Binding(nil), items...),
		})
	}
	return out, nil
}
