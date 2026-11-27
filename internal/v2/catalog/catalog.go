// Package catalog 是策略目录与接入点绑定的真相层：内置策略定义（key/版本/
// 种类/优先级/允许模式）与每个接入点的 binding。
// 它只做“某个接入点用哪些策略、以什么模式跑”的配置，不执行策略也不做决策。
// 内存实现供测试，生产实现见 store/postgres。
package catalog

import (
	"context"
	"fmt"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/behavior"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/mcptools"
)

// Definition 是内置策略的静态定义（非数据库表），决定优先级与可用模式。
// DisplayName 与 Description 只供管理页只读展示，不构成可写策略定义。
type Definition struct {
	Key         string                 `json:"policy_key"`
	Version     string                 `json:"version"`
	DisplayName string                 `json:"display_name"`
	Description string                 `json:"description"`
	Kind        domain.PolicyKind      `json:"kind"`
	Class       domain.PrecedenceClass `json:"precedence_class"`
	Priority    int                    `json:"priority"`
	Allowed     []domain.PolicyMode    `json:"allowed_modes"`
}

// Binding 是某接入点上一条策略的运行绑定（模式 + 乐观锁 revision）。
type Binding struct {
	AgentType string            `json:"agent_type"`
	AppKey    string            `json:"app_key"`
	PolicyKey string            `json:"policy_key"`
	Mode      domain.PolicyMode `json:"mode"`
	Revision  int64             `json:"revision"`
}

// Ingress 是一个接入点及其全部策略绑定，用于后台列表展示。
// Revision 是接入点自身的乐观锁（status 切换自增），与绑定 revision 相互独立。
type Ingress struct {
	AgentType string               `json:"agent_type"`
	AppKey    string               `json:"app_key"`
	Status    domain.IngressStatus `json:"status"`
	Revision  int64                `json:"revision"`
	Bindings  []Binding            `json:"bindings"`
}

// BindingChange 是一次成功的模式切换，供管理审计只记录身份与 revision，不记录正文。
type BindingChange struct {
	Binding  Binding
	OldMode  domain.PolicyMode
	OldRev   int64
	Recorded bool
}

// IngressChange 是一次成功的接入点状态切换。Recorded=false 表示状态本就相同，
// 未产生写入（幂等短路）。
type IngressChange struct {
	AgentType string               `json:"agent_type"`
	AppKey    string               `json:"app_key"`
	Status    domain.IngressStatus `json:"status"`
	OldStatus domain.IngressStatus `json:"old_status"`
	Revision  int64                `json:"revision"`
	Recorded  bool                 `json:"recorded"`
}

// Catalog 是接入点与策略绑定的读写接口，内存与 PostgreSQL 两种实现共享。
type Catalog interface {
	EnsureIngress(ctx context.Context, agentType, appKey string) error
	Bindings(ctx context.Context, agentType, appKey string) ([]Binding, error)
	SetBinding(ctx context.Context, agentType, appKey, policyKey string, mode domain.PolicyMode, expectedRevision int64, actor string) (BindingChange, error)
	SetIngressStatus(ctx context.Context, agentType, appKey string, status domain.IngressStatus, expectedRevision int64, actor string) (IngressChange, error)
	ListIngress(ctx context.Context) ([]Ingress, error)
}

// Definitions 返回当前内置策略目录：behavior-risk、sensitive-content，以及
// 锁定 enforce 的全局 MCP 工具白名单。
func Definitions() []Definition {
	modes := []domain.PolicyMode{domain.ModeOff, domain.ModeShadow, domain.ModeEnforce}
	return []Definition{
		{Key: "behavior-risk", Version: behavior.PolicyVersion, DisplayName: "行为风险", Description: "判断工具参数中的破坏性操作、远程执行、数据外发、权限提升和命令内凭据。", Kind: domain.KindDetector, Class: domain.ClassDetection, Priority: 500, Allowed: modes},
		{Key: "sensitive-content", Version: "laya-v1", DisplayName: "敏感内容", Description: "判断工具返回中的凭据、身份和私人信息。", Kind: domain.KindModelPipeline, Class: domain.ClassDetection, Priority: 400, Allowed: modes},
		{
			Key: mcptools.PolicyKey, Version: mcptools.PolicyVersion,
			DisplayName: "MCP 工具白名单",
			Description: "agent-audit 自身管理工具命中后直接放行，不进入行为检测和敏感内容审核。",
			Kind:        domain.KindAllowlist, Class: domain.ClassSystemWhitelist, Priority: 500,
			Allowed: []domain.PolicyMode{domain.ModeEnforce},
		},
	}
}

// IngressDefinitions 返回可按接入点绑定的策略。全局白名单不在此列。
func IngressDefinitions() []Definition {
	var out []Definition
	for _, def := range Definitions() {
		if def.Class == domain.ClassSystemWhitelist || def.Class == domain.ClassSystemBlacklist {
			continue
		}
		out = append(out, def)
	}
	return out
}

func DefinitionByKey(key string) (Definition, bool) {
	for _, item := range Definitions() {
		if item.Key == key {
			return item, true
		}
	}
	return Definition{}, false
}

func Allows(def Definition, mode domain.PolicyMode) bool {
	for _, allowed := range def.Allowed {
		if allowed == mode {
			return true
		}
	}
	return false
}

// DefaultBindings 为新发现的接入点生成默认绑定：接入点策略 enforce。
// 全局白名单不写入接入点绑定，模式固定为 enforce。
func DefaultBindings(agentType, appKey string) []Binding {
	defs := IngressDefinitions()
	out := make([]Binding, 0, len(defs))
	for _, def := range defs {
		out = append(out, Binding{AgentType: agentType, AppKey: appKey, PolicyKey: def.Key, Mode: domain.ModeEnforce, Revision: 1})
	}
	return out
}

// ValidateBinding 校验策略存在、属于接入点范围且允许该运行模式，写库前必经此关。
func ValidateBinding(policyKey string, mode domain.PolicyMode) error {
	def, ok := DefinitionByKey(policyKey)
	if !ok || !Allows(def, mode) || !ingressPolicy(def) {
		return fmt.Errorf("%w: policy binding", domain.ErrInvalidRequestError)
	}
	return nil
}

func ingressPolicy(def Definition) bool {
	return def.Class != domain.ClassSystemWhitelist && def.Class != domain.ClassSystemBlacklist
}
