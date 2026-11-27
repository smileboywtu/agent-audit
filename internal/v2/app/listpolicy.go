// 名单策略的应用层集成：admission 时解析有效绑定、冻结快照并执行名单评估，
// 产出与 detector 同构的 PlannedPolicy/EvalRecord/Category。评估失败按
// fail-open 折叠为 failed 评估（enforce 由中心聚合器降级为 unknown），
// 绝不伪装成未命中。运行期只读 EffectiveListBindings 与 ListSnapshot，
// 不做任何管理写操作。
package app

import (
	"context"
	"strconv"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/decision"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/list"
)

// ListPolicyStore 是提交路径对名单策略的最小读取需求，由 store/postgres 实现，
// 测试用 ListMemory 实现共享同一接口。
type ListPolicyStore interface {
	EffectiveListBindings(ctx context.Context, agentType, appKey string) ([]domain.EffectiveListBinding, error)
	ListSnapshot(ctx context.Context, policyKey string, version int64) (domain.ListPolicy, domain.ListVersion, error)
	// IngressListPolicies 是接入点页的合并读视图：活跃名单策略 ×
	// 全局绑定 × 该接入点覆盖。
	IngressListPolicies(ctx context.Context, agentType, appKey string) ([]domain.IngressListPolicyRow, error)
}

// WithListPolicies 注入名单策略存储；不注入时全部名单维度保持关闭（等价于
// 无任何名单绑定），行为与既有引擎完全一致。
func (s *Service) WithListPolicies(store ListPolicyStore) *Service {
	s.lists = store
	return s
}

// listOutcome 是一次提交中全部名单评估的汇总。
type listOutcome struct {
	planned    []decision.PlannedPolicy
	evals      []EvalRecord
	categories []Category
}

// evaluateLists 对一次 Tool Call 执行全部有效名单绑定。绑定解析失败视为
// 无名单策略（fail-open，不阻断提交）；单条评估失败折叠为 failed 评估。
func (s *Service) evaluateLists(ctx context.Context, call domain.ToolCall) listOutcome {
	var out listOutcome
	if s.lists == nil {
		return out
	}
	bindings, err := s.lists.EffectiveListBindings(ctx, call.AgentTypeSnapshot, call.AppKeySnapshot)
	if err != nil {
		return out
	}
	for _, binding := range bindings {
		if binding.Mode != domain.ModeShadow && binding.Mode != domain.ModeEnforce {
			continue
		}
		planned, eval, category := s.evaluateListBinding(binding, call)
		if planned.Status == domain.EvalNotApplicable {
			// 与 behavior 路径一致：not_applicable 不产生评估行与候选。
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

// evaluateListBinding 执行一条有效绑定：读取版本快照、匹配、投影为标准
// 计划/评估/风险发现。快照不可用或配置不可编译按 failed 处理。
func (s *Service) evaluateListBinding(binding domain.EffectiveListBinding, call domain.ToolCall) (decision.PlannedPolicy, EvalRecord, *Category) {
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
		Mode:            binding.Mode,
		Status:          domain.EvalSucceeded,
		Coverage:        domain.CoverageComplete,
		Attempts:        1,
		ListEffect:      string(binding.Effect),
		BindingScope:    string(binding.Scope),
		PrecedenceClass: string(precedence),
		Priority:        binding.Priority,
	}
	fail := func(code string) (decision.PlannedPolicy, EvalRecord, *Category) {
		planned.Status = domain.EvalFailed
		eval.Status = domain.EvalFailed
		eval.ErrorCode = code
		return planned, eval, nil
	}
	policyDef, version, err := s.lists.ListSnapshot(context.Background(), binding.PolicyKey, binding.Version)
	if err != nil {
		return fail(domain.ErrListSnapshotUnavailable)
	}
	started := time.Now()
	verdict, err := list.Evaluate(policyDef.Target, policyDef.Config, version.Entries, list.Input{
		Tool:             call.Tool,
		Model:            call.AgentModel,
		Arguments:        call.ArgumentsJSON,
		ResultText:       call.ResultText,
		WorkingDirectory: call.WorkingDirectory,
	})
	eval.LatencyMS = time.Since(started).Milliseconds()
	if err != nil {
		return fail(domain.ErrPolicyEntryInvalid)
	}
	if !verdict.Applicable {
		planned.Status = domain.EvalNotApplicable
		eval.Status = domain.EvalNotApplicable
		eval.Matched = nil
		eval.Effect = ""
		return planned, eval, nil
	}
	matched := len(verdict.Hits) > 0
	planned.Matched = &matched
	eval.Matched = &matched
	if !matched {
		return planned, eval, nil
	}
	if binding.Effect == domain.KindAllowlist {
		planned.Effect = domain.EffectAllow
		eval.Effect = string(domain.EffectAllow)
		planned.ReasonCode = "list_allow_hit"
		return planned, eval, nil
	}
	planned.Effect = domain.EffectBlock
	eval.Effect = string(domain.EffectBlock)
	planned.ReasonCode = "list_block_hit"
	category := Category{
		Type:     "operation",
		Code:     "list_" + string(policyDef.Target),
		Evidence: hitEvidence(policyDef.Target, verdict),
	}
	return planned, eval, &category
}

// hitEvidence 把命中折算成证据码数组（排序去重，与既有 Category 契约一致）。
// content 命中只记录 JSON 来源路径，绝不把敏感正文片段放进证据码。
func hitEvidence(target domain.ListTarget, verdict list.Verdict) []string {
	seen := map[string]bool{}
	var out []string
	add := func(code string) {
		if code == "" || seen[code] {
			return
		}
		seen[code] = true
		out = append(out, code)
	}
	for _, hit := range verdict.Hits {
		switch target {
		case domain.TargetFileOperation:
			add("op:" + string(hit.Operation) + ":" + clipEvidence(hit.MatchedPath))
		case domain.TargetContent:
			add("src:" + clipEvidence(hit.SourcePath))
			add("entry:" + strconv.Itoa(hit.EntryIndex))
		case domain.TargetSkill:
			add("skill:" + clipEvidence(hit.Extracted))
		default:
			add("entry:" + strconv.Itoa(hit.EntryIndex))
		}
	}
	return out
}

func clipEvidence(value string) string {
	const limit = 256
	if len(value) <= limit {
		return value
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}
