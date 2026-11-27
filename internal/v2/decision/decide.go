// Package decision 实现与具体策略无关的决断聚合器（algorithm risk-decision-v1）。
// 它把每条已执行策略的“计划 + 结果”归约为一个调用级 RiskDecision：
// 按 precedence class/priority 排序，白名单/黑名单命中形成 override，
// 普通 detector 形成 policy_aggregation；shadow 永不参与决策，选不中且必选
// 策略失败时输出 unknown。同一输入与计划必须产生完全一致的解释。
package decision

import (
	"sort"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// AlgorithmVersion 是聚合算法版本，随解释一同持久化，保证历史可追溯。
const AlgorithmVersion = "risk-decision-v1"

// PlannedPolicy 是聚合输入：某条策略在本次评估中的计划信息与执行结果。
// Required 表示必选 enforce（失败会影响 decision coverage）。
type PlannedPolicy struct {
	PolicyKey       string
	PolicyVersion   string
	Kind            domain.PolicyKind
	Mode            domain.PolicyMode
	PrecedenceClass domain.PrecedenceClass
	Priority        int
	Required        bool
	Status          domain.EvalStatus
	Matched         *bool
	Effect          domain.Effect
	ReasonCode      string
}

// Explanation 是聚合输出：最终决策及产生它的算法版本。
type Explanation struct {
	Decision         domain.RiskDecision
	AlgorithmVersion string
}

// Decide 是决断聚合入口。它过滤 off/skipped/shadow，收集 eligible 候选，
// 按优先级排序选出 decisive，并把其余分为 supporting/overridden；
// 无候选时根据必选策略是否失败给出 allow 或 unknown。
func Decide(planned []PlannedPolicy) Explanation {
	var eligible []domain.DecisionCandidate
	decisionCoverage := domain.CoverageComplete
	observationCoverage := domain.CoverageComplete
	requiredFailed := false

	for _, item := range planned {
		if item.Mode == domain.ModeOff || item.Status == domain.EvalSkipped {
			continue
		}
		if item.Mode == domain.ModeShadow {
			if item.Status == domain.EvalFailed {
				observationCoverage = degrade(observationCoverage)
			}
			continue
		}
		if item.Mode != domain.ModeEnforce {
			continue
		}
		switch item.Status {
		case domain.EvalSucceeded:
			if item.Matched != nil && *item.Matched && item.Effect.Valid() && item.Effect != domain.EffectNone {
				eligible = append(eligible, candidate(item, true, ""))
			}
		case domain.EvalNotApplicable:
		default:
			if item.Required {
				requiredFailed = true
				decisionCoverage = degrade(decisionCoverage)
			}
			observationCoverage = degrade(observationCoverage)
		}
	}

	sort.SliceStable(eligible, func(i, j int) bool {
		return less(eligible[i], eligible[j])
	})

	out := domain.RiskDecision{
		DecisionCoverage:    decisionCoverage,
		ObservationCoverage: observationCoverage,
	}
	if len(eligible) == 0 {
		if requiredFailed {
			out.Decision = domain.DecisionUnknown
			out.DecisionSource = domain.SourceIncomplete
		} else {
			out.Decision = domain.DecisionAllow
			out.DecisionSource = domain.SourceNoRiskMatch
		}
		return Explanation{Decision: out, AlgorithmVersion: AlgorithmVersion}
	}

	decisive := eligible[0]
	decisive.Resolution = domain.ResolutionSelected
	out.DecisiveCandidate = &decisive
	out.Decision = domain.Decision(decisive.Effect)
	if decisive.PrecedenceClass == domain.ClassDetection {
		out.DecisionSource = domain.SourcePolicyAggregation
	} else {
		out.DecisionSource = domain.SourceOverride
	}
	for _, item := range eligible[1:] {
		if item.Effect == decisive.Effect {
			item.Resolution = domain.ResolutionSupporting
			out.SupportingCandidates = append(out.SupportingCandidates, item)
			continue
		}
		item.Resolution = domain.ResolutionOverridden
		out.OverriddenCandidates = append(out.OverriddenCandidates, item)
	}
	return Explanation{Decision: out, AlgorithmVersion: AlgorithmVersion}
}

func candidate(item PlannedPolicy, eligible bool, resolution domain.Resolution) domain.DecisionCandidate {
	value, _ := item.PrecedenceClass.Value()
	return domain.DecisionCandidate{
		PolicyKey:       item.PolicyKey,
		PolicyVersion:   item.PolicyVersion,
		Effect:          item.Effect,
		Eligible:        eligible,
		PrecedenceClass: item.PrecedenceClass,
		PrecedenceValue: value,
		Priority:        item.Priority,
		Resolution:      resolution,
		ReasonCode:      item.ReasonCode,
	}
}

// less 是稳定排序键：先比 precedence value，再比 priority，最后用
// policy_key/policy_version 字典序打破平局，保证结果可重现。
func less(left, right domain.DecisionCandidate) bool {
	if left.PrecedenceValue != right.PrecedenceValue {
		return left.PrecedenceValue > right.PrecedenceValue
	}
	if left.Priority != right.Priority {
		return left.Priority > right.Priority
	}
	if left.PolicyKey != right.PolicyKey {
		return left.PolicyKey < right.PolicyKey
	}
	return left.PolicyVersion < right.PolicyVersion
}

func degrade(current domain.Coverage) domain.Coverage {
	if current == domain.CoverageComplete {
		return domain.CoveragePartial
	}
	return domain.CoverageNone
}
