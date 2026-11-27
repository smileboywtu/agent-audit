package decision

import (
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// CandidateRow 是一条可持久化的决策候选：Explanation 的三个候选列表展开后，
// 再补上未参选（shadow/off/未命中）的策略行，使 decision_candidates 对
// 每条已评估策略都有一行可归因记录。
type CandidateRow struct {
	PolicyKey       string
	PolicyVersion   string
	Effect          string
	Eligible        bool
	PrecedenceClass string
	PrecedenceValue int
	Priority        int
	Resolution      string
}

// CandidateRows 把 Explanation 与聚合输入展开为完整候选行集。
// planned 中未出现在任何候选列表里的策略按 shadow/ineligible 标注。
func CandidateRows(ex Explanation, planned []PlannedPolicy) []CandidateRow {
	resolution := make(map[string]domain.Resolution, len(planned))
	effect := make(map[string]domain.Effect, len(planned))
	mark := func(c domain.DecisionCandidate, r domain.Resolution) {
		resolution[c.PolicyKey] = r
		effect[c.PolicyKey] = c.Effect
	}
	if ex.Decision.DecisiveCandidate != nil {
		mark(*ex.Decision.DecisiveCandidate, domain.ResolutionSelected)
	}
	for _, c := range ex.Decision.SupportingCandidates {
		mark(c, domain.ResolutionSupporting)
	}
	for _, c := range ex.Decision.OverriddenCandidates {
		mark(c, domain.ResolutionOverridden)
	}
	var rows []CandidateRow
	for _, item := range planned {
		r, ok := resolution[item.PolicyKey]
		if !ok {
			if item.Mode == domain.ModeShadow {
				r = domain.ResolutionShadow
			} else {
				r = domain.ResolutionIneligible
			}
		}
		eff, ok := effect[item.PolicyKey]
		if !ok {
			eff = item.Effect
		}
		value, _ := item.PrecedenceClass.Value()
		rows = append(rows, CandidateRow{
			PolicyKey: item.PolicyKey, PolicyVersion: item.PolicyVersion,
			Effect: string(eff), Eligible: r == domain.ResolutionSelected || r == domain.ResolutionSupporting || r == domain.ResolutionOverridden,
			PrecedenceClass: string(item.PrecedenceClass), PrecedenceValue: value,
			Priority: item.Priority, Resolution: string(r),
		})
	}
	return rows
}
