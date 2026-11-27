package decision

import (
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func TestIngressWhitelistOverridesSystemDenylist(t *testing.T) {
	got := Decide([]PlannedPolicy{
		policy("ingress-allow", domain.KindAllowlist, domain.ModeEnforce, domain.ClassIngressWhitelist, 1, true, domain.EffectAllow),
		policy("system-deny", domain.KindDenylist, domain.ModeEnforce, domain.ClassSystemBlacklist, 9, true, domain.EffectBlock),
	})
	if got.Decision.Decision != domain.DecisionAllow || got.Decision.DecisionSource != domain.SourceOverride {
		t.Fatalf("%+v", got.Decision)
	}
	if len(got.Decision.OverriddenCandidates) != 1 || got.Decision.OverriddenCandidates[0].PolicyKey != "system-deny" {
		t.Fatalf("overridden = %+v", got.Decision.OverriddenCandidates)
	}
}

func TestSystemWhitelistOverridesIngressDenylist(t *testing.T) {
	got := Decide([]PlannedPolicy{
		policy("ingress-deny", domain.KindDenylist, domain.ModeEnforce, domain.ClassIngressBlacklist, 9, true, domain.EffectBlock),
		policy("system-allow", domain.KindAllowlist, domain.ModeEnforce, domain.ClassSystemWhitelist, 1, true, domain.EffectAllow),
	})
	if got.Decision.DecisiveCandidate.PolicyKey != "system-allow" || got.Decision.Decision != domain.DecisionAllow {
		t.Fatalf("%+v", got.Decision)
	}
}

func TestIngressDenylistOverridesDetector(t *testing.T) {
	got := Decide([]PlannedPolicy{
		policy("detector", domain.KindDetector, domain.ModeEnforce, domain.ClassDetection, 900, true, domain.EffectBlock),
		policy("ingress-deny", domain.KindDenylist, domain.ModeEnforce, domain.ClassIngressBlacklist, 1, true, domain.EffectBlock),
	})
	if got.Decision.DecisiveCandidate.PolicyKey != "ingress-deny" {
		t.Fatalf("decisive = %s", got.Decision.DecisiveCandidate.PolicyKey)
	}
	if len(got.Decision.SupportingCandidates) != 1 || got.Decision.SupportingCandidates[0].PolicyKey != "detector" {
		t.Fatalf("supporting = %+v", got.Decision.SupportingCandidates)
	}
}

func TestShadowDenylistDoesNotBlock(t *testing.T) {
	got := Decide([]PlannedPolicy{
		policy("shadow-deny", domain.KindDenylist, domain.ModeShadow, domain.ClassSystemBlacklist, 1, true, domain.EffectBlock),
	})
	if got.Decision.Decision != domain.DecisionAllow || got.Decision.DecisionSource != domain.SourceNoRiskMatch {
		t.Fatalf("%+v", got.Decision)
	}
}

func TestRequiredEnforceFailureIsUnknown(t *testing.T) {
	item := policy("behavior-risk", domain.KindDetector, domain.ModeEnforce, domain.ClassDetection, 1, false, "")
	item.Status = domain.EvalFailed
	got := Decide([]PlannedPolicy{item})
	if got.Decision.Decision != domain.DecisionUnknown || got.Decision.DecisionSource != domain.SourceIncomplete {
		t.Fatalf("%+v", got.Decision)
	}
}

func TestSameInputIsStable(t *testing.T) {
	planned := []PlannedPolicy{
		policy("b", domain.KindDetector, domain.ModeEnforce, domain.ClassDetection, 10, true, domain.EffectBlock),
		policy("a", domain.KindDetector, domain.ModeEnforce, domain.ClassDetection, 10, true, domain.EffectBlock),
	}
	left := Decide(planned)
	right := Decide([]PlannedPolicy{planned[1], planned[0]})
	if left.Decision.DecisiveCandidate.PolicyKey != "a" || right.Decision.DecisiveCandidate.PolicyKey != "a" {
		t.Fatalf("%s %s", left.Decision.DecisiveCandidate.PolicyKey, right.Decision.DecisiveCandidate.PolicyKey)
	}
}

func policy(key string, kind domain.PolicyKind, mode domain.PolicyMode, class domain.PrecedenceClass, priority int, matched bool, effect domain.Effect) PlannedPolicy {
	return PlannedPolicy{
		PolicyKey: key, PolicyVersion: "v1", Kind: kind, Mode: mode,
		PrecedenceClass: class, Priority: priority, Required: true,
		Status: domain.EvalSucceeded, Matched: &matched, Effect: effect,
	}
}
