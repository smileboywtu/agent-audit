package domain

import (
	"encoding/json"
	"testing"
)

func TestEnumRoundTrip(t *testing.T) {
	samples := []any{
		KindDetector, KindAllowlist, KindDenylist, KindExpressionGroup, KindModelPipeline,
		FamilyBehavior, FamilyContent, FamilyOperation, FamilySystem,
		ExecutorBuiltinGo, ExecutorModelPipeline, ExecutorDeclarativeRules, ExecutorExpressionEngine,
		ScopeArguments, ScopeResult, ScopeToolCall, ScopeHistory,
		ClassIngressWhitelist, ClassSystemWhitelist, ClassIngressBlacklist, ClassSystemBlacklist, ClassDetection,
		ModeOff, ModeShadow, ModeEnforce,
		PostStop, PostShadowOnly, PostContinue,
		ResultSucceeded, ResultFailed, ResultNotApplicable,
		StageSucceeded, StageFailed, StageNotApplicable, StageSkipped,
		CoverageComplete, CoveragePartial, CoverageNone,
		FindingRisk, FindingBenign, FindingContext, FindingDiagnostic,
		CategoryContent, CategoryBehavior, CategoryOperation, CategorySystem,
		EffectAllow, EffectBlock, EffectNone,
		ResolutionSelected, ResolutionSupporting, ResolutionOverridden, ResolutionShadow, ResolutionIneligible,
		DecisionAllow, DecisionBlock, DecisionUnknown,
		SourceOverride, SourcePolicyAggregation, SourceNoRiskMatch, SourceIncomplete,
		AuditAccepted, AuditQueued, AuditRunning, AuditComplete, AuditPartial, AuditFailed,
		ExecutionAsync, ExecutionSync,
		IngressDiscovered, IngressActive, IngressDisabled, IngressArchived,
		ReportedBlocked, ReportedAllowed, ReportedIgnored, ReportedUnavailable,
	}
	for _, sample := range samples {
		raw, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		again, err := remarshal(sample, raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if again != string(raw) {
			t.Fatalf("round trip %s -> %s", raw, again)
		}
	}
	var kind PolicyKind
	if err := json.Unmarshal([]byte(`"nope"`), &kind); err == nil {
		t.Fatal("accepted unknown kind")
	}
	if v, ok := ClassIngressWhitelist.Value(); !ok || v != 500 {
		t.Fatal("precedence values drifted")
	}
	if v, ok := ClassDetection.Value(); !ok || v != 100 {
		t.Fatal("precedence values drifted")
	}
}

func remarshal(sample any, raw []byte) (string, error) {
	switch sample.(type) {
	case PolicyKind:
		var v PolicyKind
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case PolicyFamily:
		var v PolicyFamily
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case ExecutorType:
		var v ExecutorType
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case InputScope:
		var v InputScope
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case PrecedenceClass:
		var v PrecedenceClass
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case PolicyMode:
		var v PolicyMode
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case PostDecision:
		var v PostDecision
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case ResultStatus:
		var v ResultStatus
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case StageStatus:
		var v StageStatus
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case Coverage:
		var v Coverage
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case FindingType:
		var v FindingType
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case CategoryType:
		var v CategoryType
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case Effect:
		var v Effect
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case Resolution:
		var v Resolution
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case Decision:
		var v Decision
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case DecisionSource:
		var v DecisionSource
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case AuditStatus:
		var v AuditStatus
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case ExecutionMode:
		var v ExecutionMode
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case IngressStatus:
		var v IngressStatus
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	case ReportedAction:
		var v ReportedAction
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", err
		}
		out, err := json.Marshal(v)
		return string(out), err
	default:
		return "", nil
	}
}
