package domain

// 本文件冻结 v2 的全部枚举取值与合法性校验。枚举是数据库 CHECK、HTTP Schema
// 与 Policy Manifest 的共同真相：新增取值必须同步迁移和契约测试。
// 每个枚举的 Valid() 用于运行时校验，JSON 编解码在 enums_json.go。

import "encoding/json"

// PolicyKind 是策略种类：detector 检测、allowlist 允许名单、denylist 拒绝名单、
// expression_group 条件表达式组、model_pipeline 模型流水线。
type PolicyKind string

const (
	KindDetector        PolicyKind = "detector"
	KindAllowlist       PolicyKind = "allowlist"
	KindDenylist        PolicyKind = "denylist"
	KindExpressionGroup PolicyKind = "expression_group"
	KindModelPipeline   PolicyKind = "model_pipeline"
)

func (k PolicyKind) Valid() bool {
	switch k {
	case KindDetector, KindAllowlist, KindDenylist, KindExpressionGroup, KindModelPipeline:
		return true
	default:
		return false
	}
}

type PolicyFamily string

const (
	FamilyBehavior  PolicyFamily = "behavior"
	FamilyContent   PolicyFamily = "content"
	FamilyOperation PolicyFamily = "operation"
	FamilySystem    PolicyFamily = "system"
)

func (f PolicyFamily) Valid() bool {
	switch f {
	case FamilyBehavior, FamilyContent, FamilyOperation, FamilySystem:
		return true
	default:
		return false
	}
}

type ExecutorType string

const (
	ExecutorBuiltinGo        ExecutorType = "builtin_go"
	ExecutorModelPipeline    ExecutorType = "model_pipeline"
	ExecutorDeclarativeRules ExecutorType = "declarative_rules"
	ExecutorExpressionEngine ExecutorType = "expression_engine"
)

func (t ExecutorType) Valid() bool {
	switch t {
	case ExecutorBuiltinGo, ExecutorModelPipeline, ExecutorDeclarativeRules, ExecutorExpressionEngine:
		return true
	default:
		return false
	}
}

type InputScope string

const (
	ScopeArguments InputScope = "arguments"
	ScopeResult    InputScope = "result"
	ScopeToolCall  InputScope = "tool_call"
	ScopeHistory   InputScope = "history"
)

func (s InputScope) Valid() bool {
	switch s {
	case ScopeArguments, ScopeResult, ScopeToolCall, ScopeHistory:
		return true
	default:
		return false
	}
}

type PrecedenceClass string

const (
	ClassIngressWhitelist PrecedenceClass = "ingress_whitelist"
	ClassSystemWhitelist  PrecedenceClass = "system_whitelist"
	ClassIngressBlacklist PrecedenceClass = "ingress_blacklist"
	ClassSystemBlacklist  PrecedenceClass = "system_blacklist"
	ClassDetection        PrecedenceClass = "detection"
)

func (c PrecedenceClass) Valid() bool {
	_, ok := precedenceValue[c]
	return ok
}

func (c PrecedenceClass) Value() (int, bool) {
	v, ok := precedenceValue[c]
	return v, ok
}

// precedenceValue 冻结决策优先级顺序（数值越大越优先）：
// 接入点白名单 > 系统白名单 > 接入点黑名单 > 系统黑名单 > 普通检测。
// 白名单/黑名单命中形成 override，普通 detector 命中形成 policy_aggregation。
var precedenceValue = map[PrecedenceClass]int{
	ClassIngressWhitelist: 500,
	ClassSystemWhitelist:  400,
	ClassIngressBlacklist: 300,
	ClassSystemBlacklist:  200,
	ClassDetection:        100,
}

type PolicyMode string

const (
	ModeOff     PolicyMode = "off"
	ModeShadow  PolicyMode = "shadow"
	ModeEnforce PolicyMode = "enforce"
)

func (m PolicyMode) Valid() bool {
	switch m {
	case ModeOff, ModeShadow, ModeEnforce:
		return true
	default:
		return false
	}
}

type PostDecision string

const (
	PostStop       PostDecision = "stop"
	PostShadowOnly PostDecision = "shadow_only"
	PostContinue   PostDecision = "continue"
)

func (p PostDecision) Valid() bool {
	switch p {
	case PostStop, PostShadowOnly, PostContinue:
		return true
	default:
		return false
	}
}

type EvalStatus string

const (
	EvalPending       EvalStatus = "pending"
	EvalRunning       EvalStatus = "running"
	EvalSucceeded     EvalStatus = "succeeded"
	EvalFailed        EvalStatus = "failed"
	EvalSkipped       EvalStatus = "skipped"
	EvalNotApplicable EvalStatus = "not_applicable"
	EvalRetryWait     EvalStatus = "retry_wait"
)

func (s EvalStatus) Valid() bool {
	switch s {
	case EvalPending, EvalRunning, EvalSucceeded, EvalFailed, EvalSkipped, EvalNotApplicable, EvalRetryWait:
		return true
	default:
		return false
	}
}

type ResultStatus string

const (
	ResultSucceeded     ResultStatus = "succeeded"
	ResultFailed        ResultStatus = "failed"
	ResultNotApplicable ResultStatus = "not_applicable"
)

func (s ResultStatus) Valid() bool {
	switch s {
	case ResultSucceeded, ResultFailed, ResultNotApplicable:
		return true
	default:
		return false
	}
}

type StageStatus string

const (
	StageSucceeded     StageStatus = "succeeded"
	StageFailed        StageStatus = "failed"
	StageNotApplicable StageStatus = "not_applicable"
	StageSkipped       StageStatus = "skipped"
)

func (s StageStatus) Valid() bool {
	switch s {
	case StageSucceeded, StageFailed, StageNotApplicable, StageSkipped:
		return true
	default:
		return false
	}
}

type Coverage string

const (
	CoverageComplete Coverage = "complete"
	CoveragePartial  Coverage = "partial"
	CoverageNone     Coverage = "none"
)

func (c Coverage) Valid() bool {
	switch c {
	case CoverageComplete, CoveragePartial, CoverageNone:
		return true
	default:
		return false
	}
}

type FindingType string

const (
	FindingRisk       FindingType = "risk"
	FindingBenign     FindingType = "benign"
	FindingContext    FindingType = "context"
	FindingDiagnostic FindingType = "diagnostic"
)

func (t FindingType) Valid() bool {
	switch t {
	case FindingRisk, FindingBenign, FindingContext, FindingDiagnostic:
		return true
	default:
		return false
	}
}

type CategoryType string

const (
	CategoryContent   CategoryType = "content"
	CategoryBehavior  CategoryType = "behavior"
	CategoryOperation CategoryType = "operation"
	CategorySystem    CategoryType = "system"
)

func (t CategoryType) Valid() bool {
	switch t {
	case CategoryContent, CategoryBehavior, CategoryOperation, CategorySystem:
		return true
	default:
		return false
	}
}

type Effect string

const (
	EffectAllow Effect = "allow"
	EffectBlock Effect = "block"
	EffectNone  Effect = "none"
)

func (e Effect) Valid() bool {
	switch e {
	case EffectAllow, EffectBlock, EffectNone:
		return true
	default:
		return false
	}
}

type Resolution string

const (
	ResolutionSelected   Resolution = "selected"
	ResolutionSupporting Resolution = "supporting"
	ResolutionOverridden Resolution = "overridden"
	ResolutionShadow     Resolution = "shadow"
	ResolutionIneligible Resolution = "ineligible"
)

func (r Resolution) Valid() bool {
	switch r {
	case ResolutionSelected, ResolutionSupporting, ResolutionOverridden, ResolutionShadow, ResolutionIneligible:
		return true
	default:
		return false
	}
}

type Decision string

const (
	DecisionAllow   Decision = "allow"
	DecisionBlock   Decision = "block"
	DecisionUnknown Decision = "unknown"
)

func (d Decision) Valid() bool {
	switch d {
	case DecisionAllow, DecisionBlock, DecisionUnknown:
		return true
	default:
		return false
	}
}

type DecisionSource string

const (
	SourceOverride          DecisionSource = "override"
	SourcePolicyAggregation DecisionSource = "policy_aggregation"
	SourceNoRiskMatch       DecisionSource = "no_risk_match"
	SourceIncomplete        DecisionSource = "incomplete"
)

func (s DecisionSource) Valid() bool {
	switch s {
	case SourceOverride, SourcePolicyAggregation, SourceNoRiskMatch, SourceIncomplete:
		return true
	default:
		return false
	}
}

type AuditStatus string

const (
	AuditAccepted AuditStatus = "accepted"
	AuditQueued   AuditStatus = "queued"
	AuditRunning  AuditStatus = "running"
	AuditComplete AuditStatus = "complete"
	AuditPartial  AuditStatus = "partial"
	AuditFailed   AuditStatus = "failed"
)

func (s AuditStatus) Valid() bool {
	switch s {
	case AuditAccepted, AuditQueued, AuditRunning, AuditComplete, AuditPartial, AuditFailed:
		return true
	default:
		return false
	}
}

type ExecutionMode string

const (
	ExecutionAsync ExecutionMode = "async"
	ExecutionSync  ExecutionMode = "sync"
)

func (m ExecutionMode) Valid() bool {
	switch m {
	case ExecutionAsync, ExecutionSync:
		return true
	default:
		return false
	}
}

type IngressStatus string

const (
	IngressDiscovered IngressStatus = "discovered"
	IngressActive     IngressStatus = "active"
	IngressDisabled   IngressStatus = "disabled"
	IngressArchived   IngressStatus = "archived"
)

func (s IngressStatus) Valid() bool {
	switch s {
	case IngressDiscovered, IngressActive, IngressDisabled, IngressArchived:
		return true
	default:
		return false
	}
}

type ReportedAction string

const (
	ReportedBlocked     ReportedAction = "blocked"
	ReportedAllowed     ReportedAction = "allowed"
	ReportedIgnored     ReportedAction = "ignored"
	ReportedUnavailable ReportedAction = "unavailable"
)

func (a ReportedAction) Valid() bool {
	switch a {
	case ReportedBlocked, ReportedAllowed, ReportedIgnored, ReportedUnavailable:
		return true
	default:
		return false
	}
}

type PolicyVersionStatus string

const (
	VersionStaged  PolicyVersionStatus = "staged"
	VersionActive  PolicyVersionStatus = "active"
	VersionRetired PolicyVersionStatus = "retired"
)

func (s PolicyVersionStatus) Valid() bool {
	switch s {
	case VersionStaged, VersionActive, VersionRetired:
		return true
	default:
		return false
	}
}

func unmarshalEnum[T ~string](data []byte, valid func(T) bool) (T, error) {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return "", err
	}
	v := T(raw)
	if !valid(v) {
		return "", &InvalidEnumError{Value: raw}
	}
	return v, nil
}

type InvalidEnumError struct {
	Value string
}

func (e *InvalidEnumError) Error() string {
	return "invalid enum value " + e.Value
}
