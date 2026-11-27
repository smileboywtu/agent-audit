// Package policy 定义策略契约层：不可变的 Policy Manifest、统一的 Policy Result
// Schema、Manifest/Result 校验与合法化（canonical）指纹，以及 eligibility 投影规则。
// 具体策略引擎在子包中实现（behavior、sensitive），本包不执行任何检测逻辑。
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

const (
	ManifestSchemaVersion = "agent-audit.policy-manifest/v1"
	ResultSchemaVersion   = "agent-audit.policy-result/v1"
)

// Manifest 是一个策略版本不可变的部署契约；manifest_sha256 由服务端计算，
// 不接受发布方传入的哈希字段。
type Manifest struct {
	SchemaVersion       string              `json:"schema_version"`
	PolicyKey           string              `json:"policy_key"`
	DisplayName         string              `json:"display_name"`
	Version             string              `json:"version"`
	Kind                domain.PolicyKind   `json:"kind"`
	Family              domain.PolicyFamily `json:"family"`
	Executor            Executor            `json:"executor"`
	InputContract       InputContract       `json:"input_contract"`
	OutputContract      string              `json:"output_contract"`
	Precedence          Precedence          `json:"precedence"`
	Modes               Modes               `json:"modes"`
	RuntimeConfig       json.RawMessage     `json:"runtime_config"`
	ConfigurationSchema json.RawMessage     `json:"configuration_schema"`
	CategoryAllowlist   []CategoryAllow     `json:"category_allowlist,omitempty"`
}

// Executor 描述策略由谁来执行。只允许注册表内已知的 executor，
// 禁止任意脚本执行器。
type Executor struct {
	Type domain.ExecutorType `json:"type"`
	Name string              `json:"name"`
}

// InputContract 声明策略需要哪些输入字段（arguments/result/tool_call/history），
// 引擎据此切流：内容链只拿 result，行为链只拿 arguments。
type InputContract struct {
	Scope          domain.InputScope `json:"scope"`
	RequiredFields []string          `json:"required_fields,omitempty"`
}

// Precedence 是策略的优先级契约：Class 决定决断先后（见 domain.precedenceValue），
// Priority 在同一 Class 内降序排序，Terminal 表示可终止后续评估。
type Precedence struct {
	Class                  domain.PrecedenceClass `json:"class"`
	ClassValue             int                    `json:"class_value"`
	Priority               int                    `json:"priority"`
	Terminal               bool                   `json:"terminal"`
	PostDecisionEvaluation domain.PostDecision    `json:"post_decision_evaluation"`
}

// Modes 限定该策略允许被绑定的运行模式，以及默认模式。
type Modes struct {
	Allowed []domain.PolicyMode `json:"allowed"`
	Default domain.PolicyMode   `json:"default"`
}

// CategoryAllow 声明策略可以产出的类别白名单，Result 校验会拒绝越界类别。
type CategoryAllow struct {
	Type domain.CategoryType `json:"type"`
	Code string              `json:"code"`
}

// Result 是策略执行器唯一允许返回的输出；
// eligible、resolution 和调用级决策都由引擎层拥有，策略不得自定。
type Result struct {
	SchemaVersion  string              `json:"schema_version"`
	Status         domain.ResultStatus `json:"status"`
	Matched        *bool               `json:"matched"`
	Coverage       domain.Coverage     `json:"coverage"`
	Findings       []Finding           `json:"findings"`
	Candidate      *Candidate          `json:"candidate"`
	Stages         []Stage             `json:"stages"`
	Implementation Implementation      `json:"implementation"`
	Error          *ResultError        `json:"error"`
	Extensions     json.RawMessage     `json:"extensions,omitempty"`
}

// Finding 是 Result 内的证据性发现。Severity 0-100，Confidence 0-1，
// Evidence 为结构化证据码与位置。
type Finding struct {
	FindingType  domain.FindingType  `json:"finding_type"`
	CategoryType domain.CategoryType `json:"category_type"`
	CategoryCode string              `json:"category_code"`
	Severity     int                 `json:"severity"`
	Confidence   *float64            `json:"confidence,omitempty"`
	Evidence     []Evidence          `json:"evidence"`
	Extensions   json.RawMessage     `json:"extensions,omitempty"`
}

type Evidence struct {
	Code       string          `json:"code"`
	Location   string          `json:"location"`
	Excerpt    string          `json:"excerpt,omitempty"`
	Extensions json.RawMessage `json:"extensions,omitempty"`
}

// Candidate 是策略给出的建议决断（allow/block/none）。
// 注意：这里只有建议，eligible 与最终 resolution 由引擎决定。
type Candidate struct {
	Effect     domain.Effect `json:"effect"`
	ReasonCode string        `json:"reason_code,omitempty"`
}

// Stage 是一条流水线策略内部的子阶段记录（如 jev-score / 内容白名单 / jev-role），
// 用于留存每阶段模型版本、阈值、分数与错误。
type Stage struct {
	StageKey       string              `json:"stage_key"`
	StageVersion   string              `json:"stage_version"`
	Status         domain.StageStatus  `json:"status"`
	Matched        *bool               `json:"matched"`
	Effect         domain.Effect       `json:"effect,omitempty"`
	Coverage       domain.Coverage     `json:"coverage"`
	Scores         map[string]float64  `json:"scores,omitempty"`
	Thresholds     map[string]float64  `json:"thresholds,omitempty"`
	Implementation StageImplementation `json:"implementation"`
	Error          *ResultError        `json:"error"`
	Extensions     json.RawMessage     `json:"extensions,omitempty"`
}

// Implementation 记录实现版本与指纹，保证历史结果可追溯。
type Implementation struct {
	Version     string `json:"version"`
	Fingerprint string `json:"fingerprint"`
}

type StageImplementation struct {
	Fingerprint string `json:"fingerprint"`
}

type ResultError struct {
	Code       string          `json:"code"`
	Retryable  bool            `json:"retryable"`
	Extensions json.RawMessage `json:"extensions,omitempty"`
}

// UnmarshalJSON 严格解析 Manifest：拒绝未知字段，解析后立即校验。
func (m *Manifest) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw struct {
		SchemaVersion       string              `json:"schema_version"`
		PolicyKey           string              `json:"policy_key"`
		DisplayName         string              `json:"display_name"`
		Version             string              `json:"version"`
		Kind                domain.PolicyKind   `json:"kind"`
		Family              domain.PolicyFamily `json:"family"`
		Executor            Executor            `json:"executor"`
		InputContract       InputContract       `json:"input_contract"`
		OutputContract      string              `json:"output_contract"`
		Precedence          Precedence          `json:"precedence"`
		Modes               Modes               `json:"modes"`
		RuntimeConfig       json.RawMessage     `json:"runtime_config"`
		ConfigurationSchema json.RawMessage     `json:"configuration_schema"`
		CategoryAllowlist   []CategoryAllow     `json:"category_allowlist"`
	}
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	*m = Manifest{
		SchemaVersion: raw.SchemaVersion, PolicyKey: raw.PolicyKey, DisplayName: raw.DisplayName,
		Version: raw.Version, Kind: raw.Kind, Family: raw.Family, Executor: raw.Executor,
		InputContract: raw.InputContract, OutputContract: raw.OutputContract, Precedence: raw.Precedence,
		Modes: raw.Modes, RuntimeConfig: raw.RuntimeConfig, ConfigurationSchema: raw.ConfigurationSchema,
		CategoryAllowlist: raw.CategoryAllowlist,
	}
	return m.Validate()
}

// Validate 校验 Manifest 的结构与取值一致性（schema 版本、身份、executor、
// precedence、modes、配置 JSON 等）。失败统一返回 ErrPolicyInvalidManifest。
func (m Manifest) Validate() error {
	if m.SchemaVersion != ManifestSchemaVersion {
		return fmt.Errorf("%s: schema_version", domain.ErrPolicyInvalidManifest)
	}
	if !keyPattern(m.PolicyKey) || strings.TrimSpace(m.DisplayName) == "" || strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("%s: identity", domain.ErrPolicyInvalidManifest)
	}
	if !m.Kind.Valid() || !m.Family.Valid() {
		return fmt.Errorf("%s: kind or family", domain.ErrPolicyInvalidManifest)
	}
	if !m.Executor.Type.Valid() || strings.TrimSpace(m.Executor.Name) == "" {
		return fmt.Errorf("%s: executor", domain.ErrPolicyInvalidManifest)
	}
	if !m.InputContract.Scope.Valid() {
		return fmt.Errorf("%s: input_contract", domain.ErrPolicyInvalidManifest)
	}
	if m.OutputContract != ResultSchemaVersion {
		return fmt.Errorf("%s: output_contract", domain.ErrPolicyInvalidManifest)
	}
	want, ok := m.Precedence.Class.Value()
	if !ok || m.Precedence.ClassValue != want {
		return fmt.Errorf("%s: precedence class/value", domain.ErrPolicyInvalidManifest)
	}
	if !m.Precedence.PostDecisionEvaluation.Valid() {
		return fmt.Errorf("%s: post_decision_evaluation", domain.ErrPolicyInvalidManifest)
	}
	if len(m.Modes.Allowed) == 0 || !m.Modes.Default.Valid() {
		return fmt.Errorf("%s: modes", domain.ErrPolicyInvalidManifest)
	}
	seen := map[domain.PolicyMode]bool{}
	for _, mode := range m.Modes.Allowed {
		if !mode.Valid() || seen[mode] {
			return fmt.Errorf("%s: modes", domain.ErrPolicyInvalidManifest)
		}
		seen[mode] = true
	}
	if !seen[m.Modes.Default] {
		return fmt.Errorf("%s: default mode", domain.ErrPolicyInvalidManifest)
	}
	if !jsonObject(m.RuntimeConfig) || !jsonObject(m.ConfigurationSchema) {
		return fmt.Errorf("%s: config", domain.ErrPolicyInvalidManifest)
	}
	for _, cat := range m.CategoryAllowlist {
		if !cat.Type.Valid() || strings.TrimSpace(cat.Code) == "" {
			return fmt.Errorf("%s: category_allowlist", domain.ErrPolicyInvalidManifest)
		}
	}
	return nil
}

// Validate 按 Manifest 约束校验一条策略结果：成功/失败/不适用三种形态的形状、
// 类别白名单、extensions 上限、以及 candidate 与策略种类的一致性。
// 这是策略输出进入决策引擎前的必过关卡。
func (r Result) Validate(manifest Manifest) error {
	if r.SchemaVersion != ResultSchemaVersion {
		return fmt.Errorf("%s: schema_version", domain.ErrPolicyInvalidResult)
	}
	if !r.Status.Valid() || !r.Coverage.Valid() {
		return fmt.Errorf("%s: status or coverage", domain.ErrPolicyInvalidResult)
	}
	if strings.TrimSpace(r.Implementation.Version) == "" || !strings.HasPrefix(r.Implementation.Fingerprint, "sha256:") {
		return fmt.Errorf("%s: implementation", domain.ErrPolicyInvalidResult)
	}
	if err := validateExtensions(r.Extensions); err != nil {
		return err
	}
	switch r.Status {
	case domain.ResultSucceeded:
		if r.Matched == nil {
			return fmt.Errorf("%s: matched", domain.ErrPolicyInvalidResult)
		}
		if r.Error != nil {
			return fmt.Errorf("%s: error on success", domain.ErrPolicyInvalidResult)
		}
	case domain.ResultFailed:
		if r.Matched != nil || r.Error == nil || strings.TrimSpace(r.Error.Code) == "" || r.Candidate != nil {
			return fmt.Errorf("%s: failed shape", domain.ErrPolicyInvalidResult)
		}
		if err := validateExtensions(r.Error.Extensions); err != nil {
			return err
		}
	case domain.ResultNotApplicable:
		if r.Matched != nil || r.Candidate != nil || len(r.Findings) != 0 {
			return fmt.Errorf("%s: inactive shape", domain.ErrPolicyInvalidResult)
		}
	}
	allow := map[string]bool{}
	for _, cat := range manifest.CategoryAllowlist {
		allow[string(cat.Type)+"/"+cat.Code] = true
	}
	for _, f := range r.Findings {
		if err := validateFinding(f, allow); err != nil {
			return err
		}
	}
	for _, stage := range r.Stages {
		if err := validateStage(stage); err != nil {
			return err
		}
	}
	if r.Candidate != nil {
		if err := validateCandidate(manifest.Kind, r); err != nil {
			return err
		}
	} else if r.Status == domain.ResultSucceeded {
		return fmt.Errorf("%s: candidate required", domain.ErrPolicyInvalidResult)
	}
	return nil
}

func validateFinding(f Finding, allow map[string]bool) error {
	if !f.FindingType.Valid() || !f.CategoryType.Valid() || strings.TrimSpace(f.CategoryCode) == "" {
		return fmt.Errorf("%s: finding", domain.ErrPolicyInvalidResult)
	}
	if f.Severity < 0 || f.Severity > 100 {
		return fmt.Errorf("%s: severity", domain.ErrPolicyInvalidResult)
	}
	if f.Confidence != nil && (*f.Confidence < 0 || *f.Confidence > 1) {
		return fmt.Errorf("%s: confidence", domain.ErrPolicyInvalidResult)
	}
	if len(allow) > 0 && !allow[string(f.CategoryType)+"/"+f.CategoryCode] {
		return fmt.Errorf("%s: category", domain.ErrPolicyInvalidResult)
	}
	if err := validateExtensions(f.Extensions); err != nil {
		return err
	}
	for _, evidence := range f.Evidence {
		if strings.TrimSpace(evidence.Code) == "" || strings.TrimSpace(evidence.Location) == "" || len(evidence.Excerpt) > 512 {
			return fmt.Errorf("%s: evidence", domain.ErrPolicyInvalidResult)
		}
		if err := validateExtensions(evidence.Extensions); err != nil {
			return err
		}
	}
	return nil
}

func validateStage(stage Stage) error {
	if strings.TrimSpace(stage.StageKey) == "" || strings.TrimSpace(stage.StageVersion) == "" || !stage.Status.Valid() || !stage.Coverage.Valid() {
		return fmt.Errorf("%s: stage", domain.ErrPolicyInvalidResult)
	}
	if stage.Implementation.Fingerprint == "" || !strings.HasPrefix(stage.Implementation.Fingerprint, "sha256:") {
		return fmt.Errorf("%s: stage implementation", domain.ErrPolicyInvalidResult)
	}
	if stage.Status == domain.StageFailed {
		if stage.Matched != nil || stage.Error == nil || strings.TrimSpace(stage.Error.Code) == "" {
			return fmt.Errorf("%s: failed stage", domain.ErrPolicyInvalidResult)
		}
	} else if stage.Error != nil {
		return fmt.Errorf("%s: stage error", domain.ErrPolicyInvalidResult)
	}
	if err := validateExtensions(stage.Extensions); err != nil {
		return err
	}
	if stage.Error != nil {
		return validateExtensions(stage.Error.Extensions)
	}
	return nil
}

// validateExtensions 限制扩展字段的总大小、嵌套深度和键名，
// 防止策略把无界数据塞进结果。
func validateExtensions(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) > 16*1024 || !jsonObject(raw) {
		return fmt.Errorf("%s: extensions", domain.ErrPolicyInvalidResult)
	}
	var value map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil || len(value) > 64 || extensionDepth(value, 0) > 4 {
		return fmt.Errorf("%s: extensions", domain.ErrPolicyInvalidResult)
	}
	for key := range value {
		if !keyPattern(key) {
			return fmt.Errorf("%s: extension key", domain.ErrPolicyInvalidResult)
		}
	}
	return nil
}

func extensionDepth(value any, depth int) int {
	maxDepth := depth
	switch typed := value.(type) {
	case map[string]any:
		for _, child := range typed {
			if childDepth := extensionDepth(child, depth+1); childDepth > maxDepth {
				maxDepth = childDepth
			}
		}
	case []any:
		for _, child := range typed {
			if childDepth := extensionDepth(child, depth+1); childDepth > maxDepth {
				maxDepth = childDepth
			}
		}
	}
	return maxDepth
}

// validateCandidate 强制候选与策略种类一致：allowlist 只能 allow，
// denylist 只能 block，detector/model_pipeline 不能 allow，未命中必须 none。
func validateCandidate(kind domain.PolicyKind, r Result) error {
	c := r.Candidate
	if !c.Effect.Valid() {
		return fmt.Errorf("%s: effect", domain.ErrPolicyInvalidResult)
	}
	switch kind {
	case domain.KindAllowlist:
		if *r.Matched && c.Effect != domain.EffectAllow {
			return fmt.Errorf("%s: allowlist effect", domain.ErrPolicyInvalidResult)
		}
	case domain.KindDenylist:
		if *r.Matched && c.Effect != domain.EffectBlock {
			return fmt.Errorf("%s: denylist effect", domain.ErrPolicyInvalidResult)
		}
	case domain.KindDetector, domain.KindModelPipeline:
		if *r.Matched && c.Effect == domain.EffectAllow {
			return fmt.Errorf("%s: detector cannot allow", domain.ErrPolicyInvalidResult)
		}
		if !*r.Matched && c.Effect != domain.EffectNone {
			return fmt.Errorf("%s: unmatched detector must be none", domain.ErrPolicyInvalidResult)
		}
	}
	return nil
}

// Fingerprint 返回已校验 Manifest 的规范化 SHA-256，
// 哈希只覆盖发布载荷，不包含哈希字段本身。
func Fingerprint(m Manifest) (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	sum, err := domain.SHA256Hex(m)
	if err != nil {
		return "", err
	}
	return "sha256:" + sum, nil
}

func keyPattern(key string) bool {
	if key == "" || len(key) > 63 {
		return false
	}
	for i, r := range key {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// jsonObject 判断原始 JSON 是否为一个合法对象（用于 RuntimeConfig 等字段）。
func jsonObject(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' || !json.Valid(raw) {
		return false
	}
	return true
}

// ProjectEligible 根据 binding 模式设置 eligibility；shadow 永不合格。
func ProjectEligible(mode domain.PolicyMode, result Result) bool {
	matched := result.Matched != nil && *result.Matched
	return domain.Eligible(mode, matched, result.Status)
}
