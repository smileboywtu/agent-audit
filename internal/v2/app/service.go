// Package app 是 v2 审计的应用服务层，是 HTTP API 与存储/策略之间的编排边界。
// 它负责：接入点规范化与 trace_id 生成、sync 路径的内联评估（sync 只是一种
// 等待方式，不形成第二套业务路径）、async 路径的持久化入队、以及调用级聚合
// 后写回评估结果。具体策略执行在 policy/orchestrator，持久化在 store。
package app

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/decision"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/behavior"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/mcptools"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/sensitive"
)

// Category / Stage 是策略包类型的别名，方便对上层暴露统一的返回结构。
type Category = policy.Category
type Stage = policy.StageRecord

// EvalRecord 是一条待写入的策略评估记录（内联 sync 或 async 入队时使用），
// 也是详情接口 evaluations 数组的行结构（json tag 供前端消费）。
// 名单策略行额外携带 admission 冻结的 ListEffect/BindingScope/PrecedenceClass/
// Priority 快照，finalize 与详情页无需回查策略定义即可解释历史。
type EvalRecord struct {
	PolicyKey       string            `json:"policy_key"`
	PolicyVersion   string            `json:"policy_version"`
	PolicyKind      string            `json:"policy_kind,omitempty"`
	Mode            domain.PolicyMode `json:"mode"`
	Status          domain.EvalStatus `json:"status"`
	Matched         *bool             `json:"matched"`
	Effect          string            `json:"effect"`
	Coverage        domain.Coverage   `json:"coverage"`
	Attempts        int               `json:"attempts"`
	LatencyMS       int64             `json:"latency_ms"`
	ErrorCode       string            `json:"error_code"`
	ListEffect      string            `json:"list_effect,omitempty"`
	BindingScope    string            `json:"binding_scope,omitempty"`
	PrecedenceClass string            `json:"precedence_class,omitempty"`
	Priority        int               `json:"priority,omitempty"`
}

// RoutedCategory 在 Category 之上携带 findings 落库时的归属策略。JSON 形状
// 与 Category 完全一致（PolicyKey 不序列化），tool_calls.categories 无差异；
// 表达式命中按产生它的策略挂 findings，其余类别沿用旧行为路由。
type RoutedCategory struct {
	Category
	PolicyKey string `json:"-"`
}

// Store 是应用层对持久化的最小需求：幂等提交、异步入队和读取。
// 内存实现用于测试，生产实现为 store/postgres。
type Store interface {
	Put(ctx context.Context, record Record, categories []RoutedCategory, stages []Stage, evals []EvalRecord, candidates []decision.CandidateRow) (Record, bool, error)
	AdmitQueued(ctx context.Context, record Record, evals []EvalRecord) (Record, bool, error)
	Get(ctx context.Context, traceID string) (Record, []Category, bool, error)
}

// Service 持有存储、策略目录、Trace ID 生成器与可插拔的内容策略。
type Service struct {
	store          Store
	catalog        catalog.Catalog
	traces         *domain.TraceIDGenerator
	now            func() time.Time
	sensitive      sensitive.Policy
	lists          ListPolicyStore
	expressions    ExpressionPolicyStore
	modelEndpoints []ModelEndpoint
	sampling       func() ReviewSampling
	inlineAsync    bool
}

func New(store Store, bindings catalog.Catalog, traces *domain.TraceIDGenerator) *Service {
	return &Service{store: store, catalog: bindings, traces: traces, now: time.Now}
}

func (s *Service) WithSensitive(policy sensitive.Policy) *Service {
	s.sensitive = policy
	return s
}

// SensitiveConfigured reports whether a sensitive-content scorer backend is wired.
func (s *Service) SensitiveConfigured() bool {
	return s != nil && s.sensitive.Score != nil
}

// WithModelEndpoints 注入自托管模型健康探针，供系统状态与 MCP 使用。
func (s *Service) WithModelEndpoints(endpoints ...ModelEndpoint) *Service {
	s.modelEndpoints = endpoints
	return s
}

// WithSampling 注入二审抽样比例来源。缺省为黑样本全量、白样本 5%。
func (s *Service) WithSampling(sampling func() ReviewSampling) *Service {
	s.sampling = sampling
	return s
}

// WithInlineAsync evaluates mode=async submissions inline instead of queuing
// for a background orchestrator worker. Used by OSS Lite single-binary mode so
// existing async hooks (Pi, OpenCode) produce immediate decisions in SQLite.
func (s *Service) WithInlineAsync() *Service {
	s.inlineAsync = true
	return s
}

func (s *Service) ReviewSampling() ReviewSampling {
	if s != nil && s.sampling != nil {
		if sampling := s.sampling(); sampling.Valid() {
			return sampling
		}
	}
	return DefaultReviewSampling()
}

// SubmitRequest 是一次 Tool Call 提交。SourceAgent 必填，App 缺省归一为 default；
// ResultText/ClientIP 由 HTTP 层解析后填入，不对应 JSON 字段。
// WorkingDirectory 是可选的当前工作目录（Hook 能取得时提交），仅用于服务端
// 文件路径词法规范化；服务端不做任何文件系统访问。
type SubmitRequest struct {
	SourceAgent      string          `json:"source_agent"`
	App              string          `json:"app,omitempty"`
	SessionID        string          `json:"session_id"`
	CallID           string          `json:"call_id"`
	Tool             string          `json:"tool"`
	Model            string          `json:"model,omitempty"`
	Mode             string          `json:"mode"`
	WorkingDirectory string          `json:"working_directory,omitempty"`
	Arguments        json.RawMessage `json:"arguments"`
	ResultText       string          `json:"-"`
	IsError          bool            `json:"is_error"`
	CreatedAt        string          `json:"created_at"`
	ClientIP         net.IP          `json:"-"`
}

// SubmitResponse 是对外统一的调用结果：状态、trace_id、是否 replay、决策与类别。
// async 提交只返回 queued/accepted 与 status_url。
type SubmitResponse struct {
	Status         string                `json:"status"`
	TraceID        string                `json:"trace_id"`
	Replay         bool                  `json:"replay"`
	Decision       domain.Decision       `json:"decision,omitempty"`
	DecisionSource domain.DecisionSource `json:"decision_source,omitempty"`
	Categories     []Category            `json:"categories,omitempty"`
	Stages         []Stage               `json:"stages,omitempty"`
	Coverage       domain.Coverage       `json:"coverage,omitempty"`
	SafeContent    string                `json:"safe_content,omitempty"`
	Redacted       bool                  `json:"redacted,omitempty"`
	StatusURL      string                `json:"status_url"`
}

// Submit 是唯一的业务提交入口。async 仅持久化为 queued + pending 评估（由 worker
// 驱动）；sync 在内联执行行为检测与内容链后立即聚合决策并落库。
// 同一 (agent_type, app_key, session_id, call_id) 的内容相同则幂等 replay，
// 内容不同则返回 identity_conflict。
func (s *Service) Submit(req SubmitRequest) (SubmitResponse, error) {
	agent, err := domain.NormalizeAgentType(req.SourceAgent)
	if err != nil {
		return SubmitResponse{}, err
	}
	appKey, _, err := domain.NormalizeAppKey(req.App)
	if err != nil {
		return SubmitResponse{}, err
	}
	if req.SessionID == "" || req.CallID == "" || req.Tool == "" || !json.Valid(req.Arguments) {
		return SubmitResponse{}, domain.ErrInvalidRequestError
	}
	if req.Mode != string(domain.ExecutionSync) && req.Mode != string(domain.ExecutionAsync) {
		return SubmitResponse{}, domain.ErrorCodeError{Code: domain.ErrInvalidMode}
	}
	traceID, err := s.traces.NewTraceID(req.ClientIP)
	if err != nil {
		return SubmitResponse{}, err
	}
	now := s.now().UTC()
	created := now
	if req.CreatedAt != "" {
		parsed, err := time.Parse(time.RFC3339, req.CreatedAt)
		if err != nil {
			return SubmitResponse{}, domain.ErrInvalidRequestError
		}
		created = parsed.UTC()
	}
	if err := s.catalog.EnsureIngress(context.Background(), agent, appKey); err != nil {
		return SubmitResponse{}, err
	}
	bindings, err := s.catalog.Bindings(context.Background(), agent, appKey)
	if err != nil {
		return SubmitResponse{}, err
	}
	call := domain.ToolCall{
		TraceID: traceID, AgentTypeSnapshot: agent, AppKeySnapshot: appKey,
		SessionID: req.SessionID, CallID: req.CallID, Tool: req.Tool,
		AgentModel: req.Model, WorkingDirectory: strings.TrimSpace(req.WorkingDirectory),
		ArgumentsJSON: append([]byte(nil), req.Arguments...),
		ResultText:    req.ResultText, IsError: req.IsError, CreatedAt: created, ReceivedAt: now,
	}
	if len(call.WorkingDirectory) > 4096 {
		return SubmitResponse{}, domain.ErrInvalidRequestError
	}
	if mcptools.Match(req.Tool) {
		return s.submitAllowlisted(call, now)
	}
	if _, granted := s.consumeAllowGrant(context.Background(), call); granted {
		return s.submitAllowedByGrant(call, now)
	}
	listOut := s.evaluateLists(context.Background(), call)
	exprOut := s.evaluateExpressions(context.Background(), call)
	if req.Mode == string(domain.ExecutionAsync) && !s.inlineAsync {
		// 名单与条件策略匹配是确定性 CPU 工作，async 也在 admission 内联
		// 完成并冻结快照；worker 只驱动 behavior/sensitive。快照失败的
		// failed 行同样落库，由 finalize 聚合为 unknown（fail-open）。
		record, replay, err := s.store.AdmitQueued(context.Background(), Record{
			Call: call,
			Assessment: domain.RiskAssessment{
				TraceID: traceID, Status: domain.AuditQueued, Revision: 1, CreatedAt: now,
			},
		}, append(append(plannedEvals(bindings), listOut.evals...), exprOut.evals...))
		if err != nil {
			return SubmitResponse{}, err
		}
		return SubmitResponse{
			Status: string(domain.AuditAccepted), TraceID: record.Call.TraceID, Replay: replay,
			StatusURL: "/v2/traces/" + record.Call.TraceID,
		}, nil
	}
	behaviorStart := time.Now()
	outcome := behavior.AnalyzeInput(behavior.Input{
		Tool:             call.Tool,
		WorkingDirectory: call.WorkingDirectory,
		Arguments:        call.ArgumentsJSON,
	})
	behaviorLatency := time.Since(behaviorStart).Milliseconds()
	status, matched, effect, errCode := outcome.Evaluation()
	behaviorCoverage := domain.CoverageComplete
	if status == domain.EvalFailed || !outcome.Complete {
		behaviorCoverage = domain.CoveragePartial
	}
	behaviorMode := bindingMode(bindings, "behavior-risk")
	def, _ := catalog.DefinitionByKey("behavior-risk")
	planned := decision.PlannedPolicy{
		PolicyKey: def.Key, PolicyVersion: def.Version,
		Kind: def.Kind, Mode: behaviorMode,
		PrecedenceClass: def.Class, Priority: def.Priority, Required: behaviorMode == domain.ModeEnforce,
		Status: status, Matched: matched, Effect: effect,
	}
	if !outcome.Applicable || behaviorMode == domain.ModeOff {
		planned.Status = domain.EvalNotApplicable
		planned.Matched = nil
		planned.Effect = ""
		behaviorCoverage = domain.CoverageComplete
	}
	sensitiveOut := s.sensitive.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: bindingMode(bindings, "sensitive-content")}, req.ResultText)
	allPlanned := append([]decision.PlannedPolicy{planned, sensitiveOut.Planned}, listOut.planned...)
	allPlanned = append(allPlanned, exprOut.planned...)
	explained := decision.Decide(allPlanned)
	if (sensitiveOut.Coverage == domain.CoveragePartial || (planned.Status != domain.EvalNotApplicable && behaviorMode != domain.ModeOff && behaviorCoverage == domain.CoveragePartial)) &&
		explained.Decision.ObservationCoverage == domain.CoverageComplete {
		explained.Decision.ObservationCoverage = domain.CoveragePartial
	}
	var evals []EvalRecord
	if planned.Status != domain.EvalNotApplicable && behaviorMode != domain.ModeOff {
		evals = append(evals, EvalRecord{
			PolicyKey: planned.PolicyKey, PolicyVersion: planned.PolicyVersion,
			Mode: planned.Mode, Status: planned.Status, Matched: planned.Matched,
			Effect: string(planned.Effect), Coverage: behaviorCoverage,
			Attempts: 1, LatencyMS: behaviorLatency, ErrorCode: errCode,
		})
	}
	if sensitiveOut.Planned.Status != domain.EvalNotApplicable && bindingMode(bindings, "sensitive-content") != domain.ModeOff {
		evals = append(evals, EvalRecord{
			PolicyKey: sensitiveOut.Planned.PolicyKey, PolicyVersion: sensitiveOut.Planned.PolicyVersion,
			Mode: sensitiveOut.Planned.Mode, Status: sensitiveOut.Planned.Status, Matched: sensitiveOut.Planned.Matched,
			Effect: string(sensitiveOut.Planned.Effect), Coverage: sensitiveOut.Coverage,
			Attempts: sensitiveOut.Attempts, LatencyMS: sensitiveOut.LatencyMS, ErrorCode: sensitiveOut.ErrorCode,
		})
	}
	evals = append(evals, listOut.evals...)
	evals = append(evals, exprOut.evals...)
	var routed []RoutedCategory
	if behaviorMode != domain.ModeOff {
		for _, code := range outcome.Hit.Categories {
			routed = append(routed, RoutedCategory{Category: Category{Type: "behavior", Code: code, Evidence: outcome.Hit.EvidenceByCategory[code]}})
		}
	}
	for _, category := range sensitiveOut.Categories {
		routed = append(routed, RoutedCategory{Category: category})
	}
	for _, category := range listOut.categories {
		routed = append(routed, RoutedCategory{Category: category})
	}
	routed = append(routed, exprOut.categories...)
	record, replay, err := s.store.Put(context.Background(), Record{
		Call: call,
		Assessment: domain.RiskAssessment{
			TraceID: traceID, Status: domain.AuditComplete,
			Decision: explained.Decision.Decision, DecisionSource: explained.Decision.DecisionSource,
			DecisionCoverage:    explained.Decision.DecisionCoverage,
			ObservationCoverage: explained.Decision.ObservationCoverage,
			Revision:            1, CreatedAt: now, CompletedAt: &now,
		},
	}, routed, sensitiveOut.Stages, evals,
		decision.CandidateRows(explained, allPlanned))
	if err != nil {
		return SubmitResponse{}, err
	}
	categories := routedCategories(routed)
	resp := SubmitResponse{
		Status: string(record.Assessment.Status), TraceID: record.Call.TraceID, Replay: replay,
		Decision: record.Assessment.Decision, DecisionSource: record.Assessment.DecisionSource,
		Coverage: record.Assessment.DecisionCoverage, StatusURL: "/v2/traces/" + record.Call.TraceID,
	}
	if !replay {
		resp.Categories = categories
		resp.Stages = sensitiveOut.Stages
		if sensitiveOut.Redacted && sensitiveOut.SafeContent != "" {
			resp.SafeContent = sensitiveOut.SafeContent
			resp.Redacted = true
		}
	}
	return resp, nil
}

// routedCategories 把带路由的类别摊平成对外 JSON 视图。
func routedCategories(routed []RoutedCategory) []Category {
	if routed == nil {
		return nil
	}
	out := make([]Category, 0, len(routed))
	for _, item := range routed {
		out = append(out, item.Category)
	}
	return out
}

// submitAllowlisted 记录全局 MCP 工具白名单命中并直接 allow。
// 不入队行为检测和敏感内容策略，因此不会调用 Laya。
func (s *Service) submitAllowlisted(call domain.ToolCall, now time.Time) (SubmitResponse, error) {
	def, _ := catalog.DefinitionByKey(mcptools.PolicyKey)
	matched := true
	planned := decision.PlannedPolicy{
		PolicyKey: def.Key, PolicyVersion: def.Version,
		Kind: def.Kind, Mode: domain.ModeEnforce,
		PrecedenceClass: def.Class, Priority: def.Priority, Required: true,
		Status: domain.EvalSucceeded, Matched: &matched, Effect: domain.EffectAllow,
		ReasonCode: mcptools.ReasonAllowlisted,
	}
	explained := decision.Decide([]decision.PlannedPolicy{planned})
	evals := []EvalRecord{{
		PolicyKey: planned.PolicyKey, PolicyVersion: planned.PolicyVersion,
		Mode: planned.Mode, Status: planned.Status, Matched: planned.Matched,
		Effect: string(planned.Effect), Coverage: domain.CoverageComplete,
		Attempts: 1,
	}}
	record, replay, err := s.store.Put(context.Background(), Record{
		Call: call,
		Assessment: domain.RiskAssessment{
			TraceID: call.TraceID, Status: domain.AuditComplete,
			Decision: explained.Decision.Decision, DecisionSource: explained.Decision.DecisionSource,
			DecisionCoverage:    explained.Decision.DecisionCoverage,
			ObservationCoverage: explained.Decision.ObservationCoverage,
			Revision:            1, CreatedAt: now, CompletedAt: &now,
		},
	}, nil, nil, evals, decision.CandidateRows(explained, []decision.PlannedPolicy{planned}))
	if err != nil {
		return SubmitResponse{}, err
	}
	return SubmitResponse{
		Status: string(record.Assessment.Status), TraceID: record.Call.TraceID, Replay: replay,
		Decision: record.Assessment.Decision, DecisionSource: record.Assessment.DecisionSource,
		Coverage: record.Assessment.DecisionCoverage, StatusURL: "/v2/traces/" + record.Call.TraceID,
	}, nil
}

func bindingMode(bindings []catalog.Binding, policyKey string) domain.PolicyMode {
	for _, item := range bindings {
		if item.PolicyKey == policyKey {
			return item.Mode
		}
	}
	return domain.ModeOff
}

// plannedEvals 把 binding 转换成异步接入所需的 pending 队列条目。
func plannedEvals(bindings []catalog.Binding) []EvalRecord {
	var out []EvalRecord
	for _, binding := range bindings {
		if binding.Mode == domain.ModeOff {
			continue
		}
		def, ok := catalog.DefinitionByKey(binding.PolicyKey)
		if !ok {
			continue
		}
		out = append(out, EvalRecord{
			PolicyKey: def.Key, PolicyVersion: def.Version,
			Mode: binding.Mode, Status: domain.EvalPending, Coverage: domain.CoverageNone,
		})
	}
	return out
}

// SamePayload 判断两条已存 call 记录是否证据相同。
// 同一身份下载荷变化属于 identity conflict，而非 replay。
func SamePayload(a, b domain.ToolCall) bool {
	if a.Tool != b.Tool || a.ResultText != b.ResultText || a.IsError != b.IsError || a.WorkingDirectory != b.WorkingDirectory {
		return false
	}
	ca, err := domain.CanonicalBytes(a.ArgumentsJSON)
	if err != nil {
		return false
	}
	cb, err := domain.CanonicalBytes(b.ArgumentsJSON)
	if err != nil {
		return false
	}
	return string(ca) == string(cb)
}

func (s *Service) Bindings(agentType, appKey string) ([]catalog.Binding, error) {
	return s.catalog.Bindings(context.Background(), agentType, appKey)
}

func (s *Service) SetBinding(agentType, appKey, policyKey string, mode domain.PolicyMode, expectedRevision int64, actor string) (catalog.Binding, error) {
	agent, err := domain.NormalizeAgentType(agentType)
	if err != nil {
		return catalog.Binding{}, err
	}
	key, _, err := domain.NormalizeAppKey(appKey)
	if err != nil {
		return catalog.Binding{}, err
	}
	change, err := s.catalog.SetBinding(context.Background(), agent, key, policyKey, mode, expectedRevision, actor)
	if err != nil {
		return catalog.Binding{}, err
	}
	return change.Binding, nil
}

func (s *Service) ListIngress() ([]catalog.Ingress, error) {
	return s.catalog.ListIngress(context.Background())
}

// SetIngressStatus 切换接入点启用状态（仅影响展示口径，不阻断采集与审核）。
func (s *Service) SetIngressStatus(agentType, appKey string, status domain.IngressStatus, expectedRevision int64, actor string) (catalog.IngressChange, error) {
	agent, err := domain.NormalizeAgentType(agentType)
	if err != nil {
		return catalog.IngressChange{}, err
	}
	key, _, err := domain.NormalizeAppKey(appKey)
	if err != nil {
		return catalog.IngressChange{}, err
	}
	return s.catalog.SetIngressStatus(context.Background(), agent, key, status, expectedRevision, actor)
}

func (s *Service) Get(traceID string) (SubmitResponse, bool, error) {
	record, categories, ok, err := s.store.Get(context.Background(), traceID)
	if err != nil || !ok {
		return SubmitResponse{}, ok, err
	}
	return SubmitResponse{
		Status: string(record.Assessment.Status), TraceID: record.Call.TraceID,
		Decision: record.Assessment.Decision, DecisionSource: record.Assessment.DecisionSource,
		Categories: categories, Coverage: record.Assessment.DecisionCoverage,
		StatusURL: "/v2/traces/" + record.Call.TraceID,
	}, true, nil
}
