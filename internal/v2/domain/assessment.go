// Package domain 定义 v2 审计引擎冻结的领域契约：Tool Call 聚合、风险判定、
// 策略评估、发现项和决策候选等类型，以及枚举、错误码、接入点规范化规则与
// Trace ID 生成器。这里只放结构体、枚举和纯函数，不依赖数据库、HTTP 或模型客户端。
// 其他所有 v2 包都以本包契约为准，不得各自复制一套相似结构。
package domain

import "time"

// ToolCall 是唯一的业务审计单元：一次工具调用的参数与返回被聚合在一起审核，
// 不再像 v1 那样拆成 arguments / result 两个独立任务。
// ArgumentsJSON 保存原始参数（行为链消费），ResultText 保存工具返回（内容链消费）。
type ToolCall struct {
	TraceID           string    `json:"trace_id"`
	IngressPointID    string    `json:"ingress_point_id"`
	AgentTypeSnapshot string    `json:"agent_type_snapshot"`
	AppKeySnapshot    string    `json:"app_key_snapshot"`
	SessionID         string    `json:"session_id"`
	CallID            string    `json:"call_id"`
	Tool              string    `json:"tool"`
	AgentModel        string    `json:"agent_model,omitempty"`
	Title             string    `json:"title,omitempty"`
	WorkingDirectory  string    `json:"working_directory,omitempty"`
	ArgumentsJSON     []byte    `json:"arguments_json"`
	ResultText        string    `json:"result_text"`
	IsError           bool      `json:"is_error"`
	CreatedAt         time.Time `json:"created_at"`
	ReceivedAt        time.Time `json:"received_at"`
}

// RiskAssessment 是一条 Tool Call 的调用级聚合状态：处理状态、最终决策、
// 决策来源，以及 decision/observation 两种覆盖度。各种引擎的具体执行记录
// （PolicyEvaluation）最终都汇总到这里，对外只暴露这一套状态与决策。
type RiskAssessment struct {
	TraceID             string         `json:"trace_id"`
	Status              AuditStatus    `json:"status"`
	Decision            Decision       `json:"decision,omitempty"`
	DecisionSource      DecisionSource `json:"decision_source,omitempty"`
	DecisionCoverage    Coverage       `json:"decision_coverage,omitempty"`
	ObservationCoverage Coverage       `json:"observation_coverage,omitempty"`
	LastErrorCode       string         `json:"last_error_code,omitempty"`
	Revision            int64          `json:"revision"`
	CreatedAt           time.Time      `json:"created_at"`
	StartedAt           *time.Time     `json:"started_at,omitempty"`
	CompletedAt         *time.Time     `json:"completed_at,omitempty"`
}

// PolicyEvaluation 是单条策略在一条 Tool Call 上的执行记录（队列单元）。
// Mode 区分 shadow/enforce；LeaseGeneration 用于 agent 执行时的 fencing，
// 防止过期 worker 覆盖新一次领取的结果。
type PolicyEvaluation struct {
	EvaluationID    string     `json:"evaluation_id"`
	TraceID         string     `json:"trace_id"`
	PolicyKey       string     `json:"policy_key"`
	PolicyVersion   string     `json:"policy_version"`
	Mode            PolicyMode `json:"mode"`
	Status          EvalStatus `json:"status"`
	Matched         *bool      `json:"matched"`
	Coverage        Coverage   `json:"coverage"`
	Attempts        int        `json:"attempts"`
	LatencyMS       int64      `json:"latency_ms,omitempty"`
	ErrorCode       string     `json:"error_code,omitempty"`
	LeaseGeneration int64      `json:"lease_generation,omitempty"`
}

// Finding 是策略给出的证据性发现（风险、良性、上下文或诊断），用于解释决策，
// 但本身不直接决定 eligible/resolution，由决策引擎统一投影。
type Finding struct {
	FindingType  FindingType  `json:"finding_type"`
	CategoryType CategoryType `json:"category_type"`
	CategoryCode string       `json:"category_code"`
	Severity     int          `json:"severity"`
	Confidence   *float64     `json:"confidence,omitempty"`
	Evidence     Evidence     `json:"evidence"`
}

// Evidence 指向支持 Finding 的机器可读证据：稳定错误码与位置标识，
// 不携带正文，避免敏感内容进入数据库和日志。
type Evidence struct {
	Codes     []string `json:"codes,omitempty"`
	Locations []string `json:"locations,omitempty"`
}

// DecisionCandidate 是参与调用级聚合的一次策略决断。Eligible 由引擎根据
// binding mode 推导，策略实现不得自行设置；PrecedenceValue/Priority 决定排序。
type DecisionCandidate struct {
	PolicyKey       string          `json:"policy_key"`
	PolicyVersion   string          `json:"policy_version"`
	Effect          Effect          `json:"effect"`
	Eligible        bool            `json:"eligible"`
	PrecedenceClass PrecedenceClass `json:"precedence_class"`
	PrecedenceValue int             `json:"precedence_value"`
	Priority        int             `json:"priority"`
	Terminal        bool            `json:"terminal"`
	Resolution      Resolution      `json:"resolution,omitempty"`
	ReasonCode      string          `json:"reason_code,omitempty"`
}

// RiskDecision 是调用级最终决策及其解释：decisive 为胜出候选，supporting 为
// 同向候选，overridden 为被优先级压制的候选。同一输入与计划必须得到完全一致的
// Decision 与解释，用于对拍和审计。
type RiskDecision struct {
	Decision             Decision            `json:"decision"`
	DecisionSource       DecisionSource      `json:"decision_source"`
	DecisiveCandidate    *DecisionCandidate  `json:"decisive_candidate,omitempty"`
	SupportingCandidates []DecisionCandidate `json:"supporting_candidates,omitempty"`
	OverriddenCandidates []DecisionCandidate `json:"overridden_candidates,omitempty"`
	DecisionCoverage     Coverage            `json:"decision_coverage"`
	ObservationCoverage  Coverage            `json:"observation_coverage"`
}

// CallerDisposition 是调用方对实际处置结果的回报（blocked/allowed/ignored/
// unavailable），用于评估策略效果，但不修改 RiskDecision。
type CallerDisposition struct {
	TraceID        string         `json:"trace_id"`
	ReportedAction ReportedAction `json:"reported_action"`
	Reason         string         `json:"reason,omitempty"`
	ReportedAt     time.Time      `json:"reported_at"`
}

// MarkShadow 把 shadow 模式下产生的候选强制移出决策集。
// 策略实现不得自行设置 Eligible。
func MarkShadow(c DecisionCandidate) DecisionCandidate {
	c.Eligible = false
	if c.Resolution == "" {
		c.Resolution = ResolutionShadow
	}
	return c
}

// Eligible 判断一条成功且命中的候选是否可以进入聚合。
// 无论策略返回什么 effect，shadow 永远不合格。
func Eligible(mode PolicyMode, matched bool, status ResultStatus) bool {
	return mode == ModeEnforce && status == ResultSucceeded && matched
}
