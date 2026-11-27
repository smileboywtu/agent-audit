package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

type tool struct {
	Name        string
	Description string
	Schema      map[string]any
	Run         func(ctx context.Context, args json.RawMessage) (any, error)
}

func (s *Server) tools() map[string]tool {
	list := []tool{
		{
			Name:        "audit_trace_get",
			Description: "按 trace_id 读取一次审计的完整判定明细：计划策略链、逐策略求值、风险发现与证据码、子阶段、决策归因。返回的 arguments/result 会被截断（默认 1000 字符），完整证据请用 audit_review_case_get。",
			Schema: object(map[string]any{
				"trace_id":       stringProp("32 位十六进制 trace_id"),
				"max_text_chars": intProp("arguments/result 截断上限，默认 1000，最大 20000"),
			}, "trace_id"),
			Run: s.traceGet,
		},
		{
			Name:        "audit_trace_search",
			Description: "按时间范围/接入点/判定/状态/类别/策略检索审计记录，只返回元数据（不含 arguments 与 result）。",
			Schema: object(map[string]any{
				"from":       stringProp("RFC3339 起始时间（含）"),
				"until":      stringProp("RFC3339 结束时间（不含）"),
				"agent":      stringProp("agent_type 过滤"),
				"app":        stringProp("app_key 过滤"),
				"decision":   stringProp("allow/block/unknown"),
				"status":     stringProp("complete/partial/queued/running/failed/accepted"),
				"category":   stringProp("风险类别 code 过滤"),
				"policy_key": stringProp("策略 key 过滤"),
				"cursor":     stringProp("分页游标"),
				"limit":      intProp("每页条数，默认 25，最大 100"),
			}),
			Run: s.traceSearch,
		},
		{
			Name:        "audit_ingress_list",
			Description: "列出全部接入点（agent_type + app_key）及其策略绑定。",
			Schema:      object(map[string]any{}),
			Run:         s.ingressList,
		},
		{
			Name:        "audit_ingress_stats",
			Description: "按接入点汇总请求量与命中情况：block/allow/unknown、失败、排队、错误，以及策略命中、风险类别、错误码构成。",
			Schema: object(map[string]any{
				"from":       stringProp("RFC3339 起始时间（含），默认近 24h"),
				"until":      stringProp("RFC3339 结束时间（不含），默认现在"),
				"agent":      stringProp("agent_type 过滤"),
				"app":        stringProp("app_key 过滤"),
				"policy_key": stringProp("策略 key 过滤"),
			}),
			Run: s.ingressStats,
		},
		{
			Name:        "audit_system_status",
			Description: "瞬时系统负载快照：引擎容器 CPU/内存/协程/连接池、宿主机负载、模型服务健康与调用量、数据库连接、异步队列深度与吞吐。",
			Schema: object(map[string]any{
				"window": stringProp("吞吐统计窗口，如 5m/1h，默认 5m"),
			}),
			Run: s.systemStatus,
		},
		{
			Name:        "audit_review_pull",
			Description: "拉取待二审条目（含完整机器证据，敏感）。queue=high_risk 取机器 block 且尚无反馈的条目；queue=no_risk 取机器 allow 抽样。黑白名单命中（decision_source=override）的调用不进入抽样队列。",
			Schema: object(map[string]any{
				"queue":       stringProp("high_risk（默认）或 no_risk"),
				"agent":       stringProp("agent_type 过滤"),
				"from":        stringProp("审计完成时间下界 RFC3339"),
				"until":       stringProp("审计完成时间上界 RFC3339"),
				"category":    stringProp("风险类别 code 过滤"),
				"sample_rate": numberProp("抽样率 (0,1]，缺省读系统设置：high_risk 默认 1，no_risk 默认 0.05；名单命中条目不受抽样率影响，始终排除"),
				"cursor":      stringProp("分页游标"),
				"limit":       intProp("每页条数，默认 20，最大 100"),
			}),
			Run: s.reviewPull,
		},
		{
			Name:        "audit_review_case_get",
			Description: "按 trace_id 读取单条完整机器证据（含完整 arguments/result），用于二审判定。",
			Schema: object(map[string]any{
				"trace_id": stringProp("32 位十六进制 trace_id"),
			}, "trace_id"),
			Run: s.reviewCaseGet,
		},
		{
			Name:        "audit_review_submit",
			Description: "提交二审反馈（append-only）。需要先拉取条目取得 evidence_ref 与 review_revision；expected_revision 不匹配返回 revision_conflict，evidence_ref 过期返回 stale_evidence，feedback_id 重复但内容不同返回 feedback_identity_conflict。",
			Schema: object(map[string]any{
				"feedback_id":       stringProp("幂等 id（建议 UUID）"),
				"trace_id":          stringProp("32 位十六进制 trace_id"),
				"expected_revision": intProp("提交前该 trace 的当前 revision，首次为 0"),
				"verdict":           stringProp("confirmed_risk / false_positive / uncertain / confirmed_clean"),
				"review_categories": arrayProp("命中的风险类别 code 列表", "string"),
				"rationale":         stringProp("判定理由"),
				"reviewer":          stringProp("审核者标识"),
				"evidence_ref":      stringProp("拉取条目时返回的 evidence_ref"),
				"review_kind":       stringProp("high_risk / no_risk_sample / training / manual，默认 manual"),
				"workflow_version":  stringProp("审核工作流版本（可选）"),
				"prompt_version":    stringProp("教师提示词版本（可选）"),
				"created_at":        stringProp("审核时间 RFC3339（可选）"),
			}, "feedback_id", "trace_id", "verdict", "rationale", "reviewer", "evidence_ref"),
			Run: s.reviewSubmit,
		},
		{
			Name:        "audit_review_history_get",
			Description: "按 trace_id 读取二审反馈历史与当前有效 revision。",
			Schema: object(map[string]any{
				"trace_id": stringProp("32 位十六进制 trace_id"),
			}, "trace_id"),
			Run: s.reviewHistoryGet,
		},
		{
			Name:        "audit_review_false_positives",
			Description: "导出已标注为误报（机器 block、二审 false_positive）的训练 case，含完整机器证据。名单命中（decision_source=override）的条目不是模型行为，不在导出范围。",
			Schema:      trainingSchema(),
			Run:         s.trainingCases(app.TrainingFalsePositive),
		},
		{
			Name:        "audit_review_false_negatives",
			Description: "导出已标注为漏报（机器 allow、二审 confirmed_risk）的训练 case，含完整机器证据。名单命中（decision_source=override）的条目不是模型行为，不在导出范围。",
			Schema:      trainingSchema(),
			Run:         s.trainingCases(app.TrainingFalseNegative),
		},
	}
	list = append(list, s.policyTools()...)
	result := make(map[string]tool, len(list))
	for _, item := range list {
		result[item.Name] = item
	}
	return result
}

func (s *Server) toolDescriptors() []map[string]any {
	items := s.tools()
	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	sort.Strings(names)
	descriptors := make([]map[string]any, 0, len(names))
	for _, name := range names {
		item := items[name]
		descriptors = append(descriptors, map[string]any{
			"name": item.Name, "description": item.Description, "inputSchema": item.Schema,
		})
	}
	return descriptors
}

func trainingSchema() map[string]any {
	return object(map[string]any{
		"agent":        stringProp("agent_type 过滤"),
		"from":         stringProp("二审时间下界 RFC3339"),
		"until":        stringProp("二审时间上界 RFC3339"),
		"category":     stringProp("风险类别 code 过滤"),
		"laya_version": stringProp("sensitive-content 策略版本过滤"),
		"cursor":       stringProp("分页游标"),
		"limit":        intProp("每页条数，默认 20，最大 100"),
	})
}

// ---- 工具实现 ----

type traceGetArgs struct {
	TraceID      string `json:"trace_id"`
	MaxTextChars int    `json:"max_text_chars"`
}

func (s *Server) traceGet(_ context.Context, raw json.RawMessage) (any, error) {
	var args traceGetArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if !domain.ValidTraceID(args.TraceID) {
		return nil, fmt.Errorf("invalid trace_id")
	}
	detail, ok, err := s.service.TraceDetail(args.TraceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("not_found")
	}
	limit := args.MaxTextChars
	if limit <= 0 {
		limit = 1000
	}
	if limit > 20000 {
		limit = 20000
	}
	arguments, argumentsTruncated := truncate(detail.Arguments, limit)
	result, resultTruncated := truncate(detail.ResultPreview, limit)
	detail.Arguments = arguments
	detail.ResultPreview = result
	return map[string]any{
		"trace":               detail,
		"arguments_truncated": argumentsTruncated,
		"result_truncated":    resultTruncated,
	}, nil
}

type traceSearchArgs struct {
	From      string `json:"from"`
	Until     string `json:"until"`
	Agent     string `json:"agent"`
	App       string `json:"app"`
	Decision  string `json:"decision"`
	Status    string `json:"status"`
	Category  string `json:"category"`
	PolicyKey string `json:"policy_key"`
	Cursor    string `json:"cursor"`
	Limit     int    `json:"limit"`
}

func (s *Server) traceSearch(_ context.Context, raw json.RawMessage) (any, error) {
	var args traceSearchArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	from, until, err := parseRange(args.From, args.Until)
	if err != nil {
		return nil, err
	}
	if err := checkDecision(args.Decision); err != nil {
		return nil, err
	}
	return s.service.ListTraces(app.TraceFilter{
		From: from, Until: until, Agent: args.Agent, App: args.App, Decision: args.Decision,
		Status: args.Status, Category: args.Category, PolicyKey: args.PolicyKey,
		Cursor: args.Cursor, Limit: args.Limit,
	})
}

func (s *Server) ingressList(_ context.Context, _ json.RawMessage) (any, error) {
	items, err := s.service.ListIngress()
	if err != nil {
		return nil, err
	}
	return map[string]any{"ingress_points": items}, nil
}

type ingressStatsArgs struct {
	From      string `json:"from"`
	Until     string `json:"until"`
	Agent     string `json:"agent"`
	App       string `json:"app"`
	PolicyKey string `json:"policy_key"`
}

func (s *Server) ingressStats(_ context.Context, raw json.RawMessage) (any, error) {
	var args ingressStatsArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	from, until, err := parseRange(args.From, args.Until)
	if err != nil {
		return nil, err
	}
	return s.service.IngressStats(app.IngressStatsFilter{
		From: from, Until: until, Agent: args.Agent, App: args.App, PolicyKey: args.PolicyKey,
	})
}

type systemStatusArgs struct {
	Window string `json:"window"`
}

func (s *Server) systemStatus(_ context.Context, raw json.RawMessage) (any, error) {
	var args systemStatusArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	window := 5 * time.Minute
	if args.Window != "" {
		parsed, err := time.ParseDuration(args.Window)
		if err != nil || parsed <= 0 || parsed > 6*time.Hour {
			return nil, fmt.Errorf("invalid window")
		}
		window = parsed
	}
	return s.service.SystemStatus(window), nil
}

type reviewPullArgs struct {
	Queue      string  `json:"queue"`
	Agent      string  `json:"agent"`
	From       string  `json:"from"`
	Until      string  `json:"until"`
	Category   string  `json:"category"`
	SampleRate float64 `json:"sample_rate"`
	Cursor     string  `json:"cursor"`
	Limit      int     `json:"limit"`
}

func (s *Server) reviewPull(_ context.Context, raw json.RawMessage) (any, error) {
	var args reviewPullArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	from, until, err := parseRangeAllowEmpty(args.From, args.Until)
	if err != nil {
		return nil, err
	}
	filter := app.ReviewFilter{
		Agent: args.Agent, From: from, Until: until, Category: args.Category,
		Cursor: args.Cursor, Limit: args.Limit,
	}
	switch args.Queue {
	case "", "high_risk":
		rate := args.SampleRate
		if rate <= 0 {
			rate = s.service.ReviewSampling().HighRiskRate
		}
		if rate > 1 {
			return nil, fmt.Errorf("sample_rate must be in (0,1]")
		}
		return s.service.PullHighRisk(filter, rate)
	case "no_risk":
		rate := args.SampleRate
		if rate <= 0 {
			rate = s.service.ReviewSampling().NoRiskRate
		}
		if rate > 1 {
			return nil, fmt.Errorf("sample_rate must be in (0,1]")
		}
		return s.service.PullNoRisk(filter, rate)
	default:
		return nil, fmt.Errorf("queue must be high_risk or no_risk")
	}
}

type traceIDArgs struct {
	TraceID string `json:"trace_id"`
}

func (s *Server) reviewCaseGet(_ context.Context, raw json.RawMessage) (any, error) {
	var args traceIDArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if !domain.ValidTraceID(args.TraceID) {
		return nil, fmt.Errorf("invalid trace_id")
	}
	item, ok, err := s.service.ReviewCase(args.TraceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("not_found")
	}
	return item, nil
}

type reviewHistoryArgs struct {
	TraceID string `json:"trace_id"`
}

func (s *Server) reviewHistoryGet(_ context.Context, raw json.RawMessage) (any, error) {
	var args reviewHistoryArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if !domain.ValidTraceID(args.TraceID) {
		return nil, fmt.Errorf("invalid trace_id")
	}
	history, ok, err := s.service.ReviewHistory(args.TraceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("not_found")
	}
	return history, nil
}

type reviewSubmitArgs struct {
	FeedbackID       string   `json:"feedback_id"`
	TraceID          string   `json:"trace_id"`
	ExpectedRevision int      `json:"expected_revision"`
	Verdict          string   `json:"verdict"`
	ReviewCategories []string `json:"review_categories"`
	Rationale        string   `json:"rationale"`
	Reviewer         string   `json:"reviewer"`
	EvidenceRef      string   `json:"evidence_ref"`
	ReviewKind       string   `json:"review_kind"`
	WorkflowVersion  string   `json:"workflow_version"`
	PromptVersion    string   `json:"prompt_version"`
	CreatedAt        string   `json:"created_at"`
}

func (s *Server) reviewSubmit(_ context.Context, raw json.RawMessage) (any, error) {
	var args reviewSubmitArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.FeedbackID == "" {
		return nil, fmt.Errorf("feedback_id is required")
	}
	if !domain.ValidTraceID(args.TraceID) {
		return nil, fmt.Errorf("invalid trace_id")
	}
	verdict := app.ReviewVerdict(args.Verdict)
	if !verdict.Valid() {
		return nil, fmt.Errorf("invalid verdict")
	}
	kind := app.ReviewKind(args.ReviewKind)
	if args.ReviewKind == "" {
		kind = app.ReviewKindManual
	}
	if !kind.Valid() {
		return nil, fmt.Errorf("invalid review_kind")
	}
	var createdAt time.Time
	if args.CreatedAt != "" {
		parsed, err := time.Parse(time.RFC3339, args.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("invalid created_at")
		}
		createdAt = parsed
	}
	return s.service.SubmitReviewFeedback(app.ReviewFeedbackRequest{
		FeedbackID: args.FeedbackID, TraceID: args.TraceID,
		ExpectedRevision: args.ExpectedRevision, Verdict: verdict,
		ReviewCategories: args.ReviewCategories, Rationale: args.Rationale,
		Reviewer: args.Reviewer, EvidenceRef: args.EvidenceRef, ReviewKind: kind,
		WorkflowVersion: args.WorkflowVersion, PromptVersion: args.PromptVersion,
		CreatedAt: createdAt,
	})
}

func (s *Server) trainingCases(kind app.TrainingCaseKind) func(context.Context, json.RawMessage) (any, error) {
	return func(_ context.Context, raw json.RawMessage) (any, error) {
		var args struct {
			Agent       string `json:"agent"`
			From        string `json:"from"`
			Until       string `json:"until"`
			Category    string `json:"category"`
			LayaVersion string `json:"laya_version"`
			Cursor      string `json:"cursor"`
			Limit       int    `json:"limit"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		from, until, err := parseRangeAllowEmpty(args.From, args.Until)
		if err != nil {
			return nil, err
		}
		return s.service.ReviewTrainingCases(app.ReviewFilter{
			Agent: args.Agent, From: from, Until: until, Category: args.Category,
			Cursor: args.Cursor, Limit: args.Limit,
		}, kind, args.LayaVersion)
	}
}

// ---- helpers ----

func decodeArgs(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func parseRange(rawFrom, rawUntil string) (time.Time, time.Time, error) {
	until := time.Now().UTC()
	from := until.Add(-24 * time.Hour)
	if rawFrom != "" {
		parsed, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid from")
		}
		from = parsed
	}
	if rawUntil != "" {
		parsed, err := time.Parse(time.RFC3339, rawUntil)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid until")
		}
		until = parsed
	}
	if !from.Before(until) || until.Sub(from) > 366*24*time.Hour {
		return time.Time{}, time.Time{}, fmt.Errorf("invalid time range")
	}
	return from, until, nil
}

// parseRangeAllowEmpty 不做默认窗口：两侧为空表示不设时间边界（用于二审待办）。
func parseRangeAllowEmpty(rawFrom, rawUntil string) (time.Time, time.Time, error) {
	var from, until time.Time
	if rawFrom != "" {
		parsed, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid from")
		}
		from = parsed
	}
	if rawUntil != "" {
		parsed, err := time.Parse(time.RFC3339, rawUntil)
		if err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid until")
		}
		until = parsed
	}
	return from, until, nil
}

func checkDecision(decision string) error {
	if decision != "" && decision != "allow" && decision != "block" && decision != "unknown" {
		return fmt.Errorf("invalid decision")
	}
	return nil
}

func truncate(value string, limit int) (string, bool) {
	if len(value) <= limit {
		return value, false
	}
	return value[:limit], true
}

func object(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func stringProp(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

func intProp(description string) map[string]any {
	return map[string]any{"type": "integer", "description": description}
}

func numberProp(description string) map[string]any {
	return map[string]any{"type": "number", "description": description}
}

func arrayProp(description, itemType string) map[string]any {
	return map[string]any{"type": "array", "description": description, "items": map[string]any{"type": itemType}}
}
