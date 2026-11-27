package app

import (
	"context"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

type TraceFilter struct {
	From, Until time.Time
	Agent, App  string
	Decision    string
	Status      string
	Category    string
	PolicyKey   string
	TraceID     string // 非空时按前缀匹配（模糊搜索），与时间窗叠加
	Cursor      string
	Page        int
	Limit       int
}

// TraceRow is deliberately metadata-only. List responses never include tool
// arguments or result text.
type TraceRow struct {
	TraceID    string          `json:"trace_id"`
	Agent      string          `json:"agent"`
	App        string          `json:"app"`
	Tool       string          `json:"tool"`
	Model      string          `json:"model"`
	Status     string          `json:"status"`
	Decision   domain.Decision `json:"decision"`
	Coverage   domain.Coverage `json:"coverage"`
	Categories []Category      `json:"categories"`
	ReceivedAt time.Time       `json:"received_at"`
}

// TracePage 同时服务两种取页方式：Page>0 时是管理页的标准页码分页（含 Total），
// Cursor 非空时是 MCP 的 keyset 稳定遍历（NextCursor）。
type TracePage struct {
	Items      []TraceRow `json:"items"`
	Total      int64      `json:"total"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

type TraceDetail struct {
	TraceRow
	SessionID      string            `json:"session_id"`
	CallID         string            `json:"call_id"`
	IsError        bool              `json:"is_error"`
	DecisionSource string            `json:"decision_source"`
	Arguments      string            `json:"arguments"`
	ResultPreview  string            `json:"result_preview"`
	Evaluations    []EvalRecord      `json:"evaluations"`
	Plan           []PlanRecord      `json:"plan"`
	Findings       []FindingRecord   `json:"findings"`
	StageRuns      []StageRunRecord  `json:"stage_runs"`
	Candidates     []CandidateRecord `json:"candidates"`
	// PolicyNames 把 policy_key 映射成用户可识别的展示名（名单/条件策略
	// 取定义表，内置策略取目录）。展示面用它替代裸 key；查不到的 key 由
	// 展示面回退原值。
	PolicyNames map[string]string `json:"policy_names,omitempty"`
}

// PlanRecord 是引擎本次实际计划执行的策略序列（含 shadow），按 ordinal 升序，
// 与 evaluations（实际求值结果）互为补充，构成“策略链”。
type PlanRecord struct {
	PolicyKey     string            `json:"policy_key"`
	PolicyVersion string            `json:"policy_version"`
	Mode          domain.PolicyMode `json:"mode"`
	Ordinal       int               `json:"ordinal"`
}

// FindingRecord 是一条结构化风险发现：命中的类别与触发它的证据码，按策略归档。
// 历史数据（v1 迁移/旧版本写入）可能只有类别没有证据码，evidence 为空。
type FindingRecord struct {
	PolicyKey     string   `json:"policy_key"`
	PolicyVersion string   `json:"policy_version"`
	CategoryType  string   `json:"category_type"`
	CategoryCode  string   `json:"category_code"`
	Evidence      []string `json:"evidence,omitempty"`
}

// StageRunRecord 是流水线策略一条子阶段的执行明细（jev-score / 内容白名单 /
// jev-role），detail 保存各阶段自己的摘要（分数、分块数、verdict 等）。
type StageRunRecord struct {
	PolicyKey string         `json:"policy_key"`
	StageKey  string         `json:"stage_key"`
	Status    string         `json:"status"`
	Matched   *bool          `json:"matched"`
	Detail    map[string]any `json:"detail,omitempty"`
}

// CandidateRecord 是决策聚合中一个策略的归因行：resolution 标记它在最终决策
// 中的角色（selected/supporting/overridden/shadow/ineligible）。
type CandidateRecord struct {
	PolicyKey       string `json:"policy_key"`
	PolicyVersion   string `json:"policy_version"`
	Effect          string `json:"effect"`
	PrecedenceClass string `json:"precedence_class"`
	Priority        int    `json:"priority"`
	Resolution      string `json:"resolution"`
}

type TraceStore interface {
	ListTraces(context.Context, TraceFilter) (TracePage, error)
	TraceDetail(context.Context, string) (TraceDetail, bool, error)
}

func (s *Service) ListTraces(filter TraceFilter) (TracePage, error) {
	store, ok := s.store.(TraceStore)
	if !ok {
		return TracePage{}, ErrDashboardUnavailable
	}
	return store.ListTraces(context.Background(), filter)
}

func (s *Service) TraceDetail(traceID string) (TraceDetail, bool, error) {
	store, ok := s.store.(TraceStore)
	if !ok {
		return TraceDetail{}, false, ErrDashboardUnavailable
	}
	return store.TraceDetail(context.Background(), traceID)
}
