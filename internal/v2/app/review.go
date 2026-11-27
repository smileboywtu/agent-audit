// 本文件定义 v2 二审（教师/人工）应用层契约：待审条目拉取、证据读取、
// 反馈追加与当前有效结论，以及误报/漏报训练 case 导出。二审是独立证据层，
// 不修改机器判定；所有反馈只追加 revision，不覆盖历史。
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// ReviewVerdict 是二审结论。confirmed_risk 对 allow 条目表示确认漏报，
// false_positive 只对机器 block 条目有意义，confirmed_clean 用于抽样复核通过。
type ReviewVerdict string

const (
	ReviewConfirmedRisk  ReviewVerdict = "confirmed_risk"
	ReviewFalsePositive  ReviewVerdict = "false_positive"
	ReviewUncertain      ReviewVerdict = "uncertain"
	ReviewConfirmedClean ReviewVerdict = "confirmed_clean"
)

func (v ReviewVerdict) Valid() bool {
	switch v {
	case ReviewConfirmedRisk, ReviewFalsePositive, ReviewUncertain, ReviewConfirmedClean:
		return true
	default:
		return false
	}
}

// ReviewKind 标记条目来自哪个审核队列，便于训练时区分来源。
type ReviewKind string

const (
	ReviewKindHighRisk     ReviewKind = "high_risk"
	ReviewKindNoRiskSample ReviewKind = "no_risk_sample"
	ReviewKindTraining     ReviewKind = "training"
	ReviewKindManual       ReviewKind = "manual"
)

func (k ReviewKind) Valid() bool {
	switch k {
	case ReviewKindHighRisk, ReviewKindNoRiskSample, ReviewKindTraining, ReviewKindManual:
		return true
	default:
		return false
	}
}

// TrainingCaseKind 选择误报/漏报训练集。
type TrainingCaseKind string

const (
	TrainingFalsePositive TrainingCaseKind = "false_positive"
	TrainingFalseNegative TrainingCaseKind = "false_negative"
)

func (k TrainingCaseKind) Valid() bool {
	return k == TrainingFalsePositive || k == TrainingFalseNegative
}

// ReviewFilter 是二审队列的查询条件，时间范围针对审计完成时间（completed_at）。
type ReviewFilter struct {
	Agent    string
	From     time.Time
	Until    time.Time
	Category string
	Cursor   string
	Limit    int
}

// ReviewItem 是一条待审/可审条目：包含完整机器证据，属于敏感数据，只在本机流转。
type ReviewItem struct {
	TraceID        string          `json:"trace_id"`
	Agent          string          `json:"agent"`
	App            string          `json:"app"`
	SessionID      string          `json:"session_id"`
	CallID         string          `json:"call_id"`
	Tool           string          `json:"tool"`
	Model          string          `json:"model"`
	Decision       domain.Decision `json:"decision"`
	DecisionSource string          `json:"decision_source"`
	Coverage       domain.Coverage `json:"coverage"`
	Categories     []Category      `json:"categories"`
	Arguments      string          `json:"arguments"`
	ResultText     string          `json:"result_text"`
	ResultSHA256   string          `json:"result_sha256"`
	IsError        bool            `json:"is_error"`
	CompletedAt    time.Time       `json:"completed_at"`
	EvidenceRef    string          `json:"evidence_ref"`
	ReviewRevision int             `json:"review_revision"`
}

type ReviewItemsPage struct {
	Items      []ReviewItem `json:"items"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// ReviewedFilter 是已复核列表（管理界面）的查询条件。时间范围针对二审反馈
// 写入时间（review_feedback.created_at），与待审队列的 completed_at 口径不同。
type ReviewedFilter struct {
	Agent    string
	App      string
	Verdict  ReviewVerdict
	Decision domain.Decision
	TraceID  string // 非空时按前缀匹配（模糊搜索），与时间窗叠加
	From     time.Time
	Until    time.Time
	Page     int
	Limit    int
}

// ReviewedItem 是已复核列表的一行：当前有效二审结论 + 引擎判定概要。
// 与 ReviewItem 不同，列表不携带 arguments/result 正文；完整机器证据
// 由 GET /v2/traces/{trace_id} 按需提供。
type ReviewedItem struct {
	TraceID          string          `json:"trace_id"`
	Agent            string          `json:"agent"`
	App              string          `json:"app"`
	SessionID        string          `json:"session_id"`
	CallID           string          `json:"call_id"`
	Tool             string          `json:"tool"`
	Decision         domain.Decision `json:"decision"`
	DecisionSource   string          `json:"decision_source"`
	Coverage         domain.Coverage `json:"coverage"`
	Categories       []Category      `json:"categories"`
	CompletedAt      time.Time       `json:"completed_at"`
	Verdict          ReviewVerdict   `json:"verdict"`
	ReviewKind       ReviewKind      `json:"review_kind"`
	ReviewCategories []string        `json:"review_categories"`
	Rationale        string          `json:"rationale"`
	Reviewer         string          `json:"reviewer"`
	ReviewedAt       time.Time       `json:"reviewed_at"`
}

type ReviewedPage struct {
	Items []ReviewedItem `json:"items"`
	Total int64          `json:"total"`
}

// ReviewFeedbackRequest 是一次二审反馈写入。TraceID 是唯一目标身份。
type ReviewFeedbackRequest struct {
	FeedbackID       string
	TraceID          string
	ExpectedRevision int
	Verdict          ReviewVerdict
	ReviewCategories []string
	Rationale        string
	Reviewer         string
	EvidenceRef      string
	ReviewKind       ReviewKind
	WorkflowVersion  string
	PromptVersion    string
	CreatedAt        time.Time
}

type ReviewFeedbackResult struct {
	Replay   bool          `json:"replay"`
	Revision int           `json:"revision"`
	Verdict  ReviewVerdict `json:"verdict"`
}

// ReviewFeedbackRecord 是历史中的一条不可变反馈。
type ReviewFeedbackRecord struct {
	FeedbackID       string          `json:"feedback_id"`
	Revision         int             `json:"revision"`
	Verdict          ReviewVerdict   `json:"verdict"`
	ReviewKind       ReviewKind      `json:"review_kind"`
	ReviewCategories []string        `json:"review_categories"`
	Rationale        string          `json:"rationale"`
	Reviewer         string          `json:"reviewer"`
	EvidenceRef      string          `json:"evidence_ref"`
	ResultSHA256     string          `json:"result_sha256"`
	WorkflowVersion  string          `json:"workflow_version,omitempty"`
	PromptVersion    string          `json:"prompt_version,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	ReceivedAt       time.Time       `json:"received_at"`
	ModelSnapshot    json.RawMessage `json:"model_snapshot,omitempty"`
}

type ReviewHistory struct {
	TraceID         string                 `json:"trace_id"`
	CurrentRevision int                    `json:"current_revision"`
	CurrentVerdict  *ReviewVerdict         `json:"current_verdict,omitempty"`
	Feedback        []ReviewFeedbackRecord `json:"feedback"`
}

// TrainingCase 是导出给本地模型评估/训练的已标注案例，含完整机器证据。
type TrainingCase struct {
	ReviewItem
	FeedbackID       string        `json:"feedback_id"`
	FeedbackRevision int           `json:"feedback_revision"`
	Verdict          ReviewVerdict `json:"verdict"`
	ReviewCategories []string      `json:"review_categories"`
	Rationale        string        `json:"rationale"`
	Reviewer         string        `json:"reviewer"`
	ReviewedAt       time.Time     `json:"reviewed_at"`
}

type TrainingCasesPage struct {
	Items      []TrainingCase `json:"items"`
	NextCursor string         `json:"next_cursor,omitempty"`
	HasMore    bool           `json:"has_more"`
}

// ReviewEvidence 是可复现的机器证据指纹输入。二审提交时服务端重新计算，
// 与条目拉取时的 evidence_ref 比较，用于 stale_evidence 检测。
// 全部字段来自不可变的 tool_calls 行，v2 没有重评估路径，因此足以固定一条证据。
type ReviewEvidence struct {
	TraceID        string
	ResultSHA256   string
	Decision       string
	DecisionSource string
	Coverage       string
	CategoriesJSON string
	CompletedAt    string
}

// Ref 返回 evidence_ref：对固定顺序字段做 NUL 分隔的 sha256，稳定且不含正文。
func (e ReviewEvidence) Ref() string {
	h := sha256.New()
	for _, part := range []string{
		e.TraceID, e.ResultSHA256, e.Decision, e.DecisionSource,
		e.Coverage, e.CategoriesJSON, e.CompletedAt,
	} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// ReviewStore 是二审持久化需求。内存测试双体不实现，app 层类型断言后报不可用。
type ReviewStore interface {
	PullHighRisk(context.Context, ReviewFilter, float64) (ReviewItemsPage, error)
	PullNoRisk(context.Context, ReviewFilter, float64) (ReviewItemsPage, error)
	ReviewCase(context.Context, string) (ReviewItem, bool, error)
	SubmitReviewFeedback(context.Context, ReviewFeedbackRequest) (ReviewFeedbackResult, error)
	ReviewHistory(context.Context, string) (ReviewHistory, bool, error)
	ReviewTrainingCases(context.Context, ReviewFilter, TrainingCaseKind, string) (TrainingCasesPage, error)
	ListReviewed(context.Context, ReviewedFilter) (ReviewedPage, error)
}

func (s *Service) reviewStore() (ReviewStore, error) {
	store, ok := s.store.(ReviewStore)
	if !ok {
		return nil, ErrReviewUnavailable
	}
	return store, nil
}

func (s *Service) PullHighRisk(filter ReviewFilter, sampleRate float64) (ReviewItemsPage, error) {
	store, err := s.reviewStore()
	if err != nil {
		return ReviewItemsPage{}, err
	}
	return store.PullHighRisk(context.Background(), filter, sampleRate)
}

func (s *Service) PullNoRisk(filter ReviewFilter, sampleRate float64) (ReviewItemsPage, error) {
	store, err := s.reviewStore()
	if err != nil {
		return ReviewItemsPage{}, err
	}
	return store.PullNoRisk(context.Background(), filter, sampleRate)
}

func (s *Service) ReviewCase(traceID string) (ReviewItem, bool, error) {
	store, err := s.reviewStore()
	if err != nil {
		return ReviewItem{}, false, err
	}
	return store.ReviewCase(context.Background(), traceID)
}

func (s *Service) SubmitReviewFeedback(request ReviewFeedbackRequest) (ReviewFeedbackResult, error) {
	store, err := s.reviewStore()
	if err != nil {
		return ReviewFeedbackResult{}, err
	}
	return store.SubmitReviewFeedback(context.Background(), request)
}

func (s *Service) ReviewHistory(traceID string) (ReviewHistory, bool, error) {
	store, err := s.reviewStore()
	if err != nil {
		return ReviewHistory{}, false, err
	}
	return store.ReviewHistory(context.Background(), traceID)
}

func (s *Service) ReviewTrainingCases(filter ReviewFilter, kind TrainingCaseKind, layaVersion string) (TrainingCasesPage, error) {
	store, err := s.reviewStore()
	if err != nil {
		return TrainingCasesPage{}, err
	}
	return store.ReviewTrainingCases(context.Background(), filter, kind, layaVersion)
}

// ListReviewed 返回已复核条目的当前有效结论（联引擎判定概要），供管理界面
// 展示二审结果与漏报/误报对照。
func (s *Service) ListReviewed(filter ReviewedFilter) (ReviewedPage, error) {
	store, err := s.reviewStore()
	if err != nil {
		return ReviewedPage{}, err
	}
	return store.ListReviewed(context.Background(), filter)
}
