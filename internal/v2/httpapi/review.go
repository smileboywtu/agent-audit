package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

const maxReviewBodyBytes = 64 << 10

// feedbackPayload 是 POST /v2/reviews/feedback 的严格请求体。
type feedbackPayload struct {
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

// registerReviewRoutes 注册二审与训练集端点。所有响应都含完整机器证据，
// 由 writeJSON 统一 no-store；调用方只能在本机使用。黑/白名单命中
// （decision_source=override）的条目不进入抽样队列与训练集，见 store 层
// notListOverride 谓词。
func (s *Server) registerReviewRoutes() {
	s.mux.HandleFunc("GET /v2/reviews/high-risk", s.reviewHighRisk)
	s.mux.HandleFunc("GET /v2/reviews/no-risk", s.reviewNoRisk)
	s.mux.HandleFunc("GET /v2/reviews/reviewed", s.reviewedList)
	s.mux.HandleFunc("POST /v2/reviews/feedback", s.reviewFeedback)
	s.mux.HandleFunc("GET /v2/reviews/{trace_id}", s.reviewHistory)
	s.mux.HandleFunc("GET /v2/reviews/{trace_id}/case", s.reviewCase)
	s.mux.HandleFunc("GET /v2/training-cases/false-positives", s.trainingCase(app.TrainingFalsePositive))
	s.mux.HandleFunc("GET /v2/training-cases/false-negatives", s.trainingCase(app.TrainingFalseNegative))
}

// reviewFilterFromQuery 解析 agent/from/until/category/cursor/limit。
func reviewFilterFromQuery(q map[string][]string) (app.ReviewFilter, bool) {
	first := func(key string) string {
		if values := q[key]; len(values) > 0 {
			return values[0]
		}
		return ""
	}
	from, until, ok := traceRange(first("from"), first("until"))
	if !ok {
		return app.ReviewFilter{}, false
	}
	agent, err := dashboardAgent(first("agent"))
	if err != nil {
		return app.ReviewFilter{}, false
	}
	limit := 20
	if raw := first("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			return app.ReviewFilter{}, false
		}
		limit = parsed
	}
	return app.ReviewFilter{
		Agent: agent, From: from, Until: until, Category: first("category"),
		Cursor: first("cursor"), Limit: limit,
	}, true
}

func (s *Server) reviewHighRisk(w http.ResponseWriter, r *http.Request) {
	filter, ok := reviewFilterFromQuery(r.URL.Query())
	if !ok {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	sampleRate, ok := s.reviewSampleRate(r, true)
	if !ok {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	page, err := s.service.PullHighRisk(filter, sampleRate)
	if err != nil {
		s.writeReviewError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) reviewNoRisk(w http.ResponseWriter, r *http.Request) {
	filter, ok := reviewFilterFromQuery(r.URL.Query())
	if !ok {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	sampleRate, ok := s.reviewSampleRate(r, false)
	if !ok {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	page, err := s.service.PullNoRisk(filter, sampleRate)
	if err != nil {
		s.writeReviewError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// reviewedList 处理 GET /v2/reviews/reviewed：已复核列表（当前有效二审结论 +
// 引擎判定概要）。字面段优先于 /v2/reviews/{trace_id} 通配，二者不冲突。
func (s *Server) reviewedList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	traceID, err := traceIDPrefix(q.Get("trace_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	from, until, ok := rangeWithTraceSearch(q.Get("from"), q.Get("until"), traceID)
	if !ok {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	agent, err := dashboardAgent(q.Get("agent"))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	appKey := q.Get("app")
	if appKey != "" {
		appKey, _, err = domain.NormalizeAppKey(appKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
			return
		}
	}
	verdict := app.ReviewVerdict(q.Get("verdict"))
	if q.Get("verdict") != "" && !verdict.Valid() {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	decision := domain.Decision(q.Get("decision"))
	if q.Get("decision") != "" && decision != domain.DecisionAllow && decision != domain.DecisionBlock {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	listPage, limit, err := pageParams(q.Get("page"), q.Get("limit"))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	page, err := s.service.ListReviewed(app.ReviewedFilter{
		Agent: agent, App: appKey, Verdict: verdict, Decision: decision, TraceID: traceID,
		From: from, Until: until, Page: listPage, Limit: limit,
	})
	if err != nil {
		s.writeReviewError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) reviewCase(w http.ResponseWriter, r *http.Request) {
	item, ok, err := s.service.ReviewCase(r.PathValue("trace_id"))
	if err != nil {
		s.writeReviewError(w, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) reviewHistory(w http.ResponseWriter, r *http.Request) {
	history, ok, err := s.service.ReviewHistory(r.PathValue("trace_id"))
	if err != nil {
		s.writeReviewError(w, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, history)
}

func (s *Server) reviewFeedback(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReviewBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	var payload feedbackPayload
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	request, ok := validateFeedback(payload)
	if !ok {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	result, err := s.service.SubmitReviewFeedback(request)
	if err != nil {
		s.writeReviewError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func validateFeedback(payload feedbackPayload) (app.ReviewFeedbackRequest, bool) {
	if payload.FeedbackID == "" || len(payload.FeedbackID) > 200 {
		return app.ReviewFeedbackRequest{}, false
	}
	if !domain.ValidTraceID(payload.TraceID) {
		return app.ReviewFeedbackRequest{}, false
	}
	if payload.ExpectedRevision < 0 {
		return app.ReviewFeedbackRequest{}, false
	}
	verdict := app.ReviewVerdict(payload.Verdict)
	if !verdict.Valid() {
		return app.ReviewFeedbackRequest{}, false
	}
	kind := app.ReviewKind(payload.ReviewKind)
	if payload.ReviewKind == "" {
		kind = app.ReviewKindManual
	}
	if !kind.Valid() {
		return app.ReviewFeedbackRequest{}, false
	}
	if strings.TrimSpace(payload.Rationale) == "" || len(payload.Rationale) > 4096 {
		return app.ReviewFeedbackRequest{}, false
	}
	if strings.TrimSpace(payload.Reviewer) == "" || len(payload.Reviewer) > 200 {
		return app.ReviewFeedbackRequest{}, false
	}
	if !validEvidenceRef(payload.EvidenceRef) {
		return app.ReviewFeedbackRequest{}, false
	}
	var createdAt time.Time
	if payload.CreatedAt != "" {
		parsed, err := time.Parse(time.RFC3339, payload.CreatedAt)
		if err != nil {
			return app.ReviewFeedbackRequest{}, false
		}
		createdAt = parsed
	}
	return app.ReviewFeedbackRequest{
		FeedbackID: payload.FeedbackID, TraceID: payload.TraceID,
		ExpectedRevision: payload.ExpectedRevision, Verdict: verdict,
		ReviewCategories: payload.ReviewCategories, Rationale: payload.Rationale,
		Reviewer: payload.Reviewer, EvidenceRef: payload.EvidenceRef,
		ReviewKind: kind, WorkflowVersion: payload.WorkflowVersion,
		PromptVersion: payload.PromptVersion, CreatedAt: createdAt,
	}, true
}

func validEvidenceRef(ref string) bool {
	if !strings.HasPrefix(ref, "sha256:") || len(ref) != len("sha256:")+64 {
		return false
	}
	for _, c := range ref[len("sha256:"):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Server) reviewSampleRate(r *http.Request, high bool) (float64, bool) {
	raw := r.URL.Query().Get("sample_rate")
	if raw == "" {
		sampling := app.DefaultReviewSampling()
		if s.service != nil {
			sampling = s.service.ReviewSampling()
		}
		if high {
			return sampling.HighRiskRate, true
		}
		return sampling.NoRiskRate, true
	}
	parsed, err := strconv.ParseFloat(raw, 64)
	if err != nil || parsed <= 0 || parsed > 1 {
		return 0, false
	}
	return parsed, true
}

func (s *Server) trainingCase(kind app.TrainingCaseKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter, ok := reviewFilterFromQuery(r.URL.Query())
		if !ok {
			writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
			return
		}
		page, err := s.service.ReviewTrainingCases(filter, kind, r.URL.Query().Get("laya_version"))
		if err != nil {
			s.writeReviewError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, page)
	}
}

// writeReviewError 映射二审错误码：not_found→404，冲突类→409，其余→400/500。
func (s *Server) writeReviewError(w http.ResponseWriter, err error) {
	if err == app.ErrReviewNotFound {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if err == app.ErrReviewUnavailable {
		writeError(w, http.StatusNotImplemented, "review_unavailable")
		return
	}
	writeServiceError(w, err)
}
