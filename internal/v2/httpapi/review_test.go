package httpapi

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// reviewStoreStub 在内存 Store 之上补出二审桩，用于验证 HTTP 路由/校验/错误映射。
type reviewStoreStub struct {
	*app.Memory
	traceID        string
	item           app.ReviewItem
	reviewedItem   app.ReviewedItem
	reviewedFilter *app.ReviewedFilter
	submitted      *app.ReviewFeedbackRequest
	submitResult   app.ReviewFeedbackResult
	submitErr      error
}

func (s *reviewStoreStub) PullHighRisk(context.Context, app.ReviewFilter, float64) (app.ReviewItemsPage, error) {
	return app.ReviewItemsPage{Items: []app.ReviewItem{s.item}}, nil
}

func (s *reviewStoreStub) PullNoRisk(context.Context, app.ReviewFilter, float64) (app.ReviewItemsPage, error) {
	return app.ReviewItemsPage{Items: []app.ReviewItem{s.item}}, nil
}

func (s *reviewStoreStub) ReviewCase(context.Context, string) (app.ReviewItem, bool, error) {
	return s.item, true, nil
}

func (s *reviewStoreStub) SubmitReviewFeedback(_ context.Context, request app.ReviewFeedbackRequest) (app.ReviewFeedbackResult, error) {
	s.submitted = &request
	if s.submitErr != nil {
		return app.ReviewFeedbackResult{}, s.submitErr
	}
	return s.submitResult, nil
}

func (s *reviewStoreStub) ReviewHistory(context.Context, string) (app.ReviewHistory, bool, error) {
	return app.ReviewHistory{TraceID: s.traceID, CurrentRevision: 1, Feedback: []app.ReviewFeedbackRecord{}}, true, nil
}

func (s *reviewStoreStub) ReviewTrainingCases(context.Context, app.ReviewFilter, app.TrainingCaseKind, string) (app.TrainingCasesPage, error) {
	return app.TrainingCasesPage{Items: []app.TrainingCase{}}, nil
}

func (s *reviewStoreStub) ListReviewed(_ context.Context, filter app.ReviewedFilter) (app.ReviewedPage, error) {
	s.reviewedFilter = &filter
	return app.ReviewedPage{Items: []app.ReviewedItem{s.reviewedItem}, Total: 1}, nil
}

func newReviewServer(t *testing.T) (*httptest.Server, *reviewStoreStub) {
	t.Helper()
	traceID, err := domain.NewTraceIDGenerator().NewTraceID([]byte{127, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	stub := &reviewStoreStub{
		Memory:  app.NewMemory(),
		traceID: traceID,
		item: app.ReviewItem{
			TraceID: traceID, Agent: "opencode", App: "default", Decision: domain.DecisionBlock,
			Coverage: domain.CoverageComplete, EvidenceRef: "sha256:" + repeatChar('a', 64),
		},
		reviewedItem: app.ReviewedItem{
			TraceID: traceID, Agent: "opencode", App: "default", Tool: "bash",
			Decision: domain.DecisionAllow, Coverage: domain.CoveragePartial,
			Verdict: app.ReviewConfirmedRisk, ReviewKind: app.ReviewKindManual,
			ReviewCategories: []string{}, Rationale: "实际泄露", Reviewer: "tester",
		},
		submitResult: app.ReviewFeedbackResult{Revision: 1, Verdict: app.ReviewFalsePositive},
	}
	service := app.New(stub, catalog.NewMemory(), domain.NewTraceIDGenerator())
	server := httptest.NewServer(New(service))
	return server, stub
}

func TestReviewRoutes(t *testing.T) {
	server, stub := newReviewServer(t)
	defer server.Close()

	for _, path := range []string{
		"/v2/reviews/high-risk", "/v2/reviews/no-risk", "/v2/reviews/reviewed",
		"/v2/reviews/" + stub.traceID, "/v2/reviews/" + stub.traceID + "/case",
		"/v2/training-cases/false-positives", "/v2/training-cases/false-negatives",
	} {
		response, err := http.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s status=%d", path, response.StatusCode)
		}
	}
}

// TestReviewedListQuery 验证已复核列表的字面路由（不被 {trace_id} 吞掉）、
// 查询参数透传与非法参数校验。
func TestReviewedListQuery(t *testing.T) {
	server, stub := newReviewServer(t)
	defer server.Close()

	from, until := "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z"
	response, err := http.Get(server.URL + "/v2/reviews/reviewed?page=2&limit=50&verdict=confirmed_risk&decision=allow&agent=opencode&app=default&from=" + from + "&until=" + until)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("reviewed status=%d body=%s", response.StatusCode, body)
	}
	filter := stub.reviewedFilter
	if filter == nil {
		t.Fatal("ListReviewed not invoked; literal route shadowed by {trace_id}")
	}
	if filter.Page != 2 || filter.Limit != 50 {
		t.Fatalf("page/limit = %d/%d", filter.Page, filter.Limit)
	}
	if filter.Verdict != app.ReviewConfirmedRisk || filter.Decision != domain.DecisionAllow {
		t.Fatalf("verdict/decision = %s/%s", filter.Verdict, filter.Decision)
	}
	if filter.Agent != "opencode" || filter.App != "default" {
		t.Fatalf("agent/app = %s/%s", filter.Agent, filter.App)
	}
	if got := filter.From.UTC().Format(time.RFC3339); got != from {
		t.Fatalf("from = %s", got)
	}
	if got := filter.Until.UTC().Format(time.RFC3339); got != until {
		t.Fatalf("until = %s", got)
	}

	for _, query := range []string{
		"verdict=bogus", "decision=risky", "page=0", "page=-1", "limit=999", "from=bad",
		"trace_id=XYZ", "trace_id=" + repeatChar('a', 33),
		"until=2020-01-01T00:00:00Z&from=2030-01-01T00:00:00Z",
	} {
		response, err := http.Get(server.URL + "/v2/reviews/reviewed?" + query)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status=%d, want 400", query, response.StatusCode)
		}
	}
}

// TestReviewedListTraceIDSearch 验证教师复核列表的 trace_id 前缀搜索：参数透传，
// 且未显式传 from/until 时时间窗放宽到 366 天（粘贴旧记录 ID 也能搜到）。
func TestReviewedListTraceIDSearch(t *testing.T) {
	server, stub := newReviewServer(t)
	defer server.Close()

	response, err := http.Get(server.URL + "/v2/reviews/reviewed?trace_id=02D31498")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("trace search status=%d", response.StatusCode)
	}
	filter := stub.reviewedFilter
	if filter == nil || filter.TraceID != "02d31498" {
		t.Fatalf("traceID not passed through normalized: %+v", filter)
	}
	if span := filter.Until.Sub(filter.From); span < 365*24*time.Hour {
		t.Fatalf("window not widened for trace search: %v", span)
	}

	// 显式传时间窗时保持 AND 叠加，不再放宽。
	if _, err := http.Get(server.URL + "/v2/reviews/reviewed?trace_id=02d31498&from=2026-10-01T00:00:00Z&until=2026-10-02T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if filter := stub.reviewedFilter; filter.TraceID != "02d31498" || filter.Until.Sub(filter.From) != 24*time.Hour {
		t.Fatalf("explicit window overridden: %+v", filter)
	}
}

func TestReviewFeedbackValidation(t *testing.T) {
	server, stub := newReviewServer(t)
	defer server.Close()
	traceID := stub.traceID

	post := func(body string) *http.Response {
		response, err := http.Post(server.URL+"/v2/reviews/feedback", "application/json", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response
	}

	if response := post(`{}`); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty body status=%d", response.StatusCode)
	}
	badEvidence := `{"feedback_id":"f1","trace_id":"` + traceID + `","verdict":"false_positive","rationale":"r","reviewer":"t","evidence_ref":"nope"}`
	if response := post(badEvidence); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad evidence status=%d", response.StatusCode)
	}

	valid := `{"feedback_id":"f1","trace_id":"` + traceID + `","expected_revision":0,"verdict":"false_positive","review_categories":["credentials"],"rationale":"r","reviewer":"tester","evidence_ref":"sha256:` + repeatChar('a', 64) + `","review_kind":"high_risk"}`
	if response := post(valid); response.StatusCode != http.StatusOK {
		t.Fatalf("valid status=%d", response.StatusCode)
	}
	if stub.submitted == nil || stub.submitted.TraceID != traceID {
		t.Fatalf("request not forwarded: %+v", stub.submitted)
	}
}

func TestReviewFeedbackConflictMapping(t *testing.T) {
	server, stub := newReviewServer(t)
	defer server.Close()
	stub.submitErr = domain.ErrorCodeError{Code: domain.ErrRevisionConflict}
	body := `{"feedback_id":"f1","trace_id":"` + stub.traceID + `","verdict":"false_positive","rationale":"r","reviewer":"t","evidence_ref":"sha256:` + repeatChar('a', 64) + `"}`
	response, err := http.Post(server.URL+"/v2/reviews/feedback", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409, got %d", response.StatusCode)
	}
}

func repeatChar(char rune, count int) string {
	result := make([]rune, count)
	for i := range result {
		result[i] = char
	}
	return string(result)
}
