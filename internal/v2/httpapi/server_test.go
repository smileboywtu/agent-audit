package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func TestSyncToolCall(t *testing.T) {
	server := httptest.NewServer(New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())))
	defer server.Close()
	body := []byte(`{"source_agent":"opencode","session_id":"s","call_id":"c","tool":"bash","mode":"sync","arguments":{"command":"rm -rf /"},"result":{"text":""},"created_at":"2026-10-15T00:00:00Z"}`)
	res, err := http.Post(server.URL+"/v2/tool-calls", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var got app.SubmitResponse
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK || got.Decision != domain.DecisionBlock || !domain.ValidTraceID(got.TraceID) {
		t.Fatalf("status=%d body=%+v", res.StatusCode, got)
	}
	again, err := http.Get(server.URL + got.StatusURL)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Body.Close()
	if again.StatusCode != http.StatusOK {
		t.Fatalf("get status %d", again.StatusCode)
	}
	replayRes, err := http.Post(server.URL+"/v2/tool-calls", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer replayRes.Body.Close()
	var replay app.SubmitResponse
	if err := json.NewDecoder(replayRes.Body).Decode(&replay); err != nil {
		t.Fatal(err)
	}
	if !replay.Replay || replay.TraceID != got.TraceID {
		t.Fatalf("replay=%v trace=%s", replay.Replay, replay.TraceID)
	}
	conflict := bytes.Replace(body, []byte(`rm -rf /`), []byte(`echo safe`), 1)
	conflictRes, err := http.Post(server.URL+"/v2/tool-calls", "application/json", bytes.NewReader(conflict))
	if err != nil {
		t.Fatal(err)
	}
	defer conflictRes.Body.Close()
	if conflictRes.StatusCode != http.StatusConflict {
		t.Fatalf("conflict status %d", conflictRes.StatusCode)
	}
}

func TestDashboardValidatesFilter(t *testing.T) {
	server := httptest.NewServer(New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())))
	defer server.Close()

	for _, suffix := range []string{
		"?from=not-a-date",
		"?from=2026-10-16T00:00:00Z&until=2026-10-15T00:00:00Z",
		"?bucket=week",
	} {
		res, err := http.Get(server.URL + "/v2/dashboard" + suffix)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status=%d", suffix, res.StatusCode)
		}
	}
}

func TestDashboardReturnsUnavailableForMemoryStore(t *testing.T) {
	server := httptest.NewServer(New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())))
	defer server.Close()
	res, err := http.Get(server.URL + "/v2/dashboard?from=" + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status=%d", res.StatusCode)
	}
}

// traceStoreStub 在内存 Store 之上补齐 TraceStore，用于明细接口的响应契约测试。
type traceStoreStub struct {
	*app.Memory
	detail app.TraceDetail
}

func (s *traceStoreStub) ListTraces(context.Context, app.TraceFilter) (app.TracePage, error) {
	return app.TracePage{Items: []app.TraceRow{}}, nil
}

func (s *traceStoreStub) TraceDetail(context.Context, string) (app.TraceDetail, bool, error) {
	return s.detail, true, nil
}

func TestTraceDetailReturnsHitEvidence(t *testing.T) {
	matched := true
	detail := app.TraceDetail{
		TraceRow: app.TraceRow{
			TraceID: "0123456789abcdef0123456789abcdef", Agent: "opencode", App: "default",
			Tool: "bash", Status: "complete", Decision: domain.DecisionBlock,
			Coverage: domain.CoverageComplete, ReceivedAt: time.Now().UTC(),
		},
		Arguments: `{"command":"rm -rf /"}`,
		Findings: []app.FindingRecord{{
			PolicyKey: "behavior-risk", PolicyVersion: "command-risk-v1",
			CategoryType: "behavior", CategoryCode: "destructive",
			Evidence: []string{"rm_recursive_force_root"},
		}},
		StageRuns: []app.StageRunRecord{{
			PolicyKey: "sensitive-content", StageKey: "jev-score", Status: "succeeded",
			Matched: &matched, Detail: map[string]any{"scores": map[string]any{"sexual_minors": 0.93}, "chunks": 1},
		}},
		Candidates: []app.CandidateRecord{{
			PolicyKey: "behavior-risk", PolicyVersion: "command-risk-v1",
			Effect: "block", PrecedenceClass: "detection", Priority: 50, Resolution: "selected",
		}},
		PolicyNames: map[string]string{"behavior-risk": "行为风险"},
	}
	server := httptest.NewServer(New(app.New(&traceStoreStub{Memory: app.NewMemory(), detail: detail}, catalog.NewMemory(), domain.NewTraceIDGenerator())))
	defer server.Close()

	res, err := http.Get(server.URL + "/v2/traces/" + detail.TraceID + "?detail=1")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var payload struct {
		Findings    []app.FindingRecord   `json:"findings"`
		StageRuns   []app.StageRunRecord  `json:"stage_runs"`
		Candidates  []app.CandidateRecord `json:"candidates"`
		PolicyNames map[string]string     `json:"policy_names"`
	}
	if err := json.NewDecoder(res.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.PolicyNames["behavior-risk"] != "行为风险" {
		t.Fatalf("policy_names=%+v", payload.PolicyNames)
	}
	if len(payload.Findings) != 1 || len(payload.Findings[0].Evidence) != 1 || payload.Findings[0].Evidence[0] != "rm_recursive_force_root" {
		t.Fatalf("findings=%+v", payload.Findings)
	}
	if len(payload.StageRuns) != 1 || payload.StageRuns[0].Detail["chunks"] != float64(1) {
		t.Fatalf("stage_runs=%+v", payload.StageRuns)
	}
	if len(payload.Candidates) != 1 || payload.Candidates[0].Resolution != "selected" {
		t.Fatalf("candidates=%+v", payload.Candidates)
	}

	summary, err := http.Get(server.URL + "/v2/traces/" + detail.TraceID)
	if err != nil {
		t.Fatal(err)
	}
	defer summary.Body.Close()
	var generic map[string]any
	if err := json.NewDecoder(summary.Body).Decode(&generic); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"findings", "stage_runs", "candidates", "arguments", "result_preview"} {
		if _, exists := generic[forbidden]; exists {
			t.Fatalf("summary response must not contain %q", forbidden)
		}
	}
}

// TestTraceListTraceIDValidation 验证 trace_id 模糊搜索参数：非法字符 400，
// 合法前缀在 memory store（无 ListTraces 实现）上返回 unavailable 而非 400，
// 证明校验发生在存储之前。
func TestTraceListTraceIDValidation(t *testing.T) {
	server := httptest.NewServer(New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())))
	defer server.Close()

	for _, query := range []string{"trace_id=XYZ", "trace_id=abc%20def", "trace_id=" + repeatChar2('a', 33)} {
		res, err := http.Get(server.URL + "/v2/traces?" + query)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status=%d, want 400", query, res.StatusCode)
		}
	}

	res, err := http.Get(server.URL + "/v2/traces?trace_id=02d31498")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("valid prefix status=%d, want 500 (memory store unavailable)", res.StatusCode)
	}
}

func repeatChar2(char rune, count int) string {
	result := make([]rune, count)
	for i := range result {
		result[i] = char
	}
	return string(result)
}
