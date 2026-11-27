package sensitive

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/model/jevscore"
)

const blockChunkResponse = `{"choices":[{"message":{"content":"{\"action\":\"block\",\"categories\":[\"credentials\"],\"safe_content\":\"filtered\",\"coverage_complete\":true,\"scores\":{\"credentials\":0.9}}"}}]}`

// 一个后端不可达、另一个健康：内容链必须经由 failover 完成真实审核——
// 决策完整（非 failed）、凭据类别命中（block 决策成立）。漏审即本测试失败。
func TestBackendsOneDeadStillAudits(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	blocker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(blockChunkResponse))
	}))
	defer blocker.Close()

	out := Policy{Score: jevscore.NewBackends([]jevscore.BackendSpec{
		{URL: deadURL}, {URL: blocker.URL},
	}, time.Second)}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, "tool output containing an api key")

	if out.Planned.Status != domain.EvalSucceeded || out.ErrorCode != "" {
		t.Fatalf("audit must complete via failover: %+v", out)
	}
	if len(out.Categories) == 0 {
		t.Fatalf("content must actually be audited (categories hit), out = %+v", out)
	}
}

// 全部后端不可达：策略层 fail-closed——评估落 EvalFailed 而不是任何形式的
// 放行；orchestrator 据此按 5s/30s/2m 重试，不会把该分块记成已审。
func TestAllBackendsDownFailsClosedNeverPasses(t *testing.T) {
	dead := func() string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		u := s.URL
		s.Close()
		return u
	}
	out := Policy{Score: jevscore.NewBackends([]jevscore.BackendSpec{
		{URL: dead()}, {URL: dead()},
	}, time.Second)}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, "tool output containing an api key")

	if out.Planned.Status != domain.EvalFailed {
		t.Fatalf("all-backends-down must fail closed, status = %v", out.Planned.Status)
	}
	if out.ErrorCode == "" {
		t.Fatal("error code must be surfaced for the orchestrator retry")
	}
	var stageFailed bool
	for _, stage := range out.Stages {
		if stage.Key == "jev-score" && stage.Status == "failed" {
			stageFailed = true
		}
	}
	if !stageFailed {
		t.Fatalf("jev-score stage must be marked failed, stages = %+v", out.Stages)
	}
}
