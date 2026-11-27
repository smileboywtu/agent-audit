package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// TestTPSHistoryEndpoint 验证端点存在、默认窗口与参数校验。
// 内存双体不实现 MetricsHistoryStore，返回空序列仍应为 200。
func TestTPSHistoryEndpoint(t *testing.T) {
	server := httptest.NewServer(New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())))
	defer server.Close()

	res, err := http.Get(server.URL + "/v2/system/tps/history")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	var got app.TPSHistory
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Points == nil || len(got.Points) != 0 {
		t.Fatalf("expected empty non-nil points, got %+v", got)
	}
	if got.GeneratedAt.IsZero() || !got.From.Before(got.Until) {
		t.Fatalf("history meta = %+v", got)
	}

	// 超过 15 天的窗口应拒绝。
	res2, err := http.Get(server.URL + "/v2/system/tps/history?from=" + time.Now().Add(-20*24*time.Hour).Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized window: status = %d", res2.StatusCode)
	}
}
