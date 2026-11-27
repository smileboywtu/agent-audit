package jevscore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/metrics"
)

func TestCheckRecordsCounters(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"action\":\"allow\",\"categories\":[],\"safe_content\":\"ok\",\"coverage_complete\":true,\"scores\":{}}"}}]}`))
	}))
	defer ok.Close()

	counters := &metrics.Counters{}
	New(ok.URL, time.Second, counters).Check(context.Background(), "text")
	snapshot := counters.Snapshot()
	if snapshot.Calls != 1 || snapshot.Failures != 0 {
		t.Fatalf("success snapshot = %+v", snapshot)
	}
	if snapshot.LatencyMS < 0 {
		t.Fatalf("latency must be recorded: %+v", snapshot)
	}

	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer broken.Close()
	New(broken.URL, time.Second, counters).Check(context.Background(), "text")
	snapshot = counters.Snapshot()
	if snapshot.Calls != 2 || snapshot.Failures != 1 {
		t.Fatalf("failure snapshot = %+v", snapshot)
	}
}

func TestNewWithoutCountersStillWorks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"action\":\"allow\",\"categories\":[],\"safe_content\":\"ok\",\"coverage_complete\":true,\"scores\":{}}"}}]}`))
	}))
	defer server.Close()
	if attempt := New(server.URL, time.Second).Check(context.Background(), "text"); attempt.ErrorCode != "" {
		t.Fatalf("attempt = %+v", attempt)
	}
}
