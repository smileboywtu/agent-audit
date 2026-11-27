package jevrole

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/metrics"
)

func TestEvaluateChunksRecordsCounters(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"verdict": "release", "model_version": "enc-test"})
	}))
	defer ok.Close()

	counters := &metrics.Counters{}
	New(ok.URL, 5*time.Second, counters).EvaluateChunks(context.Background(), []string{"a"})
	if snapshot := counters.Snapshot(); snapshot.Calls != 1 || snapshot.Failures != 0 {
		t.Fatalf("success snapshot = %+v", snapshot)
	}

	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer broken.Close()
	res := New(broken.URL, 5*time.Second, counters).EvaluateChunks(context.Background(), []string{"a"})
	if res.Err == "" {
		t.Fatal("expected error to be recorded")
	}
	if snapshot := counters.Snapshot(); snapshot.Calls != 2 || snapshot.Failures != 1 {
		t.Fatalf("failure snapshot = %+v", snapshot)
	}
}
