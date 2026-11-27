package jevrole

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEvaluateChunksRelease(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/stage2/evaluate" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		var req map[string][]map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if len(req["chunks"]) != 2 {
			t.Fatalf("expected 2 chunks, got %d", len(req["chunks"]))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"verdict": "release", "max_score": 0.12, "chunk_scores": []float64{0.12, 0.03},
			"model_version": "enc-v1-test", "threshold": 0.5, "latency_ms": 42,
		})
	}))
	defer srv.Close()

	res := New(srv.URL, 5*time.Second).EvaluateChunks(context.Background(), []string{"a", "b"})
	if res.Verdict != "release" || res.Err != "" {
		t.Fatalf("expected release without error, got %+v", res)
	}
	if res.ModelVersion != "enc-v1-test" || res.MaxScore != 0.12 || len(res.ChunkScores) != 2 {
		t.Fatalf("unexpected result payload %+v", res)
	}
}

func TestEvaluateChunksFailOpenOnHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()

	res := New(srv.URL, 5*time.Second).EvaluateChunks(context.Background(), []string{"a"})
	if res.Verdict != "keep" {
		t.Fatalf("fail-open must keep block, got %q", res.Verdict)
	}
	if res.Err == "" {
		t.Fatal("expected error to be recorded")
	}
}

func TestEvaluateChunksFailOpenOnUnreachable(t *testing.T) {
	res := New("http://127.0.0.1:1", 500*time.Millisecond).EvaluateChunks(context.Background(), []string{"a"})
	if res.Verdict != "keep" || res.Err == "" {
		t.Fatalf("unreachable service must fail-open keep, got %+v", res)
	}
}

func TestEvaluateChunksRejectsBadVerdict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"verdict": "sometimes"})
	}))
	defer srv.Close()

	res := New(srv.URL, 5*time.Second).EvaluateChunks(context.Background(), []string{"a"})
	if res.Verdict != "keep" || res.Err == "" {
		t.Fatalf("invalid verdict must fail-open keep, got %+v", res)
	}
}

func TestHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "model_version": "enc-v1-test"})
	}))
	defer srv.Close()

	version, err := New(srv.URL, 5*time.Second).Health(context.Background())
	if err != nil || version != "enc-v1-test" {
		t.Fatalf("health: version=%q err=%v", version, err)
	}
}
