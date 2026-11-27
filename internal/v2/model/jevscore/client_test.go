package jevscore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCheckParsesOpenAIEnvelope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-test","x_laya":{"version":"v1.4-agent-tool-boundaries","fingerprint":"sha256:d4eddd0079be9d5e0e80f006e7bf44701b1232ce98a0f4d3f010006c150e58c8"},"choices":[{"message":{"content":"{\"action\":\"block\",\"categories\":[\"credentials\"],\"safe_content\":\"filtered\",\"coverage_complete\":true,\"scores\":{\"credentials\":0.9}}"}}]}`))
	}))
	defer server.Close()

	attempt := New(server.URL, time.Second).Check(context.Background(), "secret")
	if attempt.ErrorCode != "" || attempt.Result.Action != "block" || attempt.Result.Scores["credentials"] != 0.9 {
		t.Fatalf("attempt = %+v", attempt)
	}
	if attempt.ResponseBody == "" {
		t.Fatal("full response body was not retained")
	}
	if attempt.ModelVersion != "v1.4-agent-tool-boundaries" || attempt.ModelFingerprint != "sha256:d4eddd0079be9d5e0e80f006e7bf44701b1232ce98a0f4d3f010006c150e58c8" {
		t.Fatalf("x_laya = %q, %q", attempt.ModelVersion, attempt.ModelFingerprint)
	}
}

func TestCheckAllowsEnvelopeWithoutXLaya(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"action\":\"allow\",\"categories\":[],\"safe_content\":\"ok\",\"coverage_complete\":true,\"scores\":{}}"}}]}`))
	}))
	defer server.Close()

	attempt := New(server.URL, time.Second).Check(context.Background(), "text")
	if attempt.ErrorCode != "" || attempt.ModelVersion != "" || attempt.ModelFingerprint != "" {
		t.Fatalf("attempt = %+v", attempt)
	}
}

func TestCheckClassifiesRetryableFailures(t *testing.T) {
	for _, test := range []struct {
		name      string
		status    int
		body      string
		retryable bool
	}{
		{"bad request", http.StatusBadRequest, `{"error":{}}`, false},
		{"busy", http.StatusServiceUnavailable, `{"error":{}}`, true},
		{"invalid JSON", http.StatusOK, `{`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			attempt := New(server.URL, time.Second).Check(context.Background(), "text")
			if attempt.ErrorCode == "" || attempt.Retryable != test.retryable {
				t.Fatalf("attempt = %+v", attempt)
			}
		})
	}
}

func TestCheckTimesOut(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	attempt := New(server.URL, 5*time.Millisecond).Check(context.Background(), "text")
	if attempt.ErrorCode != "timeout" || !attempt.Retryable {
		t.Fatalf("attempt = %+v", attempt)
	}
}
