package httpapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func TestBearerTokenAuth(t *testing.T) {
	srv := New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator()))
	srv.SetToken("secret-token")
	server := httptest.NewServer(srv)
	defer server.Close()
	body := []byte(`{"source_agent":"opencode","session_id":"s","call_id":"c","tool":"bash","mode":"sync","arguments":{"command":"rm -rf /"},"result":{"text":""},"created_at":"2026-10-15T00:00:00Z"}`)

	for _, tc := range []struct {
		name   string
		header string
		want   int
	}{
		{"missing header", "", http.StatusUnauthorized},
		{"wrong scheme", "Token secret-token", http.StatusUnauthorized},
		{"wrong token", "Bearer other", http.StatusUnauthorized},
		{"valid", "Bearer secret-token", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, server.URL+"/v2/tool-calls", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tc.want {
				t.Fatalf("status=%d want %d", res.StatusCode, tc.want)
			}
		})
	}

	res, err := http.Get(server.URL + "/v2/policies")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("read endpoint without token: %d", res.StatusCode)
	}
}

func TestEmptyTokenIsDevMode(t *testing.T) {
	server := httptest.NewServer(New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())))
	defer server.Close()
	res, err := http.Get(server.URL + "/v2/policies")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("dev mode status %d", res.StatusCode)
	}
}

func TestWebDevNoAuthOnlyExemptsDashboardReads(t *testing.T) {
	srv := New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator()))
	srv.SetToken("secret-token")
	srv.EnableWebDevNoAuth()
	server := httptest.NewServer(srv)
	defer server.Close()

	for _, path := range []string{"/", "/dashboard.js", "/dashboard.css", "/v2/dashboard", "/ingress", "/system/policies", "/v2/policies", "/v2/global-policies", "/v2/ingress-points"} {
		res, err := http.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode == http.StatusUnauthorized {
			t.Fatalf("%s unexpectedly requires auth", path)
		}
	}
	req, err := http.NewRequest(http.MethodPut, server.URL+"/v2/ingress-points/opencode/default/bindings/behavior-risk", bytes.NewBufferString(`{"mode":"off","expected_revision":1}`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("binding write status=%d", res.StatusCode)
	}
}

func TestLoopbackListen(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{{"127.0.0.1:8768", true}, {"[::1]:8768", true}, {"0.0.0.0:8768", false}} {
		if got := loopbackListen(tc.addr); got != tc.want {
			t.Fatalf("loopbackListen(%q) = %v", tc.addr, got)
		}
	}
}
