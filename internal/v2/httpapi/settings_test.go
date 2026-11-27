package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func newGatedServer(t *testing.T) (*httptest.Server, *app.AuthGate) {
	t.Helper()
	service := app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())
	gate := app.NewAuthGate(app.NewMemorySettings())
	service.WithSampling(gate.Sampling)
	srv := New(service)
	srv.SetAuthGate(gate)
	return httptest.NewServer(srv), gate
}

func TestSetupRequiredThenCookieAndBearer(t *testing.T) {
	server, _ := newGatedServer(t)
	defer server.Close()

	res, err := http.Get(server.URL + "/v2/policies")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || !bytes.Contains(body, []byte("setup_required")) {
		t.Fatalf("before setup status=%d body=%s", res.StatusCode, body)
	}

	stateRes, err := http.Get(server.URL + "/v2/auth/state")
	if err != nil {
		t.Fatal(err)
	}
	defer stateRes.Body.Close()
	if stateRes.StatusCode != http.StatusOK {
		t.Fatalf("state %d", stateRes.StatusCode)
	}

	setupRes, err := http.Post(server.URL+"/v2/auth/setup", "application/json", bytes.NewReader([]byte(`{"password":"admin-pass","high_risk_rate":1,"no_risk_rate":0.05}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer setupRes.Body.Close()
	if setupRes.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(setupRes.Body)
		t.Fatalf("setup %d %s", setupRes.StatusCode, raw)
	}
	var setup struct {
		HTTPToken string `json:"http_token"`
		MCPToken  string `json:"mcp_token"`
	}
	if err := json.NewDecoder(setupRes.Body).Decode(&setup); err != nil {
		t.Fatal(err)
	}
	if setup.HTTPToken == "" || setup.MCPToken == "" {
		t.Fatal("setup did not return tokens")
	}

	client := &http.Client{}
	cookie := setupRes.Cookies()
	if len(cookie) == 0 {
		t.Fatal("setup did not set session cookie")
	}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/v2/settings", nil)
	req.AddCookie(cookie[0])
	viewRes, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer viewRes.Body.Close()
	if viewRes.StatusCode != http.StatusOK {
		t.Fatalf("cookie settings %d", viewRes.StatusCode)
	}
	var view struct {
		HTTPToken    string  `json:"http_token"`
		HighRiskRate float64 `json:"high_risk_rate"`
		NoRiskRate   float64 `json:"no_risk_rate"`
	}
	if err := json.NewDecoder(viewRes.Body).Decode(&view); err != nil {
		t.Fatal(err)
	}
	if view.HTTPToken != setup.HTTPToken || view.HighRiskRate != 1 || view.NoRiskRate != 0.05 {
		t.Fatalf("view %+v", view)
	}

	bearerReq, _ := http.NewRequest(http.MethodGet, server.URL+"/v2/policies", nil)
	bearerReq.Header.Set("Authorization", "Bearer "+setup.HTTPToken)
	bearerRes, err := client.Do(bearerReq)
	if err != nil {
		t.Fatal(err)
	}
	bearerRes.Body.Close()
	if bearerRes.StatusCode != http.StatusOK {
		t.Fatalf("bearer status %d", bearerRes.StatusCode)
	}

	again, err := http.Post(server.URL+"/v2/auth/setup", "application/json", bytes.NewReader([]byte(`{"password":"admin-pass"}`)))
	if err != nil {
		t.Fatal(err)
	}
	again.Body.Close()
	if again.StatusCode != http.StatusConflict {
		t.Fatalf("second setup %d", again.StatusCode)
	}
}

func TestLoginRejectsWrongPassword(t *testing.T) {
	server, gate := newGatedServer(t)
	defer server.Close()
	if _, _, err := gate.Setup(t.Context(), "admin-pass", "custom-http-token-pasted-by-admin-01", "custom-mcp-token-pasted-by-admin-001", app.DefaultReviewSampling()); err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(server.URL+"/v2/auth/login", "application/json", bytes.NewReader([]byte(`{"password":"nope-nope"}`)))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", res.StatusCode)
	}
}
