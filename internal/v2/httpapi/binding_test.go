package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func TestSetBindingConflictAndInvalidMode(t *testing.T) {
	mem := catalog.NewMemory()
	srv := New(app.New(app.NewMemory(), mem, domain.NewTraceIDGenerator()))
	server := httptest.NewServer(srv)
	defer server.Close()

	first := putBinding(t, server.URL, `{"mode":"shadow","expected_revision":1}`)
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first status=%d", first.StatusCode)
	}
	var saved catalog.Binding
	if err := json.NewDecoder(first.Body).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	first.Body.Close()
	if saved.Mode != domain.ModeShadow || saved.Revision != 2 || saved.AgentType != "custom" {
		t.Fatalf("saved=%+v", saved)
	}

	stale := putBinding(t, server.URL, `{"mode":"off","expected_revision":1}`)
	if stale.StatusCode != http.StatusConflict {
		t.Fatalf("stale status=%d", stale.StatusCode)
	}
	stale.Body.Close()

	invalid := putBinding(t, server.URL, `{"mode":"allow","expected_revision":2}`)
	if invalid.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid status=%d", invalid.StatusCode)
	}
	invalid.Body.Close()
	if len(mem.Audit()) != 1 {
		t.Fatalf("audit events=%d", len(mem.Audit()))
	}
}

func TestIngressReadsAreLocallyReadable(t *testing.T) {
	srv := New(app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator()))
	srv.SetToken("secret-token")
	srv.EnableWebDevNoAuth()
	server := httptest.NewServer(srv)
	defer server.Close()

	for _, path := range []string{"/ingress", "/v2/policies", "/v2/ingress-points"} {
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

func putBinding(t *testing.T, base, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, base+"/v2/ingress-points/Custom/Finance-Bot/bindings/behavior-risk", bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestIngressStatusSwitchHidesDisabledByDefault(t *testing.T) {
	mem := catalog.NewMemory()
	srv := New(app.New(app.NewMemory(), mem, domain.NewTraceIDGenerator()))
	server := httptest.NewServer(srv)
	defer server.Close()

	putStatus := func(body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, server.URL+"/v2/ingress-points/Custom/Finance-Bot/status", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	listHas := func(t *testing.T, query, key string) bool {
		t.Helper()
		res, err := http.Get(server.URL + "/v2/ingress-points" + query)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("list status=%d", res.StatusCode)
		}
		var body struct {
			IngressPoints []struct {
				AgentType string `json:"agent_type"`
				AppKey    string `json:"app_key"`
				Status    string `json:"status"`
			} `json:"ingress_points"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		for _, item := range body.IngressPoints {
			if item.AgentType+"/"+item.AppKey == key {
				return true
			}
		}
		return false
	}

	// 关闭：200 + recorded。
	res := putStatus(`{"status":"disabled","expected_revision":1}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("disable status=%d", res.StatusCode)
	}
	res.Body.Close()

	// 默认列表隐藏，include_disabled=1 可见。
	if listHas(t, "", "custom/finance-bot") {
		t.Fatal("disabled ingress still listed by default")
	}
	if !listHas(t, "?include_disabled=1", "custom/finance-bot") {
		t.Fatal("include_disabled=1 does not return disabled ingress")
	}

	// 非法状态与过期 revision。
	if res := putStatus(`{"status":"archived","expected_revision":2}`); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bogus status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	if res := putStatus(`{"status":"active","expected_revision":1}`); res.StatusCode != http.StatusConflict {
		t.Fatalf("stale status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}

	// 重新开启后默认列表恢复。
	res = putStatus(`{"status":"active","expected_revision":2}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("enable status=%d", res.StatusCode)
	}
	res.Body.Close()
	if !listHas(t, "", "custom/finance-bot") {
		t.Fatal("re-enabled ingress missing from default list")
	}
	if len(mem.Audit()) != 2 {
		t.Fatalf("audit events=%d", len(mem.Audit()))
	}
}
