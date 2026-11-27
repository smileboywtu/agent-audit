package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func newPolicyTestServer(t *testing.T) (*Server, *app.Memory) {
	t.Helper()
	memory := app.NewMemory()
	memory.SeedSystem("mcp-tool-allowlist")
	service := app.New(memory, catalog.NewMemory(), domain.NewTraceIDGenerator()).WithListPolicies(memory)
	return New(service), memory
}

func doJSON(t *testing.T, server *Server, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, req)
	return recorder
}

func TestListPolicyCRUDAndBindings(t *testing.T) {
	server, _ := newPolicyTestServer(t)
	created := doJSON(t, server, "POST", "/v2/admin/policies", map[string]any{
		"policy_key":   "env-deny",
		"display_name": "环境文件黑名单",
		"effect":       "denylist",
		"target_type":  "file_operation",
		"entries": []map[string]any{
			{"value": "**/.env", "match_type": "glob", "operations": []any{"read"}},
		},
	})
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d body=%s", created.Code, created.Body.String())
	}
	var policy domain.ListPolicy
	if err := json.Unmarshal(created.Body.Bytes(), &policy); err != nil {
		t.Fatal(err)
	}
	if policy.Revision != 1 || policy.CurrentVersion != 1 || policy.EntryCount != 1 {
		t.Fatalf("created policy: %+v", policy)
	}

	// 挂全局 enforce。
	bound := doJSON(t, server, "PUT", "/v2/admin/policy-bindings/global/env-deny", map[string]any{
		"mode": "enforce", "expected_revision": 0,
	})
	if bound.Code != http.StatusOK {
		t.Fatalf("bind global status = %d body=%s", bound.Code, bound.Body.String())
	}
	// 重复新建必须冲突。
	dup := doJSON(t, server, "PUT", "/v2/admin/policy-bindings/global/env-deny", map[string]any{
		"mode": "shadow", "expected_revision": 0,
	})
	if dup.Code != http.StatusConflict {
		t.Fatalf("duplicate create must 409, got %d", dup.Code)
	}
	// revision 冲突。
	conflict := doJSON(t, server, "PUT", "/v2/admin/policy-bindings/global/env-deny", map[string]any{
		"mode": "shadow", "expected_revision": 99,
	})
	if conflict.Code != http.StatusConflict {
		t.Fatalf("stale revision must 409, got %d", conflict.Code)
	}

	// 接入点覆盖。
	ingress := doJSON(t, server, "PUT", "/v2/ingress-points/opencode/default/list-bindings/env-deny", map[string]any{
		"mode": "off", "expected_revision": 0,
	})
	if ingress.Code != http.StatusOK {
		t.Fatalf("bind ingress status = %d body=%s", ingress.Code, ingress.Body.String())
	}
	listed := doJSON(t, server, "GET", "/v2/ingress-points/opencode/default/list-bindings", nil)
	var ingressList struct {
		Bindings []domain.ListBinding `json:"bindings"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &ingressList); err != nil {
		t.Fatal(err)
	}
	if len(ingressList.Bindings) != 1 || ingressList.Bindings[0].Mode != domain.ModeOff {
		t.Fatalf("ingress bindings: %+v", ingressList)
	}

	// 策略列表展示全局模式与覆盖计数。
	views := doJSON(t, server, "GET", "/v2/admin/policies", nil)
	var listBody struct {
		Policies []domain.ListPolicyView `json:"policies"`
	}
	if err := json.Unmarshal(views.Body.Bytes(), &listBody); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, view := range listBody.Policies {
		if view.Policy.Key == "env-deny" {
			found = true
			if view.GlobalMode == nil || *view.GlobalMode != domain.ModeEnforce || view.IngressOverrides != 1 {
				t.Fatalf("policy view: %+v", view)
			}
		}
	}
	if !found {
		t.Fatalf("policy missing from list: %s", views.Body.String())
	}

	// 删除覆盖（恢复继承）→ 删除绑定 → 删除策略。
	if code := doJSON(t, server, "DELETE", "/v2/ingress-points/opencode/default/list-bindings/env-deny", nil).Code; code != http.StatusOK {
		t.Fatalf("delete ingress binding: %d", code)
	}
	if code := doJSON(t, server, "DELETE", "/v2/admin/policy-bindings/global/env-deny", nil).Code; code != http.StatusOK {
		t.Fatalf("delete global binding: %d", code)
	}
	deleted := doJSON(t, server, "DELETE", "/v2/admin/policies/env-deny", nil)
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete unused policy: %d body=%s", deleted.Code, deleted.Body.String())
	}
}

func TestIngressListPoliciesView(t *testing.T) {
	server, memory := newPolicyTestServer(t)
	if _, err := memory.CreateListPolicy(context.Background(), domain.ListPolicy{
		Key: "ingress-view", DisplayName: "视图", Effect: domain.KindDenylist, Target: domain.TargetTool,
	}, []domain.ListEntry{{Value: "bash", MatchType: domain.MatchExact}}, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := memory.SetListBinding(context.Background(), "ingress-view", domain.ListScopeGlobal, "", "", domain.ModeEnforce, 0, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := memory.SetListBinding(context.Background(), "ingress-view", domain.ListScopeIngress, "opencode", "default", domain.ModeOff, 0, "tester"); err != nil {
		t.Fatal(err)
	}
	response := doJSON(t, server, "GET", "/v2/ingress-points/opencode/default/list-policies", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Items []domain.IngressListPolicyRow `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, row := range body.Items {
		if row.PolicyKey != "ingress-view" {
			continue
		}
		if row.OverrideMode == nil || *row.OverrideMode != domain.ModeOff || row.GlobalMode == nil || *row.GlobalMode != domain.ModeEnforce {
			t.Fatalf("merged row: %+v", row)
		}
		return
	}
	t.Fatalf("ingress-view missing: %s", response.Body.String())
}

func TestSystemPolicyProtected(t *testing.T) {
	server, _ := newPolicyTestServer(t)
	deleted := doJSON(t, server, "DELETE", "/v2/admin/policies/mcp-tool-allowlist", nil)
	if deleted.Code != http.StatusForbidden {
		t.Fatalf("system delete must 403, got %d", deleted.Code)
	}
	if deleted.Body.String() != "{\"error\":\"system_policy_protected\"}\n" {
		t.Fatalf("stable error code expected, got %s", deleted.Body.String())
	}
	updated := doJSON(t, server, "PUT", "/v2/admin/policies/mcp-tool-allowlist", map[string]any{
		"display_name": "x", "expected_revision": 1,
	})
	if updated.Code != http.StatusForbidden {
		t.Fatalf("system update must 403, got %d", updated.Code)
	}
}

func TestPolicyRequestValidation(t *testing.T) {
	server, _ := newPolicyTestServer(t)
	// 未知字段拒绝。
	unknown := doJSON(t, server, "POST", "/v2/admin/policies", map[string]any{
		"policy_key": "x", "display_name": "x", "effect": "denylist",
		"target_type": "tool", "entries": []map[string]any{{"value": "a", "match_type": "exact"}},
		"evil": true,
	})
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown field must 400, got %d", unknown.Code)
	}
	// 条目形状非法。
	bad := doJSON(t, server, "POST", "/v2/admin/policies", map[string]any{
		"policy_key": "x", "display_name": "x", "effect": "denylist",
		"target_type": "tool", "entries": []map[string]any{{"value": "a", "match_type": "regex"}},
	})
	if bad.Code != http.StatusBadRequest || bad.Body.String() != "{\"error\":\"policy_entry_invalid\"}\n" {
		t.Fatalf("entry validation: %d %s", bad.Code, bad.Body.String())
	}
	// 未挂载策略返回 404。
	missing := doJSON(t, server, "GET", "/v2/admin/policies/nope", nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing policy must 404, got %d", missing.Code)
	}
	// 版本详情路径校验。
	if code := doJSON(t, server, "GET", "/v2/admin/policies/nope/versions/abc", nil).Code; code != http.StatusBadRequest {
		t.Fatalf("bad version path must 400, got %d", code)
	}
}
