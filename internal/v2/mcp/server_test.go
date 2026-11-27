package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/mcptools"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	service := app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())
	server := New(service)
	server.SetToken("test-token")
	return httptest.NewServer(server)
}

func rpcCall(t *testing.T, server *httptest.Server, token, body string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	var decoded map[string]any
	if len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("decode %q: %v", string(raw), err)
		}
	}
	return response.StatusCode, decoded
}

func TestInitializeAndToolsList(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	status, response := rpcCall(t, server, "test-token",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if status != http.StatusOK {
		t.Fatalf("status=%d", status)
	}
	result, _ := response["result"].(map[string]any)
	if result == nil || result["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize result=%v", response)
	}
	info, _ := result["serverInfo"].(map[string]any)
	if info["name"] != "agent-audit" {
		t.Fatalf("serverInfo=%v", info)
	}

	_, response = rpcCall(t, server, "test-token", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	result, _ = response["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	if len(tools) != 27 {
		t.Fatalf("expected 27 tools, got %d", len(tools))
	}
}

// TestNoDeleteToolsExposed 守住「MCP 不暴露删除能力」的边界：策略下线走
// audit_policy_archive，解绑走 mode=off。
func TestNoDeleteToolsExposed(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	_, response := rpcCall(t, server, "test-token", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	result, _ := response["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	for _, item := range tools {
		descriptor, _ := item.(map[string]any)
		if name, _ := descriptor["name"].(string); strings.Contains(name, "delete") {
			t.Fatalf("delete-like tool exposed: %s", name)
		}
	}
}

// callTool 调用一个 MCP 工具并返回 isError、structuredContent 与错误文本。
func callTool(t *testing.T, server *httptest.Server, name, arguments string) (bool, map[string]any, string) {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, arguments)
	_, response := rpcCall(t, server, "test-token", body)
	result, _ := response["result"].(map[string]any)
	if result == nil {
		t.Fatalf("no result for %s: %v", name, response)
	}
	isError, _ := result["isError"].(bool)
	text := ""
	if content, ok := result["content"].([]any); ok && len(content) > 0 {
		if block, ok := content[0].(map[string]any); ok {
			text, _ = block["text"].(string)
		}
	}
	payload, _ := result["structuredContent"].(map[string]any)
	return isError, payload, text
}

// TestRegisteredToolsAreAllowlisted 守住注册面与白名单的一致性：新增 MCP
// 工具必须同时登记 internal/v2/policy/mcptools.Names，否则会进入行为检测
// 与敏感内容链，造成管理工具递归进审核队列。
func TestRegisteredToolsAreAllowlisted(t *testing.T) {
	service := app.New(app.NewMemory(), catalog.NewMemory(), domain.NewTraceIDGenerator())
	server := New(service)
	for name := range server.tools() {
		if !mcptools.Match(name) {
			t.Errorf("MCP tool %q missing from policy/mcptools.Names", name)
		}
	}
}

func TestPolicyManagementLifecycle(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	// 创建：发布版本 1，revision 1。
	isError, payload, text := callTool(t, server, "audit_policy_create", `{
		"policy_key":"mcp-lifecycle-test",
		"display_name":"MCP 生命周期测试",
		"description":"dangerous_tool 命中即风险",
		"effect":"denylist",
		"target_type":"tool",
		"entries":[{"value":"dangerous_tool","match_type":"exact"}]}`)
	if isError {
		t.Fatalf("create failed: %s", text)
	}
	policy := payload["policy"].(map[string]any)
	if policy["revision"] != float64(1) || policy["status"] != "active" || policy["current_version"] != float64(1) {
		t.Fatalf("created policy = %v", policy)
	}

	// 全局挂载：首次 expected_revision=0 → 绑定 revision 1。
	isError, payload, text = callTool(t, server, "audit_binding_set",
		`{"policy_key":"mcp-lifecycle-test","scope":"global","mode":"shadow","expected_revision":0}`)
	if isError {
		t.Fatalf("bind failed: %s", text)
	}
	binding := payload["binding"].(map[string]any)
	if binding["revision"] != float64(1) || binding["mode"] != "shadow" || binding["version"] != float64(1) {
		t.Fatalf("binding = %v", binding)
	}

	// 改模式 enforce：expected_revision=1 → revision 2。
	isError, payload, text = callTool(t, server, "audit_binding_set",
		`{"policy_key":"mcp-lifecycle-test","scope":"global","mode":"enforce","expected_revision":1}`)
	if isError {
		t.Fatalf("rebind failed: %s", text)
	}
	if payload["binding"].(map[string]any)["revision"] != float64(2) {
		t.Fatalf("rebinding = %v", payload)
	}

	// 编辑条目：expected_revision=1 → 策略 revision 2、版本 2。
	isError, payload, text = callTool(t, server, "audit_policy_update", `{
		"policy_key":"mcp-lifecycle-test",
		"entries":[
			{"value":"dangerous_tool","match_type":"exact"},
			{"value":"worse_*","match_type":"glob"}],
		"expected_revision":1}`)
	if isError {
		t.Fatalf("update failed: %s", text)
	}
	policy = payload["policy"].(map[string]any)
	if policy["revision"] != float64(2) || policy["current_version"] != float64(2) || policy["entry_count"] != float64(2) {
		t.Fatalf("updated policy = %v", policy)
	}

	// 过期 revision 被拒绝且错误码稳定。
	isError, _, text = callTool(t, server, "audit_policy_update",
		`{"policy_key":"mcp-lifecycle-test","entries":[{"value":"x","match_type":"exact"}],"expected_revision":1}`)
	if !isError || !strings.Contains(text, "revision_conflict") {
		t.Fatalf("expected revision_conflict, isError=%v text=%q", isError, text)
	}

	// 读取：当前条目 2 条，版本历史 2 条。
	isError, payload, text = callTool(t, server, "audit_policy_get",
		`{"policy_key":"mcp-lifecycle-test","include_versions":true}`)
	if isError {
		t.Fatalf("get failed: %s", text)
	}
	if entries, ok := payload["entries"].([]any); !ok || len(entries) != 2 {
		t.Fatalf("entries = %v", payload["entries"])
	}
	if versions, ok := payload["versions"].([]any); !ok || len(versions) != 2 {
		t.Fatalf("versions = %v", payload["versions"])
	}

	// 列表带绑定概要。
	isError, payload, text = callTool(t, server, "audit_policy_list", `{}`)
	if isError {
		t.Fatalf("list failed: %s", text)
	}
	policies, _ := payload["policies"].([]any)
	found := false
	for _, item := range policies {
		view := item.(map[string]any)
		if view["policy"].(map[string]any)["policy_key"] == "mcp-lifecycle-test" {
			found = true
			if view["global_mode"] != "enforce" {
				t.Fatalf("global_mode = %v", view["global_mode"])
			}
		}
	}
	if !found {
		t.Fatalf("policy missing from list: %v", payload)
	}

	// 绑定查询：v1 时建立的绑定在策略发布 v2 后应自动推进到 v2（编辑即生效）。
	isError, payload, text = callTool(t, server, "audit_binding_list", `{"scope":"global"}`)
	if isError {
		t.Fatalf("binding list failed: %s", text)
	}
	bindings, ok := payload["bindings"].([]any)
	if !ok || len(bindings) != 1 {
		t.Fatalf("bindings = %v", payload["bindings"])
	}
	if bindings[0].(map[string]any)["version"] != float64(2) {
		t.Fatalf("binding not advanced: %v", bindings[0])
	}

	// 归档：revision 2 → 3。归档后绑定失效，再挂载被拒。
	isError, payload, text = callTool(t, server, "audit_policy_archive",
		`{"policy_key":"mcp-lifecycle-test","status":"archived","expected_revision":2}`)
	if isError {
		t.Fatalf("archive failed: %s", text)
	}
	if payload["policy"].(map[string]any)["status"] != "archived" {
		t.Fatalf("archived policy = %v", payload)
	}
	isError, _, _ = callTool(t, server, "audit_binding_set",
		`{"policy_key":"mcp-lifecycle-test","scope":"global","mode":"shadow","expected_revision":0}`)
	if !isError {
		t.Fatalf("binding on archived policy unexpectedly succeeded")
	}

	// 恢复：revision 3 → 4。
	isError, payload, text = callTool(t, server, "audit_policy_archive",
		`{"policy_key":"mcp-lifecycle-test","status":"active","expected_revision":3}`)
	if isError {
		t.Fatalf("restore failed: %s", text)
	}
	if payload["policy"].(map[string]any)["revision"] != float64(4) {
		t.Fatalf("restored policy = %v", payload)
	}
}

func TestSystemPolicyEditRejected(t *testing.T) {
	store := app.NewMemory()
	store.SeedSystem("mcp-tool-allowlist",
		domain.ListEntry{Value: "safe_tool", MatchType: domain.MatchExact})
	service := app.New(store, catalog.NewMemory(), domain.NewTraceIDGenerator())
	server := New(service)
	server.SetToken("test-token")
	ts := httptest.NewServer(server)
	defer ts.Close()

	isError, _, text := callTool(t, ts, "audit_policy_update",
		`{"policy_key":"mcp-tool-allowlist","entries":[{"value":"x","match_type":"exact"}],"expected_revision":1}`)
	if !isError || !strings.Contains(text, "system_policy_protected") {
		t.Fatalf("expected system_policy_protected, isError=%v text=%q", isError, text)
	}
}

func TestAuthRequired(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	status, _ := rpcCall(t, server, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", status)
	}
	status, _ = rpcCall(t, server, "wrong", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", status)
	}
}

func TestNotificationNoContent(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	status, _ := rpcCall(t, server, "test-token", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if status != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", status)
	}
}

func TestCallIngressList(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	_, response := rpcCall(t, server, "test-token",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"audit_ingress_list","arguments":{}}}`)
	result, _ := response["result"].(map[string]any)
	if result == nil {
		t.Fatalf("no result: %v", response)
	}
	if isError, _ := result["isError"].(bool); isError {
		t.Fatalf("unexpected tool error: %v", result)
	}
	if _, ok := result["structuredContent"]; !ok {
		t.Fatalf("missing structuredContent: %v", result)
	}
}

func TestUnknownTool(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()
	_, response := rpcCall(t, server, "test-token",
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope","arguments":{}}}`)
	if response["error"] == nil {
		t.Fatalf("expected rpc error, got %v", response)
	}
}

// TestExpressionPolicyManagementLifecycle 覆盖条件策略 MCP 工具面：创建
// （key 可省略自动生成）→ 编辑发布新版本 → 挂载 → 试跑 → 过期 revision
// 冲突 → 归档。
func TestExpressionPolicyManagementLifecycle(t *testing.T) {
	server := newTestServer(t)
	defer server.Close()

	// 创建：policy_key 省略，服务端按展示名生成。
	isError, payload, text := callTool(t, server, "audit_expression_policy_create", `{
		"display_name":"MCP 条件密钥写入",
		"description":"bash 写敏感路径",
		"effect":"denylist",
		"combiner":"any",
		"rules":[{"key":"bash-secret","source":"tool == \"bash\" && file_op(\"create\") && files[0].path.startsWith(\"/secrets/\")"}]}`)
	if isError {
		t.Fatalf("create failed: %s", text)
	}
	policy := payload["policy"].(map[string]any)
	key := policy["policy_key"].(string)
	if key == "" || policy["revision"] != float64(1) || policy["current_version"] != float64(1) || policy["rule_count"] != float64(1) {
		t.Fatalf("created policy = %v", policy)
	}

	// 非法规则（exists 宏）拒绝发布且错误码稳定。
	isError, _, text = callTool(t, server, "audit_expression_policy_create", `{
		"display_name":"MCP 非法规则",
		"effect":"denylist",
		"rules":[{"key":"bad","source":"arg(\"$.x\").exists(c, c.contains(\"y\"))"}]}`)
	if !isError || !strings.Contains(text, "expression_invalid") {
		t.Fatalf("expected expression_invalid, isError=%v text=%q", isError, text)
	}

	// 试跑：编译校验通过。
	isError, _, text = callTool(t, server, "audit_expression_policy_validate", `{
		"combiner":"any",
		"rules":[{"key":"probe","source":"tool == \"bash\""}]}`)
	if isError {
		t.Fatalf("validate failed: %s", text)
	}

	// 编辑发布新版本：revision 2、版本 2，组合方式换成 all。
	isError, payload, text = callTool(t, server, "audit_expression_policy_update", fmt.Sprintf(`{
		"policy_key":%q,
		"combiner":"all",
		"rules":[{"key":"never","source":"tool == \"python\""}],
		"expected_revision":1}`, key))
	if isError {
		t.Fatalf("update failed: %s", text)
	}
	policy = payload["policy"].(map[string]any)
	if policy["revision"] != float64(2) || policy["current_version"] != float64(2) || policy["combiner"] != "all" {
		t.Fatalf("updated policy = %v", policy)
	}

	// 过期 revision 拒绝。
	isError, _, text = callTool(t, server, "audit_expression_policy_update",
		fmt.Sprintf(`{"policy_key":%q,"rules":[{"key":"x","source":"true"}],"expected_revision":1}`, key))
	if !isError || !strings.Contains(text, "revision_conflict") {
		t.Fatalf("expected revision_conflict, isError=%v text=%q", isError, text)
	}

	// 全局挂载：首次 expected_revision=0；绑定跟随当前版本 2。
	isError, payload, text = callTool(t, server, "audit_expression_binding_set",
		fmt.Sprintf(`{"policy_key":%q,"scope":"global","mode":"shadow","expected_revision":0}`, key))
	if isError {
		t.Fatalf("bind failed: %s", text)
	}
	binding := payload["binding"].(map[string]any)
	if binding["revision"] != float64(1) || binding["version"] != float64(2) {
		t.Fatalf("binding = %v", binding)
	}

	// 绑定列表可读。
	isError, payload, text = callTool(t, server, "audit_expression_binding_list", `{"scope":"global"}`)
	if isError {
		t.Fatalf("binding list failed: %s", text)
	}
	bindings := payload["bindings"].([]any)
	found := false
	for _, item := range bindings {
		if item.(map[string]any)["policy_key"] == key {
			found = true
		}
	}
	if !found {
		t.Fatalf("binding list missing %s: %v", key, payload)
	}

	// 归档：revision 2 → 3。
	isError, payload, text = callTool(t, server, "audit_expression_policy_archive",
		fmt.Sprintf(`{"policy_key":%q,"status":"archived","expected_revision":2}`, key))
	if isError {
		t.Fatalf("archive failed: %s", text)
	}
	if payload["policy"].(map[string]any)["status"] != "archived" {
		t.Fatalf("archived policy = %v", payload)
	}
}
