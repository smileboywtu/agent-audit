package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type openAPIDocument struct {
	Paths map[string]map[string]struct {
		OperationID string `yaml:"operationId"`
	} `yaml:"paths"`
}

// 契约测试：spec 中每个 operationId 都必须有注册的 mux 路由，
// 且 operationId 全局唯一。新增路由只加 operationId，规则自动覆盖。
func TestEveryOpenAPIOperationHasRegisteredRoute(t *testing.T) {
	var document openAPIDocument
	if err := yaml.Unmarshal(openAPI, &document); err != nil {
		t.Fatalf("parse embedded OpenAPI: %v", err)
	}
	server := New(nil)
	operationIDs := make(map[string]string)
	for path, operations := range document.Paths {
		for method, operation := range operations {
			if previous, exists := operationIDs[operation.OperationID]; exists {
				t.Errorf("operationId %q is duplicated by %s %s and %s", operation.OperationID, method, path, previous)
			}
			operationIDs[operation.OperationID] = method + " " + path
			req := httptest.NewRequest(strings.ToUpper(method), concretePath(path), nil)
			if _, pattern := server.mux.Handler(req); pattern == "" {
				t.Errorf("operation %q has no registered route for %s %s", operation.OperationID, method, path)
			}
		}
	}
}

func TestOpenAPIDocumentIsServed(t *testing.T) {
	recorder := httptest.NewRecorder()
	New(nil).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v2/openapi.yaml", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /v2/openapi.yaml status = %d", recorder.Code)
	}
	if recorder.Body.Len() == 0 {
		t.Fatal("GET /v2/openapi.yaml returned an empty document")
	}
}

func TestOpenAPIDocumentsIdentityConflictAndTraceID(t *testing.T) {
	document := string(openAPI)
	for _, expected := range []string{"identity_conflict", "'409'", "^[a-f0-9]{32}$", "bearerAuth", "operationId: submitToolCall"} {
		if !strings.Contains(document, expected) {
			t.Fatalf("OpenAPI document missing %q", expected)
		}
	}
}

func concretePath(path string) string {
	replacements := map[string]string{
		"{trace_id}": "0123456789abcdef0123456789abcdef",
		"{agent}":    "opencode",
		"{app}":      "default",
		"{policy}":   "command-risk",
		"{version}":  "1",
	}
	for placeholder, value := range replacements {
		path = strings.Replace(path, placeholder, value, 1)
	}
	return path
}
