package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestExpressionLanguageLocale 守卫语法参考的 lang 参数：
// en 返回英文，未知或缺省回退中文，结构与示例不受语言影响。
func TestExpressionLanguageLocale(t *testing.T) {
	server, _ := newPolicyTestServer(t)

	var en map[string]any
	recorder := doJSON(t, server, http.MethodGet, "/v2/admin/expression-language?lang=en", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("en status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &en); err != nil {
		t.Fatal(err)
	}
	summary, _ := en["summary"].(string)
	if !strings.Contains(summary, "CEL expressions") {
		t.Fatalf("en summary = %q", summary)
	}

	for _, path := range []string{"/v2/admin/expression-language", "/v2/admin/expression-language?lang=zh-CN", "/v2/admin/expression-language?lang=fr"} {
		recorder = doJSON(t, server, http.MethodGet, path, nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, recorder.Code)
		}
		var zh map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &zh); err != nil {
			t.Fatal(err)
		}
		zhSummary, _ := zh["summary"].(string)
		if !strings.Contains(zhSummary, "CEL 表达式") {
			t.Fatalf("%s summary = %q", path, zhSummary)
		}
		if len(zh["examples"].([]any)) != len(en["examples"].([]any)) {
			t.Fatalf("%s example count differs from en", path)
		}
	}
}
