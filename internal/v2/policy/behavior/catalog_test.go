package behavior

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// TestCategoriesMatchManifest 守“一处登记，多处引用”：testdata 契约夹具的
// category_allowlist 必须与 catalog.go 的类别目录一致。改类别必须两处同步，
// 否则策略结果校验会拒绝新类别的 finding。
func TestCategoriesMatchManifest(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "testdata", "v2", "contracts", "manifest.behavior.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		CategoryAllowlist []struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"category_allowlist"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, cat := range manifest.CategoryAllowlist {
		if cat.Type != "behavior" {
			t.Fatalf("allowlist type %q", cat.Type)
		}
		codes = append(codes, cat.Code)
	}
	slices.Sort(codes)
	if !slices.Equal(codes, Categories()) {
		t.Fatalf("manifest allowlist %v != Categories() %v", codes, Categories())
	}
}
