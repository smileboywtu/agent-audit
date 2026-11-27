package expr

import (
	"strings"
	"sync"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// TestCompileSharesEnvAcrossGoroutines 守卫 exprV1Env 单例：并发编译必须
// 共享同一进程级环境（cel.Env 构造后不可变、Parse/Check 并发安全），
// 任何回退成逐规则 newEnv 的改动都应在此暴露。
func TestCompileSharesEnvAcrossGoroutines(t *testing.T) {
	first, err := exprV1Env()
	if err != nil {
		t.Fatalf("env: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			env, err := exprV1Env()
			if err != nil || env != first {
				t.Errorf("env not shared: %p != %p, err=%v", env, first, err)
			}
			if _, err := Compile(domain.ExpressionRule{Key: "k", Source: `tool == "bash"`}); err != nil {
				t.Errorf("concurrent compile: %v", err)
			}
		}()
	}
	wg.Wait()
}

// TestReferenceCoversLanguage 守卫参考与 newEnv 强制的能力一一对应：
// 宿主字段、file 字段、函数、字符串方法缺一项即失败，防止语言收紧后
// 参考漂移误导编写者。
func TestReferenceCoversLanguage(t *testing.T) {
	for _, lang := range []string{"", "zh-CN", "en"} {
		t.Run(lang, func(t *testing.T) {
			ref := LanguageReference(lang)
			if ref["language"] != domain.ExpressionLanguageVersion {
				t.Fatalf("language = %v, want %s", ref["language"], domain.ExpressionLanguageVersion)
			}
			if summary, _ := ref["summary"].(string); strings.TrimSpace(summary) == "" {
				t.Fatal("summary 不能为空")
			}

			assertNames := func(section string, items []ReferenceItem, want ...string) {
				t.Helper()
				got := map[string]bool{}
				for _, item := range items {
					got[item.Name] = true
					if strings.TrimSpace(item.Note) == "" {
						t.Errorf("%s 条目 %q 缺少说明", section, item.Name)
					}
				}
				for _, name := range want {
					if !got[name] {
						t.Errorf("%s 缺少条目 %q", section, name)
					}
				}
				if len(items) != len(want) {
					t.Errorf("%s 条目数 = %d, want %d", section, len(items), len(want))
				}
			}

			assertNames("fields", ref["fields"].([]ReferenceItem), "tool", "model", "args", "result", "skills", "files")
			assertNames("file_fields", ref["file_fields"].([]ReferenceItem), "op", "path", "paths")
			assertNames("string_methods", ref["string_methods"].([]ReferenceItem), "contains", "startsWith", "endsWith", "matches")

			functions := ref["functions"].([]ReferenceItem)
			if len(functions) != 2 ||
				!strings.Contains(functions[0].Name, "arg") || !strings.Contains(functions[1].Name, "file_op") {
				t.Fatalf("functions = %+v, want arg 与 file_op 两项", functions)
			}
			for _, section := range []string{"operators", "functions"} {
				for _, item := range ref[section].([]ReferenceItem) {
					if strings.TrimSpace(item.Note) == "" {
						t.Errorf("%s 条目 %q 缺少说明", section, item.Name)
					}
				}
			}
			for _, section := range []string{"bans", "limits"} {
				if len(ref[section].([]string)) == 0 {
					t.Errorf("%s 不能为空", section)
				}
			}
		})
	}
}

// TestReferenceExamplesCompile 正误示例必须与编译器裁决一致：ok=true 的
// 示例必须可编译，ok=false 的必须被拒绝。示例即文档，错了会误导发布。
func TestReferenceExamplesCompile(t *testing.T) {
	for _, lang := range []string{"", "en"} {
		for _, example := range LanguageReference(lang)["examples"].([]ReferenceExample) {
			_, err := Compile(domain.ExpressionRule{Key: "ref-example", Source: example.Source})
			if example.Ok && err != nil {
				t.Errorf("[%s] 正例应可编译：%s（%v）", lang, example.Source, err)
			}
			if !example.Ok && err == nil {
				t.Errorf("[%s] 反例应被拒绝：%s", lang, example.Source)
			}
			if example.Note == "" {
				t.Errorf("[%s] 示例必须带说明：%s", lang, example.Source)
			}
		}
	}
}
