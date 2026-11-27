package list

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func mustEntries(t *testing.T, target domain.ListTarget, entries ...domain.ListEntry) []domain.ListEntry {
	t.Helper()
	if err := Validate(target, entries); err != nil {
		t.Fatalf("validate entries: %v", err)
	}
	return entries
}

func TestToolExactAndGlob(t *testing.T) {
	entries := mustEntries(t, domain.TargetTool,
		domain.ListEntry{Value: "bash", MatchType: domain.MatchExact},
		domain.ListEntry{Value: "mcp__filesystem__*", MatchType: domain.MatchGlob},
	)
	v, err := Evaluate(domain.TargetTool, domain.ListConfig{}, entries, Input{Tool: "bash"})
	if err != nil || !v.Applicable || len(v.Hits) != 1 || v.Hits[0].EntryIndex != 0 {
		t.Fatalf("exact hit: %+v err=%v", v, err)
	}
	v, _ = Evaluate(domain.TargetTool, domain.ListConfig{}, entries, Input{Tool: "mcp__filesystem__read_file"})
	if len(v.Hits) != 1 || v.Hits[0].EntryIndex != 1 {
		t.Fatalf("glob hit: %+v", v)
	}
	v, _ = Evaluate(domain.TargetTool, domain.ListConfig{}, entries, Input{Tool: "notbash"})
	if len(v.Hits) != 0 || !v.Applicable {
		t.Fatalf("no hit should stay applicable: %+v", v)
	}
	v, _ = Evaluate(domain.TargetTool, domain.ListConfig{}, entries, Input{})
	if v.Applicable {
		t.Fatal("empty tool should not be applicable")
	}
}

func TestToolIgnoreCase(t *testing.T) {
	entries := mustEntries(t, domain.TargetTool,
		domain.ListEntry{Value: "Bash", MatchType: domain.MatchExact, IgnoreCase: true})
	v, _ := Evaluate(domain.TargetTool, domain.ListConfig{}, entries, Input{Tool: "BASH"})
	if len(v.Hits) != 1 {
		t.Fatalf("ignore case exact: %+v", v)
	}
	strict := mustEntries(t, domain.TargetTool,
		domain.ListEntry{Value: "Bash", MatchType: domain.MatchExact})
	v, _ = Evaluate(domain.TargetTool, domain.ListConfig{}, strict, Input{Tool: "BASH"})
	if len(v.Hits) != 0 {
		t.Fatalf("case sensitive exact: %+v", v)
	}
}

func TestModelGlob(t *testing.T) {
	entries := mustEntries(t, domain.TargetModel,
		domain.ListEntry{Value: "anthropic/claude-*", MatchType: domain.MatchGlob})
	v, _ := Evaluate(domain.TargetModel, domain.ListConfig{}, entries, Input{Model: "anthropic/claude-sonnet-4"})
	if len(v.Hits) != 1 {
		t.Fatalf("model glob: %+v", v)
	}
	v, _ = Evaluate(domain.TargetModel, domain.ListConfig{}, entries, Input{})
	if v.Applicable || len(v.Hits) != 0 {
		t.Fatalf("empty model: %+v", v)
	}
}

func TestContentArgumentsLeaves(t *testing.T) {
	args := json.RawMessage(`{"command":"curl https://example.com","headers":{"Authorization":"Bearer sk-123"},"items":["one","two"],"n":3}`)
	entries := mustEntries(t, domain.TargetContent,
		domain.ListEntry{Value: "Bearer ", MatchType: domain.MatchContains},
		domain.ListEntry{Value: `(?i)password\s*[:=]`, MatchType: domain.MatchRegex},
	)
	cfg := domain.ListConfig{Source: domain.ContentSourceArguments}
	v, err := Evaluate(domain.TargetContent, cfg, entries, Input{Arguments: args})
	if err != nil || !v.Applicable || len(v.Hits) != 1 {
		t.Fatalf("args content: %+v err=%v", v, err)
	}
	if v.Hits[0].SourcePath != "$.headers.Authorization" {
		t.Fatalf("json path: %+v", v.Hits[0])
	}
}

func TestContentBodyAndEmptyArgs(t *testing.T) {
	entries := mustEntries(t, domain.TargetContent,
		domain.ListEntry{Value: "BEGIN PRIVATE KEY", MatchType: domain.MatchContains})
	cfg := domain.ListConfig{Source: domain.ContentSourceBody}
	v, _ := Evaluate(domain.TargetContent, cfg, entries, Input{ResultText: "-----BEGIN PRIVATE KEY-----"})
	if len(v.Hits) != 1 {
		t.Fatalf("body hit: %+v", v)
	}
	if v.Hits[0].SourcePath != "result.text" {
		t.Fatalf("body source path: %+v", v.Hits[0])
	}
	// 空正文仍然 applicable（匹配了空串），只是没有命中。
	v, _ = Evaluate(domain.TargetContent, cfg, entries, Input{})
	if !v.Applicable {
		t.Fatal("body without text should stay applicable")
	}
	// arguments 源没有字符串叶子时 not_applicable。
	argsCfg := domain.ListConfig{Source: domain.ContentSourceArguments}
	v, _ = Evaluate(domain.TargetContent, argsCfg, entries, Input{Arguments: json.RawMessage(`{"n":1}`)})
	if v.Applicable {
		t.Fatal("args without string leaves should not be applicable")
	}
}

func TestSkillExtraction(t *testing.T) {
	args := json.RawMessage(`{"skill":"go-build","metadata":{"skill_name":" review "},"name":"skill-runner","tags":["go-build"]}`)
	entries := mustEntries(t, domain.TargetSkill,
		domain.ListEntry{Value: "go-*", MatchType: domain.MatchGlob},
		domain.ListEntry{Value: "review", MatchType: domain.MatchExact},
	)
	v, err := Evaluate(domain.TargetSkill, domain.ListConfig{}, entries, Input{Tool: "skill", Arguments: args})
	if err != nil || !v.Applicable {
		t.Fatalf("skill applicable: %+v err=%v", v, err)
	}
	// $.skill、$.metadata.skill_name（trim 后）命中；$.name 只在 skill 工具上提取，
	// tags 数组不提取。
	if len(v.Hits) != 2 {
		t.Fatalf("skill hits: %+v", v.Hits)
	}
	paths := map[string]bool{}
	for _, hit := range v.Hits {
		paths[hit.SourcePath] = true
	}
	if !paths["$.skill"] || !paths["$.metadata.skill_name"] {
		t.Fatalf("expected controlled paths, got %v", paths)
	}
	// 非 skill 工具不提取 $.name。
	v, _ = Evaluate(domain.TargetSkill, domain.ListConfig{}, entries, Input{Tool: "bash", Arguments: json.RawMessage(`{"name":"go-build"}`)})
	if v.Applicable {
		t.Fatal("$.name on non-skill tool must not be extracted")
	}
	// 前缀 skill 工具。
	v, _ = Evaluate(domain.TargetSkill, domain.ListConfig{}, entries, Input{Tool: "mcp__x__skill", Arguments: json.RawMessage(`{"name":"go-build"}`)})
	if len(v.Hits) != 1 {
		t.Fatalf("prefixed skill tool: %+v", v)
	}
}

func TestFileOperationReadEnv(t *testing.T) {
	args := json.RawMessage(`{"filePath":"/home/u/proj/.env"}`)
	entries := mustEntries(t, domain.TargetFileOperation,
		domain.ListEntry{Value: "**/.env", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpRead}},
		domain.ListEntry{Value: "**/.env", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpDelete}},
	)
	v, err := Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{Tool: "read", Arguments: args})
	if err != nil || !v.Applicable || len(v.Hits) != 1 {
		t.Fatalf("read .env: %+v err=%v", v, err)
	}
	if v.Hits[0].Operation != domain.FileOpRead {
		t.Fatalf("operation must AND-match: %+v", v.Hits)
	}
}

func TestFileOperationRelativeWithWorkingDirectory(t *testing.T) {
	args := json.RawMessage(`{"path":"../secrets/key.pem"}`)
	entries := mustEntries(t, domain.TargetFileOperation,
		domain.ListEntry{Value: "**/secrets/**", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpRead}})
	v, _ := Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{
		Tool: "read", Arguments: args, WorkingDirectory: "/home/u/proj/src",
	})
	if len(v.Hits) != 1 || v.Hits[0].MatchedPath != "/home/u/proj/secrets/key.pem" {
		t.Fatalf("relative resolution: %+v", v.Hits)
	}
	if v.Hits[0].RawPath != "../secrets/key.pem" {
		t.Fatalf("raw path evidence: %+v", v.Hits[0])
	}
	// 无工作目录：保留相对形态，仍可与相对 glob 匹配。
	v, _ = Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{Tool: "read", Arguments: args})
	if len(v.Hits) != 1 || v.Hits[0].MatchedPath != "../secrets/key.pem" {
		t.Fatalf("relative only: %+v", v.Hits)
	}
}

func TestFileOperationApplyPatch(t *testing.T) {
	args := json.RawMessage(`{"patch":"*** Begin Patch\n*** Add File: cmd/new/main.go\n+package main\n*** Update File: internal/a.go\n*** Delete File: internal/old.go\n*** Move to: internal/renamed.go\n*** End Patch"}`)
	entries := mustEntries(t, domain.TargetFileOperation,
		domain.ListEntry{Value: "cmd/**", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpCreate}},
		domain.ListEntry{Value: "internal/**", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpModify}},
		domain.ListEntry{Value: "internal/**", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpDelete}},
		domain.ListEntry{Value: "internal/**", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpMove}},
	)
	v, err := Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{Tool: "apply_patch", Arguments: args})
	if err != nil || len(v.Hits) != 4 {
		t.Fatalf("apply patch facts: %+v err=%v", v, err)
	}
}

func TestFileOperationSimpleShell(t *testing.T) {
	args := json.RawMessage(`{"command":"rm -rf /tmp/a && cat /etc/shadow | wc -l\necho done"}`)
	entries := mustEntries(t, domain.TargetFileOperation,
		domain.ListEntry{Value: "/tmp/**", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpDelete}},
		domain.ListEntry{Value: "/etc/shadow", MatchType: domain.MatchExact, Operations: []domain.FileOperation{domain.FileOpRead}},
	)
	v, err := Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{Tool: "bash", Arguments: args})
	if err != nil || len(v.Hits) != 2 {
		t.Fatalf("shell facts: %+v err=%v", v, err)
	}
	// 复杂段（变量、通配、重定向）不产生事实。
	complexArgs := json.RawMessage(`{"command":"rm -rf $HOME/*; rm -f $(ls) > /dev/null; rm -rf 'dir name'"}`)
	v, _ = Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{Tool: "bash", Arguments: complexArgs})
	if len(v.Hits) != 0 {
		t.Fatalf("complex shell must not match: %+v", v.Hits)
	}
}

func TestFileOperationNonFileToolNotApplicable(t *testing.T) {
	entries := mustEntries(t, domain.TargetFileOperation,
		domain.ListEntry{Value: "**", MatchType: domain.MatchGlob, Operations: []domain.FileOperation{domain.FileOpRead}})
	args := json.RawMessage(`{"path":"/etc/passwd"}`)
	v, _ := Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{Tool: "web_fetch", Arguments: args})
	if v.Applicable || len(v.Hits) != 0 {
		t.Fatalf("non-file tool must not produce facts: %+v", v)
	}
}

func TestFileOperationMultiOperationEntry(t *testing.T) {
	// 一个条目同时覆盖 read 与 delete：两种操作都命中，list/search 不命中。
	entries := mustEntries(t, domain.TargetFileOperation,
		domain.ListEntry{Value: "**/.env", MatchType: domain.MatchGlob,
			Operations: []domain.FileOperation{domain.FileOpRead, domain.FileOpDelete}},
		domain.ListEntry{Value: "**/.env", MatchType: domain.MatchGlob,
			Operations: []domain.FileOperation{domain.FileOpList, domain.FileOpSearch}},
	)
	for _, tc := range []struct {
		tool string
		args json.RawMessage
	}{
		{"read", json.RawMessage(`{"filePath":"/home/u/proj/.env"}`)},
		{"bash", json.RawMessage(`{"command":"rm -f /a/.env"}`)},
	} {
		v, err := Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{Tool: tc.tool, Arguments: tc.args})
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Hits) == 0 || v.Hits[0].EntryIndex != 0 {
			t.Fatalf("%s should hit entry 0 (multi-op): %+v", tc.tool, v.Hits)
		}
	}
	// glob/grep（list/search）只命中第二个条目或不命中。
	v, _ := Evaluate(domain.TargetFileOperation, domain.ListConfig{}, entries, Input{
		Tool: "glob", Arguments: json.RawMessage(`{"path":"/home/u/proj/.env"}`),
	})
	if len(v.Hits) != 1 || v.Hits[0].EntryIndex != 1 {
		t.Fatalf("list op must hit second entry: %+v", v.Hits)
	}
}

func TestContentBothSources(t *testing.T) {
	entries := mustEntries(t, domain.TargetContent,
		domain.ListEntry{Value: "BEGIN PRIVATE KEY", MatchType: domain.MatchContains},
		domain.ListEntry{Value: "rm -rf", MatchType: domain.MatchContains},
	)
	cfg := domain.ListConfig{Source: domain.ContentSourceBoth}
	// 命中来自 arguments 叶子。
	v, err := Evaluate(domain.TargetContent, cfg, entries, Input{
		Arguments:  json.RawMessage(`{"command":"rm -rf /tmp/x"}`),
		ResultText: "clean output",
	})
	if err != nil || len(v.Hits) != 1 || v.Hits[0].SourcePath != "$.command" {
		t.Fatalf("both hit from arguments: %+v err=%v", v.Hits, err)
	}
	// 命中来自 body。
	v, _ = Evaluate(domain.TargetContent, cfg, entries, Input{
		Arguments:  json.RawMessage(`{"command":"echo hi"}`),
		ResultText: "-----BEGIN PRIVATE KEY-----",
	})
	if len(v.Hits) != 1 || v.Hits[0].SourcePath != "result.text" {
		t.Fatalf("both hit from body: %+v", v.Hits)
	}
	// 两边都有命中。
	v, _ = Evaluate(domain.TargetContent, cfg, entries, Input{
		Arguments:  json.RawMessage(`{"command":"rm -rf /tmp/x"}`),
		ResultText: "BEGIN PRIVATE KEY",
	})
	if len(v.Hits) != 2 {
		t.Fatalf("both sides hit: %+v", v.Hits)
	}
	// 两边都无字符串候选 → not_applicable。
	v, _ = Evaluate(domain.TargetContent, cfg, entries, Input{Arguments: json.RawMessage(`{"n":1}`)})
	if v.Applicable {
		t.Fatal("both with no candidates should not be applicable")
	}
}

func TestGlobSemantics(t *testing.T) {
	cases := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"**/.env", "a/b/.env", true},
		{"**/.env", ".env", true},
		{"**/.env", "a/.envx", false},
		{"/x/**", "/x", false},
		{"/x/**", "/x/", true},
		{"/x/**", "/x/y/z", true},
		{"a/*/b", "a/x/b", true},
		{"a/*/b", "a/x/y/b", false},
		{"a?c", "abc", true},
		{"a?c", "a/c", false},
		{"mcp__*__x", "mcp__srv__x", true},
	}
	for _, tc := range cases {
		re, err := globRegexp(tc.pattern, false)
		if err != nil {
			t.Fatalf("compile %q: %v", tc.pattern, err)
		}
		if got := re.MatchString(tc.value); got != tc.want {
			t.Errorf("glob %q vs %q = %v, want %v", tc.pattern, tc.value, got, tc.want)
		}
	}
}

func TestValidateRejectsBadPatterns(t *testing.T) {
	bad := []domain.ListEntry{
		{Value: "(?P<", MatchType: domain.MatchRegex},
		{Value: "[unclosed", MatchType: domain.MatchRegex},
	}
	if err := Validate(domain.TargetContent, bad); err == nil {
		t.Fatal("invalid regex must fail validation")
	}
	// glob 的非法序列（如以未配对的 [）在翻译时被 QuoteMeta 处理，不会 panic。
	if _, err := globRegexp("[a-", false); err != nil {
		t.Fatalf("glob translator should escape metachars: %v", err)
	}
}

func TestEvaluateInvalidConfigFails(t *testing.T) {
	entries := []domain.ListEntry{{Value: "(bad", MatchType: domain.MatchRegex}}
	if _, err := Evaluate(domain.TargetContent, domain.ListConfig{Source: domain.ContentSourceBody}, entries, Input{ResultText: "x"}); err == nil {
		t.Fatal("runtime evaluate of invalid config must return error, not silently no-hit")
	}
}

func TestHitsCapped(t *testing.T) {
	entries := mustEntries(t, domain.TargetContent,
		domain.ListEntry{Value: "x", MatchType: domain.MatchContains})
	var args strings.Builder
	args.WriteString(`[`)
	for i := 0; i < 200; i++ {
		if i > 0 {
			args.WriteString(",")
		}
		args.WriteString(`"x"`)
	}
	args.WriteString(`]`)
	v, err := Evaluate(domain.TargetContent, domain.ListConfig{Source: domain.ContentSourceArguments}, entries, Input{Arguments: json.RawMessage(args.String())})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Hits) != maxHits {
		t.Fatalf("hits should cap at %d, got %d", maxHits, len(v.Hits))
	}
}
