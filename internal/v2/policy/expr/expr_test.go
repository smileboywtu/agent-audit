package expr

import (
	"fmt"
	"strings"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// TestCompileAllowed 覆盖规格允许的表达式形态，全部必须通过发布校验。
func TestCompileAllowed(t *testing.T) {
	sources := []string{
		`tool == "bash" && file_op("write") && files[0].path.startsWith("/secrets/")`,
		`"bash" in [tool] || model == "untrusted-model"`,
		`arg("$.command").size() > 0 && arg("$.command")[0].contains("curl")`,
		`files[0].path.matches('^/secrets(/|$)')`,
		`size(files) > 0`,
		`size(args) > 0`,
		`size(skills) > 0`,
		`result.contains("token")`,
		`skills[0] == "deploy"`,
		`!(tool == "bash")`,
		`tool != "" && result.endsWith(".json")`,
		`files[0].paths[0].endsWith(".pem")`,
		`file_op("read") || file_op("permission")`,
		`arg("$.cmd[0]") != []`,
		`true`,
		`{"cmd": tool}["cmd"] == "bash"`,
	}
	for _, source := range sources {
		program, err := Compile(domain.ExpressionRule{Key: "rule", Source: source})
		if err != nil {
			t.Errorf("Compile(%q) = %v, want ok", source, err)
			continue
		}
		if program.SizeBytes() <= 0 {
			t.Errorf("Compile(%q) SizeBytes = 0", source)
		}
	}
}

// TestCompileRejected 逐条覆盖规格 3.4 的禁止项与 3.7 的示例 3：
// 每一条都必须拒绝发布，错误码为 expression_invalid。
func TestCompileRejected(t *testing.T) {
	cases := []struct {
		name   string
		source string
	}{
		{"exists 宏（规格 3.7 示例 3）", `arg("$.command").exists(c, c.contains("curl"))`},
		{"has 宏", `has(files[0].path)`},
		{"all 宏", `files.all(f, f.op == "write")`},
		{"exists_one 宏", `args.exists_one(c, c.contains("x"))`},
		{"map 宏", `files.map(f, f.path)`},
		{"filter 宏", `files.filter(f, f.op == "write")`},
		{"三元", `tool == "a" ? true : false`},
		{"字符串拼接", `tool + "x" == "bashx"`},
		{"算术加法", `1 + 1 == 2`},
		{"算术减法", `size(files) - 1 > 0`},
		{"算术乘法", `size(files) * 2 > 0`},
		{"列表拼接", `skills + ["x"] == skills`},
		{"files 字段白名单外", `files[0].pat.startsWith("x")`},
		{"file 单数标识符", `file.path == "x"`},
		{"未声明标识符", `session_id == "x"`},
		{"类型转换", `int(tool) == 1`},
		{"dyn", `dyn(tool) == "bash"`},
		{"list 引用", `list() != []`},
		{"list 标识符", `list == []`},
		{"全局 matches", `matches(tool, "^x")`},
		{"非常量 matches 模式", `arg("$.x").size() > 0 && arg("$.x")[0].matches(arg("$.y")[0])`},
		{"非常量 arg 路径", `arg(tool).size() > 0`},
		{"arg 路径缺少 $ 前缀", `arg("command").size() > 0`},
		{"非常量 file_op", `file_op(tool)`},
		{"file_op 非法操作", `file_op("bash")`},
		{"未知保留函数", `__unknown(args, 1) == []`},
		{"size 作用于 string", `size(tool) > 0`},
		{"size 作用于 int", `size(1) > 0`},
		{"size 全局字符串", `size(result) > 1`},
		{"消息构造", `cel.expr.Const{}`},
		{"结果不是 bool", `tool`},
		{"结果是 string", `"bash"`},
		{"结果是 list", `[tool]`},
	}
	for _, tc := range cases {
		_, err := Compile(domain.ExpressionRule{Key: "rule", Source: tc.source})
		if err == nil {
			t.Errorf("%s: Compile(%q) = nil, want expression_invalid", tc.name, tc.source)
			continue
		}
		if !strings.Contains(err.Error(), domain.ErrExpressionInvalid) {
			t.Errorf("%s: Compile(%q) error = %v, want %s", tc.name, tc.source, err, domain.ErrExpressionInvalid)
		}
	}
}

// TestCompileRuleKey 非法规则 key 拒绝发布。
func TestCompileRuleKey(t *testing.T) {
	for _, key := range []string{"", "Bad", "1rule", "has space", strings.Repeat("a", 65)} {
		if domain.ExpressionRuleKeyPattern.MatchString(key) {
			t.Errorf("ExpressionRuleKeyPattern(%q) = true, want false", key)
		}
	}
	for _, key := range []string{"a", "bash-secret", "r2d2", "x_y-z", strings.Repeat("a", 64)} {
		if !domain.ExpressionRuleKeyPattern.MatchString(key) {
			t.Errorf("ExpressionRuleKeyPattern(%q) = false, want true", key)
		}
	}
}

// TestValidateRulesLimits 覆盖规则数与 source 长度限额（规格 3.5）。
func TestValidateRulesLimits(t *testing.T) {
	tooMany := make([]domain.ExpressionRule, domain.MaxExpressionRules+1)
	for i := range tooMany {
		tooMany[i] = domain.ExpressionRule{Key: fmt.Sprintf("rule-%02d", i), Source: "true"}
	}
	if err := domain.ValidateExpressionRules(tooMany); err == nil ||
		!strings.Contains(err.Error(), domain.ErrExpressionLimitExceeded) {
		t.Errorf("ValidateExpressionRules(%d rules) = %v, want %s", len(tooMany), err, domain.ErrExpressionLimitExceeded)
	}
	if err := domain.ValidateExpressionRules(nil); err == nil {
		t.Error("ValidateExpressionRules(nil) = nil, want limit exceeded")
	}
	long := domain.ExpressionRule{Key: "big", Source: strings.Repeat("a", domain.MaxExpressionSourceBytes+1)}
	if err := domain.ValidateExpressionRules([]domain.ExpressionRule{long}); err == nil ||
		!strings.Contains(err.Error(), domain.ErrExpressionLimitExceeded) {
		t.Errorf("ValidateExpressionRules(long source) = %v, want %s", err, domain.ErrExpressionLimitExceeded)
	}
	longDesc := domain.ExpressionRule{Key: "big", Source: "true", Description: strings.Repeat("a", domain.MaxExpressionRuleDescBytes+1)}
	if err := domain.ValidateExpressionRules([]domain.ExpressionRule{longDesc}); err == nil {
		t.Error("ValidateExpressionRules(long description) = nil, want limit exceeded")
	}
	duplicate := []domain.ExpressionRule{
		{Key: "same", Source: "true"},
		{Key: "same", Source: "false"},
	}
	if err := domain.ValidateExpressionRules(duplicate); err == nil ||
		!strings.Contains(err.Error(), domain.ErrExpressionInvalid) {
		t.Errorf("ValidateExpressionRules(duplicate) = %v, want %s", err, domain.ErrExpressionInvalid)
	}
}

// TestEvaluateAnyAll 覆盖组内组合语义（规格 3.6）与宿主字段装配。
func TestEvaluateAnyAll(t *testing.T) {
	rules := []domain.ExpressionRule{
		{Key: "never", Source: `tool == "python"`},
		{Key: "bash", Source: `tool == "bash"`},
		{Key: "curl", Source: `arg("$.command").size() > 0 && arg("$.command")[0].contains("curl")`},
		{Key: "secret", Source: `file_op("write") && files[0].path.startsWith("/secrets/")`},
	}
	programs := make([]*RuleProgram, 0, len(rules))
	for _, rule := range rules {
		program, err := Compile(rule)
		if err != nil {
			t.Fatalf("Compile(%s): %v", rule.Key, err)
		}
		programs = append(programs, program)
	}

	act := BuildActivation(
		"bash", "", "",
		[]byte(`{"command":"curl http://x","metadata":{"skill":"deploy"}}`),
		"/repo",
	)
	if act.Args["$.command"][0] != "curl http://x" {
		t.Fatalf("BuildActivation args = %v", act.Args)
	}
	if len(act.Skills) != 1 || act.Skills[0] != "deploy" {
		t.Fatalf("BuildActivation skills = %v", act.Skills)
	}

	matched, hits, errCode := EvaluatePolicy(programs, domain.ExpressionCombinerAny, act)
	if !matched || errCode != "" {
		t.Fatalf("any EvaluatePolicy = (%v, %v, %q)", matched, hits, errCode)
	}
	if len(hits) != 1 || hits[0] != "bash" {
		t.Errorf("any hits = %v, want [bash]（首个 true 即短路）", hits)
	}

	matched, hits, errCode = EvaluatePolicy(programs, domain.ExpressionCombinerAll, act)
	if matched || errCode != "" {
		t.Fatalf("all EvaluatePolicy = (%v, %v, %q)，want 未命中", matched, hits, errCode)
	}
	if hits != nil {
		t.Errorf("all 未命中不应产生证据，got %v", hits)
	}

	secretAct := BuildActivation("bash", "", "", []byte(`{"command":"curl http://x"}`), "")
	secretAct.Files = []File{{Op: "write", Path: "/secrets/key.pem", Paths: []string{"/secrets/key.pem"}}}
	// all 的全真用例：never 规则会短路整组，单独取三条可全真的规则。
	allPrograms := []*RuleProgram{programs[1], programs[2], programs[3]}
	matched, hits, errCode = EvaluatePolicy(allPrograms, domain.ExpressionCombinerAll, secretAct)
	if !matched || errCode != "" {
		t.Fatalf("all secret EvaluatePolicy = (%v, %v, %q)", matched, hits, errCode)
	}
	if len(hits) != 3 {
		t.Errorf("all hits = %v, want 全部 3 条规则", hits)
	}
}

// TestEvaluateRuntimeFailure 覆盖失败语义：空列表下标是运行时错误，整条
// 策略 failed（规格 2.2 / 3.6），不得当成未命中。
func TestEvaluateRuntimeFailure(t *testing.T) {
	program, err := Compile(domain.ExpressionRule{Key: "idx", Source: `files[0].path == "x"`})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	empty := BuildActivation("bash", "", "", nil, "")
	matched, hits, errCode := EvaluatePolicy([]*RuleProgram{program}, domain.ExpressionCombinerAny, empty)
	if matched || hits != nil || errCode == "" {
		t.Fatalf("EvaluatePolicy = (%v, %v, %q), want failed", matched, hits, errCode)
	}
	if errCode != domain.ErrExpressionInvalid {
		t.Errorf("errCode = %q, want %s", errCode, domain.ErrExpressionInvalid)
	}
}

// TestArgMissingPathIsEmpty 覆盖 arg() 缺键返回空 list（规格 3.3），不产生
// 求值错误。
func TestArgMissingPathIsEmpty(t *testing.T) {
	program, err := Compile(domain.ExpressionRule{Key: "arg", Source: `arg("$.missing").size() == 0`})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	matched, _, errCode := EvaluatePolicy([]*RuleProgram{program}, domain.ExpressionCombinerAny,
		BuildActivation("bash", "", "", []byte(`{"other":"x"}`), ""))
	if errCode != "" || !matched {
		t.Fatalf("EvaluatePolicy = (matched=%v, errCode=%q), want matched", matched, errCode)
	}
}

// TestLookupOrCompileCache 验证缓存命中返回同一组 program 实例。
func TestLookupOrCompileCache(t *testing.T) {
	rules := []domain.ExpressionRule{{Key: "rule", Source: `tool == "bash"`}}
	first, err := LookupOrCompile("v1", "sha", rules)
	if err != nil {
		t.Fatalf("LookupOrCompile: %v", err)
	}
	second, err := LookupOrCompile("v1", "sha", rules)
	if err != nil {
		t.Fatalf("LookupOrCompile: %v", err)
	}
	if len(first) != 1 || len(second) != 1 || first[0] != second[0] {
		t.Error("LookupOrCompile cache miss on identical (version, sha)")
	}
	broken := []domain.ExpressionRule{{Key: "rule", Source: `tool +`}}
	if _, err := LookupOrCompile("v2", "sha2", broken); err == nil ||
		!strings.Contains(err.Error(), domain.ErrExpressionInvalid) {
		t.Errorf("LookupOrCompile(broken) = %v, want %s", err, domain.ErrExpressionInvalid)
	}
}
