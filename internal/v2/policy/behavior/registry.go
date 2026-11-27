// registry.go 是规则登记层：每条规则声明类别、证据码与风险等级，命中即登记到
// 类别←证据码的共现集合并更新最高风险等级。新增行为风险只在这里与 rule_*.go 追加，
// 不改 analyze 管道；登记表里的每个证据码必须在 corpus_test.go 有至少一条命中与一条近邻反例。
package behavior

import "github.com/smileboywtu/agent-audit/internal/v2/policy/facts"

// MatchContext 是命令调用级的规则匹配输入：基于 facts.Invocation 的结构化视图，
// 携带管道上一阶段（PrevInv）与当前有效工作目录（WorkDir）。
type MatchContext struct {
	Inv     facts.Invocation
	PrevInv *facts.Invocation
	WorkDir string
}

// FileOpContext 是统一文件操作级的规则匹配输入（覆盖 write/edit/apply_patch 及 shell 变更操作）。
type FileOpContext struct {
	Op      facts.FileOp
	WorkDir string
}

// Rule 是登记表中的一条行为规则：支持按命令调用（Match）、按文件操作（MatchFileOp）
// 或按原始命令文本（MatchCommand，仅用于 export 等声明类凭据扫描）触发。
// 证据码是稳定串，只追加不修改，且绝不携带命令片段或密钥原文。
type Rule struct {
	Category     string
	Evidence     string
	Severity     Severity
	Match        func(MatchContext) bool
	MatchFileOp  func(FileOpContext) bool
	MatchCommand func(string) bool
}

// registry 汇总全部已登记规则；顺序不影响结果（命中都会登记），仅便于阅读。
var registry = buildRegistry()

func buildRegistry() []Rule {
	var out []Rule
	out = append(out, destructiveRules()...)
	out = append(out, rceRules()...)
	out = append(out, exfiltrationRules()...)
	out = append(out, privilegeRules()...)
	out = append(out, credentialRules()...)
	return out
}

// runInvocationRules 对单个命令调用执行全部已登记的命令规则。
func runInvocationRules(ctx MatchContext, s *sets) {
	for _, rule := range registry {
		if rule.Match != nil && rule.Match(ctx) {
			s.mark(rule.Category, rule.Evidence, rule.Severity)
		}
	}
}

// runFileOpRules 对单个文件操作事实执行全部已登记的文件操作规则。
func runFileOpRules(ctx FileOpContext, s *sets) {
	for _, rule := range registry {
		if rule.MatchFileOp != nil && rule.MatchFileOp(ctx) {
			s.mark(rule.Category, rule.Evidence, rule.Severity)
		}
	}
}

// runCommandRules 对原始命令文本执行仅限声明类扫描的规则（如 export 凭据赋值）。
func runCommandRules(command string, s *sets) {
	for _, rule := range registry {
		if rule.MatchCommand != nil && rule.MatchCommand(command) {
			s.mark(rule.Category, rule.Evidence, rule.Severity)
		}
	}
}

// EvidenceCodes 返回登记表全部证据码（排序去重），供语料测试核对覆盖。
func EvidenceCodes() []string {
	seen := map[string]bool{}
	for _, rule := range registry {
		seen[rule.Evidence] = true
	}
	return sortedKeys(seen)
}
