package expr

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/cel-go/common/types"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/list"
)

// 运行预算（规格 3.5）：单条规则求值 10ms、CEL cost limit 10000。
// program 缓存按 (version_id, source_sha256) 组织，超过上限整体重置。
const (
	defaultEvalTimeout             = 10 * time.Millisecond
	defaultCostLimit               = 10000
	defaultInterruptCheckFrequency = 100
	defaultProgramCacheEntries     = 1024
)

// File 是 files 宿主字段的元素（规格 3.1）：操作、规范化主路径与全部可
// 匹配形态。
type File struct {
	Op    string
	Path  string
	Paths []string
}

// Activation 是一次 Tool Call 的宿主事实装配，字段与 CEL 声明一一对应。
type Activation struct {
	Tool   string
	Model  string
	Result string
	Args   map[string][]string
	Skills []string
	Files  []File
}

// BuildActivation 用现有提取器装配宿主字段。复杂 shell 由提取器整段放弃，
// 表达式不自行再解析。
func BuildActivation(tool, model, result string, arguments []byte, workingDirectory string) Activation {
	args := map[string][]string{}
	for _, leaf := range list.ArgLeaves(arguments) {
		args[leaf.Path] = append(args[leaf.Path], leaf.Value)
	}
	files := make([]File, 0)
	for _, fact := range list.ExtractFileFacts(tool, arguments, workingDirectory) {
		files = append(files, File{Op: string(fact.Op), Path: fact.Path, Paths: fact.Paths})
	}
	return Activation{
		Tool:   tool,
		Model:  model,
		Result: result,
		Args:   args,
		Skills: list.ExtractSkills(tool, arguments),
		Files:  files,
	}
}

// activation 把宿主事实转成 CEL 求值变量。
func (a Activation) activation() map[string]any {
	files := make([]map[string]any, 0, len(a.Files))
	for _, file := range a.Files {
		paths := file.Paths
		if paths == nil {
			paths = []string{}
		}
		files = append(files, map[string]any{"op": file.Op, "path": file.Path, "paths": paths})
	}
	args := a.Args
	if args == nil {
		args = map[string][]string{}
	}
	skills := a.Skills
	if skills == nil {
		skills = []string{}
	}
	return map[string]any{
		"tool":   a.Tool,
		"model":  a.Model,
		"args":   args,
		"result": a.Result,
		"skills": skills,
		"files":  files,
	}
}

// cacheKey 是 program 缓存键：版本行主键 + 源码哈希。
type cacheKey struct {
	versionID string
	sha256    string
}

var (
	cacheMu sync.Mutex
	cache   = map[cacheKey][]*RuleProgram{}
)

// LookupOrCompile 返回一个版本的已编译规则组；缓存未命中时用版本内源码
// 重编译。编译失败是数据损坏或版本漂移，按 expression_invalid 失败。
func LookupOrCompile(versionID, sha256 string, rules []domain.ExpressionRule) ([]*RuleProgram, error) {
	key := cacheKey{versionID: versionID, sha256: sha256}
	cacheMu.Lock()
	cached, ok := cache[key]
	cacheMu.Unlock()
	if ok {
		return cached, nil
	}
	programs := make([]*RuleProgram, 0, len(rules))
	var total int
	for _, rule := range rules {
		program, err := Compile(rule)
		if err != nil {
			return nil, err
		}
		total += program.SizeBytes()
		programs = append(programs, program)
	}
	if total > MaxProgramBytes {
		return nil, fmt.Errorf("%w: program size %d exceeds %d", domain.ErrorCodeError{Code: domain.ErrExpressionLimitExceeded}, total, MaxProgramBytes)
	}
	cacheMu.Lock()
	if len(cache) >= defaultProgramCacheEntries {
		cache = map[cacheKey][]*RuleProgram{}
	}
	cache[key] = programs
	cacheMu.Unlock()
	return programs, nil
}

// ValidateRules 是发布期校验：逐条编译并检查 AST 总量上限。
func ValidateRules(rules []domain.ExpressionRule) error {
	var total int
	for _, rule := range rules {
		program, err := Compile(rule)
		if err != nil {
			return err
		}
		total += program.SizeBytes()
		if total > MaxProgramBytes {
			return fmt.Errorf("%w: program size %d exceeds %d", domain.ErrorCodeError{Code: domain.ErrExpressionLimitExceeded}, total, MaxProgramBytes)
		}
	}
	return nil
}

// EvaluatePolicy 按组内顺序求值规则并按 combiner 折叠（规格 3.6）。
// 返回命中与否、命中规则 key（evidence）与失败错误码（成功为空）。
//   - any：顺序求值，首个 true 即命中；证据覆盖所有已求值为 true 的规则。
//   - all：全部为 true 才命中；出现 false 即未命中，不再写证据。
//   - 任一规则超时 / cost 超限 → expression_budget_exceeded；其余运行错误
//     → expression_invalid。整条策略失败，不返回部分命中。
func EvaluatePolicy(programs []*RuleProgram, combiner domain.ExpressionCombiner, act Activation) (bool, []string, string) {
	var hits []string
	for _, program := range programs {
		result, err := evalRule(program, act)
		if err != nil {
			return false, nil, budgetOrInvalid(err)
		}
		if !result {
			if combiner == domain.ExpressionCombinerAll {
				return false, nil, ""
			}
			continue
		}
		hits = append(hits, program.Key)
		if combiner == domain.ExpressionCombinerAny {
			return true, hits, ""
		}
	}
	if combiner == domain.ExpressionCombinerAll {
		return true, hits, ""
	}
	return false, nil, ""
}

// evalRule 求值单条规则：10ms 超时 + cost limit，结果必须是布尔。
func evalRule(program *RuleProgram, act Activation) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultEvalTimeout)
	defer cancel()
	out, _, err := program.prg.ContextEval(ctx, act.activation())
	if err != nil {
		return false, err
	}
	if out == types.True {
		return true, nil
	}
	if out == types.False {
		return false, nil
	}
	return false, fmt.Errorf("rule %q did not evaluate to bool", program.Key)
}

// budgetOrInvalid 把运行期错误折叠成稳定错误码：超时与 cost 超限归
// expression_budget_exceeded，其余归 expression_invalid。
func budgetOrInvalid(err error) string {
	if errors.Is(err, context.DeadlineExceeded) ||
		strings.Contains(err.Error(), "operation cancelled") ||
		strings.Contains(err.Error(), "cost limit") {
		return domain.ErrExpressionBudgetExceeded
	}
	return domain.ErrExpressionInvalid
}
