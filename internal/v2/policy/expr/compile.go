package expr

import (
	"fmt"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	exprpb "google.golang.org/genproto/googleapis/api/expr/v1alpha1"
	"google.golang.org/protobuf/proto"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// MaxProgramBytes 是单策略全部规则 checked AST 序列化大小之和的上限（256 KiB）。
const MaxProgramBytes = 256 << 10

// RuleProgram 是一条规则编译后的可执行形态：checked AST 与按预算参数化
// 的 program。program 并发安全，可跨 goroutine 复用。
type RuleProgram struct {
	Key    string
	Source string
	ast    cel.Ast
	prg    cel.Program
}

// exprV1Env 是进程级共享环境。expr-v1 的声明集语言级固定，env 不可变且
// Parse/Check/Program 并发安全，因此进程内只构造一次；env 构造（标准库
// 子集、函数表、checker）是显性 CPU 成本，逐规则重建既慢又无收益。
var exprV1Env = sync.OnceValues(newEnv)

// Compile 把一条规则编译为可执行 program：解析（含宏展开与常量校验）、
// AST 走查（files 字段白名单、matches 常量模式、保留名拒绝）、类型检查
// 为 bool。任何一步失败返回 expression_invalid。
func Compile(rule domain.ExpressionRule) (*RuleProgram, error) {
	env, err := exprV1Env()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", domain.ErrorCodeError{Code: domain.ErrExpressionInvalid}, err)
	}
	parsed, issues := env.Parse(rule.Source)
	if issues != nil && issues.Err() != nil {
		return nil, invalid(fmt.Errorf("parse: %s", issues.Err()))
	}
	parsedProto, err := cel.AstToParsedExpr(parsed)
	if err != nil {
		return nil, invalid(err)
	}
	if err := walkReject(parsedProto.GetExpr()); err != nil {
		return nil, err
	}
	checked, issues := env.Check(parsed)
	if issues != nil && issues.Err() != nil {
		return nil, invalid(fmt.Errorf("check: %s", issues.Err()))
	}
	if checked.OutputType() != types.BoolType {
		return nil, invalid(fmt.Errorf("result type must be bool, got %s", checked.OutputType()))
	}
	program, err := env.Program(checked, programOptions()...)
	if err != nil {
		return nil, invalid(err)
	}
	return &RuleProgram{Key: rule.Key, Source: rule.Source, ast: *checked, prg: program}, nil
}

// SizeBytes 返回 checked AST 的 protobuf 序列化字节数，用于单策略总量限额。
func (p *RuleProgram) SizeBytes() int {
	checked, err := cel.AstToCheckedExpr(&p.ast)
	if err != nil {
		return 0
	}
	return proto.Size(checked)
}

// invalid 把任意编译失败折叠成 expression_invalid。
func invalid(err error) error {
	return fmt.Errorf("%w: %s", domain.ErrorCodeError{Code: domain.ErrExpressionInvalid}, err)
}

// programOptions 是运行预算：cost limit 10000（规格 3.5），加上周期性
// 中断检查以便超时尽快返回。求值时限在 Eval 侧用 context 控制。
func programOptions() []cel.ProgramOption {
	return []cel.ProgramOption{
		cel.CostLimit(defaultCostLimit),
		cel.InterruptCheckFrequency(defaultInterruptCheckFrequency),
	}
}

// walkReject 对解析后的 AST 做发布期拒绝（规格 3.4）。宏已由环境关闭，
// 这里兜底拒绝 comprehension/test-only 选择，并强制 files 字段白名单与
// matches 常量模式。
func walkReject(expr *exprpb.Expr) error {
	switch node := expr.ExprKind.(type) {
	case *exprpb.Expr_ConstExpr:
		return nil
	case *exprpb.Expr_IdentExpr:
		return nil
	case *exprpb.Expr_SelectExpr:
		selectExpr := node.SelectExpr
		if selectExpr.TestOnly {
			return invalid(fmt.Errorf("has() is not allowed"))
		}
		if rootIdentifier(selectExpr.Operand) == "files" && !fileObjectFields[selectExpr.Field] {
			return invalid(fmt.Errorf("files element only allows fields op/path/paths, got %q", selectExpr.Field))
		}
		return walkReject(selectExpr.Operand)
	case *exprpb.Expr_CallExpr:
		call := node.CallExpr
		// __arg / __fileop 是 arg()/file_op() 宏展开后的内部调用，语义纯净
		// 且已被类型检查收敛；其余 __ 前缀保留名一律拒绝。
		if strings.HasPrefix(call.Function, "__") &&
			call.Function != internalArgFunc && call.Function != internalFileOpFunc {
			return invalid(fmt.Errorf("reserved function %q", call.Function))
		}
		if call.Function == "matches" {
			if len(call.Args) != 1 || !isStringLiteral(call.Args[0]) {
				return invalid(fmt.Errorf("matches() pattern must be a string literal"))
			}
		}
		if call.Target != nil {
			if err := walkReject(call.Target); err != nil {
				return err
			}
		}
		for _, arg := range call.Args {
			if err := walkReject(arg); err != nil {
				return err
			}
		}
		return nil
	case *exprpb.Expr_ListExpr:
		for _, element := range node.ListExpr.Elements {
			if err := walkReject(element); err != nil {
				return err
			}
		}
		return nil
	case *exprpb.Expr_StructExpr:
		// v1alpha1 里 map 字面量与消息构造共用 CreateStruct：MessageName
		// 为空是 map 字面量，非空是消息构造（禁止）。
		create := node.StructExpr
		if create.MessageName != "" {
			return invalid(fmt.Errorf("message construction is not allowed"))
		}
		for _, entry := range create.Entries {
			// 字段 key（消息构造）已被 MessageName 检查拒绝；map 字面量条目
			// 的 key 一定是表达式。
			if key := entry.GetMapKey(); key != nil {
				if err := walkReject(key); err != nil {
					return err
				}
			}
			if err := walkReject(entry.GetValue()); err != nil {
				return err
			}
		}
		return nil
	case *exprpb.Expr_ComprehensionExpr:
		return invalid(fmt.Errorf("macros (has/exists/all/exists_one/map/filter) are not allowed"))
	default:
		return invalid(fmt.Errorf("unsupported expression kind"))
	}
}

// rootIdentifier 返回表达式链最左侧的标识符；ident/select/下标链可穿透，
// 其余返回空。
func rootIdentifier(expr *exprpb.Expr) string {
	switch node := expr.ExprKind.(type) {
	case *exprpb.Expr_IdentExpr:
		return node.IdentExpr.Name
	case *exprpb.Expr_SelectExpr:
		return rootIdentifier(node.SelectExpr.Operand)
	case *exprpb.Expr_CallExpr:
		if node.CallExpr.Function == "_[_]" && len(node.CallExpr.Args) > 0 {
			return rootIdentifier(node.CallExpr.Args[0])
		}
		return ""
	default:
		return ""
	}
}

// isStringLiteral 报告表达式是否是字符串常量。
func isStringLiteral(expr *exprpb.Expr) bool {
	constExpr, ok := expr.ExprKind.(*exprpb.Expr_ConstExpr)
	if !ok {
		return false
	}
	_, ok = constExpr.ConstExpr.ConstantKind.(*exprpb.Constant_StringValue)
	return ok
}
