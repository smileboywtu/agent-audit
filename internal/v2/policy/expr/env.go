// Package expr 实现条件表达式策略语言 expr-v1（规格 docs/v2.0/19-expression-policy.md）。
//
// 语言基座是 CEL（cel-go），但环境按规格第 3 节收窄：
//   - 宿主字段只有 tool/model/args/result/skills/files 六个；
//   - 标准库经 StdLibSubset 白名单装载（比较、in、size(list|map)、四个字符串
//     方法），宏全部关闭，不存在 has/exists/all/exists_one/map/filter；
//   - arg()/file_op() 是发布期展开的宏，展开为对 __arg(args,p) /
//     __fileop(files,op) 的纯函数调用，参数必须是编译期常量；
//   - files 元素为 dyn，仅允许字段选择 op/path/paths（AST 走查强制）。
//
// 源码是唯一真相：编译产物（checked AST + program）只按
// (version_id, source_sha256) 进程内缓存，不持久化。
package expr

import (
	"fmt"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common"
	celast "github.com/google/cel-go/common/ast"
	celenv "github.com/google/cel-go/common/env"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	celparser "github.com/google/cel-go/parser"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// fileObjectFields 是 files 元素允许读取的字段封闭集合。
var fileObjectFields = map[string]bool{"op": true, "path": true, "paths": true}

// __arg / __fileop 是宏展开后的内部函数名；用户源码里出现 __ 前缀调用
// 会被 AST 走查拒绝。
const (
	internalArgFunc    = "__arg"
	internalFileOpFunc = "__fileop"
)

// newEnv 构造 expr-v1 的封闭 CEL 环境。标准库只进白名单函数；文件对象
// 元素用 dyn 承载，字段访问由 AST 走查收敛到 fileObjectFields。
func newEnv() (*cel.Env, error) {
	subset := celenv.NewLibrarySubset().SetDisableMacros(true)
	subset.AddIncludedFunctions(
		&celenv.Function{Name: "_==_"},
		&celenv.Function{Name: "_!=_"},
		&celenv.Function{Name: "_&&_"},
		&celenv.Function{Name: "_||_"},
		&celenv.Function{Name: "!_"},
		&celenv.Function{Name: "_<_", Overloads: []*celenv.Overload{{ID: "less_int64"}}},
		&celenv.Function{Name: "_<=_", Overloads: []*celenv.Overload{{ID: "less_equals_int64"}}},
		&celenv.Function{Name: "_>_", Overloads: []*celenv.Overload{{ID: "greater_int64"}}},
		&celenv.Function{Name: "_>=_", Overloads: []*celenv.Overload{{ID: "greater_equals_int64"}}},
		&celenv.Function{Name: "@in", Overloads: []*celenv.Overload{{ID: "in_list"}, {ID: "in_map"}}},
		&celenv.Function{Name: "_[_]", Overloads: []*celenv.Overload{{ID: "index_list"}, {ID: "index_map"}}},
		&celenv.Function{Name: "size", Overloads: []*celenv.Overload{
			{ID: "size_list"}, {ID: "size_map"}, {ID: "list_size"}, {ID: "map_size"},
		}},
		&celenv.Function{Name: "contains", Overloads: []*celenv.Overload{{ID: "contains_string"}}},
		&celenv.Function{Name: "startsWith", Overloads: []*celenv.Overload{{ID: "starts_with_string"}}},
		&celenv.Function{Name: "endsWith", Overloads: []*celenv.Overload{{ID: "ends_with_string"}}},
		&celenv.Function{Name: "matches", Overloads: []*celenv.Overload{{ID: "matches_string"}}},
	)
	return cel.NewCustomEnv(
		cel.StdLib(cel.StdLibSubset(subset)),
		cel.Macros(argMacro(), fileOpMacro()),
		cel.Variable("tool", cel.StringType),
		cel.Variable("model", cel.StringType),
		cel.Variable("args", cel.MapType(cel.StringType, cel.ListType(cel.StringType))),
		cel.Variable("result", cel.StringType),
		cel.Variable("skills", cel.ListType(cel.StringType)),
		cel.Variable("files", cel.ListType(cel.DynType)),
		cel.Function(internalArgFunc,
			cel.Overload(internalArgFunc,
				[]*cel.Type{cel.MapType(cel.StringType, cel.ListType(cel.StringType)), cel.StringType},
				cel.ListType(cel.StringType),
				cel.BinaryBinding(argBinding))),
		cel.Function(internalFileOpFunc,
			cel.Overload(internalFileOpFunc,
				[]*cel.Type{cel.ListType(cel.DynType), cel.StringType},
				cel.BoolType,
				cel.BinaryBinding(fileOpBinding))),
	)
}

// argMacro 把 arg("$.x") 展开为 __arg(args, "$.x")。参数必须是形如 $...
// 的字符串字面量；非常量在发布期直接报错，不留给运行时。
func argMacro() cel.Macro {
	return cel.GlobalMacro("arg", 1, func(eh celparser.ExprHelper, _ celast.Expr, args []celast.Expr) (celast.Expr, *common.Error) {
		value, ok := literalString(args[0])
		if !ok {
			return nil, eh.NewError(args[0].ID(), "arg() path must be a string literal")
		}
		if !strings.HasPrefix(value, "$") {
			return nil, eh.NewError(args[0].ID(), `arg() path must look like "$.command"`)
		}
		return eh.NewCall(internalArgFunc, eh.NewIdent("args"), args[0]), nil
	})
}

// fileOpMacro 把 file_op("write") 展开为 __fileop(files, "write")。参数必须
// 是第 3.1 节操作字面量之一。
func fileOpMacro() cel.Macro {
	return cel.GlobalMacro("file_op", 1, func(eh celparser.ExprHelper, _ celast.Expr, args []celast.Expr) (celast.Expr, *common.Error) {
		value, ok := literalString(args[0])
		if !ok {
			return nil, eh.NewError(args[0].ID(), "file_op() argument must be a string literal")
		}
		if !domain.FileOperation(value).Valid() {
			return nil, eh.NewError(args[0].ID(), fmt.Sprintf("file_op() argument must be one of %q", fileOperations()))
		}
		return eh.NewCall(internalFileOpFunc, eh.NewIdent("files"), args[0]), nil
	})
}

// fileOperations 返回合法操作字面量集合，用于错误消息。
func fileOperations() []string {
	ops := make([]string, 0, len(fileOpSet))
	for op := range fileOpSet {
		ops = append(ops, op)
	}
	return ops
}

var fileOpSet = map[string]bool{
	string(domain.FileOpRead):       true,
	string(domain.FileOpCreate):     true,
	string(domain.FileOpWrite):      true,
	string(domain.FileOpModify):     true,
	string(domain.FileOpDelete):     true,
	string(domain.FileOpMove):       true,
	string(domain.FileOpCopy):       true,
	string(domain.FileOpList):       true,
	string(domain.FileOpSearch):     true,
	string(domain.FileOpPermission): true,
}

// literalString 报告表达式是否是字符串字面量并返回其值。
func literalString(expr celast.Expr) (string, bool) {
	if expr == nil || expr.Kind() != celast.LiteralKind {
		return "", false
	}
	value, ok := expr.AsLiteral().Value().(string)
	return value, ok
}

// argBinding 实现 __arg(args, path)：取 args[path]，缺键返回空 list
// （规格 3.3：没有则空 list），永不让缺键升级成求值错误。
func argBinding(lhs, rhs ref.Val) ref.Val {
	mapper, ok := lhs.(traits.Mapper)
	if !ok {
		return types.MaybeNoSuchOverloadErr(lhs)
	}
	found, ok := mapper.Find(rhs)
	if !ok {
		return types.DefaultTypeAdapter.NativeToValue([]string{})
	}
	return found
}

// fileOpBinding 实现 __fileop(files, op)：files 中是否存在该操作。
func fileOpBinding(lhs, rhs ref.Val) ref.Val {
	list, ok := lhs.(traits.Lister)
	if !ok {
		return types.MaybeNoSuchOverloadErr(lhs)
	}
	op, ok := rhs.(types.String)
	if !ok {
		return types.MaybeNoSuchOverloadErr(rhs)
	}
	size, ok := list.Size().(types.Int)
	if !ok {
		return types.MaybeNoSuchOverloadErr(lhs)
	}
	for i := types.Int(0); i < size; i++ {
		element := list.Get(i)
		mapper, ok := element.(traits.Mapper)
		if !ok {
			continue
		}
		value, found := mapper.Find(types.String("op"))
		if !found {
			continue
		}
		if candidate, ok := value.(types.String); ok && candidate == op {
			return types.True
		}
	}
	return types.False
}
