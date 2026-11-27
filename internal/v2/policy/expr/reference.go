package expr

import "strings"

// LanguageReference 是 expr-v1 的编写参考，Web 管理页语法弹窗与 MCP
// audit_expression_help 工具共用这一份事实源：字段、算子与函数和本包
// newEnv/walkReject 强制的能力一一对应，改语言收紧时同步改这里，并由
// reference_test.go 守卫覆盖完整性。lang 为空或未知时返回中文；en* 返回英文。

// ReferenceItem 是一个可参考条目：名称（或签名）、类型/类别、含义与备注。
type ReferenceItem struct {
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Note  string `json:"note"`
	Usage string `json:"usage,omitempty"`
}

// ReferenceExample 是一条正误示例：ok=false 时必须带改写说明。
type ReferenceExample struct {
	Ok     bool   `json:"ok"`
	Source string `json:"source"`
	Note   string `json:"note"`
}

type referenceDef struct {
	Name  string
	Type  string
	Kind  string
	Usage string
}

type referenceText struct {
	Summary           string
	FieldNotes        map[string]string
	FileFieldNotes    map[string]string
	OperatorKinds     map[string]string
	OperatorNotes     map[string]string
	StringMethodNotes map[string]string
	FunctionNames     map[string]string
	FunctionNotes     map[string]string
	Bans              []string
	Limits            []string
	ExampleNotes      map[string]string
}

var referenceFields = []referenceDef{
	{Name: "tool", Type: "string", Usage: `tool == "bash"`},
	{Name: "model", Type: "string", Usage: `model == "untrusted-model"`},
	{Name: "args", Type: "map<string, list<string>>", Usage: `arg("$.command")`},
	{Name: "result", Type: "string", Usage: `result.contains("password")`},
	{Name: "skills", Type: "list<string>", Usage: `"webfetch" in skills`},
	{Name: "files", Type: "list<file>", Usage: `files[0].path.startsWith("/secrets/")`},
}

var referenceFileFields = []referenceDef{
	{Name: "op", Type: "string"},
	{Name: "path", Type: "string", Usage: `files[0].path == "/etc/passwd"`},
	{Name: "paths", Type: "list<string>"},
}

var referenceOperators = []referenceDef{
	{Name: "==  !=", Kind: "operatorCompare", Usage: `tool == "bash"`},
	{Name: "<  <=  >  >=", Kind: "operatorCompare", Usage: `arg("$.command").size() > 0`},
	{Name: "&&  ||  !", Kind: "operatorBoolean", Usage: `tool == "bash" && file_op("write")`},
	{Name: "in", Kind: "operatorMembership", Usage: `"bash" in [tool]`},
	{Name: "size()", Kind: "operatorCollection", Usage: `skills.size() > 0`},
	{Name: "[ ]", Kind: "operatorIndex", Usage: `files[0].path`},
}

var referenceStringMethods = []referenceDef{
	{Name: "contains", Usage: `result.contains("BEGIN PRIVATE KEY")`},
	{Name: "startsWith", Usage: `files[0].path.startsWith("/secrets/")`},
	{Name: "endsWith", Usage: `files[0].path.endsWith(".pem")`},
	{Name: "matches", Usage: `files[0].path.matches("^/secrets(/|$)")`},
}

var referenceFunctions = []referenceDef{
	{
		Name:  `arg("$.路径")`,
		Type:  "arg(string) -> list<string>",
		Usage: `arg("$.command").size() > 0 && arg("$.command")[0].contains("curl")`,
	},
	{
		Name:  `file_op("操作")`,
		Type:  "file_op(string) -> bool",
		Usage: `file_op("write")`,
	},
}

var referenceExamples = []struct {
	Ok     bool
	Source string
}{
	{Ok: true, Source: `tool == "bash" && file_op("write") && files[0].path.startsWith("/secrets/")`},
	{Ok: true, Source: `arg("$.command").size() > 0 && arg("$.command")[0].contains("curl")`},
	{Ok: true, Source: `"bash" in [tool] || model == "untrusted-model"`},
	{Ok: false, Source: `arg("$.command").exists(c, c.contains("curl"))`},
	{Ok: false, Source: `file.path.startsWith("/secrets/")`},
}

var referenceZH = referenceText{
	Summary: "条件策略规则是 CEL 表达式，必须返回 bool。只读本次调用的字段，效果由策略的黑/白名单决定；" +
		"组合方式 any（任一规则命中）或 all（全部命中）。",
	FieldNotes: map[string]string{
		"tool":   "本次调用的工具名，如 bash / read / edit",
		"model":  "调用使用的大模型标识",
		"args":   "工具参数里的全部字符串叶子，键是 JSON path（形如 $.command）；不直接取值，用 arg() 函数",
		"result": "工具返回正文",
		"skills": "本次调用涉及的 skill 名（已去重）",
		"files":  "提取出的文件事实列表；file 是对象，必须先按下标取元素再读字段",
	},
	FileFieldNotes: map[string]string{
		"op":    "操作类型：read / create / write / modify / delete / move / copy / list / search / permission",
		"path":  "规范化主路径",
		"paths": "全部可匹配形态（含无工作目录时的相对形态）",
	},
	OperatorKinds: map[string]string{
		"==  !=":       "比较",
		"<  <=  >  >=": "比较",
		"&&  ||  !":    "布尔",
		"in":           "成员",
		"size()":       "集合",
		"[ ]":          "下标",
	},
	OperatorNotes: map[string]string{
		"==  !=":       "字符串/布尔相等比较",
		"<  <=  >  >=": "仅整数比较（如 size() 的结果）",
		"&&  ||  !":    "与 / 或 / 非",
		"in":           "元素在 list 中，或键在 map 中",
		"size()":       "list 或 map 的大小；常配合 arg() 判空",
		"[ ]":          "list 按下标、map 按键取元素",
	},
	StringMethodNotes: map[string]string{
		"contains":   "包含子串",
		"startsWith": "前缀匹配",
		"endsWith":   "后缀匹配",
		"matches":    "正则匹配；模式必须是字符串字面量，禁止拼接或变量构造",
	},
	FunctionNames: map[string]string{
		`arg("$.路径")`:   `arg("$.路径")`,
		`file_op("操作")`: `file_op("操作")`,
	},
	FunctionNotes: map[string]string{
		`arg("$.路径")`:   "取 args 中该 JSON path 的全部字符串值；键不存在返回空 list（用 size() > 0 判空，不会报错）。路径必须是字符串字面量。",
		`file_op("操作")`: "files 中是否存在该操作；参数必须是操作字面量之一（read/create/write/modify/delete/move/copy/list/search/permission）。",
	},
	Bans: []string{
		"宏：has / exists / all / exists_one / filter / map（要判「任一」用 size() + 显式下标）",
		"三元表达式 ?:",
		"算术与拼接：+ - * / %（含字符串、列表拼接）",
		"类型转换、dyn、comprehension、消息构造",
		"除 arg / file_op 以外的函数，包括 list()（名单与条件策略互不调用）",
		"matches / arg / file_op 的参数不是字符串字面量",
		"结果类型不是 bool 的表达式",
		"字段以外的标识符；file.path 直接访问（file 是列表，必须 files[0].path）",
	},
	Limits: []string{
		"单策略规则 1–50 条",
		"单条 source 1–8192 字节，description ≤256 字节",
		"规则 key：^[a-z][a-z0-9_-]{0,63}$，组内唯一",
		"单次求值 10 ms、CEL cost 10000；超限该策略判 failed",
		"复杂 shell（重定向、变量、通配、命令替换）由提取器整段放弃，表达式看不到这些路径",
	},
	ExampleNotes: map[string]string{
		`tool == "bash" && file_op("write") && files[0].path.startsWith("/secrets/")`: "bash 写敏感路径：工具 + 文件操作 + 路径前缀组合",
		`arg("$.command").size() > 0 && arg("$.command")[0].contains("curl")`:         "命令包含 curl：先 size() 判空再取下标，键不存在也安全",
		`"bash" in [tool] || model == "untrusted-model"`:                              "in 成员判断与 || 组合",
		`arg("$.command").exists(c, c.contains("curl"))`:                              "exists 宏被禁；改写为 size() > 0 && [0].contains(...)（上一条）",
		`file.path.startsWith("/secrets/")`:                                           "file 是列表不是对象；改写为 files[0].path.startsWith(\"/secrets/\")",
	},
}

var referenceEN = referenceText{
	Summary: "Expression policy rules are CEL expressions that must return bool. They read fields of the current call only; " +
		"the policy's list type decides the effect. Rules combine with any (one hit) or all (every rule hits).",
	FieldNotes: map[string]string{
		"tool":   "Tool name for this call, e.g. bash / read / edit",
		"model":  "Model identifier used by the call",
		"args":   "All string leaves in the tool arguments; keys are JSON paths (e.g. $.command). Read them through arg(), not directly.",
		"result": "Tool response body",
		"skills": "Skill names involved in this call (deduplicated)",
		"files":  "Extracted file facts. file is an object: take an element by index before reading fields.",
	},
	FileFieldNotes: map[string]string{
		"op":    "Operation type: read / create / write / modify / delete / move / copy / list / search / permission",
		"path":  "Normalized primary path",
		"paths": "All matchable forms (including relative forms when no working directory is known)",
	},
	OperatorKinds: map[string]string{
		"==  !=":       "Comparison",
		"<  <=  >  >=": "Comparison",
		"&&  ||  !":    "Boolean",
		"in":           "Membership",
		"size()":       "Collection",
		"[ ]":          "Index",
	},
	OperatorNotes: map[string]string{
		"==  !=":       "String/boolean equality",
		"<  <=  >  >=": "Integer comparison only (e.g. the result of size())",
		"&&  ||  !":    "And / or / not",
		"in":           "Element in a list, or key in a map",
		"size()":       "Size of a list or map; often used with arg() to test emptiness",
		"[ ]":          "List by index or map by key",
	},
	StringMethodNotes: map[string]string{
		"contains":   "Contains a substring",
		"startsWith": "Prefix match",
		"endsWith":   "Suffix match",
		"matches":    "Regular expression match; the pattern must be a string literal, no concatenation or variables",
	},
	FunctionNames: map[string]string{
		`arg("$.路径")`:   `arg("$.path")`,
		`file_op("操作")`: `file_op("operation")`,
	},
	FunctionNotes: map[string]string{
		`arg("$.路径")`:   "Return every string value at that JSON path in args; a missing key returns an empty list (test with size() > 0, no error). The path must be a string literal.",
		`file_op("操作")`: "Whether files contains that operation; the argument must be one of the operation literals (read/create/write/modify/delete/move/copy/list/search/permission).",
	},
	Bans: []string{
		"Macros: has / exists / all / exists_one / filter / map (use size() + an explicit index for \"any\")",
		"Ternary ?:",
		"Arithmetic and concatenation: + - * / % (including string and list concatenation)",
		"Type conversion, dyn, comprehension, message construction",
		"Functions other than arg / file_op, including list() (list policies and expression policies never call each other)",
		"Non-literal arguments to matches / arg / file_op",
		"Expressions whose result type is not bool",
		"Identifiers other than the fields; accessing file.path directly (file is a list, use files[0].path)",
	},
	Limits: []string{
		"1–50 rules per policy",
		"Each source is 1–8192 bytes; description ≤256 bytes",
		"Rule key: ^[a-z][a-z0-9_-]{0,63}$, unique within the policy",
		"10 ms and CEL cost 10000 per evaluation; a policy that exceeds this is marked failed",
		"Complex shell (redirection, variables, globbing, command substitution) is abandoned by the extractor as a whole; expressions never see those paths",
	},
	ExampleNotes: map[string]string{
		`tool == "bash" && file_op("write") && files[0].path.startsWith("/secrets/")`: "bash writing a sensitive path: tool + file operation + path prefix",
		`arg("$.command").size() > 0 && arg("$.command")[0].contains("curl")`:         "Command contains curl: check size() before indexing, safe when the key is absent",
		`"bash" in [tool] || model == "untrusted-model"`:                              "in membership and || combination",
		`arg("$.command").exists(c, c.contains("curl"))`:                              "exists macro is banned; rewrite as size() > 0 && [0].contains(...) (previous example)",
		`file.path.startsWith("/secrets/")`:                                           "file is a list, not an object; rewrite as files[0].path.startsWith(\"/secrets/\")",
	},
}

// LanguageReference 返回 expr-v1 完整参考。字段分组与弹窗分区一一对应。
// 可选 lang：zh* 返回中文（默认），en* 返回英文。
func LanguageReference(lang ...string) map[string]any {
	text := referenceZH
	if len(lang) > 0 && strings.HasPrefix(strings.ToLower(lang[0]), "en") {
		text = referenceEN
	}
	return buildReference(text)
}

func buildReference(text referenceText) map[string]any {
	fields := make([]ReferenceItem, 0, len(referenceFields))
	for _, def := range referenceFields {
		fields = append(fields, ReferenceItem{Name: def.Name, Type: def.Type, Note: text.FieldNotes[def.Name], Usage: def.Usage})
	}
	fileFields := make([]ReferenceItem, 0, len(referenceFileFields))
	for _, def := range referenceFileFields {
		fileFields = append(fileFields, ReferenceItem{Name: def.Name, Type: def.Type, Note: text.FileFieldNotes[def.Name], Usage: def.Usage})
	}
	operators := make([]ReferenceItem, 0, len(referenceOperators))
	for _, def := range referenceOperators {
		operators = append(operators, ReferenceItem{
			Name:  def.Name,
			Kind:  text.OperatorKinds[def.Kind],
			Note:  text.OperatorNotes[def.Name],
			Usage: def.Usage,
		})
	}
	stringMethods := make([]ReferenceItem, 0, len(referenceStringMethods))
	for _, def := range referenceStringMethods {
		stringMethods = append(stringMethods, ReferenceItem{Name: def.Name, Note: text.StringMethodNotes[def.Name], Usage: def.Usage})
	}
	functions := make([]ReferenceItem, 0, len(referenceFunctions))
	for _, def := range referenceFunctions {
		name := def.Name
		if display := text.FunctionNames[def.Name]; display != "" {
			name = display
		}
		functions = append(functions, ReferenceItem{Name: name, Type: def.Type, Note: text.FunctionNotes[def.Name], Usage: def.Usage})
	}
	examples := make([]ReferenceExample, 0, len(referenceExamples))
	for _, def := range referenceExamples {
		examples = append(examples, ReferenceExample{Ok: def.Ok, Source: def.Source, Note: text.ExampleNotes[def.Source]})
	}
	return map[string]any{
		"language":       "expr-v1",
		"summary":        text.Summary,
		"fields":         fields,
		"file_fields":    fileFields,
		"operators":      operators,
		"string_methods": stringMethods,
		"functions":      functions,
		"bans":           text.Bans,
		"limits":         text.Limits,
		"examples":       examples,
	}
}
