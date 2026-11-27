package mcp

// 名单策略与条件表达式策略的管理工具面：策略创建/编辑/归档与全局、接入点
// 绑定。工具只做 app.Service 的参数翻译，校验、乐观锁与管理审计全部留在
// 后端（actor 固定 "mcp"，与 HTTP 面 "web" 区分）。刻意不提供删除类工具：
// 策略下线走 archive（保留历史与版本），接入点解绑走 mode=off（覆盖全局），
// 因此 MCP 无法触达 DELETE 语义。

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/expr"
)

// mcpActor 是管理审计里 MCP 写操作的固定 actor。
const mcpActor = "mcp"

func (s *Server) policyTools() []tool {
	list := []tool{
		{
			Name:        "audit_policy_list",
			Description: "列出名单策略及绑定概要（全局模式、接入点覆盖数）。写操作前先用本工具或 audit_policy_get 拿当前 revision。",
			Schema: object(map[string]any{
				"include_archived": boolProp("是否包含已归档策略，默认 false"),
			}),
			Run: s.policyList,
		},
		{
			Name:        "audit_policy_get",
			Description: "读取一个名单策略的定义、当前条目与（可选）版本历史。编辑前用它拿 expected_revision。",
			Schema: object(map[string]any{
				"policy_key":       stringProp("策略 key"),
				"include_versions": boolProp("是否附带版本历史（不含条目正文）"),
			}, "policy_key"),
			Run: s.policyGet,
		},
		{
			Name:        "audit_policy_create",
			Description: "创建用户名单策略并发布版本 1。policy_key 全局唯一，display_name 在用户策略间唯一；target_type 创建后不可改，需要变化时新建策略。",
			Schema: object(map[string]any{
				"policy_key":   stringProp("全局唯一 key，≤128 字符"),
				"display_name": stringProp("展示名，用户策略间唯一"),
				"description":  stringProp("用途描述，≤1024 字符"),
				"effect":       stringProp("allowlist 或 denylist"),
				"target_type":  stringProp("skill / tool / content / llm_model / file_operation，创建后不可改"),
				"source":       stringProp("仅 content 策略必填：arguments / body / both"),
				"entries":      entriesProp(),
			}, "policy_key", "display_name", "effect", "target_type", "entries"),
			Run: s.policyCreate,
		},
		{
			Name:        "audit_policy_update",
			Description: "编辑用户策略：display_name/description 留空保持不变；entries 提供时整表替换并发布新不可变版本。需要 expected_revision=当前 revision，冲突返回 revision_conflict，重读后重试。系统策略拒绝编辑（system_policy_protected / policy_not_editable）。",
			Schema: object(map[string]any{
				"policy_key":        stringProp("策略 key"),
				"display_name":      stringProp("新展示名，留空保持不变"),
				"description":       stringProp("新描述，留空保持不变"),
				"entries":           entriesProp(),
				"expected_revision": intProp("当前策略 revision，来自 audit_policy_get/list"),
			}, "policy_key", "expected_revision"),
			Run: s.policyUpdate,
		},
		{
			Name:        "audit_policy_archive",
			Description: "归档或恢复策略。MCP 没有删除工具：下线策略用本工具归档（保留历史与版本，不再进入挂载选择，现有有效绑定失效）。需要 expected_revision。",
			Schema: object(map[string]any{
				"policy_key":        stringProp("策略 key"),
				"status":            stringProp("archived 归档 / active 恢复"),
				"expected_revision": intProp("当前策略 revision"),
			}, "policy_key", "status", "expected_revision"),
			Run: s.policyArchive,
		},
		{
			Name:        "audit_binding_list",
			Description: "查看名单绑定现状。scope=global 列全局绑定；scope=ingress_point 需 agent+app，列该接入点的覆盖绑定（含显式 off）。挂载前用它拿绑定 expected_revision。",
			Schema: object(map[string]any{
				"scope": stringProp("global（默认）或 ingress_point"),
				"agent": stringProp("scope=ingress_point 时必填，agent_type 如 opencode / pi"),
				"app":   stringProp("scope=ingress_point 时必填，app_key"),
			}),
			Run: s.bindingList,
		},
		{
			Name:        "audit_binding_set",
			Description: "挂载或更新一条名单绑定。mode：off（不参与评估；接入点级 off 覆盖全局，即软解绑）/ shadow（只记录不阻断）/ enforce（命中即按策略效果处置）。绑定跟随策略当前版本：编辑发布新版本后自动生效，无需重设绑定。expected_revision：首次挂载传 0（该作用域必须尚无活跃绑定），更新传当前绑定 revision，冲突返回 revision_conflict。",
			Schema: object(map[string]any{
				"policy_key":        stringProp("策略 key"),
				"scope":             stringProp("global 或 ingress_point"),
				"agent":             stringProp("scope=ingress_point 时必填"),
				"app":               stringProp("scope=ingress_point 时必填"),
				"mode":              stringProp("off / shadow / enforce"),
				"expected_revision": intProp("首次挂载 0，否则当前绑定 revision"),
			}, "policy_key", "scope", "mode", "expected_revision"),
			Run: s.bindingSet,
		},
	}
	return append(list, s.expressionPolicyTools()...)
}

// expressionPolicyTools 是条件表达式策略（expr-v1）的管理工具面，语义与
// 名单工具对齐：编辑即发布不可变新版本、绑定跟随版本自动生效、下线走
// archive、无删除。
func (s *Server) expressionPolicyTools() []tool {
	return []tool{
		{
			Name: "audit_expression_help",
			Description: "expr-v1 表达式语言编写参考：宿主字段（tool/model/args/result/skills/files）、file 字段、允许的算子与字符串方法、arg()/file_op() 函数、禁止项、限额与正误示例。" +
				"编写或修改条件策略规则前先读它；与管理页语法弹窗、编译器强制的能力同源。",
			Schema: object(map[string]any{}),
			Run:    s.expressionHelp,
		},
		{
			Name:        "audit_expression_policy_list",
			Description: "列出条件表达式策略及绑定概要（全局模式、接入点覆盖数）。与名单策略并列进入评估，但规则是 CEL 表达式组。写操作前先用本工具或 audit_expression_policy_get 拿当前 revision。",
			Schema: object(map[string]any{
				"include_archived": boolProp("是否包含已归档策略，默认 false"),
			}),
			Run: s.expressionPolicyList,
		},
		{
			Name:        "audit_expression_policy_get",
			Description: "读取一个条件策略的定义、当前规则源码与（可选）版本历史。编辑前用它拿 expected_revision。",
			Schema: object(map[string]any{
				"policy_key":       stringProp("策略 key"),
				"include_versions": boolProp("是否附带版本历史（不含规则源码）"),
			}, "policy_key"),
			Run: s.expressionPolicyGet,
		},
		{
			Name:        "audit_expression_policy_create",
			Description: "创建用户条件策略并发布版本 1。policy_key 可省略（服务端按展示名生成）；display_name 在用户策略间唯一；effect 创建后不可改。规则是 CEL（expr-v1）表达式组，每条必须返回 bool：宿主字段只有 tool/model/args/result/skills/files，函数只有 arg(\"$.路径\") 与 file_op(\"操作\")，禁止宏（exists/has/all 等）、算术、三元、非常量 matches 模式。完整语言参考见 audit_expression_help。",
			Schema: object(map[string]any{
				"policy_key":   stringProp("可省略；省略时按展示名生成"),
				"display_name": stringProp("展示名，用户策略间唯一"),
				"description":  stringProp("用途描述，≤1024 字符"),
				"effect":       stringProp("allowlist 或 denylist，创建后不可改"),
				"combiner":     stringProp("any（任一规则命中，默认）或 all（全部命中）"),
				"rules":        expressionRulesProp(),
			}, "display_name", "effect", "rules"),
			Run: s.expressionPolicyCreate,
		},
		{
			Name:        "audit_expression_policy_update",
			Description: "编辑用户条件策略：display_name/description 留空保持不变；rules 提供时整组替换并发布新不可变版本（可同时换 combiner）。需要 expected_revision=当前 revision，冲突返回 revision_conflict，重读后重试。发布后绑定自动跟随新版本，无需重挂。",
			Schema: object(map[string]any{
				"policy_key":        stringProp("策略 key"),
				"display_name":      stringProp("新展示名，留空保持不变"),
				"description":       stringProp("新描述，留空保持不变"),
				"combiner":          stringProp("仅与 rules 同时提交时生效：any / all"),
				"rules":             expressionRulesProp(),
				"expected_revision": intProp("当前策略 revision，来自 audit_expression_policy_get/list"),
			}, "policy_key", "expected_revision"),
			Run: s.expressionPolicyUpdate,
		},
		{
			Name:        "audit_expression_policy_archive",
			Description: "归档或恢复条件策略。MCP 没有删除工具：下线用本工具归档（保留历史与版本，现有有效绑定失效）。需要 expected_revision。",
			Schema: object(map[string]any{
				"policy_key":        stringProp("策略 key"),
				"status":            stringProp("archived 归档 / active 恢复"),
				"expected_revision": intProp("当前策略 revision"),
			}, "policy_key", "status", "expected_revision"),
			Run: s.expressionPolicyArchive,
		},
		{
			Name:        "audit_expression_policy_validate",
			Description: "只校验不落库：对 combiner+rules 做编译与安全检查；提供 sample_trace_id（32 位十六进制）时用该调用的已存证据试跑，返回每条规则的命中布尔。试跑不写评估、不产生决策。写规则前建议先校验。",
			Schema: object(map[string]any{
				"combiner":        stringProp("any（默认）或 all"),
				"rules":           expressionRulesProp(),
				"sample_trace_id": stringProp("可选：用该 trace 的已存证据试跑"),
			}, "rules"),
			Run: s.expressionPolicyValidate,
		},
		{
			Name:        "audit_expression_binding_list",
			Description: "查看条件策略绑定现状。scope=global 列全局绑定；scope=ingress_point 需 agent+app，列该接入点的覆盖绑定（含显式 off）。挂载前用它拿绑定 expected_revision。",
			Schema: object(map[string]any{
				"scope": stringProp("global（默认）或 ingress_point"),
				"agent": stringProp("scope=ingress_point 时必填，agent_type 如 opencode / pi"),
				"app":   stringProp("scope=ingress_point 时必填，app_key"),
			}),
			Run: s.expressionBindingList,
		},
		{
			Name:        "audit_expression_binding_set",
			Description: "挂载或更新一条条件策略绑定。mode：off（不参与评估；接入点级 off 覆盖全局，即软解绑）/ shadow（只记录不阻断）/ enforce（命中即按策略效果处置）。绑定跟随策略当前版本：发布新版本后自动生效，无需重设绑定。expected_revision：首次挂载传 0，更新传当前绑定 revision。",
			Schema: object(map[string]any{
				"policy_key":        stringProp("策略 key"),
				"scope":             stringProp("global 或 ingress_point"),
				"agent":             stringProp("scope=ingress_point 时必填"),
				"app":               stringProp("scope=ingress_point 时必填"),
				"mode":              stringProp("off / shadow / enforce"),
				"expected_revision": intProp("首次挂载 0，否则当前绑定 revision"),
			}, "policy_key", "scope", "mode", "expected_revision"),
			Run: s.expressionBindingSet,
		},
	}
}

// expressionRulesProp 描述条件策略规则数组。整组替换语义与 expr-v1 限制写
// 进描述供调用方自检；实际编译校验在后端发布通道。
func expressionRulesProp() map[string]any {
	return map[string]any{
		"type": "array",
		"description": "规则整组（每次提交全量替换并发布新版本）。每条 {key, description, source}；key 形如 bash-secret（小写字母开头），source 是 expr-v1 CEL 表达式且必须返回 bool。" +
			"宿主字段：tool、model、args（map<string,list<string>>，用 arg(\"$.command\") 取）、result、skills、files（元素只读 op/path/paths，如 files[0].path.startsWith(\"/secrets/\")）。" +
			"1–50 条，单条 source ≤8192 字节。",
		"items": object(map[string]any{
			"key":         stringProp("规则 key，组内唯一，^[a-z][a-z0-9_-]{0,63}$"),
			"description": stringProp("规则说明，可省略"),
			"source":      stringProp(`CEL 表达式，如 tool == "bash" && file_op("write") && files[0].path.startsWith("/secrets/")`),
		}, "key", "source"),
	}
}

// ---- 工具实现 ----

func boolProp(description string) map[string]any {
	return map[string]any{"type": "boolean", "description": description}
}

// entriesProp 描述名单条目数组。整表替换语义，组合矩阵与上限写进描述供
// 调用方自检；实际校验在后端发布通道。
func entriesProp() map[string]any {
	return map[string]any{
		"type": "array",
		"description": "名单条目整表（每次提交全量替换并发布新版本）。组合矩阵：skill/tool/llm_model/file_operation 只允许 exact|glob；content 只允许 contains|regex。" +
			"file_operation 条目必须带至少一个 operations，其余维度必须不带。value ≤4096 字符，description ≤256 字符，单策略 ≤500 条。",
		"items": object(map[string]any{
			"value":       stringProp("匹配值"),
			"match_type":  stringProp("exact / glob / contains / regex"),
			"operations":  arrayProp("仅 file_operation 条目：read/create/write/modify/delete/move/copy/list/search/permission", "string"),
			"ignore_case": boolProp("匹配时忽略大小写"),
			"description": stringProp("条目说明"),
		}, "value", "match_type"),
	}
}

func orEmpty[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

type policyListArgs struct {
	IncludeArchived bool `json:"include_archived"`
}

func (s *Server) policyList(_ context.Context, raw json.RawMessage) (any, error) {
	var args policyListArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	policies, err := s.service.ListPolicies(args.IncludeArchived)
	if err != nil {
		return nil, err
	}
	return map[string]any{"policies": orEmpty(policies)}, nil
}

type policyGetArgs struct {
	PolicyKey       string `json:"policy_key"`
	IncludeVersions bool   `json:"include_versions"`
}

func (s *Server) policyGet(_ context.Context, raw json.RawMessage) (any, error) {
	var args policyGetArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.PolicyKey == "" {
		return nil, fmt.Errorf("invalid policy_key")
	}
	policy, entries, err := s.service.GetListPolicy(args.PolicyKey)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"policy": policy, "entries": orEmpty(entries)}
	if args.IncludeVersions {
		versions, err := s.service.ListPolicyVersions(args.PolicyKey)
		if err != nil {
			return nil, err
		}
		result["versions"] = orEmpty(versions)
	}
	return result, nil
}

type policyEntryArgs struct {
	Value       string   `json:"value"`
	MatchType   string   `json:"match_type"`
	Operations  []string `json:"operations"`
	IgnoreCase  bool     `json:"ignore_case"`
	Description string   `json:"description"`
}

type policyCreateArgs struct {
	PolicyKey   string            `json:"policy_key"`
	DisplayName string            `json:"display_name"`
	Description string            `json:"description"`
	Effect      string            `json:"effect"`
	TargetType  string            `json:"target_type"`
	Source      string            `json:"source"`
	Entries     []policyEntryArgs `json:"entries"`
}

func mapListEntries(args []policyEntryArgs) []domain.ListEntry {
	entries := make([]domain.ListEntry, 0, len(args))
	for _, item := range args {
		entry := domain.ListEntry{
			Value:       item.Value,
			MatchType:   domain.ListMatchType(item.MatchType),
			IgnoreCase:  item.IgnoreCase,
			Description: item.Description,
		}
		for _, op := range item.Operations {
			entry.Operations = append(entry.Operations, domain.FileOperation(op))
		}
		entries = append(entries, entry)
	}
	return entries
}

func (s *Server) policyCreate(_ context.Context, raw json.RawMessage) (any, error) {
	var args policyCreateArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	policy := domain.ListPolicy{
		Key:         args.PolicyKey,
		DisplayName: args.DisplayName,
		Description: args.Description,
		Effect:      domain.PolicyKind(args.Effect),
		Target:      domain.ListTarget(args.TargetType),
		Config:      domain.ListConfig{Source: args.Source},
		Status:      domain.ListActive,
	}
	created, err := s.service.CreateListPolicy(policy, mapListEntries(args.Entries), mcpActor)
	if err != nil {
		return nil, err
	}
	return map[string]any{"policy": created}, nil
}

type policyUpdateArgs struct {
	PolicyKey        string             `json:"policy_key"`
	DisplayName      string             `json:"display_name"`
	Description      string             `json:"description"`
	Entries          *[]policyEntryArgs `json:"entries"`
	ExpectedRevision int64              `json:"expected_revision"`
}

func (s *Server) policyUpdate(_ context.Context, raw json.RawMessage) (any, error) {
	var args policyUpdateArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	// entries 用指针区分缺省（只改展示信息）与空表（发布空版本）。
	var entries []domain.ListEntry
	if args.Entries != nil {
		entries = mapListEntries(*args.Entries)
	}
	updated, err := s.service.UpdateListPolicy(
		args.PolicyKey, args.DisplayName, args.Description, entries,
		args.ExpectedRevision, mcpActor)
	if err != nil {
		return nil, err
	}
	return map[string]any{"policy": updated}, nil
}

type policyArchiveArgs struct {
	PolicyKey        string `json:"policy_key"`
	Status           string `json:"status"`
	ExpectedRevision int64  `json:"expected_revision"`
}

func (s *Server) policyArchive(_ context.Context, raw json.RawMessage) (any, error) {
	var args policyArchiveArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	updated, err := s.service.SetListPolicyStatus(
		args.PolicyKey, domain.ListStatus(args.Status), args.ExpectedRevision, mcpActor)
	if err != nil {
		return nil, err
	}
	return map[string]any{"policy": updated}, nil
}

type bindingListArgs struct {
	Scope string `json:"scope"`
	Agent string `json:"agent"`
	App   string `json:"app"`
}

func (s *Server) bindingList(_ context.Context, raw json.RawMessage) (any, error) {
	var args bindingListArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	switch domain.ListScope(args.Scope) {
	case "", domain.ListScopeGlobal:
		bindings, err := s.service.ListGlobalListBindings()
		if err != nil {
			return nil, err
		}
		return map[string]any{"scope": domain.ListScopeGlobal, "bindings": orEmpty(bindings)}, nil
	case domain.ListScopeIngress:
		if args.Agent == "" || args.App == "" {
			return nil, fmt.Errorf("scope=ingress_point requires agent and app")
		}
		bindings, err := s.service.ListIngressListBindings(args.Agent, args.App)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"scope": domain.ListScopeIngress, "agent": args.Agent, "app": args.App,
			"bindings": orEmpty(bindings),
		}, nil
	default:
		return nil, fmt.Errorf("invalid scope")
	}
}

type bindingSetArgs struct {
	PolicyKey        string `json:"policy_key"`
	Scope            string `json:"scope"`
	Agent            string `json:"agent"`
	App              string `json:"app"`
	Mode             string `json:"mode"`
	ExpectedRevision int64  `json:"expected_revision"`
}

func (s *Server) bindingSet(_ context.Context, raw json.RawMessage) (any, error) {
	var args bindingSetArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	binding, err := s.service.SetListBinding(
		args.PolicyKey, domain.ListScope(args.Scope), args.Agent, args.App,
		domain.PolicyMode(args.Mode), args.ExpectedRevision, mcpActor)
	if err != nil {
		return nil, err
	}
	return map[string]any{"binding": binding}, nil
}

// ---- 条件表达式策略工具实现 ----

type expressionRuleArgs struct {
	Key         string `json:"key"`
	Description string `json:"description"`
	Source      string `json:"source"`
}

func mapExpressionRules(args []expressionRuleArgs) []domain.ExpressionRule {
	rules := make([]domain.ExpressionRule, 0, len(args))
	for _, item := range args {
		rules = append(rules, domain.ExpressionRule{
			Key:         item.Key,
			Description: item.Description,
			Source:      item.Source,
		})
	}
	return rules
}

type expressionPolicyListArgs struct {
	IncludeArchived bool `json:"include_archived"`
}

func (s *Server) expressionPolicyList(_ context.Context, raw json.RawMessage) (any, error) {
	var args expressionPolicyListArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	policies, err := s.service.ListExpressionPolicies(args.IncludeArchived)
	if err != nil {
		return nil, err
	}
	return map[string]any{"policies": orEmpty(policies)}, nil
}

type expressionPolicyGetArgs struct {
	PolicyKey       string `json:"policy_key"`
	IncludeVersions bool   `json:"include_versions"`
}

func (s *Server) expressionPolicyGet(_ context.Context, raw json.RawMessage) (any, error) {
	var args expressionPolicyGetArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	if args.PolicyKey == "" {
		return nil, fmt.Errorf("invalid policy_key")
	}
	policy, rules, err := s.service.GetExpressionPolicy(args.PolicyKey)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"policy": policy, "rules": orEmpty(rules)}
	if args.IncludeVersions {
		versions, err := s.service.ExpressionPolicyVersions(args.PolicyKey)
		if err != nil {
			return nil, err
		}
		result["versions"] = orEmpty(versions)
	}
	return result, nil
}

type expressionPolicyCreateArgs struct {
	PolicyKey   string               `json:"policy_key"`
	DisplayName string               `json:"display_name"`
	Description string               `json:"description"`
	Effect      string               `json:"effect"`
	Combiner    string               `json:"combiner"`
	Rules       []expressionRuleArgs `json:"rules"`
}

func (s *Server) expressionPolicyCreate(_ context.Context, raw json.RawMessage) (any, error) {
	var args expressionPolicyCreateArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	policy := domain.ExpressionPolicy{
		// key 可省略：与 Web 通道共享按展示名生成的规则。
		Key:         app.ExpressionKeyFromName(args.DisplayName, args.PolicyKey),
		DisplayName: args.DisplayName,
		Description: args.Description,
		Effect:      domain.PolicyKind(args.Effect),
		Combiner:    domain.ExpressionCombiner(args.Combiner),
		Status:      domain.ListActive,
	}
	created, err := s.service.CreateExpressionPolicy(policy, mapExpressionRules(args.Rules), mcpActor)
	if err != nil {
		return nil, err
	}
	return map[string]any{"policy": created}, nil
}

type expressionPolicyUpdateArgs struct {
	PolicyKey        string                `json:"policy_key"`
	DisplayName      string                `json:"display_name"`
	Description      string                `json:"description"`
	Combiner         string                `json:"combiner"`
	Rules            *[]expressionRuleArgs `json:"rules"`
	ExpectedRevision int64                 `json:"expected_revision"`
}

func (s *Server) expressionPolicyUpdate(_ context.Context, raw json.RawMessage) (any, error) {
	var args expressionPolicyUpdateArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	// rules 用指针区分缺省（只改展示信息）与提交（发布新版本）。
	var rules []domain.ExpressionRule
	if args.Rules != nil {
		rules = mapExpressionRules(*args.Rules)
	}
	updated, err := s.service.UpdateExpressionPolicy(
		args.PolicyKey, args.DisplayName, args.Description,
		domain.ExpressionCombiner(args.Combiner), rules,
		args.ExpectedRevision, mcpActor)
	if err != nil {
		return nil, err
	}
	return map[string]any{"policy": updated}, nil
}

type expressionPolicyArchiveArgs struct {
	PolicyKey        string `json:"policy_key"`
	Status           string `json:"status"`
	ExpectedRevision int64  `json:"expected_revision"`
}

func (s *Server) expressionPolicyArchive(_ context.Context, raw json.RawMessage) (any, error) {
	var args expressionPolicyArchiveArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	updated, err := s.service.SetExpressionPolicyStatus(
		args.PolicyKey, domain.ListStatus(args.Status), args.ExpectedRevision, mcpActor)
	if err != nil {
		return nil, err
	}
	return map[string]any{"policy": updated}, nil
}

func (s *Server) expressionHelp(_ context.Context, _ json.RawMessage) (any, error) {
	return expr.LanguageReference(), nil
}

type expressionValidateArgs struct {
	Combiner      string               `json:"combiner"`
	Rules         []expressionRuleArgs `json:"rules"`
	SampleTraceID string               `json:"sample_trace_id"`
}

func (s *Server) expressionPolicyValidate(_ context.Context, raw json.RawMessage) (any, error) {
	var args expressionValidateArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	verdicts, err := s.service.ValidateExpression(app.ValidateExpressionRequest{
		Combiner:      domain.ExpressionCombiner(args.Combiner),
		Rules:         mapExpressionRules(args.Rules),
		SampleTraceID: args.SampleTraceID,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"rules": orEmpty(verdicts)}, nil
}

type expressionBindingListArgs struct {
	Scope string `json:"scope"`
	Agent string `json:"agent"`
	App   string `json:"app"`
}

func (s *Server) expressionBindingList(_ context.Context, raw json.RawMessage) (any, error) {
	var args expressionBindingListArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	switch domain.ListScope(args.Scope) {
	case "", domain.ListScopeGlobal:
		bindings, err := s.service.ListGlobalExpressionBindings()
		if err != nil {
			return nil, err
		}
		return map[string]any{"scope": domain.ListScopeGlobal, "bindings": orEmpty(bindings)}, nil
	case domain.ListScopeIngress:
		if args.Agent == "" || args.App == "" {
			return nil, fmt.Errorf("scope=ingress_point requires agent and app")
		}
		bindings, err := s.service.ListIngressExpressionBindings(args.Agent, args.App)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"scope": domain.ListScopeIngress, "agent": args.Agent, "app": args.App,
			"bindings": orEmpty(bindings),
		}, nil
	default:
		return nil, fmt.Errorf("invalid scope")
	}
}

type expressionBindingSetArgs struct {
	PolicyKey        string `json:"policy_key"`
	Scope            string `json:"scope"`
	Agent            string `json:"agent"`
	App              string `json:"app"`
	Mode             string `json:"mode"`
	ExpectedRevision int64  `json:"expected_revision"`
}

func (s *Server) expressionBindingSet(_ context.Context, raw json.RawMessage) (any, error) {
	var args expressionBindingSetArgs
	if err := decodeArgs(raw, &args); err != nil {
		return nil, err
	}
	binding, err := s.service.SetExpressionBinding(
		args.PolicyKey, domain.ListScope(args.Scope), args.Agent, args.App,
		domain.PolicyMode(args.Mode), args.ExpectedRevision, mcpActor)
	if err != nil {
		return nil, err
	}
	return map[string]any{"binding": binding}, nil
}
