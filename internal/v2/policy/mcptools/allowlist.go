// Package mcptools 是 agent-audit 自身管理工具的全局白名单。
// 命中后由引擎短路，不进入行为检测和敏感内容链，避免管理工具递归进审核队列。
package mcptools

// PolicyKey 是全局 MCP 工具白名单的稳定策略身份。
const PolicyKey = "mcp-tool-allowlist"

// PolicyVersion 是当前名单与匹配规则的不可变版本。
const PolicyVersion = "mcp-tools-v2"

// ReasonAllowlisted 是命中后写入决策候选的原因码。
const ReasonAllowlisted = "mcp_tool_allowlisted"

// Names 是 agent-audit MCP server 注册的工具，以及 OpenCode/Pi 插件暴露的二审工具。
// 新增管理工具必须同时加到这里、对应客户端的排除名单，并由 mcp 包的
// TestRegisteredToolsAreAllowlisted 守卫；种子启动时按本清单自愈条目。
var Names = []string{
	"audit_trace_get",
	"audit_trace_search",
	"audit_ingress_list",
	"audit_ingress_stats",
	"audit_system_status",
	"audit_review_pull",
	"audit_review_case_get",
	"audit_review_submit",
	"audit_review_history_get",
	"audit_review_false_positives",
	"audit_review_false_negatives",
	"agent_audit_review_pull",
	"agent_audit_review_get",
	"agent_audit_review_submit",
	"agent_audit_no_risk_pull",
	"agent_audit_false_positive_pull",
	"agent_audit_false_negative_pull",
	"audit_policy_list",
	"audit_policy_get",
	"audit_policy_create",
	"audit_policy_update",
	"audit_policy_archive",
	"audit_binding_list",
	"audit_binding_set",
	"audit_expression_help",
	"audit_expression_policy_list",
	"audit_expression_policy_get",
	"audit_expression_policy_create",
	"audit_expression_policy_update",
	"audit_expression_policy_archive",
	"audit_expression_policy_validate",
	"audit_expression_binding_list",
	"audit_expression_binding_set",
}

// Match 判断工具名是否属于管理工具白名单。
// MCP 客户端会加 server 前缀，因此接受精确名，或以 _ / __ 分隔的后缀。
// 分隔符前必须还有前缀，避免 not_audit_trace_get 这类名字误命中。
func Match(name string) bool {
	for _, known := range Names {
		if name == known || prefixed(name, known) {
			return true
		}
	}
	return false
}

func prefixed(name, known string) bool {
	for _, sep := range []string{"__", "_"} {
		suffix := sep + known
		if len(name) > len(suffix) && name[len(name)-len(suffix):] == suffix {
			return true
		}
	}
	return false
}
