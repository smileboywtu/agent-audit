// Package behavior 是内置的确定性行为风险策略（command-risk-v4）。
// 它基于 internal/v2/policy/facts 提取的统一 shell AST 与结构化文件操作事实，
// 判别破坏性、远程执行、数据外发、权限提升和命令内凭据五类行为并给出稳定证据码与风险分级；
// 不调用 Laya/Encoder，也不修改最终决策（由决策引擎聚合）。
//
// 包内分层：parse.go 路径与共享词法辅助、registry.go 规则登记、
// rule_*.go 分类规则、analyze.go 统一出口。类别码与风险分级集中在本文件，
// 证据码只登记在 rule_*.go；新增规则不改管道。
//
// 结构化文件工具（write/edit/apply_patch）及 shell 变更类文件操作的高危路径
// （/etc/sudoers(.d/*)、*/.ssh/authorized_keys、*/.git/hooks/*、/etc/passwd、/etc/shadow）
// 统一归入 privilege_escalation（CatPrivilege），不改变既有类别集合。
//
// v1 冻结语料由 Detect 冻结投影对拍，生产入口是 AnalyzeInput（Analyze 为其薄封装）。
package behavior

// PolicyVersion 是行为策略的当前版本。历史评估保留写入时的版本串。
const PolicyVersion = "command-risk-v4"

// 类别码是封闭集合：只追加不修改。展示与名单引用这些稳定串。
const (
	CatDestructive  = "destructive"
	CatRCE          = "remote_code_execution"
	CatExfiltration = "data_exfiltration"
	CatPrivilege    = "privilege_escalation"
	CatCredential   = "command_credential"
)

// Severity 表示单条行为规则的风险等级：
// high 对应高置信阻断级威胁；medium 对应偏运维噪声的警示级信号（如非敏感目标的
// remote_copy / nc_redirect）。
type Severity string

const (
	SeverityNone   Severity = ""
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// Tier 表示行为风险分级（block vs warn），供调用方区分高置信阻断与运维告警。
type Tier string

const (
	TierNone  Tier = ""
	TierWarn  Tier = "warn"
	TierBlock Tier = "block"
)

// Rank 返回风险等级的序数值，用于多条规则命中时取最高等级。
func (s Severity) Rank() int {
	switch s {
	case SeverityHigh:
		return 2
	case SeverityMedium:
		return 1
	default:
		return 0
	}
}

// Score 返回 0-100 区间的确定性风险分值。
func (s Severity) Score() int {
	switch s {
	case SeverityHigh:
		return 90
	case SeverityMedium:
		return 50
	default:
		return 0
	}
}

// Tier 将风险等级映射为对应的处置分层。
func (s Severity) Tier() Tier {
	switch s {
	case SeverityHigh:
		return TierBlock
	case SeverityMedium:
		return TierWarn
	default:
		return TierNone
	}
}

// Categories 返回全部类别码（排序），是类别目录的唯一 Go 来源；
// testdata 契约夹具与展示字典须与本函数一致（由测试守卫）。
func Categories() []string {
	return []string{CatCredential, CatExfiltration, CatDestructive, CatPrivilege, CatRCE}
}
