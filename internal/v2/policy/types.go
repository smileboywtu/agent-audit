package policy

// Category 是策略结果里的风险类别（type + code），会持久化到 tool_calls.categories。
// Evidence 是触发该类别的证据码（已排序去重），随 findings/categories 存档，
// 供命中明细展示；无证据码的策略可省略。
type Category struct {
	Type     string   `json:"type"`
	Code     string   `json:"code"`
	Evidence []string `json:"evidence,omitempty"`
}

// StageRecord 是一条流水线策略的子阶段执行摘要，随调用结果一并返回给调用方/入库。
type StageRecord struct {
	Key     string         `json:"key"`
	Mode    string         `json:"mode"`
	Status  string         `json:"status"`
	Matched *bool          `json:"matched"`
	Effect  string         `json:"effect,omitempty"`
	Detail  map[string]any `json:"detail,omitempty"`
	Error   string         `json:"error,omitempty"`
}
