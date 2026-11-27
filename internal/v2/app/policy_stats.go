package app

import (
	"context"
	"time"
)

// PolicyStatsFilter 限定时间范围与接入点；接入点过滤经 tool_calls 关联。
type PolicyStatsFilter struct {
	From   time.Time
	Until  time.Time
	Agent  string
	App    string
	Bucket string
}

// PolicyStatsPoint 是一个时间桶内的策略命中计数。
type PolicyStatsPoint struct {
	At     time.Time `json:"at"`
	Block  int64     `json:"block"`
	Bypass int64     `json:"bypass"`
	Watch  int64     `json:"watch"`
}

// PolicyStatsRow 是单个策略在窗口内的命中统计。
// 口径与趋势一致：拦截=enforce 命中且 effect=block；bypass=enforce 命中且
// effect=allow（白名单放行）；watch=shadow 命中（只观察未生效）。命中均指
// matched IS TRUE。policy_kind 为 allowlist/denylist 时即黑白名单命中行；
// expression_group 时是条件策略行，黑白由 list_effect 区分。
type PolicyStatsRow struct {
	PolicyKey   string  `json:"policy_key"`
	DisplayName string  `json:"display_name"`
	PolicyKind  string  `json:"policy_kind"`
	ListEffect  string  `json:"list_effect,omitempty"`
	Evaluated   int64   `json:"evaluated"`
	Matched     int64   `json:"matched"`
	HitRate     float64 `json:"hit_rate"`
	Block       int64   `json:"block"`
	Bypass      int64   `json:"bypass"`
	Watch       int64   `json:"watch"`
	Failed      int64   `json:"failed"`
}

// PolicyStats 汇总窗口内的策略命中趋势与逐策略统计，供策略监控页只读消费。
type PolicyStats struct {
	From     time.Time          `json:"from"`
	Until    time.Time          `json:"until"`
	Bucket   string             `json:"bucket"`
	Trend    []PolicyStatsPoint `json:"trend"`
	Policies []PolicyStatsRow   `json:"policies"`
}

type PolicyStatsStore interface {
	PolicyStats(context.Context, PolicyStatsFilter) (PolicyStats, error)
}

// PolicyStats 只返回聚合计数，不含任何调用正文。
func (s *Service) PolicyStats(filter PolicyStatsFilter) (PolicyStats, error) {
	store, ok := s.store.(PolicyStatsStore)
	if !ok {
		return PolicyStats{}, ErrDashboardUnavailable
	}
	return store.PolicyStats(context.Background(), filter)
}
