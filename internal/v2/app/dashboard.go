package app

import (
	"context"
	"time"
)

// DashboardFilter limits aggregate data to one time range and, optionally, one
// ingress point. An empty agent/app pair means every ingress point.
type DashboardFilter struct {
	From   time.Time
	Until  time.Time
	Agent  string
	App    string
	Bucket string
}

type DashboardSummary struct {
	Total   int64 `json:"total"`
	Block   int64 `json:"block"`
	Allow   int64 `json:"allow"`
	Unknown int64 `json:"unknown"`
	Queued  int64 `json:"queued"`
	Failed  int64 `json:"failed"`
}

type DashboardPoint struct {
	At      time.Time `json:"at"`
	Total   int64     `json:"total"`
	Block   int64     `json:"block"`
	Unknown int64     `json:"unknown"`
}

// IngressMetric intentionally stays compact: it powers the dashboard drill-in
// cards without turning them into a second ingress management screen.
type IngressMetric struct {
	Agent string `json:"agent"`
	App   string `json:"app"`
	Total int64  `json:"total"`
	Block int64  `json:"block"`
}

type CategoryMetric struct {
	Category string `json:"category"`
	Total    int64  `json:"total"`
}

// DashboardReviewStats 汇总窗口内教师二审的当前有效结论，全部为聚合计数与
// 比率，不含任何调用正文。漏报 = 引擎放行但教师确认风险；误报 = 机器拦截但
// 教师判误报。两个比率分母分开：漏报率基于放行抽检复审数，误报率基于机器
// 拦截复审数；分母为零时比率置零。黑白名单命中（decision_source=override）
// 是名单策略的确定性结论，不进入二审抽样，也不计入本统计。
type DashboardReviewStats struct {
	Reviewed          int64   `json:"reviewed"`
	ConfirmedRisk     int64   `json:"confirmed_risk"`
	FalsePositive     int64   `json:"false_positive"`
	ConfirmedClean    int64   `json:"confirmed_clean"`
	Uncertain         int64   `json:"uncertain"`
	ReviewedBlock     int64   `json:"reviewed_block"`
	ReviewedAllow     int64   `json:"reviewed_allow"`
	Misses            int64   `json:"misses"`
	MissRate          float64 `json:"miss_rate"`
	FalsePositiveRate float64 `json:"false_positive_rate"`
}

type Dashboard struct {
	From       time.Time            `json:"from"`
	Until      time.Time            `json:"until"`
	Timezone   string               `json:"timezone"`
	Bucket     string               `json:"bucket"`
	Summary    DashboardSummary     `json:"summary"`
	Review     DashboardReviewStats `json:"review"`
	Trend      []DashboardPoint     `json:"trend"`
	Ingresses  []IngressMetric      `json:"ingresses"`
	Categories []CategoryMetric     `json:"categories"`
}

type DashboardStore interface {
	Dashboard(context.Context, DashboardFilter) (Dashboard, error)
}

// Dashboard returns only aggregate, non-sensitive data. The primary Store
// contract remains small so existing admission test doubles need no database.
func (s *Service) Dashboard(filter DashboardFilter) (Dashboard, error) {
	store, ok := s.store.(DashboardStore)
	if !ok {
		return Dashboard{}, ErrDashboardUnavailable
	}
	return store.Dashboard(context.Background(), filter)
}
