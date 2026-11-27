package app

import (
	"context"
	"time"
)

// IngressStatsFilter 限定时间范围与接入点；PolicyKey 只影响策略命中维度。
type IngressStatsFilter struct {
	From, Until time.Time
	Agent       string
	App         string
	PolicyKey   string
}

type IngressStatsItem struct {
	Agent   string `json:"agent"`
	App     string `json:"app"`
	Total   int64  `json:"total"`
	Block   int64  `json:"block"`
	Allow   int64  `json:"allow"`
	Unknown int64  `json:"unknown"`
	Failed  int64  `json:"failed"`
	Pending int64  `json:"pending"`
	Errors  int64  `json:"errors"`
}

type IngressPolicyHit struct {
	PolicyKey string `json:"policy_key"`
	Total     int64  `json:"total"`
	Matched   int64  `json:"matched"`
	Missed    int64  `json:"missed"`
	Failed    int64  `json:"failed"`
}

type IngressCategoryCount struct {
	Category string `json:"category"`
	Total    int64  `json:"total"`
}

type IngressCodeCount struct {
	Code  string `json:"code"`
	Total int64  `json:"total"`
}

// IngressStats 汇总接入点的请求量与命中构成，供 MCP 与看板只读消费。
type IngressStats struct {
	From       time.Time              `json:"from"`
	Until      time.Time              `json:"until"`
	Items      []IngressStatsItem     `json:"items"`
	PolicyHits []IngressPolicyHit     `json:"policy_hits"`
	Categories []IngressCategoryCount `json:"categories"`
	ErrorCodes []IngressCodeCount     `json:"error_codes"`
}

type IngressStatsStore interface {
	IngressStats(context.Context, IngressStatsFilter) (IngressStats, error)
}

func (s *Service) IngressStats(filter IngressStatsFilter) (IngressStats, error) {
	store, ok := s.store.(IngressStatsStore)
	if !ok {
		return IngressStats{}, ErrDashboardUnavailable
	}
	return store.IngressStats(context.Background(), filter)
}
