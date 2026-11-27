package app

import (
	"context"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/metrics"
)

// MetricPoint 是一个 1 分钟监控桶，TPS 为派生字段（calls / 60s）。
type MetricPoint struct {
	Metric       string    `json:"metric"`
	BucketStart  time.Time `json:"bucket_start"`
	Calls        int64     `json:"calls"`
	TPS          float64   `json:"tps"`
	Failures     int64     `json:"failures"`
	AvgLatencyMS float64   `json:"avg_latency_ms"`
}

// TPSHistory 是监控时序查询结果。
type TPSHistory struct {
	GeneratedAt time.Time     `json:"generated_at"`
	From        time.Time     `json:"from"`
	Until       time.Time     `json:"until"`
	Points      []MetricPoint `json:"points"`
}

// MetricsHistoryStore 提供监控时序读取；postgres 实现，内存测试双体不实现。
type MetricsHistoryStore interface {
	MetricHistory(ctx context.Context, from, until time.Time, metric string) ([]MetricPoint, error)
}

// TPSHistory 返回 [from, until) 的引擎与模型 TPS 历史时序。数据由引擎内
// 采样器按分钟落库，保留期内（默认 14 天）重启、重部署后仍可查。
func (s *Service) TPSHistory(from, until time.Time, metric string) (TPSHistory, error) {
	history := TPSHistory{
		GeneratedAt: time.Now().UTC(), From: from, Until: until, Points: []MetricPoint{},
	}
	store, ok := s.store.(MetricsHistoryStore)
	if !ok {
		return history, nil
	}
	rows, err := store.MetricHistory(context.Background(), from, until, metric)
	if err != nil {
		return TPSHistory{}, err
	}
	for _, row := range rows {
		row.TPS = float64(row.Calls) / float64(metrics.BucketSeconds)
		history.Points = append(history.Points, row)
	}
	return history, nil
}
