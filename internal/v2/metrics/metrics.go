// Package metrics 提供策略引擎与自托管模型 TPS 的轻量监控：
// 模型客户端挂进程内原子计数器，采样器按 1 分钟桶 replace 落库到
// agent_audit.system_metrics，并按保留期清理过期桶。数据存放在
// PostgreSQL，容器重建不丢失。监控完全旁路审计主链路，任何故障只记日志。
package metrics

import (
	"context"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// 内置引擎指标名；模型指标由装配方命名（如 "model.laya-jev-score"）。
const (
	MetricEngineIngest     = "engine.ingest"
	MetricEngineDecision   = "engine.decision"
	MetricEngineEvaluation = "engine.evaluation"
)

// BucketSeconds 是落库桶的固定粒度。
const BucketSeconds = 60

// maxLatencySamples 是延迟样本缓冲的容量（环形覆盖最旧），只服务进程内
// 窗口分位数，不落库；模型调用 QPS 低，常驻内存可忽略。
const maxLatencySamples = 8192

// latencySample 是一次调用的延迟样本。
type latencySample struct {
	at time.Time
	ms int64
}

// Counters 是模型客户端的调用计数器：三次原子加 + 一次短临界区样本追加，
// 可挂在热路径上。
type Counters struct {
	calls     atomic.Int64
	failures  atomic.Int64
	latencyMS atomic.Int64

	mu      sync.Mutex
	samples []latencySample
	head    int // 样本写满后下一次覆盖的位置（最旧样本）
}

// RecordCall 记录一次真实 HTTP 调用（busy 重试的每一次都单独计数）。
func (c *Counters) RecordCall(latency time.Duration, failed bool) {
	c.calls.Add(1)
	if failed {
		c.failures.Add(1)
	}
	ms := latency.Milliseconds()
	c.latencyMS.Add(ms)

	// 仅用成功调用计算推理 P95，避免离线容灾后端的连接超时（如 30s）污染健康后端的延迟分位。
	if failed {
		return
	}
	c.mu.Lock()
	if len(c.samples) < maxLatencySamples {
		c.samples = append(c.samples, latencySample{at: time.Now(), ms: ms})
	} else {
		c.samples[c.head] = latencySample{at: time.Now(), ms: ms}
		c.head = (c.head + 1) % maxLatencySamples
	}
	c.mu.Unlock()
}

// LatencyP95 返回近 window 内调用延迟的 P95（毫秒，nearest-rank）；窗口内
// 无样本时 ok=false。失败调用的延迟同样计入：超时恰是尾部分位的主要构成。
func (c *Counters) LatencyP95(window time.Duration) (p95 float64, ok bool) {
	cutoff := time.Now().Add(-window)
	c.mu.Lock()
	values := make([]int64, 0, len(c.samples))
	for _, sample := range c.samples {
		if !sample.at.Before(cutoff) {
			values = append(values, sample.ms)
		}
	}
	c.mu.Unlock()
	if len(values) == 0 {
		return 0, false
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	rank := (95*len(values) + 99) / 100 // ceil(0.95n)
	if rank > len(values) {
		rank = len(values)
	}
	return float64(values[rank-1]), true
}

// Snapshot 返回累计总量。
func (c *Counters) Snapshot() Snapshot {
	return Snapshot{Calls: c.calls.Load(), Failures: c.failures.Load(), LatencyMS: c.latencyMS.Load()}
}

// Snapshot 是 Counters 的累计读数。
type Snapshot struct {
	Calls     int64
	Failures  int64
	LatencyMS int64
}

// Sub 返回自较旧快照 other 以来的增量，负值（计数器被替换）截断为 0。
func (s Snapshot) Sub(other Snapshot) Snapshot {
	return Snapshot{
		Calls:     max64(0, s.Calls-other.Calls),
		Failures:  max64(0, s.Failures-other.Failures),
		LatencyMS: max64(0, s.LatencyMS-other.LatencyMS),
	}
}

// BucketRow 是一个指标桶的累计值，replace 落库的载体。
type BucketRow struct {
	Metric      string
	BucketStart time.Time
	Calls       int64
	Failures    int64
	LatencyMS   int64
}

// EngineCounts 是一个桶窗口内引擎三条吞吐计数，口径与 app.ThroughputStats 一致。
type EngineCounts struct {
	Ingest      int64
	Decisions   int64
	Evaluations int64
}

// CounterSource 抽象可采样计数器，*Counters 实现，便于测试注入。
type CounterSource interface {
	Snapshot() Snapshot
}

// Store 是采样器需要的落库能力；postgres.Store 实现。
type Store interface {
	UpsertMetricBucket(ctx context.Context, row BucketRow) error
	EngineWindowCounts(ctx context.Context, from, until time.Time) (EngineCounts, error)
	LoadMetricBuckets(ctx context.Context, names []string, from, until time.Time) ([]BucketRow, error)
	DeleteMetricsBefore(ctx context.Context, cutoff time.Time) (int64, error)
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
