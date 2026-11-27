package app

import (
	"context"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/metrics"
)

// DBPoolStats 是 pgx 连接池的瞬时快照。
type DBPoolStats struct {
	TotalConns         int32   `json:"total_conns"`
	IdleConns          int32   `json:"idle_conns"`
	AcquiredConns      int32   `json:"acquired_conns"`
	MaxConns           int32   `json:"max_conns"`
	AcquireCount       int64   `json:"acquire_count"`
	EmptyAcquireCount  int64   `json:"empty_acquire_count"`
	AcquireSeconds     float64 `json:"acquire_seconds"`
	EmptyAcquireWaitMS float64 `json:"empty_acquire_wait_ms"`
}

// EngineStats 是引擎进程自身（容器内）的资源与运行时快照。
type EngineStats struct {
	CPUPercent       float64     `json:"cpu_percent"`
	MemoryBytes      uint64      `json:"memory_bytes"`
	MemoryLimitBytes uint64      `json:"memory_limit_bytes"`
	MemoryPercent    float64     `json:"memory_percent"`
	Goroutines       int         `json:"goroutines"`
	HeapBytes        uint64      `json:"heap_bytes"`
	SysBytes         uint64      `json:"sys_bytes"`
	NumGC            uint32      `json:"num_gc"`
	DBPool           DBPoolStats `json:"db_pool"`
}

// MachineStats 是宿主整机负载（容器内 /proc 反映宿主），用于判断是否整体饱和。
type MachineStats struct {
	CPUCores             int     `json:"cpu_cores"`
	CPUPercent           float64 `json:"cpu_percent"`
	Load1                float64 `json:"load1"`
	Load5                float64 `json:"load5"`
	Load15               float64 `json:"load15"`
	MemoryTotalBytes     uint64  `json:"memory_total_bytes"`
	MemoryAvailableBytes uint64  `json:"memory_available_bytes"`
	MemoryUsedPercent    float64 `json:"memory_used_percent"`
}

// ModelStats 是自托管模型服务的健康与近窗口调用量。CPU/内存需宿主 cgroup
// 挂载才能精确到模型容器，P1 用调用量/延迟/失败率反映其负载。
type ModelStats struct {
	Name         string   `json:"name"`
	Endpoint     string   `json:"endpoint,omitempty"`
	Healthy      bool     `json:"healthy"`
	Calls        int64    `json:"calls"`
	Failures     int64    `json:"failures"`
	AvgLatencyMS float64  `json:"avg_latency_ms"`
	// P95LatencyMS 是进程内近窗口 P95（与 SystemStatus 同一 window）；
	// 仅在端点注入了 Counters 且窗口内有样本时非空。
	P95LatencyMS *float64 `json:"p95_latency_ms,omitempty"`
}

type DatabaseStats struct {
	Connections int   `json:"connections"`
	Active      int   `json:"active"`
	Idle        int   `json:"idle"`
	SizeBytes   int64 `json:"size_bytes"`
	Deadlocks   int64 `json:"deadlocks"`
}

// QueueStats 是异步审计队列的瞬时深度与滞留时间。
type QueueStats struct {
	PendingEvaluations   int64   `json:"pending_evaluations"`
	RunningEvaluations   int64   `json:"running_evaluations"`
	RetryWait            int64   `json:"retry_wait"`
	PendingAssessments   int64   `json:"pending_assessments"`
	ExpiredLeases        int64   `json:"expired_leases"`
	OldestPendingSeconds float64 `json:"oldest_pending_seconds"`
	CompletedWindow      int64   `json:"completed_window"`
	FailedWindow         int64   `json:"failed_window"`
}

// ThroughputStats 是近窗口的摄入/决策/评估速率。
type ThroughputStats struct {
	WindowSeconds       int     `json:"window_seconds"`
	IngestTotal         int64   `json:"ingest_total"`
	DecisionTotal       int64   `json:"decision_total"`
	EvaluationTotal     int64   `json:"evaluation_total"`
	IngestPerSecond     float64 `json:"ingest_per_second"`
	DecisionPerSecond   float64 `json:"decision_per_second"`
	EvaluationPerSecond float64 `json:"evaluation_per_second"`
}

type SystemStatus struct {
	GeneratedAt   time.Time       `json:"generated_at"`
	WindowSeconds int             `json:"window_seconds"`
	Engine        EngineStats     `json:"engine"`
	Machine       MachineStats    `json:"machine"`
	Models        []ModelStats    `json:"models"`
	Database      DatabaseStats   `json:"database"`
	Queue         QueueStats      `json:"queue"`
	Throughput    ThroughputStats `json:"throughput"`
}

// ModelEndpoint 声明模型健康探针，由引擎启动时注入。
type ModelEndpoint struct {
	Name      string
	HealthURL string
	// Counters 可选：注入对应模型客户端的计数器后，SystemStatus 附带
	// 进程内窗口 P95 延迟；多后端共享同一 Counters 时各端点 P95 相同。
	Counters *metrics.Counters
}

// SystemStore 提供队列/吞吐/模型/数据库的数据库侧指标；内存测试双体不实现。
type SystemStore interface {
	QueueStats(context.Context, time.Time, time.Time) (QueueStats, error)
	ThroughputStats(context.Context, time.Time, time.Time) (ThroughputStats, error)
	ModelStats(context.Context, time.Time, time.Time) ([]ModelStats, error)
	DatabaseStats(context.Context) (DatabaseStats, error)
}

// PoolStatStore 暴露连接池统计，仅 postgres 实现。
type PoolStatStore interface {
	DBPoolStats() DBPoolStats
}

// SystemStatus 汇总瞬时系统负载。任何单块指标缺失都降级为缺省值，不返回错误，
// 保证审计/MCP 观测路径始终可用。
func (s *Service) SystemStatus(window time.Duration) SystemStatus {
	if window <= 0 {
		window = 5 * time.Minute
	}
	now := time.Now().UTC()
	status := SystemStatus{GeneratedAt: now, WindowSeconds: int(window.Seconds())}

	status.Engine = engineStats()
	if pool, ok := s.store.(PoolStatStore); ok {
		status.Engine.DBPool = pool.DBPoolStats()
	}
	status.Machine = readMachine()
	status.Models = s.modelStats(now.Add(-window), now)
	if store, ok := s.store.(SystemStore); ok {
		if queue, err := store.QueueStats(context.Background(), now, now.Add(-window)); err == nil {
			status.Queue = queue
		}
		if throughput, err := store.ThroughputStats(context.Background(), now.Add(-window), now); err == nil {
			status.Throughput = throughput
			status.Throughput.WindowSeconds = int(window.Seconds())
		}
		if db, err := store.DatabaseStats(context.Background()); err == nil {
			status.Database = db
		}
	}
	return status
}

func engineStats() EngineStats {
	stats := EngineStats{}
	cpu, memBytes, memLimit := readCgroup()
	stats.CPUPercent = cpu
	stats.MemoryBytes = memBytes
	stats.MemoryLimitBytes = memLimit
	if memLimit > 0 {
		stats.MemoryPercent = float64(memBytes) / float64(memLimit) * 100
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	stats.Goroutines = runtime.NumGoroutine()
	stats.HeapBytes = mem.HeapAlloc
	stats.SysBytes = mem.Sys
	stats.NumGC = mem.NumGC
	return stats
}

// modelStats 合并数据库调用量与 HTTP 健康探针。
func (s *Service) modelStats(from, until time.Time) []ModelStats {
	byName := map[string]ModelStats{}
	if store, ok := s.store.(SystemStore); ok {
		if items, err := store.ModelStats(context.Background(), from, until); err == nil {
			for _, item := range items {
				byName[item.Name] = item
			}
		}
	}
	client := http.Client{Timeout: 3 * time.Second}
	result := make([]ModelStats, 0, len(s.modelEndpoints))
	seen := map[string]bool{}
	groupHealthy := map[string]bool{}
	for _, endpoint := range s.modelEndpoints {
		item := byName[endpoint.Name]
		item.Name = endpoint.Name
		item.Endpoint = endpoint.HealthURL
		item.Healthy = probeHealth(client, endpoint.HealthURL)
		// 多后端探针以 name[0]/name[1] 注册，DB 聚合行以无下标 name 返回；
		// 任一后端健康时，聚合行应反映为健康，避免无探针匹配导致假异常。
		if idx := strings.IndexByte(endpoint.Name, '['); idx > 0 {
			base := endpoint.Name[:idx]
			if item.Healthy {
				groupHealthy[base] = true
			}
		}
		if endpoint.Counters != nil {
			if p95, ok := endpoint.Counters.LatencyP95(until.Sub(from)); ok {
				item.P95LatencyMS = &p95
			}
		}
		seen[endpoint.Name] = true
		result = append(result, item)
	}
	for name, item := range byName {
		if !seen[name] {
			if healthy, ok := groupHealthy[name]; ok {
				item.Healthy = healthy
			}
			result = append(result, item)
		}
	}
	return result
}

func probeHealth(client http.Client, url string) bool {
	if url == "" {
		return false
	}
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
