// 多后端支持：按 url + 并发数配置多个 laya-score 服务端，请求在有空位的健康
// 后端间自动分配（concurrency 降序优先）。网络不通的后端熔断跳过（不发数据），
// 单次请求失败自动 failover 到其他后端；全部后端失败才把最后一个 Attempt 上报
// 给调用方——与单后端一致，绝不把失败当作 allow。
// Lane 是绑定单一后端的变体：异步 worker 专用，只带熔断、不做分发。
package jevscore

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync/atomic"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/metrics"
)

// BackendSpec 是单个 score 后端的配置：URL、最大并发数（0 = 不限）、
// 以及异步轨道 worker 数（<=0 视为 1）。
type BackendSpec struct {
	URL         string `json:"url"`
	Concurrency int    `json:"concurrency"`
	Workers     int    `json:"workers"`
	// Model 覆盖请求体 model 字段（空 = defaultModel）。历史部署的 score
	// 服务端按名字严格校验且期望值可能不同，按后端配置避免 400。
	Model string `json:"model"`
}

// ParseBackendsSpec 解析 AGENT_AUDIT_JEV_SCORE_BACKENDS（JSON 数组，一个元素即单后端）。
func ParseBackendsSpec(raw string) ([]BackendSpec, error) {
	var specs []BackendSpec
	if err := json.Unmarshal([]byte(raw), &specs); err != nil {
		return nil, fmt.Errorf("jev-score 后端配置不是合法 JSON 数组: %w", err)
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("jev-score 后端配置为空数组")
	}
	for i, s := range specs {
		if s.URL == "" {
			return nil, fmt.Errorf("jev-score 后端配置 backends[%d].url 不能为空", i)
		}
		if s.Concurrency < 0 {
			return nil, fmt.Errorf("jev-score 后端配置 backends[%d].concurrency 不能为负", i)
		}
		if s.Workers < 0 {
			return nil, fmt.Errorf("jev-score 后端配置 backends[%d].workers 不能为负", i)
		}
		if s.Model == "" {
			return nil, fmt.Errorf("jev-score 后端配置 backends[%d].model 不能为空：服务端按名字严格校验，须显式声明该后端期望的 model", i)
		}
	}
	return specs, nil
}

// cooldownBase 是传输级故障后的初始熔断时长，按 2^n 退避封顶 5 分钟。
// 503 checker_busy 不熔断：那是对端活着且已应答，交给 policy 的 busy 重试。
// 注意：冷却下限（30s）须大于 orchestrator 的首轮重试退避（5s），保证失败
// 放回队列的任务不会被故障轨道立刻重新领走——两个常数不要改小或对调。
var cooldownBase = 30 * time.Second

const cooldownCap = 5 * time.Minute

// breaker 是传输级熔断的共用状态：仅 transport_error / timeout 触发，
// 指数退避封顶；任何非熔断口径的结果（含成功与 503 busy）都会清零。
type breaker struct {
	coolUntil atomic.Int64 // unix nanos；0 = 健康
	coolSteps atomic.Int64
}

func (b *breaker) healthy() bool { return time.Now().UnixNano() >= b.coolUntil.Load() }

func (b *breaker) observe(attempt Attempt) {
	if attempt.ErrorCode == "transport_error" || attempt.ErrorCode == "timeout" {
		steps := b.coolSteps.Add(1) - 1
		backoff := cooldownBase << min(steps, 4)
		if backoff > cooldownCap {
			backoff = cooldownCap
		}
		b.coolUntil.Store(time.Now().Add(backoff).UnixNano())
		return
	}
	b.coolSteps.Store(0)
	b.coolUntil.Store(0)
}

type backend struct {
	breaker
	client    *Client
	slots     chan struct{}
	unlimited bool
	inflight  atomic.Int64
}

func (b *backend) tryAcquire() bool {
	if b.unlimited {
		return true
	}
	select {
	case b.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (b *backend) acquire(ctx context.Context) bool {
	if b.unlimited {
		return true
	}
	select {
	case b.slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (b *backend) release() {
	if !b.unlimited {
		<-b.slots
	}
}

// tryAcquireAndReleaseProbe 原地试探一个空位后立即归还，仅用于选择比较。
func (b *backend) tryAcquireAndReleaseProbe() bool {
	if b.tryAcquire() {
		b.release()
		return true
	}
	return false
}

// Backends 实现 sensitive.Scorer：在多个 url+并发 后端上分发 Check，
// 对调用方保持与单后端 Client 相同的 Attempt 语义。
// 分发顺序 = concurrency 降序的固定优先级（构建时排序）：优先使用并发数
// 最高的健康后端，满员或熔断才落到下一个；failover 顺序与此一致。
type Backends struct {
	bs []*backend
}

// NewBackends 构建多后端客户端。counters 可选，提供时所有后端共享同一指标桶
// （Counters 无标签维度，系统级 TPS 口径与单后端一致）。
func NewBackends(specs []BackendSpec, timeout time.Duration, counters ...*metrics.Counters) *Backends {
	ordered := make([]BackendSpec, len(specs))
	copy(ordered, specs)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Concurrency > ordered[j].Concurrency })
	var shared *metrics.Counters
	if len(counters) > 0 {
		shared = counters[0]
	}
	bs := make([]*backend, len(ordered))
	for i, s := range ordered {
		client := New(s.URL, timeout, shared)
		if s.Model != "" {
			client = client.WithModel(s.Model)
		}
		bs[i] = &backend{
			client:    client,
			unlimited: s.Concurrency == 0,
		}
		if !bs[i].unlimited {
			bs[i].slots = make(chan struct{}, s.Concurrency)
		}
	}
	return &Backends{bs: bs}
}

// Check 按固定优先级挑选有空位的健康后端发送；可重试失败时 failover 到下一个
// 后端（每后端至多一次）。没有健康后端时忽略熔断照常尝试（可用性优先）。
func (m *Backends) Check(ctx context.Context, text string) Attempt {
	tried := make([]bool, len(m.bs))
	var last Attempt
	for round := 0; round < len(m.bs); round++ {
		idx := m.pick(tried)
		if idx < 0 {
			break
		}
		tried[idx] = true
		bd := m.bs[idx]
		bd.inflight.Add(1)
		if !bd.acquire(ctx) {
			bd.inflight.Add(-1)
			return Attempt{ErrorCode: "ctx_canceled", Retryable: true}
		}
		last = bd.client.Check(ctx, text)
		bd.release()
		bd.inflight.Add(-1)
		bd.observe(last)
		if !last.Retryable {
			return last
		}
	}
	return last
}

// pick 返回下一个应尝试的下标（按构建时的 concurrency 降序固定顺序）：
// 优先健康且有空位者，其次健康但需排队者；全部冷却则退而求其次选未试过的
// （忽略熔断，可用性优先）。
func (m *Backends) pick(tried []bool) int {
	healthyIdx, anyIdx := -1, -1
	for i := range m.bs {
		if tried[i] {
			continue
		}
		if anyIdx < 0 {
			anyIdx = i
		}
		if !m.bs[i].healthy() {
			continue
		}
		if healthyIdx < 0 {
			healthyIdx = i
		}
		if healthyIdx == i && m.bs[i].tryAcquireAndReleaseProbe() {
			return i
		}
	}
	if healthyIdx >= 0 {
		return healthyIdx
	}
	return anyIdx
}

// Inflight 返回各后端当前在途请求数（监控/测试观测用）。
func (m *Backends) Inflight() []int64 {
	out := make([]int64, len(m.bs))
	for i, b := range m.bs {
		out[i] = b.inflight.Load()
	}
	return out
}

// Lane 是绑定单一后端的客户端：异步 worker 专用，只带传输级熔断、不做分发。
// Healthy() 供 orchestrator 的领取门使用——后端不可达时本轨道暂停领取任务。
type Lane struct {
	breaker
	client *Client
}

func NewLane(spec BackendSpec, timeout time.Duration, counters ...*metrics.Counters) *Lane {
	var shared *metrics.Counters
	if len(counters) > 0 {
		shared = counters[0]
	}
	client := New(spec.URL, timeout, shared)
	if spec.Model != "" {
		client = client.WithModel(spec.Model)
	}
	return &Lane{client: client}
}

// Check 发送一次检测并按结果维护熔断状态；Attempt 语义与单后端 Client 一致。
func (l *Lane) Check(ctx context.Context, text string) Attempt {
	attempt := l.client.Check(ctx, text)
	l.observe(attempt)
	return attempt
}

// Healthy 报告后端是否不在熔断冷却期内；false 时调用方应暂停向该轨道派活。
func (l *Lane) Healthy() bool { return l.healthy() }
