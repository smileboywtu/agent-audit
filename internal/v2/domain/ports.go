package domain

import (
	"context"
	"time"
)

// Clock 是时间源，测试可注入固定时钟。
type Clock interface {
	Now() time.Time
}

type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now().UTC() }

// IDGenerator 生成稳定标识符。生产用 UUIDv7，测试注入固定序列。
type IDGenerator interface {
	NewID() string
}

// PolicyExecutor 执行一个已注册的内置策略，不得决定 eligibility、resolution
// 或调用级最终决策。
type PolicyExecutor interface {
	Name() string
	Execute(ctx context.Context, in PolicyInput) (PolicyOutput, error)
}

// PolicyInput 是策略 Executor 的唯一输入：只传入 Manifest 中声明的 Scope
// 对应字段，以及冻结的 RuntimeConfig。Executor 不得自行回读数据库。
type PolicyInput struct {
	PolicyKey     string
	PolicyVersion string
	Scope         InputScope
	Arguments     []byte
	ResultText    string
	RuntimeConfig []byte
}

// PolicyOutput 承载策略返回的规范化 JSON，由 Result validator 解析和校验。
type PolicyOutput struct {
	Raw []byte
}

// Repository 是 WP-01 实现的持久化边界，当前生产实现位于 store/postgres。
type Repository interface {
	UpsertIngress(ctx context.Context, point IngressPoint) (IngressPoint, error)
	GetIngress(ctx context.Context, agentType, appKey string) (IngressPoint, error)
	PutToolCall(ctx context.Context, call ToolCall) error
	GetAssessment(ctx context.Context, traceID string) (RiskAssessment, error)
}
