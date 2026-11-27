// Package jevscore 是 stage-1 内容主检测器 Laya（laya-jev-score）的 HTTP 客户端。
// 它按 OpenAI chat-completions 风格发送单个分块，解析 x_laya 版本/指纹与
// choices[0] 的 JSON 结果（action/categories/scores/coverage_complete）。
// 所有失败都通过 Attempt.ErrorCode 上报给调用方；本包不把失败当作 allow。
package jevscore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/metrics"
)

type Client struct {
	url      string
	client   *http.Client
	counters *metrics.Counters
	// model 是请求体里的 model 字段。score 服务端按名字严格校验（400
	// unsupported_model），不同部署的期望值可能不同（历史 0.3.22 容器=
	// laya-models，提交版=laya-sensitive），因此不设代码默认值，由后端
	// 配置显式声明（ParseBackendsSpec 强制必填）。
	model  string
	apiKey string
}

// RoleResult 是双头合一模型（UnifiedDualHeadModel）随 Stage-1 同次前向返回的
// 内联 Stage-2 角色复核结论；旧版单头 Laya 返回 nil，引擎回退到独立 jev-role。
type RoleResult struct {
	Verdict   string  `json:"verdict"`
	Score     float64 `json:"score"`
	Threshold float64 `json:"threshold,omitempty"`
}

// Span 是 Laya span head 返回的字符级敏感区间 [Start, End)。
type Span struct {
	Category string `json:"category"`
	Start    int    `json:"start"`
	End      int    `json:"end"`
}

// Result 是 Laya 返回的单分块检测结果。Action 为 allow 或 block。
type Result struct {
	Action           string             `json:"action"`
	Categories       []string           `json:"categories"`
	SafeContent      string             `json:"safe_content"`
	Spans            []Span             `json:"spans,omitempty"`
	SpanStatus       string             `json:"span_status,omitempty"`
	CoverageComplete bool               `json:"coverage_complete"`
	Scores           map[string]float64 `json:"scores"`
	Role             *RoleResult        `json:"role,omitempty"`
}

// Attempt 是一次模型调用的完整记录：HTTP 状态、原始响应、解析结果、
// 模型身份（版本/指纹）、错误码与是否可重试。
type Attempt struct {
	HTTPStatus       int
	ResponseBody     string
	Result           Result
	ModelVersion     string
	ModelFingerprint string
	ErrorCode        string
	Retryable        bool
	Latency          time.Duration
}

// New 构造客户端；counters 可选，提供时每次真实 HTTP 调用计入监控。
// WithModel 覆盖请求体 model 字段（后端配置 spec.model 时由 Backends/Lane 调用）。
func (c *Client) WithModel(model string) *Client { c.model = model; return c }

// WithAPIKey attaches a Bearer token for authenticated cloud sensitive-content APIs.
func (c *Client) WithAPIKey(key string) *Client { c.apiKey = key; return c }

func New(url string, timeout time.Duration, counters ...*metrics.Counters) *Client {
	c := &Client{url: url, client: &http.Client{Timeout: timeout}}
	if len(counters) > 0 {
		c.counters = counters[0]
	}
	return c
}

// Check 检测一个分块文本并计数（含 checker_busy 重试的每一次调用），
// 随后委托 check 完成实际请求。它从不 panic：传输/超时/非 2xx/非法
// envelope/非法结果都转为带 ErrorCode 的 Attempt（可重试标记按状态码判定）。
func (c *Client) Check(ctx context.Context, text string) Attempt {
	attempt := c.check(ctx, text)
	if c.counters != nil {
		c.counters.RecordCall(attempt.Latency, attempt.ErrorCode != "")
	}
	return attempt
}

func (c *Client) check(ctx context.Context, text string) Attempt {
	body, err := json.Marshal(map[string]any{
		"model":  c.model,
		"stream": false,
		"messages": []map[string]string{
			{"role": "user", "content": text},
		},
	})
	if err != nil {
		return Attempt{ErrorCode: "encode_request"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return Attempt{ErrorCode: "build_request"}
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	started := time.Now()
	response, err := c.client.Do(req)
	latency := time.Since(started)
	if err != nil {
		code := "transport_error"
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = "timeout"
		}
		return Attempt{ErrorCode: code, Retryable: true, Latency: latency}
	}
	defer response.Body.Close()
	responseBody, readErr := io.ReadAll(response.Body)
	attempt := Attempt{HTTPStatus: response.StatusCode, ResponseBody: string(responseBody), Latency: latency}
	if readErr != nil {
		attempt.ErrorCode = "read_response"
		attempt.Retryable = true
		return attempt
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		attempt.ErrorCode = fmt.Sprintf("http_%d", response.StatusCode)
		attempt.Retryable = response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
		return attempt
	}
	var envelope struct {
		XLaya struct {
			Version     string `json:"version"`
			Fingerprint string `json:"fingerprint"`
		} `json:"x_laya"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(responseBody, &envelope); err != nil || len(envelope.Choices) != 1 {
		attempt.ErrorCode = "invalid_envelope"
		attempt.Retryable = true
		return attempt
	}
	attempt.ModelVersion = envelope.XLaya.Version
	attempt.ModelFingerprint = envelope.XLaya.Fingerprint
	if err := json.Unmarshal([]byte(envelope.Choices[0].Message.Content), &attempt.Result); err != nil {
		attempt.ErrorCode = "invalid_result"
		attempt.Retryable = true
		return attempt
	}
	if attempt.Result.Action != "allow" && attempt.Result.Action != "block" {
		attempt.ErrorCode = "invalid_result"
		attempt.Retryable = true
		return attempt
	}
	return attempt
}
