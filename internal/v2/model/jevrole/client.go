// Package jevrole 是 stage-2 角色复核编码器服务（v014 mDeBERTa 分类器，
// laya-jev-role）的 HTTP 客户端。服务复核 stage-1 被拦下的分块；
// verdict "release" 表示没有分块像真实的敏感泄露。所有故障都 fail-open：
// verdict 保持 "keep" 并置 Err，调用方据此记录失败并继续拦截。
package jevrole

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/metrics"
)

type Client struct {
	baseURL  string
	http     *http.Client
	counters *metrics.Counters
}

type Result struct {
	Verdict      string    `json:"verdict"` // release 或 keep
	MaxScore     float64   `json:"max_score"`
	ChunkScores  []float64 `json:"chunk_scores"`
	ModelVersion string    `json:"model_version"`
	Threshold    float64   `json:"threshold"`
	LatencyMs    int64     `json:"latency_ms"`
	Err          string    `json:"error,omitempty"`
}

// New 构造客户端；counters 可选，提供时每次 EvaluateChunks 调用计入监控。
func New(baseURL string, timeout time.Duration, counters ...*metrics.Counters) *Client {
	c := &Client{baseURL: baseURL, http: &http.Client{Timeout: timeout}}
	if len(counters) > 0 {
		c.counters = counters[0]
	}
	return c
}

// Health 返回服务就绪状态及其模型版本。
func (c *Client) Health(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/health", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("health status %d", resp.StatusCode)
	}
	var body struct {
		ModelVersion string `json:"model_version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", err
	}
	return body.ModelVersion, nil
}

// EvaluateChunks 对被拦分块文本打分并计数。任何传输/服务错误都以
// Result{Verdict: "keep", Err: ...} 返回（fail-open），Err 非空计为失败。
func (c *Client) EvaluateChunks(ctx context.Context, texts []string) (res Result) {
	started := time.Now()
	defer func() {
		if c.counters != nil {
			c.counters.RecordCall(time.Since(started), res.Err != "")
		}
	}()
	payload, err := json.Marshal(map[string]any{
		"chunks": func() []map[string]string {
			out := make([]map[string]string, 0, len(texts))
			for _, t := range texts {
				out = append(out, map[string]string{"text": t})
			}
			return out
		}(),
	})
	if err != nil {
		return Result{Verdict: "keep", Err: err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/stage2/evaluate", bytes.NewReader(payload))
	if err != nil {
		return Result{Verdict: "keep", Err: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return Result{Verdict: "keep", Err: err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Result{Verdict: "keep", Err: err.Error()}
	}
	if resp.StatusCode != http.StatusOK {
		return Result{Verdict: "keep", Err: fmt.Sprintf("status %d: %s", resp.StatusCode, string(body)[:min(len(body), 200)])}
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return Result{Verdict: "keep", Err: err.Error()}
	}
	if res.Verdict != "release" && res.Verdict != "keep" {
		return Result{Verdict: "keep", Err: "unexpected verdict " + res.Verdict}
	}
	return res
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
