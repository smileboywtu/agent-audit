package domain

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

const DefaultAppKey = "default"

var (
	agentTypePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,62}$`)
	appKeyPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// NormalizeAppKey 把缺失、空白或显式 default 的 app 归一到保留键 "default"。
// 返回的 key 用于身份，display 保留去掉首尾空白后的原值（非空时）。
func NormalizeAppKey(raw string) (key, display string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultAppKey, DefaultAppKey, nil
	}
	key = strings.ToLower(trimmed)
	if !appKeyPattern.MatchString(key) {
		return "", "", fmt.Errorf("%w: app %q", ErrInvalidRequestError, raw)
	}
	return key, trimmed, nil
}

// NormalizeAgentType 转小写并校验 agent 身份。
func NormalizeAgentType(raw string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if !agentTypePattern.MatchString(key) {
		return "", fmt.Errorf("%w: agent_type %q", ErrInvalidRequestError, raw)
	}
	return key, nil
}

// ErrorCodeError 让任意包抛出可被 HTTP/MCP 层识别的稳定错误码，
// 而不必导入具体错误类型。
var ErrInvalidRequestError = ErrorCodeError{Code: ErrInvalidRequest}

type ErrorCodeError struct {
	Code string
}

func (e ErrorCodeError) Error() string { return e.Code }

// IngressPoint 是一个接入点（agent_type + app_key 身份）。
// auto_discovered 表示由真实流量自动发现而非后台手工创建。
type IngressPoint struct {
	ID             string         `json:"id"`
	AgentType      string         `json:"agent_type"`
	AppKey         string         `json:"app_key"`
	DisplayName    string         `json:"display_name"`
	Status         IngressStatus  `json:"status"`
	AutoDiscovered bool           `json:"auto_discovered"`
	Revision       int64          `json:"revision"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// Validate 校验接入点身份已规范化、app_key 合法、display_name/status/revision
// 均有效。写入数据库前必经此门。
func (p IngressPoint) Validate() error {
	if _, err := NormalizeAgentType(p.AgentType); err != nil {
		return err
	}
	if p.AgentType != strings.ToLower(p.AgentType) {
		return fmt.Errorf("%w: agent_type must be canonical", ErrInvalidRequestError)
	}
	if !appKeyPattern.MatchString(p.AppKey) {
		return fmt.Errorf("%w: app_key", ErrInvalidRequestError)
	}
	if p.DisplayName == "" || !p.Status.Valid() || p.Revision < 1 || p.ID == "" {
		return fmt.Errorf("%w: ingress point", ErrInvalidRequestError)
	}
	return nil
}
