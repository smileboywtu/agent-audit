package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	SettingAdminPassword  = "auth.admin_password"
	SettingHTTPToken      = "auth.http_token"
	SettingMCPToken       = "auth.mcp_token"
	SettingReviewSampling = "review.sampling"

	AdminUsername = "admin"

	minPasswordRunes = 8
	minTokenLen      = 32
	maxTokenLen      = 256

	argonTime    = 2
	argonMemory  = 16 * 1024
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
)

var (
	ErrSettingsUnavailable = errors.New("settings_unavailable")
	ErrPasswordMismatch    = errors.New("password_mismatch")
	ErrAlreadyConfigured   = errors.New("already_configured")
	ErrInvalidSetting      = errors.New("invalid_setting")
)

// ReviewSampling 是教师二审抽样比例。1 表示全量。
type ReviewSampling struct {
	HighRiskRate float64 `json:"high_risk_rate"`
	NoRiskRate   float64 `json:"no_risk_rate"`
}

func DefaultReviewSampling() ReviewSampling {
	return ReviewSampling{HighRiskRate: 1, NoRiskRate: 0.05}
}

func (s ReviewSampling) Valid() bool {
	return validRate(s.HighRiskRate) && validRate(s.NoRiskRate)
}

func validRate(rate float64) bool {
	return rate > 0 && rate <= 1
}

// SettingsSnapshot 是启动与鉴权使用的当前设置。密码只保留哈希。
type SettingsSnapshot struct {
	PasswordHash       string
	HTTPToken          string
	MCPToken           string
	HTTPTokenUpdatedAt time.Time
	MCPTokenUpdatedAt  time.Time
	Sampling           ReviewSampling
}

// SettingsStore 持久化系统设置。value 由调用方提供可 JSON 序列化的结构。
type SettingsStore interface {
	LoadSettings(context.Context) (SettingsSnapshot, error)
	PutSetting(context.Context, string, any, string, string) error
}

type passwordValue struct {
	Hash string `json:"hash"`
}

type tokenValue struct {
	Token string `json:"token"`
}

// MemorySettings 是设置的内存实现，供测试与无数据库场景使用。
type MemorySettings struct {
	mu      sync.Mutex
	values  map[string][]byte
	updated map[string]time.Time
}

func NewMemorySettings() *MemorySettings {
	return &MemorySettings{
		values:  map[string][]byte{},
		updated: map[string]time.Time{},
	}
}

func (m *MemorySettings) LoadSettings(context.Context) (SettingsSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return decodeSettings(m.values, m.updated)
}

func (m *MemorySettings) PutSetting(_ context.Context, key string, value any, _, _ string) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[key] = raw
	m.updated[key] = time.Now().UTC()
	return nil
}

func decodeSettings(values map[string][]byte, updated map[string]time.Time) (SettingsSnapshot, error) {
	snap := SettingsSnapshot{Sampling: DefaultReviewSampling()}
	if raw := values[SettingAdminPassword]; len(raw) > 0 {
		var item passwordValue
		if err := json.Unmarshal(raw, &item); err != nil {
			return snap, err
		}
		snap.PasswordHash = item.Hash
	}
	if raw := values[SettingHTTPToken]; len(raw) > 0 {
		var item tokenValue
		if err := json.Unmarshal(raw, &item); err != nil {
			return snap, err
		}
		snap.HTTPToken = item.Token
		snap.HTTPTokenUpdatedAt = updated[SettingHTTPToken]
	}
	if raw := values[SettingMCPToken]; len(raw) > 0 {
		var item tokenValue
		if err := json.Unmarshal(raw, &item); err != nil {
			return snap, err
		}
		snap.MCPToken = item.Token
		snap.MCPTokenUpdatedAt = updated[SettingMCPToken]
	}
	if raw := values[SettingReviewSampling]; len(raw) > 0 {
		var item ReviewSampling
		if err := json.Unmarshal(raw, &item); err != nil {
			return snap, err
		}
		if item.Valid() {
			snap.Sampling = item
		}
	}
	return snap, nil
}

func HashPassword(password string) (string, error) {
	if err := validatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum)), nil
}

func VerifyPassword(encoded, password string) bool {
	salt, sum, ok := decodePasswordHash(encoded)
	if !ok || password == "" {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return subtle.ConstantTimeCompare(got, sum) == 1
}

func decodePasswordHash(encoded string) ([]byte, []byte, bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return nil, nil, false
	}
	var memory, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return nil, nil, false
	}
	if memory != argonMemory || timeCost != argonTime || threads != argonThreads {
		return nil, nil, false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != argonSaltLen {
		return nil, nil, false
	}
	sum, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(sum) != argonKeyLen {
		return nil, nil, false
	}
	return salt, sum, true
}

func validatePassword(password string) error {
	if len([]rune(password)) < minPasswordRunes {
		return fmt.Errorf("%w: password", ErrInvalidSetting)
	}
	return nil
}

func NewToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func ValidToken(token string) bool {
	if len(token) < minTokenLen || len(token) > maxTokenLen {
		return false
	}
	for _, r := range token {
		if r <= ' ' || r > '~' {
			return false
		}
	}
	return true
}

func tokensEqual(left, right string) bool {
	if left == "" || right == "" || len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
