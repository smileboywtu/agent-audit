package app

import (
	"context"
	"sync"
	"time"
)

const sessionTTL = 12 * time.Hour

// AuthGate 是进程内鉴权状态：密码哈希、明文 token、抽样比例与登录会话。
// 单实例假设与监控采样器相同；写操作先落库再更新内存。
type AuthGate struct {
	mu        sync.RWMutex
	store     SettingsStore
	password  string
	httpToken string
	mcpToken  string
	httpAt    time.Time
	mcpAt     time.Time
	sampling  ReviewSampling
	sessions  map[string]time.Time
	now       func() time.Time
}

func NewAuthGate(store SettingsStore) *AuthGate {
	return &AuthGate{
		store:    store,
		sampling: DefaultReviewSampling(),
		sessions: map[string]time.Time{},
		now:      func() time.Time { return time.Now().UTC() },
	}
}

func (g *AuthGate) Load(ctx context.Context) error {
	snap, err := g.store.LoadSettings(ctx)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.apply(snap)
	return nil
}

func (g *AuthGate) apply(snap SettingsSnapshot) {
	g.password = snap.PasswordHash
	g.httpToken = snap.HTTPToken
	g.mcpToken = snap.MCPToken
	g.httpAt = snap.HTTPTokenUpdatedAt
	g.mcpAt = snap.MCPTokenUpdatedAt
	if snap.Sampling.Valid() {
		g.sampling = snap.Sampling
	}
}

// SeedTokens 只在库中对应 token 为空时写入环境变量种子，不覆盖已有值。
func (g *AuthGate) SeedTokens(ctx context.Context, httpToken, mcpToken string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.httpToken == "" && ValidToken(httpToken) {
		if err := g.store.PutSetting(ctx, SettingHTTPToken, tokenValue{Token: httpToken}, "system", "rotate_http_token"); err != nil {
			return err
		}
		g.httpToken = httpToken
		g.httpAt = g.now()
	}
	if g.mcpToken == "" && ValidToken(mcpToken) {
		if err := g.store.PutSetting(ctx, SettingMCPToken, tokenValue{Token: mcpToken}, "system", "rotate_mcp_token"); err != nil {
			return err
		}
		g.mcpToken = mcpToken
		g.mcpAt = g.now()
	}
	return nil
}

func (g *AuthGate) PasswordSet() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.password != ""
}

func (g *AuthGate) HTTPToken() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.httpToken
}

func (g *AuthGate) MCPToken() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.mcpToken
}

func (g *AuthGate) Sampling() ReviewSampling {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.sampling
}

// APIConfigured 表示 HTTP 面已有密码或 token，未配置时数据接口应要求初始化。
func (g *AuthGate) APIConfigured() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.password != "" || g.httpToken != ""
}

func (g *AuthGate) AllowBearer(token string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return tokensEqual(g.httpToken, token)
}

func (g *AuthGate) AllowSession(id string) bool {
	if id == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	expiry, ok := g.sessions[id]
	if !ok || !expiry.After(g.now()) {
		delete(g.sessions, id)
		return false
	}
	g.sessions[id] = g.now().Add(sessionTTL)
	return true
}

func (g *AuthGate) Login(password string) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.password == "" || !VerifyPassword(g.password, password) {
		return "", false
	}
	id, err := NewToken()
	if err != nil {
		return "", false
	}
	g.sessions[id] = g.now().Add(sessionTTL)
	return id, true
}

func (g *AuthGate) Logout(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.sessions, id)
}

// Setup 仅在尚未设置密码时可用，一次写入密码、token 与抽样比例。
// 空 token 由服务端生成。返回最终 token 明文。
func (g *AuthGate) Setup(ctx context.Context, password, httpToken, mcpToken string, sampling ReviewSampling) (string, string, error) {
	if err := validatePassword(password); err != nil {
		return "", "", err
	}
	if !sampling.Valid() {
		return "", "", ErrInvalidSetting
	}
	hash, err := HashPassword(password)
	if err != nil {
		return "", "", err
	}
	httpToken, err = resolveToken(httpToken)
	if err != nil {
		return "", "", err
	}
	mcpToken, err = resolveToken(mcpToken)
	if err != nil {
		return "", "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.password != "" {
		return "", "", ErrAlreadyConfigured
	}
	if err := g.store.PutSetting(ctx, SettingAdminPassword, passwordValue{Hash: hash}, AdminUsername, "setup"); err != nil {
		return "", "", err
	}
	if err := g.store.PutSetting(ctx, SettingHTTPToken, tokenValue{Token: httpToken}, AdminUsername, "setup"); err != nil {
		return "", "", err
	}
	if err := g.store.PutSetting(ctx, SettingMCPToken, tokenValue{Token: mcpToken}, AdminUsername, "setup"); err != nil {
		return "", "", err
	}
	if err := g.store.PutSetting(ctx, SettingReviewSampling, sampling, AdminUsername, "setup"); err != nil {
		return "", "", err
	}
	now := g.now()
	g.password = hash
	g.httpToken = httpToken
	g.mcpToken = mcpToken
	g.httpAt = now
	g.mcpAt = now
	g.sampling = sampling
	return httpToken, mcpToken, nil
}

func (g *AuthGate) SetPassword(ctx context.Context, oldPassword, newPassword string) error {
	if err := validatePassword(newPassword); err != nil {
		return err
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.password == "" || !VerifyPassword(g.password, oldPassword) {
		return ErrPasswordMismatch
	}
	if err := g.store.PutSetting(ctx, SettingAdminPassword, passwordValue{Hash: hash}, AdminUsername, "set_password"); err != nil {
		return err
	}
	g.password = hash
	return nil
}

func (g *AuthGate) SetHTTPToken(ctx context.Context, token string) (string, error) {
	token, err := resolveToken(token)
	if err != nil {
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.store.PutSetting(ctx, SettingHTTPToken, tokenValue{Token: token}, AdminUsername, "rotate_http_token"); err != nil {
		return "", err
	}
	g.httpToken = token
	g.httpAt = g.now()
	return token, nil
}

func (g *AuthGate) SetMCPToken(ctx context.Context, token string) (string, error) {
	token, err := resolveToken(token)
	if err != nil {
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.store.PutSetting(ctx, SettingMCPToken, tokenValue{Token: token}, AdminUsername, "rotate_mcp_token"); err != nil {
		return "", err
	}
	g.mcpToken = token
	g.mcpAt = g.now()
	return token, nil
}

func (g *AuthGate) SetSampling(ctx context.Context, sampling ReviewSampling) error {
	if !sampling.Valid() {
		return ErrInvalidSetting
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.store.PutSetting(ctx, SettingReviewSampling, sampling, AdminUsername, "update_sampling"); err != nil {
		return err
	}
	g.sampling = sampling
	return nil
}

// PublicView 是管理页可回看的设置。token 明文按需求可查看。
type SettingsView struct {
	Username           string    `json:"username"`
	PasswordSet        bool      `json:"password_set"`
	HTTPToken          string    `json:"http_token"`
	MCPToken           string    `json:"mcp_token"`
	HTTPTokenUpdatedAt time.Time `json:"http_token_updated_at,omitempty"`
	MCPTokenUpdatedAt  time.Time `json:"mcp_token_updated_at,omitempty"`
	HighRiskRate       float64   `json:"high_risk_rate"`
	NoRiskRate         float64   `json:"no_risk_rate"`
}

func (g *AuthGate) View() SettingsView {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return SettingsView{
		Username:           AdminUsername,
		PasswordSet:        g.password != "",
		HTTPToken:          g.httpToken,
		MCPToken:           g.mcpToken,
		HTTPTokenUpdatedAt: g.httpAt,
		MCPTokenUpdatedAt:  g.mcpAt,
		HighRiskRate:       g.sampling.HighRiskRate,
		NoRiskRate:         g.sampling.NoRiskRate,
	}
}

func (g *AuthGate) OpenSession() (string, error) {
	id, err := NewToken()
	if err != nil {
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sessions[id] = g.now().Add(sessionTTL)
	return id, nil
}

func resolveToken(token string) (string, error) {
	if token == "" {
		return NewToken()
	}
	if !ValidToken(token) {
		return "", ErrInvalidSetting
	}
	return token, nil
}
