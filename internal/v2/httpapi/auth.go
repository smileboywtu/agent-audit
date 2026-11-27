package httpapi

import (
	"crypto/subtle"
	"net"
	"net/http"
	"path"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
)

const sessionCookie = "aa_session"

// SetToken 启用 Bearer token 鉴权：所有 v2 端点（提交、查询、目录、绑定）都要求
// Authorization: Bearer <token>。token 为空表示开发模式，全部放行并应在启动日志告警。
// 生产路径使用 SetAuthGate；未挂 Gate 时保留本行为，避免既有测试改语义。
func (s *Server) SetToken(token string) { s.token = token }

// SetAuthGate 启用系统设置鉴权：HTTP token 与登录 Cookie 均可访问全部接口。
// 未设置密码且未设置 HTTP token 时，除初始化与静态页外一律拒绝。
func (s *Server) SetAuthGate(gate *app.AuthGate) { s.gate = gate }

// EnableWebDevNoAuth only opens the local read-only dashboard surface. It is
// intentionally separate from ingestion authentication and rejected for
// non-loopback listeners by main.
func (s *Server) EnableWebDevNoAuth() { s.webDevNoAuth = true }

// EnableLocalNoAuth disables authentication for personal loopback-only mode
// while keeping Settings/AuthGate readable in the WebUI. Callers must verify
// the listener is bound to loopback before enabling this.
func (s *Server) EnableLocalNoAuth() { s.localNoAuth = true }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.gate != nil {
		if !s.gateAllows(r) {
			code := "unauthorized"
			if !s.gate.APIConfigured() {
				code = "setup_required"
			}
			writeError(w, http.StatusUnauthorized, code)
			return
		}
		s.mux.ServeHTTP(w, r)
		return
	}
	if s.token != "" && r.URL.Path != "/v2/openapi.yaml" && r.URL.Path != "/healthz" && !(s.webDevNoAuth && webReadPath(r.URL.Path)) && !authorized(r, s.token) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) gateAllows(r *http.Request) bool {
	if s.localNoAuth {
		return true
	}
	if authExempt(r) || (s.webDevNoAuth && webReadPath(r.URL.Path)) {
		return true
	}
	if s.gate.AllowBearer(bearerToken(r)) {
		return true
	}
	if cookie, err := r.Cookie(sessionCookie); err == nil && s.gate.AllowSession(cookie.Value) {
		return true
	}
	return false
}

func authExempt(r *http.Request) bool {
	switch r.URL.Path {
	case "/healthz", "/v2/openapi.yaml", "/v2/auth/state":
		return true
	case "/v2/auth/login", "/v2/auth/setup":
		return r.Method == http.MethodPost
	}
	if r.Method != http.MethodGet {
		return false
	}
	name := path.Base(r.URL.Path)
	return r.URL.Path == "/" || r.URL.Path == "/login" ||
		r.URL.Path == "/policy-monitor" ||
		r.URL.Path == "/traces" || strings.HasPrefix(r.URL.Path, "/traces/") ||
		r.URL.Path == "/ingress" || strings.HasPrefix(r.URL.Path, "/ingress/") ||
		r.URL.Path == "/system" || strings.HasPrefix(r.URL.Path, "/system/") ||
		name == "dashboard.js" || name == "dashboard.css"
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return ""
	}
	return strings.TrimPrefix(h, prefix)
}

func webReadPath(path string) bool {
	return path == "/" || path == "/policy-monitor" ||
		path == "/traces" || strings.HasPrefix(path, "/traces/") ||
		path == "/ingress" || strings.HasPrefix(path, "/ingress/") ||
		path == "/system" || strings.HasPrefix(path, "/system/") ||
	path == "/dashboard.js" || path == "/dashboard.css" ||
	path == "/v2/dashboard" || path == "/v2/policies" || path == "/v2/global-policies" || path == "/v2/ingress-points" ||
	// 策略命中统计同样是只读聚合面，不含调用正文。
	path == "/v2/policy-stats" ||
		path == "/v2/traces" || strings.HasPrefix(path, "/v2/traces/") ||
		// 已复核列表是管理只读面：只有二审结论与引擎判定概要，不含工具调用正文。
		path == "/v2/reviews/reviewed"
}

func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

func authorized(r *http.Request, token string) bool {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(h, prefix)), []byte(token)) == 1
}
