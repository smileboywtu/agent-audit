package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func (s *Server) registerSettingsRoutes() {
	s.mux.HandleFunc("GET /v2/auth/state", s.authState)
	s.mux.HandleFunc("POST /v2/auth/setup", s.authSetup)
	s.mux.HandleFunc("POST /v2/auth/login", s.authLogin)
	s.mux.HandleFunc("POST /v2/auth/logout", s.authLogout)
	s.mux.HandleFunc("GET /v2/settings", s.getSettings)
	s.mux.HandleFunc("PUT /v2/settings/password", s.setPassword)
	s.mux.HandleFunc("PUT /v2/settings/http-token", s.setHTTPToken)
	s.mux.HandleFunc("PUT /v2/settings/mcp-token", s.setMCPToken)
	s.mux.HandleFunc("PUT /v2/settings/review-sampling", s.setReviewSampling)
}

func (s *Server) authState(w http.ResponseWriter, r *http.Request) {
	if s.gate == nil || s.localNoAuth {
		writeJSON(w, http.StatusOK, map[string]any{
			"auth_enabled": false, "password_set": s.gate != nil && s.gate.PasswordSet(), "authenticated": s.localNoAuth,
		})
		return
	}
	authenticated := false
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		authenticated = s.gate.AllowSession(cookie.Value)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_enabled":  true,
		"password_set":  s.gate.PasswordSet(),
		"authenticated": authenticated,
	})
}

func (s *Server) authSetup(w http.ResponseWriter, r *http.Request) {
	if s.gate == nil {
		writeError(w, http.StatusNotImplemented, "settings_unavailable")
		return
	}
	var body struct {
		Password     string  `json:"password"`
		HTTPToken    string  `json:"http_token"`
		MCPToken     string  `json:"mcp_token"`
		HighRiskRate float64 `json:"high_risk_rate"`
		NoRiskRate   float64 `json:"no_risk_rate"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	sampling := app.ReviewSampling{HighRiskRate: body.HighRiskRate, NoRiskRate: body.NoRiskRate}
	if body.HighRiskRate == 0 && body.NoRiskRate == 0 {
		sampling = app.DefaultReviewSampling()
	}
	httpToken, mcpToken, err := s.gate.Setup(r.Context(), body.Password, body.HTTPToken, body.MCPToken, sampling)
	if err != nil {
		writeSettingsError(w, err)
		return
	}
	s.setSession(w)
	writeJSON(w, http.StatusOK, map[string]any{
		"username": app.AdminUsername, "http_token": httpToken, "mcp_token": mcpToken,
		"high_risk_rate": sampling.HighRiskRate, "no_risk_rate": sampling.NoRiskRate,
	})
}

func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	if s.gate == nil {
		writeError(w, http.StatusNotImplemented, "settings_unavailable")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	id, ok := s.gate.Login(body.Password)
	if !ok {
		time.Sleep(300 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	http.SetCookie(w, sessionCookieValue(id))
	writeJSON(w, http.StatusOK, map[string]any{"username": app.AdminUsername})
}

func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	if s.gate != nil {
		if cookie, err := r.Cookie(sessionCookie); err == nil {
			s.gate.Logout(cookie.Value)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	if s.gate == nil {
		writeError(w, http.StatusNotImplemented, "settings_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.gate.View())
}

func (s *Server) setPassword(w http.ResponseWriter, r *http.Request) {
	if s.gate == nil {
		writeError(w, http.StatusNotImplemented, "settings_unavailable")
		return
	}
	var body struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if err := s.gate.SetPassword(r.Context(), body.OldPassword, body.NewPassword); err != nil {
		writeSettingsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) setHTTPToken(w http.ResponseWriter, r *http.Request) {
	s.writeToken(w, r, s.gateSetHTTP)
}

func (s *Server) setMCPToken(w http.ResponseWriter, r *http.Request) {
	s.writeToken(w, r, s.gateSetMCP)
}

func (s *Server) gateSetHTTP(r *http.Request, token string) (string, error) {
	return s.gate.SetHTTPToken(r.Context(), token)
}

func (s *Server) gateSetMCP(r *http.Request, token string) (string, error) {
	return s.gate.SetMCPToken(r.Context(), token)
}

func (s *Server) writeToken(w http.ResponseWriter, r *http.Request, save func(*http.Request, string) (string, error)) {
	if s.gate == nil {
		writeError(w, http.StatusNotImplemented, "settings_unavailable")
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	token, err := save(r, body.Token)
	if err != nil {
		writeSettingsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (s *Server) setReviewSampling(w http.ResponseWriter, r *http.Request) {
	if s.gate == nil {
		writeError(w, http.StatusNotImplemented, "settings_unavailable")
		return
	}
	var body struct {
		HighRiskRate float64 `json:"high_risk_rate"`
		NoRiskRate   float64 `json:"no_risk_rate"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	sampling := app.ReviewSampling{HighRiskRate: body.HighRiskRate, NoRiskRate: body.NoRiskRate}
	if err := s.gate.SetSampling(r.Context(), sampling); err != nil {
		writeSettingsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sampling)
}

func (s *Server) setSession(w http.ResponseWriter) {
	if s.gate == nil {
		return
	}
	id, err := s.gate.OpenSession()
	if err != nil {
		return
	}
	http.SetCookie(w, sessionCookieValue(id))
}

func sessionCookieValue(id string) *http.Cookie {
	return &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/",
		MaxAge: int(12 * time.Hour / time.Second), HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return false
	}
	return true
}

func writeSettingsError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, app.ErrAlreadyConfigured):
		writeError(w, http.StatusConflict, "already_configured")
	case errors.Is(err, app.ErrPasswordMismatch):
		writeError(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, app.ErrInvalidSetting):
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}
