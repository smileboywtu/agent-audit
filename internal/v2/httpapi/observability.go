package httpapi

import (
	"net/http"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// registerObservabilityRoutes 注册接入点统计与系统负载（只读）。
func (s *Server) registerObservabilityRoutes() {
	s.mux.HandleFunc("GET /v2/ingress-stats", s.ingressStats)
	s.mux.HandleFunc("GET /v2/policy-stats", s.policyStats)
	s.mux.HandleFunc("GET /v2/admin/system-status", s.systemStatus)
	s.mux.HandleFunc("GET /v2/system/tps/history", s.tpsHistory)
}

func (s *Server) ingressStats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, until, ok := traceRange(q.Get("from"), q.Get("until"))
	if !ok {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	agent, err := dashboardAgent(q.Get("agent"))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	appKey := q.Get("app")
	if appKey != "" {
		appKey, _, err = domain.NormalizeAppKey(appKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
			return
		}
	}
	result, err := s.service.IngressStats(app.IngressStatsFilter{
		From: from, Until: until, Agent: agent, App: appKey, PolicyKey: q.Get("policy_key"),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) systemStatus(w http.ResponseWriter, r *http.Request) {
	window := 5 * time.Minute
	if raw := r.URL.Query().Get("window"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed <= 0 || parsed > 6*time.Hour {
			writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
			return
		}
		window = parsed
	}
	writeJSON(w, http.StatusOK, s.service.SystemStatus(window))
}

// tpsHistory 返回引擎与模型的 TPS 历史时序（1 分钟桶，默认近 24h，
// 最大跨 15 天——超出保留期的桶已被采样器清理）。
func (s *Server) tpsHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, until, ok := traceRange(q.Get("from"), q.Get("until"))
	if !ok || until.Sub(from) > 15*24*time.Hour {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	result, err := s.service.TPSHistory(from, until, q.Get("metric"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, result)
}
