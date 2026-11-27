package httpapi

import (
	"net/http"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// policyStats 返回策略监控页的命中趋势与逐策略统计（只读聚合）。
func (s *Server) policyStats(w http.ResponseWriter, r *http.Request) {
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
	bucket := q.Get("bucket")
	if bucket == "" || bucket == "auto" {
		bucket = "hour"
		if until.Sub(from) > 72*time.Hour {
			bucket = "day"
		}
	}
	if bucket != "hour" && bucket != "day" {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	result, err := s.service.PolicyStats(app.PolicyStatsFilter{
		From: from, Until: until, Agent: agent, App: appKey, Bucket: bucket,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, result)
}
