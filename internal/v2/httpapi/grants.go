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

func (s *Server) allowTrace(w http.ResponseWriter, r *http.Request) {
	traceID := r.PathValue("trace_id")
	var body struct {
		TTLSeconds int `json:"ttl_seconds"`
		Uses       int `json:"uses"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
			return
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &body); err != nil {
				writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
				return
			}
		}
	}
	ttl := time.Duration(body.TTLSeconds) * time.Second
	grant, err := s.service.CreateAllowGrant(traceID, ttl, body.Uses)
	if err != nil {
		switch {
		case errors.Is(err, app.ErrAllowGrantUnavailable):
			writeError(w, http.StatusNotImplemented, "allow_grant_unavailable")
		case errors.Is(err, app.ErrTraceNotFound):
			writeError(w, http.StatusNotFound, "trace_not_found")
		case errors.Is(err, app.ErrTraceAmbiguous):
			writeError(w, http.StatusConflict, "trace_ambiguous")
		case errors.Is(err, domain.ErrInvalidRequestError):
			writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		default:
			writeError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}
	writeJSON(w, http.StatusOK, grant)
}
