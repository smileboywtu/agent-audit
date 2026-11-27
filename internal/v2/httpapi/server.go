// Package httpapi 暴露 v2 对外 HTTP 契约：Tool Call 提交、trace 查询、策略目录、
// 接入点列表与绑定切换。它只做请求解码/校验、鉴权边界与错误映射，
// 业务编排全部委托给 app.Service。请求体有大小上限，响应统一 no-store，
// 拒绝未知字段。
package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/mcptools"
)

// Server 将 app.Service 包装为 http.Handler 并注册全部 v2 路由。
type Server struct {
	service      *app.Service
	mux          *http.ServeMux
	token        string
	webDevNoAuth bool
	localNoAuth  bool
	gate         *app.AuthGate
}

func New(service *app.Service) *Server {
	s := &Server{service: service, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /v2/tool-calls", s.submit)
	s.mux.HandleFunc("POST /v2/traces/{trace_id}/allow", s.allowTrace)
	s.mux.HandleFunc("GET /v2/traces/{trace_id}", s.get)
	s.mux.HandleFunc("GET /v2/traces", s.traces)
	s.mux.HandleFunc("GET /v2/dashboard", s.dashboard)
	s.mux.HandleFunc("GET /v2/policies", s.policies)
	s.mux.HandleFunc("GET /v2/global-policies", s.globalPolicies)
	s.mux.HandleFunc("GET /v2/ingress-points", s.ingress)
	s.mux.HandleFunc("PUT /v2/ingress-points/{agent}/{app}/bindings/{policy}", s.bind)
	s.mux.HandleFunc("PUT /v2/ingress-points/{agent}/{app}/status", s.setIngressStatus)
	s.registerPolicyRoutes()
	s.registerExpressionRoutes()
	s.registerReviewRoutes()
	s.registerObservabilityRoutes()
	s.registerSettingsRoutes()
	s.mux.HandleFunc("GET /v2/openapi.yaml", serveOpenAPI)
	s.mux.HandleFunc("GET /", s.web)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return s
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// The production image is FROM scratch and has no zoneinfo database. China
	// Standard Time has a stable UTC+8 offset, so use a fixed location here.
	location := time.FixedZone("Asia/Shanghai", 8*60*60)
	now := time.Now().In(location)
	until := now
	from := now.Add(-24 * time.Hour)
	if raw := q.Get("from"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
			return
		}
		from = parsed
	}
	if raw := q.Get("until"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
			return
		}
		until = parsed
	}
	if !from.Before(until) || until.Sub(from) > 366*24*time.Hour {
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
	result, err := s.service.Dashboard(app.DashboardFilter{From: from.UTC(), Until: until.UTC(), Agent: agent, App: appKey, Bucket: bucket})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func dashboardAgent(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	return domain.NormalizeAgentType(raw)
}

// traceRange 在 rawFrom/rawUntil 都缺省且带 trace_id 模糊搜索时放宽默认窗口：
// trace_id 不是时间键，粘贴旧记录 ID 不应被“最近 24h”挡住；上限仍受 366 天校验。
func rangeWithTraceSearch(rawFrom, rawUntil, traceID string) (time.Time, time.Time, bool) {
	if traceID != "" && rawFrom == "" && rawUntil == "" {
		until := time.Now().UTC()
		return until.Add(-366 * 24 * time.Hour), until, true
	}
	return traceRange(rawFrom, rawUntil)
}

func (s *Server) traces(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	traceID, err := traceIDPrefix(q.Get("trace_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	from, until, ok := rangeWithTraceSearch(q.Get("from"), q.Get("until"), traceID)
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
	decision := q.Get("decision")
	if decision != "" && decision != "allow" && decision != "block" && decision != "unknown" {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	listPage, limit, err := pageParams(q.Get("page"), q.Get("limit"))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	page, err := s.service.ListTraces(app.TraceFilter{From: from, Until: until, Agent: agent, App: appKey, Decision: decision, Status: q.Get("status"), Category: q.Get("category"), PolicyKey: q.Get("policy_key"), TraceID: traceID, Cursor: q.Get("cursor"), Page: listPage, Limit: limit})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// pageParams 解析管理页标准分页参数：page 从 1 起，limit 夹在 1-100（默认 25）。
// page 参数优先于 cursor；不传 page（或为 0）时保持 cursor 模式兼容。
func pageParams(rawPage, rawLimit string) (int, int, error) {
	listPage := 0
	if rawPage != "" {
		parsed, err := strconv.Atoi(rawPage)
		if err != nil || parsed < 1 {
			return 0, 0, fmt.Errorf("invalid page")
		}
		listPage = parsed
	}
	limit := 25
	if rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > 100 {
			return 0, 0, fmt.Errorf("invalid limit")
		}
		limit = parsed
	}
	return listPage, limit, nil
}

func traceRange(rawFrom, rawUntil string) (time.Time, time.Time, bool) {
	until := time.Now().UTC()
	from := until.Add(-24 * time.Hour)
	var err error
	if rawFrom != "" {
		from, err = time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			return time.Time{}, time.Time{}, false
		}
	}
	if rawUntil != "" {
		until, err = time.Parse(time.RFC3339, rawUntil)
		if err != nil {
			return time.Time{}, time.Time{}, false
		}
	}
	return from, until, from.Before(until) && until.Sub(from) <= 366*24*time.Hour
}

// traceIDPrefix 校验 trace_id 模糊搜索输入：trim + 小写，空串放行，
// 其余必须是 1-32 位十六进制（trace_id 主键为小写 hex，前缀走主键索引）。
func traceIDPrefix(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > 32 {
		return "", fmt.Errorf("%w: trace_id prefix", domain.ErrInvalidRequestError)
	}
	for _, r := range trimmed {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return "", fmt.Errorf("%w: trace_id prefix", domain.ErrInvalidRequestError)
		}
	}
	return trimmed, nil
}

// submit 处理 POST /v2/tool-calls：限制 1MB 请求体、严格 JSON、解析嵌套 result.text，
// 再交给 Service；async 新建返回 202，其余返回 200。
func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	var payload struct {
		app.SubmitRequest
		Result struct {
			Text string `json:"text"`
		} `json:"result"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	req := payload.SubmitRequest
	req.ResultText = payload.Result.Text
	req.ClientIP = clientIP(r)
	resp, err := s.service.Submit(req)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	status := http.StatusOK
	if req.Mode == string(domain.ExecutionAsync) && !resp.Replay {
		status = http.StatusAccepted
		resp.Status = string(domain.AuditAccepted)
	}
	writeJSON(w, status, resp)
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("detail") == "1" {
		detail, ok, err := s.service.TraceDetail(r.PathValue("trace_id"))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		if !ok {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		writeJSON(w, http.StatusOK, detail)
		return
	}
	resp, ok, err := s.service.Get(r.PathValue("trace_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) policies(w http.ResponseWriter, _ *http.Request) {
	defs := catalog.IngressDefinitions()
	if !s.service.SensitiveConfigured() {
		for i := range defs {
			if defs[i].Key == "sensitive-content" {
				defs[i].Allowed = []domain.PolicyMode{domain.ModeOff}
				defs[i].Description = "未配置敏感内容检测 API（启动时传入 --sensitive-url / AGENT_AUDIT_SENSITIVE_URL 后启用）。"
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": defs})
}

func (s *Server) globalPolicies(w http.ResponseWriter, _ *http.Request) {
	var items []catalog.Definition
	for _, def := range catalog.Definitions() {
		if def.Class == domain.ClassSystemWhitelist || def.Class == domain.ClassSystemBlacklist {
			items = append(items, def)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"policies": items,
		"mcp_tool_allowlist": map[string]any{
			"policy_key": mcptools.PolicyKey,
			"tools":      mcptools.Names,
			"match":      "exact, or a non-empty client prefix separated by _ or __",
		},
	})
}

func (s *Server) ingress(w http.ResponseWriter, r *http.Request) {
	items, err := s.service.ListIngress()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	// 默认隐藏已关闭（disabled）的接入点；管理对话框用 include_disabled=1 拉全量。
	if r.URL.Query().Get("include_disabled") != "1" {
		filtered := items[:0]
		for _, item := range items {
			if item.Status != domain.IngressDisabled {
				filtered = append(filtered, item)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"ingress_points": items})
}

// setIngressStatus 处理 PUT /v2/ingress-points/{agent}/{app}/status：管理开关
// 只接受 active/disabled 两个状态（开关语义），写入走 revision 乐观锁与审计。
func (s *Server) setIngressStatus(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status           domain.IngressStatus `json:"status"`
		ExpectedRevision int64                `json:"expected_revision"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	if body.Status != domain.IngressActive && body.Status != domain.IngressDisabled {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	item, err := s.service.SetIngressStatus(r.PathValue("agent"), r.PathValue("app"), body.Status, body.ExpectedRevision, "web")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) bind(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode             domain.PolicyMode `json:"mode"`
		ExpectedRevision int64             `json:"expected_revision"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || !body.Mode.Valid() || body.ExpectedRevision < 1 {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	item, err := s.service.SetBinding(r.PathValue("agent"), r.PathValue("app"), r.PathValue("policy"), body.Mode, body.ExpectedRevision, "web")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func clientIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	return net.IPv4zero
}

// writeServiceError 把领域错误码映射为 HTTP 状态：not_found→404，冲突类→409，
// 保护类→403，其余请求类错误→400。
func writeServiceError(w http.ResponseWriter, err error) {
	var coded domain.ErrorCodeError
	if errors.As(err, &coded) {
		status := http.StatusBadRequest
		switch coded.Code {
		case domain.ErrIdentityConflict, domain.ErrRevisionConflict,
			domain.ErrStaleEvidence, domain.ErrFeedbackIdentityConflict,
			domain.ErrReviewLeaseExpired, domain.ErrPolicyKeyConflict,
			domain.ErrPolicyNameConflict,
			domain.ErrPolicyInUse:
			status = http.StatusConflict
		case domain.ErrSystemPolicyProtected, domain.ErrPolicyNotEditable:
			status = http.StatusForbidden
		case domain.ErrPolicyNotFound, domain.ErrBindingNotFound:
			status = http.StatusNotFound
		}
		writeError(w, status, coded.Code)
		return
	}
	writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
