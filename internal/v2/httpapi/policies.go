// 名单策略管理端点：策略 CRUD、版本历史、全局绑定与接入点绑定。
// 所有写操作使用 expected_revision 乐观锁并写管理审计；请求体严格 JSON
// （未知字段拒绝、64KB 上限）；错误码稳定映射。鉴权复用 Server 的 Bearer
// token 边界（auth.go），/v2/admin/* 不在任何豁免名单中。
package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

const maxPolicyBodyBytes = 1 << 16

func (s *Server) registerPolicyRoutes() {
	s.mux.HandleFunc("GET /v2/admin/policies", s.listPolicies)
	s.mux.HandleFunc("POST /v2/admin/policies", s.createPolicy)
	s.mux.HandleFunc("GET /v2/admin/policies/{policy}", s.getPolicy)
	s.mux.HandleFunc("PUT /v2/admin/policies/{policy}", s.updatePolicy)
	s.mux.HandleFunc("DELETE /v2/admin/policies/{policy}", s.deletePolicy)
	s.mux.HandleFunc("GET /v2/admin/policies/{policy}/versions", s.policyVersions)
	s.mux.HandleFunc("GET /v2/admin/policies/{policy}/versions/{version}", s.policyVersionDetail)
	s.mux.HandleFunc("GET /v2/admin/policy-bindings/global", s.globalListBindings)
	s.mux.HandleFunc("PUT /v2/admin/policy-bindings/global/{policy}", s.setGlobalListBinding)
	s.mux.HandleFunc("DELETE /v2/admin/policy-bindings/global/{policy}", s.deleteGlobalListBinding)
	s.mux.HandleFunc("GET /v2/ingress-points/{agent}/{app}/list-bindings", s.ingressListBindings)
	s.mux.HandleFunc("GET /v2/ingress-points/{agent}/{app}/list-policies", s.ingressListPolicies)
	s.mux.HandleFunc("PUT /v2/ingress-points/{agent}/{app}/list-bindings/{policy}", s.setIngressListBinding)
	s.mux.HandleFunc("DELETE /v2/ingress-points/{agent}/{app}/list-bindings/{policy}", s.deleteIngressListBinding)
}

// decodePolicyBody 严格解析请求体，拒绝未知字段并限制大小。
func decodePolicyBody(w http.ResponseWriter, r *http.Request, payload any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxPolicyBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(payload); err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return false
	}
	return true
}

type policyPayload struct {
	PolicyKey        string              `json:"policy_key"`
	DisplayName      string              `json:"display_name"`
	Description      string              `json:"description"`
	Effect           domain.PolicyKind   `json:"effect"`
	TargetType       domain.ListTarget   `json:"target_type"`
	Configuration    domain.ListConfig   `json:"configuration"`
	Entries          []domain.ListEntry  `json:"entries"`
	ExpectedRevision int64               `json:"expected_revision"`
	Status           domain.ListStatus   `json:"status"`
}

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	views, err := s.service.ListPolicies(r.URL.Query().Get("include_archived") == "1")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": views})
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	var body policyPayload
	if !decodePolicyBody(w, r, &body) {
		return
	}
	policy := domain.ListPolicy{
		Key:         body.PolicyKey,
		DisplayName: body.DisplayName,
		Description: body.Description,
		Effect:      body.Effect,
		Target:      body.TargetType,
		Config:      body.Configuration,
		Status:      domain.ListActive,
	}
	created, err := s.service.CreateListPolicy(policy, body.Entries, "web")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	policy, entries, err := s.service.GetListPolicy(r.PathValue("policy"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy, "entries": entries})
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	var body policyPayload
	if !decodePolicyBody(w, r, &body) {
		return
	}
	// 纯状态切换（归档/恢复）：entries 缺省且携带 status 时走独立通道，
	// 避免与版本发布共用一次 revision 自增。
	if body.Status != "" && body.Entries == nil {
		updated, err := s.service.SetListPolicyStatus(
			r.PathValue("policy"), body.Status, body.ExpectedRevision, "web")
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, updated)
		return
	}
	updated, err := s.service.UpdateListPolicy(
		r.PathValue("policy"), body.DisplayName, body.Description, body.Entries,
		body.ExpectedRevision, "web")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	if err := s.service.DeleteListPolicy(r.PathValue("policy"), "web"); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) policyVersions(w http.ResponseWriter, r *http.Request) {
	versions, err := s.service.ListPolicyVersions(r.PathValue("policy"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
}

func (s *Server) policyVersionDetail(w http.ResponseWriter, r *http.Request) {
	policyKey := r.PathValue("policy")
	version, err := parseVersionPath(r.PathValue("version"))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	policyDef, snapshot, err := s.service.ListSnapshot(policyKey, version)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": policyDef, "version": snapshot})
}

func parseVersionPath(raw string) (int64, error) {
	if raw == "" {
		return 0, errors.New("empty version")
	}
	var version int64
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("invalid version")
		}
		version = version*10 + int64(raw[i]-'0')
		if version > 1<<40 {
			return 0, errors.New("version overflow")
		}
	}
	if version < 1 {
		return 0, errors.New("version must be positive")
	}
	return version, nil
}

func (s *Server) globalListBindings(w http.ResponseWriter, _ *http.Request) {
	bindings, err := s.service.ListGlobalListBindings()
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bindings": bindings})
}

func (s *Server) setGlobalListBinding(w http.ResponseWriter, r *http.Request) {
	s.setListBindingScope(w, r, domain.ListScopeGlobal)
}

func (s *Server) deleteGlobalListBinding(w http.ResponseWriter, r *http.Request) {
	s.deleteListBindingScope(w, r, domain.ListScopeGlobal)
}

func (s *Server) ingressListBindings(w http.ResponseWriter, r *http.Request) {
	bindings, err := s.service.ListIngressListBindings(r.PathValue("agent"), r.PathValue("app"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bindings": bindings})
}

// ingressListPolicies 处理 GET .../list-policies：接入点视角的名单策略合并
// 视图（含未挂载策略；生效模式 = 覆盖 ?? 全局 ?? 未评估）。
func (s *Server) ingressListPolicies(w http.ResponseWriter, r *http.Request) {
	items, err := s.service.IngressListPolicies(r.PathValue("agent"), r.PathValue("app"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	if items == nil {
		items = []domain.IngressListPolicyRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) setIngressListBinding(w http.ResponseWriter, r *http.Request) {
	s.setListBindingScope(w, r, domain.ListScopeIngress)
}

func (s *Server) deleteIngressListBinding(w http.ResponseWriter, r *http.Request) {
	s.deleteListBindingScope(w, r, domain.ListScopeIngress)
}

type bindingPayload struct {
	Mode             domain.PolicyMode `json:"mode"`
	ExpectedRevision int64             `json:"expected_revision"`
}

func (s *Server) setListBindingScope(w http.ResponseWriter, r *http.Request, scope domain.ListScope) {
	var body bindingPayload
	if !decodePolicyBody(w, r, &body) || !body.Mode.Valid() || body.ExpectedRevision < 0 {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	binding, err := s.service.SetListBinding(
		r.PathValue("policy"), scope, r.PathValue("agent"), r.PathValue("app"),
		body.Mode, body.ExpectedRevision, "web")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, binding)
}

func (s *Server) deleteListBindingScope(w http.ResponseWriter, r *http.Request, scope domain.ListScope) {
	var body struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	if r.ContentLength > 0 {
		if !decodePolicyBody(w, r, &body) {
			return
		}
	}
	if err := s.service.DeleteListBinding(
		r.PathValue("policy"), scope, r.PathValue("agent"), r.PathValue("app"),
		body.ExpectedRevision, "web"); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
