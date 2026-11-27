// 条件表达式策略管理端点：策略 CRUD、版本历史、试跑、全局绑定与接入点
// 绑定。与名单策略管理端点同构：请求体严格 JSON（未知字段拒绝）、
// expected_revision 乐观锁、稳定错误码映射。policy_key 对 Web 非必填，
// 缺省时由服务端生成（管理页不展示 key）。
package httpapi

import (
	"net/http"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/expr"
)

func (s *Server) registerExpressionRoutes() {
	s.mux.HandleFunc("GET /v2/admin/expression-language", s.expressionLanguage)
	s.mux.HandleFunc("GET /v2/admin/expression-policies", s.listExpressionPolicies)
	s.mux.HandleFunc("POST /v2/admin/expression-policies", s.createExpressionPolicy)
	s.mux.HandleFunc("POST /v2/admin/expression-policies/validate", s.validateExpressionPolicy)
	s.mux.HandleFunc("GET /v2/admin/expression-policies/{policy}", s.getExpressionPolicy)
	s.mux.HandleFunc("PUT /v2/admin/expression-policies/{policy}", s.updateExpressionPolicy)
	s.mux.HandleFunc("DELETE /v2/admin/expression-policies/{policy}", s.deleteExpressionPolicy)
	s.mux.HandleFunc("GET /v2/admin/expression-policies/{policy}/versions", s.expressionPolicyVersions)
	s.mux.HandleFunc("GET /v2/admin/expression-policies/{policy}/versions/{version}", s.expressionPolicyVersionDetail)
	s.mux.HandleFunc("GET /v2/admin/expression-bindings/global", s.globalExpressionBindings)
	s.mux.HandleFunc("PUT /v2/admin/expression-bindings/global/{policy}", s.setGlobalExpressionBinding)
	s.mux.HandleFunc("DELETE /v2/admin/expression-bindings/global/{policy}", s.deleteGlobalExpressionBinding)
	s.mux.HandleFunc("GET /v2/ingress-points/{agent}/{app}/expression-policies", s.ingressExpressionPolicies)
	s.mux.HandleFunc("GET /v2/ingress-points/{agent}/{app}/expression-bindings", s.ingressExpressionBindings)
	s.mux.HandleFunc("PUT /v2/ingress-points/{agent}/{app}/expression-bindings/{policy}", s.setIngressExpressionBinding)
	s.mux.HandleFunc("DELETE /v2/ingress-points/{agent}/{app}/expression-bindings/{policy}", s.deleteIngressExpressionBinding)
}

type expressionRulePayload struct {
	Key         string `json:"key"`
	Description string `json:"description"`
	Source      string `json:"source"`
}

type expressionPolicyPayload struct {
	PolicyKey        string                    `json:"policy_key"`
	DisplayName      string                    `json:"display_name"`
	Description      string                    `json:"description"`
	Effect           domain.PolicyKind         `json:"effect"`
	Combiner         domain.ExpressionCombiner `json:"combiner"`
	Rules            []expressionRulePayload   `json:"rules"`
	ExpectedRevision int64                     `json:"expected_revision"`
	Status           domain.ListStatus         `json:"status"`
}

func (p expressionPolicyPayload) domainRules() []domain.ExpressionRule {
	if p.Rules == nil {
		return nil
	}
	rules := make([]domain.ExpressionRule, 0, len(p.Rules))
	for _, rule := range p.Rules {
		rules = append(rules, domain.ExpressionRule{
			Key: rule.Key, Description: rule.Description, Source: rule.Source,
		})
	}
	return rules
}

// expressionKeyFromName 委托 app.ExpressionKeyFromName：key 对调用方可省，
// 展示名转 slug（中文落成 policy-<时间戳>），与 MCP 通道共享生成规则。
func expressionKeyFromName(name, provided string) string {
	return app.ExpressionKeyFromName(name, provided)
}

// expressionLanguage 返回 expr-v1 编写参考，管理页语法弹窗与 MCP
// audit_expression_help 共用同一份事实源（expr.LanguageReference）。
func (s *Server) expressionLanguage(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, expr.LanguageReference(r.URL.Query().Get("lang")))
}

func (s *Server) listExpressionPolicies(w http.ResponseWriter, r *http.Request) {
	views, err := s.service.ListExpressionPolicies(r.URL.Query().Get("include_archived") == "1")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": views})
}

func (s *Server) createExpressionPolicy(w http.ResponseWriter, r *http.Request) {
	var body expressionPolicyPayload
	if !decodePolicyBody(w, r, &body) {
		return
	}
	if body.Effect != domain.KindAllowlist && body.Effect != domain.KindDenylist {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	policy := domain.ExpressionPolicy{
		Key:         expressionKeyFromName(body.DisplayName, body.PolicyKey),
		DisplayName: body.DisplayName,
		Description: body.Description,
		Effect:      body.Effect,
		Combiner:    body.Combiner,
		Status:      domain.ListActive,
	}
	created, err := s.service.CreateExpressionPolicy(policy, body.domainRules(), "web")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) getExpressionPolicy(w http.ResponseWriter, r *http.Request) {
	policy, rules, err := s.service.GetExpressionPolicy(r.PathValue("policy"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy, "rules": rules})
}

func (s *Server) updateExpressionPolicy(w http.ResponseWriter, r *http.Request) {
	var body expressionPolicyPayload
	if !decodePolicyBody(w, r, &body) {
		return
	}
	// 纯状态切换（归档/恢复）：rules 缺省且携带 status 时走独立通道，
	// 不与版本发布共用一次 revision 自增。
	if body.Status != "" && body.Rules == nil {
		updated, err := s.service.SetExpressionPolicyStatus(
			r.PathValue("policy"), body.Status, body.ExpectedRevision, "web")
		if err != nil {
			writeServiceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, updated)
		return
	}
	updated, err := s.service.UpdateExpressionPolicy(
		r.PathValue("policy"), body.DisplayName, body.Description, body.Combiner,
		body.domainRules(), body.ExpectedRevision, "web")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deleteExpressionPolicy(w http.ResponseWriter, r *http.Request) {
	if err := s.service.DeleteExpressionPolicy(r.PathValue("policy"), "web"); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) expressionPolicyVersions(w http.ResponseWriter, r *http.Request) {
	versions, err := s.service.ExpressionPolicyVersions(r.PathValue("policy"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
}

func (s *Server) expressionPolicyVersionDetail(w http.ResponseWriter, r *http.Request) {
	policyKey := r.PathValue("policy")
	version, err := parseVersionPath(r.PathValue("version"))
	if err != nil {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	snapshot, err := s.service.ExpressionVersionDetail(policyKey, version)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": snapshot})
}

type validateExpressionPayload struct {
	Combiner      domain.ExpressionCombiner `json:"combiner"`
	Rules         []expressionRulePayload   `json:"rules"`
	SampleTraceID string                    `json:"sample_trace_id"`
}

func (s *Server) validateExpressionPolicy(w http.ResponseWriter, r *http.Request) {
	var body validateExpressionPayload
	if !decodePolicyBody(w, r, &body) {
		return
	}
	rules := make([]domain.ExpressionRule, 0, len(body.Rules))
	for _, rule := range body.Rules {
		rules = append(rules, domain.ExpressionRule{
			Key: rule.Key, Description: rule.Description, Source: rule.Source,
		})
	}
	verdicts, err := s.service.ValidateExpression(app.ValidateExpressionRequest{
		Combiner: body.Combiner, Rules: rules, SampleTraceID: body.SampleTraceID,
	})
	if err != nil {
		writeServiceError(w, err)
		return
	}
	if verdicts == nil {
		verdicts = []app.RuleVerdict{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": verdicts})
}

func (s *Server) globalExpressionBindings(w http.ResponseWriter, _ *http.Request) {
	bindings, err := s.service.ListGlobalExpressionBindings()
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bindings": bindings})
}

func (s *Server) setGlobalExpressionBinding(w http.ResponseWriter, r *http.Request) {
	s.setExpressionBindingScope(w, r, domain.ListScopeGlobal)
}

func (s *Server) deleteGlobalExpressionBinding(w http.ResponseWriter, r *http.Request) {
	s.deleteExpressionBindingScope(w, r, domain.ListScopeGlobal)
}

func (s *Server) ingressExpressionPolicies(w http.ResponseWriter, r *http.Request) {
	items, err := s.service.IngressExpressionPolicies(r.PathValue("agent"), r.PathValue("app"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	if items == nil {
		items = []domain.IngressExpressionPolicyRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) ingressExpressionBindings(w http.ResponseWriter, r *http.Request) {
	bindings, err := s.service.ListIngressExpressionBindings(r.PathValue("agent"), r.PathValue("app"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bindings": bindings})
}

func (s *Server) setIngressExpressionBinding(w http.ResponseWriter, r *http.Request) {
	s.setExpressionBindingScope(w, r, domain.ListScopeIngress)
}

func (s *Server) deleteIngressExpressionBinding(w http.ResponseWriter, r *http.Request) {
	s.deleteExpressionBindingScope(w, r, domain.ListScopeIngress)
}

func (s *Server) setExpressionBindingScope(w http.ResponseWriter, r *http.Request, scope domain.ListScope) {
	var body bindingPayload
	if !decodePolicyBody(w, r, &body) || !body.Mode.Valid() || body.ExpectedRevision < 0 {
		writeError(w, http.StatusBadRequest, domain.ErrInvalidRequest)
		return
	}
	binding, err := s.service.SetExpressionBinding(
		r.PathValue("policy"), scope, r.PathValue("agent"), r.PathValue("app"),
		body.Mode, body.ExpectedRevision, "web")
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, binding)
}

func (s *Server) deleteExpressionBindingScope(w http.ResponseWriter, r *http.Request, scope domain.ListScope) {
	var body struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	if r.ContentLength > 0 {
		if !decodePolicyBody(w, r, &body) {
			return
		}
	}
	if err := s.service.DeleteExpressionBinding(
		r.PathValue("policy"), scope, r.PathValue("agent"), r.PathValue("app"),
		body.ExpectedRevision, "web"); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
