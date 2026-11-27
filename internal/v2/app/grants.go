package app

import (
	"context"
	"errors"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/decision"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

const AllowGrantPolicyKey = "allow-grant"

var (
	ErrAllowGrantUnavailable = errors.New("allow_grant_unavailable")
	ErrTraceNotFound         = errors.New("trace_not_found")
	ErrTraceAmbiguous        = errors.New("trace_ambiguous")
)

// AllowGrant is a human-issued, time-limited, use-counted bypass for a specific
// (tool, canonical arguments) pair. It is never exposed via MCP tools so an
// audited agent cannot self-approve its own blocked commands.
type AllowGrant struct {
	ID            string    `json:"id"`
	SourceTraceID string    `json:"source_trace_id"`
	Tool          string    `json:"tool"`
	ArgsSHA256    string    `json:"args_sha256"`
	RemainingUses int       `json:"remaining_uses"`
	ExpiresAt     time.Time `json:"expires_at"`
	CreatedAt     time.Time `json:"created_at"`
}

// AllowGrantStore persists and atomically consumes temporary allow grants.
type AllowGrantStore interface {
	CreateAllowGrant(ctx context.Context, traceIDOrPrefix string, ttl time.Duration, uses int) (AllowGrant, error)
	ConsumeAllowGrant(ctx context.Context, tool string, argsJSON []byte) (AllowGrant, bool, error)
}

// CreateAllowGrant issues a temporary allow grant copied from an existing trace's
// (tool, arguments). Default ttl is 5 minutes and default uses is 1.
func (s *Service) CreateAllowGrant(traceIDOrPrefix string, ttl time.Duration, uses int) (AllowGrant, error) {
	store, ok := s.store.(AllowGrantStore)
	if !ok {
		return AllowGrant{}, ErrAllowGrantUnavailable
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	if uses <= 0 {
		uses = 1
	}
	if uses > 100 {
		uses = 100
	}
	return store.CreateAllowGrant(context.Background(), traceIDOrPrefix, ttl, uses)
}

func (s *Service) consumeAllowGrant(ctx context.Context, call domain.ToolCall) (AllowGrant, bool) {
	store, ok := s.store.(AllowGrantStore)
	if !ok {
		return AllowGrant{}, false
	}
	grant, matched, err := store.ConsumeAllowGrant(ctx, call.Tool, call.ArgumentsJSON)
	if err != nil || !matched {
		return AllowGrant{}, false
	}
	return grant, true
}

func (s *Service) submitAllowedByGrant(call domain.ToolCall, now time.Time) (SubmitResponse, error) {
	completed := now
	matched := true
	evals := []EvalRecord{{
		PolicyKey:       AllowGrantPolicyKey,
		PolicyVersion:   "v1",
		PolicyKind:      string(domain.KindAllowlist),
		Mode:            domain.ModeEnforce,
		Status:          domain.EvalSucceeded,
		Matched:         &matched,
		Effect:          string(domain.EffectAllow),
		Coverage:        domain.CoverageComplete,
		Attempts:        1,
		ListEffect:      string(domain.KindAllowlist),
		PrecedenceClass: string(domain.ClassIngressWhitelist),
		Priority:        1000,
	}}
	candidates := []decision.CandidateRow{{
		PolicyKey:       AllowGrantPolicyKey,
		PolicyVersion:   "v1",
		Effect:          string(domain.EffectAllow),
		Eligible:        true,
		PrecedenceClass: string(domain.ClassIngressWhitelist),
		PrecedenceValue: 500,
		Priority:        1000,
		Resolution:      string(domain.ResolutionSelected),
	}}
	record, replay, err := s.store.Put(context.Background(), Record{
		Call: call,
		Assessment: domain.RiskAssessment{
			TraceID:             call.TraceID,
			Status:              domain.AuditComplete,
			Decision:            domain.DecisionAllow,
			DecisionSource:      domain.SourceOverride,
			DecisionCoverage:    domain.CoverageComplete,
			ObservationCoverage: domain.CoverageComplete,
			Revision:            1,
			CreatedAt:           now,
			CompletedAt:         &completed,
		},
	}, nil, nil, evals, candidates)
	if err != nil {
		return SubmitResponse{}, err
	}
	return SubmitResponse{
		Status:         string(record.Assessment.Status),
		TraceID:        record.Call.TraceID,
		Replay:         replay,
		Decision:       record.Assessment.Decision,
		DecisionSource: record.Assessment.DecisionSource,
		Coverage:       record.Assessment.DecisionCoverage,
		StatusURL:      "/v2/traces/" + record.Call.TraceID,
	}, nil
}
