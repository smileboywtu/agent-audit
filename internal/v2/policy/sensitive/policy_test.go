package sensitive

import (
	"context"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/model/jevrole"
	"github.com/smileboywtu/agent-audit/internal/v2/model/jevscore"
	"github.com/smileboywtu/agent-audit/internal/v2/policy"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/sensitive/whitelist"
)

// fakeScorer 按脚本返回固定序列的 Attempt，验证 503 内联重试。
type fakeScorer struct {
	attempts []jevscore.Attempt
	calls    int
}

func (f *fakeScorer) Check(_ context.Context, _ string) jevscore.Attempt {
	if f.calls >= len(f.attempts) {
		return f.attempts[len(f.attempts)-1]
	}
	a := f.attempts[f.calls]
	f.calls++
	return a
}

func okAttempt() jevscore.Attempt {
	return jevscore.Attempt{
		HTTPStatus: 200,
		Result: jevscore.Result{
			Action:           "allow",
			CoverageComplete: true,
			Scores:           map[string]float64{"credentials": 0.01},
		},
		ModelVersion: "v", ModelFingerprint: "f",
	}
}

func TestBusyRetriesThenSucceeds(t *testing.T) {
	scorer := &fakeScorer{attempts: []jevscore.Attempt{
		{HTTPStatus: 503, ErrorCode: "http_503", Retryable: true},
		{HTTPStatus: 503, ErrorCode: "http_503", Retryable: true},
		okAttempt(),
	}}
	start := time.Now()
	out := Policy{Score: scorer}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, "some tool output")
	if out.Planned.Status != domain.EvalSucceeded {
		t.Fatalf("status=%s err=%s", out.Planned.Status, out.ErrorCode)
	}
	if out.Attempts != 3 {
		t.Fatalf("attempts=%d want 3", out.Attempts)
	}
	if elapsed := time.Since(start); elapsed < 2*time.Second {
		t.Fatalf("retry pacing not honored: %v", elapsed)
	}
}

func TestBusyExhaustedFails(t *testing.T) {
	scorer := &fakeScorer{attempts: []jevscore.Attempt{
		{HTTPStatus: 503, ErrorCode: "http_503", Retryable: true},
	}}
	out := Policy{Score: scorer}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, "some tool output")
	if out.Planned.Status != domain.EvalFailed || out.ErrorCode != "http_503" {
		t.Fatalf("status=%s err=%s", out.Planned.Status, out.ErrorCode)
	}
	if out.Attempts != busyRetries+1 {
		t.Fatalf("attempts=%d want %d", out.Attempts, busyRetries+1)
	}
}

// stubRole 按固定结果回放 Encoder 复核，并记录调用次数（验证 veto 短路）。
type stubRole struct {
	result jevrole.Result
	calls  int
}

func (s *stubRole) EvaluateChunks(_ context.Context, _ []string) jevrole.Result {
	s.calls++
	return s.result
}

func blockAttempt() jevscore.Attempt {
	return jevscore.Attempt{
		HTTPStatus: 200,
		Result: jevscore.Result{
			Action:           "block",
			Categories:       []string{"credentials"},
			CoverageComplete: true,
			Scores:           map[string]float64{"credentials": 0.9},
		},
		ModelVersion: "v", ModelFingerprint: "f",
	}
}

func testWhitelist(t *testing.T) *whitelist.Engine {
	t.Helper()
	engine, err := whitelist.DefaultEngine()
	if err != nil {
		t.Fatalf("default engine: %v", err)
	}
	return engine
}

// vetoText/keepText 来自 whitelist 引擎测试的已知形状：前者全部候选可解释
// （veto），后者含未解释凭据（keep）。
const (
	vetoText = "DB_PASSWORD=${DB_PASSWORD}"
	keepText = "DB_PASSWORD=Pw9xK2mQ7zR4#"
)

func stageByKey(t *testing.T, stages []policy.StageRecord, key string) policy.StageRecord {
	t.Helper()
	for _, s := range stages {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("stage %q not found in %v", key, stages)
	return policy.StageRecord{}
}

func TestShadowStagesKeepBlock(t *testing.T) {
	role := &stubRole{result: jevrole.Result{Verdict: "release", MaxScore: 0.1}}
	out := Policy{Score: &fakeScorer{attempts: []jevscore.Attempt{blockAttempt()}}, Rules: testWhitelist(t), Role: role}.
		Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, vetoText)
	if out.Planned.Status != domain.EvalSucceeded || out.Planned.Matched == nil || !*out.Planned.Matched {
		t.Fatalf("planned status=%s matched=%v", out.Planned.Status, out.Planned.Matched)
	}
	if out.Planned.Effect != domain.EffectBlock || len(out.Categories) == 0 {
		t.Fatalf("shadow veto must keep block, effect=%s categories=%d", out.Planned.Effect, len(out.Categories))
	}
	if role.calls != 1 {
		t.Fatalf("role calls=%d want 1", role.calls)
	}
	for _, key := range []string{"content-whitelist", "jev-role"} {
		if s := stageByKey(t, out.Stages, key); s.Mode != "shadow" {
			t.Fatalf("%s mode=%s want shadow", key, s.Mode)
		}
	}
}

func TestEnforceWhitelistVetoReleasesAndSkipsEncoder(t *testing.T) {
	role := &stubRole{result: jevrole.Result{Verdict: "release"}}
	out := Policy{Score: &fakeScorer{attempts: []jevscore.Attempt{blockAttempt()}}, Rules: testWhitelist(t), Role: role,
		WhitelistMode: domain.ModeEnforce, RoleMode: domain.ModeEnforce}.
		Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, vetoText)
	if out.Planned.Matched == nil || *out.Planned.Matched || out.Planned.Effect != domain.EffectNone {
		t.Fatalf("enforce veto must release, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	if len(out.Categories) != 0 {
		t.Fatalf("released call must clear categories, got %d", len(out.Categories))
	}
	if out.Planned.Status != domain.EvalSucceeded || out.Coverage != domain.CoverageComplete {
		t.Fatalf("status=%s coverage=%s", out.Planned.Status, out.Coverage)
	}
	if role.calls != 0 {
		t.Fatalf("encoder must be skipped after veto, calls=%d", role.calls)
	}
	veto := stageByKey(t, out.Stages, "content-whitelist")
	if veto.Mode != "enforce" || veto.Status != "succeeded" || veto.Matched == nil || !*veto.Matched || veto.Effect != "allow" {
		t.Fatalf("whitelist stage %+v", veto)
	}
	enc := stageByKey(t, out.Stages, "jev-role")
	if enc.Status != "skipped" || enc.Detail["reason"] != "whitelist_veto" {
		t.Fatalf("encoder stage %+v", enc)
	}
	if s := stageByKey(t, out.Stages, "jev-score"); s.Matched == nil || !*s.Matched {
		t.Fatalf("jev-score must keep true hit, %+v", s)
	}
}

func TestEnforceRoleReleaseAfterWhitelistKeep(t *testing.T) {
	role := &stubRole{result: jevrole.Result{Verdict: "release", MaxScore: 0.2, ModelVersion: "v014"}}
	out := Policy{Score: &fakeScorer{attempts: []jevscore.Attempt{blockAttempt()}}, Rules: testWhitelist(t), Role: role,
		WhitelistMode: domain.ModeEnforce, RoleMode: domain.ModeEnforce}.
		Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, keepText)
	if out.Planned.Matched == nil || *out.Planned.Matched || out.Planned.Effect != domain.EffectNone {
		t.Fatalf("enforce release must fold to allow, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	if len(out.Categories) != 0 {
		t.Fatalf("released call must clear categories, got %d", len(out.Categories))
	}
	if role.calls != 1 {
		t.Fatalf("role calls=%d want 1", role.calls)
	}
	wl := stageByKey(t, out.Stages, "content-whitelist")
	if wl.Matched == nil || *wl.Matched || wl.Effect != "none" {
		t.Fatalf("whitelist must keep, %+v", wl)
	}
	enc := stageByKey(t, out.Stages, "jev-role")
	if enc.Mode != "enforce" || enc.Status != "succeeded" || enc.Matched == nil || !*enc.Matched {
		t.Fatalf("encoder stage %+v", enc)
	}
}

func TestEnforceRoleKeepStaysBlocked(t *testing.T) {
	role := &stubRole{result: jevrole.Result{Verdict: "keep", MaxScore: 0.9}}
	out := Policy{Score: &fakeScorer{attempts: []jevscore.Attempt{blockAttempt()}}, Rules: testWhitelist(t), Role: role,
		WhitelistMode: domain.ModeEnforce, RoleMode: domain.ModeEnforce}.
		Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, keepText)
	if out.Planned.Matched == nil || !*out.Planned.Matched || out.Planned.Effect != domain.EffectBlock {
		t.Fatalf("keep must stay block, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	if len(out.Categories) == 0 {
		t.Fatal("blocked call must keep categories")
	}
}

func TestEnforceRoleFailureStaysBlocked(t *testing.T) {
	role := &stubRole{result: jevrole.Result{Verdict: "keep", Err: "connection refused"}}
	out := Policy{Score: &fakeScorer{attempts: []jevscore.Attempt{blockAttempt()}}, Rules: testWhitelist(t), Role: role,
		WhitelistMode: domain.ModeEnforce, RoleMode: domain.ModeEnforce}.
		Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, keepText)
	if out.Planned.Matched == nil || !*out.Planned.Matched || out.Planned.Effect != domain.EffectBlock {
		t.Fatalf("failed stage must keep block, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	enc := stageByKey(t, out.Stages, "jev-role")
	if enc.Status != "failed" || enc.Error != "connection refused" {
		t.Fatalf("encoder stage %+v", enc)
	}
}

func TestBindingShadowKeepsShadowSemantics(t *testing.T) {
	role := &stubRole{result: jevrole.Result{Verdict: "release"}}
	out := Policy{Score: &fakeScorer{attempts: []jevscore.Attempt{blockAttempt()}}, Rules: testWhitelist(t), Role: role,
		WhitelistMode: domain.ModeEnforce, RoleMode: domain.ModeEnforce}.
		Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeShadow}, vetoText)
	if out.Planned.Matched == nil || !*out.Planned.Matched || out.Planned.Effect != domain.EffectBlock {
		t.Fatalf("shadow binding must never fold, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	if role.calls != 1 {
		t.Fatalf("shadow binding keeps full observation, role calls=%d", role.calls)
	}
}

func TestNilStageComponentsKeepBlock(t *testing.T) {
	out := Policy{Score: &fakeScorer{attempts: []jevscore.Attempt{blockAttempt()}},
		WhitelistMode: domain.ModeEnforce, RoleMode: domain.ModeEnforce}.
		Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, vetoText)
	if out.Planned.Matched == nil || !*out.Planned.Matched || out.Planned.Effect != domain.EffectBlock {
		t.Fatalf("skipped stages must keep block, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	for _, key := range []string{"content-whitelist", "jev-role"} {
		if s := stageByKey(t, out.Stages, key); s.Status != "skipped" {
			t.Fatalf("%s status=%s want skipped", key, s.Status)
		}
	}
}

func blockAttemptWithRole(verdict string, score float64) jevscore.Attempt {
	a := blockAttempt()
	a.ModelVersion = "v1.8-unified-dual-head"
	a.Result.Role = &jevscore.RoleResult{Verdict: verdict, Score: score, Threshold: 0.5}
	return a
}

func TestInlineDualHeadRoleReleaseSkipsExternalRole(t *testing.T) {
	role := &stubRole{result: jevrole.Result{Verdict: "keep", MaxScore: 0.99}}
	out := Policy{
		Score:         &fakeScorer{attempts: []jevscore.Attempt{blockAttemptWithRole("release", 0.12)}},
		Rules:         testWhitelist(t),
		Role:          role,
		WhitelistMode: domain.ModeEnforce,
		RoleMode:      domain.ModeEnforce,
	}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, keepText)
	if out.Planned.Matched == nil || *out.Planned.Matched || out.Planned.Effect != domain.EffectNone {
		t.Fatalf("inline release must fold to allow, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	if role.calls != 0 {
		t.Fatalf("external role client must not be called when inline role present, calls=%d", role.calls)
	}
	enc := stageByKey(t, out.Stages, "jev-role")
	if enc.Status != "succeeded" || enc.Matched == nil || !*enc.Matched || enc.Detail["source"] != "inline" {
		t.Fatalf("inline role stage unexpected: %+v", enc)
	}
}

func TestInlineDualHeadRoleKeepStaysBlockedWithoutExternalRole(t *testing.T) {
	out := Policy{
		Score:         &fakeScorer{attempts: []jevscore.Attempt{blockAttemptWithRole("keep", 0.92)}},
		Rules:         testWhitelist(t),
		Role:          nil,
		WhitelistMode: domain.ModeEnforce,
		RoleMode:      domain.ModeEnforce,
	}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, keepText)
	if out.Planned.Matched == nil || !*out.Planned.Matched || out.Planned.Effect != domain.EffectBlock {
		t.Fatalf("inline keep must stay block, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	enc := stageByKey(t, out.Stages, "jev-role")
	if enc.Status != "succeeded" || enc.Matched == nil || *enc.Matched || enc.Detail["verdict"] != "keep" || enc.Detail["source"] != "inline" {
		t.Fatalf("inline keep stage unexpected: %+v", enc)
	}
}

func TestInlineDualHeadMultiChunkFailClosed(t *testing.T) {
	// Fill with 'a' so text is non-empty and splits into 2 chunks.
	buf := make([]byte, chunkRunes+100)
	for i := range buf {
		buf[i] = 'a'
	}
	longText := string(buf)
	out := Policy{
		Score: &fakeScorer{attempts: []jevscore.Attempt{
			blockAttemptWithRole("release", 0.15),
			blockAttemptWithRole("keep", 0.88),
		}},
		WhitelistMode: domain.ModeEnforce,
		RoleMode:      domain.ModeEnforce,
	}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, longText)
	if out.Planned.Matched == nil || !*out.Planned.Matched || out.Planned.Effect != domain.EffectBlock {
		t.Fatalf("multi-chunk inline role must fail-closed on any keep, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	enc := stageByKey(t, out.Stages, "jev-role")
	if enc.Detail["verdict"] != "keep" || enc.Detail["max_score"] != 0.88 {
		t.Fatalf("multi-chunk inline role detail unexpected: %+v", enc.Detail)
	}
	scoreStage := stageByKey(t, out.Stages, "jev-score")
	scoreRole, ok := scoreStage.Detail["role"].(map[string]any)
	if !ok || scoreRole["verdict"] != "keep" || scoreRole["max_score"] != 0.88 {
		t.Fatalf("jev-score detail must retain inline role, got %+v", scoreStage.Detail)
	}
}

func TestInlineDualHeadAllowRetainsRoleInScoreDetail(t *testing.T) {
	allowAttempt := okAttempt()
	allowAttempt.ModelVersion = "v1.8-unified-dual-head"
	allowAttempt.Result.Role = &jevscore.RoleResult{Verdict: "release", Score: 0.055, Threshold: 0.5}
	out := Policy{
		Score:         &fakeScorer{attempts: []jevscore.Attempt{allowAttempt}},
		WhitelistMode: domain.ModeEnforce,
		RoleMode:      domain.ModeEnforce,
	}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, "benign status ok")
	if out.Planned.Matched == nil || *out.Planned.Matched || out.Planned.Effect != domain.EffectNone {
		t.Fatalf("allow expected, matched=%v effect=%s", out.Planned.Matched, out.Planned.Effect)
	}
	scoreStage := stageByKey(t, out.Stages, "jev-score")
	roleDetail, ok := scoreStage.Detail["role"].(map[string]any)
	if !ok || roleDetail["verdict"] != "release" || roleDetail["max_score"] != 0.055 || roleDetail["threshold"] != 0.5 {
		t.Fatalf("allow jev-score detail must retain inline role, got %+v", scoreStage.Detail)
	}
}

func TestSafeContentRedactionEnforceAndShadow(t *testing.T) {
	a := blockAttemptWithRole("keep", 0.94)
	a.Result.SafeContent = "export AWS_ACCESS_KEY_ID=[REDACTED]"
	out := Policy{
		Score:         &fakeScorer{attempts: []jevscore.Attempt{a}},
		WhitelistMode: domain.ModeEnforce,
		RoleMode:      domain.ModeEnforce,
	}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, "export AWS_ACCESS_KEY_ID=AKIA4X9M2Q7P8L3K6N5R")
	if !out.Redacted || out.SafeContent != "export AWS_ACCESS_KEY_ID=[REDACTED]" {
		t.Fatalf("enforce block must expose safe_content, got redacted=%v safe=%q", out.Redacted, out.SafeContent)
	}

	// Shadow mode must never emit Redacted=true.
	shadowOut := Policy{
		Score:         &fakeScorer{attempts: []jevscore.Attempt{a}},
		WhitelistMode: domain.ModeEnforce,
		RoleMode:      domain.ModeEnforce,
	}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeShadow}, "export AWS_ACCESS_KEY_ID=AKIA4X9M2Q7P8L3K6N5R")
	if shadowOut.Redacted || shadowOut.SafeContent != "" {
		t.Fatalf("shadow mode must not redact, got redacted=%v safe=%q", shadowOut.Redacted, shadowOut.SafeContent)
	}

	// Inline role release must clear Redacted/SafeContent.
	rel := blockAttemptWithRole("release", 0.1)
	rel.Result.SafeContent = "should-not-be-used"
	relOut := Policy{
		Score:         &fakeScorer{attempts: []jevscore.Attempt{rel}},
		WhitelistMode: domain.ModeEnforce,
		RoleMode:      domain.ModeEnforce,
	}.Run(catalog.Binding{PolicyKey: "sensitive-content", Mode: domain.ModeEnforce}, "benign placeholder")
	if relOut.Redacted || relOut.SafeContent != "" {
		t.Fatalf("released chunk must not redact, got redacted=%v safe=%q", relOut.Redacted, relOut.SafeContent)
	}
}
