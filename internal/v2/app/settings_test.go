package app

import (
	"context"
	"testing"
	"time"
)

func TestPasswordHashAndTokenRules(t *testing.T) {
	hash, err := HashPassword("correct-password")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(hash, "correct-password") || VerifyPassword(hash, "wrong-password") {
		t.Fatal("password verify mismatch")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	token, err := NewToken()
	if err != nil || !ValidToken(token) {
		t.Fatalf("token %q err=%v", token, err)
	}
	if ValidToken("short") || ValidToken("has space and is long enough to pass length") {
		t.Fatal("invalid token accepted")
	}
}

func TestAuthGateSetupLoginAndRotation(t *testing.T) {
	gate := NewAuthGate(NewMemorySettings())
	gate.now = func() time.Time { return time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC) }
	ctx := context.Background()
	if err := gate.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if gate.PasswordSet() || gate.APIConfigured() {
		t.Fatal("fresh gate should require setup")
	}
	httpToken, mcpToken, err := gate.Setup(ctx, "admin-pass", "", "", DefaultReviewSampling())
	if err != nil || !ValidToken(httpToken) || !ValidToken(mcpToken) {
		t.Fatalf("setup tokens=%q %q err=%v", httpToken, mcpToken, err)
	}
	if _, _, err := gate.Setup(ctx, "admin-pass", "", "", DefaultReviewSampling()); err != ErrAlreadyConfigured {
		t.Fatalf("second setup err=%v", err)
	}
	if _, ok := gate.Login("wrong-pass"); ok {
		t.Fatal("wrong password logged in")
	}
	session, ok := gate.Login("admin-pass")
	if !ok || !gate.AllowSession(session) {
		t.Fatal("login session rejected")
	}
	if !gate.AllowBearer(httpToken) || gate.AllowBearer("other-token-value-that-is-long-enough") {
		t.Fatal("bearer check failed")
	}
	next, err := gate.SetHTTPToken(ctx, "custom-http-token-pasted-by-admin-01")
	if err != nil || next != "custom-http-token-pasted-by-admin-01" || gate.HTTPToken() != next {
		t.Fatalf("rotate http token %q err=%v", next, err)
	}
	if _, err := gate.SetMCPToken(ctx, "short"); err == nil {
		t.Fatal("short mcp token accepted")
	}
	if err := gate.SetSampling(ctx, ReviewSampling{HighRiskRate: 1, NoRiskRate: 0.05}); err != nil {
		t.Fatal(err)
	}
	if err := gate.SetSampling(ctx, ReviewSampling{HighRiskRate: 0, NoRiskRate: 0.05}); err == nil {
		t.Fatal("zero rate accepted")
	}
	if err := gate.SetPassword(ctx, "admin-pass", "new-admin-pass"); err != nil {
		t.Fatal(err)
	}
	if _, ok := gate.Login("new-admin-pass"); !ok {
		t.Fatal("new password rejected")
	}
	view := gate.View()
	if view.HTTPToken == "" || view.MCPToken == "" || view.Username != AdminUsername {
		t.Fatalf("view hides tokens: %+v", view)
	}
}

func TestSeedTokensDoesNotOverwrite(t *testing.T) {
	store := NewMemorySettings()
	gate := NewAuthGate(store)
	ctx := context.Background()
	if err := gate.Load(ctx); err != nil {
		t.Fatal(err)
	}
	const seeded = "env-http-token-0123456789abcdef01"
	if err := gate.SeedTokens(ctx, seeded, "env-mcp-token-0123456789abcdef01"); err != nil {
		t.Fatal(err)
	}
	if err := gate.SeedTokens(ctx, "other-http-token-0123456789abcdef01", ""); err != nil {
		t.Fatal(err)
	}
	if gate.HTTPToken() != seeded {
		t.Fatalf("seed overwrote token: %s", gate.HTTPToken())
	}
}
