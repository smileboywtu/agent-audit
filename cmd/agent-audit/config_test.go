package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigLoadingAndServerURLResolution(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
listen: 127.0.0.1:38989
mcp_listen: 127.0.0.1:38990
api_token: "test-token-123456789012345678901234567890"
no_auth: false
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Listen != "127.0.0.1:38989" || cfg.MCPListen != "127.0.0.1:38990" {
		t.Fatalf("unexpected listen values: %+v", cfg)
	}
	if cfg.NoAuth == nil || *cfg.NoAuth != false {
		t.Fatalf("expected no_auth=false, got %v", cfg.NoAuth)
	}

	// Derives server URL from config.listen automatically.
	t.Setenv("AGENT_AUDIT_URL", "")
	if got := effectiveServerURL("", cfg); got != "http://127.0.0.1:38989" {
		t.Fatalf("expected derived url http://127.0.0.1:38989, got %q", got)
	}

	// Normalizes trailing /v2/tool-calls from AGENT_AUDIT_URL.
	t.Setenv("AGENT_AUDIT_URL", "http://127.0.0.1:38989/v2/tool-calls/")
	if got := effectiveServerURL("", cfg); got != "http://127.0.0.1:38989" {
		t.Fatalf("expected normalized url http://127.0.0.1:38989, got %q", got)
	}

	// Explicit flag wins over env and config.
	if got := effectiveServerURL("http://127.0.0.1:9999/v2/tool-calls", cfg); got != "http://127.0.0.1:9999" {
		t.Fatalf("expected flag url http://127.0.0.1:9999, got %q", got)
	}
}
