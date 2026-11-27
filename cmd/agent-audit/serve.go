package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	v2http "github.com/smileboywtu/agent-audit/internal/v2/httpapi"
	"github.com/smileboywtu/agent-audit/internal/v2/mcp"
	"github.com/smileboywtu/agent-audit/internal/v2/metrics"
	"github.com/smileboywtu/agent-audit/internal/v2/model/jevscore"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/sensitive"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/sensitive/whitelist"
	"github.com/smileboywtu/agent-audit/internal/v2/store/sqlite"
)

func defaultDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "agent-audit.db"
	}
	return filepath.Join(home, ".agent-audit", "audit.db")
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	configPath := fs.String("config", "", "Config file path (default ~/.agent-audit/config.yaml)")
	listen := fs.String("listen", "", "HTTP listen address (default 127.0.0.1:8767)")
	mcpListen := fs.String("mcp-listen", "", "MCP Streamable HTTP listen address (default 127.0.0.1:8769; 'off' to disable)")
	dbPath := fs.String("db", "", "SQLite database file path (default ~/.agent-audit/audit.db)")
	noAuthFlag := fs.String("no-auth", "", "Disable WebUI/API auth on loopback: true|false (default true)")
	apiToken := fs.String("token", "", "Optional HTTP Bearer token (32-256 chars)")
	mcpToken := fs.String("mcp-token", "", "Optional MCP Bearer token (32-256 chars)")
	sensitiveURL := fs.String("sensitive-url", "", "Optional remote sensitive-content API URL")
	sensitiveAPIKey := fs.String("sensitive-api-key", "", "Optional Bearer API key for sensitive-content API")
	sensitiveModel := fs.String("sensitive-model", "", "Model name for remote sensitive-content API (default laya-sensitive)")
	sensitiveAction := fs.String("sensitive-action", "", "Action for sensitive content: mask (default) | block | shadow | off")
	_ = fs.Parse(args)

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("%v", err)
	}
	resolvedListen := firstNonEmpty(*listen, os.Getenv("AGENT_AUDIT_LISTEN"), cfg.Listen, "127.0.0.1:8767")
	resolvedMCPListen := firstNonEmpty(*mcpListen, os.Getenv("AGENT_AUDIT_MCP_LISTEN"), cfg.MCPListen, "127.0.0.1:8769")
	resolvedDB := expandHome(firstNonEmpty(*dbPath, os.Getenv("AGENT_AUDIT_DB"), cfg.DB, defaultDBPath()))
	resolvedAPIToken := firstNonEmpty(*apiToken, os.Getenv("AGENT_AUDIT_API_TOKEN"), cfg.APIToken)
	resolvedMCPToken := firstNonEmpty(*mcpToken, os.Getenv("AGENT_AUDIT_MCP_TOKEN"), cfg.MCPToken)
	resolvedSensitiveURL := firstNonEmpty(*sensitiveURL, os.Getenv("AGENT_AUDIT_SENSITIVE_URL"), cfg.SensitiveURL)
	resolvedSensitiveKey := firstNonEmpty(*sensitiveAPIKey, os.Getenv("AGENT_AUDIT_SENSITIVE_API_KEY"), cfg.SensitiveAPIKey)
	resolvedSensitiveModel := firstNonEmpty(*sensitiveModel, os.Getenv("AGENT_AUDIT_SENSITIVE_MODEL"), cfg.SensitiveModel, "laya-sensitive")
	resolvedSensitiveAction := effectiveSensitiveAction(*sensitiveAction, cfg)

	resolvedNoAuth := true
	if cfg.NoAuth != nil {
		resolvedNoAuth = *cfg.NoAuth
	}
	if envNoAuth := strings.TrimSpace(os.Getenv("AGENT_AUDIT_NO_AUTH")); envNoAuth != "" {
		resolvedNoAuth = envNoAuth == "1" || strings.EqualFold(envNoAuth, "true")
	}
	if flagVal := strings.TrimSpace(*noAuthFlag); flagVal != "" {
		resolvedNoAuth = flagVal == "1" || strings.EqualFold(flagVal, "true")
	}

	if resolvedNoAuth && !isLoopbackListen(resolvedListen) {
		log.Fatalf("refusing to run with --no-auth on non-loopback address %q; bind to 127.0.0.1 or set no_auth: false", resolvedListen)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	store, err := sqlite.Open(ctx, resolvedDB)
	cancel()
	if err != nil {
		log.Fatalf("sqlite open %s: %v", resolvedDB, err)
	}
	defer func() { _ = store.Close() }()

	var sensitivePolicy sensitive.Policy
	var endpoints []app.ModelEndpoint
	if resolvedSensitiveURL != "" {
		if err := validateRemoteURL(resolvedSensitiveURL); err != nil {
			log.Fatalf("invalid --sensitive-url: %v", err)
		}
		wl, err := whitelist.DefaultEngine()
		if err != nil {
			log.Fatalf("content whitelist: %v", err)
		}
		counters := &metrics.Counters{}
		client := jevscore.New(resolvedSensitiveURL, 30*time.Second, counters).
			WithModel(resolvedSensitiveModel).
			WithAPIKey(resolvedSensitiveKey)
		sensitivePolicy = sensitive.Policy{
			Score:         client,
			Rules:         wl,
			WhitelistMode: domain.ModeEnforce,
			RoleMode:      domain.ModeEnforce,
		}
		endpoints = append(endpoints, app.ModelEndpoint{
			Name:     "sensitive-content-api",
			Counters: counters,
		})
		if err := store.SetSensitiveEnabled(context.Background(), resolvedSensitiveAction != "off"); err != nil {
			log.Fatalf("enable sensitive binding: %v", err)
		}
		log.Printf("sensitive-content API enabled: %s (model=%s, action=%s)", sanitizeURLForLog(resolvedSensitiveURL), resolvedSensitiveModel, resolvedSensitiveAction)
	} else {
		if err := store.SetSensitiveEnabled(context.Background(), false); err != nil {
			log.Fatalf("disable sensitive binding: %v", err)
		}
		log.Printf("sensitive-content API not configured; sensitive-content policy defaulted to off")
	}

	svc := app.New(store, store, domain.NewTraceIDGenerator()).
		WithSensitive(sensitivePolicy).
		WithListPolicies(store).
		WithExpressions(store).
		WithModelEndpoints(endpoints...).
		WithInlineAsync()

	gate := app.NewAuthGate(store)
	if err := gate.Load(context.Background()); err != nil {
		log.Fatalf("load settings: %v", err)
	}
	if resolvedAPIToken != "" || resolvedMCPToken != "" {
		if err := gate.SeedTokens(context.Background(), resolvedAPIToken, resolvedMCPToken); err != nil {
			log.Fatalf("seed token: %v", err)
		}
	}

	server := v2http.New(svc)
	server.SetAuthGate(gate)
	if resolvedNoAuth {
		server.EnableLocalNoAuth()
	}

	if addr := strings.TrimSpace(resolvedMCPListen); addr != "" && !strings.EqualFold(addr, "off") {
		if !isLoopbackListen(addr) {
			log.Fatalf("refusing to bind MCP server to non-loopback address %q", addr)
		}
		mcpSrv := mcp.New(svc)
		mcpSrv.SetTokenFunc(gate.MCPToken)
		go func() {
			log.Printf("agent-audit MCP listening on http://%s/mcp", addr)
			s := &http.Server{Addr: addr, Handler: mcpSrv, ReadHeaderTimeout: 10 * time.Second}
			if err := s.ListenAndServe(); err != nil {
				log.Printf("mcp server stopped: %v", err)
			}
		}()
	}

	log.Printf("agent-audit %s listening on http://%s (db=%s)", version, resolvedListen, resolvedDB)
	srv := &http.Server{
		Addr:              resolvedListen,
		Handler:           server,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validateRemoteURL rejects non-HTTP(S) schemes and cloud metadata IPs to
// prevent SSRF when a user configures a remote sensitive-content endpoint.
func validateRemoteURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("parse url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("missing host")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("disallowed target IP %s", ip.String())
		}
		// Block Alibaba Cloud / AWS / GCP metadata endpoints explicitly.
		if ip.String() == "169.254.169.254" || ip.String() == "100.100.100.200" {
			return fmt.Errorf("disallowed metadata IP %s", ip.String())
		}
	}
	return nil
}

func sanitizeURLForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
