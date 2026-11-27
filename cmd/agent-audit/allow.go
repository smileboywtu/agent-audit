package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func runAllow(args []string) {
	fs := flag.NewFlagSet("allow", flag.ExitOnError)
	configPath := fs.String("config", "", "Config file path (default ~/.agent-audit/config.yaml)")
	serverURL := fs.String("server", "", "Local agent-audit daemon URL (defaults to config.yaml or http://127.0.0.1:8767)")
	token := fs.String("token", "", "Optional Bearer token (defaults to env/config.yaml)")
	ttl := fs.Duration("ttl", 5*time.Minute, "Grant expiration duration (e.g. 5m, 1h)")
	uses := fs.Int("uses", 1, "Number of times this exact tool call may pass")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "usage: agent-audit allow [--ttl 5m] [--uses 1] [--server URL] <trace_id>\n")
		os.Exit(2)
	}
	traceID := strings.TrimSpace(fs.Arg(0))
	if len(traceID) < 8 {
		fmt.Fprintf(os.Stderr, "error: trace_id must be at least 8 characters\n")
		os.Exit(2)
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	resolvedURL := effectiveServerURL(*serverURL, cfg)
	resolvedToken := firstNonEmpty(*token, os.Getenv("AGENT_AUDIT_API_TOKEN"), cfg.APIToken)

	payload, _ := json.Marshal(map[string]any{
		"ttl_seconds": int(ttl.Seconds()),
		"uses":        *uses,
	})
	endpoint := resolvedURL + "/v2/traces/" + url.PathEscape(traceID) + "/allow"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		fmt.Fprintf(os.Stderr, "build request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")
	if resolvedToken != "" {
		req.Header.Set("Authorization", "Bearer "+resolvedToken)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request failed: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "allow failed (HTTP %d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		os.Exit(1)
	}
	var grant struct {
		SourceTraceID string    `json:"source_trace_id"`
		Tool          string    `json:"tool"`
		RemainingUses int       `json:"remaining_uses"`
		ExpiresAt     time.Time `json:"expires_at"`
	}
	_ = json.Unmarshal(body, &grant)
	fmt.Printf("ALLOWED  tool=%s trace=%s uses=%d expires=%s\n",
		grant.Tool, grant.SourceTraceID, grant.RemainingUses, grant.ExpiresAt.Local().Format(time.RFC3339))
}
