package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds optional user defaults loaded from ~/.agent-audit/config.yaml
// (or AGENT_AUDIT_CONFIG). Precedence: CLI flags > env vars > config.yaml > defaults.
type Config struct {
	Listen           string `yaml:"listen"`
	MCPListen        string `yaml:"mcp_listen"`
	DB               string `yaml:"db"`
	NoAuth           *bool  `yaml:"no_auth"`
	ServerURL        string `yaml:"server_url"`
	APIToken         string `yaml:"api_token"`
	MCPToken         string `yaml:"mcp_token"`
	SensitiveURL     string `yaml:"sensitive_url"`
	SensitiveAPIKey  string `yaml:"sensitive_api_key"`
	SensitiveModel   string `yaml:"sensitive_model"`
	SensitiveAction  string `yaml:"sensitive_action"`
	SensitiveTimeout string `yaml:"sensitive_timeout"`
}

func defaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "config.yaml"
	}
	return filepath.Join(home, ".agent-audit", "config.yaml")
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// loadConfig loads config from path (or default ~/.agent-audit/config.yaml).
// A missing default config file is not an error; an explicit missing --config is.
func loadConfig(explicitPath string) (Config, error) {
	path := strings.TrimSpace(explicitPath)
	explicit := path != ""
	if !explicit {
		if envPath := strings.TrimSpace(os.Getenv("AGENT_AUDIT_CONFIG")); envPath != "" {
			path = envPath
			explicit = true
		} else {
			path = defaultConfigPath()
		}
	}
	path = expandHome(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return Config{}, nil
		}
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg, nil
}

// effectiveServerURL resolves the daemon base URL for CLI clients (allow/hook/mcp-proxy):
// explicit flag > AGENT_AUDIT_URL > config.server_url > http://<config.listen> > http://127.0.0.1:8767.
// Trailing "/v2/tool-calls" and "/" are stripped so AGENT_AUDIT_URL works across both hooks and CLI.
func effectiveServerURL(flagVal string, cfg Config) string {
	raw := firstNonEmpty(
		flagVal,
		os.Getenv("AGENT_AUDIT_URL"),
		cfg.ServerURL,
		listenToURL(cfg.Listen),
		"http://127.0.0.1:8767",
	)
	return normalizeServerBaseURL(raw)
}

func listenToURL(listen string) string {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		return ""
	}
	if strings.HasPrefix(listen, "http://") || strings.HasPrefix(listen, "https://") {
		return listen
	}
	if strings.HasPrefix(listen, ":") {
		return "http://127.0.0.1" + listen
	}
	if strings.HasPrefix(listen, "0.0.0.0:") {
		return "http://127.0.0.1:" + strings.TrimPrefix(listen, "0.0.0.0:")
	}
	return "http://" + listen
}

func normalizeServerBaseURL(raw string) string {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	u = strings.TrimSuffix(u, "/v2/tool-calls")
	return strings.TrimRight(u, "/")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// effectiveSensitiveAction resolves the sensitive-content action:
// mask (default, in-place [REDACTED] replacement) | block | shadow | off.
func effectiveSensitiveAction(flagVal string, cfg Config) string {
	raw := strings.ToLower(firstNonEmpty(
		flagVal,
		os.Getenv("AGENT_AUDIT_SENSITIVE_ACTION"),
		cfg.SensitiveAction,
		"mask",
	))
	switch raw {
	case "mask", "block", "shadow", "off":
		return raw
	default:
		return "mask"
	}
}

func effectiveSensitiveTimeout(flagVal time.Duration, cfg Config, fallback time.Duration) time.Duration {
	if flagVal > 0 {
		return flagVal
	}
	if envRaw := strings.TrimSpace(os.Getenv("AGENT_AUDIT_SENSITIVE_TIMEOUT")); envRaw != "" {
		if d, err := time.ParseDuration(envRaw); err == nil && d > 0 {
			return d
		}
	}
	if cfgRaw := strings.TrimSpace(cfg.SensitiveTimeout); cfgRaw != "" {
		if d, err := time.ParseDuration(cfgRaw); err == nil && d > 0 {
			return d
		}
	}
	return fallback
}

const sampleConfigYAML = `# Agent Audit OSS Lite configuration (~/.agent-audit/config.yaml)
# Precedence: CLI flags > environment variables > config.yaml > defaults

listen: 127.0.0.1:8767
mcp_listen: 127.0.0.1:8769
db: ~/.agent-audit/audit.db
no_auth: true

# Optional: override client target URL (auto-derived from 'listen' if omitted)
# server_url: http://127.0.0.1:8767

# Optional: Bearer tokens (32-256 printable characters)
# api_token: ""
# mcp_token: ""

# Optional: remote sensitive-content detection & redaction API
# sensitive_url: https://www.zhisoft.top/v1/chat/completions
# sensitive_api_key: ""
# sensitive_model: laya-sensitive
# sensitive_action: mask       # mask (default: redact in-place) | block | shadow | off
# sensitive_timeout: 10s
`
