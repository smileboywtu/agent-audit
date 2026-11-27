package whitelist

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Config 是数据驱动的规则定义。候选提取、聚合和 fail-safe 等结构性逻辑留在
// engine.go；用户可扩展的规则都在这里和 JSON 文件中。
type Config struct {
	Version                 string      `json:"version"`
	CredentialKeys          []string    `json:"credential_keys"`
	CredentialKeyParts      []string    `json:"credential_key_parts"`
	ObservabilityKeys       []string    `json:"observability_keys"`
	TimeKeys                []string    `json:"time_keys"`
	HashKeys                []string    `json:"hash_keys"`
	HashKeyMarkers          []string    `json:"hash_key_markers"`
	PathKeys                []string    `json:"path_keys"`
	NameKeys                []string    `json:"name_keys"`
	PlaceholderPatterns     []string    `json:"placeholder_patterns"`
	ValueRules              []ValueRule `json:"value_rules"`
	CredentialValuePatterns []string    `json:"credential_value_patterns"`
}

// ValueRule 是一条命名的值匹配规则（如 file_path），按名字在 classify 中选用。
type ValueRule struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
}

//go:embed default_rules.json
var defaultRulesJSON []byte

// LoadConfig 读取 JSON 规则文件；path 为空时回退到内嵌的 default_rules.json。
func LoadConfig(path string) (Config, error) {
	raw := defaultRulesJSON
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read rules config: %w", err)
		}
		raw = data
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse rules config: %w", err)
	}
	if cfg.Version == "" {
		return Config{}, fmt.Errorf("rules config missing version")
	}
	return cfg, nil
}

func setOf(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, item := range items {
		m[strings.ToLower(item)] = true
	}
	return m
}

func compileAll(patterns []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("compile pattern %q: %w", p, err)
		}
		out = append(out, re)
	}
	return out, nil
}
