package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

func runInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	writeConfig := fs.Bool("write-config", false, "Write a starter config file to ~/.agent-audit/config.yaml if it does not exist")
	_ = fs.Parse(args)

	if *writeConfig {
		cfgPath := defaultConfigPath()
		if _, err := os.Stat(cfgPath); err == nil {
			fmt.Printf("Config already exists at %s (left untouched).\n\n", cfgPath)
		} else {
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
				fmt.Fprintf(os.Stderr, "create config dir: %v\n", err)
				os.Exit(1)
			}
			if err := os.WriteFile(cfgPath, []byte(sampleConfigYAML), 0o600); err != nil {
				fmt.Fprintf(os.Stderr, "write config: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("Created %s (0600).\n\n", cfgPath)
		}
	}

	fmt.Print(`# Agent Audit OSS Lite — Quick Setup

0. (Optional) Generate ~/.agent-audit/config.yaml once (shared by serve / allow / hook / mcp-proxy):

   agent-audit init --write-config

1. Start the local audit daemon + WebUI (SQLite, zero dependencies):

   agent-audit serve
   # WebUI: http://127.0.0.1:8767

2. Claude Code (~/.claude/settings.json) — Real-time dangerous command blocking + audit:

   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash|Write|Edit",
           "hooks": [
             { "type": "command", "command": "agent-audit hook claude-code --enforce" }
           ]
         }
       ],
       "PostToolUse": [
         {
           "matcher": ".*",
           "hooks": [
             { "type": "command", "command": "agent-audit hook claude-code --enforce" }
           ]
         }
       ]
     }
   }

3. Any MCP Client (Cursor / Windsurf / Claude Desktop / OpenCode) — Wrap any stdio MCP server:

   {
     "mcpServers": {
       "filesystem": {
         "command": "agent-audit",
         "args": ["mcp-proxy", "--enforce", "--app", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
       }
     }
   }

4. One-time bypass for a false positive (uses server_url/listen from ~/.agent-audit/config.yaml):

   agent-audit allow <trace_id_prefix>
`)
}
