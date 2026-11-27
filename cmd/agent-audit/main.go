// Command agent-audit is the lightweight, single-binary personal edition of
// Agent Audit (OSS Lite). It runs with an embedded SQLite database and built-in
// Shell AST behavior-risk + CEL expression + list policies, plus optional
// remote sensitive-content API integration.
package main

import (
	"fmt"
	"os"
)

var version = "0.1.0-oss-lite"

func main() {
	if len(os.Args) < 2 {
		runServe(nil)
		return
	}
	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "hook":
		runHook(os.Args[2:])
	case "mcp-proxy":
		runMCPProxy(os.Args[2:])
	case "check":
		runCheck(os.Args[2:])
	case "allow":
		runAllow(os.Args[2:])
	case "init":
		runInit(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("agent-audit %s\n", version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `agent-audit %s — Lightweight runtime guardrail & audit engine for AI Coding Agents

Usage:
  agent-audit serve [flags]                  Start local audit daemon + WebUI (default)
  agent-audit hook claude-code [flags]       Claude Code PreToolUse / PostToolUse hook
  agent-audit mcp-proxy [flags] -- <cmd...>  Transparent stdio MCP security proxy
  agent-audit check [flags]                  One-shot local policy check for a tool call
  agent-audit allow [flags] <trace_id>       Grant a temporary one-time bypass for a blocked trace
  agent-audit init                           Print ready-to-use setup snippets
  agent-audit version                        Print version

Run 'agent-audit <command> -h' for command-specific flags.
`, version)
}
