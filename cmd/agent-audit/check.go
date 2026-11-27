package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/policy/behavior"
)

func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	tool := fs.String("tool", "bash", "Tool name (e.g. bash, read, write)")
	command := fs.String("command", "", "Shell command shorthand (wraps into {\"command\": ...})")
	rawArgs := fs.String("args", "", "Raw JSON tool arguments")
	jsonOut := fs.Bool("json", false, "Print full JSON result")
	_ = fs.Parse(args)

	var argsJSON json.RawMessage
	switch {
	case *rawArgs != "":
		if !json.Valid([]byte(*rawArgs)) {
			fmt.Fprintf(os.Stderr, "invalid --args JSON\n")
			os.Exit(2)
		}
		argsJSON = json.RawMessage(*rawArgs)
	case *command != "":
		b, _ := json.Marshal(map[string]string{"command": *command})
		argsJSON = b
	default:
		fmt.Fprintf(os.Stderr, "usage: agent-audit check --command \"rm -rf /\"  OR  --tool bash --args '{\"command\":\"...\"}'\n")
		os.Exit(2)
	}

	cwd, _ := os.Getwd()
	outcome := behavior.AnalyzeInput(behavior.Input{
		Tool:             *tool,
		WorkingDirectory: cwd,
		Arguments:        argsJSON,
	})
	_, matchedPtr, _, _ := outcome.Evaluation()
	matched := matchedPtr != nil && *matchedPtr
	decision := "allow"
	if matched {
		decision = "block"
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"decision":   decision,
			"policy":     behavior.PolicyVersion,
			"matched":    matched,
			"categories": outcome.Hit.Categories,
			"evidence":   outcome.Hit.EvidenceByCategory,
		})
	} else if matched {
		parts := make([]string, 0, len(outcome.Hit.Categories))
		for _, code := range outcome.Hit.Categories {
			ev := outcome.Hit.EvidenceByCategory[code]
			if len(ev) > 0 {
				parts = append(parts, fmt.Sprintf("%s (%s)", code, strings.Join(ev, ",")))
			} else {
				parts = append(parts, code)
			}
		}
		fmt.Printf("BLOCK  %s\n", strings.Join(parts, "; "))
	} else {
		fmt.Printf("ALLOW  (no behavior risk matched)\n")
	}
	if matched {
		os.Exit(2)
	}
}
