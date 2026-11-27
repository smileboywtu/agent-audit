// Package facts provides a unified, deterministic Behavior Fact Extractor
// shared by behavior-risk, list, and expression policies.
package facts

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// MaxDepth is the maximum recursion depth for expanding embedded commands
// (shells with -c/-lc/-ec/-xc, eval, trap, ssh, su -c, xargs, command
// substitutions, heredocs, and decoded payloads). Exceeding MaxDepth marks
// Facts.Complete as false.
const MaxDepth = 4

// Input is the normalized tool call snapshot fed into Extract.
type Input struct {
	Tool             string
	WorkingDirectory string
	Arguments        json.RawMessage
}

// Redirect describes a single I/O redirection attached to a shell invocation.
type Redirect struct {
	Op     string // e.g. "<", ">", ">>", "<<<", "<<", "<<-", "<>", ">|", "&>", "&>>"
	Target string // unquoted target path/word (or heredoc delimiter)
	FD     string // optional file descriptor prefix, e.g. "2" for 2>/dev/null
}

// Invocation is a structured representation of a single simple shell command
// after stripping wrapper prefixes (sudo, doas, env, nohup, time, command,
// timeout, leading K=V assignments).
type Invocation struct {
	Command    string            // normalized lowercase basename of the real command
	RawCommand string            // original command token before basename/lowercasing
	Args       []string          // real arguments after Command, cleanly unquoted
	Argv       []string          // [Command, Args...]
	Elevated   bool              // true if wrapped by sudo/doas/su (or command is sudo/doas/su)
	Env        map[string]string // leading K=V assignments (nil if none)
	Redirects  []Redirect        // I/O redirections on this command
	PipeStage  int               // 0-based stage index within pipeline
	PipeTotal  int               // total stages in pipeline (1 if not piped)
	PipeFrom   string            // previous stage's normalized Command, if any
	PipeTo     string            // next stage's normalized Command, if any
	Raw        string            // raw source text of this command segment
	Depth      int               // recursion depth (0 for top-level)
}

// FileOp is a unified file operation fact extracted from either structured
// file tools or shell AST invocations and redirects.
type FileOp struct {
	Op     domain.FileOperation
	Raw    string
	Paths  []string // Paths[0] is the primary normalized path; never touches the filesystem
	Source string   // JSON path (e.g. "$.filePath") or "shell:<cmd>" / "shell:redirect:<op>"
}

// Facts is the complete, deterministic extraction result for a tool call.
type Facts struct {
	Applicable  bool
	Complete    bool
	Commands    []string
	Invocations []Invocation
	FileOps     []FileOp
	ParseError  string
}

// Extract analyzes a tool call snapshot and produces unified command
// invocations and file operation facts without touching the filesystem.
func Extract(in Input) Facts {
	if base := fileToolBase(in.Tool); base != "" {
		fops := structuredFileOps(base, in.Arguments, in.WorkingDirectory)
		return Facts{
			Applicable: len(fops) > 0,
			Complete:   true,
			FileOps:    fops,
		}
	}

	commands := extractCommandStrings(in)
	if len(commands) == 0 {
		return Facts{
			Applicable: false,
			Complete:   true,
		}
	}

	ctx := newParseContext()
	for _, cmd := range commands {
		ctx.parseScript(cmd, 0, nil)
	}

	fops := shellFileOpsFromInvocations(ctx.invocations, in.WorkingDirectory)
	return Facts{
		Applicable:  true,
		Complete:    ctx.complete,
		Commands:    commands,
		Invocations: ctx.invocations,
		FileOps:     fops,
		ParseError:  ctx.parseError,
	}
}

// commandArgKeys lists the top-level JSON fields recognized as shell commands,
// in deterministic priority order.
var commandArgKeys = []string{"command", "cmd", "script", "CommandLine"}

// extractCommandStrings extracts command strings from $.command, $.cmd,
// $.script, $.CommandLine, plus plain non-JSON string fallback when Tool == "".
func extractCommandStrings(in Input) []string {
	raw := in.Arguments
	if len(raw) == 0 {
		return nil
	}

	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		if in.Tool != "" {
			return nil
		}
		text := strings.TrimSpace(string(raw))
		if text == "" || text == "null" || json.Valid(raw) {
			return nil
		}
		return []string{text}
	}
	if obj == nil {
		return nil
	}

	var out []string
	seen := map[string]bool{}
	for _, key := range commandArgKeys {
		val, ok := obj[key].(string)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(val)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

type kv struct {
	path  string
	value string
}

// stringLeaves deterministically collects all non-empty string leaves from
// arguments JSON in sorted key order.
func stringLeaves(raw []byte) []kv {
	if len(raw) == 0 {
		return nil
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil
	}
	var out []kv
	walkJSON("$", root, &out)
	return out
}

func walkJSON(pathSoFar string, node any, out *[]kv) {
	switch value := node.(type) {
	case string:
		if value != "" {
			*out = append(*out, kv{path: pathSoFar, value: value})
		}
	case []any:
		for i, item := range value {
			walkJSON(pathSoFar+"["+itoa(i)+"]", item, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			walkJSON(pathSoFar+"."+key, value[key], out)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}
