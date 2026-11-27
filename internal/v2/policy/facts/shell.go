package facts

import (
	"encoding/base64"
	"maps"
	"regexp"
	"strings"
	"unicode"

	"mvdan.cc/sh/v3/syntax"
)

var (
	shellNames = map[string]bool{
		"sh": true, "bash": true, "zsh": true, "dash": true,
		"ksh": true, "fish": true, "csh": true, "tcsh": true, "ash": true,
	}

	b64TokenRe = regexp.MustCompile(`[A-Za-z0-9+/]{8,}={0,2}`)
	envNameRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

type parseContext struct {
	invocations []Invocation
	complete    bool
	parseError  string
	seenScripts map[string]bool
	printer     *syntax.Printer
}

func newParseContext() *parseContext {
	return &parseContext{
		complete:    true,
		seenScripts: map[string]bool{},
		printer:     syntax.NewPrinter(),
	}
}

func (c *parseContext) markIncomplete(errMsg string) {
	c.complete = false
	if c.parseError == "" && errMsg != "" {
		c.parseError = errMsg
	}
}

func (c *parseContext) parseScript(src string, depth int, parentVars map[string]string) {
	trimmed := strings.TrimSpace(src)
	if trimmed == "" {
		return
	}
	if depth > MaxDepth {
		c.markIncomplete("max expansion depth exceeded")
		return
	}

	// Deduplicate identical script expansions at the same or deeper level to
	// avoid redundant work or cycles while still allowing genuine nesting checks.
	key := itoa(depth) + "\x00" + trimmed
	if c.seenScripts[key] {
		return
	}
	c.seenScripts[key] = true

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(trimmed), "")
	if err != nil {
		c.markIncomplete(err.Error())
		return
	}

	vars := cloneMap(parentVars)
	for _, stmt := range file.Stmts {
		c.walkStmt(stmt, trimmed, depth, vars)
	}
}

func (c *parseContext) walkStmt(stmt *syntax.Stmt, src string, depth int, vars map[string]string) {
	if stmt == nil {
		return
	}

	// Check if this statement is a pipeline.
	if bin, ok := stmt.Cmd.(*syntax.BinaryCmd); ok && (bin.Op == syntax.Pipe || bin.Op == syntax.PipeAll) {
		stages := flattenPipeline(stmt)
		c.walkPipeline(stages, src, depth, vars)
		return
	}

	c.walkSingleStmt(stmt, src, depth, vars, 0, 1)
}

func flattenPipeline(stmt *syntax.Stmt) []*syntax.Stmt {
	bin, ok := stmt.Cmd.(*syntax.BinaryCmd)
	if !ok || (bin.Op != syntax.Pipe && bin.Op != syntax.PipeAll) {
		return []*syntax.Stmt{stmt}
	}
	left := flattenPipeline(bin.X)
	right := flattenPipeline(bin.Y)
	return append(left, right...)
}

func (c *parseContext) walkPipeline(stages []*syntax.Stmt, src string, depth int, vars map[string]string) {
	total := len(stages)
	stagePrimaryIdx := make([]int, total)
	stageCmdName := make([]string, total)

	for i, st := range stages {
		before := len(c.invocations)
		c.walkSingleStmt(st, src, depth, vars, i, total)
		if len(c.invocations) > before {
			stagePrimaryIdx[i] = before
			stageCmdName[i] = c.invocations[before].Command
		} else {
			stagePrimaryIdx[i] = -1
		}
	}

	// Fill PipeFrom / PipeTo on the primary invocation of each pipeline stage.
	for i := 0; i < total; i++ {
		idx := stagePrimaryIdx[i]
		if idx < 0 {
			continue
		}
		if i > 0 {
			c.invocations[idx].PipeFrom = stageCmdName[i-1]
		}
		if i+1 < total {
			c.invocations[idx].PipeTo = stageCmdName[i+1]
		}
	}

	// Detect base64 / openssl decode pipelines and recursively parse decoded payloads.
	hasDecode := false
	for i := 0; i < total; i++ {
		idx := stagePrimaryIdx[i]
		if idx >= 0 && isDecodeInvocation(c.invocations[idx]) {
			hasDecode = true
			break
		}
	}
	if hasDecode {
		var texts []string
		for i := 0; i < total; i++ {
			idx := stagePrimaryIdx[i]
			if idx >= 0 {
				texts = append(texts, c.invocations[idx].Args...)
				for _, r := range c.invocations[idx].Redirects {
					if r.Target != "" {
						texts = append(texts, r.Target)
					}
				}
			}
			texts = append(texts, c.nodeSource(src, stages[i]))
		}
		c.expandDecodedPayloads(texts, depth, vars)
	}
}

func (c *parseContext) walkSingleStmt(stmt *syntax.Stmt, src string, depth int, vars map[string]string, pipeStage, pipeTotal int) {
	if stmt == nil {
		return
	}

	// Extract redirects on this statement (and walk any command substitutions in them).
	redirs, hdocBodies := c.evalRedirects(stmt.Redirs, src, depth, vars)

	switch cmd := stmt.Cmd.(type) {
	case nil:
		// Statement with only redirects.
	case *syntax.CallExpr:
		c.handleCallExpr(cmd, stmt, redirs, hdocBodies, src, depth, vars, pipeStage, pipeTotal)
	case *syntax.BinaryCmd:
		// && or ||
		c.walkStmt(cmd.X, src, depth, vars)
		c.walkStmt(cmd.Y, src, depth, vars)
	case *syntax.Subshell:
		subVars := cloneMap(vars)
		for _, s := range cmd.Stmts {
			c.walkStmt(s, src, depth, subVars)
		}
	case *syntax.Block:
		for _, s := range cmd.Stmts {
			c.walkStmt(s, src, depth, vars)
		}
	case *syntax.IfClause:
		for _, s := range cmd.Cond {
			c.walkStmt(s, src, depth, vars)
		}
		for _, s := range cmd.Then {
			c.walkStmt(s, src, depth, vars)
		}
		if cmd.Else != nil {
			c.walkSingleStmt(&syntax.Stmt{Cmd: cmd.Else}, src, depth, vars, 0, 1)
		}
	case *syntax.WhileClause:
		for _, s := range cmd.Cond {
			c.walkStmt(s, src, depth, vars)
		}
		for _, s := range cmd.Do {
			c.walkStmt(s, src, depth, vars)
		}
	case *syntax.ForClause:
		if wi, ok := cmd.Loop.(*syntax.WordIter); ok {
			for _, item := range wi.Items {
				c.evalWord(item, src, depth, vars)
			}
		}
		for _, s := range cmd.Do {
			c.walkStmt(s, src, depth, vars)
		}
	case *syntax.CaseClause:
		c.evalWord(cmd.Word, src, depth, vars)
		for _, item := range cmd.Items {
			for _, s := range item.Stmts {
				c.walkStmt(s, src, depth, vars)
			}
		}
	case *syntax.FuncDecl:
		c.walkStmt(cmd.Body, src, depth, cloneMap(vars))
	case *syntax.TimeClause:
		c.walkStmt(cmd.Stmt, src, depth, vars)
	case *syntax.CoprocClause:
		c.walkStmt(cmd.Stmt, src, depth, vars)
	case *syntax.DeclClause:
		for _, assign := range cmd.Args {
			if assign.Name != nil && assign.Value != nil {
				val := c.evalWord(assign.Value, src, depth, vars)
				vars[assign.Name.Value] = val
			}
		}
	case *syntax.TestClause:
		c.walkSubstsInNode(cmd, src, depth, vars)
	case *syntax.ArithmCmd:
		c.walkSubstsInNode(cmd, src, depth, vars)
	case *syntax.LetClause:
		c.walkSubstsInNode(cmd, src, depth, vars)
	default:
		c.walkSubstsInNode(cmd, src, depth, vars)
	}
}

func (c *parseContext) handleCallExpr(
	call *syntax.CallExpr,
	stmt *syntax.Stmt,
	redirs []Redirect,
	hdocBodies []string,
	src string,
	depth int,
	vars map[string]string,
	pipeStage, pipeTotal int,
) {
	// Evaluate leading assignments.
	var env map[string]string
	for _, assign := range call.Assigns {
		if assign.Name == nil {
			continue
		}
		var val string
		if assign.Value != nil {
			val = c.evalWord(assign.Value, src, depth, vars)
		}
		if len(call.Args) == 0 {
			// Standalone variable assignment in current scope.
			vars[assign.Name.Value] = val
		} else {
			if env == nil {
				env = map[string]string{}
			}
			env[assign.Name.Value] = val
		}
	}

	if len(call.Args) == 0 {
		return
	}

	// Evaluate command words (also expands nested $(...) / `...` / <(...) ).
	// Merge invocation-local env with scope vars for word evaluation? In bash,
	// `VAR=1 echo $VAR` does NOT see VAR=1 in the caller's word expansion, only
	// in the child process, so use `vars`.
	words := make([]string, 0, len(call.Args))
	for _, w := range call.Args {
		words = append(words, c.evalWord(w, src, depth, vars))
	}

	// If the first word came from a variable expansion that holds a full command
	// (e.g. CMD="rm -rf /tmp/x"; $CMD), re-parse the expanded command line.
	if isSingleParamWord(call.Args[0]) && strings.ContainsAny(words[0], " \t;|&") {
		expanded := strings.Join(words, " ")
		c.parseScript(expanded, depth+1, vars)
		return
	}

	// Strip wrapper prefixes (sudo, doas, env, nohup, time, command, timeout, etc.).
	rawCmd, cmdName, args, elevated, wrapperEnv := stripWrappers(words)
	if len(wrapperEnv) > 0 {
		if env == nil {
			env = map[string]string{}
		}
		maps.Copy(env, wrapperEnv)
	}
	if cmdName == "" {
		return
	}

	argv := make([]string, 0, 1+len(args))
	argv = append(argv, cmdName)
	argv = append(argv, args...)

	inv := Invocation{
		Command:    cmdName,
		RawCommand: rawCmd,
		Args:       args,
		Argv:       argv,
		Elevated:   elevated,
		Env:        env,
		Redirects:  redirs,
		PipeStage:  pipeStage,
		PipeTotal:  pipeTotal,
		Raw:        c.nodeSource(src, stmt),
		Depth:      depth,
	}
	c.invocations = append(c.invocations, inv)

	// Expand embedded commands (sh -c, bash -lc/-ec/-xc, su -c, eval, trap, ssh, xargs).
	for _, inner := range embeddedCommands(inv) {
		c.parseScript(inner, depth+1, vars)
	}

	// If a shell receives a heredoc (e.g. `bash <<EOF ... EOF`), parse the heredoc body.
	if shellNames[inv.Command] {
		for _, body := range hdocBodies {
			c.parseScript(body, depth+1, vars)
		}
	}

	// Single-stage base64/openssl decode (e.g. `base64 -d <<< <payload>`).
	if pipeTotal <= 1 && isDecodeInvocation(inv) {
		texts := append([]string{}, inv.Args...)
		for _, r := range inv.Redirects {
			if r.Target != "" {
				texts = append(texts, r.Target)
			}
		}
		texts = append(texts, hdocBodies...)
		c.expandDecodedPayloads(texts, depth, vars)
	}
}

func (c *parseContext) evalRedirects(redirs []*syntax.Redirect, src string, depth int, vars map[string]string) ([]Redirect, []string) {
	if len(redirs) == 0 {
		return nil, nil
	}
	out := make([]Redirect, 0, len(redirs))
	var hdocBodies []string
	for _, r := range redirs {
		var fd string
		if r.N != nil {
			fd = r.N.Value
		}
		target := ""
		if r.Word != nil {
			target = c.evalWord(r.Word, src, depth, vars)
		}
		if r.Hdoc != nil {
			body := c.evalWord(r.Hdoc, src, depth, vars)
			if strings.TrimSpace(body) != "" {
				hdocBodies = append(hdocBodies, body)
			}
		}
		out = append(out, Redirect{
			Op:     r.Op.String(),
			Target: target,
			FD:     fd,
		})
	}
	return out, hdocBodies
}

func (c *parseContext) evalWord(w *syntax.Word, src string, depth int, vars map[string]string) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		c.evalWordPart(part, &b, src, depth, vars)
	}
	return b.String()
}

func (c *parseContext) evalWordPart(part syntax.WordPart, b *strings.Builder, src string, depth int, vars map[string]string) {
	switch p := part.(type) {
	case *syntax.Lit:
		b.WriteString(unescapeLit(p.Value))
	case *syntax.SglQuoted:
		b.WriteString(p.Value)
	case *syntax.DblQuoted:
		for _, sub := range p.Parts {
			c.evalWordPart(sub, b, src, depth, vars)
		}
	case *syntax.ParamExp:
		if p.Param != nil && !p.Excl && !p.Length && p.Slice == nil && p.Repl == nil && p.Exp == nil && p.Index == nil {
			if val, ok := vars[p.Param.Value]; ok {
				b.WriteString(val)
				return
			}
		}
		// Preserve unresolved parameter expansion syntax (e.g. "$HOME", "${FOO}").
		b.WriteString(c.nodeSource(src, p))
	case *syntax.CmdSubst:
		if depth+1 > MaxDepth {
			c.markIncomplete("max expansion depth exceeded")
		} else {
			subVars := cloneMap(vars)
			for _, st := range p.Stmts {
				c.walkStmt(st, src, depth+1, subVars)
			}
		}
		b.WriteString(c.nodeSource(src, p))
	case *syntax.ProcSubst:
		if depth+1 > MaxDepth {
			c.markIncomplete("max expansion depth exceeded")
		} else {
			subVars := cloneMap(vars)
			for _, st := range p.Stmts {
				c.walkStmt(st, src, depth+1, subVars)
			}
		}
		b.WriteString(c.nodeSource(src, p))
	default:
		b.WriteString(c.nodeSource(src, p))
	}
}

func (c *parseContext) walkSubstsInNode(node syntax.Node, src string, depth int, vars map[string]string) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.CmdSubst:
			if depth+1 > MaxDepth {
				c.markIncomplete("max expansion depth exceeded")
			} else {
				subVars := cloneMap(vars)
				for _, st := range x.Stmts {
					c.walkStmt(st, src, depth+1, subVars)
				}
			}
			return false
		case *syntax.ProcSubst:
			if depth+1 > MaxDepth {
				c.markIncomplete("max expansion depth exceeded")
			} else {
				subVars := cloneMap(vars)
				for _, st := range x.Stmts {
					c.walkStmt(st, src, depth+1, subVars)
				}
			}
			return false
		}
		return true
	})
}

func (c *parseContext) nodeSource(src string, node syntax.Node) string {
	if node == nil {
		return ""
	}
	start := node.Pos().Offset()
	end := node.End().Offset()
	if start <= end && end <= uint(len(src)) {
		return strings.TrimSpace(src[start:end])
	}
	var b strings.Builder
	if err := c.printer.Print(&b, node); err == nil {
		return strings.TrimSpace(b.String())
	}
	return ""
}

func (c *parseContext) expandDecodedPayloads(texts []string, depth int, vars map[string]string) {
	seen := map[string]bool{}
	for _, text := range texts {
		for _, tok := range b64TokenRe.FindAllString(text, -1) {
			padded := tok + strings.Repeat("=", (4-len(tok)%4)%4)
			raw, err := base64.StdEncoding.DecodeString(padded)
			if err != nil {
				continue
			}
			decoded := strings.TrimSpace(string(raw))
			if len(decoded) < 3 || !isPrintable(decoded) || seen[decoded] {
				continue
			}
			seen[decoded] = true
			c.parseScript(decoded, depth+1, vars)
		}
	}
}

func isDecodeInvocation(inv Invocation) bool {
	switch inv.Command {
	case "base64":
		for _, a := range inv.Args {
			if a == "-d" || a == "-D" || a == "--decode" {
				return true
			}
		}
	case "openssl":
		for _, a := range inv.Args {
			if a == "-d" {
				return true
			}
		}
	}
	return false
}

// stripWrappers peels leading wrappers (sudo, doas, env, nohup, time, command,
// timeout, nice, stdbuf, and leading K=V assignments) and returns the real
// command token, normalized lowercase basename, remaining args, whether
// privilege elevation was present, and any env vars set via env/sudo.
func stripWrappers(words []string) (rawCmd, cmdName string, args []string, elevated bool, env map[string]string) {
	i := 0
	for i < len(words) {
		tok := words[i]
		// Leading K=V assignment (e.g. after sudo or env).
		if k, v, ok := splitEnvAssign(tok); ok {
			if env == nil {
				env = map[string]string{}
			}
			env[k] = v
			i++
			continue
		}

		base := normalizeBasename(tok)
		switch base {
		case "sudo":
			elevated = true
			next := skipSudoFlags(words, i+1, &env)
			if next >= len(words) {
				// Bare `sudo` with only flags (e.g. `sudo -l` or `sudo -i`).
				return tok, base, words[i+1:], true, env
			}
			i = next
			continue
		case "doas":
			elevated = true
			next := skipFlagArgs(words, i+1, map[string]bool{"-u": true, "-C": true})
			if next >= len(words) {
				return tok, base, words[i+1:], true, env
			}
			i = next
			continue
		case "su":
			// su itself is elevated; embedded `-c` is expanded via embeddedCommands.
			return tok, base, words[i+1:], true, env
		case "env":
			next := skipEnvFlags(words, i+1, &env)
			if next >= len(words) {
				return tok, base, words[i+1:], elevated, env
			}
			i = next
			continue
		case "nohup":
			next := i + 1
			if next < len(words) && words[next] == "--" {
				next++
			}
			if next >= len(words) {
				return tok, base, words[i+1:], elevated, env
			}
			i = next
			continue
		case "time":
			next := skipFlagArgs(words, i+1, map[string]bool{"-f": true, "-o": true, "--format": true, "--output": true})
			if next >= len(words) {
				return tok, base, words[i+1:], elevated, env
			}
			i = next
			continue
		case "command":
			// `command -v foo` / `command -V foo` only queries existence; don't strip.
			if hasQueryFlag(words[i+1:]) {
				return tok, base, words[i+1:], elevated, env
			}
			next := skipFlagArgs(words, i+1, nil)
			if next >= len(words) {
				return tok, base, words[i+1:], elevated, env
			}
			i = next
			continue
		case "timeout":
			next := skipFlagArgs(words, i+1, map[string]bool{
				"-k": true, "--kill-after": true,
				"-s": true, "--signal": true,
			})
			// timeout requires a positional DURATION before the wrapped command.
			if next+1 < len(words) {
				i = next + 1
				continue
			}
			return tok, base, words[i+1:], elevated, env
		case "nice":
			next := skipFlagArgs(words, i+1, map[string]bool{"-n": true, "--adjustment": true})
			if next >= len(words) {
				return tok, base, words[i+1:], elevated, env
			}
			i = next
			continue
		case "stdbuf":
			next := skipFlagArgs(words, i+1, map[string]bool{
				"-i": true, "--input": true,
				"-o": true, "--output": true,
				"-e": true, "--error": true,
			})
			if next >= len(words) {
				return tok, base, words[i+1:], elevated, env
			}
			i = next
			continue
		default:
			return tok, base, words[i+1:], elevated, env
		}
	}
	return "", "", nil, elevated, env
}

var sudoValueFlags = map[string]bool{
	"-u": true, "--user": true,
	"-g": true, "--group": true,
	"-C": true, "--close-from": true,
	"-D": true, "--chdir": true,
	"-h": true, "--host": true,
	"-p": true, "--prompt": true,
	"-r": true, "--role": true,
	"-R": true, "--chroot": true,
	"-t": true, "--type": true,
	"-T": true, "--command-timeout": true,
	"-U": true, "--other-user": true,
}

func skipSudoFlags(words []string, start int, env *map[string]string) int {
	i := start
	for i < len(words) {
		tok := words[i]
		if tok == "--" {
			return i + 1
		}
		if k, v, ok := splitEnvAssign(tok); ok {
			if *env == nil {
				*env = map[string]string{}
			}
			(*env)[k] = v
			i++
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if strings.Contains(tok, "=") {
			i++
			continue
		}
		if sudoValueFlags[tok] {
			i += 2
			continue
		}
		i++
	}
	return i
}

var envValueFlags = map[string]bool{
	"-u": true, "--unset": true,
	"-C": true, "--chdir": true,
	"-S": true, "--split-string": true,
}

func skipEnvFlags(words []string, start int, env *map[string]string) int {
	i := start
	for i < len(words) {
		tok := words[i]
		if tok == "--" {
			return i + 1
		}
		if k, v, ok := splitEnvAssign(tok); ok {
			if *env == nil {
				*env = map[string]string{}
			}
			(*env)[k] = v
			i++
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if strings.Contains(tok, "=") {
			i++
			continue
		}
		if envValueFlags[tok] {
			i += 2
			continue
		}
		i++
	}
	return i
}

func skipFlagArgs(words []string, start int, valueFlags map[string]bool) int {
	i := start
	for i < len(words) {
		tok := words[i]
		if tok == "--" {
			return i + 1
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if strings.Contains(tok, "=") {
			i++
			continue
		}
		if valueFlags != nil && valueFlags[tok] {
			i += 2
			continue
		}
		i++
	}
	return i
}

func hasQueryFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if !strings.HasPrefix(a, "-") {
			return false
		}
		if a == "-v" || a == "-V" {
			return true
		}
	}
	return false
}

// embeddedCommands extracts nested shell scripts from an invocation:
// shells (-c/-lc/-ec/-xc), su -c, eval, trap, ssh, xargs.
func embeddedCommands(inv Invocation) []string {
	var out []string
	switch {
	case shellNames[inv.Command]:
		if script := extractShellCArg(inv.Args); script != "" {
			out = append(out, script)
		}
	case inv.Command == "su":
		if script := extractSuCArg(inv.Args); script != "" {
			out = append(out, script)
		}
	case inv.Command == "eval":
		if len(inv.Args) > 0 {
			joined := strings.TrimSpace(strings.Join(inv.Args, " "))
			if joined != "" {
				out = append(out, joined)
			}
		}
	case inv.Command == "trap":
		if action := extractTrapAction(inv.Args); action != "" {
			out = append(out, action)
		}
	case inv.Command == "ssh":
		if remote := extractSSHCommand(inv.Args); remote != "" {
			out = append(out, remote)
		}
	case inv.Command == "xargs":
		if sub := extractXargsCommand(inv.Args); sub != "" {
			out = append(out, sub)
		}
	}
	return out
}

func extractShellCArg(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return ""
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			return ""
		}
		if a == "-o" || a == "+o" {
			i++ // skip option name
			continue
		}
		if a == "-c" || (!strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c')) {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
	}
	return ""
}

func extractSuCArg(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return ""
		}
		if a == "-c" || a == "--command" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, "--command=") {
			return strings.TrimPrefix(a, "--command=")
		}
	}
	return ""
}

func extractTrapAction(args []string) string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if a == "-l" || a == "-p" {
			return ""
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return ""
	}
	action := strings.TrimSpace(args[i])
	if action == "" || action == "-" {
		return ""
	}
	return action
}

var sshValueFlags = map[string]bool{
	"-B": true, "-b": true, "-c": true, "-D": true, "-E": true, "-e": true,
	"-F": true, "-I": true, "-i": true, "-J": true, "-L": true, "-l": true,
	"-m": true, "-O": true, "-o": true, "-p": true, "-P": true, "-Q": true,
	"-R": true, "-S": true, "-W": true, "-w": true,
}

func extractSSHCommand(args []string) string {
	i := skipFlagArgs(args, 0, sshValueFlags)
	// args[i] is [user@]host; anything after is the remote command.
	if i+1 >= len(args) {
		return ""
	}
	return strings.TrimSpace(strings.Join(args[i+1:], " "))
}

var xargsValueFlags = map[string]bool{
	"-a": true, "--arg-file": true,
	"-d": true, "--delimiter": true,
	"-E": true, "-e": true, "--eof": true,
	"-I": true, "--replace": true,
	"-L": true, "-l": true, "--max-lines": true,
	"-n": true, "--max-args": true,
	"-P": true, "--max-procs": true,
	"-s": true, "--max-chars": true,
	"--process-slot-var": true,
}

func extractXargsCommand(args []string) string {
	i := skipFlagArgs(args, 0, xargsValueFlags)
	if i >= len(args) {
		return ""
	}
	return strings.TrimSpace(strings.Join(args[i:], " "))
}

func splitEnvAssign(tok string) (string, string, bool) {
	k, v, ok := strings.Cut(tok, "=")
	if !ok || !envNameRe.MatchString(k) {
		return "", "", false
	}
	return k, v, true
}

func normalizeBasename(tok string) string {
	name := strings.Trim(tok, `'"`)
	if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
		name = name[idx+1:]
	}
	return strings.ToLower(name)
}

func isSingleParamWord(w *syntax.Word) bool {
	if w == nil || len(w.Parts) != 1 {
		return false
	}
	_, ok := w.Parts[0].(*syntax.ParamExp)
	return ok
}

func unescapeLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isPrintable(s string) bool {
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			continue
		}
		if r <= 31 || r >= 127 || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func cloneMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return map[string]string{}
	}
	dst := make(map[string]string, len(src))
	maps.Copy(dst, src)
	return dst
}
