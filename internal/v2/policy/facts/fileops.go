package facts

import (
	"path"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// pathFields are the controlled argument paths for structured file tools,
// matching list/extract.go.
var pathFields = map[string]bool{
	"$.filePath":  true,
	"$.file_path": true,
	"$.filepath":  true,
	"$.path":      true,
}

// fileToolBase returns the canonical base name for known structured file tools
// (stripping mcp__server__ / prefix_ client prefixes), or "" if not a file tool.
func fileToolBase(tool string) string {
	for _, known := range []string{"apply_patch", "read", "write", "edit", "glob", "grep"} {
		single := strings.HasSuffix(tool, "_"+known)
		double := strings.HasSuffix(tool, "__"+known)
		if tool == known || double || (single && !double) {
			return known
		}
	}
	return ""
}

func structuredFileOps(base string, args []byte, workingDir string) []FileOp {
	switch base {
	case "apply_patch":
		return applyPatchFileOps(args, workingDir)
	case "read":
		return pathArgFileOps(args, workingDir, domain.FileOpRead)
	case "write":
		return pathArgFileOps(args, workingDir, domain.FileOpWrite)
	case "edit":
		return pathArgFileOps(args, workingDir, domain.FileOpModify)
	case "glob":
		return pathArgFileOps(args, workingDir, domain.FileOpList)
	case "grep":
		return pathArgFileOps(args, workingDir, domain.FileOpSearch)
	default:
		return nil
	}
}

func pathArgFileOps(args []byte, workingDir string, op domain.FileOperation) []FileOp {
	leaves := stringLeaves(args)
	var out []FileOp
	for _, leaf := range leaves {
		allowed := pathFields[leaf.path] ||
			strings.HasPrefix(leaf.path, "$.paths[") ||
			strings.HasPrefix(leaf.path, "$.files[")
		if !allowed {
			continue
		}
		if fop, ok := newFileOp(op, leaf.value, workingDir, leaf.path); ok {
			out = append(out, fop)
		}
	}
	return out
}

func applyPatchFileOps(args []byte, workingDir string) []FileOp {
	var out []FileOp
	for _, leaf := range stringLeaves(args) {
		for _, line := range strings.Split(leaf.value, "\n") {
			line = strings.TrimRight(line, "\r")
			var op domain.FileOperation
			var target string
			switch {
			case strings.HasPrefix(line, "*** Add File: "):
				op, target = domain.FileOpCreate, strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: "))
			case strings.HasPrefix(line, "*** Update File: "):
				op, target = domain.FileOpModify, strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: "))
			case strings.HasPrefix(line, "*** Delete File: "):
				op, target = domain.FileOpDelete, strings.TrimSpace(strings.TrimPrefix(line, "*** Delete File: "))
			case strings.HasPrefix(line, "*** Move to: "):
				op, target = domain.FileOpMove, strings.TrimSpace(strings.TrimPrefix(line, "*** Move to: "))
			default:
				continue
			}
			if fop, ok := newFileOp(op, target, workingDir, leaf.path); ok {
				out = append(out, fop)
			}
		}
	}
	return out
}

// newFileOp lexically normalizes a path against workingDir using path.Clean.
// It never touches the filesystem.
func newFileOp(op domain.FileOperation, raw, workingDir, source string) (FileOp, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return FileOp{}, false
	}
	cleaned := path.Clean(trimmed)
	var paths []string
	if path.IsAbs(cleaned) {
		paths = []string{cleaned}
	} else if wd := strings.TrimSpace(workingDir); wd != "" && path.IsAbs(wd) {
		joined := path.Clean(wd + "/" + cleaned)
		paths = []string{joined, cleaned}
	} else {
		paths = []string{cleaned}
	}
	return FileOp{
		Op:     op,
		Raw:    trimmed,
		Paths:  paths,
		Source: source,
	}, true
}

// shellFileOpMap maps recognized shell commands to their standard FileOperation.
var shellFileOpMap = map[string]domain.FileOperation{
	"rm":     domain.FileOpDelete,
	"rmdir":  domain.FileOpDelete,
	"unlink": domain.FileOpDelete,
	"shred":  domain.FileOpDelete,
	"mkdir":  domain.FileOpCreate,
	"touch":  domain.FileOpCreate,
	"mv":     domain.FileOpMove,
	"cp":     domain.FileOpCopy,
	"chmod":  domain.FileOpPermission,
	"chown":  domain.FileOpPermission,
	"cat":    domain.FileOpRead,
	"head":   domain.FileOpRead,
	"tail":   domain.FileOpRead,
	"ls":     domain.FileOpList,
	"find":   domain.FileOpSearch,
	"grep":   domain.FileOpSearch,
	"rg":     domain.FileOpSearch,
	"tee":    domain.FileOpWrite,
}

func shellFileOpsFromInvocations(invs []Invocation, workingDir string) []FileOp {
	var out []FileOp
	for _, inv := range invs {
		if op, known := shellFileOpMap[inv.Command]; known {
			for _, p := range extractCommandPaths(inv.Command, inv.Args) {
				if fop, ok := newFileOp(op, p, workingDir, "shell:"+inv.Command); ok {
					out = append(out, fop)
				}
			}
		}
		for _, r := range inv.Redirects {
			op, ok := redirectFileOp(r.Op)
			if !ok {
				continue
			}
			if fop, ok := newFileOp(op, r.Target, workingDir, "shell:redirect:"+r.Op); ok {
				out = append(out, fop)
			}
		}
	}
	return out
}

func redirectFileOp(op string) (domain.FileOperation, bool) {
	switch op {
	case ">", ">>", ">|", "&>", "&>>", "<>":
		return domain.FileOpWrite, true
	case "<":
		return domain.FileOpRead, true
	default:
		return "", false
	}
}

// extractCommandPaths extracts file path operands from a known shell file
// command's arguments, skipping flags, flag values, and non-path positional
// arguments (such as chmod mode, chown owner, grep/rg pattern, find predicates).
func extractCommandPaths(cmd string, args []string) []string {
	switch cmd {
	case "chmod", "chown":
		return extractAfterFirstPositional(args, map[string]bool{
			"--reference": true, "--from": true,
		})
	case "grep", "rg":
		return extractGrepPaths(args)
	case "find":
		return extractFindPaths(args)
	case "head", "tail":
		return extractPositionalPaths(args, map[string]bool{
			"-n": true, "--lines": true,
			"-c": true, "--bytes": true,
			"-s": true, "--sleep-interval": true,
			"--pid": true,
		})
	case "mkdir":
		return extractPositionalPaths(args, map[string]bool{
			"-m": true, "--mode": true,
			"-Z": true, "--context": true,
		})
	case "touch":
		return extractPositionalPaths(args, map[string]bool{
			"-d": true, "--date": true,
			"-r": true, "--reference": true,
			"-t": true, "--time": true,
		})
	case "cp", "mv":
		return extractCopyMovePaths(args)
	case "shred":
		return extractPositionalPaths(args, map[string]bool{
			"-n": true, "--iterations": true,
			"-s": true, "--size": true,
			"--random-source": true,
		})
	case "ls":
		return extractPositionalPaths(args, map[string]bool{
			"-I": true, "--ignore": true,
			"-T": true, "--tabsize": true,
			"-w": true, "--width": true,
			"--block-size": true, "--color": true, "--format": true,
			"--sort": true, "--time": true, "--time-style": true,
		})
	default:
		// rm, rmdir, unlink, cat, tee
		return extractPositionalPaths(args, nil)
	}
}

func extractPositionalPaths(args []string, valueFlags map[string]bool) []string {
	var out []string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags {
			if a == "--" {
				endOfFlags = true
				continue
			}
			if strings.HasPrefix(a, "-") && a != "-" {
				if valueFlags != nil && !strings.Contains(a, "=") && valueFlags[a] {
					i++
				}
				continue
			}
		}
		if a != "" && a != "-" {
			out = append(out, a)
		}
	}
	return out
}

func extractAfterFirstPositional(args []string, valueFlags map[string]bool) []string {
	pos := extractPositionalPaths(args, valueFlags)
	if len(pos) <= 1 {
		return nil
	}
	return pos[1:]
}

func extractGrepPaths(args []string) []string {
	valueFlags := map[string]bool{
		"-A": true, "--after-context": true,
		"-B": true, "--before-context": true,
		"-C": true, "--context": true,
		"-m": true, "--max-count": true,
		"-g": true, "--glob": true,
		"-t": true, "--type": true,
		"-T": true, "--type-not": true,
		"--include": true, "--exclude": true, "--exclude-dir": true,
		"--color": true, "--label": true, "--binary-files": true,
	}
	hasExplicitPattern := false
	var pos []string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags {
			if a == "--" {
				endOfFlags = true
				continue
			}
			if a == "-e" || a == "--regexp" || a == "-f" || a == "--file" {
				hasExplicitPattern = true
				i++
				continue
			}
			if strings.HasPrefix(a, "--regexp=") || strings.HasPrefix(a, "--file=") {
				hasExplicitPattern = true
				continue
			}
			if strings.HasPrefix(a, "-") && a != "-" {
				if !strings.Contains(a, "=") && valueFlags[a] {
					i++
				}
				continue
			}
		}
		if a != "" && a != "-" {
			pos = append(pos, a)
		}
	}
	if hasExplicitPattern {
		return pos
	}
	if len(pos) <= 1 {
		return nil
	}
	return pos[1:]
}

func extractFindPaths(args []string) []string {
	var out []string
	i := 0
	// Skip leading find options (-H, -L, -P, -D <opt>, -O<n>).
	for i < len(args) {
		a := args[i]
		if a == "-H" || a == "-L" || a == "-P" || strings.HasPrefix(a, "-O") {
			i++
			continue
		}
		if a == "-D" {
			i += 2
			continue
		}
		break
	}
	// Collect starting-point paths until the first expression predicate.
	for i < len(args) {
		a := args[i]
		if a == "" || strings.HasPrefix(a, "-") || a == "(" || a == "!" || a == "," {
			break
		}
		out = append(out, a)
		i++
	}
	return out
}

func extractCopyMovePaths(args []string) []string {
	valueFlags := map[string]bool{
		"-S": true, "--suffix": true,
		"--backup": true, "--preserve": true, "--no-preserve": true,
	}
	var out []string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfFlags {
			if a == "--" {
				endOfFlags = true
				continue
			}
			if a == "-t" || a == "--target-directory" {
				if i+1 < len(args) && args[i+1] != "" {
					out = append(out, args[i+1])
				}
				i++
				continue
			}
			if strings.HasPrefix(a, "--target-directory=") {
				if v := strings.TrimPrefix(a, "--target-directory="); v != "" {
					out = append(out, v)
				}
				continue
			}
			if strings.HasPrefix(a, "-") && a != "-" {
				if !strings.Contains(a, "=") && valueFlags[a] {
					i++
				}
				continue
			}
		}
		if a != "" && a != "-" {
			out = append(out, a)
		}
	}
	return out
}
