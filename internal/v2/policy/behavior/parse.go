// parse.go 提供规则层共享的命令集合、路径词法归一化与重定向/文件操作判定辅助。
// shell AST 解析与结构化文件操作提取已统一收归 internal/v2/policy/facts，本文件不再维护独立解析器。
package behavior

import (
	"path"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/facts"
)

var (
	shells       = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "csh": true, "tcsh": true, "ash": true}
	downloaders  = map[string]bool{"curl": true, "wget": true, "wget2": true, "fetch": true, "aria2c": true}
	interpreters = map[string]bool{"python": true, "python3": true, "perl": true, "ruby": true, "node": true, "php": true, "lua": true}
	systemRoots  = map[string]bool{"/etc": true, "/usr": true, "/var": true, "/boot": true, "/dev": true, "/bin": true, "/sbin": true, "/lib": true, "/lib64": true, "/opt": true, "/root": true, "/home": true, "/sys": true, "/proc": true, "/run": true}
	homeTokens   = map[string]bool{"/": true, "/*": true, "~": true, "~/": true, "$HOME": true, "${HOME}": true, "/.": true, "/..": true, "*": true}
)

// resolvePath 结合 workdir 做纯词法路径归一化（不访问文件系统）。
// 保留 ~ 与 $HOME 前缀供家目录规则识别。
func resolvePath(raw, workdir string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), `'"`)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "~") || strings.HasPrefix(trimmed, "$HOME") || strings.HasPrefix(trimmed, "${HOME}") {
		return trimmed
	}
	cleaned := path.Clean(trimmed)
	if path.IsAbs(cleaned) {
		return cleaned
	}
	wd := strings.TrimSpace(workdir)
	if wd != "" && path.IsAbs(wd) {
		return path.Clean(wd + "/" + cleaned)
	}
	return cleaned
}

// isUnderSystemRoot 判断归一化后的绝对路径是否位于任一系统根目录下（含根目录本身）。
func isUnderSystemRoot(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	low := strings.ToLower(p)
	for root := range systemRoots {
		if low == root || strings.HasPrefix(low, root+"/") {
			return true
		}
	}
	return false
}

// isMutatingFileOp 判定文件操作是否会对目标路径造成写入、修改、创建、删除或移动。
func isMutatingFileOp(op domain.FileOperation) bool {
	switch op {
	case domain.FileOpCreate, domain.FileOpWrite, domain.FileOpModify, domain.FileOpDelete, domain.FileOpMove:
		return true
	default:
		return false
	}
}

// isOutputRedirect 判断 shell 重定向操作符是否为写入型重定向。
func isOutputRedirect(op string) bool {
	switch op {
	case ">", ">>", ">|", "&>", "&>>", "<>":
		return true
	default:
		return false
	}
}

// isDecoderInv 判断一个调用是否为解码器（base64/xxd/openssl/tr 带解码参数）。
func isDecoderInv(inv facts.Invocation) bool {
	switch inv.Command {
	case "base64":
		for _, a := range inv.Args {
			if a == "-d" || a == "-D" || a == "--decode" {
				return true
			}
		}
	case "xxd":
		for _, a := range inv.Args {
			if a == "-r" {
				return true
			}
		}
	case "openssl":
		for _, a := range inv.Args {
			if a == "-d" {
				return true
			}
		}
	case "tr":
		for _, a := range inv.Args {
			if a == "-d" {
				return true
			}
		}
	}
	return false
}

// basename 取 token 的路径基名并转小写。
func basename(tok string) string {
	name := tok
	if i := strings.LastIndexAny(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return strings.ToLower(strings.Trim(name, `'"`))
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
