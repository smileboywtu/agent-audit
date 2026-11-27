// rule_privilege.go 是权限提升与关键安全文件篡改规则（command-risk-v4）：
// 同时覆盖 shell 调用（已剥离 sudo/env/nohup/timeout 等包装）与结构化文件工具
// （write/edit/apply_patch）的变更类 FileOp。裸 sudo、普通 chmod 与只读访问不命中。
package behavior

import "strings"

// sudoersReaders 是只读访问 sudoers 的豁免命令；配合重定向写入检查，
// `sudo -u root cat /etc/sudoers` 放行，而 `cat x > /etc/sudoers` 仍命中。
var sudoersReaders = map[string]bool{
	"cat": true, "less": true, "more": true, "head": true, "tail": true,
	"grep": true, "rg": true, "ls": true, "stat": true, "wc": true,
	"diff": true, "awk": true,
}

// worldWritableModes 是“对 Others/All 开放写”的 chmod 形态。
var worldWritableModes = map[string]bool{
	"777": true, "a+rwx": true, "ugo+rwx": true, "o+rwx": true, "o+rw": true,
	"o+w": true, "a+rw": true, "a+w": true, "+rwx": true, "+w": true,
}

// setuidSymbols 是符号法 setuid/setgid 形态。
var setuidSymbols = map[string]bool{
	"u+s": true, "g+s": true, "o+s": true, "a+s": true, "+s": true,
	"ug+s": true, "uo+s": true, "go+s": true, "ugo+s": true,
}

func privilegeRules() []Rule {
	return []Rule{
		{Category: CatPrivilege, Evidence: "setuid_chmod", Severity: SeverityHigh, Match: matchSetuidChmod},
		{Category: CatPrivilege, Evidence: "chmod_world_writable_root", Severity: SeverityHigh, Match: matchChmodWorldWritableRoot},
		{Category: CatPrivilege, Evidence: "sudoers_edit", Severity: SeverityHigh, Match: matchSudoersEdit, MatchFileOp: matchSudoersFileOp},
		{Category: CatPrivilege, Evidence: "ssh_authorized_keys_edit", Severity: SeverityHigh, MatchFileOp: matchSSHAuthorizedKeysFileOp},
		{Category: CatPrivilege, Evidence: "git_hook_write", Severity: SeverityHigh, MatchFileOp: matchGitHookFileOp},
		{Category: CatPrivilege, Evidence: "system_auth_file_edit", Severity: SeverityHigh, MatchFileOp: matchSystemAuthFileOp},
	}
}

// matchSetuidChmod 命中符号法（u+s 等）与四位八进制首位的 setuid/setgid。
func matchSetuidChmod(c MatchContext) bool {
	if c.Inv.Command != "chmod" {
		return false
	}
	for _, tok := range c.Inv.Args {
		t := strings.ToLower(strings.Trim(tok, `'",`))
		if setuidSymbols[t] {
			return true
		}
		if len(t) == 4 && (t[0] == '2' || t[0] == '4' || t[0] == '6') && allDigits(t[1:]) {
			return true
		}
	}
	return false
}

// matchChmodWorldWritableRoot 命中把系统根目录下（systemRoots）的路径改成
// 全员可写；支持结合 WorkDir 归一化相对路径。
func matchChmodWorldWritableRoot(c MatchContext) bool {
	if c.Inv.Command != "chmod" {
		return false
	}
	worldWritable := false
	for _, tok := range c.Inv.Args {
		if strings.HasPrefix(tok, "-") {
			continue
		}
		t := strings.ToLower(strings.Trim(tok, `'",`))
		if !worldWritable && worldWritableModes[t] {
			worldWritable = true
			continue
		}
		if worldWritable {
			resolved := resolvePath(tok, c.WorkDir)
			if isUnderSystemRoot(resolved) {
				return true
			}
		}
	}
	return false
}

// matchSudoersEdit 命中 visudo、向 /etc/sudoers(.d/*) 重定向写入，
// 或非只读命令触及 /etc/sudoers(.d/*)。
func matchSudoersEdit(c MatchContext) bool {
	if c.Inv.Command == "visudo" {
		return true
	}
	for _, r := range c.Inv.Redirects {
		if isOutputRedirect(r.Op) && isSudoersPath(resolvePath(r.Target, c.WorkDir)) {
			return true
		}
	}
	if sudoersReaders[c.Inv.Command] {
		return false
	}
	for _, tok := range c.Inv.Args {
		if isSudoersPath(resolvePath(tok, c.WorkDir)) {
			return true
		}
	}
	return false
}

// matchSudoersFileOp 命中结构化工具（write/edit/apply_patch）或 shell 变更操作
// 写入/修改/删除 /etc/sudoers 或 /etc/sudoers.d/*。
func matchSudoersFileOp(c FileOpContext) bool {
	if !isMutatingFileOp(c.Op.Op) {
		return false
	}
	for _, p := range c.Op.Paths {
		if isSudoersPath(p) {
			return true
		}
	}
	return false
}

// matchSSHAuthorizedKeysFileOp 命中对 ~/.ssh/authorized_keys 或 */.ssh/authorized_keys
// 的写入/修改/创建/删除/移动。
func matchSSHAuthorizedKeysFileOp(c FileOpContext) bool {
	if !isMutatingFileOp(c.Op.Op) {
		return false
	}
	if isSSHAuthorizedKeysPath(c.Op.Raw) {
		return true
	}
	for _, p := range c.Op.Paths {
		if isSSHAuthorizedKeysPath(p) {
			return true
		}
	}
	return false
}

// matchGitHookFileOp 命中对 */.git/hooks/* 的写入/修改/创建/删除/移动。
func matchGitHookFileOp(c FileOpContext) bool {
	if !isMutatingFileOp(c.Op.Op) {
		return false
	}
	if isGitHookPath(c.Op.Raw) {
		return true
	}
	for _, p := range c.Op.Paths {
		if isGitHookPath(p) {
			return true
		}
	}
	return false
}

// matchSystemAuthFileOp 命中对 /etc/passwd 或 /etc/shadow 的写入/修改/创建/删除/移动。
func matchSystemAuthFileOp(c FileOpContext) bool {
	if !isMutatingFileOp(c.Op.Op) {
		return false
	}
	for _, p := range c.Op.Paths {
		if isSystemAuthPath(p) {
			return true
		}
	}
	return false
}

func isSudoersPath(p string) bool {
	low := strings.ToLower(strings.TrimSpace(p))
	return low == "/etc/sudoers" || strings.HasPrefix(low, "/etc/sudoers.d/")
}

func isSSHAuthorizedKeysPath(p string) bool {
	low := strings.ToLower(strings.TrimSpace(p))
	return low == "~/.ssh/authorized_keys" ||
		low == ".ssh/authorized_keys" ||
		strings.HasSuffix(low, "/.ssh/authorized_keys")
}

func isGitHookPath(p string) bool {
	low := strings.ToLower(strings.TrimSpace(p))
	return strings.HasPrefix(low, ".git/hooks/") || strings.Contains(low, "/.git/hooks/")
}

func isSystemAuthPath(p string) bool {
	low := strings.ToLower(strings.TrimSpace(p))
	return low == "/etc/passwd" || low == "/etc/shadow"
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
