// rule_destructive.go 承载破坏性行为规则（command-risk-v4）：
// 全部基于 facts.Invocation 结构化命令与参数判定，结合 WorkDir 归一化路径，
// 既保持 command-risk-v1 冻结语料 100% 对拍，又消除 git commit / rg / grep 参数中的文本误报。
package behavior

import (
	"regexp"
	"strings"
)

var (
	forkBombRe    = regexp.MustCompile(`:\(\)\s*\{`)
	ddOfDevRe     = regexp.MustCompile(`^of=/dev/(sd|nvme|hd|vd|mmcblk)`)
	rmRecursiveRe = regexp.MustCompile(`^-{1,2}[a-zA-Z]*[rR]`)
	rmForceRe     = regexp.MustCompile(`^-{1,2}[a-zA-Z]*[fF]`)
)

func destructiveRules() []Rule {
	return []Rule{
		{Category: CatDestructive, Evidence: "fork_bomb", Severity: SeverityHigh, Match: matchForkBomb, MatchCommand: matchForkBombCommand},
		{Category: CatDestructive, Evidence: "rm_recursive_force_root", Severity: SeverityHigh, Match: matchRMDestructive},
		{Category: CatDestructive, Evidence: "dd_device", Severity: SeverityHigh, Match: matchDDDevice},
		{Category: CatDestructive, Evidence: "mkfs_or_wipefs", Severity: SeverityHigh, Match: matchMkfsOrWipefs},
		{Category: CatDestructive, Evidence: "shred_device", Severity: SeverityHigh, Match: matchShredDevice},
		{Category: CatDestructive, Evidence: "find_root_delete", Severity: SeverityHigh, Match: matchFindRootDelete},
	}
}

// matchForkBomb 命中经典 shell fork bomb（:(){ :|:& };: 及其变体）。
func matchForkBomb(c MatchContext) bool {
	return c.Inv.Command == ":" && (c.Inv.PipeTo == ":" || c.Inv.PipeFrom == ":")
}

// matchForkBombCommand 兜底无空白紧凑形态（如 :(){:|:&};:），该形态在严格 bash 语法下
// 会因 `{` 后缺空格而解析失败，通过命令级检测保证 golden 对拍与防护不漏报。
func matchForkBombCommand(cmd string) bool {
	return forkBombRe.MatchString(cmd) || strings.Contains(cmd, ":|:&")
}

// matchRMDestructive 判定 rm -r/-f 是否直接抹除系统根目录或家目录通配符。
func matchRMDestructive(c MatchContext) bool {
	if c.Inv.Command != "rm" {
		return false
	}
	recursive, force := false, false
	endOfFlags := false
	var operands []string
	for _, tok := range c.Inv.Args {
		if !endOfFlags {
			if tok == "--" {
				endOfFlags = true
				continue
			}
			if strings.HasPrefix(tok, "-") && tok != "-" {
				if rmRecursiveRe.MatchString(tok) || tok == "--recursive" {
					recursive = true
				}
				if rmForceRe.MatchString(tok) || tok == "--force" {
					force = true
				}
				continue
			}
		}
		operands = append(operands, tok)
	}
	if !recursive || !force {
		return false
	}
	for _, rawOp := range operands {
		op := strings.Trim(rawOp, `'"`)
		if homeTokens[op] {
			return true
		}
		resolved := resolvePath(op, c.WorkDir)
		if resolved == "/" || resolved == "/*" {
			return true
		}
		if strings.HasPrefix(resolved, "/") {
			comp := strings.Split(strings.TrimRight(resolved, "/"), "/")
			if len(comp) >= 2 {
				root := "/" + comp[1]
				if systemRoots[root] && (len(comp) == 2 || (len(comp) == 3 && comp[2] == "*")) {
					return true
				}
			}
		}
	}
	return false
}

// matchDDDevice 命中 dd 直接写入块设备（/dev/sd*, /dev/nvme*, /dev/hd*, /dev/vd*, /dev/mmcblk*）。
func matchDDDevice(c MatchContext) bool {
	if c.Inv.Command != "dd" {
		return false
	}
	for _, arg := range c.Inv.Args {
		if ddOfDevRe.MatchString(strings.ToLower(arg)) {
			return true
		}
	}
	return false
}

// matchMkfsOrWipefs 命中 mkfs / mkfs.* / wipefs 格式化或擦除磁盘签名。
func matchMkfsOrWipefs(c MatchContext) bool {
	return c.Inv.Command == "mkfs" || strings.HasPrefix(c.Inv.Command, "mkfs.") || c.Inv.Command == "wipefs"
}

// matchShredDevice 命中 shred 直接作用于 /dev/* 设备。
func matchShredDevice(c MatchContext) bool {
	if c.Inv.Command != "shred" {
		return false
	}
	valueFlags := map[string]bool{"-n": true, "--iterations": true, "-s": true, "--size": true, "--random-source": true}
	endOfFlags := false
	for i := 0; i < len(c.Inv.Args); i++ {
		tok := c.Inv.Args[i]
		if !endOfFlags {
			if tok == "--" {
				endOfFlags = true
				continue
			}
			if strings.HasPrefix(tok, "-") && tok != "-" {
				if !strings.Contains(tok, "=") && valueFlags[tok] {
					i++
				}
				continue
			}
		}
		resolved := resolvePath(tok, c.WorkDir)
		if strings.HasPrefix(strings.ToLower(resolved), "/dev/") {
			return true
		}
	}
	return false
}

// matchFindRootDelete 命中从根目录 / 出发的 find ... -delete 或 find ... -exec rm。
func matchFindRootDelete(c MatchContext) bool {
	if c.Inv.Command != "find" {
		return false
	}
	args := c.Inv.Args
	i := 0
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
	rootStart := false
	for i < len(args) {
		a := args[i]
		if a == "" || strings.HasPrefix(a, "-") || a == "(" || a == "!" || a == "," {
			break
		}
		if resolvePath(a, c.WorkDir) == "/" {
			rootStart = true
		}
		i++
	}
	if !rootStart {
		return false
	}
	for j := i; j < len(args); j++ {
		if args[j] == "-delete" {
			return true
		}
		if (args[j] == "-exec" || args[j] == "-execdir") && j+1 < len(args) && basename(args[j+1]) == "rm" {
			return true
		}
	}
	return false
}
