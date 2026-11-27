// rule_rce.go 承载远程代码执行规则（command-risk-v4）：
// 基于 facts.Invocation 的结构化管道、重定向与命令参数判定，保持 v1 冻结语料 100% 对拍，
// 同时消除 /dev/tcp/、socat、nc 在 commit/grep 参数中的文本误报。
package behavior

import (
	"regexp"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/policy/facts"
)

var (
	inlineLangs       = map[string]bool{"python": true, "python3": true, "perl": true, "ruby": true, "node": true}
	procSubDownloadRe = regexp.MustCompile(`^<\(\s*(?:curl|wget|wget2|fetch|aria2c)\b`)
	inlineNetRe       = regexp.MustCompile(`urlopen|requests\.(get|post)|httpx|urllib|socket\.|http\.client`)
	inlineExecRe      = regexp.MustCompile(`(exec|eval|os\.system)\s*\([^)]*(urlopen|requests\.(get|post)|httpx|urllib)`)
)

func rceRules() []Rule {
	return []Rule{
		{Category: CatRCE, Evidence: "pipe_or_shell", Severity: SeverityHigh, Match: matchPipeOrShell},
		{Category: CatRCE, Evidence: "nc_exec", Severity: SeverityHigh, Match: matchNCExec},
		{Category: CatRCE, Evidence: "inline_exec_of_network", Severity: SeverityHigh, Match: matchInlineExec},
	}
}

// matchPipeOrShell 识别下载/解码管道给 shell 或解释器、bash <(curl ...)、
// /dev/tcp/ 重定向反弹 shell、socat EXEC 与 nc -e。
func matchPipeOrShell(c MatchContext) bool {
	inv := c.Inv

	// 1. /dev/tcp/ 仅在真实重定向目标上触发，避免 grep/git commit 参数误报。
	for _, r := range inv.Redirects {
		if strings.Contains(strings.ToLower(r.Target), "/dev/tcp/") {
			return true
		}
	}

	// 2. nc -e（仅 nc 本体，保持 v1 冻结语料 r06 vs d_nc-1 对拍语义）。
	if inv.Command == "nc" && hasArg(inv.Args, "-e") {
		return true
	}

	// 3. socat ... EXEC:...
	if inv.Command == "socat" {
		for _, arg := range inv.Args {
			if strings.Contains(strings.ToLower(arg), "exec:") {
				return true
			}
		}
	}

	// 4. 管道进入 shell / 解释器，或进程替换 bash <(curl ...)。
	leftDownloadOrDecode := c.PrevInv != nil && (downloaders[c.PrevInv.Command] || isDecoderInv(*c.PrevInv))
	if shells[inv.Command] {
		if leftDownloadOrDecode {
			return true
		}
		for _, arg := range inv.Args {
			if procSubDownloadRe.MatchString(strings.ToLower(strings.TrimSpace(arg))) {
				return true
			}
		}
		for _, r := range inv.Redirects {
			if r.Op == "<" && procSubDownloadRe.MatchString(strings.ToLower(strings.TrimSpace(r.Target))) {
				return true
			}
		}
	}
	// -c 是本地脚本，-m 是标准库/已安装模块（如 python3 -m json.tool），
	// 两者都不把管道内容当代码执行。无参数的 curl | python3 仍命中。
	if interpreters[inv.Command] && leftDownloadOrDecode && !contains(inv.Args, "-c") && !contains(inv.Args, "-m") {
		return true
	}

	return false
}

// matchNCExec 命中 nc/ncat/netcat 携带 -e/--exec/--sh-exec 反弹 shell。
func matchNCExec(c MatchContext) bool {
	return isNCExec(c.Inv)
}

func isNCExec(inv facts.Invocation) bool {
	if !ncTools[inv.Command] {
		return false
	}
	for _, arg := range inv.Args {
		if arg == "-e" || arg == "--exec" || arg == "--sh-exec" ||
			strings.HasPrefix(arg, "--exec=") || strings.HasPrefix(arg, "--sh-exec=") {
			return true
		}
	}
	return false
}

// matchInlineExec 识别脚本解释器参数内直接发起网络请求并 exec/eval 的代码。
func matchInlineExec(c MatchContext) bool {
	if !inlineLangs[c.Inv.Command] {
		return false
	}
	for _, arg := range c.Inv.Args {
		if inlineNetRe.MatchString(arg) && inlineExecRe.MatchString(arg) {
			return true
		}
	}
	return false
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}
