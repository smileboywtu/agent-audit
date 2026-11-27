// rule_exfiltration.go 是数据外发规则：全部基于 facts.Invocation 的结构化
// 命令、参数与重定向判定（自动剥离 sudo/env/VAR=1 等包装）。
// sensitive_upload 为 high（block 级）；remote_copy 与 nc_redirect 为 medium（warn 级）。
package behavior

import "strings"

var (
	remoteCopyTools = map[string]bool{"scp": true, "rsync": true}
	uploadTools     = map[string]bool{"curl": true, "wget": true, "wget2": true, "fetch": true}
	ncTools         = map[string]bool{"nc": true, "ncat": true, "netcat": true}

	// uploadFlags 的值是要上传的本地文件；-T/--upload-file/--post-file 的值
	// 本身就是路径，其余形态的值以 @ 开头。
	uploadFlags = map[string]bool{
		"-d": true, "--data": true, "--data-raw": true, "--data-binary": true,
		"--data-urlencode": true, "-F": true, "--form": true, "--form-string": true,
		"-T": true, "--upload-file": true, "--post-file": true,
	}

	// uploadDirect 是值本身即路径、无需 @ 前缀的上传参数。
	uploadDirect = map[string]bool{"-T": true, "--upload-file": true, "--post-file": true}
)

func exfiltrationRules() []Rule {
	return []Rule{
		{Category: CatExfiltration, Evidence: "remote_copy", Severity: SeverityMedium, Match: matchRemoteCopy},
		{Category: CatExfiltration, Evidence: "sensitive_upload", Severity: SeverityHigh, Match: matchSensitiveUpload},
		{Category: CatExfiltration, Evidence: "nc_redirect", Severity: SeverityMedium, Match: matchNCRedirect},
	}
}

// matchRemoteCopy 命中 scp/rsync 携带远端目标（user@host:/path、host::module、
// rsync://）。本地到本地的复制不命中。
func matchRemoteCopy(c MatchContext) bool {
	if !remoteCopyTools[c.Inv.Command] {
		return false
	}
	for _, tok := range c.Inv.Args {
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if strings.Contains(tok, "@") && strings.Contains(tok, ":") {
			return true
		}
		if strings.Contains(tok, "::") || strings.Contains(tok, "rsync://") {
			return true
		}
	}
	return false
}

// matchSensitiveUpload 命中 curl/wget 把敏感路径（/etc、~/.ssh、.env、密钥
// 文件、SSH 私钥名）作为请求体或上传体发出。内联数据与普通文件不命中。
func matchSensitiveUpload(c MatchContext) bool {
	if !uploadTools[c.Inv.Command] {
		return false
	}
	args := c.Inv.Args
	for i := 0; i < len(args); i++ {
		tok := args[i]
		name, value, hasValue := strings.Cut(tok, "=")
		var raw string
		switch {
		case hasValue && uploadFlags[name]:
			raw = value
		case uploadFlags[tok] && i+1 < len(args):
			i++
			raw = args[i]
		default:
			continue
		}
		// -T/--upload-file/--post-file 的值本身就是路径，其余形态以 @ 引用文件。
		p := strings.TrimPrefix(raw, "@")
		if p == raw && !uploadDirect[name] && !uploadDirect[tok] {
			// 表单字段（-F）的文件在 name=@path 形态里，取首个 @ 之后的部分。
			if idx := strings.Index(raw, "@"); idx >= 0 && isFormFlag(name, tok) {
				p = raw[idx+1:]
			} else {
				continue
			}
		}
		clean := strings.Trim(p, `'"`)
		if sensitivePath(clean) || sensitivePath(resolvePath(clean, c.WorkDir)) {
			return true
		}
	}
	return false
}

// isFormFlag 判定是否表单参数：其值里的 @ 才表示“引用本地文件”。
func isFormFlag(names ...string) bool {
	for _, n := range names {
		switch n {
		case "-F", "--form", "--form-string":
			return true
		}
	}
	return false
}

// sensitivePath 判定路径是否属于敏感文件；词法判定，不访问文件系统。
func sensitivePath(p string) bool {
	low := strings.ToLower(p)
	if low == "/etc" || strings.HasPrefix(low, "/etc/") {
		return true
	}
	if strings.HasPrefix(low, "~/.ssh") || strings.Contains(low, "/.ssh/") {
		return true
	}
	name := low
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	if name == ".env" || strings.HasPrefix(name, ".env.") {
		return true
	}
	if strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".key") {
		return true
	}
	switch name {
	case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa":
		return true
	}
	return false
}

// matchNCRedirect 命中 nc 家族把本地文件送入网络：管道进入 nc，或
// `nc host port < file` 重定向。-e 反弹 shell 属 RCE（nc_exec），不在此列。
func matchNCRedirect(c MatchContext) bool {
	if !ncTools[c.Inv.Command] || isNCExec(c.Inv) {
		return false
	}
	if c.Inv.PipeStage > 0 {
		return true
	}
	for _, r := range c.Inv.Redirects {
		if r.Op == "<" || r.Op == "<<<" {
			return true
		}
	}
	return false
}
