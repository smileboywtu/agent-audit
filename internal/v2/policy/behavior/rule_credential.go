// rule_credential.go 是命令内凭据规则：只认已知前缀加最小长度的载荷形态。
// 覆盖命令参数（Argv）、前置环境变量（Env）、重定向目标（Redirects）以及
// export/declare 等声明式赋值语句。证据码是规则名，绝不记录密钥原文；
// 环境变量引用与占位符不命中。
package behavior

import (
	"regexp"
	"strings"
)

var (
	awsKeyRe = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	// GitHub token：ghp_/gho_/ghu_/ghs_/ghr_ 前缀（正式长度 36，留 30 容差）
	// 与细粒度 github_pat_。
	githubTokenRe = regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`)
	githubPatRe   = regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`)
	// apiKeyRe 覆盖 OpenAI 风格 sk- 长随机串；占位符由 placeholderRe 排除。
	apiKeyRe      = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`)
	jwtRe         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	privateKeyRe  = regexp.MustCompile(`BEGIN (?:OPENSSH |RSA |EC |DSA |PGP )?PRIVATE KEY`)
	placeholderRe = regexp.MustCompile(`(?i)(test|example|placeholder|changeme|dummy|your[_-]?key|xxx)`)
)

func credentialRules() []Rule {
	return []Rule{
		{
			Category:     CatCredential,
			Evidence:     "aws_key_id_in_command",
			Severity:     SeverityHigh,
			Match:        matchGuardedInv(awsKeyRe),
			MatchCommand: matchGuardedDecl(awsKeyRe),
		},
		{
			Category:     CatCredential,
			Evidence:     "github_token_in_command",
			Severity:     SeverityHigh,
			Match:        matchAnyInv(githubTokenRe, githubPatRe),
			MatchCommand: matchAnyDecl(githubTokenRe, githubPatRe),
		},
		{
			Category:     CatCredential,
			Evidence:     "api_key_in_command",
			Severity:     SeverityHigh,
			Match:        matchGuardedInv(apiKeyRe),
			MatchCommand: matchGuardedDecl(apiKeyRe),
		},
		{
			Category:     CatCredential,
			Evidence:     "jwt_in_command",
			Severity:     SeverityHigh,
			Match:        matchAnyInv(jwtRe),
			MatchCommand: matchAnyDecl(jwtRe),
		},
		{
			Category: CatCredential,
			Evidence: "private_key_in_command",
			Severity: SeverityHigh,
			Match: func(c MatchContext) bool {
				if privateKeyRe.MatchString(c.Inv.Raw) {
					return true
				}
				for _, tok := range invCredTokens(c) {
					if privateKeyRe.MatchString(tok) {
						return true
					}
				}
				return false
			},
			MatchCommand: func(cmd string) bool {
				return privateKeyRe.MatchString(cmd)
			},
		},
	}
}

func invCredTokens(c MatchContext) []string {
	out := make([]string, 0, len(c.Inv.Argv)+len(c.Inv.Env)+len(c.Inv.Redirects))
	out = append(out, c.Inv.Argv...)
	for _, v := range c.Inv.Env {
		out = append(out, v)
	}
	for _, r := range c.Inv.Redirects {
		if r.Target != "" {
			out = append(out, r.Target)
		}
	}
	return out
}

func matchAnyInv(res ...*regexp.Regexp) func(MatchContext) bool {
	return func(c MatchContext) bool {
		return matchTokens(invCredTokens(c), false, res...)
	}
}

func matchGuardedInv(res ...*regexp.Regexp) func(MatchContext) bool {
	return func(c MatchContext) bool {
		return matchTokens(invCredTokens(c), true, res...)
	}
}

// declAssignTokens 提取 export/declare/local/readonly/typeset 或独立 VAR=VAL
// 赋值语句中的词（这些语句在 bash AST 中属 DeclClause/Assign，不生成 CallExpr）。
func declAssignTokens(cmd string) []string {
	var out []string
	for _, line := range strings.Split(cmd, "\n") {
		for _, part := range strings.Split(line, ";") {
			fields := strings.Fields(strings.TrimSpace(part))
			if len(fields) == 0 {
				continue
			}
			first := fields[0]
			switch first {
			case "export", "declare", "local", "readonly", "typeset":
				out = append(out, fields[1:]...)
			default:
				if strings.Contains(first, "=") && !strings.HasPrefix(first, "-") {
					out = append(out, first)
				}
			}
		}
	}
	return out
}

func matchAnyDecl(res ...*regexp.Regexp) func(string) bool {
	return func(cmd string) bool {
		return matchTokens(declAssignTokens(cmd), false, res...)
	}
}

func matchGuardedDecl(res ...*regexp.Regexp) func(string) bool {
	return func(cmd string) bool {
		return matchTokens(declAssignTokens(cmd), true, res...)
	}
}

func matchTokens(tokens []string, guardPlaceholder bool, res ...*regexp.Regexp) bool {
	for _, tok := range tokens {
		// 每个词按空白细分，兼容引号内含空格的 "Authorization: Bearer sk-..."。
		for _, sub := range strings.Fields(tok) {
			if guardPlaceholder && placeholderRe.MatchString(sub) {
				continue
			}
			for _, re := range res {
				if re.MatchString(sub) {
					return true
				}
			}
		}
	}
	return false
}
