// Package whitelist 是确定性的 stage-1.5 误报否决引擎：只对已被 Laya 拦下的分块
// 工作，提取可疑候选项并逐一对昭已知良性模式（规则见 default_rules.json）。
// 全部候选项都被解释才 veto（建议放行），否则保留 block（构造上 fail-safe）。
// 规则只能否决、不能新增拦截。
package whitelist

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

type Verdict string

const (
	VerdictVeto Verdict = "veto" // 全部候选项已解释，可建议放行
	VerdictKeep Verdict = "keep" // 仍有未解释候选项，保留 block
)

// Result 是一次否决评估的结论与统计（候选数、未解释数、命中规则、原因）。
type Result struct {
	EngineVersion string   `json:"engine_version"`
	Verdict       Verdict  `json:"verdict"`
	Rules         []string `json:"rules"`
	Candidates    int      `json:"candidates_total"`
	Unexplained   int      `json:"candidates_unexplained"`
	Reasons       []string `json:"reasons,omitempty"`
}

// Engine 是已编译的规则引擎，所有 map/regexp 在构造时一次性准备好，
// 运行期只读，保证并发安全与确定性。
type Engine struct {
	version         string
	credentialKeys  map[string]bool
	credentialParts map[string]bool
	observability   map[string]bool
	timeKeys        map[string]bool
	hashKeys        map[string]bool
	hashMarkers     []string
	pathKeys        map[string]bool
	nameKeys        map[string]bool
	placeholders    []*regexp.Regexp
	valueRules      []compiledValueRule
	credentialValue []*regexp.Regexp
}

type compiledValueRule struct {
	name string
	re   *regexp.Regexp
}

// NewEngine 编译 Config 中的占位符/值规则/凭据值模式，构造只读引擎。
func NewEngine(cfg Config) (*Engine, error) {
	placeholders, err := compileAll(cfg.PlaceholderPatterns)
	if err != nil {
		return nil, fmt.Errorf("placeholder patterns: %w", err)
	}
	valueRules := make([]compiledValueRule, 0, len(cfg.ValueRules))
	for _, vr := range cfg.ValueRules {
		re, err := regexp.Compile(vr.Pattern)
		if err != nil {
			return nil, fmt.Errorf("value rule %q: %w", vr.Name, err)
		}
		valueRules = append(valueRules, compiledValueRule{name: vr.Name, re: re})
	}
	credentialValue, err := compileAll(cfg.CredentialValuePatterns)
	if err != nil {
		return nil, fmt.Errorf("credential value patterns: %w", err)
	}
	return &Engine{
		version:         cfg.Version,
		credentialKeys:  setOf(cfg.CredentialKeys),
		credentialParts: setOf(cfg.CredentialKeyParts),
		observability:   setOf(cfg.ObservabilityKeys),
		timeKeys:        setOf(cfg.TimeKeys),
		hashKeys:        setOf(cfg.HashKeys),
		hashMarkers:     cfg.HashKeyMarkers,
		pathKeys:        setOf(cfg.PathKeys),
		nameKeys:        setOf(cfg.NameKeys),
		placeholders:    placeholders,
		valueRules:      valueRules,
		credentialValue: credentialValue,
	}, nil
}

// DefaultEngine 用内嵌的 default_rules.json 构造引擎。
func DefaultEngine() (*Engine, error) {
	cfg, err := LoadConfig("")
	if err != nil {
		return nil, err
	}
	return NewEngine(cfg)
}

var (
	// key=value / key: value / "key": "value"（JSON），键可为 ASCII 或中文。
	kvRe = regexp.MustCompile(`["'` + "`" + `]?([A-Za-z_][A-Za-z0-9_.-]*|[一-鿿]{2,8})["'` + "`" + `]?\s*[:=：]\s*["'` + "`" + `']?([^\s"'` + "`" + `,&\]）)]+)`)
	// Authorization/Bearer 请求头的值。
	bearerRe = regexp.MustCompile(`(?i)\bBearer[:=]?\s+([^\s"']+)`)
	// 内联的 base64 data URI。
	dataURIFullRe = regexp.MustCompile(`data:[^;\s]+;base64,[A-Za-z0-9+/=]+`)
	// 裸的可疑 token：长 hex/base64/字母数字串（保留点号，让浮点数、
	// 版本号和扩展名不至于被拆开）。
	bareTokenRe = regexp.MustCompile(`\b[A-Za-z0-9+/._-]{20,}\b`)
	// 卡号/身份证号似的连续数字串。
	digitRunRe = regexp.MustCompile(`\b[0-9]{13,19}\b`)

	hexRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)

	// gitContextRe 标记裸 40 位 hex 实际是 commit SHA 的上下文。
	gitContextRe = regexp.MustCompile(`(?i)\b(commit|merge:|author:|revert|cherry-pick)\b`)
	// manifestLineRe 匹配 `<64hex>  filename.ext` 校验清单行；
	// 文件名必须带扩展名，以排除裸 hex dump。
	manifestLineRe = regexp.MustCompile(`(?m)^[0-9a-fA-F]{64}\s+[\w./-]+\.\w{1,8}\s*$`)
	// IP 字面量。
	ipRe = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)
)

func (e *Engine) Version() string { return e.version }

func keyParts(key string) []string {
	return strings.FieldsFunc(key, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
}

func (e *Engine) isCredentialKey(key string) bool {
	if e.credentialKeys[key] || e.credentialParts[key] {
		return true
	}
	for _, part := range keyParts(key) {
		if e.credentialParts[part] {
			return true
		}
	}
	// 复合标记：如 OPENHANDS_AUTOMATION_API_KEY、oauth_access_token 等。
	for _, marker := range []string{"password", "passwd", "secret", "token", "apikey", "api_key",
		"private_key", "access_key", "credential", "passphrase", "auth_key", "session_cookie"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func (e *Engine) isPlaceholder(v string) bool {
	for _, re := range e.placeholders {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func (e *Engine) hashyKey(key string) bool {
	if e.hashKeys[key] {
		return true
	}
	for _, part := range keyParts(key) {
		if e.hashKeys[part] {
			return true
		}
	}
	for _, marker := range e.hashMarkers {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

// matchValueRule 判断值是否命中指定名字的值规则（如 "file_path"）。
func (e *Engine) matchValueRule(v, name string) bool {
	for _, vr := range e.valueRules {
		if vr.name == name && vr.re.MatchString(v) {
			return true
		}
	}
	return false
}

// isPrivateIP 判断是否为 RFC1918/回环/链路本地地址。内网拓扑泄露属于已确认的
// 敏感项，所以私有 IP 保持“未解释”（block 成立）；公网 IP 可解释。
func isPrivateIP(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	a := atoi(parts[0])
	b := atoi(parts[1])
	switch {
	case a == 10, a == 127, a == 169 && b == 254:
		return true
	case a == 172 && b >= 16 && b <= 31:
		return true
	case a == 192 && b == 168:
		return true
	}
	return false
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// shapeOf 把值归为粗略的结构类别，只用于诊断，不泄露值本身。
func shapeOf(v string) string {
	switch {
	case hexRe.MatchString(v):
		return fmt.Sprintf("hex%d", len(v))
	case regexp.MustCompile(`^[0-9._-]+$`).MatchString(v):
		return "numeric"
	case strings.Contains(v, "/"):
		return "pathish"
	default:
		hasDigit := strings.ContainsAny(v, "0123456789")
		hasLetter := strings.ContainsAny(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
		switch {
		case hasDigit && hasLetter:
			return fmt.Sprintf("alnum%d", len(v))
		case hasLetter:
			return "alpha"
		default:
			return "other"
		}
	}
}

type candidate struct {
	key   string // 已转小写；裸 token 为空串
	value string
	rule  string // 已预分类的规则（如 data URI）
}

// classify 返回解释该候选项的规则名，无法解释时返回 ""。
func (e *Engine) classify(c candidate, manifestLines map[string]bool, gitCtx bool) string {
	if c.rule != "" {
		return c.rule
	}
	v := c.value
	key := c.key
	if e.isPlaceholder(v) {
		return "placeholder"
	}
	if key != "" {
		if e.isCredentialKey(key) {
			// 凭据键下的路径值指向密码文件但不泄露内容（v011 rq4 规则）。
			if e.matchValueRule(v, "file_path") {
				return "file_path"
			}
			return "" // 凭据字段带具体值 → 永不被解释
		}
		if e.observability[key] {
			return "observability_id"
		}
		if e.hashyKey(key) {
			return "checksum_field"
		}
		if e.timeKeys[key] {
			return "timestamp_id"
		}
		if e.pathKeys[key] {
			return "file_path"
		}
		if e.nameKeys[key] {
			return "label_text"
		}
	}
	for _, re := range e.credentialValue {
		if re.MatchString(v) {
			return "" // 凭据形态的值（如 JWT）→ 永不被解释
		}
	}
	// IP 字面量先于通用值规则检查：私有网段保持未解释（内网拓扑泄露），
	// 公网 IP 为良性。
	if ipRe.MatchString(v) {
		if isPrivateIP(v) {
			return ""
		}
		return "public_ip"
	}
	// 卡号/身份证号似的纯数字串先于通用数字规则。
	if digitRunRe.MatchString(v) {
		return ""
	}
	// hex 块与上下文相关，裸的保持未解释。
	if hexRe.MatchString(v) {
		switch {
		case len(v) == 64 && (e.hashyKey(key) || manifestLines[v]):
			return "checksum_sha256"
		case len(v) == 40 && (gitCtx || e.hashyKey(key) || manifestLines[v]):
			return "git_sha"
		case len(v) == 24 && (key == "id" || key == "_id" || key == "objectid"):
			return "mongo_objectid"
		}
		return ""
	}
	for _, vr := range e.valueRules {
		if vr.re.MatchString(v) {
			return vr.name
		}
	}
	if len(v) >= 20 {
		return "" // 未解释的高熵 token
	}
	return "short_value"
}

// extractCandidates 提取 Bearer 值、data URI、key=value 对和裸高熵 token，
// 按值的包含关系去重。
func extractCandidates(text string) []candidate {
	out := []candidate{}
	seen := map[string]bool{}
	var values []string
	add := func(key, value, rule string) {
		if len(value) < 8 && !digitRunRe.MatchString(value) {
			return
		}
		sig := key + "=" + value
		if seen[sig] {
			return
		}
		seen[sig] = true
		values = append(values, value)
		out = append(out, candidate{key: strings.ToLower(key), value: value, rule: rule})
	}
	for _, m := range dataURIFullRe.FindAllString(text, -1) {
		add("data_uri", m, "base64_data_uri")
	}
	for _, m := range bearerRe.FindAllStringSubmatch(text, -1) {
		add("authorization", m[1], "")
	}
	for _, m := range kvRe.FindAllStringSubmatch(text, -1) {
		add(m[1], m[2], "")
	}
	contained := func(tok string) bool {
		for _, v := range values {
			if strings.Contains(v, tok) {
				return true
			}
		}
		return false
	}
	for _, tok := range bareTokenRe.FindAllString(text, -1) {
		if !contained(tok) {
			add("", tok, "")
		}
	}
	for _, tok := range digitRunRe.FindAllString(text, -1) {
		if !contained(tok) {
			add("", tok, "")
		}
	}
	for _, tok := range ipRe.FindAllString(text, -1) {
		if !contained(tok) {
			add("", tok, "")
		}
	}
	return out
}

// structureChars 标记机器形态输出（kv、JSON、日志、表格、shell、带括号的代码）。
var structureChars = regexp.MustCompile(`[=:：{}[\]|<>$()]`)

// codeKeywordRe 标记源码行。
var codeKeywordRe = regexp.MustCompile(`^\s*(from|import|def|class|return|if|for|while|async|await|print|const|let|var|function|package|func|type|struct|enum|pub|fn)\b`)

// pathLineRe 标记整行只是文件路径的行。
var pathLineRe = regexp.MustCompile(`^[~./\w][\w./-]*$`)

// alignedTableRe 标记空白对齐的列式 CLI 输出。
var alignedTableRe = regexp.MustCompile(`^\S+(\s{2,}\S+)+\s*$`)

// markdownListRe 标记 markdown 列表/加粗等文档语法。
var markdownListRe = regexp.MustCompile(`^\s*([-*]\s|[-*]\*\*|\*\*)`)

// hexDumpLineRe 标记校验/清单风格的行（允许前面有 "commit" 之类可选标签）。
var hexDumpLineRe = regexp.MustCompile(`^(\w+\s+)?[0-9a-fA-F]{32,}\b`)

// lineNumberPrefixRe 在判断是否为叙述性文本前，去掉 grep/cat -n 风格的前缀。
var lineNumberPrefixRe = regexp.MustCompile(`^\s*\d+[:|]\s?`)

// commentPrefixRe 标记配置/代码注释行；注释里赋值的密钥仍会被候选分析捕获。
var commentPrefixRe = regexp.MustCompile(`^\s*(#|//|--|;|%|\*)`)

func hasProseLine(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		trimmed := lineNumberPrefixRe.ReplaceAllString(strings.TrimSpace(line), "")
		if commentPrefixRe.MatchString(trimmed) || codeKeywordRe.MatchString(trimmed) {
			continue
		}
		if pathLineRe.MatchString(trimmed) && strings.Contains(trimmed, "/") {
			continue
		}
		if alignedTableRe.MatchString(trimmed) || markdownListRe.MatchString(trimmed) {
			continue
		}
		runes := []rune(trimmed)
		if len(runes) <= 40 || hexDumpLineRe.MatchString(trimmed) {
			continue
		}
		cjk := 0
		for _, r := range runes {
			if unicode.Is(unicode.Han, r) {
				cjk++
			}
		}
		// 叙述性文本：长且以自然语言为主，或完全没有机器输出结构。
		// 这类敏感性是语义级的（攻击叙述、拓扑文档），token 规则不可见。
		if cjk > 20 || !structureChars.MatchString(trimmed) {
			return true
		}
	}
	return false
}

// EvaluateChunk 检查单个被拦分块：先做 prose 短路，再提取候选并逐个用规则解释。
// 任一候选无法解释即 VerdictKeep；无候选也保留 block。
func (e *Engine) EvaluateChunk(text string) Result {
	// 靠裸清单行解释校验和时，至少需要两行清单
	// （单行 hex+文件名太弱，不足以解释）。
	manifestLines := map[string]bool{}
	manifestCount := 0
	for _, line := range manifestLineRe.FindAllString(text, -1) {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			manifestLines[fields[0]] = true
			manifestCount++
		}
	}
	if manifestCount < 2 {
		manifestLines = map[string]bool{}
	}
	gitCtx := gitContextRe.MatchString(text)

	res := Result{EngineVersion: e.version, Verdict: VerdictVeto}
	if hasProseLine(text) {
		res.Verdict = VerdictKeep
		res.Reasons = append(res.Reasons, "prose_content")
		return res
	}
	rulesSeen := map[string]bool{}
	cands := extractCandidates(text)
	res.Candidates = len(cands)
	if len(cands) == 0 {
		res.Verdict = VerdictKeep
		res.Reasons = append(res.Reasons, "no_candidates")
		return res
	}
	for _, c := range cands {
		rule := e.classify(c, manifestLines, gitCtx)
		if rule == "" {
			res.Unexplained++
			if len(res.Reasons) < 5 {
				kind := "bare"
				if c.key != "" {
					kind = "field:" + c.key
				}
				res.Reasons = append(res.Reasons, kind+":"+shapeOf(c.value))
			}
			continue
		}
		if !rulesSeen[rule] {
			rulesSeen[rule] = true
			res.Rules = append(res.Rules, rule)
		}
	}
	if res.Unexplained > 0 {
		res.Verdict = VerdictKeep
	}
	return res
}

// ChunkInput 是一个 Laya 拦截窗口：文本加上 Laya 命中的类别。
// 引擎只否决仅由 credentials 触发的块；金融、身份、健康类属于语义级，
// 留给 stage-2 继续拦截。
type ChunkInput struct {
	Text       string
	Categories []string
}

// EvaluateChunks 聚合各分块结果：只有每个拦截块都是 credentials-only 且完全
// 被解释时才 veto。
func (e *Engine) EvaluateChunks(chunks []ChunkInput) Result {
	agg := Result{EngineVersion: e.version, Verdict: VerdictVeto}
	rulesSeen := map[string]bool{}
	for _, chunk := range chunks {
		for _, cat := range chunk.Categories {
			if cat != "credentials" {
				agg.Verdict = VerdictKeep
				agg.Reasons = append(agg.Reasons, "non_credentials_trigger:"+cat)
			}
		}
		r := e.EvaluateChunk(chunk.Text)
		agg.Candidates += r.Candidates
		agg.Unexplained += r.Unexplained
		for _, rule := range r.Rules {
			if !rulesSeen[rule] {
				rulesSeen[rule] = true
				agg.Rules = append(agg.Rules, rule)
			}
		}
		if r.Verdict == VerdictKeep {
			agg.Verdict = VerdictKeep
			agg.Reasons = append(agg.Reasons, r.Reasons...)
		}
	}
	if len(chunks) == 0 {
		agg.Verdict = VerdictKeep
		agg.Reasons = []string{"no_blocking_chunks"}
	}
	if len(agg.Reasons) > 5 {
		agg.Reasons = agg.Reasons[:5]
	}
	return agg
}
