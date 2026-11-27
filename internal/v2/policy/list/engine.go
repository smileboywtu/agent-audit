// Package list 是名单策略的确定性匹配引擎：exact/glob/contains/RE2 regex
// 四种算子，覆盖 skill/tool/content/llm_model/file_operation 五个目标维度。
// 它只做纯词法匹配，绝不访问文件系统；配置的可编译性在发布前由 Validate
// 把关，运行期编译失败按执行失败处理（fail-open，不伪装成未命中）。
// 提取器（skill/file-operation）带版本号，保证历史命中可解释。
package list

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

// Matcher/Extractor 版本随命中证据一同存档：修改提取或匹配语义时必须升版本。
const (
	MatcherVersion         = "list-matcher-v1"
	SkillExtractorVersion  = "skill-extractor-v1"
	FileOpExtractorVersion = "file-op-extractor-v1"
)

// maxHits 是单次评估记录的命中上限，防止超长输入/超多候选撑爆证据。
const maxHits = 50

// Input 是一次名单评估的全部输入，由调用方从 Tool Call 快照装配。
type Input struct {
	Tool             string
	Model            string
	Arguments        []byte
	ResultText       string
	WorkingDirectory string
}

// Hit 记录一个候选与条目的匹配事实。EntryIndex 指回版本条目数组下标；
// SourcePath 是提取来源（JSON path 或 result.text），文件路径同时保留
// 原始与参与匹配的规范化形式。
type Hit struct {
	EntryIndex  int               `json:"entry_index"`
	Operation   domain.FileOperation `json:"operation,omitempty"`
	Extracted   string            `json:"extracted,omitempty"`
	SourcePath  string            `json:"source_path,omitempty"`
	RawPath     string            `json:"raw_path,omitempty"`
	MatchedPath string            `json:"matched_path,omitempty"`
	Entry       domain.ListEntry  `json:"entry"`
}

// Verdict 是一次评估的完整结论。Applicable=false 表示该维度没有可匹配的
// 候选输入（如空模型、非文件工具），按 not_applicable 处理而不是未命中。
type Verdict struct {
	Applicable       bool
	Hits             []Hit
	MatcherVersion   string
	ExtractorVersion string
}

type compiled struct {
	entries []domain.ListEntry
	regexps []*regexp.Regexp
	target  domain.ListTarget
}

// Validate 校验条目并预编译全部 regex/glob：发布前与运行前共用同一道关，
// 保证 Validate 通过的配置在 Evaluate 时不会出现编译错误。
func Validate(target domain.ListTarget, entries []domain.ListEntry) error {
	if err := domain.ValidateListEntries(target, entries); err != nil {
		return err
	}
	for _, entry := range entries {
		if _, err := compileEntry(target, entry); err != nil {
			return err
		}
	}
	return nil
}

func compile(target domain.ListTarget, entries []domain.ListEntry) (*compiled, error) {
	if err := Validate(target, entries); err != nil {
		return nil, err
	}
	c := &compiled{entries: entries, regexps: make([]*regexp.Regexp, len(entries)), target: target}
	for i, entry := range entries {
		re, err := compileEntry(target, entry)
		if err != nil {
			return nil, err
		}
		c.regexps[i] = re
	}
	return c, nil
}

// compileEntry 把一条条目编译为锚定 regex：exact 全字面转义，glob 走
// globRegexp 翻译，contains 也锚定为包含语义（由 match 函数控制用法）。
func compileEntry(target domain.ListTarget, entry domain.ListEntry) (*regexp.Regexp, error) {
	prefix := ""
	if entry.IgnoreCase {
		prefix = "(?i)"
	}
	switch entry.MatchType {
	case domain.MatchExact:
		return regexp.Compile(prefix + "^" + regexp.QuoteMeta(entry.Value) + "$")
	case domain.MatchGlob:
		return globRegexp(entry.Value, entry.IgnoreCase)
	case domain.MatchContains:
		return regexp.Compile(prefix + regexp.QuoteMeta(entry.Value))
	case domain.MatchRegex:
		if prefix != "" {
			return regexp.Compile("(?i)" + entry.Value)
		}
		return regexp.Compile(entry.Value)
	default:
		return nil, fmt.Errorf("%w: match_type %q", domain.ErrorCodeError{Code: domain.ErrPolicyEntryInvalid}, entry.MatchType)
	}
}

// globRegexp 把通配符翻译为锚定 RE2：`**/` 匹配零个或多个目录段（含末尾
// 斜杠），其余位置的 `**` 跨段匹配任意字符；单个 `*` 不跨 `/`；`?` 匹配单个
// 非 `/` 字符；其余字符字面匹配。路径与工具/模型名共用同一语义（名字中不
// 出现 `/` 时两者等价）。
func globRegexp(pattern string, ignoreCase bool) (*regexp.Regexp, error) {
	var b strings.Builder
	if ignoreCase {
		b.WriteString("(?i)")
	}
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '*' && i+1 < len(pattern) && pattern[i+1] == '*' {
			if i+2 < len(pattern) && pattern[i+2] == '/' {
				b.WriteString("(.*/)?")
				i += 2
				continue
			}
			b.WriteString(".*")
			i++
			continue
		}
		switch pattern[i] {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// Evaluate 是名单评估入口：先按目标维度提取候选，再让每个候选依次尝试
// 匹配全部条目。命中按条目顺序、候选顺序稳定排列，便于历史复核。
func Evaluate(target domain.ListTarget, cfg domain.ListConfig, entries []domain.ListEntry, in Input) (Verdict, error) {
	out := Verdict{MatcherVersion: MatcherVersion}
	if len(entries) == 0 {
		return out, nil
	}
	c, err := compile(target, entries)
	if err != nil {
		return out, err
	}
	switch target {
	case domain.TargetTool:
		out.Applicable = strings.TrimSpace(in.Tool) != ""
		if out.Applicable {
			matchCandidates(c, []candidate{{value: in.Tool}}, &out)
		}
	case domain.TargetModel:
		out.Applicable = strings.TrimSpace(in.Model) != ""
		if out.Applicable {
			matchCandidates(c, []candidate{{value: in.Model}}, &out)
		}
	case domain.TargetContent:
		out.ExtractorVersion = cfg.Source
		var cands []candidate
		switch cfg.Source {
		case domain.ContentSourceBody:
			out.Applicable = true
			if in.ResultText != "" {
				cands = append(cands, candidate{value: in.ResultText, path: "result.text"})
			}
		case domain.ContentSourceBoth:
			// arguments 字符串叶子与工具返回正文同时匹配，任一命中即命中。
			for _, leaf := range stringLeaves(in.Arguments) {
				cands = append(cands, candidate{value: leaf.value, path: leaf.path})
			}
			if in.ResultText != "" {
				cands = append(cands, candidate{value: in.ResultText, path: "result.text"})
			}
			out.Applicable = len(cands) > 0
		default:
			leaves := stringLeaves(in.Arguments)
			out.Applicable = len(leaves) > 0
			if out.Applicable {
				for _, leaf := range leaves {
					cands = append(cands, candidate{value: leaf.value, path: leaf.path})
				}
			}
		}
		matchCandidates(c, cands, &out)
	case domain.TargetSkill:
		skills := extractSkills(in.Tool, in.Arguments)
		out.ExtractorVersion = SkillExtractorVersion
		out.Applicable = len(skills) > 0
		if out.Applicable {
			cands := make([]candidate, 0, len(skills))
			for _, skill := range skills {
				cands = append(cands, candidate{value: skill.value, path: skill.path})
			}
			matchCandidates(c, cands, &out)
		}
	case domain.TargetFileOperation:
		facts := extractFileFacts(in.Tool, in.Arguments, in.WorkingDirectory)
		out.ExtractorVersion = FileOpExtractorVersion
		out.Applicable = len(facts) > 0
		if out.Applicable {
			matchFileFacts(c, facts, &out)
		}
	default:
		return out, fmt.Errorf("%w: target %q", domain.ErrorCodeError{Code: domain.ErrPolicyEntryInvalid}, target)
	}
	return out, nil
}

type candidate struct {
	value string
	path  string
}

func matchCandidates(c *compiled, cands []candidate, out *Verdict) {
	for i, entry := range c.entries {
		re := c.regexps[i]
		for _, cand := range cands {
			if !matchEntry(entry, re, cand.value) {
				continue
			}
			out.Hits = append(out.Hits, Hit{
				EntryIndex: i, Extracted: clip(cand.value), SourcePath: cand.path, Entry: entry,
			})
			if len(out.Hits) >= maxHits {
				return
			}
		}
	}
}

func matchFileFacts(c *compiled, facts []fileFact, out *Verdict) {
	for i, entry := range c.entries {
		re := c.regexps[i]
		for _, fact := range facts {
			// 行为集合与路径必须同时匹配：实际操作 ∈ 条目操作多选。
			if !entry.MatchesOperation(fact.op) {
				continue
			}
			matched := ""
			for _, form := range fact.forms {
				if matchEntry(entry, re, form) {
					matched = form
					break
				}
			}
			if matched == "" {
				continue
			}
			out.Hits = append(out.Hits, Hit{
				EntryIndex: i, Operation: fact.op, RawPath: fact.raw,
				MatchedPath: matched, SourcePath: fact.source, Entry: entry,
			})
			if len(out.Hits) >= maxHits {
				return
			}
		}
	}
}

// matchEntry 应用编译好的 regex：exact/glob 的模式带 ^...$ 锚定，
// contains 是未锚定的字面量，regex 是用户原始表达式。
func matchEntry(_ domain.ListEntry, re *regexp.Regexp, value string) bool {
	if re == nil {
		return false
	}
	return re.MatchString(value)
}

func clip(value string) string {
	const limit = 512
	runes := []rune(value)
	if len(runes) > limit {
		return string(runes[:limit])
	}
	return value
}
