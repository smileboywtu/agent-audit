// analyze.go 是行为检测的统一出口：AnalyzeInput/Analyze 服务生产（完整规则集 +
// 完整性信号 + 风险分级），Detect 是只保留 command-risk-v1 类别的冻结投影，
// 供 golden 对拍与冻结语料测试。两条路径共用一套 facts 提取与规则登记表。
package behavior

import (
	"encoding/json"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/facts"
)

// Input 是上下文感知的行为分析输入：包含工具名、工作目录与原始参数 JSON。
type Input struct {
	Tool             string
	WorkingDirectory string
	Arguments        json.RawMessage
}

// Hit 是一次行为检测的命中结果：命中的行为类别与证据码，均已排序去重。
// EvidenceByCategory 是类别到触发它的证据码的归因（均排序），供命中明细展示。
// MaxSeverity / Tier / SeverityScore 反映命中的最高风险分级，供调用方区分
// 高置信阻断（high/block）与运维告警（medium/warn）。
type Hit struct {
	Categories         []string
	Evidence           []string
	EvidenceByCategory map[string][]string
	MaxSeverity        Severity
	Tier               Tier
	SeverityScore      int
}

// Outcome 是 AnalyzeInput / Analyze 的完整输出：
// Applicable 表示存在可分析的命令或受控文件操作；
// Complete 表示 shell 解析与包装展开完整，false 且无命中时按确定性失败处理
// （ErrBehaviorUnparsed），不得当作干净的未命中；Hit 是命中明细。
type Outcome struct {
	Applicable  bool
	Complete    bool
	Hit         Hit
	MaxSeverity Severity
	Tier        Tier
	ParseError  string
}

// AnalyzeInput 是上下文感知的生产入口：通过 facts.Extract 统一提取 shell AST 调用
// 与结构化文件操作事实，再执行全部登记规则并汇总最高风险分级。
func AnalyzeInput(in Input) Outcome {
	f := facts.Extract(facts.Input{
		Tool:             in.Tool,
		WorkingDirectory: in.WorkingDirectory,
		Arguments:        in.Arguments,
	})
	if !f.Applicable {
		return Outcome{}
	}

	s := newSets()
	cwd := in.WorkingDirectory

	for i := range f.Invocations {
		inv := f.Invocations[i]

		// 跟踪顶层简单 cd，提升多行脚本中相对路径规则的准确性。
		if inv.Depth == 0 && inv.Command == "cd" {
			if dir := cdTarget(inv.Args); dir != "" {
				cwd = resolvePath(dir, cwd)
			}
		}

		var prev *facts.Invocation
		if inv.PipeStage > 0 {
			for j := i - 1; j >= 0; j-- {
				cand := &f.Invocations[j]
				if cand.Depth == inv.Depth && cand.PipeTotal == inv.PipeTotal && cand.PipeStage == inv.PipeStage-1 {
					prev = cand
					break
				}
			}
		}
		runInvocationRules(MatchContext{Inv: inv, PrevInv: prev, WorkDir: cwd}, s)
	}

	for _, fop := range f.FileOps {
		runFileOpRules(FileOpContext{Op: fop, WorkDir: in.WorkingDirectory}, s)
	}

	for _, cmd := range f.Commands {
		runCommandRules(cmd, s)
	}

	hit := Hit{
		Categories:         sortedKeys(s.cats),
		Evidence:           sortedKeys(s.ev),
		EvidenceByCategory: sortedLinked(s.linked),
		MaxSeverity:        s.maxSeverity,
		Tier:               s.maxSeverity.Tier(),
		SeverityScore:      s.maxSeverity.Score(),
	}
	return Outcome{
		Applicable:  true,
		Complete:    f.Complete,
		Hit:         hit,
		MaxSeverity: hit.MaxSeverity,
		Tier:        hit.Tier,
		ParseError:  f.ParseError,
	}
}

// Analyze 是仅传 arguments 的兼容封装，委托给 AnalyzeInput。
func Analyze(arguments json.RawMessage) Outcome {
	return AnalyzeInput(Input{Arguments: arguments})
}

// Evaluation 把判定面折算为引擎通用的四元组（状态、命中、建议效果、
// 确定性错误码）。同步路径与异步 worker 共用，保证两条路径语义一致：
// 命中即 block 建议（同时可通过 Outcome.MaxSeverity / Outcome.Tier 区分高/中危）；
// 不完整且无命中记 failed（behavior_unparsed），由聚合器把必选 enforce 折叠为 unknown。
func (o Outcome) Evaluation() (domain.EvalStatus, *bool, domain.Effect, string) {
	if !o.Applicable {
		return domain.EvalNotApplicable, nil, "", ""
	}
	matched := len(o.Hit.Categories) > 0
	if matched {
		return domain.EvalSucceeded, &matched, domain.EffectBlock, ""
	}
	if !o.Complete {
		return domain.EvalFailed, nil, "", domain.ErrBehaviorUnparsed
	}
	return domain.EvalSucceeded, &matched, domain.EffectNone, ""
}

// Detect 是冻结投影：只保留 command-risk-v1 的类别与证据。冻结语料
// （golden.jsonl）记录的是 v1 输出，v3/v4 起的新类别命中不得影响对拍。
func Detect(arguments json.RawMessage) (bool, Hit) {
	out := Analyze(arguments)
	if !out.Applicable {
		return false, Hit{}
	}
	return true, projectFrozen(out.Hit)
}

// frozenCategories 是 command-risk-v1 冻结语料对应的类别集。
var frozenCategories = map[string]bool{CatDestructive: true, CatRCE: true}

// projectFrozen 过滤冻结类别之外的命中，并按冻结语义重建排序的
// 类别、平面证据与归因映射。
func projectFrozen(hit Hit) Hit {
	linked := map[string]map[string]bool{}
	ev := map[string]bool{}
	var cats []string
	var maxSev Severity
	for _, cat := range hit.Categories {
		if !frozenCategories[cat] {
			continue
		}
		cats = append(cats, cat)
		if SeverityHigh.Rank() > maxSev.Rank() {
			maxSev = SeverityHigh
		}
		for _, code := range hit.EvidenceByCategory[cat] {
			if linked[cat] == nil {
				linked[cat] = map[string]bool{}
			}
			linked[cat][code] = true
			ev[code] = true
		}
	}
	return Hit{
		Categories:         cats,
		Evidence:           sortedKeys(ev),
		EvidenceByCategory: sortedLinked(linked),
		MaxSeverity:        maxSev,
		Tier:               maxSev.Tier(),
		SeverityScore:      maxSev.Score(),
	}
}

func cdTarget(args []string) string {
	for _, a := range args {
		if a == "--" {
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			continue
		}
		if a == "-" {
			return ""
		}
		return a
	}
	return ""
}

// sets 累积类别、证据码、“类别←证据码”共现与最高风险等级。
type sets struct {
	cats        map[string]bool
	ev          map[string]bool
	linked      map[string]map[string]bool
	maxSeverity Severity
}

func newSets() *sets {
	return &sets{cats: map[string]bool{}, ev: map[string]bool{}, linked: map[string]map[string]bool{}}
}

func (s *sets) mark(category, code string, sev Severity) {
	s.cats[category] = true
	s.ev[code] = true
	if s.linked[category] == nil {
		s.linked[category] = map[string]bool{}
	}
	s.linked[category][code] = true
	if sev.Rank() > s.maxSeverity.Rank() {
		s.maxSeverity = sev
	}
}

func sortedLinked(linked map[string]map[string]bool) map[string][]string {
	if len(linked) == 0 {
		return nil
	}
	out := make(map[string][]string, len(linked))
	for category, codes := range linked {
		out[category] = sortedKeys(codes)
	}
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
