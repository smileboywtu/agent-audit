// Package sensitive 是内容风险策略（sensitive-content）的执行器：
// 把工具返回（result）依次送入 Laya 内容检测（jev-score）、内部内容白名单
// （stage-1.5 误报否决）和 Encoder 角色复核（jev-role），最后汇总为一个
// 标准 Policy Result。只允许输入 result，参数不进入 Laya；模型/规则版本与
// 指纹随结果存档，任一 stage 失败都不把风险静默降为 allow。
package sensitive

import (
	"context"
	"strings"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/catalog"
	"github.com/smileboywtu/agent-audit/internal/v2/decision"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/model/jevrole"
	"github.com/smileboywtu/agent-audit/internal/v2/model/jevscore"
	"github.com/smileboywtu/agent-audit/internal/v2/policy"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/sensitive/whitelist"
)

const chunkRunes = 16000

// busyRetries 是单个分块对 checker_busy（http_503）的内联重试上限。
// Laya 服务端对并发请求秒拒 503 并携带 Retry-After: 1，推理带 cancel shield
// （客户端断开也算完才释放），瞬态繁忙必须在策略层以约 1s 节奏吸收，
// 否则落到编排器 5s/30s/2m 退避会把秒级繁忙放大成分钟级积压。
const busyRetries = 8

// Scorer 抽象 jev-score 客户端，便于测试注入 503 序列。
type Scorer interface {
	Check(ctx context.Context, text string) jevscore.Attempt
}

// RoleReviewer 抽象 Encoder 角色复核客户端，便于测试注入 release/keep/失败。
type RoleReviewer interface {
	EvaluateChunks(ctx context.Context, texts []string) jevrole.Result
}

// Policy 持有内容链的三个可插拔组件。任一为 nil 时对应 stage 记为 skipped，
// 便于逐步启用与测试。WhitelistMode/RoleMode 是内部子阶段生效模式
// （docs/v2.0/02-realtime-audit.md §3.4），由装配代码直接设置（生产为
// enforce，见 cmd/agent-audit-v2/main.go），未设置时按 shadow 记录：
// 仅当接入点绑定 enforce 且对应 stage enforce 时，veto/release 才把命中
// 折叠为不命中（放行）；任何 stage 失败仍保留 block（fail-open）。
type Policy struct {
	Score         Scorer
	Rules         *whitelist.Engine
	Role          RoleReviewer
	WhitelistMode domain.PolicyMode
	RoleMode      domain.PolicyMode
}

// stageMode 归一化子阶段模式：只认显式 enforce，其余（含 off/空值）一律
// shadow，保证未装配的构造不会意外放行。
func stageMode(m domain.PolicyMode) domain.PolicyMode {
	if m == domain.ModeEnforce {
		return domain.ModeEnforce
	}
	return domain.ModeShadow
}

// Output 是内容策略一次执行的完整结果：计划与决策候选、类别、各 stage 摘要、
// 尝试次数、延迟、覆盖度、脱敏后安全文本与错误码。
type Output struct {
	Planned     decision.PlannedPolicy
	Categories  []policy.Category
	Stages      []policy.StageRecord
	Attempts    int
	LatencyMS   int64
	Coverage    domain.Coverage
	SafeContent string
	Redacted    bool
	ErrorCode   string
}

type blockedChunk struct {
	text       string
	categories []string
	role       *jevscore.RoleResult
}

// Run 执行完整内容链：按 16000 字符分块调 Laya；任一分块命中即视为 matched，
// 并对命中分块依次跑白名单否决与角色复核。子阶段生效模式见 Policy 注释：
// enforce 绑定 + enforce 子阶段的 veto/release 会把调用级结论折叠为放行
// （matched=false），whitelist veto 生效时跳过 Encoder；其余情况只存档建议。
// Mode=off 或无文本时直接返回 not_applicable。模型身份不一致会被记录但不掩盖风险。
func (p Policy) Run(binding catalog.Binding, text string) Output {
	def, _ := catalog.DefinitionByKey(binding.PolicyKey)
	whitelistMode, roleMode := stageMode(p.WhitelistMode), stageMode(p.RoleMode)
	out := Output{Planned: decision.PlannedPolicy{
		PolicyKey: def.Key, PolicyVersion: def.Version, Kind: def.Kind, Mode: binding.Mode,
		PrecedenceClass: def.Class, Priority: def.Priority, Required: binding.Mode == domain.ModeEnforce,
		Status: domain.EvalNotApplicable,
	}}
	out.Coverage = domain.CoverageNone
	if p.Score == nil || strings.TrimSpace(text) == "" || binding.Mode == domain.ModeOff {
		return out
	}
	// 总预算 120s，对齐服务端最长推理时长（UI 承诺 120s）；单分块请求超时
	// 由客户端 120s 控制。多分块 + 503 内联重试时 45s 会被轻易打穿。
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	started := time.Now()
	chunks := splitRunes(text, chunkRunes)
	safeChunks := make([]string, len(chunks))
	copy(safeChunks, chunks)
	out.Coverage = domain.CoverageComplete
	matched := false
	categories := map[string]struct{}{}
	scores := map[string]float64{}
	var blocking []blockedChunk
	var version, fingerprint string
	identityConsistent := true
	var hasInlineRole bool
	overallRoleVerdict := "release"
	overallRoleMaxScore := 0.0
	overallRoleThreshold := 0.0
	for i, chunk := range chunks {
		attempt := p.Score.Check(ctx, chunk)
		out.Attempts++
		// checker_busy 内联重试：Retry-After 恒为 1s（服务端契约）。
		for retries := 0; attempt.ErrorCode == "http_503" && retries < busyRetries; retries++ {
			if ctx.Err() != nil {
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			attempt = p.Score.Check(ctx, chunk)
			out.Attempts++
		}
		if attempt.ErrorCode != "" {
			out.Planned.Status = domain.EvalFailed
			out.ErrorCode = attempt.ErrorCode
			out.LatencyMS = time.Since(started).Milliseconds()
			out.Stages = append(out.Stages, policy.StageRecord{Key: "jev-score", Mode: string(binding.Mode), Status: "failed", Error: attempt.ErrorCode})
			return out
		}
		if version == "" {
			version, fingerprint = attempt.ModelVersion, attempt.ModelFingerprint
		} else if attempt.ModelVersion != version || attempt.ModelFingerprint != fingerprint {
			identityConsistent = false
		}
		if !attempt.Result.CoverageComplete {
			out.Coverage = domain.CoveragePartial
		}
		if attempt.Result.Action == "block" {
			matched = true
			if attempt.Result.SafeContent != "" {
				safeChunks[i] = attempt.Result.SafeContent
			} else {
				safeChunks[i] = "[内容敏感，已被本地过滤]"
			}
			blocking = append(blocking, blockedChunk{
				text:       chunk,
				categories: attempt.Result.Categories,
				role:       attempt.Result.Role,
			})
			for _, category := range attempt.Result.Categories {
				categories[category] = struct{}{}
			}
		}
		for category, score := range attempt.Result.Scores {
			if score > scores[category] {
				scores[category] = score
			}
		}
		if attempt.Result.Role != nil && (attempt.Result.Role.Verdict == "keep" || attempt.Result.Role.Verdict == "release") {
			hasInlineRole = true
			if attempt.Result.Role.Score > overallRoleMaxScore {
				overallRoleMaxScore = attempt.Result.Role.Score
			}
			if attempt.Result.Role.Threshold > 0 {
				overallRoleThreshold = attempt.Result.Role.Threshold
			}
			if attempt.Result.Role.Verdict != "release" {
				overallRoleVerdict = "keep"
			}
		}
	}
	out.LatencyMS = time.Since(started).Milliseconds()
	yes := matched
	out.Planned.Status = domain.EvalSucceeded
	out.Planned.Matched = &yes
	out.Planned.Effect = domain.EffectNone
	if matched {
		out.Planned.Effect = domain.EffectBlock
		for category := range categories {
			out.Categories = append(out.Categories, policy.Category{Type: "content", Code: category})
		}
	}
	detail := map[string]any{"scores": scores, "chunks": len(chunks), "coverage": string(out.Coverage)}
	if hasInlineRole {
		roleDetail := map[string]any{
			"verdict":   overallRoleVerdict,
			"max_score": overallRoleMaxScore,
		}
		if overallRoleThreshold > 0 {
			roleDetail["threshold"] = overallRoleThreshold
		}
		detail["role"] = roleDetail
	}
	if identityConsistent {
		detail["version"] = version
		detail["fingerprint"] = fingerprint
	} else {
		detail["identity_consistent"] = false
	}
	out.Stages = append(out.Stages, policy.StageRecord{
		Key: "jev-score", Mode: string(binding.Mode), Status: "succeeded", Matched: &yes,
		Effect: string(out.Planned.Effect), Detail: detail,
	})
	if matched {
		whitelistStageRec := whitelistStage(p.Rules, whitelistMode, blocking)
		// §3.4：白名单 enforce veto 生效（绑定 enforce）时内容放行，跳过 Encoder。
		vetoEffective := binding.Mode == domain.ModeEnforce &&
			whitelistMode == domain.ModeEnforce &&
			whitelistStageRec.Status == "succeeded" &&
			whitelistStageRec.Matched != nil && *whitelistStageRec.Matched
		var roleStageRec policy.StageRecord
		if vetoEffective {
			roleStageRec = policy.StageRecord{Key: "jev-role", Mode: string(roleMode), Status: "skipped", Detail: map[string]any{"reason": "whitelist_veto"}}
		} else if inlineRec, ok := inlineRoleStage(roleMode, blocking, version); ok {
			roleStageRec = inlineRec
		} else {
			roleStageRec = roleStage(ctx, p.Role, roleMode, blocking)
		}
		out.Stages = append(out.Stages, whitelistStageRec, roleStageRec)
		// §3.4 聚合：enforce 绑定下，生效的 veto/release 把命中折叠为放行。
		// 折叠只改调用级结论；jev-score stage 仍记录真实命中，供归因与二审。
		released := vetoEffective
		if !released && binding.Mode == domain.ModeEnforce &&
			roleMode == domain.ModeEnforce &&
			roleStageRec.Status == "succeeded" &&
			roleStageRec.Matched != nil && *roleStageRec.Matched {
			released = true
		}
		if released {
			no := false
			out.Planned.Matched = &no
			out.Planned.Effect = domain.EffectNone
			out.Categories = nil
		} else if binding.Mode == domain.ModeEnforce {
			out.SafeContent = strings.Join(safeChunks, "")
			out.Redacted = true
		}
	}
	return out
}

// whitelistStage 把 Laya 拦下的分块交给确定性误报否决引擎，只在全部分块都被
// 良性规则解释时才建议 allow。enforce 与否由调用方结合绑定模式折叠结论，
// 本函数只按配置记录 stage 模式与建议。
func whitelistStage(engine *whitelist.Engine, mode domain.PolicyMode, chunks []blockedChunk) policy.StageRecord {
	if engine == nil {
		return policy.StageRecord{Key: "content-whitelist", Mode: string(mode), Status: "skipped"}
	}
	inputs := make([]whitelist.ChunkInput, 0, len(chunks))
	for _, chunk := range chunks {
		inputs = append(inputs, whitelist.ChunkInput{Text: chunk.text, Categories: chunk.categories})
	}
	result := engine.EvaluateChunks(inputs)
	matched := result.Verdict == whitelist.VerdictVeto
	effect := "none"
	if matched {
		effect = "allow"
	}
	return policy.StageRecord{Key: "content-whitelist", Mode: string(mode), Status: "succeeded", Matched: &matched, Effect: effect, Detail: map[string]any{"verdict": result.Verdict, "rules": result.Rules}}
}

// inlineRoleStage 直接复用双头合一模型（UnifiedDualHeadModel）随 Stage-1 同次前向
// 返回的内联角色复核结论，跳过外部 jev-role HTTP 调用。仅当全部命中分块都带有合法
// 内联 verdict（keep/release）时生效；跨分块按 fail-closed 聚合（任一分块 keep 则 keep）。
func inlineRoleStage(mode domain.PolicyMode, chunks []blockedChunk, modelVersion string) (policy.StageRecord, bool) {
	if len(chunks) == 0 {
		return policy.StageRecord{}, false
	}
	verdict := "release"
	maxScore := 0.0
	for _, chunk := range chunks {
		if chunk.role == nil || (chunk.role.Verdict != "keep" && chunk.role.Verdict != "release") {
			return policy.StageRecord{}, false
		}
		if chunk.role.Score > maxScore {
			maxScore = chunk.role.Score
		}
		if chunk.role.Verdict != "release" {
			verdict = "keep"
		}
	}
	matched := verdict == "release"
	effect := "none"
	if matched {
		effect = "allow"
	}
	return policy.StageRecord{
		Key: "jev-role", Mode: string(mode), Status: "succeeded", Matched: &matched, Effect: effect,
		Detail: map[string]any{
			"verdict":       verdict,
			"max_score":     maxScore,
			"model_version": modelVersion,
			"source":        "inline",
		},
	}, true
}

// roleStage 调用 Encoder 角色复核模型，verdict=release 时建议 allow。
// 任何错误记录在 stage 中并保留 block（fail-open，不降风险）；是否生效由
// 调用方结合绑定模式折叠结论。
func roleStage(ctx context.Context, client RoleReviewer, mode domain.PolicyMode, chunks []blockedChunk) policy.StageRecord {
	if client == nil {
		return policy.StageRecord{Key: "jev-role", Mode: string(mode), Status: "skipped"}
	}
	texts := make([]string, 0, len(chunks))
	for _, chunk := range chunks {
		texts = append(texts, chunk.text)
	}
	result := client.EvaluateChunks(ctx, texts)
	if result.Err != "" {
		return policy.StageRecord{Key: "jev-role", Mode: string(mode), Status: "failed", Error: result.Err}
	}
	matched := result.Verdict == "release"
	effect := "none"
	if matched {
		effect = "allow"
	}
	return policy.StageRecord{Key: "jev-role", Mode: string(mode), Status: "succeeded", Matched: &matched, Effect: effect, Detail: map[string]any{"verdict": result.Verdict, "max_score": result.MaxScore, "model_version": result.ModelVersion}}
}

func splitRunes(text string, limit int) []string {
	runes := []rune(text)
	if len(runes) == 0 {
		return []string{""}
	}
	chunks := make([]string, 0, (len(runes)+limit-1)/limit)
	for start := 0; start < len(runes); start += limit {
		end := min(start+limit, len(runes))
		chunks = append(chunks, string(runes[start:end]))
	}
	return chunks
}
