package domain

// 名单策略（list policy）公共契约：一条策略固定一种效果（allowlist/denylist）
// 和一个目标维度（skill/tool/content/llm_model/file_operation），通过全局或
// 接入点绑定参与评估。定义、版本条目和绑定分别持久化；版本不可变，编辑即发布
// 新版本。本文件是数据库 CHECK、HTTP Schema 与执行引擎的共同真相。

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// ListOwner 区分系统内置与用户创建的策略。系统策略不可删除。
type ListOwner string

const (
	OwnerSystem ListOwner = "system"
	OwnerUser   ListOwner = "user"
)

func (o ListOwner) Valid() bool {
	switch o {
	case OwnerSystem, OwnerUser:
		return true
	default:
		return false
	}
}

// ListTarget 是名单匹配的输入维度。
type ListTarget string

const (
	TargetSkill         ListTarget = "skill"
	TargetTool          ListTarget = "tool"
	TargetContent       ListTarget = "content"
	TargetModel         ListTarget = "llm_model"
	TargetFileOperation ListTarget = "file_operation"
)

func (t ListTarget) Valid() bool {
	switch t {
	case TargetSkill, TargetTool, TargetContent, TargetModel, TargetFileOperation:
		return true
	default:
		return false
	}
}

// ListMatchType 是单条条目的匹配算子。skill/tool/llm_model/file_operation 路径
// 只允许 exact/glob；content 只允许 contains/regex（Go RE2）。
type ListMatchType string

const (
	MatchExact    ListMatchType = "exact"
	MatchGlob     ListMatchType = "glob"
	MatchContains ListMatchType = "contains"
	MatchRegex    ListMatchType = "regex"
)

func (m ListMatchType) Valid() bool {
	switch m {
	case MatchExact, MatchGlob, MatchContains, MatchRegex:
		return true
	default:
		return false
	}
}

// MatchAllowedForTarget 冻结目标维度与匹配算子的组合矩阵。
func MatchAllowedForTarget(target ListTarget, match ListMatchType) bool {
	switch target {
	case TargetSkill, TargetTool, TargetModel, TargetFileOperation:
		return match == MatchExact || match == MatchGlob
	case TargetContent:
		return match == MatchContains || match == MatchRegex
	default:
		return false
	}
}

// FileOperation 是 file_operation 条目的标准行为，与提取出的路径必须同时匹配。
type FileOperation string

const (
	FileOpRead       FileOperation = "read"
	FileOpCreate     FileOperation = "create"
	FileOpWrite      FileOperation = "write"
	FileOpModify     FileOperation = "modify"
	FileOpDelete     FileOperation = "delete"
	FileOpMove       FileOperation = "move"
	FileOpCopy       FileOperation = "copy"
	FileOpList       FileOperation = "list"
	FileOpSearch     FileOperation = "search"
	FileOpPermission FileOperation = "permission"
)

func (o FileOperation) Valid() bool {
	switch o {
	case FileOpRead, FileOpCreate, FileOpWrite, FileOpModify, FileOpDelete,
		FileOpMove, FileOpCopy, FileOpList, FileOpSearch, FileOpPermission:
		return true
	default:
		return false
	}
}

// ListScope 是绑定作用域：全局或某个接入点。接入点绑定（含显式 off）覆盖全局。
type ListScope string

const (
	ListScopeGlobal  ListScope = "global"
	ListScopeIngress ListScope = "ingress_point"
)

func (s ListScope) Valid() bool {
	switch s {
	case ListScopeGlobal, ListScopeIngress:
		return true
	default:
		return false
	}
}

// ListStatus 是策略生命周期：active 可挂载可命中；archived 保留历史、
// 不进入新挂载选择且不再产生有效绑定。
type ListStatus string

const (
	ListActive   ListStatus = "active"
	ListArchived ListStatus = "archived"
)

func (s ListStatus) Valid() bool {
	switch s {
	case ListActive, ListArchived:
		return true
	default:
		return false
	}
}

// 名单条目与配置的硬上限：防配置放大，超限在发布前拒绝。
const (
	MaxListEntries    = 500
	MaxListValueBytes = 4096
	MaxListDescBytes  = 256
)

// ListEntry 是名单的一个不可变条目。file_operation 条目必须携带至少一个
// Operations（实际行为命中其中之一且路径匹配才算命中）；其余维度必须为空。
type ListEntry struct {
	Value       string          `json:"value"`
	Operations  []FileOperation `json:"operations,omitempty"`
	MatchType   ListMatchType   `json:"match_type"`
	IgnoreCase  bool            `json:"ignore_case,omitempty"`
	Description string          `json:"description,omitempty"`
}

// MatchesOperation 报告条目是否覆盖某个实际文件操作。
func (e ListEntry) MatchesOperation(op FileOperation) bool {
	for _, candidate := range e.Operations {
		if candidate == op {
			return true
		}
	}
	return false
}

// OperationsKey 返回排序去重后的操作集合键，供重复检测与展示。
func (e ListEntry) OperationsKey() string {
	parts := make([]string, 0, len(e.Operations))
	seen := map[FileOperation]bool{}
	for _, op := range e.Operations {
		if !seen[op] {
			seen[op] = true
			parts = append(parts, string(op))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// ListConfig 是策略级运行配置。content 策略必须声明 Source：arguments 匹配
// 参数 JSON 字符串叶子，body 匹配工具返回正文。
type ListConfig struct {
	Source string `json:"source,omitempty"`
}

const (
	ContentSourceArguments = "arguments"
	ContentSourceBody      = "body"
	ContentSourceBoth      = "both"
)

// Validate 校验 content source 声明与目标维度一致。both 表示 arguments 与
// body 同时匹配，任一命中即算命中。
func (c ListConfig) Validate(target ListTarget) error {
	if target != TargetContent {
		if c.Source != "" {
			return fmt.Errorf("%w: source only applies to content", ErrInvalidRequestError)
		}
		return nil
	}
	switch c.Source {
	case ContentSourceArguments, ContentSourceBody, ContentSourceBoth:
		return nil
	default:
		return fmt.Errorf("%w: content source", ErrInvalidRequestError)
	}
}

// ListPolicy 是策略定义（当前态）。Effect 复用 PolicyKind 的
// allowlist/denylist；Target 固定后不可修改，需要变化时新建策略。
type ListPolicy struct {
	Key            string     `json:"policy_key"`
	DisplayName    string     `json:"display_name"`
	Description    string     `json:"description"`
	Owner          ListOwner  `json:"owner_type"`
	Effect         PolicyKind `json:"effect"`
	Target         ListTarget `json:"target_type"`
	Config         ListConfig `json:"configuration"`
	Editable       bool       `json:"editable"`
	Status         ListStatus `json:"status"`
	Revision       int64      `json:"revision"`
	CurrentVersion int64      `json:"current_version"`
	EntryCount     int        `json:"entry_count"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

func (p ListPolicy) Validate() error {
	if p.Key == "" || len(p.Key) > 128 {
		return fmt.Errorf("%w: policy_key", ErrInvalidRequestError)
	}
	if strings.TrimSpace(p.DisplayName) == "" || len(strings.TrimSpace(p.DisplayName)) > 128 {
		return fmt.Errorf("%w: display_name", ErrInvalidRequestError)
	}
	if len(p.Description) > 1024 {
		return fmt.Errorf("%w: description", ErrInvalidRequestError)
	}
	if !p.Owner.Valid() {
		return fmt.Errorf("%w: owner_type", ErrInvalidRequestError)
	}
	if p.Effect != KindAllowlist && p.Effect != KindDenylist {
		return fmt.Errorf("%w: effect", ErrInvalidRequestError)
	}
	if !p.Target.Valid() {
		return fmt.Errorf("%w: target_type", ErrInvalidRequestError)
	}
	if !p.Status.Valid() {
		return fmt.Errorf("%w: status", ErrInvalidRequestError)
	}
	if err := p.Config.Validate(p.Target); err != nil {
		return err
	}
	return nil
}

// ListVersion 是一个不可变发布版本。
type ListVersion struct {
	PolicyKey   string      `json:"policy_key"`
	Version     int64       `json:"version"`
	Entries     []ListEntry `json:"entries"`
	SHA256      string      `json:"entries_sha256"`
	CreatedBy   string      `json:"created_by"`
	PublishedAt time.Time   `json:"published_at"`
}

// ValidateListEntries 校验条目数量、长度、算子与目标匹配、file_operation 的
// 行为集合及重复项；regex/glob 的可编译性由执行引擎包在发布前验证。
func ValidateListEntries(target ListTarget, entries []ListEntry) error {
	if len(entries) > MaxListEntries {
		return fmt.Errorf("%w: too many entries (max %d)", ErrorCodeError{Code: ErrPolicyEntryLimitExceeded}, MaxListEntries)
	}
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if err := ValidateListEntry(target, entry); err != nil {
			return err
		}
		key := entry.OperationsKey() + "\x00" + string(entry.MatchType) + "\x00" + entry.Value
		if entry.IgnoreCase {
			key = entry.OperationsKey() + "\x00" + string(entry.MatchType) + "\x00" + lowerASCII(entry.Value)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: duplicate entry %q", ErrorCodeError{Code: ErrPolicyEntryInvalid}, entry.Value)
		}
		seen[key] = struct{}{}
	}
	return nil
}

// ValidateListEntry 校验单条条目形状。
func ValidateListEntry(target ListTarget, entry ListEntry) error {
	if entry.Value == "" || len(entry.Value) > MaxListValueBytes {
		return fmt.Errorf("%w: entry value length", ErrorCodeError{Code: ErrPolicyEntryInvalid})
	}
	if len(entry.Description) > MaxListDescBytes {
		return fmt.Errorf("%w: entry description length", ErrorCodeError{Code: ErrPolicyEntryInvalid})
	}
	if !entry.MatchType.Valid() {
		return fmt.Errorf("%w: match_type %q", ErrorCodeError{Code: ErrPolicyEntryInvalid}, entry.MatchType)
	}
	if !MatchAllowedForTarget(target, entry.MatchType) {
		return fmt.Errorf("%w: match_type %s not allowed for %s", ErrorCodeError{Code: ErrPolicyEntryInvalid}, entry.MatchType, target)
	}
	if target == TargetFileOperation {
		if len(entry.Operations) == 0 {
			return fmt.Errorf("%w: file operation set is empty", ErrorCodeError{Code: ErrPolicyEntryInvalid})
		}
		if len(entry.Operations) > len(entry.OperationsKey()) {
			return fmt.Errorf("%w: duplicate file operation", ErrorCodeError{Code: ErrPolicyEntryInvalid})
		}
		for _, op := range entry.Operations {
			if !op.Valid() {
				return fmt.Errorf("%w: file operation %q", ErrorCodeError{Code: ErrPolicyEntryInvalid}, op)
			}
		}
	} else if len(entry.Operations) > 0 {
		return fmt.Errorf("%w: operations only apply to file_operation", ErrorCodeError{Code: ErrPolicyEntryInvalid})
	}
	return nil
}

// EffectiveListBinding 是覆盖解析后某策略对某接入点的有效绑定：
// 接入点绑定（含显式 off）优先于全局绑定，同一策略只出现一次。
// Effect 冗余自策略定义，供 admission 冻结优先级而无需再查定义。
type EffectiveListBinding struct {
	PolicyKey string     `json:"policy_key"`
	Version   int64      `json:"version"`
	Mode      PolicyMode `json:"mode"`
	Scope     ListScope  `json:"scope_type"`
	Effect    PolicyKind `json:"effect"`
	Target    ListTarget `json:"target_type"`
	Priority  int        `json:"priority"`
}

// ListPrecedenceClass 由效果与有效作用域派生优先级，接入点作用域高于全局。
func ListPrecedenceClass(effect PolicyKind, scope ListScope) PrecedenceClass {
	if effect == KindAllowlist {
		if scope == ListScopeIngress {
			return ClassIngressWhitelist
		}
		return ClassSystemWhitelist
	}
	if scope == ListScopeIngress {
		return ClassIngressBlacklist
	}
	return ClassSystemBlacklist
}

// ListBindingPriority 是全部名单策略的统一 priority；同名平局由
// decision 聚合器的 policy_key 字典序稳定打破。
const ListBindingPriority = 100

// ListPolicyView 是策略列表页读模型：策略当前态 + 全局绑定模式 + 接入点覆盖数。
type ListPolicyView struct {
	Policy           ListPolicy  `json:"policy"`
	GlobalMode       *PolicyMode `json:"global_mode,omitempty"`
	IngressOverrides int         `json:"ingress_overrides"`
}

// IngressListPolicyRow 是接入点视角的名单策略合并读模型：
// 生效模式 = OverrideMode（若非空）否则 GlobalMode（若非空）否则未评估。
// 只含 active 且可管理（排除防递归短路系统策略）的名单策略。
type IngressListPolicyRow struct {
	PolicyKey        string      `json:"policy_key"`
	DisplayName      string      `json:"display_name"`
	Description      string      `json:"description,omitempty"`
	Effect           PolicyKind  `json:"effect"`
	Target           ListTarget  `json:"target_type"`
	GlobalMode       *PolicyMode `json:"global_mode,omitempty"`
	OverrideMode     *PolicyMode `json:"override_mode,omitempty"`
	OverrideRevision int64       `json:"override_revision,omitempty"`
}

// ListBinding 是一条作用域绑定的当前态（含乐观锁 revision）。
type ListBinding struct {
	PolicyKey string     `json:"policy_key"`
	Version   int64      `json:"version"`
	Scope     ListScope  `json:"scope_type"`
	AgentType string     `json:"agent_type,omitempty"`
	AppKey    string     `json:"app_key,omitempty"`
	Mode      PolicyMode `json:"mode"`
	Revision  int64      `json:"revision"`
}

// lowerASCII 仅用于重复项检测的大小写折叠；名单匹配本身在引擎内处理 UTF-8。
func lowerASCII(s string) string {
	out := []byte(s)
	for i := range out {
		if out[i] >= 'A' && out[i] <= 'Z' {
			out[i] += 'a' - 'A'
		}
	}
	return string(out)
}
