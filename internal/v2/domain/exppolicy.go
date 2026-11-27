package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ExpressionLanguageVersion 冻结表达式语言版本；版本表按该值校验，语言
// 演进时新建策略种类而非原地改语义。
const ExpressionLanguageVersion = "expr-v1"

// 条件策略限额（规格 3.5）：规则数、source 与 description 字节长度、
// 规则 key 形状。AST 序列化大小上限由编译器持有，不放在领域层。
const (
	MaxExpressionRules         = 50
	MinExpressionSourceBytes   = 1
	MaxExpressionSourceBytes   = 8192
	MaxExpressionRuleDescBytes = 256
)

// ExpressionRuleKeyPattern 规则 key 形状：小写字母开头，组内唯一。
var ExpressionRuleKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// ExpressionCombiner 是组内组合方式：any 任一命中即策略命中（默认），
// all 全部命中才命中。
type ExpressionCombiner string

const (
	ExpressionCombinerAny ExpressionCombiner = "any"
	ExpressionCombinerAll ExpressionCombiner = "all"
)

// Valid 报告组合方式是否在封闭集合内。
func (c ExpressionCombiner) Valid() bool {
	return c == ExpressionCombinerAny || c == ExpressionCombinerAll
}

// ExpressionRule 是一条只读规则：key、可选说明与 CEL 源码。源码是唯一
// 真相，编译后的 AST 不入库。
type ExpressionRule struct {
	Key         string `json:"key"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source"`
}

// ValidateExpressionRules 校验规则集：数量、key 形状与唯一性、source 与
// description 字节长度。CEL 可编译性由编译器在发布前验证。
func ValidateExpressionRules(rules []ExpressionRule) error {
	if len(rules) < 1 || len(rules) > MaxExpressionRules {
		return fmt.Errorf("%w: rules must be 1..%d", ErrorCodeError{Code: ErrExpressionLimitExceeded}, MaxExpressionRules)
	}
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if !ExpressionRuleKeyPattern.MatchString(rule.Key) {
			return fmt.Errorf("%w: rule key %q", ErrorCodeError{Code: ErrExpressionInvalid}, rule.Key)
		}
		if _, dup := seen[rule.Key]; dup {
			return fmt.Errorf("%w: duplicate rule key %q", ErrorCodeError{Code: ErrExpressionInvalid}, rule.Key)
		}
		seen[rule.Key] = struct{}{}
		source := len(rule.Source)
		if source < MinExpressionSourceBytes || source > MaxExpressionSourceBytes {
			return fmt.Errorf("%w: rule %q source length", ErrorCodeError{Code: ErrExpressionLimitExceeded}, rule.Key)
		}
		if len(rule.Description) > MaxExpressionRuleDescBytes {
			return fmt.Errorf("%w: rule %q description length", ErrorCodeError{Code: ErrExpressionLimitExceeded}, rule.Key)
		}
	}
	return nil
}

// ExpressionSourceSha256 是版本快照哈希（规格 6.2）：
//
//	expr-v1\n<combiner>\n<rule.key>\n<source>\n
//
// 规则按提交顺序拼接，不排序；description 不进哈希。哈希用于快照完整性
// 与缓存键，不用于去重。
func ExpressionSourceSha256(combiner ExpressionCombiner, rules []ExpressionRule) string {
	h := sha256.New()
	h.Write([]byte(ExpressionLanguageVersion + "\n"))
	h.Write([]byte(string(combiner) + "\n"))
	for _, rule := range rules {
		h.Write([]byte(rule.Key + "\n"))
		h.Write([]byte(rule.Source + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ExpressionPolicy 是条件策略定义（当前态）。Effect 创建后不可改；
// 优先级由 ListPrecedenceClass 派生，不入库。
type ExpressionPolicy struct {
	Key            string             `json:"policy_key"`
	DisplayName    string             `json:"display_name"`
	Description    string             `json:"description"`
	Owner          ListOwner          `json:"owner_type"`
	Effect         PolicyKind         `json:"effect"`
	Editable       bool               `json:"editable"`
	Status         ListStatus         `json:"status"`
	Revision       int64              `json:"revision"`
	CurrentVersion int64              `json:"current_version"`
	RuleCount      int                `json:"rule_count"`
	Combiner       ExpressionCombiner `json:"combiner"`
	CreatedAt      time.Time          `json:"created_at"`
	UpdatedAt      time.Time          `json:"updated_at"`
}

// Validate 校验定义形状。key 与展示名由 managed_policy_identities 约束。
func (p ExpressionPolicy) Validate() error {
	if !expressionPolicyKeyPattern.MatchString(p.Key) {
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
	if !p.Status.Valid() {
		return fmt.Errorf("%w: status", ErrInvalidRequestError)
	}
	if !p.Combiner.Valid() {
		return fmt.Errorf("%w: combiner", ErrInvalidRequestError)
	}
	return nil
}

// expressionPolicyKeyPattern 与名单策略 key 形状一致。
var expressionPolicyKeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,127}$`)

// ExpressionVersion 是一个不可变发布版本。ID 是版本行主键，供进程内
// program 缓存做 (version_id, source_sha256) 键。
type ExpressionVersion struct {
	ID              string             `json:"id"`
	PolicyKey       string             `json:"policy_key"`
	Version         int64              `json:"version"`
	LanguageVersion string             `json:"language_version"`
	Combiner        ExpressionCombiner `json:"combiner"`
	Rules           []ExpressionRule   `json:"rules"`
	RuleCount       int                `json:"rule_count"`
	SHA256          string             `json:"source_sha256"`
	CreatedBy       string             `json:"created_by"`
	PublishedAt     time.Time          `json:"published_at"`
}

// EffectiveExpressionBinding 是覆盖解析后某条件策略对某接入点的有效绑定，
// 与 EffectiveListBinding 同形；Effect 冗余自策略定义。
type EffectiveExpressionBinding struct {
	PolicyKey string     `json:"policy_key"`
	Version   int64      `json:"version"`
	Mode      PolicyMode `json:"mode"`
	Scope     ListScope  `json:"scope_type"`
	Effect    PolicyKind `json:"effect"`
	Priority  int        `json:"priority"`
}

// ExpressionPolicyView 是策略列表页读模型：定义当前态 + 全局绑定模式 +
// 接入点覆盖数，与 ListPolicyView 同形。
type ExpressionPolicyView struct {
	Policy           ExpressionPolicy `json:"policy"`
	GlobalMode       *PolicyMode      `json:"global_mode,omitempty"`
	IngressOverrides int              `json:"ingress_overrides"`
}

// IngressExpressionPolicyRow 是接入点视角的条件策略合并读模型：
// 生效模式 = OverrideMode（若非空）否则 GlobalMode（若非空）否则未评估。
type IngressExpressionPolicyRow struct {
	PolicyKey        string             `json:"policy_key"`
	DisplayName      string             `json:"display_name"`
	Description      string             `json:"description,omitempty"`
	Effect           PolicyKind         `json:"effect"`
	Combiner         ExpressionCombiner `json:"combiner"`
	RuleCount        int                `json:"rule_count"`
	GlobalMode       *PolicyMode        `json:"global_mode,omitempty"`
	OverrideMode     *PolicyMode        `json:"override_mode,omitempty"`
	OverrideRevision int64              `json:"override_revision,omitempty"`
}

// ExpressionBinding 是一条作用域绑定的当前态（含乐观锁 revision），
// 与 ListBinding 同形。
type ExpressionBinding struct {
	PolicyKey string     `json:"policy_key"`
	Version   int64      `json:"version"`
	Scope     ListScope  `json:"scope_type"`
	AgentType string     `json:"agent_type,omitempty"`
	AppKey    string     `json:"app_key,omitempty"`
	Mode      PolicyMode `json:"mode"`
	Revision  int64      `json:"revision"`
}
