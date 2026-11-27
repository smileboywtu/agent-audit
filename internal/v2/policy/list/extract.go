// 提取器：从 Tool Call 快照受控地提取名单候选。只扫描显式字段路径，
// 不做任意深度的同名字段猜测；文件路径只做词法规范化，不访问文件系统。
// 提取语义变更必须升级对应版本号（skill-extractor-v1 / file-op-extractor-v1）。

package list

import (
	"encoding/json"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
	"github.com/smileboywtu/agent-audit/internal/v2/policy/facts"
)

type kv struct {
	path  string
	value string
}

// stringLeaves 递归收集 arguments JSON 的全部字符串叶子，路径格式为
// $.a.b[0]。非 JSON、标量根或空输入返回空。数组只取字符串元素。
func stringLeaves(raw []byte) []kv {
	if len(raw) == 0 {
		return nil
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil
	}
	var out []kv
	walkJSON("$", root, &out)
	return out
}

func walkJSON(pathSoFar string, node any, out *[]kv) {
	switch value := node.(type) {
	case string:
		if value != "" {
			*out = append(*out, kv{path: pathSoFar, value: value})
		}
	case []any:
		for i, item := range value {
			walkJSON(pathSoFar+"["+itoa(i)+"]", item, out)
		}
	case map[string]any:
		for key, item := range value {
			walkJSON(pathSoFar+"."+key, item, out)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	digits := ""
	for i > 0 {
		digits = string(rune('0'+i%10)) + digits
		i /= 10
	}
	return digits
}

// skillPaths 是 skill-extractor-v1 的受控提取路径。$.name 仅在工具本身就是
// skill 工具时提取，避免把任意工具的 name 参数当成 skill 名。
var skillPaths = map[string]bool{
	"$.skill":               true,
	"$.skill_name":          true,
	"$.skillName":           true,
	"$.metadata.skill":      true,
	"$.metadata.skill_name": true,
}

// extractSkills 提取 skill 候选：受控路径 + skill 工具的 $.name，trim、去空、
// 去重后返回。数组（$.skills[*]）只接受字符串元素。
func extractSkills(tool string, args []byte) []kv {
	leaves := stringLeaves(args)
	var out []kv
	seen := map[string]bool{}
	includeName := isSkillTool(tool)
	for _, leaf := range leaves {
		if !skillPaths[leaf.path] && !(includeName && leaf.path == "$.name") {
			continue
		}
		value := strings.TrimSpace(leaf.value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, kv{path: leaf.path, value: value})
	}
	return out
}

// isSkillTool 判断工具本身是否是 skill 工具：精确名或带客户端前缀
// （`_skill` / `__skill` 结尾且前缀非空），与 mcptools 的前缀约定一致。
func isSkillTool(tool string) bool {
	if tool == "skill" {
		return true
	}
	for _, suffix := range []string{"__skill", "_skill"} {
		if strings.HasSuffix(tool, suffix) && len(tool) > len(suffix) {
			return true
		}
	}
	return false
}

// fileFact 是一次文件操作事实：标准行为 + 参与匹配的路径形态。
// forms[0] 是规范化主形态（相对路径无工作目录时为 cleaned 相对形式），
// 其余为可替代匹配形态。
type fileFact struct {
	op     domain.FileOperation
	raw    string
	forms  []string
	source string
}

// extractFileFacts 委托给共享的 facts 提取器，从结构化文件工具参数与 shell AST
// 命令/重定向中提取 (operation, path) 事实。非文件且非命令工具返回空，不猜测。
func extractFileFacts(tool string, args []byte, workingDir string) []fileFact {
	extracted := facts.Extract(facts.Input{
		Tool:             tool,
		WorkingDirectory: workingDir,
		Arguments:        args,
	})
	if len(extracted.FileOps) == 0 {
		return nil
	}
	limit := len(extracted.FileOps)
	if limit > maxHits {
		limit = maxHits
	}
	out := make([]fileFact, 0, limit)
	for _, fop := range extracted.FileOps[:limit] {
		if len(fop.Paths) == 0 {
			continue
		}
		out = append(out, fileFact{
			op:     fop.Op,
			raw:    fop.Raw,
			forms:  fop.Paths,
			source: fop.Source,
		})
	}
	return out
}

// ArgLeaf 是 arguments JSON 的一个字符串叶子（JSON path + 值），
// 供条件表达式策略装配 args 宿主字段。
type ArgLeaf struct {
	Path  string
	Value string
}

// ArgLeaves 导出 stringLeaves：按遍历顺序返回全部非空字符串叶子。
func ArgLeaves(raw []byte) []ArgLeaf {
	leaves := stringLeaves(raw)
	out := make([]ArgLeaf, 0, len(leaves))
	for _, leaf := range leaves {
		out = append(out, ArgLeaf{Path: leaf.path, Value: leaf.value})
	}
	return out
}

// ExportedFileFact 是一次文件操作事实的导出形态：规范主路径 + 全部可匹配
// 形态，供条件表达式策略装配 files 宿主字段。
type ExportedFileFact struct {
	Op    domain.FileOperation
	Path  string
	Paths []string
}

// ExtractFileFacts 导出文件操作事实提取器（保持内部顺序）。
func ExtractFileFacts(tool string, args []byte, workingDir string) []ExportedFileFact {
	facts := extractFileFacts(tool, args, workingDir)
	out := make([]ExportedFileFact, 0, len(facts))
	for _, fact := range facts {
		paths := append([]string(nil), fact.forms...)
		out = append(out, ExportedFileFact{Op: fact.op, Path: fact.forms[0], Paths: paths})
	}
	return out
}

// ExtractSkills 导出 skill 候选值（去重后）。
func ExtractSkills(tool string, args []byte) []string {
	skills := extractSkills(tool, args)
	out := make([]string, 0, len(skills))
	for _, skill := range skills {
		out = append(out, skill.value)
	}
	return out
}
