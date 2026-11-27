package app

// 内存实现：仅用于测试，进程重启即丢失。

import (
	"context"
	"sync"

	"github.com/smileboywtu/agent-audit/internal/v2/decision"
	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

type Record struct {
	Call       domain.ToolCall
	Assessment domain.RiskAssessment
}

// Memory 是并发安全的 Store 测试双体，以身份为键做幂等，以 trace_id 索引记录。
// 内嵌 ListMemory 与 ExprMemory：同一双体同时实现 app.Store 与名单/条件
// 策略读/管理接口，供 service 与 handler 测试直接组装完整服务。
type Memory struct {
	*ListMemory
	*ExprMemory
	mu         sync.Mutex
	byTrace    map[string]Record
	categories map[string][]Category
	evals      map[string][]EvalRecord
	byCall     map[string]string
}

func NewMemory() *Memory {
	lists := NewListMemory()
	return &Memory{
		ListMemory: lists,
		ExprMemory: NewExprMemory(lists),
		byTrace:    map[string]Record{}, categories: map[string][]Category{}, evals: map[string][]EvalRecord{}, byCall: map[string]string{},
	}
}

// Put 按 (agent_type, app_key, session_id, call_id) 做幂等写入：
// 重复提交且内容一致时为 replay，内容不一致时报 identity_conflict。
func (m *Memory) Put(_ context.Context, record Record, categories []RoutedCategory, _ []Stage, evals []EvalRecord, _ []decision.CandidateRow) (Record, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := record.Call.AgentTypeSnapshot + "\x00" + record.Call.AppKeySnapshot + "\x00" + record.Call.SessionID + "\x00" + record.Call.CallID
	if existing, ok := m.byCall[key]; ok {
		prev := m.byTrace[existing]
		if !SamePayload(prev.Call, record.Call) {
			return prev, false, domain.ErrorCodeError{Code: domain.ErrIdentityConflict}
		}
		return prev, true, nil
	}
	m.byCall[key] = record.Call.TraceID
	m.byTrace[record.Call.TraceID] = record
	m.categories[record.Call.TraceID] = routedCategories(categories)
	m.evals[record.Call.TraceID] = append([]EvalRecord(nil), evals...)
	return record, false, nil
}

// ToolCallFactsByTrace 让内存双体支持按 trace 试跑条件策略。
func (m *Memory) ToolCallFactsByTrace(_ context.Context, traceID string) (ToolCallFacts, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.byTrace[traceID]
	if !ok {
		return ToolCallFacts{}, false, nil
	}
	return ToolCallFacts{
		Tool:             record.Call.Tool,
		Model:            record.Call.AgentModel,
		Arguments:        record.Call.ArgumentsJSON,
		ResultText:       record.Call.ResultText,
		WorkingDirectory: record.Call.WorkingDirectory,
	}, true, nil
}

func (m *Memory) Evals(traceID string) []EvalRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]EvalRecord(nil), m.evals[traceID]...)
}

// AdmitQueued 行为同 Put：内存测试替身直接内联完成评估。
func (m *Memory) AdmitQueued(ctx context.Context, record Record, evals []EvalRecord) (Record, bool, error) {
	return m.Put(ctx, record, nil, nil, evals, nil)
}
func (m *Memory) Get(_ context.Context, traceID string) (Record, []Category, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.byTrace[traceID]
	return record, m.categories[traceID], ok, nil
}
