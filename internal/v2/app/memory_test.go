package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func TestMemoryIdentityConflict(t *testing.T) {
	store := NewMemory()
	record := Record{Call: domain.ToolCall{
		TraceID: "a", AgentTypeSnapshot: "opencode", AppKeySnapshot: "default",
		SessionID: "s", CallID: "c", Tool: "bash",
		ArgumentsJSON: []byte(`{"command":"ls"}`), ReceivedAt: time.Now().UTC(),
	}}
	if _, replay, err := store.Put(context.Background(), record, nil, nil, nil, nil); err != nil || replay {
		t.Fatalf("first put replay=%v err=%v", replay, err)
	}
	same := record
	same.Call.TraceID = "b"
	same.Call.ArgumentsJSON = []byte(`{ "command": "ls" }`)
	if got, replay, err := store.Put(context.Background(), same, nil, nil, nil, nil); err != nil || !replay || got.Call.TraceID != "a" {
		t.Fatalf("replay=%v trace=%s err=%v", replay, got.Call.TraceID, err)
	}
	changed := record
	changed.Call.TraceID = "c"
	changed.Call.ArgumentsJSON = []byte(`{"command":"rm -rf /"}`)
	_, _, err := store.Put(context.Background(), changed, nil, nil, nil, nil)
	var coded domain.ErrorCodeError
	if !errors.As(err, &coded) || coded.Code != domain.ErrIdentityConflict {
		t.Fatalf("err=%v", err)
	}
}

func TestSamePayload(t *testing.T) {
	a := domain.ToolCall{Tool: "bash", ArgumentsJSON: []byte(`{"b":1,"a":2}`), ResultText: "ok"}
	b := domain.ToolCall{Tool: "bash", ArgumentsJSON: []byte(`{"a":2, "b":1}`), ResultText: "ok"}
	if !SamePayload(a, b) {
		t.Fatal("key order and whitespace changed the payload")
	}
	b.ResultText = "different"
	if SamePayload(a, b) {
		t.Fatal("different result treated as same payload")
	}
}
