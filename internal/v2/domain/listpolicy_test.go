package domain

import (
	"errors"
	"testing"
)

func TestMatchAllowedForTarget(t *testing.T) {
	cases := []struct {
		target ListTarget
		match  ListMatchType
		want   bool
	}{
		{TargetSkill, MatchExact, true},
		{TargetSkill, MatchGlob, true},
		{TargetSkill, MatchContains, false},
		{TargetSkill, MatchRegex, false},
		{TargetTool, MatchGlob, true},
		{TargetModel, MatchRegex, false},
		{TargetContent, MatchContains, true},
		{TargetContent, MatchRegex, true},
		{TargetContent, MatchExact, false},
		{TargetContent, MatchGlob, false},
		{TargetFileOperation, MatchExact, true},
		{TargetFileOperation, MatchGlob, true},
		{TargetFileOperation, MatchRegex, false},
	}
	for _, tc := range cases {
		if got := MatchAllowedForTarget(tc.target, tc.match); got != tc.want {
			t.Errorf("MatchAllowedForTarget(%s, %s) = %v, want %v", tc.target, tc.match, got, tc.want)
		}
	}
}

func TestValidateListEntry(t *testing.T) {
	valid := ListEntry{Value: "**/.env", MatchType: MatchGlob, Operations: []FileOperation{FileOpRead}}
	if err := ValidateListEntry(TargetFileOperation, valid); err != nil {
		t.Fatalf("valid file entry rejected: %v", err)
	}
	cases := []struct {
		name   string
		target ListTarget
		entry  ListEntry
	}{
		{"empty value", TargetTool, ListEntry{MatchType: MatchExact}},
		{"bad match type", TargetTool, ListEntry{Value: "x", MatchType: "fuzzy"}},
		{"regex on tool", TargetTool, ListEntry{Value: "x", MatchType: MatchRegex}},
		{"glob on content", TargetContent, ListEntry{Value: "x", MatchType: MatchGlob}},
		{"op on non-file", TargetTool, ListEntry{Value: "x", MatchType: MatchExact, Operations: []FileOperation{FileOpRead}}},
		{"missing ops on file", TargetFileOperation, ListEntry{Value: "x", MatchType: MatchExact}},
		{"invalid op on file", TargetFileOperation, ListEntry{Value: "x", MatchType: MatchExact, Operations: []FileOperation{"own"}}},
		{"value too long", TargetTool, ListEntry{Value: string(make([]byte, MaxListValueBytes+1)), MatchType: MatchExact}},
	}
	for _, tc := range cases {
		if err := ValidateListEntry(tc.target, tc.entry); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestValidateListEntries(t *testing.T) {
	entries := []ListEntry{
		{Value: "a", MatchType: MatchExact},
		{Value: "A", MatchType: MatchExact, IgnoreCase: true},
	}
	if err := ValidateListEntries(TargetTool, entries); err == nil {
		t.Error("case-folded duplicate should be rejected")
	}
	if err := ValidateListEntries(TargetTool, []ListEntry{
		{Value: "a", MatchType: MatchExact},
		{Value: "a", MatchType: MatchGlob},
	}); err != nil {
		t.Errorf("same value different matcher should be allowed: %v", err)
	}
	many := make([]ListEntry, MaxListEntries+1)
	for i := range many {
		many[i] = ListEntry{Value: string(rune('a' + i%26)) + string(rune('a'+i/26)), MatchType: MatchExact}
	}
	err := ValidateListEntries(TargetTool, many)
	var coded ErrorCodeError
	if !errors.As(err, &coded) || coded.Code != ErrPolicyEntryLimitExceeded {
		t.Errorf("expected entry limit error, got %v", err)
	}
}

func TestListPrecedenceClass(t *testing.T) {
	cases := []struct {
		effect PolicyKind
		scope  ListScope
		want   PrecedenceClass
		value  int
	}{
		{KindAllowlist, ListScopeIngress, ClassIngressWhitelist, 500},
		{KindAllowlist, ListScopeGlobal, ClassSystemWhitelist, 400},
		{KindDenylist, ListScopeIngress, ClassIngressBlacklist, 300},
		{KindDenylist, ListScopeGlobal, ClassSystemBlacklist, 200},
	}
	for _, tc := range cases {
		got := ListPrecedenceClass(tc.effect, tc.scope)
		if got != tc.want {
			t.Errorf("ListPrecedenceClass(%s,%s) = %s, want %s", tc.effect, tc.scope, got, tc.want)
		}
		if v, _ := got.Value(); v != tc.value {
			t.Errorf("precedence value for %s = %d, want %d", got, v, tc.value)
		}
	}
}

func TestListConfigValidate(t *testing.T) {
	if err := (ListConfig{Source: ContentSourceArguments}).Validate(TargetContent); err != nil {
		t.Errorf("arguments source rejected: %v", err)
	}
	if err := (ListConfig{Source: ContentSourceBody}).Validate(TargetContent); err != nil {
		t.Errorf("body source rejected: %v", err)
	}
	if err := (ListConfig{Source: "file"}).Validate(TargetContent); err == nil {
		t.Error("invalid source accepted")
	}
	if err := (ListConfig{Source: ContentSourceBoth}).Validate(TargetContent); err != nil {
		t.Errorf("both source rejected: %v", err)
	}
	if err := (ListConfig{Source: ContentSourceBody}).Validate(TargetTool); err == nil {
		t.Error("source on non-content policy accepted")
	}
}
