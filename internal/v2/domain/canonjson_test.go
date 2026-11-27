package domain

import "testing"

func TestCanonicalJSONSortsKeys(t *testing.T) {
	left, err := CanonicalJSON(map[string]any{"b": 1, "a": map[string]any{"z": true, "m": "x"}})
	if err != nil {
		t.Fatal(err)
	}
	right, err := CanonicalJSON(map[string]any{"a": map[string]any{"m": "x", "z": true}, "b": 1})
	if err != nil {
		t.Fatal(err)
	}
	if string(left) != string(right) || string(left) != `{"a":{"m":"x","z":true},"b":1}` {
		t.Fatalf("canonical = %s", left)
	}
	sum, err := SHA256Hex(map[string]any{"b": 1, "a": 2})
	if err != nil {
		t.Fatal(err)
	}
	again, err := SHA256Hex(map[string]any{"a": 2, "b": 1})
	if err != nil || sum != again || len(sum) != 64 {
		t.Fatalf("hash %s %s", sum, again)
	}
}

func TestNormalizeAppKey(t *testing.T) {
	cases := []struct {
		raw     string
		key     string
		display string
	}{
		{"", DefaultAppKey, DefaultAppKey},
		{"   ", DefaultAppKey, DefaultAppKey},
		{"default", DefaultAppKey, DefaultAppKey},
		{" Default ", DefaultAppKey, "Default"},
		{"Finance-Bot", "finance-bot", "Finance-Bot"},
	}
	for _, tc := range cases {
		key, display, err := NormalizeAppKey(tc.raw)
		if err != nil || key != tc.key || display != tc.display {
			t.Fatalf("%q -> %s %s %v", tc.raw, key, display, err)
		}
	}
	if _, _, err := NormalizeAppKey("Bad Key"); err == nil {
		t.Fatal("expected invalid app")
	}
	if _, err := NormalizeAgentType("OpenCode"); err != nil {
		t.Fatal(err)
	}
}

func TestShadowNeverEligible(t *testing.T) {
	if Eligible(ModeShadow, true, ResultSucceeded) {
		t.Fatal("shadow candidate became eligible")
	}
	if !Eligible(ModeEnforce, true, ResultSucceeded) {
		t.Fatal("enforce match should be eligible")
	}
	if Eligible(ModeEnforce, false, ResultSucceeded) || Eligible(ModeOff, true, ResultSucceeded) {
		t.Fatal("unmatched or off became eligible")
	}
	c := MarkShadow(DecisionCandidate{Effect: EffectBlock, Eligible: true})
	if c.Eligible || c.Resolution != ResolutionShadow {
		t.Fatalf("%+v", c)
	}
}
