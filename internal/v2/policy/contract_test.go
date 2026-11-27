package policy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/smileboywtu/agent-audit/internal/v2/domain"
)

func TestManifestFixtures(t *testing.T) {
	var docs []Manifest
	readFixture(t, "manifests.valid.json", &docs)
	if len(docs) != 2 {
		t.Fatalf("fixtures = %d", len(docs))
	}
	for _, m := range docs {
		if err := m.Validate(); err != nil {
			t.Fatalf("%s: %v", m.PolicyKey, err)
		}
		sum, err := Fingerprint(m)
		if err != nil || len(sum) != len("sha256:")+64 {
			t.Fatalf("fingerprint %s %v", sum, err)
		}
		again, err := Fingerprint(m)
		if err != nil || again != sum {
			t.Fatal("fingerprint unstable")
		}
	}
	raw := readRaw(t, "manifest.behavior.json")
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	prec := generic["precedence"].(map[string]any)
	prec["class_value"] = 500
	mutated, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	var rejected Manifest
	if err := json.Unmarshal(mutated, &rejected); err == nil {
		t.Fatal("class/value mismatch accepted")
	}
	modes := generic["modes"].(map[string]any)
	prec["class_value"] = 100
	modes["allowed"] = []any{"off"}
	modes["default"] = "shadow"
	mutated, err = json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mutated, &rejected); err == nil {
		t.Fatal("default outside allowed accepted")
	}
}

func TestResultFixtures(t *testing.T) {
	var manifest Manifest
	readFixture(t, "manifest.behavior.json", &manifest)
	if err := manifest.Validate(); err != nil {
		t.Fatal(err)
	}
	var hit Result
	readFixture(t, "result.behavior-hit.json", &hit)
	if err := hit.Validate(manifest); err != nil {
		t.Fatal(err)
	}
	if ProjectEligible(domain.ModeShadow, hit) {
		t.Fatal("shadow hit became eligible")
	}
	if !ProjectEligible(domain.ModeEnforce, hit) {
		t.Fatal("enforce hit not eligible")
	}
	miss := hit
	no := false
	miss.Matched = &no
	miss.Findings = nil
	miss.Candidate = &Candidate{Effect: domain.EffectNone}
	if err := miss.Validate(manifest); err != nil {
		t.Fatal(err)
	}
	miss.Candidate.Effect = domain.EffectAllow
	if err := miss.Validate(manifest); err == nil {
		t.Fatal("detector allow accepted")
	}
	failed := hit
	failed.Status = domain.ResultFailed
	failed.Matched = nil
	failed.Candidate = nil
	failed.Findings = nil
	failed.Error = &ResultError{Code: domain.ErrBehaviorEngineFailure}
	if err := failed.Validate(manifest); err != nil {
		t.Fatal(err)
	}
	if ProjectEligible(domain.ModeEnforce, failed) {
		t.Fatal("failed result eligible")
	}
	hit.Extensions = json.RawMessage(`{"vendor.signal":{"label":"shell"}}`)
	if err := hit.Validate(manifest); err != nil {
		t.Fatal(err)
	}
	hit.Extensions = json.RawMessage(`{"Bad Key":true}`)
	if err := hit.Validate(manifest); err == nil {
		t.Fatal("accepted invalid extension key")
	}
}

func readFixture(t *testing.T, name string, dest any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(readRaw(t, name)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		t.Fatal(err)
	}
}

func readRaw(t *testing.T, name string) []byte {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "testdata", "v2", "contracts", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
