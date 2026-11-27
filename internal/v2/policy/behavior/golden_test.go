package behavior

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

type goldenRow struct {
	ID         string   `json:"id"`
	Source     string   `json:"source"`
	Command    string   `json:"command"`
	Workdir    string   `json:"workdir"`
	Expected   string   `json:"expected"`
	Action     string   `json:"action"`
	Categories []string `json:"categories"`
	Evidence   []string `json:"evidence"`
}

// TestGoldenParity keeps the frozen Python command-risk-v1 outputs in
// testdata/v2/behavior/golden.jsonl. Later tightenings live in detect_test.go
// and must not be written back into this file.
func TestGoldenParity(t *testing.T) {
	rows := loadGolden(t)
	if len(rows) < 100 {
		t.Fatalf("golden rows = %d, want >= 100", len(rows))
	}
	mismatches := 0
	for _, row := range rows {
		arguments, err := json.Marshal(map[string]string{"command": row.Command, "workdir": row.Workdir})
		if err != nil {
			t.Fatal(err)
		}
		applicable, hit := Detect(arguments)
		if row.Command == "" {
			if applicable {
				t.Errorf("%s: empty command became applicable", row.ID)
			}
			continue
		}
		if !applicable {
			t.Errorf("%s: %q not applicable", row.ID, row.Command)
			continue
		}
		action := "allow"
		if len(hit.Categories) > 0 {
			action = "block"
		}
		if action != row.Action ||
			!slices.Equal(hit.Categories, row.Categories) ||
			!slices.Equal(hit.Evidence, row.Evidence) {
			mismatches++
			t.Errorf("%s %q\n  python: %s %v %v\n  go:     %s %v %v",
				row.ID, row.Command,
				row.Action, row.Categories, row.Evidence,
				action, hit.Categories, hit.Evidence)
		}
	}
	if mismatches > 0 {
		t.Fatalf("%d/%d golden rows diverged", mismatches, len(rows))
	}
}

func loadGolden(t *testing.T) []goldenRow {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "testdata", "v2", "behavior", "golden.jsonl")
	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	var rows []goldenRow
	scanner := bufio.NewScanner(fh)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		var row goldenRow
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return rows
}
