// Package golden checks a test's answers against a committed golden file,
// so a change that moves any answer fails until the file is rewritten and
// the diff reviewed.
package golden

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// Check compares got, answers by id, with the JSON object at path. Every
// answer must be in the file and equal to it, and every entry in the file
// must have been answered. With update set it rewrites the file instead.
func Check(t testing.TB, path string, got map[string]string, update bool) {
	t.Helper()
	if update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("golden: %v", err)
		}
		enc, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatalf("golden: %v", err)
		}
		if err := os.WriteFile(path, append(enc, '\n'), 0o644); err != nil {
			t.Fatalf("golden: %v", err)
		}
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden: %v (run with -update-golden and review the file)", err)
	}
	var want map[string]string
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("golden: %s: %v", path, err)
	}
	ids := make([]string, 0, len(got))
	for id := range got {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		w, ok := want[id]
		switch {
		case !ok:
			t.Errorf("%s: %s has no golden answer (run with -update-golden)", path, id)
		case w != got[id]:
			t.Errorf("%s: %s\n  golden: %s\n  now:    %s", path, id, w, got[id])
		}
	}
	for id := range want {
		if _, ok := got[id]; !ok {
			t.Errorf("%s: %s is in the golden file but was not answered", path, id)
		}
	}
}
