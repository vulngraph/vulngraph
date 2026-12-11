package golden

import (
	"path/filepath"
	"testing"
)

// recorder captures Check's failures.
type recorder struct {
	testing.TB
	errors int
}

func (r *recorder) Errorf(string, ...any) { r.errors++ }
func (r *recorder) Helper()               {}

func TestCheckFailsOnEveryDrift(t *testing.T) {
	path := filepath.Join(t.TempDir(), "g.json")
	Check(t, path, map[string]string{"a": "1", "b": "2"}, true)
	for _, c := range []struct {
		got  map[string]string
		errs int
	}{
		{map[string]string{"a": "1", "b": "2"}, 0},
		{map[string]string{"a": "1", "b": "3"}, 1},
		{map[string]string{"a": "1"}, 1},
		{map[string]string{"a": "1", "b": "2", "c": "4"}, 1},
	} {
		r := &recorder{TB: t}
		Check(r, path, c.got, false)
		if r.errors != c.errs {
			t.Errorf("%v: %d errors, want %d", c.got, r.errors, c.errs)
		}
	}
}
