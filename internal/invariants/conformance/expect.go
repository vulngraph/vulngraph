package conformance

import (
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/invariants"
)

// T is the part of *testing.T the kit reports through.
type T interface {
	Helper()
	Errorf(format string, args ...any)
}

// Expect reports a contract check under its id ("CK:<provider> <rule> ...")
// against internal/invariants/exempt.yaml, as the integration suite reports
// its checks: a violation fails, unless the id is an expected failure, which
// must then still fail, so the fix that makes it pass removes the entry. An
// expired entry fails like a violation.
func Expect(t T, id string, violations []Violation) {
	t.Helper()
	cat, err := invariants.Load()
	if err != nil {
		t.Errorf("%s: %v", id, err)
		return
	}
	e, exempt := cat.Exemption(id)
	if exempt {
		if exp, err := time.Parse(time.DateOnly, e.ExpiresAt); err != nil || time.Now().After(exp) {
			t.Errorf("%s: its exemption expired %s", id, e.ExpiresAt)
			return
		}
	}
	switch {
	case exempt && e.ExpectedFail != "" && len(violations) == 0:
		t.Errorf("%s: unexpected pass: expected to fail (%s); remove its entry from exempt.yaml with the fix", id, e.ExpectedFail)
	case exempt:
	case len(violations) > 0:
		lines := make([]string, len(violations))
		for i, v := range violations {
			lines[i] = v.String()
		}
		t.Errorf("%s:\n  %s", id, strings.Join(lines, "\n  "))
	}
}
