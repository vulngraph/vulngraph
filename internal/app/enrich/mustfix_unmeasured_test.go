package enrich

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Only the clauses that name evidence the classifier did not read count, as
// whole clauses: "unknown" inside a leaked secret's validity is not one, and a
// sink's blast (unmeasured by construction) is not one either.
func TestReasonLeavesEvidenceUnmeasured(t *testing.T) {
	join := func(parts ...string) string { return strings.Join(parts, " · ") }
	cases := []struct {
		name     string
		reason   string
		walkable bool
		want     bool
	}{
		{"must_fix, fully measured", join(modeledReachDetail(1), "active privilege-escalation path", "blast radius 12"), true, false},
		{"must_fix, leaked public secret with unknown validity", "credential exposed in acme/app — not a test-mode key, validity unknown (GitHub has not reported whether it still works), so graded as urgent; readable by anyone", true, false},
		{"elevated, walkable blast unmeasured", join("active privilege-escalation path", blastUnmeasuredClause), true, true},
		{"elevated, sink blast unmeasured", join("active privilege-escalation path", blastUnmeasuredClause), false, false},
		{"elevated, stale sweep", join("active privilege-escalation path", blastStaleDetail), true, true},
		{"elevated, stale sweep on a sink", join("active privilege-escalation path", blastStaleDetail), false, false},
		{"elevated, KEV deployment unknown", kevDeployUnknownDetail, false, true},
		{"elevated, escalation target unread", join(unknownEscalationDetail, "blast radius 7"), true, true},
		{"elevated, a floor is a measurement", join("active privilege-escalation path", "blast radius unmeasured beyond a floor of 2: grants not modelled"), true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, ReasonLeavesEvidenceUnmeasured(c.reason, c.walkable))
		})
	}
}
