package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A routine finding with no exploitability evidence says what was not found,
// never that the finding is not exploitable: an unauthenticated public function
// with no KEV and no privesc path is unevidenced, not safe.
func TestClassifyMustFix_MissingExploitabilityIsNotAVerdict(t *testing.T) {
	for name, in := range map[string]mustFixInputs{
		"reachable, present, wide blast": {present: true, reachKnown: true, reachable: true, hops: 0, blast: 50, blastKnown: true},
		"reach unknown":                  {present: true},
		"reachable, blast unknown":       {present: true, reachKnown: true, reachable: true, hops: 1},
	} {
		t.Run(name, func(t *testing.T) {
			class, reason := classifyMustFix(in)
			require.Equal(t, MustFixRoutine, class)
			require.Equal(t, NoExploitabilityEvidence, reason)
		})
	}
	require.NotContains(t, NoExploitabilityEvidence, "not exploitable")
	require.Contains(t, NoExploitabilityEvidence, "no exploitability evidence")
}
