package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A breakdown stored before a wording fix reads back in the current wording:
// the blast verdict once, and a floor that says nothing about graph edges.
func TestCurrentFactorText_RewritesStoredLegacyWording(t *testing.T) {
	tests := []struct {
		name string
		in   Factor
		want string
	}{
		{
			"unmeasured blast verdict said twice",
			Factor{Source: sourceBlastRadius, Detail: "unmeasured: the graph does not walk package (no edges leave it); blast radius is unmeasured"},
			"unmeasured: the graph does not walk package (no edges leave it)",
		},
		{
			"current unmeasured blast",
			Factor{Source: sourceBlastRadius, Detail: "unmeasured: the graph does not walk package (no edges leave it)"},
			"unmeasured: the graph does not walk package (no edges leave it)",
		},
		{
			"measured blast is untouched",
			Factor{Source: sourceBlastRadius, Detail: "27 reachable assets at the last scoring"},
			"27 reachable assets at the last scoring",
		},
		{
			"signal floor claiming no graph edges",
			Factor{Source: sourceSignalFloor, Floor: 50, Detail: "context-blind finding (iac) floored to the pipeline band — no graph edges for scoring to attach to"},
			signalFloorDetail("iac", "pipeline"),
		},
		{
			"another source with the same text is untouched",
			Factor{Source: "cross_cluster", Detail: "x; blast radius is unmeasured"},
			"x; blast radius is unmeasured",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := currentFactorText([]Factor{tc.in})
			require.Equal(t, tc.want, got[0].Detail)
		})
	}
	require.NotContains(t, signalFloorDetail("iac", "pipeline"), "no graph edges")
}

// finding rewrites a stored legacy routine reason into the one enrich writes
// now, so the two constants must stay the same text.
func TestRoutineReasonMatchesTheOneFindingReadsBackTo(t *testing.T) {
	require.Equal(t, NoExploitabilityEvidence, finding.RoutineReason)
	require.Equal(t, NoExploitabilityEvidence, finding.CurrentMustFixReason(finding.LegacyRoutineReason))
	require.Equal(t, "internet-reachable · KEV", finding.CurrentMustFixReason("internet-reachable · KEV"))
}
