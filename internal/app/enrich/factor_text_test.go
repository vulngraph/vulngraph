package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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
			Factor{Source: sourceBlastRadius, Detail: "unmeasured: the graph does not walk package (a package is only the destination of runs_package and depends_on; its reach is that of what runs it); blast radius is unmeasured"},
			"unmeasured: " + graphschema.BlastUnwalkedReason("package"),
		},
		{
			"current unmeasured blast",
			Factor{Source: sourceBlastRadius, Detail: "unmeasured: " + graphschema.BlastUnwalkedReason("package")},
			"unmeasured: " + graphschema.BlastUnwalkedReason("package"),
		},
		{
			"old account root reason",
			Factor{Source: sourceBlastRadius, Detail: "unmeasured: the graph does not walk an account root user (the account root user holds every permission in its account implicitly; its reach is every resource in the account, held by ownership rather than through any edge the walk follows)"},
			"unmeasured: " + graphschema.RootUserReachReason,
		},
		{
			"old sentinel-only reason",
			Factor{Source: sourceBlastRadius, Detail: "unmeasured: the graph does not walk iam_role (every edge it leaves by ends at a sentinel (the internet, every secret, a data class), and what that reaches is not modelled)"},
			"unmeasured: " + asset.BlastOnlySentinelsWhy,
		},
		{
			"old inventory gap counts by type id, in any factor",
			Factor{Source: "supply_chain_exposure", Detail: "deploy state unknown: no workload found running the package, but 3 container runtimes have no workload inventory (2 eks_cluster, 1 lambda_function)"},
			"deploy state unknown: no workload found running the package, but 3 container runtimes have no workload inventory (2 EKS clusters, 1 Lambda function)",
		},
		{
			"a stored floor of 0 read as a measured zero",
			Factor{Source: sourceBlastRadius, Detail: "at least 0 (data-plane access an AWS identity policy grants (S3, KMS) is not modelled) reachable assets"},
			"unmeasured: nothing modelled is reachable from it, but that is a lower bound: data-plane access an AWS identity policy grants (S3, KMS) is not modelled",
		},
		{
			"a floor above 0 is untouched",
			Factor{Source: sourceBlastRadius, Detail: "at least 3 (data-plane grants are not modelled) reachable assets"},
			"at least 3 (data-plane grants are not modelled) reachable assets",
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
