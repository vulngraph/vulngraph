package respond

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The live shape: a GuardDuty finding whose role the inventory does not hold
// (blast: "the resource is not in the graph yet") read impact dependents 0,
// dependents_known true, "nothing in the graph routes to or runs as this
// resource": the inbound-edge read succeeded, empty, for an id nothing could
// point at. Dependents of a resource the graph does not hold are unknown, for
// the reason its blast radius is. A resource the graph holds keeps its
// measured zero.
func TestAssessImpact_ResourceNotInGraphHasUnknownDependents(t *testing.T) {
	f := finding.Finding{ID: "f1", ResourceID: "arn:aws:iam::111111111111:role/absent", ResourceType: "iam_role"}
	absent := ContextPack{Finding: f, Blast: BlastSummary{Known: false, UnmeasuredReason: blastNotInGraph}}

	imp := assessImpact(absent, asset.Asset{}, nil, true)
	require.False(t, imp.DependentsKnown, "an empty read of an id the graph lacks is no measurement")
	require.Equal(t, blastNotInGraph, imp.DependentsUnknownReason)
	require.Contains(t, imp.Signals, "dependents unknown — the resource is not in the graph yet, so what relies on it cannot be read; verify before changing it")
	for _, s := range imp.Signals {
		require.NotContains(t, s, "0 dependents")
	}

	held := ContextPack{Finding: f, Blast: BlastSummary{Known: true}}
	imp = assessImpact(held, asset.Asset{ID: f.ResourceID, Type: "iam_role"}, nil, true)
	require.True(t, imp.DependentsKnown, "a resource the graph holds with no inbound edge has a measured zero")
	require.Empty(t, imp.DependentsUnknownReason)
}
