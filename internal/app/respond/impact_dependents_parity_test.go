package respond

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The rows of enrich's TestAssessSafety_DependentsVerdictIsTheContexts: the
// finding context reads each as the list row's dependents_known and
// dependents_lower_bound do.
func TestAssessImpact_DependentsAgreeWithTheListRow(t *testing.T) {
	role := asset.Asset{ID: "arn:aws:iam::111111111111:role/r", Type: "iam_role"}
	edges := func(n int) []asset.Edge {
		out := make([]asset.Edge, n)
		for i := range out {
			out[i] = asset.Edge{SrcID: fmt.Sprintf("src-%d", i), DstID: role.ID, EdgeType: dependentEdgeTypes[0]}
		}
		return out
	}
	f := finding.Finding{ID: "f1", ResourceID: role.ID, ResourceType: role.Type}
	held := ContextPack{Finding: f, Blast: BlastSummary{Known: true}}
	absent := ContextPack{Finding: f, Blast: BlastSummary{UnmeasuredReason: blastNotInGraph}}
	cases := []struct {
		name string
		pack ContextPack
		seed asset.Asset
		in   []asset.Edge
		want string
	}{
		{"modelled, none", held, role, nil, finding.DependentsReadExact},
		{"modelled, some", held, role, edges(3), finding.DependentsReadExact},
		{"not in the inventory", absent, asset.Asset{}, nil, ""},
		{"not in the inventory, a cut read", absent, asset.Asset{}, edges(graphschema.MaxDependentEdges + 1), ""},
		{"a read cut at its cap", held, role, edges(graphschema.MaxDependentEdges + 1), finding.DependentsReadFloor},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			imp := assessImpact(tc.pack, tc.seed, tc.in, true)
			assert.Equal(t, tc.want, finding.DependentsReadOf(imp.DependentsKnown, imp.DependentsLowerBound))
		})
	}
}
