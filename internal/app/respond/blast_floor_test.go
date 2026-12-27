package respond

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A walk cut at its node budget is a floor like an AWS identity's walk: the
// decision card and the risk story both say "at least", the decision records
// why, and a walk that is both says both.
func TestBlastFloor_TruncatedWalkIsALowerBound(t *testing.T) {
	seed := asset.Asset{ID: "s", Type: "load_balancer"}
	both := graphschema.BlastBudgetNote + "; " + graphschema.BlastIdentityAlsoNote
	tests := []struct {
		name      string
		br        asset.BlastRadius
		wantFloor bool
		wantWhy   string
	}{
		{"complete walk", asset.BlastRadius{Assets: []asset.Asset{seed, {ID: "a"}}}, false, ""},
		{"truncated walk", asset.BlastRadius{Assets: []asset.Asset{seed, {ID: "a"}}, Truncated: true}, true, graphschema.BlastBudgetNote},
		{"identity floor", asset.BlastRadius{Assets: []asset.Asset{seed}, LowerBound: graphschema.BlastLowerBoundNote}, true, graphschema.BlastLowerBoundNote},
		{"truncated identity walk names both", asset.BlastRadius{Assets: []asset.Asset{seed}, LowerBound: graphschema.BlastLowerBoundNote, Truncated: true}, true, both},
		{"truncated walk with unconfirmed images names both", asset.BlastRadius{Assets: []asset.Asset{seed}, LowerBound: graphschema.BlastUnconfirmedNote, Truncated: true},
			true, graphschema.BlastBudgetNote + "; " + graphschema.BlastUnconfirmedNote},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.wantFloor, blastIsFloor(tc.br))
			require.Equal(t, tc.wantWhy, summarizeBlast(tc.br, true, reachRisk{}).LowerBound)
			require.Equal(t, tc.wantWhy, blastFloorReasonOf(true, tc.br), "the decision records the same reason")
		})
	}
	require.Empty(t, summarizeBlast(asset.BlastRadius{Truncated: true}, false, reachRisk{}).LowerBound,
		"an unmeasured walk carries no floor")
	require.Empty(t, blastFloorReasonOf(false, asset.BlastRadius{Truncated: true}))
}
