package respond

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A walk cut at its node budget is a floor like an AWS identity's walk: the
// decision card and the risk story both say "at least".
func TestBlastFloor_TruncatedWalkIsALowerBound(t *testing.T) {
	seed := asset.Asset{ID: "s", Type: "load_balancer"}
	tests := []struct {
		name      string
		br        asset.BlastRadius
		wantFloor bool
		wantWhy   string
	}{
		{"complete walk", asset.BlastRadius{Assets: []asset.Asset{seed, {ID: "a"}}}, false, ""},
		{"truncated walk", asset.BlastRadius{Assets: []asset.Asset{seed, {ID: "a"}}, Truncated: true}, true, truncatedWalkFloor},
		{"identity floor", asset.BlastRadius{Assets: []asset.Asset{seed}, LowerBound: "grants not modelled"}, true, "grants not modelled"},
		{"identity floor wins over truncation", asset.BlastRadius{Assets: []asset.Asset{seed}, LowerBound: "grants not modelled", Truncated: true}, true, "grants not modelled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.wantFloor, blastIsFloor(tc.br))
			require.Equal(t, tc.wantWhy, summarizeBlast(tc.br, true, reachRisk{}).LowerBound)
		})
	}
	require.Empty(t, summarizeBlast(asset.BlastRadius{Truncated: true}, false, reachRisk{}).LowerBound,
		"an unmeasured walk carries no floor")
}
