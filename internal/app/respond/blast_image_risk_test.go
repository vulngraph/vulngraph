package respond

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A reachable container image's own rollup counts none of the packages it
// ships: it is listed as unknown and ranked first among what the walk
// reaches, never dropped from the top list as a score of 0.
func TestSummarizeBlast_ImageRiskIsUnknown(t *testing.T) {
	assets := []asset.Asset{{ID: "seed"}, {ID: "vm", Type: "ec2_instance"}, {ID: "img", Type: "container_image"}}
	risk := reachRisk{known: true, byID: map[string]asset.AssetRisk{"vm": {Count: 1, MaxScore: 60}}}
	s := summarizeBlast(asset.BlastRadius{Assets: assets}, true, risk)
	require.Len(t, s.TopReachable, 2)
	require.Equal(t, "img", s.TopReachable[0].ID)
	require.True(t, s.TopReachable[0].ScoreUnknown)
	require.False(t, s.TopReachable[1].ScoreUnknown)
	for _, a := range s.GraphAssets {
		require.Equal(t, a.ID == "img", a.ScoreUnknown, a.ID)
	}
	require.True(t, strings.HasPrefix(asset.PackageRiskReason, "an image's findings"))
}
