package alertctx

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A reachable container image's own rollup is not its risk: it is marked
// unknown on the wire and ranked above every measured score, never as 0.
func TestSummarizeBlast_ImageRiskIsUnknown(t *testing.T) {
	assets := []asset.Asset{{ID: "seed"}, {ID: "vm", Type: "ec2_instance"}, {ID: "img", Type: "container_image"}}
	b := summarizeBlast("seed", asset.BlastRadius{Assets: assets}, map[string]asset.AssetRisk{"vm": {Count: 1, MaxScore: 60}})
	require.Len(t, b.TopReachable, 2)
	require.Equal(t, "img", b.TopReachable[0].ID)
	require.True(t, b.TopReachable[0].RiskUnknown)
	require.False(t, b.TopReachable[1].RiskUnknown)
}
