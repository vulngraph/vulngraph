package assetctx

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// An image's rollup by its own id counts none of the packages it ships, so in
// a reachable list it is unmeasured, never a known 0: it carries no max_score,
// says why, and ranks above every measured score.
func TestRankReachable_ImageRiskIsUnmeasured(t *testing.T) {
	reach := []asset.Asset{{ID: "vm", Type: "ec2_instance"}, {ID: "img", Type: "container_image"}}
	rows, known, _ := RankReachable(t.Context(), fakeRisk{byID: map[string]asset.AssetRisk{"vm": {Count: 1, MaxScore: 90}}}, reach, 0)
	require.True(t, known)
	require.Equal(t, "img", rows[0].ID, "an unmeasured image ranks above every measured score")
	require.Nil(t, rows[0].MaxScore)
	require.Equal(t, asset.PackageRiskReason, rows[0].RiskUnknownReason)
	require.NotNil(t, rows[1].MaxScore)
	require.EqualValues(t, 90, *rows[1].MaxScore)
	require.Empty(t, rows[1].RiskUnknownReason)
}
