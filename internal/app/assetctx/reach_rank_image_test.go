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

// A reachable asset whose only finding is unscored is unmeasured, never a
// known 0. It ranks after every measured score, so a capped list keeps the
// scored KEV host, and above a measured clean asset.
func TestRankReachable_UnscoredRiskIsUnmeasured(t *testing.T) {
	reach := []asset.Asset{{ID: "clean", Type: "s3_bucket"}, {ID: "vol", Type: "ebs_volume"}, {ID: "vm", Type: "ec2_instance"}}
	risk := fakeRisk{byID: map[string]asset.AssetRisk{"vm": {Count: 1, MaxScore: 90}, "vol": {Count: 1, Unscored: 1}}}
	rows, known, _ := RankReachable(t.Context(), risk, reach, 0)
	require.True(t, known)
	require.Equal(t, []string{"vm", "vol", "clean"}, []string{rows[0].ID, rows[1].ID, rows[2].ID})
	require.Nil(t, rows[1].MaxScore)
	require.Equal(t, asset.UnscoredRiskReason, rows[1].RiskUnknownReason)

	capped, _, cut := RankReachable(t.Context(), risk, reach, 1)
	require.True(t, cut)
	require.Equal(t, "vm", capped[0].ID, "the KEV host survives the cap")
}
