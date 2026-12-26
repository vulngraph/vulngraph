package asset

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An asset whose only open finding was never enriched has no measured risk:
// its score 0 is not "risk 0". The response says unmeasured with the reason.
func TestAssetResponse_UnscoredFindingsAreUnmeasured(t *testing.T) {
	vol := Asset{ID: "vol-1", Type: "ebs_volume"}

	got := toAssetResponse(vol, AssetRisk{Count: 1, Unscored: 1}, true)
	assert.False(t, got.RiskKnown)
	assert.Equal(t, UnscoredRiskReason, got.RiskUnknownReason)
	assert.Zero(t, got.FindingCount)

	scored := toAssetResponse(vol, AssetRisk{Count: 2, Unscored: 1, MaxScore: 40, Band: "pipeline"}, true)
	assert.True(t, scored.RiskKnown, "one scored finding measures the worst score")
	assert.EqualValues(t, 40, scored.MaxScore)
	assert.Equal(t, 2, scored.FindingCount)

	clean := toAssetResponse(vol, AssetRisk{}, true)
	assert.True(t, clean.RiskKnown, "no open findings is a measured 0")
}

// An unmeasured row carries no partial rollup: an image's own findings (20,
// monitor) beside risk_known false read as its risk to an agent.
func TestAssetResponse_UnmeasuredCarriesNoPartialRollup(t *testing.T) {
	row := rowResponse(ListedAsset{
		Asset: Asset{ID: "img", Type: "container_image"}, RiskKnown: true,
		Risk: AssetRisk{Count: 3, MaxScore: 20, Band: "monitor"},
	}, nil)
	require.False(t, row.RiskKnown)
	assert.Equal(t, PackageRiskReason, row.RiskUnknownReason)
	assert.Zero(t, row.FindingCount)
	assert.Zero(t, row.MaxScore)
	assert.Empty(t, row.RiskBand)
}

// The fold carries both sides' unscored counts, so an image whose own and
// package findings are all unscored stays unmeasured.
func TestFoldPackageRisk_CarriesUnscored(t *testing.T) {
	img := Asset{ID: "img", Type: "container_image"}
	pkgs := stubPackageRisk{risk: AssetRisk{Count: 2, Unscored: 2, IncludesPackages: true}}
	got := FoldPackageRisk(t.Context(), pkgs, img, AssetRisk{Count: 1, Unscored: 1}, true)
	assert.True(t, got.Unmeasured())
	assert.False(t, toAssetResponse(img, got, true).RiskKnown)
}
