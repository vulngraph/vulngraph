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
	// The image's own findings, which the list ranks it by, are served apart
	// from the risk they are not, so the row shows what it was ranked on.
	require.NotNil(t, row.OwnFindingCount)
	assert.Equal(t, 3, *row.OwnFindingCount)

	host := rowResponse(ListedAsset{Asset: Asset{ID: "i-1", Type: "ec2_instance"}, RiskKnown: true, Risk: AssetRisk{Count: 3, MaxScore: 20}}, nil)
	assert.Nil(t, host.OwnFindingCount, "only an image's risk is held by its packages")
	unread := rowResponse(ListedAsset{Asset: Asset{ID: "img", Type: "container_image"}}, nil)
	assert.Nil(t, unread.OwnFindingCount, "an unread rollup has no own count either")
}

// A package rollup with packages it could not judge is a floor: the image's
// risk says at least, never reads as exact.
func TestAssetResponse_PackageRollupFloorIsMarked(t *testing.T) {
	img := Asset{ID: "img", Type: "container_image"}
	pkgs := stubPackageRisk{risk: AssetRisk{Count: 10, MaxScore: 52, Band: "pipeline", IncludesPackages: true, LowerBound: []string{"coverage_gap"}}}
	got := toAssetResponse(img, FoldPackageRisk(t.Context(), pkgs, img, AssetRisk{Count: 3, MaxScore: 20}, true), true)
	require.True(t, got.RiskKnown)
	assert.True(t, got.RiskIncludesPackages)
	assert.True(t, got.RiskLowerBound)
	assert.Equal(t, []string{"coverage_gap"}, got.RiskLowerBoundReasons)
	assert.Equal(t, 13, got.FindingCount)

	exact := toAssetResponse(img, FoldPackageRisk(t.Context(), stubPackageRisk{risk: AssetRisk{Count: 1, IncludesPackages: true}}, img, AssetRisk{}, true), true)
	assert.False(t, exact.RiskLowerBound)
	assert.Empty(t, exact.RiskLowerBoundReasons)
}

// A host whose packages cannot all be CVE-matched read its finding count and
// max score as exact, while an image with the same gap said at least.
func TestAssetResponse_HostPackageGapIsAFloor(t *testing.T) {
	ssm := map[string]string{MetaPackageInventory: PackageInventorySSM}
	for _, tc := range []struct {
		name string
		a    Asset
		want []string
	}{
		{"cve gap", Asset{ID: "i-0example", Type: "ec2_instance", Metadata: map[string]string{
			MetaPackageInventory: PackageInventorySSM, MetaPackageCVEMatchable: "false", MetaPackageCVEGap: CVEGapNoSourceNames}},
			[]string{RiskBoundCVENotMatchable}},
		{"matchability never recorded", Asset{ID: "i-0example", Type: "ec2_instance", Metadata: ssm}, []string{RiskBoundCVENotMatchable}},
		{"no inventory", Asset{ID: "i-0example", Type: "gce_instance", Metadata: map[string]string{MetaPackageInventory: PackageInventoryNone}},
			[]string{RiskBoundInventoryUnknown}},
		{"matched in full", Asset{ID: "i-0example", Type: "ec2_instance", Metadata: map[string]string{
			MetaPackageInventory: PackageInventorySSM, MetaPackageCVEMatchable: "true"}}, nil},
		{"not a host", Asset{ID: "bucket", Type: "s3_bucket"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := toAssetResponse(tc.a, AssetRisk{Count: 25, MaxScore: 81, Band: "pipeline"}, true)
			require.True(t, got.RiskKnown)
			assert.Equal(t, tc.want != nil, got.RiskLowerBound)
			assert.Equal(t, tc.want, got.RiskLowerBoundReasons)
			assert.Equal(t, 25, got.FindingCount, "a floor keeps its counts")
		})
	}
	unread := toAssetResponse(Asset{ID: "i-0example", Type: "ec2_instance"}, AssetRisk{}, false)
	assert.False(t, unread.RiskLowerBound, "an unread rollup is unmeasured, not a floor")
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
