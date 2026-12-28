package httpsrv

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type stubRollup struct{ r finding.PackageRollup }

func (s stubRollup) OnPackagesOf(context.Context, string, []string, int) (finding.PackageRollup, error) {
	return s.r, nil
}

// An image's package risk is the rollup's totals; a rollup that found nothing
// on packages it could not judge is an error, so the image reads unmeasured
// rather than a known 0.
func TestAssetPackageRisk(t *testing.T) {
	img := asset.Asset{ID: "img", Type: "container_image"}
	judged := finding.PackageRollup{InventoryKnown: true, CVEMatchable: true,
		RollupCounts: finding.RollupCounts{Total: 957, KEV: 3, MaxScore: 97}, MaxScoreBand: "critical"}
	got, err := AssetPackageRisk(stubRollup{r: judged}).PackageRisk(t.Context(), img)
	require.NoError(t, err)
	assert.Equal(t, asset.AssetRisk{Count: 957, MaxScore: 97, Band: "critical", IncludesPackages: true}, got)

	clean := finding.PackageRollup{InventoryKnown: true, CVEMatchable: true}
	got, err = AssetPackageRisk(stubRollup{r: clean}).PackageRisk(t.Context(), img)
	require.NoError(t, err, "a judged image with no package findings is a measured 0")
	assert.True(t, got.IncludesPackages)

	unjudged := finding.PackageRollup{InventoryKnown: false, CVEMatchable: true}
	_, err = AssetPackageRisk(stubRollup{r: unjudged}).PackageRisk(t.Context(), img)
	require.ErrorIs(t, err, errPackagesUnjudged)

	// Findings on the packages it judged, with some it could not: a floor,
	// never read as the image's whole risk.
	partial := judged
	partial.CoverageGaps = []string{"sbom-coverage-gap"}
	partial.PackagesTruncated = true
	got, err = AssetPackageRisk(stubRollup{r: partial}).PackageRisk(t.Context(), img)
	require.NoError(t, err)
	assert.Equal(t, []string{finding.BoundPackagesTruncated, finding.BoundCoverageGap}, got.LowerBound)
}
