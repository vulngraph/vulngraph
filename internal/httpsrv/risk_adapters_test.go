package httpsrv

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// fakeFindingStore is the finding service's slice the asset adapters read: a
// rollup whose one finding is unscored, and the RankSelect it was asked for.
type fakeFindingStore struct {
	sel finding.RankSelect
}

var unscoredRisk = finding.Risk{Count: 1, Unscored: 1}

func (f *fakeFindingStore) RiskByResource(context.Context, []string) (map[string]finding.Risk, error) {
	return map[string]finding.Risk{"vol": unscoredRisk}, nil
}

func (f *fakeFindingStore) RiskiestResources(context.Context, int) ([]finding.ResourceRisk, error) {
	return []finding.ResourceRisk{{ResourceID: "vol", Risk: unscoredRisk}}, nil
}

func (f *fakeFindingStore) RankResources(_ context.Context, sel finding.RankSelect) ([]finding.RankedResource, error) {
	f.sel = sel
	return []finding.RankedResource{{ResourceRisk: finding.ResourceRisk{ResourceID: "vol", Risk: unscoredRisk}}}, nil
}

func (f *fakeFindingStore) TopFindingByResource(context.Context, []string) (map[string]finding.TopFinding, error) {
	return nil, nil
}

// Every adapter from the finding domain carries the unscored count, so an
// asset whose findings are all unscored reads unmeasured on every path: the
// single-asset read, the riskiest list, and the ranked list and filters.
func TestAssetAdapters_CarryUnscored(t *testing.T) {
	store := &fakeFindingStore{}
	vol := asset.Asset{ID: "vol", Type: "ebs_volume"}

	byID, err := AssetRiskProvider(store).RiskByResource(t.Context(), []string{"vol"})
	require.NoError(t, err)
	assert.True(t, asset.RiskUnmeasured(vol, byID["vol"]), "RiskByResource")

	riskiest, err := AssetRiskProvider(store).RiskiestResources(t.Context(), 10)
	require.NoError(t, err)
	assert.True(t, asset.RiskUnmeasured(vol, riskiest[0].AssetRisk), "RiskiestResources")

	ranked, err := AssetRiskRanker(store).RankResources(t.Context(), asset.RiskSelect{}, asset.RankScope{}, asset.RankByRisk, 10)
	require.NoError(t, err)
	assert.True(t, asset.RiskUnmeasured(vol, ranked[0].AssetRisk), "RankResources")

	pkgs := finding.PackageRollup{InventoryKnown: true, CVEMatchable: true,
		RollupCounts: finding.RollupCounts{Total: 2, Unscored: 2}}
	pr, err := AssetPackageRisk(stubRollup{r: pkgs}).PackageRisk(t.Context(), asset.Asset{ID: "img", Type: "container_image"})
	require.NoError(t, err)
	assert.Equal(t, 2, pr.Unscored, "PackageRisk")
}

// A risk_band ranking leaves container images out in the finding store's own
// type scope: an image's own worst band is not its band.
func TestAssetRankAdapter_BandLeavesOutImages(t *testing.T) {
	store := &fakeFindingStore{}
	_, err := AssetRiskRanker(store).RankResources(t.Context(), asset.RiskSelect{Band: "monitor"}, asset.RankScope{}, asset.RankByRisk, 10)
	require.NoError(t, err)
	assert.Contains(t, store.sel.TypesNotIn, "container_image")

	_, err = AssetRiskRanker(store).RankResources(t.Context(), asset.RiskSelect{KEV: true}, asset.RankScope{}, asset.RankByRisk, 10)
	require.NoError(t, err)
	assert.NotContains(t, store.sel.TypesNotIn, "container_image", "kev only misses an image")
}
