package httpsrv

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// findingRisk is the slice of finding.Service the asset list needs to show each
// asset's finding rollup. finding.Service implements it.
type findingRisk interface {
	RiskByResource(ctx context.Context, ids []string) (map[string]finding.Risk, error)
	RiskiestResources(ctx context.Context, limit int) ([]finding.ResourceRisk, error)
}

// assetRiskAdapter bridges the finding domain to asset.RiskProvider, converting
// finding's risk types to asset-local ones so the asset package stays decoupled
// from the finding package. This composition lives in the HTTP layer.
type assetRiskAdapter struct{ f findingRisk }

// AssetRiskProvider adapts a finding service into the risk provider the asset
// handler consumes.
func AssetRiskProvider(f findingRisk) asset.RiskProvider { return assetRiskAdapter{f: f} }

func (a assetRiskAdapter) RiskByResource(ctx context.Context, ids []string) (map[string]asset.AssetRisk, error) {
	in, err := a.f.RiskByResource(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[string]asset.AssetRisk, len(in))
	for id, r := range in {
		out[id] = asset.AssetRisk{Count: r.Count, MaxScore: r.MaxScore, Band: r.WorstBand}
	}
	return out, nil
}

func (a assetRiskAdapter) RiskiestResources(ctx context.Context, limit int) ([]asset.RankedRisk, error) {
	in, err := a.f.RiskiestResources(ctx, limit)
	if err != nil {
		return nil, err
	}
	out := make([]asset.RankedRisk, len(in))
	for i, rr := range in {
		out[i] = asset.RankedRisk{
			ResourceID: rr.ResourceID,
			AssetRisk:  asset.AssetRisk{Count: rr.Count, MaxScore: rr.MaxScore, Band: rr.WorstBand},
		}
	}
	return out, nil
}

// findingRanker is the slice of finding.Service the Assets page's ranked
// orders, finding filters and "why" column need.
type findingRanker interface {
	RankResources(ctx context.Context, sel finding.RankSelect) ([]finding.RankedResource, error)
	TopFindingByResource(ctx context.Context, ids []string) (map[string]finding.TopFinding, error)
}

// assetRankAdapter bridges the finding domain to asset.RiskRanker, as
// assetRiskAdapter does for asset.RiskProvider.
type assetRankAdapter struct{ f findingRanker }

// AssetRiskRanker adapts a finding service into the ranker the asset list
// consumes.
func AssetRiskRanker(f findingRanker) asset.RiskRanker { return assetRankAdapter{f: f} }

func (a assetRankAdapter) RankResources(ctx context.Context, sel asset.RiskSelect, by asset.RankedSort, limit int) ([]asset.RankedRisk, error) {
	in, err := a.f.RankResources(ctx, finding.RankSelect{
		KEV: sel.KEV, MustFix: sel.MustFix, Band: sel.Band, MinScore: sel.MinScore,
		ByCount: by == asset.RankByFindings, Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("RankResources: %w", err)
	}
	out := make([]asset.RankedRisk, len(in))
	for i, rr := range in {
		out[i] = asset.RankedRisk{
			ResourceID: rr.ResourceID,
			AssetRisk:  asset.AssetRisk{Count: rr.Count, MaxScore: rr.MaxScore, Band: rr.WorstBand},
			HasKEV:     rr.HasKEV, MustFix: rr.MustFix,
		}
	}
	return out, nil
}

func (a assetRankAdapter) TopFindings(ctx context.Context, ids []string) (map[string]asset.TopFinding, error) {
	in, err := a.f.TopFindingByResource(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("TopFindings: %w", err)
	}
	out := make(map[string]asset.TopFinding, len(in))
	for id, t := range in {
		out[id] = asset.TopFinding(t)
	}
	return out, nil
}
