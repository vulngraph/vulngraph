package httpsrv

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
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

// assetRiskOf converts a finding rollup to the asset domain's, the one place
// every adapter below does it, so its unscored count reaches every reader.
func assetRiskOf(r finding.Risk) asset.AssetRisk {
	return asset.AssetRisk{Count: r.Count, MaxScore: r.MaxScore, Band: r.WorstBand, Unscored: r.Unscored}
}

func (a assetRiskAdapter) RiskByResource(ctx context.Context, ids []string) (map[string]asset.AssetRisk, error) {
	in, err := a.f.RiskByResource(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[string]asset.AssetRisk, len(in))
	for id, r := range in {
		out[id] = assetRiskOf(r)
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
			AssetRisk:  assetRiskOf(rr.Risk),
		}
	}
	return out, nil
}

// packageRollup is the slice of finding.PackageRollupService an image's risk
// needs.
type packageRollup interface {
	OnPackagesOf(ctx context.Context, assetID string, accountIn []string, top int) (finding.PackageRollup, error)
}

// packageRiskAdapter bridges the package rollup to asset.PackageRiskReader.
type packageRiskAdapter struct{ p packageRollup }

// AssetPackageRisk adapts the package rollup into the reader that rolls an
// image's package findings into its risk.
func AssetPackageRisk(p packageRollup) asset.PackageRiskReader { return packageRiskAdapter{p: p} }

// errPackagesUnjudged is a rollup that found nothing on packages it could not
// judge: its zero is no measurement.
var errPackagesUnjudged = errors.New("the image's packages could not be judged")

func (a packageRiskAdapter) PackageRisk(ctx context.Context, img asset.Asset) (asset.AssetRisk, error) {
	var accountIn []string
	if scope, scoped := estatescope.From(ctx); scoped {
		if accountIn = scope.Accounts(); len(accountIn) == 0 {
			return asset.AssetRisk{}, fmt.Errorf("PackageRisk: %w", asset.ErrNotFound)
		}
	}
	r, err := a.p.OnPackagesOf(ctx, img.ID, accountIn, 1)
	if err != nil {
		return asset.AssetRisk{}, fmt.Errorf("PackageRisk: %w", err)
	}
	if r.Unmeasured() {
		return asset.AssetRisk{}, fmt.Errorf("PackageRisk: %w (%s)", errPackagesUnjudged, strings.Join(r.LowerBounds(), ", "))
	}
	// A rollup with packages it could not judge is a floor: a KEV on an
	// unmatched package could sit above its max score.
	return asset.AssetRisk{Count: r.Total, MaxScore: r.MaxScore, Band: r.MaxScoreBand, IncludesPackages: true, Unscored: r.Unscored,
		LowerBound: r.LowerBounds()}, nil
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

func (a assetRankAdapter) RankResources(ctx context.Context, sel asset.RiskSelect, scope asset.RankScope, by asset.RankedSort, limit int) ([]asset.RankedRisk, error) {
	typesIn, typesNotIn := scope.TypesFor(sel)
	in, err := a.f.RankResources(ctx, finding.RankSelect{
		KEV: sel.KEV, MustFix: sel.MustFix, Band: sel.Band, MinScore: sel.MinScore,
		ByCount: by == asset.RankByFindings, TypesIn: typesIn, TypesNotIn: typesNotIn, Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("RankResources: %w", err)
	}
	out := make([]asset.RankedRisk, len(in))
	for i, rr := range in {
		out[i] = asset.RankedRisk{
			ResourceID: rr.ResourceID,
			AssetRisk:  assetRiskOf(rr.Risk),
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
