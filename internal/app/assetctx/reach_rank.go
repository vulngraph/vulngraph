package assetctx

import (
	"cmp"
	"context"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// RiskReader reads the finding rollup of resources, the one measure of an
// asset's risk (asset.AssetRisk). The asset API's risk provider implements it.
type RiskReader interface {
	RiskByResource(ctx context.Context, ids []string) (map[string]asset.AssetRisk, error)
}

// ReachableRow is one reachable asset in a blast-radius list. MaxScore is its
// worst open finding score; it is absent when the rollup was not read, which
// is never a score of 0.
type ReachableRow struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Type      string `json:"type,omitempty"`
	Provider  string `json:"provider,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	MaxScore  *uint8 `json:"max_score,omitempty"`
	// RiskUnknownReason says why max_score is absent beside a read rollup: a
	// container image's findings sit on its packages (asset.PackageRiskReason).
	RiskUnknownReason string `json:"risk_unknown_reason,omitempty"`
}

// RankReachable returns the reachable assets worst finding first, at most
// limit of them (all when limit is 0), whether their risk was read, and
// whether any were left out. When it was not read the list keeps the walk's
// order: the stored graph base score is not a risk, so nothing ranks by it.
func RankReachable(ctx context.Context, r RiskReader, reachable []asset.Asset, limit int) (rows []ReachableRow, riskKnown, cut bool) {
	var risk map[string]asset.AssetRisk
	if r != nil && len(reachable) > 0 {
		ids := make([]string, len(reachable))
		for i, a := range reachable {
			ids[i] = a.ID
		}
		var err error
		if risk, err = r.RiskByResource(ctx, ids); err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("assetctx: reachable assets' risk unavailable; listed unranked")
			risk = nil
		}
	}
	riskKnown = risk != nil || (r != nil && len(reachable) == 0)
	ordered := slices.Clone(reachable)
	if riskKnown {
		slices.SortStableFunc(ordered, func(a, b asset.Asset) int {
			return cmp.Compare(asset.RankScore(b, risk[b.ID]), asset.RankScore(a, risk[a.ID]))
		})
	}
	if limit > 0 && len(ordered) > limit {
		ordered, cut = ordered[:limit], true
	}
	rows = make([]ReachableRow, len(ordered))
	for i, a := range ordered {
		rows[i] = ReachableRow{ID: a.ID, Name: a.Name, Type: a.Type, Provider: string(a.Provider), AccountID: a.AccountID}
		switch {
		case riskKnown && asset.RiskUnmeasured(a, risk[a.ID]):
			rows[i].RiskUnknownReason = asset.RiskUnmeasuredReason(a, risk[a.ID])
		case riskKnown:
			score := risk[a.ID].MaxScore
			rows[i].MaxScore = &score
		}
	}
	return rows, riskKnown, cut
}
