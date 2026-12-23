package mcp

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// get_asset_context's embedded lists are bounded so one asset's context fits
// under maxResultBytes: a container image reaches every package it runs.
const (
	// maxContextReachable bounds the reachable list; blast_radius counts them all.
	maxContextReachable = 25
	// maxContextLocationImages bounds the images in the locations block; its
	// truncated flag says when more exist. maxContextRunningShown bounds the
	// workloads listed per image; running_count counts them all.
	maxContextLocationImages = 10
	maxContextRunningShown   = 3
)

// reachableRestHint says where to read the reachable assets the bounded list left out.
const reachableRestHint = "the rest are read with run_cypher (a variable-length MATCH from this asset's id, filtered by label or risk_score) " +
	"or, for a resource under investigation, investigate_resource"

// AssetDetailSource reads what the single-asset read adds to an asset: its
// resolved owner and its internet exposure tier. *asset.Service implements it.
type AssetDetailSource interface {
	ResolveOwner(ctx context.Context, a asset.Asset, tagKeys []string) (asset.Ownership, error)
	ExposureTier(ctx context.Context, a asset.Asset) (string, error)
}

// AssetRiskReader reads the finding risk of resources. The asset API's risk
// provider implements it.
type AssetRiskReader interface {
	RiskByResource(ctx context.Context, ids []string) (map[string]asset.AssetRisk, error)
}

// WithAssetDetail sets the sources get_asset_context's asset block reads beside
// the inventory row, as GET /api/assets/{id} does. Without them the block has
// no owner and no exposure_tier, and risk_known is false.
func (h *Handler) WithAssetDetail(d AssetDetailSource, r AssetRiskReader) *Handler {
	h.assetDetails, h.assetRisk = d, r
	return h
}

// assetDetail is the asset block of get_asset_context: GET /api/assets/{id}
// (asset.NewDetailResponse), plus whether its finding risk was read and its
// first observation (null when unknown).
type assetDetail struct {
	asset.AssetResponse
	// RiskKnown is false when the finding risk could not be read:
	// finding_count, max_score and risk_band are then unmeasured, never 0.
	RiskKnown         bool       `json:"risk_known"`
	FirstDiscoveredAt *time.Time `json:"first_discovered_at"`
}

// assetDetail builds the asset block. An account-limited caller gets no owner:
// resolution reads repositories, which belong to no account (as fix_location).
func (h *Handler) assetDetail(ctx context.Context, a asset.Asset) assetDetail {
	var risk asset.AssetRisk
	riskKnown := false
	if h.assetRisk != nil {
		byID, err := h.assetRisk.RiskByResource(ctx, []string{a.ID})
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("mcp: get_asset_context risk unavailable")
		} else {
			risk, riskKnown = byID[a.ID], true
		}
	}
	var owner *asset.Ownership
	tier := ""
	if h.assetDetails != nil {
		if _, scoped := estatescope.From(ctx); !scoped {
			o, err := h.assetDetails.ResolveOwner(ctx, a, h.ownerTags)
			if err != nil {
				log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("mcp: get_asset_context owner unavailable")
			} else {
				owner = &o
			}
		}
		var err error
		if tier, err = h.assetDetails.ExposureTier(ctx, a); err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("mcp: get_asset_context exposure tier unavailable")
		}
	}
	var first *time.Time
	if !a.FirstDiscoveredAt.IsZero() && a.FirstDiscoveredAt.Year() > 2000 {
		first = &a.FirstDiscoveredAt
	}
	return assetDetail{AssetResponse: asset.NewDetailResponse(a, risk, owner, tier), RiskKnown: riskKnown, FirstDiscoveredAt: first}
}

// reachableAsset is one entry of the reachable list: enough to name the asset
// and ask get_asset_context for the rest.
type reachableAsset struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Type      string `json:"type,omitempty"`
	Provider  string `json:"provider,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	RiskScore uint8  `json:"risk_score"`
}

// boundReachable returns the highest-risk reachable assets, at most
// maxContextReachable, and whether any were left out. The walk order breaks ties.
func boundReachable(reachable []asset.Asset) ([]reachableAsset, bool) {
	sorted := slices.Clone(reachable)
	slices.SortStableFunc(sorted, func(a, b asset.Asset) int { return cmp.Compare(b.RiskScore, a.RiskScore) })
	shown := sorted[:min(len(sorted), maxContextReachable)]
	out := make([]reachableAsset, len(shown))
	for i, a := range shown {
		out[i] = reachableAsset{ID: a.ID, Name: a.Name, Type: a.Type, Provider: string(a.Provider), AccountID: a.AccountID, RiskScore: a.RiskScore}
	}
	return out, len(reachable) > len(shown)
}
