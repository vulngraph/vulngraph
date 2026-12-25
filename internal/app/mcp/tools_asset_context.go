package mcp

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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
const reachableRestHint = "the rest are read with run_cypher (a variable-length MATCH from this asset's id, filtered by label or max_score) " +
	"or, for a resource under investigation, investigate_resource"

// blastSection walks one asset's blast radius and sets the blast_radius_*
// keys of out, as get_asset_context shows them. graph_query answers a
// blast-radius question with it too, so the two tools cannot disagree on an
// asset's reach. measured is false when out says why the radius is unknown.
func (h *Handler) blastSection(ctx context.Context, id string, out map[string]any) (br asset.BlastRadius, measured bool) {
	if scopeAccounts(ctx) != nil {
		// The walk crosses accounts and lists what it reaches.
		out["blast_radius_known"], out["blast_radius_reason"] = false,
			"not measured: the blast-radius walk is not limited to this credential's accounts; use run_cypher, which is"
		return asset.BlastRadius{}, false
	}
	br, err := h.assets.BlastRadius(ctx, id, graphschema.BlastDepthBySeed)
	if reason := asset.BlastUnmeasuredReason(err); reason != "" {
		out["blast_radius_known"], out["blast_radius_reason"] = false, reason
		return asset.BlastRadius{}, false
	}
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", id).Msg("mcp: blast radius unavailable")
		out["blast_radius_known"], out["blast_radius_reason"] = false, "the blast-radius walk failed"
		return asset.BlastRadius{}, false
	}
	out["blast_radius_known"] = true
	out["blast_radius"] = len(assetctx.ReachableFrom(br, id))
	out["blast_radius_truncated"] = br.Truncated
	out["blast_radius_depth"] = br.MaxDepth
	assetctx.SetBlastLowerBound(out, br)
	return br, true
}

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

// WithAssetPackageRisk rolls an image's package findings into the asset
// block's risk, as GET /api/assets/{id} does. Without it an image's risk_known
// is false.
func (h *Handler) WithAssetPackageRisk(p asset.PackageRiskReader) *Handler {
	h.assetPackageRisk = p
	return h
}

// WithAssetAdvisoryChecks says in the asset block whether a package, or a
// repository's packages, were checked against advisories yet, as GET
// /api/assets/{id} does. Without it advisory_check is absent.
func (h *Handler) WithAssetAdvisoryChecks(r asset.AdvisoryCheckReader) *Handler {
	h.assetAdvisories = r
	return h
}

// assetDetail is the asset block of get_asset_context: GET /api/assets/{id}
// (asset.NewDetailResponse, whose risk_known says whether its finding risk was
// read), plus its first observation (null when unknown).
type assetDetail struct {
	asset.AssetResponse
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
	risk = asset.FoldPackageRisk(ctx, h.assetPackageRisk, a, risk, riskKnown)
	resp := asset.ApplyAdvisoryCheck(ctx, h.assetAdvisories, a, asset.NewDetailResponse(a, risk, riskKnown, owner, tier))
	return assetDetail{AssetResponse: resp, FirstDiscoveredAt: first}
}
