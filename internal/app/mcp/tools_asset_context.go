package mcp

import (
	"context"
	"errors"
	"fmt"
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
	br, err := h.walkBlast(ctx, id)
	if reason := asset.BlastUnmeasuredReason(err); reason != "" {
		out["blast_radius_known"], out["blast_radius_reason"] = false, reason
		return asset.BlastRadius{}, false
	}
	if errors.Is(err, errBlastSeedUnread) {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", id).Msg("mcp: blast seed unread")
		out["blast_radius_known"], out["blast_radius_reason"] = false, errBlastSeedUnread.Error()
		return asset.BlastRadius{}, false
	}
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", id).Msg("mcp: blast radius unavailable")
		out["blast_radius_known"], out["blast_radius_reason"] = false, "the blast-radius walk failed"
		return asset.BlastRadius{}, false
	}
	out["blast_radius_known"] = true
	out["blast_radius"] = br.ReachableCount()
	out["blast_radius_truncated"] = br.Truncated
	out["blast_radius_depth"] = br.MaxDepth
	assetctx.SetBlastLowerBound(out, br)
	return br, true
}

// errBlastSeedUnread: the seed's row could not be read, so whether it is a
// workload walked through its pods is unknown, and so is its blast radius.
var errBlastSeedUnread = errors.New("the asset's inventory row could not be read, so its blast radius is unmeasured")

// walkBlast is the attack walk from id. A workload controller's is the reach
// of its pods, as the asset page and investigate_resource take it: the
// controller row has no identity of its own, so walked as itself it is a sink.
func (h *Handler) walkBlast(ctx context.Context, id string) (asset.BlastRadius, error) {
	if h.workloads != nil {
		seed, err := h.assets.GetInventory(ctx, id)
		switch {
		case errors.Is(err, asset.ErrNotFound):
			// Not in the inventory: the walk below says so.
		case err != nil:
			return asset.BlastRadius{}, fmt.Errorf("walkBlast: %w: %w", errBlastSeedUnread, err)
		default:
			br, _, ok, err := h.workloads.WorkloadReach(ctx, seed, graphschema.BlastDepthFor("k8s_pod"), asset.DirAttack)
			if err != nil {
				return asset.BlastRadius{}, fmt.Errorf("walkBlast: %w", err)
			}
			if ok {
				return br, nil
			}
		}
	}
	br, err := h.assets.BlastRadius(ctx, id, graphschema.BlastDepthBySeed)
	if err != nil {
		return br, fmt.Errorf("walkBlast: %w", err)
	}
	return br, nil
}

// WithWorkloadReach makes a workload's blast radius the reach of its pods.
func (h *Handler) WithWorkloadReach(w asset.WorkloadReacher) *Handler {
	h.workloads = w
	return h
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
	return assetDetail{AssetResponse: asset.NewDetailResponse(a, risk, riskKnown, owner, tier), FirstDiscoveredAt: first}
}
