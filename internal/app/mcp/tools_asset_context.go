package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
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

// A nil selection means the original, unfiltered response. A non-nil empty
// selection intentionally retains only the asset and top-level honesty flags.
func assetContextSections(args map[string]any) (map[string]bool, error) {
	raw, present := args["sections"]
	if !present {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: sections must be an array of section names", errInvalidParams)
	}
	sections := map[string]bool{}
	for _, item := range items {
		name, ok := item.(string)
		if !ok || !slices.Contains([]string{"asset", "fix_location", "knowledge", "blast", "findings", "workload", "changes"}, name) {
			return nil, fmt.Errorf("%w: sections must contain only asset, fix_location, knowledge, blast, findings, workload or changes", errInvalidParams)
		}
		sections[name] = true
	}
	return sections, nil
}

func filterAssetContext(out map[string]any, sections map[string]bool) map[string]any {
	if sections == nil {
		return out
	}
	for k := range out {
		keep := k == "asset" || k == "honesty" || k == "known" || strings.HasSuffix(k, "_known") || strings.HasSuffix(k, "_reason") || strings.HasSuffix(k, "_reasons") || strings.HasSuffix(k, "_truncated") || strings.HasSuffix(k, "_lower_bound") || strings.HasSuffix(k, "_complete")
		switch {
		case k == "fix_location" || k == "knowledge":
			keep = keep || sections[k]
		case strings.HasPrefix(k, "blast_") || strings.HasPrefix(k, "reachable"):
			keep = keep || sections["blast"]
		case k == "package_findings" || k == "code_fix_precedents":
			keep = keep || sections["findings"]
		case k == "locations" || k == "installed_in" || strings.HasPrefix(k, "kubernetes_coverage"):
			keep = keep || sections["workload"]
		case strings.HasPrefix(k, "changes"):
			keep = keep || sections["changes"]
		}
		if !keep {
			delete(out, k)
		}
	}
	return out
}

// blastSection walks one asset's blast radius and sets the blast_radius_*
// keys of out, as get_asset_context shows them. graph_query answers a
// blast-radius question with it too, so the two tools cannot disagree on an
// asset's reach. measured is false when out says why the radius is unknown.
func (h *Handler) blastSection(ctx context.Context, id string, out map[string]any) (br asset.BlastRadius, measured bool) {
	return h.blastSectionDir(ctx, id, out, asset.DirAttack)
}

// blastSectionDir is blastSection over the walk in dir: the attacker walk
// every tool counts, or the asset page's structural walks (in is its Reached
// by). Any walk but the attacker's says which it is in blast_direction.
func (h *Handler) blastSectionDir(ctx context.Context, id string, out map[string]any, dir asset.Direction) (br asset.BlastRadius, measured bool) {
	if dir != asset.DirAttack {
		out["blast_direction"] = string(dir)
	}
	if scopeAccounts(ctx) != nil {
		// The walk crosses accounts and lists what it reaches.
		out["blast_radius_known"], out["blast_radius_reason"] = false,
			"not measured: the blast-radius walk is not limited to this credential's accounts; use run_cypher, which is"
		return asset.BlastRadius{}, false
	}
	var err error
	switch {
	case dir == asset.DirAttack:
		br, err = h.walkBlast(ctx, id)
	case h.assetPage == nil:
		out["blast_radius_known"], out["blast_radius_reason"] = false, "not measured: this server does not serve the "+string(dir)+" walk"
		return asset.BlastRadius{}, false
	default:
		br, err = h.assetPage.BlastRadiusDir(ctx, id, graphschema.BlastDepthBySeed, dir)
	}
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

// maxContextChanges bounds the change history, as GET /api/assets/{id}/changes does.
const maxContextChanges = 100

// blastDirections are the walks get_asset_context's direction picks.
var blastDirections = []string{string(asset.DirAttack), string(asset.DirIn), string(asset.DirOut), string(asset.DirBoth)}

// assetPageDescription is what get_asset_context's direction and
// include_changes add.
const assetPageDescription = "direction picks the walk blast_radius and reachable read (blast_direction names it when it is not attack): " +
	"attack (default) is attacker movement, the walk every tool counts; in is what reaches this asset, as the asset page's Reached by shows " +
	"(on a cloud resource blast_radius_lower_bound is then true, since access through an identity policy grant is not modelled: 0 is never 'nobody reaches it'); " +
	"out and both are the page's structural walks (a Kubernetes workload is not walked through its pods); from an asset whose reach is more than its recorded edges (a bucket, a secret, an image, a workload controller) they are a lower bound, never a measured 0. " +
	"include_changes true adds changes, the asset's field changes newest first (field, old_value, new_value, changed_at; at most " +
	"100, as the asset page's Change history), and changes_known false means they were NOT READ, never 'no changes'. " +
	"first_recorded true marks a tag or metadata key no earlier sync recorded, or a name replacing a collector placeholder: no name, the bare id an AWS EC2-family resource is named by until it has a Name tag, the fs- id an EFS or FSx file system is named by, or an AWS account aws:<number> named by its number: it may be newly collected, so it is not a change to the resource. A GitHub repository setting a cut-short sync did not read is not logged as removed, and its next read is diffed against the value last read. " +
	"changes_complete false means a sweep's changes were NOT RECORDED (a history_gap row, whose new_value says why): rows older than it may no longer be current, so read the asset's live metadata, not the history, for its present state."

// AssetPageReader reads what the asset page shows beside the attacker walk:
// a walk in another direction and the change history. *asset.Service
// implements it.
type AssetPageReader interface {
	BlastRadiusDir(ctx context.Context, seedID string, maxDepth int, dir asset.Direction) (asset.BlastRadius, error)
	ChangeLog(ctx context.Context, assetID string, limit int) ([]asset.FieldChange, error)
}

// WithAssetPage sets the reader of get_asset_context's direction and
// include_changes. Without it only the attacker walk is served and changes
// are not read.
func (h *Handler) WithAssetPage(r AssetPageReader) *Handler {
	h.assetPage = r
	return h
}

// blastDirectionArg reads get_asset_context's direction; attack when absent.
func blastDirectionArg(args map[string]any) (asset.Direction, error) {
	raw, err := optionalString(args, "direction")
	if err != nil || raw == "" {
		return asset.DirAttack, err
	}
	for _, d := range blastDirections {
		if raw == d {
			return asset.Direction(raw), nil
		}
	}
	return "", fmt.Errorf("%w: direction must be one of %s", errInvalidParams, strings.Join(blastDirections, ", "))
}

// assetChange is one change history row, as GET /api/assets/{id}/changes.
type assetChange struct {
	Field         string `json:"field"`
	OldValue      string `json:"old_value"`
	NewValue      string `json:"new_value"`
	ChangedAt     string `json:"changed_at"`
	FirstRecorded bool   `json:"first_recorded,omitempty"`
}

// addChanges sets changes and changes_known on out. A failed read is not
// "no changes".
func (h *Handler) addChanges(ctx context.Context, out map[string]any, id string) {
	if h.assetPage == nil {
		out["changes_known"] = false
		return
	}
	rows, err := h.assetPage.ChangeLog(ctx, id, maxContextChanges)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", id).Msg("mcp: asset change history unavailable")
		out["changes_known"] = false
		return
	}
	changes := make([]assetChange, len(rows))
	for i, c := range rows {
		changes[i] = assetChange{Field: c.Field, OldValue: c.OldValue, NewValue: c.NewValue, ChangedAt: c.ChangedAt.UTC().Format(time.RFC3339),
			FirstRecorded: asset.FirstRecorded(c)}
	}
	out["changes_known"], out["changes"], out["changes_complete"] = true, changes, asset.HistoryComplete(rows)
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
// resolved owner and its internet exposure tier, with why an unknown tier is
// unknown. *asset.Service implements it.
type AssetDetailSource interface {
	ResolveOwner(ctx context.Context, a asset.Asset, tagKeys []string) (asset.Ownership, error)
	ExposureAssess(ctx context.Context, a asset.Asset) (string, asset.ExposureUnknown, error)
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

// WithAssetInternetReach serves the graph's internet reach in the asset block
// (internet_reach), as GET /api/assets/{id} does. Without it the reach is
// not_measured: no graph engine is connected.
func (h *Handler) WithAssetInternetReach(r asset.ReachReader) *Handler {
	h.assetReach = r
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
	// MetadataOmitted names the metadata keys left out to keep the asset
	// readable under the response cap (trimMetadata).
	MetadataOmitted []string `json:"metadata_omitted,omitempty"`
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
	var why asset.ExposureUnknown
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
		if tier, why, err = h.assetDetails.ExposureAssess(ctx, a); err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("mcp: get_asset_context exposure tier unavailable")
		}
	}
	var first *time.Time
	if !a.FirstDiscoveredAt.IsZero() && a.FirstDiscoveredAt.Year() > 2000 {
		first = &a.FirstDiscoveredAt
	}
	ownRisk := risk
	risk = asset.FoldPackageRisk(ctx, h.assetPackageRisk, a, risk, riskKnown)
	resp := asset.ApplyAdvisoryCheck(ctx, h.assetAdvisories, a, asset.NewDetailResponse(a, risk, riskKnown, owner, tier, why))
	resp = asset.WithOwnFindings(resp, a, ownRisk, riskKnown)
	resp.InternetReach = asset.ReadInternetReach(ctx, h.assetReach, a.ID)
	out := assetDetail{AssetResponse: resp, FirstDiscoveredAt: first}
	out.Metadata, out.MetadataOmitted = trimMetadata(out.Metadata, detailMetadataBudget)
	return out
}
