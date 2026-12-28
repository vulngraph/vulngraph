package mcp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// AssetLister serves the Assets page list. *asset.Lister implements it.
type AssetLister interface {
	Page(ctx context.Context, req asset.ListRequest) (asset.Page, error)
	Footprint(ctx context.Context, a asset.Asset) (asset.Footprint, error)
}

var listAssetsArgs = listArgs{
	strs: []string{"query", "kind", "type", "provider", "owner", "environment", "exposure", "risk_band",
		"seen_within", "running", "sort", "cursor"},
	bools: []string{"kev", "must_fix"},
	ints:  []string{"min_risk"},
}

// listAssetsArrays are the arguments that take several values, as the page's
// multi-select chips do.
var listAssetsArrays = []string{"account_id", "region", "tag"}

// WithAssetList registers list_assets, the Assets page as a tool, and adds
// the "installed_in" footprint to get_asset_context for a package or image.
func (h *Handler) WithAssetList(l AssetLister) *Handler {
	h.assetList = l
	h.register(tool{
		Name:        "list_assets",
		Annotations: annRead,
		pages:       "items",
		Description: "The Assets page: list assets with its search, filters and sorts, one page at a time (pass next_cursor back as cursor). " +
			"query matches by shape: an IP (private or public, including Elastic IPs), a CIDR such as 10.1.0.0/16 (assets with an address in it), an ARN or AWS id (i-…, sg-…), " +
			"an image digest or repo:tag, a package name@version, a repository org/name, a DNS name, or free text; each row's matched_on says what it matched. " +
			"kind is resource (cloud and cluster resources), code (repositories), software (packages and container images) or identity. " +
			"Each row carries its finding risk (max_score is its WORST finding's score; finding_count beside it), why (the worst finding, KEV, must-fix class and reason), owner (with source), environment, account_name, exposure_tier (confirmed or possible; absent is no claim, not 'none'), " +
			"and for a package or image a footprint: images, hosts and repos it is in, running yes/no/unknown with running_why, and the top locations. " +
			"risk_known false means that risk was NOT MEASURED, and finding_count, max_score and risk_band are then sent as 0 and mean nothing: on a container image always, since its findings sit on the packages it ships (risk_unknown_reason; read get_asset_context, whose package_findings rolls them up; own_finding_count is the image's own findings, the count it is ranked by, which does not include its packages), and on any asset whose open findings are all unscored yet (risk_unknown_reason says so). " +
			"advisory_check_unread true (a package or github_repo row) means the row's risk_known covers its findings only: whether it or its SBOM packages were checked against advisories is read by get_asset_context (advisory_check), whose risk_known is false when they were not, so a row's 0 findings is not clean until that says checked. " +
			"known false on a footprint, owner_known false and why_known false mean NOT READ, never zero or none. Binary packages of one source package and version are one row (group, members), with issues deduplicated by CVE. " +
			"sort=risk or findings, and kev, must_fix, risk_band and min_risk, are cut from the top 2000 resources with findings of the type, else the kind, asked for (estate-wide with neither); the other filters narrow within those, and rank_truncated says the ranking stopped there (always true for an account-limited credential), and rank_unranked_types names the types the ranking and those filters cannot place by their risk (container images: kev, must_fix and min_risk do not select an image by the findings its packages carry, and risk_band never selects one, since the band of its own worst finding is not its band). sort=risk or findings without those finding filters then lists every other matching asset: for risk by the risk score each row shows (graph_base_score), highest first, then by id, assets with no score at all last, ending 10,000 assets past the ranking with tail_truncated and tail_truncated_reason, never as a complete list (a cursor into it is cursor_stale once a sweep republishes or the ranking changes); for findings newest first. " +
			"environment and owner are decided per asset, so they filter a bounded scan of rows in the page order: scan_partial true (with scan_partial_note) says the scan stopped before the page filled, so a SHORT OR EMPTY page with a next_cursor is not the end and not 'no matches': keep paging until next_cursor is absent. " +
			"An account-limited credential gets only its accounts' assets, and no owners or footprints (both cross accounts). " +
			"metadata_omitted maps an asset id to the metadata keys left out of its row because its metadata was over the per-row budget (largest values first); get_asset_context has a larger budget. " +
			"collection_gap (on a Kubernetes type, or provider kubernetes) names the managed clusters no Kubernetes connector reads inside: their assets were never collected, so an empty or short list is not a count.",
		InputSchema: objSchema(map[string]any{
			"query":       strProp("optional search: IP, CIDR, ARN, instance id, image digest or repo:tag, name@version, org/name, DNS name or free text"),
			"kind":        strProp("optional: resource, code, software or identity"),
			"type":        strProp("optional: one asset type (ec2_instance, package, ...); an unknown type is refused with the known ones"),
			"provider":    strProp("optional: aws, gcp, azure, github, kubernetes, oci, cloudflare, okta, google, or 'unattributed' for assets tied to no cloud account (packages found in scanned images); any other value is refused"),
			"account_id":  strListProp("optional: cloud account ids, any of"),
			"region":      strListProp("optional: regions, any of"),
			"tag":         strListProp("optional: tags, all of; each key=value, or key alone for any value (e.g. team=payments)"),
			"owner":       strProp("optional: the resolved owner team (owner tag, else CODEOWNERS, else the declaring repository), matched across the team's alias group (Settings → Ownership) and without an email domain"),
			"environment": strProp("optional: prod, staging, dev or unknown"),
			"exposure":    strProp("optional: confirmed, possible or any (internet exposure claim)"),
			"kev":         boolProp("optional, true only: only assets with an open known-exploited (KEV) finding; false is refused, never 'not KEV': omit it"),
			"must_fix":    boolProp("optional, true only: only assets with an open must-fix finding; false is refused, never 'not must-fix': omit it"),
			"risk_band":   strProp("optional: page, high, pipeline or monitor: the score band of the worst finding"),
			"min_risk":    intProp("optional: only assets whose worst finding scores at least this (0-100)"),
			"seen_within": strProp("optional: last seen within a window, e.g. 24h, 7d, 30d"),
			"running":     strProp("optional, packages and images: yes, no or unknown"),
			"sort":        strProp("optional: last_seen (default), name, risk or findings"),
			"limit":       intProp("max rows (1-100, default 25; outside that is refused)"),
			"cursor":      strProp("next_cursor of the previous page"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			vals, err := listAssetsArgs.query(args)
			if err != nil {
				return nil, fmt.Errorf("list_assets: %w", err)
			}
			if err := assetEnums(args); err != nil {
				return nil, fmt.Errorf("list_assets: %w", err)
			}
			if err := arrayArgs(args, vals, listAssetsArrays); err != nil {
				return nil, fmt.Errorf("list_assets: %w", err)
			}
			vals.Set("q", vals.Get("query"))
			vals.Del("query")
			req, err := asset.ParseListRequest(vals)
			if err != nil {
				return nil, fmt.Errorf("list_assets: %w: %s", errInvalidParams, err)
			}
			if req.Limit, err = limitArg(args, 25, 100); err != nil {
				return nil, fmt.Errorf("list_assets: %w", err)
			}
			scoped := scopeAccounts(ctx)
			req.AccountIn = scoped
			page, err := l.Page(ctx, req)
			if err != nil {
				if problem := asset.ListProblem(err); errs.HTTPStatus(problem) < http.StatusInternalServerError {
					return nil, fmt.Errorf("list_assets: %w: %s", errInvalidParams, problem)
				}
				return nil, fmt.Errorf("list_assets: %w", err)
			}
			resp := asset.NewListResponse(page, req)
			if scoped != nil {
				resp.RankWindow = nil
				withholdCrossAccount(resp.Items)
			}
			out := assetPage{AssetListResponse: resp, MetadataOmitted: map[string][]string{}}
			if resp.ScanPartial {
				out.ScanPartialNote = scanPartialNote
			}
			if asset.IsKubernetesType(req.Type) || req.Provider == "kubernetes" {
				out.CollectionGap = h.kubernetesCollectionGap(ctx)
			}
			trimRows(out.Items, out.MetadataOmitted)
			return out, nil
		},
	})
	return h
}

// assetEnums refuses a type or provider no asset can carry.
func assetEnums(args map[string]any) error {
	if err := enumArg(args, "type", asset.KnownTypes()); err != nil {
		return err
	}
	return enumArg(args, "provider", asset.KnownProviders)
}

// withholdCrossAccount drops what an account-limited caller may not see on
// list rows: owners (resolved from repositories, which belong to no
// account) and footprints (a package's locations span every account).
func withholdCrossAccount(rows []asset.AssetRowResponse) {
	for i := range rows {
		rows[i].Owner, rows[i].OwnerKnown = nil, false
		if rows[i].Footprint != nil {
			rows[i].Footprint = &asset.FootprintResponse{
				Known: false, UnknownReason: "not shown to an account-limited credential: install locations span every account",
				Running: string(asset.RunningUnknown), Top: []asset.LocationResponse{},
			}
		}
		withholdCrossAccount(rows[i].Members)
	}
}

// addFootprint puts the list row's "installed in" summary on
// get_asset_context for a package or container image.
func (h *Handler) addFootprint(ctx context.Context, out map[string]any, a asset.Asset) {
	if h.assetList == nil || (a.Type != "package" && a.Type != "container_image") {
		return
	}
	if scopeAccounts(ctx) != nil {
		out["installed_in"] = map[string]any{"known": false, "unknown_reason": "not shown to an account-limited credential: install locations span every account"}
		return
	}
	fp, err := h.assetList.Footprint(ctx, a)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("mcp: get_asset_context footprint unavailable")
		out["installed_in"] = map[string]any{"known": false, "unknown_reason": "where this asset is installed could not be read"}
		return
	}
	out["installed_in"] = asset.NewFootprintResponse(fp)
}

// arrayArgs copies array arguments of strings into vals as repeated values.
func arrayArgs(args map[string]any, vals url.Values, keys []string) error {
	for _, k := range keys {
		switch v := args[k].(type) {
		case nil:
		case string:
			vals.Add(k, v)
		case []any:
			for _, e := range v {
				s, ok := e.(string)
				if !ok {
					return fmt.Errorf("%w: %s must be an array of strings", errInvalidParams, k)
				}
				vals.Add(k, s)
			}
		default:
			return fmt.Errorf("%w: %s must be an array of strings", errInvalidParams, k)
		}
	}
	return nil
}
