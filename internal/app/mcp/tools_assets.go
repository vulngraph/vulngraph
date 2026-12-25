package mcp

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// AssetSummarizer counts the inventory. *asset.Service implements it.
type AssetSummarizer interface {
	Summary(ctx context.Context) (asset.Summary, error)
}

var searchAssetsArgs = listArgs{
	strs:  []string{"type", "provider", "region", "account_id", "cursor"},
	bools: []string{"exposed"},
	ints:  []string{"min_score"},
}

func (h *Handler) registerSearchAssets(assets AssetReader) {
	h.register(tool{
		Name:        "search_assets",
		Annotations: annRead,
		pages:       "assets",
		Description: "Search for assets by any identifier: IP address, CIDR range (10.1.0.0/16), hostname, EC2 instance ID, ARN, image digest, package name@version, repository org/name, or free text, " +
			"with the filters of the Assets page. Returns matching assets, one page at a time: " +
			"pass next_cursor back as cursor for the next page (absent on the last page). " +
			"Rows carry no finding counts or finding risk; use list_findings with resource_id or get_asset_context for those. " +
			"graph_base_score is only the graph's base score (80 for an open critical finding, 60 for high, a CIEM privilege-escalation score, otherwise 0): a 0 is not \"no risk\". " +
			"Use when you need to find what asset an IP or identifier belongs to.",
		InputSchema: objSchema(map[string]any{
			"query":      strProp("search query: IP, hostname, ARN, instance ID, or free text"),
			"type":       strProp("optional: filter by asset type (ec2_instance, s3_bucket, iam_role, etc.); an unknown type is refused with the known ones"),
			"provider":   strProp("optional: filter by provider (aws, gcp, azure, github, kubernetes, oci, cloudflare, okta, google), or 'unattributed' for assets with no provider (packages found in scanned container images); any other value is refused"),
			"region":     strProp("optional: filter by region"),
			"account_id": strProp("optional: filter by cloud account id"),
			"exposed":    boolProp("optional: only assets exposed to the internet"),
			"min_score":  intProp("optional: only assets with a graph_base_score of at least this (60 = an open high or critical finding)"),
			"limit":      intProp("max results to return (default 10, max 50)"),
			"cursor":     strProp("next_cursor of the previous page"),
		}, "query"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			q, _ := args["query"].(string)
			if q == "" {
				return nil, fmt.Errorf("search_assets: %w: query is required", errInvalidParams)
			}
			vals, err := searchAssetsArgs.query(args)
			if err != nil {
				return nil, fmt.Errorf("search_assets: %w", err)
			}
			if err := assetEnums(args); err != nil {
				return nil, fmt.Errorf("search_assets: %w", err)
			}
			f, err := asset.ParseListFilter(vals)
			if err != nil {
				return nil, fmt.Errorf("search_assets: %w: %s", errInvalidParams, err)
			}
			requested, err := optionalInt(args, "limit")
			if err != nil {
				return nil, fmt.Errorf("search_assets: %w", err)
			}
			if f.Term, err = asset.ParseSearch(q); err != nil {
				return nil, fmt.Errorf("search_assets: %w: %s", errInvalidParams, err)
			}
			f.Limit = clamp(requested, 10, 1, 50)
			f.AccountIn = scopeAccounts(ctx)
			results, err := assets.List(ctx, f)
			if errors.Is(err, asset.ErrBadCursor) {
				return nil, fmt.Errorf("search_assets: %w: invalid cursor", errInvalidParams)
			}
			if err != nil {
				return nil, fmt.Errorf("search_assets: %w", err)
			}
			// Return a lightweight summary view.
			out := make([]map[string]any, 0, len(results))
			for _, a := range results {
				out = append(out, map[string]any{
					"id":               a.ID,
					"name":             a.Name,
					"type":             a.Type,
					"provider":         a.Provider,
					"region":           a.Region,
					"account_id":       a.AccountID,
					"graph_base_score": a.RiskScore,
					"public_ip":        a.PublicIP,
					"private_ip":       a.PrivateIP,
				})
			}
			page := map[string]any{"assets": out, "count": len(out)}
			if len(results) == f.Limit {
				page["next_cursor"] = asset.EncodeCursor(results[len(results)-1])
			}
			return page, nil
		},
	})
}

// WithAssetSummary registers the read-only get_asset_summary tool.
func (h *Handler) WithAssetSummary(s AssetSummarizer) *Handler {
	h.assetSummary = s
	h.register(tool{
		Name:        "get_asset_summary",
		Annotations: annRead,
		Description: "The inventory counts the Assets page shows: total assets, by provider and by type. " +
			"Provider 'unattributed' is assets with no provider of their own (packages found in scanned container images; each location names its image's provider). " +
			"Not available to a credential limited to some accounts: the counts cover the whole estate. " +
			"facets true adds facets, GET /api/assets/facets: the Assets page's filter counts (by kind, type, provider, region, account, tag key and owner; " +
			"a list with known false was NOT READ and truncated true is a prefix).",
		InputSchema: objSchema(map[string]any{
			"facets": boolProp("also return the Assets page's filter counts"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			withFacets, err := optionalBool(args, "facets")
			if err != nil {
				return nil, fmt.Errorf("get_asset_summary: %w", err)
			}
			sum, err := s.Summary(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_asset_summary: %w", err)
			}
			if !withFacets {
				return asset.NewSummaryResponse(sum), nil
			}
			if h.assetFacets == nil {
				return nil, fmt.Errorf("get_asset_summary: %w: facets are not served here", errInvalidParams)
			}
			f, err := h.assetFacets.Facets(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_asset_summary: facets: %w", err)
			}
			return map[string]any{"summary": asset.NewSummaryResponse(sum), "facets": asset.NewFacetsResponse(f)}, nil
		},
	})
	return h
}
