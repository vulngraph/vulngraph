package mcp

// The Drift view over MCP: the same groups, filters and counts as the Drift
// page (GET /api/drift/view), and its mute rules.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// DriftViewer serves the Drift view and its mutes. *asset.DriftViewService implements it.
type DriftViewer interface {
	View(ctx context.Context, q asset.DriftViewQuery) (asset.DriftView, error)
	Mutes(ctx context.Context) ([]asset.DriftMute, error)
	CreateMute(ctx context.Context, m asset.DriftMute, by string, confirmExposure bool) (asset.DriftMute, error)
	PreviewMute(ctx context.Context, since time.Duration, m asset.DriftMute, inScope func(string) bool) (asset.DriftMutePreview, error)
	DeleteMute(ctx context.Context, id string) error
}

const (
	toolSummarizeDrift = "summarize_drift"
	toolListDriftMutes = "list_drift_mutes"
	toolMuteDrift      = "mute_drift"
	toolUnmuteDrift    = "unmute_drift"
)

// summarizeDriftArgs are summarize_drift's arguments, named as the REST
// view's query parameters so both parse with asset.ParseDriftViewQuery.
var summarizeDriftArgs = listArgs{
	strs:  []string{"since", "kind", "provider", "account", "region", "type", "q", "group", "view"},
	bools: []string{"has_findings", "exposed", "show_hidden"},
	ints:  []string{"offset", "limit"},
}

// WithDriftView registers summarize_drift and the drift mute tools.
func (h *Handler) WithDriftView(v DriftViewer) *Handler {
	h.driftView = v
	h.register(tool{
		Name:        toolSummarizeDrift,
		Annotations: annRead,
		Description: "The Drift page over MCP: inventory changes in a lookback window grouped by kind, asset type, provider, account, region and name pattern " +
			"(only generated characters are masked: digit and hex runs become #, e.g. vol-#, ip-#.us-east-#.compute.internal; names that differ in letters never share a row), worst group first, as GET /api/drift/view. since is rounded up to 1h, 6h, 24h, 72h, 168h or 720h (the response's since). " +
			"total is the exact number of changes matching the filters that no mute hides; hidden is how many matching changes a mute hides, never part of total; mute_hits splits hidden by rule. show_hidden lists the hidden ones too (each with hidden_by), and by_kind, facets, groups_total and events_total then count them. " +
			"by_kind and facets count every value with the other filters applied. complete false means a kind held more than window_ceiling changes or a read stopped early: every count is then a lower bound, never the total. " +
			"has_findings keeps changes whose findings were not read (findings_known false). A group's members (group) are exactly the changes its count counts. " +
			"A group's findings_count and max_score cover the members whose findings were read; findings_unknown and score_unknown count the others, so a non-zero unknown makes them lower bounds. " +
			"view flat lists events instead of groups; group (a key from a grouped read) lists that group's members. Page with offset and limit (groups_total / events_total say how many). " +
			"Filters: kind, provider, account, region and type (comma-separated, any of; (none) matches a change with no value, the facets' empty value, e.g. account (none) is the GitHub changes), has_findings, exposed (an exposure change or a public IP), q (substring of name, id, IPs, domain). " +
			"For a credential limited to some accounts, only changes of those accounts are counted.",
		InputSchema: objSchema(map[string]any{
			"since":        strProp("lookback as a Go duration, e.g. 24h or 168h (no d unit; default 24h, max 720h)"),
			"kind":         strProp("optional: new_asset, new_exposure, removed_exposure or changed"),
			"provider":     strProp("optional: comma-separated providers"),
			"account":      strProp("optional: comma-separated account ids; (none) for changes with no account"),
			"region":       strProp("optional: comma-separated regions"),
			"type":         strProp("optional: comma-separated asset types"),
			"q":            strProp("optional: substring of the name, id, IPs, domain or endpoint"),
			"has_findings": boolProp("only changes to assets with open findings"),
			"exposed":      boolProp("only exposure changes and assets with a public IP"),
			"show_hidden":  boolProp("include the changes a mute hides"),
			"view":         strProp("grouped (default) or flat"),
			"group":        strProp("a group key from a grouped read: list its members"),
			"offset":       intProp("rows to skip (default 0)"),
			"limit":        intProp(fmt.Sprintf("rows to return (1-%d, default %d)", asset.MaxDriftViewLimit, asset.DefaultDriftViewLimit)),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			vals, err := summarizeDriftArgs.query(args)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolSummarizeDrift, err)
			}
			if view := vals.Get("view"); view != "" && view != "grouped" && view != "flat" {
				return nil, fmt.Errorf("%s: %w: view must be grouped or flat", toolSummarizeDrift, errInvalidParams)
			}
			q, err := asset.ParseDriftViewQuery(vals)
			if err != nil {
				return nil, fmt.Errorf("%s: %w: %s", toolSummarizeDrift, errInvalidParams, err.Error())
			}
			q.InScope = scopeFilter(ctx)
			out, err := v.View(ctx, q)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolSummarizeDrift, err)
			}
			return asset.ToDriftViewResponse(out), nil
		},
	})
	h.register(tool{
		Name:        toolListDriftMutes,
		Annotations: annRead,
		Description: "The Drift view's unexpired mute rules, newest first (an expired rule is deleted, so it is not listed). A mute hides matching changes from the Drift view and summarize_drift only: " +
			"it never suppresses a finding, changes a score or an alert, and the view counts what it hides (summarize_drift mute_hits). Any signed-in role.",
		InputSchema: objSchema(map[string]any{}),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			ms, err := v.Mutes(ctx)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolListDriftMutes, err)
			}
			return asset.ToDriftMuteList(ms), nil
		},
	})
	h.register(tool{
		Name:        toolMuteDrift,
		Annotations: annWrite,
		Description: "Add a Drift view mute rule: hide changes of asset_type (required), optionally narrowed by kind, provider, account_id, region and at most one of: " +
			"name (an exact asset name: a summarize_drift group's mute_name), name_mask (a group's mute_mask: the names whose own mask is exactly that one, never a glob, so web# never covers webadmin) " +
			"or name_glob (a glob you type, * is any run). " +
			"A rule without a kind never hides a new exposure; a rule of kind new_exposure needs account_id and confirm_exposure true. " +
			"It hides from the Drift view only, never a finding, score or alert, and the view keeps counting what it hides. Every rule expires: expires_at (RFC 3339, within 365 days) defaults to 30 days. " +
			"dry_run true stores nothing and returns matches, how many of the 24h window's changes the rule would hide. Admin only.",
		InputSchema: objSchema(map[string]any{
			"asset_type":       strProp("the asset type to hide"),
			"kind":             strProp("optional: new_asset, new_exposure, removed_exposure or changed"),
			"provider":         strProp("optional provider"),
			"account_id":       strProp("optional account id"),
			"region":           strProp("optional region"),
			"name":             strProp("optional exact asset name (a group's mute_name)"),
			"name_mask":        strProp("optional name mask (a group's mute_mask), matched by equality"),
			"name_glob":        strProp("optional glob, * is any run"),
			"reason":           strProp("why these changes are routine"),
			"expires_at":       strProp("optional RFC 3339 time the rule stops hiding (default 30 days, at most 365)"),
			"confirm_exposure": boolProp("required true for a rule of kind new_exposure"),
			"dry_run":          boolProp("count what the rule would hide in the 24h window; store nothing"),
		}, "asset_type"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			user, ok := auth.UserFromContext(ctx)
			if !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			req := asset.DriftMuteRequest{
				Kind: strArg(args, "kind"), AssetType: strArg(args, "asset_type"), Provider: strArg(args, "provider"),
				AccountID: strArg(args, "account_id"), Region: strArg(args, "region"),
				Name: strArg(args, "name"), NameMask: strArg(args, "name_mask"), NameGlob: strArg(args, "name_glob"),
				Reason: strArg(args, "reason"),
			}
			confirm, err := optionalBool(args, "confirm_exposure")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolMuteDrift, err)
			}
			dryRun, err := optionalBool(args, "dry_run")
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolMuteDrift, err)
			}
			if raw := strArg(args, "expires_at"); raw != "" {
				t, err := time.Parse(time.RFC3339, raw)
				if err != nil {
					return nil, fmt.Errorf("%s: %w: expires_at must be an RFC 3339 time", toolMuteDrift, errInvalidParams)
				}
				req.ExpiresAt = &t
			}
			by := user.Email
			if by == "" {
				by = user.ID
			}
			if dryRun {
				p, err := v.PreviewMute(ctx, 24*time.Hour, req.Mute(), scopeFilter(ctx))
				if errors.Is(err, asset.ErrDriftMuteInvalid) {
					return nil, fmt.Errorf("%s: %w: %s", toolMuteDrift, errInvalidParams, err.Error())
				}
				if err != nil {
					return nil, fmt.Errorf("%s: %w", toolMuteDrift, err)
				}
				return asset.ToDriftMutePreviewResponse(p), nil
			}
			m, err := v.CreateMute(ctx, req.Mute(), by, confirm)
			if errors.Is(err, asset.ErrDriftMuteInvalid) || errors.Is(err, asset.ErrDriftMuteLimit) || errors.Is(err, asset.ErrDriftMuteUnconfirmed) {
				return nil, fmt.Errorf("%s: %w: %s", toolMuteDrift, errInvalidParams, err.Error())
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolMuteDrift, err)
			}
			return asset.ToDriftMuteResponse(m), nil
		},
	})
	h.register(tool{
		Name:        toolUnmuteDrift,
		Annotations: annDestructiveWrite,
		Description: "Remove a Drift view mute rule by id (from list_drift_mutes): the changes it hid show again. Admin only.",
		InputSchema: objSchema(map[string]any{"id": strProp("the mute rule id")}, "id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			if user, ok := auth.UserFromContext(ctx); !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			id := strings.TrimSpace(strArg(args, "id"))
			err := v.DeleteMute(ctx, id)
			if errors.Is(err, asset.ErrDriftMuteNotFound) {
				return nil, fmt.Errorf("%s: %w: no drift mute with that id", toolUnmuteDrift, errInvalidParams)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolUnmuteDrift, err)
			}
			return map[string]any{"id": id, "deleted": true}, nil
		},
	})
	return h
}
