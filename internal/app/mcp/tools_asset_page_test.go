package mcp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ownerconfig"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// pageAssets serves the asset page's other walks and the change history.
type pageAssets struct {
	gotDir     asset.Direction
	changes    []asset.FieldChange
	changesErr error
}

func (p *pageAssets) BlastRadiusDir(_ context.Context, id string, _ int, dir asset.Direction) (asset.BlastRadius, error) {
	p.gotDir = dir
	return asset.BlastRadius{SeedID: id, Assets: []asset.Asset{{ID: id}, {ID: "role-1", Type: "iam_role"}},
		LowerBound: graphschema.BlastInwardNote}, nil
}

func (p *pageAssets) ChangeLog(context.Context, string, int) ([]asset.FieldChange, error) {
	return p.changes, p.changesErr
}

// direction in is the asset page's Reached by: the walk into the asset, a
// floor on a cloud resource, and it says which walk it is.
func TestGetAssetContext_DirectionWalksTheAssetPageWay(t *testing.T) {
	page := &pageAssets{}
	h := newHandler().WithAssetPage(page)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "bucket", "direction": "in"}))
	require.Equal(t, asset.DirIn, page.gotDir)
	require.Equal(t, "in", got["blast_direction"])
	require.EqualValues(t, 1, got["blast_radius"], "the assets that reach it, never itself")
	require.Equal(t, true, got["blast_radius_lower_bound"])
	require.Equal(t, graphschema.BlastInwardNote, got["blast_radius_lower_bound_reason"])

	page.gotDir = ""
	got = fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "bucket"}))
	require.Empty(t, page.gotDir, "the default is the attacker walk every tool counts")
	require.NotContains(t, got, "blast_direction")
	require.EqualValues(t, 2, got["blast_radius"])

	requireRPCError(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "bucket", "direction": "sideways"}), codeInvalidParams)

	unwired := fencedBody(t, callTool(t, viewerCtx(), newHandler(), "get_asset_context", map[string]any{"asset_id": "bucket", "direction": "in"}))
	require.Equal(t, false, unwired["blast_radius_known"], "a walk this server cannot run is unmeasured, never empty")
}

// include_changes adds the Change history; a failed read is not "no changes".
func TestGetAssetContext_IncludeChanges(t *testing.T) {
	at := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	page := &pageAssets{changes: []asset.FieldChange{{Field: "public_ip", OldValue: "", NewValue: "203.0.113.7", ChangedAt: at}}}
	h := newHandler().WithAssetPage(page)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "i-1", "include_changes": true}))
	require.Equal(t, true, got["changes_known"])
	require.Equal(t, true, got["changes_complete"])
	require.Equal(t, []any{map[string]any{"field": "public_ip", "old_value": "", "new_value": "203.0.113.7", "changed_at": "2026-12-08T09:00:00Z"}}, got["changes"])

	plain := fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "i-1"}))
	require.NotContains(t, plain, "changes_known", "only asked for")

	page.changesErr = errors.New("clickhouse down")
	got = fencedBody(t, callTool(t, viewerCtx(), h, "get_asset_context", map[string]any{"asset_id": "i-1", "include_changes": true}))
	require.Equal(t, false, got["changes_known"])
	require.NotContains(t, got, "changes")
}

// A sweep that changed more assets than it diffed left a role's newest rows
// stale while changes_known read true; and six tags read for the first time
// read as changes. The gap marks the history incomplete, and a first-recorded
// tag says so, as the asset page does.
func TestGetAssetContext_ChangesSayIncompleteAndFirstRecorded(t *testing.T) {
	at := time.Date(2026, 12, 25, 21, 32, 51, 0, time.UTC)
	page := &pageAssets{changes: []asset.FieldChange{
		asset.HistoryGap("role", "6000 assets changed in this sweep and only 5000 were diffed"),
		{Field: "tag:Environment", NewValue: "prod", ChangedAt: at},
	}}
	got := fencedBody(t, callTool(t, viewerCtx(), newHandler().WithAssetPage(page), "get_asset_context", map[string]any{"asset_id": "role", "include_changes": true}))
	require.Equal(t, true, got["changes_known"])
	require.Equal(t, false, got["changes_complete"])
	rows := got["changes"].([]any)
	require.Equal(t, asset.HistoryGapField, rows[0].(map[string]any)["field"])
	require.Equal(t, true, rows[1].(map[string]any)["first_recorded"])
}

type fakeOwnerSettings struct{ err error }

func (f fakeOwnerSettings) Get(context.Context) (ownerconfig.Settings, error) {
	return ownerconfig.Settings{
		TagKeys:   []string{"team"},
		Aliases:   []asset.OwnerAliasGroup{{Canonical: "payments", Aliases: []string{"payments-team", "@acme/payments"}}},
		UpdatedBy: "admin@example.com", UpdatedAt: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC),
	}, f.err
}

func (fakeOwnerSettings) EnvTagKeys() []string { return []string{"owner"} }

func (fakeOwnerSettings) Suggestions(context.Context) ([]ownerconfig.Suggestion, bool, error) {
	return []ownerconfig.Suggestion{{Key: "squad", Assets: 120}}, true, nil
}

// The ownership settings are GET /api/settings/ownership without who saved
// them, an email shown to signed-in sessions only.
func TestGetOwnershipSettings(t *testing.T) {
	h := newHandler().WithOwnershipSettings(fakeOwnerSettings{})
	got := fencedBody(t, callTool(t, viewerCtx(), h, toolGetOwnershipSettings, nil))
	require.Equal(t, []any{"team"}, got["tag_keys"])
	require.Equal(t, []any{"owner"}, got["env_tag_keys"])
	require.Equal(t, []any{map[string]any{"canonical": "payments", "aliases": []any{"payments-team", "@acme/payments"}}}, got["aliases"])
	require.Equal(t, "2026-12-08T09:00:00Z", got["updated_at"])
	require.NotContains(t, got, "updated_by")
	require.NotContains(t, got, "suggestions", "only asked for")

	got = fencedBody(t, callTool(t, viewerCtx(), h, toolGetOwnershipSettings, map[string]any{"include_suggestions": true}))
	require.Equal(t, map[string]any{"items": []any{map[string]any{"key": "squad", "assets": 120.0}}, "truncated": true}, got["suggestions"])
	require.Equal(t, []any{"team"}, got["tag_keys"], "the settings stay beside them")

	requireRefusedWhenScoped(t, h, scopedViewer(), toolGetOwnershipSettings, nil)
	requireToolError(t, callTool(t, viewerCtx(), newHandler().WithOwnershipSettings(fakeOwnerSettings{err: errors.New("pg down")}), toolGetOwnershipSettings, nil))
}
