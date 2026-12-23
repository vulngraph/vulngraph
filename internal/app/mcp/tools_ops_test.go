package mcp

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

// ── list_drift_events ────────────────────────────────────────────────────────

type fakeDrift struct {
	read      asset.DriftRead
	err       error
	gotSince  time.Duration
	gotLimit  int
	callCount int
}

func (f *fakeDrift) EventsRead(_ context.Context, since time.Duration, limit int) (asset.DriftRead, error) {
	f.callCount++
	f.gotSince, f.gotLimit = since, limit
	return f.read, f.err
}

func driftEvents() []asset.DriftEvent {
	at := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	return []asset.DriftEvent{
		{Kind: asset.DriftKindNewAsset, AssetID: "a1", AccountID: "111", DetectedAt: at, FindingsKnown: true, FindingsCount: 2},
		{Kind: asset.DriftKindNewExposure, AssetID: "a2", AccountID: "222", DetectedAt: at},
		{Kind: asset.DriftKindChanged, AssetID: "a3", DetectedAt: at},
	}
}

func TestListDriftEvents_DefaultsReturnedAndTruncated(t *testing.T) {
	f := &fakeDrift{read: asset.DriftRead{Events: driftEvents(), Truncated: true}}
	h := newHandler().WithDriftEvents(f)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_drift_events", nil))
	require.Equal(t, 24*time.Hour, f.gotSince)
	require.Equal(t, 200, f.gotLimit)
	require.EqualValues(t, 3, got["returned"])
	require.NotContains(t, got, "total", "a cut read has no total: returned is what is shown")
	require.Equal(t, true, got["truncated"], "a cut list says so")
	require.Equal(t, true, got["count_at_least"], "returned is a lower bound")
	require.Len(t, got["events"], 3)
	require.Equal(t, "a1", got["events"].([]any)[0].(map[string]any)["asset_id"])

	f.read = asset.DriftRead{}
	got = fencedBody(t, callTool(t, viewerCtx(), h, "list_drift_events", nil))
	require.EqualValues(t, 0, got["returned"])
	require.Equal(t, false, got["truncated"])
	require.Equal(t, false, got["count_at_least"])
	require.Equal(t, []any{}, got["events"], "no events is an empty list, never null")
}

func TestListDriftEvents_PassesSinceAndLimit(t *testing.T) {
	f := &fakeDrift{}
	h := newHandler().WithDriftEvents(f)
	fencedBody(t, callTool(t, viewerCtx(), h, "list_drift_events", map[string]any{"since": "168h", "limit": 10}))
	require.Equal(t, 168*time.Hour, f.gotSince)
	require.Equal(t, 10, f.gotLimit)
}

func TestListDriftEvents_InvalidParams(t *testing.T) {
	f := &fakeDrift{}
	h := newHandler().WithDriftEvents(f)
	for name, args := range map[string]map[string]any{
		"day unit":         {"since": "7d"},
		"negative since":   {"since": "-1h"},
		"zero since":       {"since": "0s"},
		"since past 30d":   {"since": "721h"},
		"since not string": {"since": 24},
		"negative limit":   {"limit": -1},
		"limit over cap":   {"limit": 501},
		"limit not number": {"limit": "ten"},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), h, "list_drift_events", args), codeInvalidParams)
		})
	}
	require.Zero(t, f.callCount, "invalid params never reach the reader")
}

func TestListDriftEvents_FailureIsAnError(t *testing.T) {
	h := newHandler().WithDriftEvents(&fakeDrift{err: errors.New("clickhouse down")})
	requireToolError(t, callTool(t, viewerCtx(), h, "list_drift_events", nil))
}

func TestListDriftEvents_AccountLimitedCallersSeeOnlyTheirAccounts(t *testing.T) {
	f := &fakeDrift{read: asset.DriftRead{Events: driftEvents(), Truncated: true}}
	h := newHandler().WithDriftEvents(f)

	require.Contains(t, listedTools(t, scopedViewer(), h), "list_drift_events")
	got := fencedBody(t, callTool(t, scopedViewer(), h, "list_drift_events", nil))
	events := got["events"].([]any)
	require.Len(t, events, 1, "an event of another account, or of none, is left out")
	require.Equal(t, "a1", events[0].(map[string]any)["asset_id"])
	require.EqualValues(t, 1, got["returned"])
	require.Equal(t, true, got["truncated"])
	require.Equal(t, true, got["count_at_least"])
}

// ── list_suppressions ────────────────────────────────────────────────────────

// suppressionRepo serves a fixed list; the embedded interface leaves every
// other method unimplemented, so a write would panic.
type suppressionRepo struct {
	suppress.Repo
	list []suppress.Suppression
	err  error
}

func (r suppressionRepo) List(context.Context) ([]suppress.Suppression, error) { return r.list, r.err }

func suppressions() []suppress.Suppression {
	now := time.Now()
	return []suppress.Suppression{
		{FindingID: "far", Reason: "accepted", SuppressedBy: "a@b.example", SuppressedAt: now.Add(-time.Hour), ExpiresAt: now.Add(60 * 24 * time.Hour)},
		{FindingID: "soon", Reason: "waiting on a deploy", SuppressedBy: "a@b.example", SuppressedAt: now.Add(-time.Hour), ExpiresAt: now.Add(3 * 24 * time.Hour)},
		{FindingID: "gone", Reason: "old", SuppressedBy: "a@b.example", SuppressedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour)},
	}
}

func suppressionIDs(t *testing.T, body map[string]any) []string {
	t.Helper()
	var ids []string
	for _, s := range body["suppressions"].([]any) {
		ids = append(ids, s.(map[string]any)["finding_id"].(string))
	}
	return ids
}

func TestListSuppressions_MatchesRESTAndFiltersByStatus(t *testing.T) {
	svc := suppress.NewService(suppressionRepo{list: suppressions()})
	h := newHandler().WithSuppressionList(svc)

	all := fencedBody(t, callTool(t, viewerCtx(), h, "list_suppressions", nil))
	require.Equal(t, restBody(t, suppress.NewHandler(svc).List, "/api/suppressions"), any(all["suppressions"]))
	require.EqualValues(t, 3, all["count"])

	for status, want := range map[string][]string{
		"active":   {"far", "soon"},
		"expiring": {"soon"},
		"expired":  {"gone"},
	} {
		got := fencedBody(t, callTool(t, viewerCtx(), h, "list_suppressions", map[string]any{"status": status}))
		require.Equal(t, want, suppressionIDs(t, got), status)
		require.EqualValues(t, len(want), got["count"])
	}
}

func TestListSuppressions_InvalidParamsAndFailure(t *testing.T) {
	svc := suppress.NewService(suppressionRepo{list: suppressions()})
	h := newHandler().WithSuppressionList(svc)
	requireRPCError(t, callTool(t, viewerCtx(), h, "list_suppressions", map[string]any{"status": "forever"}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), h, "list_suppressions", map[string]any{"status": 1}), codeInvalidParams)

	failing := newHandler().WithSuppressionList(suppress.NewService(suppressionRepo{err: errors.New("pg down")}))
	requireToolError(t, callTool(t, viewerCtx(), failing, "list_suppressions", nil))
}

func TestListSuppressions_RefusedToAccountLimitedCallers(t *testing.T) {
	h := newHandler().WithSuppressionList(suppress.NewService(suppressionRepo{list: suppressions()}))
	requireRefusedWhenScoped(t, h, scopedViewer(), "list_suppressions", nil)
}

func TestSuppressionHasStatus(t *testing.T) {
	for _, tc := range []struct {
		status           string
		expired, endSoon bool
		want             bool
	}{
		{"", true, false, true},
		{"active", false, false, true},
		{"active", true, false, false},
		{"expiring", false, true, true},
		{"expiring", false, false, false},
		{"expiring", true, true, false},
		{"expired", true, false, true},
		{"expired", false, true, false},
	} {
		require.Equal(t, tc.want, suppressionHasStatus(tc.status, tc.expired, tc.endSoon), "%+v", tc)
	}
}

// Neither tool can change anything: the interfaces they hold offer reads only,
// and a write method on the repository behind them panics.
func TestOpsTools_NeverMutate(t *testing.T) {
	h := newHandler().
		WithDriftEvents(&fakeDrift{read: asset.DriftRead{Events: driftEvents()}}).
		WithSuppressionList(suppress.NewService(suppressionRepo{list: suppressions()}))
	for _, name := range []string{"list_drift_events", "list_suppressions"} {
		for _, ctx := range []context.Context{viewerCtx(), adminCtx()} {
			require.Nil(t, callTool(t, ctx, h, name, nil).Error, name)
		}
	}
}
