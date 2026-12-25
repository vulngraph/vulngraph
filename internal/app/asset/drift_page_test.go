package asset

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func driftIDs(events []DriftEvent) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = e.AssetID
	}
	return out
}

// A query cut at its limit may hold more events after its last row. The page
// ends at the newest such row, so the next page (which continues after the
// page's last event) cannot skip an event the cut query never returned, even
// when other events were dropped as non-inventory before the merge.
func TestPageDrift_EndsAtTheNewestCut(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 12, 24, 12, m, 0, 0, time.UTC) }
	// Source A (limit 2) returned a@50 and a@40 and was cut at a@40; source B
	// returned b@45 and b@30 and was not.
	events := []DriftEvent{
		{AssetID: "a1", DetectedAt: at(50)}, {AssetID: "a2", DetectedAt: at(40)},
		{AssetID: "b1", DetectedAt: at(45)}, {AssetID: "b2", DetectedAt: at(30)},
	}
	page, next, truncated := pageDrift(events, []DriftKey{{At: at(40), AssetID: "a2"}}, 10)
	require.True(t, truncated)
	require.Equal(t, []string{"a1", "b1", "a2"}, driftIDs(page), "b2 lies past A's cut: A may hold events between a2 and b2")
	require.Equal(t, DriftKey{At: at(40), AssetID: "a2"}, next)

	page, next, truncated = pageDrift(events, nil, 3)
	require.True(t, truncated, "the merge cut the page")
	require.Equal(t, []string{"a1", "b1", "a2"}, driftIDs(page))
	require.Equal(t, "a2", next.AssetID)

	page, next, truncated = pageDrift(events, nil, 10)
	require.False(t, truncated)
	require.Len(t, page, 4)
	require.True(t, next.IsZero(), "a complete read has no next page")
}

// Events detected at one instant (a sync stamps a batch at once) are ordered
// by asset id, so a page boundary inside the batch splits it in one place.
func TestPageDrift_TiesBreakOnAssetID(t *testing.T) {
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	events := []DriftEvent{{AssetID: "b", DetectedAt: at}, {AssetID: "c", DetectedAt: at}, {AssetID: "a", DetectedAt: at}}
	page, next, _ := pageDrift(events, nil, 2)
	require.Equal(t, []string{"c", "b"}, driftIDs(page))
	require.Equal(t, DriftKey{At: at, AssetID: "b"}, next)
	require.True(t, DriftKey{At: at, AssetID: "b"}.before(DriftKey{At: at, AssetID: "a"}), "a, the rest of the batch, lies after the cursor")
}

func TestDriftCursor_RoundTripsAndRefusesForgeries(t *testing.T) {
	k := DriftKey{At: time.Date(2026, 12, 24, 12, 0, 0, 123456000, time.UTC), AssetID: "arn:aws:ec2:us-east-1:111:instance/i-1", Kind: DriftKindNewExposure}
	got, err := ParseDriftCursor(EncodeDriftCursor(k))
	require.NoError(t, err)
	require.True(t, got.At.Equal(k.At), "sub-second precision survives: Postgres stamps microseconds")
	require.Equal(t, k.AssetID, got.AssetID)
	require.Equal(t, k.Kind, got.Kind)
	for _, bad := range []string{"", "!!", "bm90LWEta2V5"} {
		_, err := ParseDriftCursor(bad)
		require.ErrorIs(t, err, ErrBadCursor, bad)
	}
}

// A query cut at a row that was then dropped as non-inventory leaves nothing
// up to the frontier: the page is empty and truncated, and the cursor is the
// frontier itself, so the next page moves past the dropped rows instead of
// the read ending with no way on.
func TestPageDrift_AnEmptyCutPageStillMovesOn(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 12, 24, 12, m, 0, 0, time.UTC) }
	frontier := DriftKey{At: at(40), AssetID: "dropped"}
	events := []DriftEvent{{AssetID: "older", DetectedAt: at(30)}}
	page, next, truncated := pageDrift(events, []DriftKey{frontier}, 10)
	require.Empty(t, page)
	require.True(t, truncated)
	require.Equal(t, frontier, next, "the next page starts after the frontier")
}

// One asset's new_asset and new_exposure detected at one instant are two
// events with one time and id: the kind orders them, and a page boundary
// between them keeps the second for the next page.
func TestPageDrift_KindSplitsAnAssetsTwoEvents(t *testing.T) {
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	events := []DriftEvent{
		{AssetID: "vm", DetectedAt: at, Kind: DriftKindNewAsset},
		{AssetID: "vm", DetectedAt: at, Kind: DriftKindNewExposure},
	}
	page, next, _ := pageDrift(events, nil, 1)
	require.Equal(t, DriftKindNewExposure, page[0].Kind, "new_exposure sorts first")
	require.Equal(t, uint8(1), next.admitsEqual(DriftKindNewAsset), "the new_asset query reads the same time and id again")
	require.Equal(t, uint8(0), next.admitsEqual(DriftKindNewExposure), "the new_exposure query does not repeat its row")
	require.Equal(t, uint8(0), UntilKey(at).admitsEqual(DriftKindNewAsset), "until keeps nothing detected at it")
}

func TestTighterBound(t *testing.T) {
	newer := DriftKey{At: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	older := DriftKey{At: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), AssetID: "x"}
	require.Equal(t, older, TighterBound(newer, older))
	require.Equal(t, older, TighterBound(older, newer))
	require.Equal(t, newer, TighterBound(DriftKey{}, newer))
	require.Equal(t, newer, TighterBound(newer, DriftKey{}))
}

// Every drift query continues after the page's key and orders as pageDrift
// does, so no source's next page skips or repeats a row.
func TestDriftQueries_PageByTheSameKey(t *testing.T) {
	for name, q := range map[string]struct{ sql, keyset, order string }{
		"pgDriftNew":        {pgDriftNew, "(first_seen_at, asset_id) < ($3, $4)", "ORDER BY first_seen_at DESC, asset_id DESC"},
		"pgDriftChanged":    {pgDriftChanged, "(last_changed_at, asset_id) < ($3, $4)", "ORDER BY last_changed_at DESC, asset_id DESC"},
		"driftNewAssets":    {driftNewAssets, "HAVING (detected_at, id) < (?, ?) OR ((detected_at, id) = (?, ?) AND ? = 1)", "ORDER BY detected_at DESC, id DESC"},
		"driftNewExposures": {driftNewExposures, "HAVING (detected_at, id) < (?, ?) OR ((detected_at, id) = (?, ?) AND ? = 1)", "ORDER BY detected_at DESC, id DESC"},
	} {
		require.Containsf(t, q.sql, q.keyset, "%s continues after the page key", name)
		require.Containsf(t, q.sql, q.order, "%s orders by the page key", name)
	}
}
