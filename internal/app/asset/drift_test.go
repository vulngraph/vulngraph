package asset

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// pageDrift is what stops the two-query (new + changed) merge in
// ReadDrift/ReadPGDrift from returning up to 2x the requested limit,
// ordered as "all new-asset events, then all changed/exposure events"
// instead of one true newest-first feed.
// mergedPage is the page pageDrift cuts from events when no query was cut.
func mergedPage(events []DriftEvent, limit int) []DriftEvent {
	page, _, _ := pageDrift(events, nil, limit)
	return page
}

func TestMergeDriftEvents(t *testing.T) {
	now := time.Now()
	at := func(minutesAgo int) time.Time { return now.Add(-time.Duration(minutesAgo) * time.Minute) }

	t.Run("interleaves two kind-sorted blocks into one newest-first feed", func(t *testing.T) {
		// As returned by the two source queries today: each block newest-first
		// on its own, but concatenated rather than merged.
		events := []DriftEvent{
			{AssetID: "new-old", Kind: DriftKindNewAsset, DetectedAt: at(60)},
			{AssetID: "new-recent", Kind: DriftKindNewAsset, DetectedAt: at(5)},
			{AssetID: "changed-newest", Kind: DriftKindChanged, DetectedAt: at(1)},
			{AssetID: "changed-old", Kind: DriftKindChanged, DetectedAt: at(45)},
		}
		got := mergedPage(events, 10)
		var order []string
		for _, e := range got {
			order = append(order, e.AssetID)
		}
		require.Equal(t, []string{"changed-newest", "new-recent", "changed-old", "new-old"}, order)
	})

	t.Run("truncates to limit instead of returning up to 2x", func(t *testing.T) {
		events := []DriftEvent{
			{AssetID: "a", DetectedAt: at(3)},
			{AssetID: "b", DetectedAt: at(1)},
			{AssetID: "c", DetectedAt: at(2)},
		}
		got := mergedPage(events, 2)
		require.Len(t, got, 2)
		require.Equal(t, "b", got[0].AssetID)
		require.Equal(t, "c", got[1].AssetID)
	})

	t.Run("limit<=0 means no truncation", func(t *testing.T) {
		events := []DriftEvent{{AssetID: "a", DetectedAt: at(1)}, {AssetID: "b", DetectedAt: at(2)}}
		got := mergedPage(events, 0)
		require.Len(t, got, 2)
	})

	t.Run("empty input", func(t *testing.T) {
		require.Empty(t, mergedPage(nil, 10))
	})
}

func TestClassifyHashChange(t *testing.T) {
	for _, tc := range []struct {
		name               string
		curName, curIP     string
		prevName, prevIP   string
		wantKind           DriftKind
		wantField          string
		wantOld, wantNewer string
	}{
		{name: "rename only", curName: "b", prevName: "a", curIP: "1.1.1.1", prevIP: "1.1.1.1",
			wantKind: DriftKindChanged, wantField: "name", wantOld: "a", wantNewer: "b"},
		{name: "ip reassigned", curName: "a", prevName: "a", curIP: "2.2.2.2", prevIP: "1.1.1.1",
			wantKind: DriftKindChanged, wantField: "public_ip", wantOld: "1.1.1.1", wantNewer: "2.2.2.2"},
		{name: "gains public ip", curName: "a", prevName: "a", curIP: "1.1.1.1",
			wantKind: DriftKindNewExposure, wantField: "public_ip", wantOld: "", wantNewer: "1.1.1.1"},
		{name: "loses public ip", curName: "a", prevName: "a", prevIP: "1.1.1.1",
			wantKind: DriftKindRemovedExposure, wantField: "public_ip", wantOld: "1.1.1.1", wantNewer: ""},
		{name: "gains public ip and renamed in the same sync", curName: "b", prevName: "a", curIP: "1.1.1.1",
			wantKind: DriftKindNewExposure, wantField: "public_ip,name", wantOld: " / a", wantNewer: "1.1.1.1 / b"},
		{name: "loses public ip and renamed in the same sync", curName: "b", prevName: "a", prevIP: "1.1.1.1",
			wantKind: DriftKindRemovedExposure, wantField: "public_ip,name", wantOld: "1.1.1.1 / a", wantNewer: " / b"},
		{name: "ip reassigned and renamed", curName: "b", prevName: "a", curIP: "2.2.2.2", prevIP: "1.1.1.1",
			wantKind: DriftKindChanged, wantField: "public_ip,name", wantOld: "1.1.1.1 / a", wantNewer: "2.2.2.2 / b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := DriftEvent{AssetID: "id-1", AssetName: tc.curName, PublicIP: tc.curIP}
			classifyHashChange(&ev, tc.prevName, tc.prevIP)
			require.Equal(t, tc.wantKind, ev.Kind)
			require.Equal(t, tc.wantField, ev.Field)
			require.Equal(t, tc.wantOld, ev.OldValue)
			require.Equal(t, tc.wantNewer, ev.NewValue)
		})
	}
}

// A first sighting said "New EC2 instance launched" or "New IAM identity
// created" for resources that were only newly readable (a region or IAM read
// for the first time). "Created" needs the resource's own creation time near
// the sighting; otherwise the event says first seen.
func TestWhyDriftEvent_NewAssetClaimsCreationOnlyWithEvidence(t *testing.T) {
	seen := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ts := func(d time.Duration) *time.Time { t := seen.Add(d); return &t }
	cases := []struct {
		name      string
		ev        DriftEvent
		want, not []string
	}{
		{"no creation time", DriftEvent{AssetType: "ec2_instance"},
			[]string{"First seen", "creation time was not collected", "newly readable"}, []string{"launched", "created"}},
		{"created long before", DriftEvent{AssetType: "iam_role", CreatedAt: ts(-90 * 24 * time.Hour)},
			[]string{"First seen", "created 2026-09-21", "not new", "trust relationships"}, []string{"New IAM identity created"}},
		{"created at the sighting", DriftEvent{AssetType: "iam_role", CreatedAt: ts(-2 * time.Hour)},
			[]string{"New IAM identity created"}, nil},
		{"EC2 creation inferred at the sighting", DriftEvent{AssetType: "ec2_instance", CreatedAt: ts(-2 * time.Hour), CreatedAtSource: "inferred:eni_attach"},
			[]string{"New EC2 instance launched (creation time inferred from when its primary network interface was attached)"},
			[]string{"inferred (inferred", "inferred from when its primary network interface was attached))"}},
		{"EC2 creation inferred long before", DriftEvent{AssetType: "ec2_instance", CreatedAt: ts(-90 * 24 * time.Hour), CreatedAtSource: "inferred:root_volume_attach"},
			[]string{"First seen", "created 2026-09-21 (inferred from when its root volume was attached)"}, []string{"launched"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.ev.Kind, c.ev.DetectedAt = DriftKindNewAsset, seen
			why := whyDriftEvent(c.ev)
			for _, w := range c.want {
				require.Contains(t, why, w)
			}
			for _, n := range c.not {
				require.NotContains(t, why, n)
			}
		})
	}
}

func TestWhyDriftEvent_ExposureWithRename(t *testing.T) {
	ev := DriftEvent{AssetName: "b", PublicIP: "1.1.1.1"}
	classifyHashChange(&ev, "a", "")
	why := whyDriftEvent(ev)
	require.Contains(t, why, "internet-reachable")
	require.Contains(t, why, "renamed")
}

// TestFindingsForAssetsQuery_OpenOnly pins that the drift rollup counts only
// open findings: the latest version's resolved_at must be the zero DateTime.
func TestFindingsForAssetsQuery_OpenOnly(t *testing.T) {
	require.Contains(t, findingsForAssets, "HAVING argMax(resolved_at, synced_at) < toDateTime('2000-01-01 00:00:00')")
}

// TestDriftNewAssetsQuery_FiltersOnFirstDiscoveredAt pins the exact
// fix by content: the pre-aggregation WHERE must reference first_discovered_at
// (immutable, pinned by Service.pinFirstDiscoveredAt), never the raw
// discovered_at column a collector re-stamps to `now` on every sweep — that
// exact regression previously matched every asset as "new" on any 24h
// lookback. A future edit to this
// query reverting the WHERE clause fails this test instead of silently
// reintroducing the bug.
func TestDriftNewAssetsQuery_FiltersOnFirstDiscoveredAt(t *testing.T) {
	require.Contains(t, driftNewAssets, "WHERE first_discovered_at >= now() - INTERVAL ? SECOND")
	require.NotContains(t, driftNewAssets, "WHERE discovered_at >= now() - INTERVAL ? SECOND")
	require.Contains(t, driftNewAssets, firstDiscoveredAtAgg,
		"the read side must use the same minIf-over-nonzero aggregate finding/repo.go uses for first_detected_at")
}

// A failed findings lookup must not read as "no findings": the events keep
// zero counts, but FindingsKnown stays false so the UI shows unknown.
func TestApplyDriftFindings(t *testing.T) {
	t.Run("lookup failed: findings unknown, explanation still set", func(t *testing.T) {
		got := applyDriftFindings([]DriftEvent{{Kind: DriftKindNewAsset, AssetID: "a"}}, nil, false)
		require.False(t, got[0].FindingsKnown)
		require.Zero(t, got[0].FindingsCount)
		require.NotEmpty(t, got[0].Why)
	})
	t.Run("lookup succeeded: counts known, absent asset is a real zero", func(t *testing.T) {
		rows := []driftFindingRow{{id: "a", cnt: 3, score: 80}}
		got := applyDriftFindings([]DriftEvent{{AssetID: "a"}, {AssetID: "b"}}, rows, true)
		require.True(t, got[0].FindingsKnown)
		require.Equal(t, 3, got[0].FindingsCount)
		require.Equal(t, 80, got[0].MaxScore)
		require.True(t, got[1].FindingsKnown)
		require.Zero(t, got[1].FindingsCount)
		require.True(t, got[0].ScoreKnown)
		require.True(t, got[1].ScoreKnown, "no open findings is a known 0")
	})
	t.Run("every finding unscored: the 0 score is unmeasured", func(t *testing.T) {
		rows := []driftFindingRow{{id: "vol", cnt: 1, unscored: 1}, {id: "i", cnt: 2, score: 40, unscored: 1}}
		got := applyDriftFindings([]DriftEvent{{AssetID: "vol"}, {AssetID: "i"}}, rows, true)
		require.Equal(t, 1, got[0].FindingsCount)
		require.False(t, got[0].ScoreKnown, "a never-enriched finding is not risk 0")
		require.True(t, got[1].ScoreKnown)
		require.Contains(t, findingsForAssets, "countIf(inner_score_band = '' OR inner_enriched_at <")
	})
	t.Run("lookup failed: the score is unknown too", func(t *testing.T) {
		require.False(t, applyDriftFindings([]DriftEvent{{AssetID: "a"}}, nil, false)[0].ScoreKnown)
	})
	// A new image read findings_known and score_known true with 0 findings,
	// while get_asset_context said its risk was not measured: its findings
	// sit on its packages, which a rollup by the image's id never reads.
	t.Run("container image: no own findings is unmeasured, not clean", func(t *testing.T) {
		got := applyDriftFindings([]DriftEvent{
			{Kind: DriftKindNewAsset, AssetID: "image/sha256:aa", AssetType: "container_image"},
			{Kind: DriftKindNewAsset, AssetID: "vol-1", AssetType: "ebs_volume"},
		}, nil, true)
		require.False(t, got[0].FindingsKnown)
		require.False(t, got[0].ScoreKnown)
		require.Equal(t, PackageRiskReason, got[0].FindingsUnknownReason)
		require.True(t, got[1].FindingsKnown, "an asset that holds its own findings keeps a measured 0")
		require.Empty(t, got[1].FindingsUnknownReason)
	})
}

// The Postgres-backed feed drops events whose asset is not inventory and keeps
// events with no ClickHouse context: absent context is not evidence the asset
// is dead.
func TestApplyAssetContext(t *testing.T) {
	events := []DriftEvent{{AssetID: "live"}, {AssetID: "dead-pod"}, {AssetID: "no-ctx"}}
	got := applyAssetContext(events, map[string]assetCtx{
		"live":     {inventory: 1, assetType: "ec2_instance", provider: "aws"},
		"dead-pod": {inventory: 0, assetType: "k8s_pod"},
	})
	require.Len(t, got, 2)
	require.Equal(t, "live", got[0].AssetID)
	require.Equal(t, "ec2_instance", got[0].AssetType)
	require.Equal(t, "aws", got[0].Provider)
	require.Equal(t, "no-ctx", got[1].AssetID)
	require.Empty(t, got[1].AssetType)
}

// One moved image tag read field image_tag in get_estate_overview and name in
// list_drift_events. The drift read names it once, where it learns the type.
func TestApplyAssetContext_NamesAMovedImageTag(t *testing.T) {
	events := []DriftEvent{
		{Kind: DriftKindChanged, AssetID: "image/sha256:a", Field: "name", OldValue: "app:v1", NewValue: "app:latest"},
		{Kind: DriftKindChanged, AssetID: "i-1", Field: "name", OldValue: "web-1", NewValue: "web-2"},
	}
	got := applyAssetContext(events, map[string]assetCtx{
		"image/sha256:a": {inventory: 1, assetType: "container_image"},
		"i-1":            {inventory: 1, assetType: "ec2_instance"},
	})
	require.Equal(t, DriftFieldImageTag, got[0].Field)
	require.True(t, got[0].ImageTagMoved())
	require.Contains(t, whyDriftEvent(got[0]), "a tag was moved")
	require.Equal(t, "name", got[1].Field, "a rename of anything else keeps its field")
}

// The Postgres feed read no creation time, so every new asset on it read
// "its creation time was not collected" though the asset row held one. The
// context fetch carries it, and a creation at the sighting reads as created.
func TestApplyAssetContext_CarriesCreationTime(t *testing.T) {
	require.Contains(t, pgAssetContext, "AS created_raw")
	require.Contains(t, pgAssetContext, "AS created_source")
	detected := time.Date(2026, 12, 26, 5, 42, 31, 0, time.UTC)
	events := []DriftEvent{
		{Kind: DriftKindNewAsset, AssetID: "vol", DetectedAt: detected},
		{Kind: DriftKindChanged, AssetID: "chg", DetectedAt: detected},
	}
	got := applyAssetContext(events, map[string]assetCtx{
		"vol": {inventory: 1, assetType: "ebs_volume", createdRaw: "2026-12-26T05:31:40Z"},
		"chg": {inventory: 1, assetType: "ebs_volume", createdRaw: "2026-12-26T05:31:40Z"},
	})
	require.NotNil(t, got[0].CreatedAt)
	require.Equal(t, time.Date(2026, 12, 26, 5, 31, 40, 0, time.UTC), got[0].CreatedAt.UTC())
	require.True(t, createdAtSighting(got[0]))
	require.NotContains(t, whyDriftEvent(got[0]), "not collected")
	require.Nil(t, got[1].CreatedAt, "only a first sighting carries its creation time")
}

// Both ClickHouse drift readers and the Postgres feed's context fetch carry the
// inventory gate.
func TestDriftQueriesApplyInventoryGate(t *testing.T) {
	for name, q := range map[string]string{
		"driftNewAssets":    driftNewAssets,
		"driftNewExposures": driftNewExposures,
		"pgAssetContext":    pgAssetContext,
	} {
		require.Contains(t, q, inventoryReadCond, name)
	}
}

// TestDriftEvents_SinceErrorNamesAParseableExample pins that the 400 for a bad
// `since` only suggests values time.ParseDuration accepts: it used to suggest
// "7d", which is itself rejected with this same error.
func TestDriftEvents_SinceErrorNamesAParseableExample(t *testing.T) {
	h := NewDriftHandler(nil, nil)
	rec := httptest.NewRecorder()
	h.Events(rec, httptest.NewRequest(http.MethodGet, "/api/drift/events?since=7d", nil))

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "168h")
	for _, example := range []string{"24h", "168h"} {
		_, err := time.ParseDuration(example)
		require.NoError(t, err, "every suggested example must parse")
	}
}

// A container image's id is its digest and its name the tag it was pulled
// by: a name change is a moved tag, and is not reported as a rename to
// confirm. Other assets keep the rename wording.
// A name read for the first time (the old name was the id, or a cloud
// account's number) is not a rename to confirm; a real rename still is.
func TestClassifyHashChange_FirstRecordedName(t *testing.T) {
	for _, tc := range []struct {
		name, id, prev, cur string
		first               bool
	}{
		{"instance named by its id", "i-0abc1234", "i-0abc1234", "ip-10-0-0-1.ec2.internal", true},
		{"account named by its number", "aws:123456789012", "123456789012", "staging", true},
		{"a real rename", "i-0abc1234", "web-1", "web-2", false},
		{"no name before", "lb-1", "", "web", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := DriftEvent{AssetID: tc.id, AssetName: tc.cur, PublicIP: "1.1.1.1"}
			classifyHashChange(&ev, tc.prev, "1.1.1.1")
			require.Equal(t, DriftKindChanged, ev.Kind)
			require.Equal(t, tc.first, ev.FirstRecorded)
			why := whyDriftEvent(ev)
			if tc.first {
				require.Contains(t, why, "recorded for the first time")
				require.NotContains(t, why, "renamed")
				require.NotContains(t, why, `its id, ""`, "an empty old name is not called the id")
			} else {
				require.Contains(t, why, "renamed")
			}
		})
	}
}

func TestWhyDriftEvent_ImageTagMoveIsNotARename(t *testing.T) {
	img := DriftEvent{Kind: DriftKindChanged, AssetType: "container_image", Field: "name", OldValue: "registry/app:v1", NewValue: "registry/app:latest"}
	require.True(t, img.ImageTagMoved())
	why := whyDriftEvent(img)
	require.Contains(t, why, "a tag was moved")
	require.Contains(t, why, "digest) is unchanged")
	require.NotContains(t, why, "renamed")

	vm := img
	vm.AssetType = "ec2_instance"
	require.False(t, vm.ImageTagMoved())
	require.Contains(t, whyDriftEvent(vm), "renamed")
}
