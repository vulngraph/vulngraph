//go:build integration

package runtimeevent

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

func testRepo(t *testing.T) (*CHRepo, *db.CH, string) {
	t.Helper()
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := context.Background()
	ch, err := db.NewCH(ctx, dsn, 4)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	cluster := fmt.Sprintf("it-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		require.NoError(t, ch.Exec(ctx, "ALTER TABLE runtime_events DELETE WHERE cluster = ? SETTINGS mutations_sync=1", cluster))
	})
	return NewCHRepo(ch), ch, cluster
}

func sample(cluster string, at time.Time, msg string) Row {
	return Row{
		AssetID: cluster + "/deployment/shop/web",
		Event: Event{
			Source: SourceFalco, Cluster: cluster, ObservedAt: at, Rule: "Terminal shell in container",
			Severity: "warning", Namespace: "shop", Pod: "web-1", Container: "web", Image: "img:1",
			Node: "n1", Binary: "/bin/sh", Args: "sh -i", Message: msg,
		},
		IngestedAt: at,
	}
}

func rowCount(t *testing.T, ch *db.CH, where string, args ...any) uint64 {
	t.Helper()
	var n uint64
	require.NoError(t, ch.Select(context.Background(), func(rows driver.Rows) error {
		require.True(t, rows.Next())
		return rows.Scan(&n)
	}, "SELECT count() FROM runtime_events WHERE "+where, args...))
	return n
}

func TestCHRepo_InsertIsIdempotentPerSlot(t *testing.T) {
	repo, ch, cluster := testRepo(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Minute)
	row := sample(cluster, at, "once")
	require.NoError(t, repo.Insert(ctx, []Row{row}))
	row.IngestedAt = row.IngestedAt.Add(time.Second)
	require.NoError(t, repo.Insert(ctx, []Row{row}))
	require.NoError(t, ch.Exec(ctx, "OPTIMIZE TABLE runtime_events FINAL"))
	require.EqualValues(t, 1, rowCount(t, ch, "cluster = ?", cluster), "the same event replaces itself")
}

func TestCHRepo_OneRuleOneHourKeepsAtMostEightSamples(t *testing.T) {
	repo, ch, cluster := testRepo(t)
	ctx := context.Background()
	hour := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	var rows []Row
	for i := range 50 {
		rows = append(rows, sample(cluster, hour.Add(time.Duration(i)*time.Minute), fmt.Sprintf("event %d", i)))
	}
	require.NoError(t, repo.Insert(ctx, rows))

	page, err := repo.ForAsset(ctx, rows[0].AssetID, hour.Add(-time.Hour))
	require.NoError(t, err)
	got := page.Rules
	require.False(t, page.More)
	require.Len(t, got, 1, "one summary however many rows are unmerged")
	require.Equal(t, 1, got[0].ActiveHours)
	require.Equal(t, []time.Time{hour}, got[0].ActiveHourStarts)
	require.False(t, got[0].FirstSeen.Before(hour), "first seen is the earliest kept sample")
	require.True(t, got[0].LastSeen.Equal(hour.Add(49*time.Minute)))
	require.Equal(t, "event 49", got[0].Latest.Message, "the latest sample speaks")

	require.NoError(t, ch.Exec(ctx, "OPTIMIZE TABLE runtime_events FINAL"))
	n := rowCount(t, ch, "cluster = ?", cluster)
	require.LessOrEqual(t, n, uint64(SlotsPerHour), "one rule is one rule slot")
	require.Greater(t, n, uint64(1))
}

func TestCHRepo_ForAsset(t *testing.T) {
	repo, _, cluster := testRepo(t)
	ctx := context.Background()
	h := time.Now().UTC().Truncate(time.Hour)
	a := sample(cluster, h.Add(-5*time.Hour).Add(time.Minute), "old")
	b := sample(cluster, h.Add(-3*time.Hour).Add(time.Minute), "newer")
	other := sample(cluster, h.Add(-2*time.Hour), "other rule")
	other.Rule = "Read sensitive file"
	other.Source = SourceTetragon
	other.Severity = ""
	elsewhere := sample(cluster, h.Add(-time.Hour), "other asset")
	elsewhere.AssetID = cluster + "/deployment/shop/db"
	tooOld := sample(cluster, h.Add(-30*time.Hour), "before since")
	require.NoError(t, repo.Insert(ctx, []Row{a, b, other, elsewhere, tooOld}))

	page, err := repo.ForAsset(ctx, a.AssetID, h.Add(-24*time.Hour))
	require.NoError(t, err)
	got := page.Rules
	require.Len(t, got, 2)
	require.Equal(t, "Terminal shell in container", got[0].Rule, "a ranked severity sorts before an unranked newer rule")
	require.Equal(t, "Read sensitive file", got[1].Rule)
	require.Equal(t, SourceTetragon, got[1].Source)
	require.Empty(t, got[1].Latest.Severity)
	s := got[0]
	require.Equal(t, 2, s.ActiveHours)
	require.Equal(t, []time.Time{h.Add(-5 * time.Hour), h.Add(-3 * time.Hour)}, s.ActiveHourStarts, "the active hours, oldest first, UTC")
	require.True(t, s.FirstSeen.Equal(a.ObservedAt))
	require.True(t, s.LastSeen.Equal(b.ObservedAt))
	require.Equal(t, "newer", s.Latest.Message)
	require.Equal(t, "web-1", s.Latest.Pod)
	require.Equal(t, "warning", s.Latest.Severity)

	none, err := repo.ForAsset(ctx, cluster+"/deployment/none", h.Add(-24*time.Hour))
	require.NoError(t, err)
	require.Empty(t, none.Rules)
	require.False(t, none.More)
}

func TestCHRepo_RuleSeen(t *testing.T) {
	repo, _, cluster := testRepo(t)
	ctx := context.Background()
	h := time.Now().UTC().Truncate(time.Hour)
	row := sample(cluster, h.Add(-3*time.Hour).Add(time.Minute), "seen")
	require.NoError(t, repo.Insert(ctx, []Row{row}))

	seen, err := repo.RuleSeen(ctx, row.AssetID, SourceFalco, row.Rule, h.Add(-24*time.Hour))
	require.NoError(t, err)
	require.True(t, seen)
	for name, args := range map[string][3]string{
		"another rule":   {row.AssetID, SourceFalco, "never seen"},
		"another sensor": {row.AssetID, SourceTetragon, row.Rule},
		"another asset":  {row.AssetID + "-x", SourceFalco, row.Rule},
	} {
		seen, err = repo.RuleSeen(ctx, args[0], args[1], args[2], h.Add(-24*time.Hour))
		require.NoError(t, err, name)
		require.False(t, seen, name)
	}
	seen, err = repo.RuleSeen(ctx, row.AssetID, SourceFalco, row.Rule, h.Add(-time.Hour))
	require.NoError(t, err)
	require.False(t, seen, "an older sample is outside the window")
}

func TestCHRepo_Unmatched(t *testing.T) {
	repo, _, cluster := testRepo(t)
	ctx := context.Background()
	h := time.Now().UTC().Truncate(time.Hour)
	u1 := sample(cluster, h.Add(-3*time.Hour), "gone pod")
	u1.AssetID = ""
	u1.Pod = "ghost-1"
	u2 := u1
	u2.ObservedAt = h.Add(-time.Hour)
	u2.IngestedAt = u2.ObservedAt
	u2.Message = "gone pod again"
	u3 := u1
	u3.Pod = "ghost-2"
	u3.Rule = "Read sensitive file"
	u3.Message = "second pod"
	// Another hour, so the two groups cannot share a sample slot.
	u3.ObservedAt = h.Add(-2 * time.Hour)
	u3.IngestedAt = u3.ObservedAt
	matched := sample(cluster, h.Add(-time.Hour), "matched")
	otherCluster := sample(cluster+"-b", h.Add(-time.Hour), "other cluster")
	otherCluster.AssetID = ""
	require.NoError(t, repo.Insert(ctx, []Row{u1, u2, u3, matched, otherCluster}))
	t.Cleanup(func() {
		_ = repo.ch.Exec(ctx, "ALTER TABLE runtime_events DELETE WHERE cluster = ? SETTINGS mutations_sync=1", cluster+"-b")
	})

	page, err := repo.Unmatched(ctx, cluster, h.Add(-24*time.Hour))
	require.NoError(t, err)
	got := page.Rules
	require.Len(t, got, 2, "one group per pod and rule; matched and other-cluster rows excluded")
	require.Equal(t, "ghost-1", got[0].Latest.Pod, "newest last-seen first")
	require.Equal(t, 2, got[0].ActiveHours)
	require.Equal(t, "gone pod again", got[0].Latest.Message)
	require.Equal(t, "ghost-2", got[1].Latest.Pod)
}

func TestCHRepo_ForPod(t *testing.T) {
	repo, _, cluster := testRepo(t)
	ctx := context.Background()
	h := time.Now().UTC().Truncate(time.Hour)
	podID := cluster + "/pod/shop/web-1"
	ownerID := cluster + "/deployment/shop/web"

	onOwner := sample(cluster, h.Add(-3*time.Hour), "on owner")
	onOwner.AssetID = ownerID
	onPod := sample(cluster, h.Add(-2*time.Hour), "on pod")
	onPod.AssetID = podID
	onPod.Rule = "Read sensitive file"
	sibling := sample(cluster, h.Add(-time.Hour), "sibling")
	sibling.AssetID = ownerID
	sibling.Pod = "web-2"
	otherNamespace := sample(cluster, h.Add(-time.Hour), "other namespace")
	otherNamespace.AssetID = ownerID
	otherNamespace.Namespace = "other"
	tooOld := sample(cluster, h.Add(-30*time.Hour), "before since")
	tooOld.AssetID = ownerID
	tooOld.Rule = "Old rule"
	require.NoError(t, repo.Insert(ctx, []Row{onOwner, onPod, sibling, otherNamespace, tooOld}))

	podPage, err := repo.ForPod(ctx, podID, ownerID, "shop", "web-1", h.Add(-24*time.Hour))
	require.NoError(t, err)
	got := podPage.Rules
	require.Len(t, got, 2, "the pod's own rows and its owner's rows for this pod only")
	require.Equal(t, "Read sensitive file", got[0].Rule, "equal severity: newest last-seen first")
	require.Equal(t, "Terminal shell in container", got[1].Rule)
	require.Equal(t, "on owner", got[1].Latest.Message)

	barePage, err := repo.ForPod(ctx, podID, podID, "shop", "web-1", h.Add(-24*time.Hour))
	require.NoError(t, err)
	bare := barePage.Rules
	require.Len(t, bare, 1, "with no owner only the pod's own rows are read")
	require.Equal(t, "on pod", bare[0].Latest.Message)
}

// A sender that invents a rule name per event cannot grow the table past its
// per-hour budget, and the reads stay correct and bounded before and after the
// rows merge.
func TestCHRepo_DistinctRulesAreBoundedAndReadable(t *testing.T) {
	repo, ch, cluster := testRepo(t)
	ctx := context.Background()
	hour := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	const events = 3000
	ownerID := cluster + "/deployment/shop/web"
	var rows []Row
	for i := range events {
		at := hour.Add(time.Duration(i) * time.Second)
		r := sample(cluster, at, fmt.Sprintf("event %d", i))
		r.Rule = fmt.Sprintf("rule-%04d", i)
		r.AssetID = ownerID
		rows = append(rows, r)
		u := r
		u.AssetID = ""
		u.Pod = fmt.Sprintf("ghost-%04d", i)
		rows = append(rows, u)
	}
	require.NoError(t, repo.Insert(ctx, rows))
	since := hour.Add(-time.Hour)

	newest := func(t *testing.T, page SummaryPage, latest int) {
		t.Helper()
		require.Len(t, page.Rules, PageRules)
		require.True(t, page.More, "more rules exist than a page holds")
		require.Equal(t, fmt.Sprintf("rule-%04d", latest), page.Rules[0].Rule, "the newest rule leads")
		for i := 1; i < len(page.Rules); i++ {
			require.False(t, page.Rules[i].LastSeen.After(page.Rules[i-1].LastSeen), "newest last-seen first")
		}
	}
	reads := func(t *testing.T, latest int) {
		t.Helper()
		asset, err := repo.ForAsset(ctx, ownerID, since)
		require.NoError(t, err)
		newest(t, asset, latest)
		pod, err := repo.ForPod(ctx, cluster+"/pod/shop/x", ownerID, "shop", "web-1", since)
		require.NoError(t, err)
		newest(t, pod, latest)
		unmatched, err := repo.Unmatched(ctx, cluster, since)
		require.NoError(t, err)
		newest(t, unmatched, latest)
	}

	reads(t, events-1)
	require.NoError(t, ch.Exec(ctx, "OPTIMIZE TABLE runtime_events FINAL"))
	budget := uint64(RuleSlots * SlotsPerHour)
	require.LessOrEqual(t, rowCount(t, ch, "cluster = ? AND asset_id = ? AND source = ? AND bucket_hour = ?", cluster, ownerID, SourceFalco, hour), budget)
	require.LessOrEqual(t, rowCount(t, ch, "cluster = ? AND asset_id = '' AND source = ? AND bucket_hour = ?", cluster, SourceFalco, hour), budget)
	require.Greater(t, rowCount(t, ch, "cluster = ? AND asset_id = ?", cluster, ownerID), uint64(1))
	reads(t, events-1)
}

// The order is severity rank, then last seen, and it holds across the page
// boundary: an old critical rule is returned ahead of newer unranked ones even
// when more rules exist than a page holds.
func TestCHRepo_SeverityOrdersBeforeRecencyAcrossAPage(t *testing.T) {
	repo, _, cluster := testRepo(t)
	ctx := context.Background()
	// One row per hour, so no two samples can share a slot and replace each other.
	hour := time.Now().UTC().Truncate(time.Hour).Add(-110 * time.Hour)
	ownerID := cluster + "/deployment/shop/web"
	var rows []Row
	for i := range PageRules + 10 {
		r := sample(cluster, hour.Add(time.Duration(i+3)*time.Hour), fmt.Sprintf("event %d", i))
		r.Source, r.Severity, r.AssetID = SourceTetragon, "", ownerID
		r.Rule = fmt.Sprintf("unranked-%03d", i)
		rows = append(rows, r)
	}
	oldCritical := sample(cluster, hour, "old critical")
	oldCritical.Rule, oldCritical.Severity, oldCritical.AssetID = "Write below etc", "critical", ownerID
	debug := sample(cluster, hour.Add(2*time.Hour), "debug")
	debug.Rule, debug.Severity, debug.AssetID = "Chatty debug rule", "debug", ownerID
	warnings := sample(cluster, hour.Add(time.Hour), "older warning")
	warnings.Rule, warnings.Severity, warnings.AssetID = "Shell in container", "warning", ownerID
	rows = append(rows, oldCritical, debug, warnings)
	unmatched := make([]Row, len(rows))
	for i, r := range rows {
		r.AssetID, r.Pod = "", "ghost-1"
		unmatched[i] = r
	}
	require.NoError(t, repo.Insert(ctx, append(rows, unmatched...)))
	since := hour.Add(-time.Hour)

	check := func(t *testing.T, page SummaryPage) {
		t.Helper()
		require.Len(t, page.Rules, PageRules)
		require.True(t, page.More)
		require.Equal(t, []string{"Write below etc", "Shell in container", "Chatty debug rule"},
			[]string{page.Rules[0].Rule, page.Rules[1].Rule, page.Rules[2].Rule},
			"critical, warning, debug, then the unranked rules")
		require.Equal(t, "unranked-"+fmt.Sprintf("%03d", PageRules+9), page.Rules[3].Rule, "newest unranked rule follows")
		for i := 4; i < len(page.Rules); i++ {
			require.False(t, page.Rules[i].LastSeen.After(page.Rules[i-1].LastSeen), "newest first within the unranked rules")
		}
	}
	asset, err := repo.ForAsset(ctx, ownerID, since)
	require.NoError(t, err)
	check(t, asset)
	pod, err := repo.ForPod(ctx, cluster+"/pod/shop/x", ownerID, "shop", "web-1", since)
	require.NoError(t, err)
	check(t, pod)
	um, err := repo.Unmatched(ctx, cluster, since)
	require.NoError(t, err)
	check(t, um)
}

// A delivered Tetragon probe event keeps its typed facts through storage and
// the read shape; a path or string that spells out a destination stays a path
// and a message, and the real destination is not overridden.
func TestCHRepo_ProbeFactsRoundTrip(t *testing.T) {
	repo, _, cluster := testRepo(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	delivery := func(rule, args string) Row {
		body := fmt.Sprintf(`{"process_kprobe":{"process":{"binary":"/bin/x"},"function_name":"probe_fn","policy_name":%q,"args":[%s]},"node_name":"n","time":%q}`,
			rule, args, at.Format(time.RFC3339Nano))
		b, err := Decode(strings.NewReader(body), cluster, time.Now())
		require.NoError(t, err)
		require.Len(t, b.Events, 1)
		return Row{AssetID: cluster + "/deployment/shop/web", Event: b.Events[0], IngestedAt: at}
	}
	require.NoError(t, repo.Insert(ctx, []Row{
		delivery("forged-path", `{"file_arg":{"path":"/tmp/a daddr=203.0.113.9 dport=443"}}`),
		delivery("real-dest", `{"sock_arg":{"daddr":"198.51.100.7","dport":22,"protocol":"IPPROTO_TCP"}},{"string_arg":"x daddr=203.0.113.9 dport=443"}`),
	}))

	page, err := repo.ForAsset(ctx, cluster+"/deployment/shop/web", at.Add(-time.Hour))
	require.NoError(t, err)
	byRule := map[string]Sample{}
	for _, v := range Views(page.Rules) {
		byRule[v.Rule] = v.Latest
	}
	forged := byRule["forged-path"]
	require.Equal(t, "probe_fn", forged.Probe)
	require.Equal(t, "/tmp/a daddr=203.0.113.9 dport=443", forged.Path)
	require.Empty(t, forged.DestAddr)
	require.Zero(t, forged.DestPort)
	actualDest := byRule["real-dest"]
	require.Equal(t, "198.51.100.7", actualDest.DestAddr)
	require.Equal(t, 22, actualDest.DestPort)
	require.Equal(t, "IPPROTO_TCP", actualDest.Protocol)
	require.Empty(t, actualDest.Path)
}

// A rule lowered from critical to notice mid-window is shown and ordered by the
// critical, ahead of an error rule, and the newest sample's level is kept apart.
func TestCHRepo_SeverityShownIsTheHighestSeenInTheWindow(t *testing.T) {
	repo, _, cluster := testRepo(t)
	ctx := context.Background()
	hour := time.Now().UTC().Truncate(time.Hour).Add(-6 * time.Hour)
	id := cluster + "/deployment/shop/web"
	lowered := func(at time.Time, sev, msg string) Row {
		r := sample(cluster, at, msg)
		r.AssetID, r.Rule, r.Severity = id, "Lowered rule", sev
		return r
	}
	errRule := sample(cluster, hour.Add(4*time.Hour), "error rule")
	errRule.AssetID, errRule.Rule, errRule.Severity = id, "Error rule", "error"
	require.NoError(t, repo.Insert(ctx, []Row{
		lowered(hour, "critical", "was critical"),
		lowered(hour.Add(3*time.Hour), "notice", "now notice"),
		errRule,
	}))

	check := func(t *testing.T, page SummaryPage) {
		t.Helper()
		require.Len(t, page.Rules, 2)
		require.Equal(t, "Lowered rule", page.Rules[0].Rule, "ordered above every error")
		require.Equal(t, "critical", page.Rules[0].Severity)
		require.Equal(t, "notice", page.Rules[0].Latest.Severity)
		require.Equal(t, "error", page.Rules[1].Severity)
		v := Views(page.Rules)
		require.Equal(t, "critical", v[0].Severity)
		require.Equal(t, "notice", v[0].LatestSeverity)
		require.Empty(t, v[1].LatestSeverity)
	}
	since := hour.Add(-time.Hour)
	asset, err := repo.ForAsset(ctx, id, since)
	require.NoError(t, err)
	check(t, asset)
	pod, err := repo.ForPod(ctx, cluster+"/pod/shop/x", id, "shop", "web-1", since)
	require.NoError(t, err)
	check(t, pod)

	unmatched := make([]Row, 0, 3)
	for _, r := range []Row{
		lowered(hour, "critical", "was critical"), lowered(hour.Add(3*time.Hour), "notice", "now notice"), errRule,
	} {
		r.AssetID, r.Pod = "", "ghost-1"
		unmatched = append(unmatched, r)
	}
	require.NoError(t, repo.Insert(ctx, unmatched))
	um, err := repo.Unmatched(ctx, cluster, since)
	require.NoError(t, err)
	check(t, um)
}

// The read window is 168 whole hour buckets ending with the current hour: a
// sample one hour before it is out, the oldest bucket's first instant is in, and
// the active hours, the days they fall on and the window agree.
func TestCHRepo_WindowEdges(t *testing.T) {
	repo, _, cluster := testRepo(t)
	ctx := context.Background()
	now := time.Now().UTC()
	since := windowStart(now)
	id := cluster + "/deployment/shop/web"
	var rows []Row
	for h := since.Add(-time.Hour); !h.After(now.Truncate(time.Hour)); h = h.Add(time.Hour) {
		r := sample(cluster, h, "hour")
		r.AssetID = id
		rows = append(rows, r)
	}
	justBefore := sample(cluster, since.Add(-time.Millisecond), "just before")
	justBefore.AssetID, justBefore.Rule = id, "Only before the window"
	rows = append(rows, justBefore)
	require.NoError(t, repo.Insert(ctx, rows))

	page, err := repo.ForAsset(ctx, id, since)
	require.NoError(t, err)
	require.Len(t, page.Rules, 1, "a rule seen only before the window is not in it")
	s := page.Rules[0]
	require.Equal(t, 168, s.ActiveHours)
	require.Equal(t, since, s.ActiveHourStarts[0], "the oldest bucket starts at the window start")
	require.Equal(t, now.Truncate(time.Hour), s.ActiveHourStarts[167])
	require.GreaterOrEqual(t, s.ActiveDays(), 7)
	require.LessOrEqual(t, s.ActiveDays(), 8, "168 hours touch 7 or 8 UTC dates")
}
