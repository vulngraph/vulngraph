//go:build integration

package finding

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestRankedPageLatestPrefixAndFallback(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" || os.Getenv("TEST_CLICKHOUSE_ADMIN_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	admin, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_ADMIN_URL"), 1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	for _, table := range []string{"findings", "finding_enrichment"} {
		require.NoError(t, admin.Exec(ctx, "SELECT throwIf(count()!=0,'requires empty isolated tables') FROM "+table))
		require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES "+table))
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, admin.Exec(cleanup, "SYSTEM START MERGES "+table))
			require.NoError(t, admin.Exec(cleanup, "DELETE FROM "+table+" WHERE startsWith(id,'ranked-test-') SETTINGS mutations_sync=1"))
		}
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	version := base
	r := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	write := func(id, source string, offset int, resolved bool) {
		t.Helper()
		version = base.Add(time.Duration(offset) * time.Second)
		f := Finding{ID: "ranked-test-" + id, Source: source, Type: "test", Severity: SeverityHigh, ResourceID: "ranked-test-resource", DetectedAt: base, Title: id}
		if resolved {
			f.ResolvedAt = version
		}
		require.NoError(t, r.Upsert(ctx, []Finding{f}))
	}
	enrich := func(id string, score uint8, offset int) {
		t.Helper()
		require.NoError(t, r.UpsertEnrichment(ctx, []Enrichment{{ID: "ranked-test-" + id, Score: score, EnrichedAt: base.Add(time.Duration(offset) * time.Second)}}))
	}
	write("reopen", "a", 1, true)
	write("reopen", "a", 3, false)
	write("tie-z", "a", 1, false)
	write("tie-a", "a", 1, false)
	write("cross", "a", 1, false)
	write("cross", "b", 2, false)
	write("gone", "a", 1, false)
	write("gone", "b", 3, true) // Global-ID collapse must precede resolution.
	write("gone", "a", 2, false)
	write("cleared", "a", 1, false)
	write("missing", "a", 1, false)
	enrich("reopen", 95, 1)
	enrich("tie-z", 80, 1)
	enrich("tie-a", 80, 1)
	enrich("cross", 75, 1)
	enrich("gone", 99, 1)
	enrich("orphan", 100, 1)
	enrich("cleared", 100, 1)
	enrich("cleared", 0, 3)
	enrich("cleared", 99, 2) // Late old score cannot restore a cleared positive.
	assertPage := func(f Filter, want []string, fast bool) []Finding {
		t.Helper()
		_, complete, e := r.rankedListKeys(ctx, f)
		require.NoError(t, e)
		require.Equal(t, fast, complete)
		rows, e := r.List(ctx, f)
		require.NoError(t, e)
		ids := make([]string, len(rows))
		for i, row := range rows {
			ids[i] = row.ID
		}
		full := make([]string, len(want))
		for i, id := range want {
			full[i] = "ranked-test-" + id
		}
		require.Equal(t, full, ids)
		return rows
	}
	f := Filter{SortByScore: true, Limit: 2}
	first := assertPage(f, []string{"reopen", "tie-z"}, true)
	f.Cursor = EncodeCursor(first[1], true)
	second := assertPage(f, []string{"tie-a", "cross"}, true)
	require.Equal(t, "b", second[1].Source)
	f.Cursor = EncodeCursor(second[1], true)
	assertPage(Filter{SortByScore: true, Limit: 1, Cursor: f.Cursor}, []string{"missing"}, false)
	last := assertPage(f, []string{"missing", "cleared"}, false)
	f.Cursor = EncodeCursor(last[1], true)
	assertPage(f, nil, false)
	assertPage(Filter{SortByScore: true, Limit: 129}, []string{"reopen", "tie-z", "tie-a", "cross", "missing", "cleared"}, false)
	for _, limit := range []int{0, 201} {
		assertPage(Filter{SortByScore: true, Limit: limit}, []string{"reopen", "tie-z", "tie-a", "cross", "missing", "cleared"}, false)
	}
	_, err = r.List(ctx, Filter{SortByScore: true, Limit: 2, Cursor: "bad cursor"})
	require.ErrorIs(t, err, ErrBadCursor)
	// A seek beyond the first 128 tied rows must constrain ranking itself.
	var extra []Finding
	var extraScores []Enrichment
	for i := range 240 {
		id := fmt.Sprintf("ranked-test-extra-%03d", i)
		extra = append(extra, Finding{ID: id, Source: "a", Severity: SeverityHigh, DetectedAt: base})
		extraScores = append(extraScores, Enrichment{ID: id, Score: 50, EnrichedAt: base})
	}
	require.NoError(t, r.Upsert(ctx, extra))
	require.NoError(t, r.UpsertEnrichment(ctx, extraScores))
	assertPage(Filter{SortByScore: true, Limit: 2, Cursor: EncodeCursor(Finding{ID: "ranked-test-extra-032", Score: 50}, true)}, []string{"extra-031", "extra-030"}, true)
	// No limit is the default page, and takes the shortcut once enough valid
	// positive rows exist to fill it.
	defaultPage := []string{"reopen", "tie-z", "tie-a", "cross"}
	for i := 239; len(defaultPage) < DefaultLimit; i-- {
		defaultPage = append(defaultPage, fmt.Sprintf("extra-%03d", i))
	}
	firstDefault := assertPage(Filter{SortByScore: true}, defaultPage, true)
	// The short remainder proves nothing, so the last page is the full query's.
	var rest []string
	for i := 43; i >= 0; i-- {
		rest = append(rest, fmt.Sprintf("extra-%03d", i))
	}
	assertPage(Filter{SortByScore: true, Cursor: EncodeCursor(firstDefault[DefaultLimit-1], true)},
		append(rest, "missing", "cleared"), false)
	// Two different scores at the same latest millisecond make the winner
	// ambiguous. An older conflict ceases to matter after a newer clear.
	write("ambiguous", "a", 1, false)
	enrich("ambiguous", 99, 2)
	enrich("ambiguous", 1, 2)
	_, complete, err := r.rankedListKeys(ctx, Filter{SortByScore: true, Limit: 2})
	require.NoError(t, err)
	require.False(t, complete)
	enrich("ambiguous", 0, 3)
	assertPage(Filter{SortByScore: true, Limit: 2}, []string{"reopen", "tie-z"}, true)
	// A prefix crowded by non-finding IDs must fall back, not silently return
	// an empty/short page or discard the valid positive rows beyond the prefix.
	var orphans []Enrichment
	for i := range rankedPageCandidates {
		orphans = append(orphans, Enrichment{ID: fmt.Sprintf("ranked-test-orphan-%03d", i), Score: 100, EnrichedAt: base})
	}
	require.NoError(t, r.UpsertEnrichment(ctx, orphans))
	assertPage(Filter{SortByScore: true, Limit: 2}, []string{"reopen", "tie-z"}, false)
	var resolved []Finding
	for _, e := range orphans {
		resolved = append(resolved, Finding{ID: e.ID, Source: "a", Severity: SeverityHigh, DetectedAt: base, ResolvedAt: base})
	}
	require.NoError(t, r.Upsert(ctx, resolved))
	assertPage(Filter{SortByScore: true, Limit: 2}, []string{"reopen", "tie-z"}, false)
	canceled, stop := context.WithCancel(ctx)
	stop()
	_, _, err = r.rankedListKeys(canceled, Filter{SortByScore: true, Limit: 2})
	require.Error(t, err, "query errors must not become an incomplete-prefix fallback")
}
