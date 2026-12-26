//go:build integration

package finding

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

// rankedPageFixture is an isolated findings store with merges stopped, so every
// written version stays visible to the raw scan.
type rankedPageFixture struct {
	t       *testing.T
	ctx     context.Context
	r       *CHRepo
	base    time.Time
	version time.Time
}

func newRankedPageFixture(t *testing.T) *rankedPageFixture {
	t.Helper()
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" || os.Getenv("TEST_CLICKHOUSE_ADMIN_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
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
	fx := &rankedPageFixture{t: t, ctx: ctx, base: base, version: base}
	fx.r = NewCHRepo(ch, WithClock(func() time.Time { return fx.version }))
	return fx
}

func (fx *rankedPageFixture) write(id, source string, offset int, resolved bool) {
	fx.t.Helper()
	fx.version = fx.base.Add(time.Duration(offset) * time.Second)
	f := Finding{ID: "ranked-test-" + id, Source: source, Type: "test", Severity: SeverityHigh, ResourceID: "ranked-test-resource", DetectedAt: fx.base, Title: id}
	if resolved {
		f.ResolvedAt = fx.version
	}
	// Each write is stamped at its own offset, as if by another process: one
	// repo never stamps behind its own last write (version).
	at := fx.version
	require.NoError(fx.t, NewCHRepo(fx.r.ch, WithClock(func() time.Time { return at })).Upsert(fx.ctx, []Finding{f}))
}

// enrichRow writes one enrichment version for id, offset seconds after base.
func (fx *rankedPageFixture) enrichRow(id string, offset int, e Enrichment) {
	fx.t.Helper()
	e.ID, e.EnrichedAt = "ranked-test-"+id, fx.base.Add(time.Duration(offset)*time.Second)
	require.NoError(fx.t, fx.r.UpsertEnrichment(fx.ctx, []Enrichment{e}))
}

func (fx *rankedPageFixture) enrich(id string, score uint8, offset int) {
	fx.t.Helper()
	fx.enrichRow(id, offset, Enrichment{Score: score})
}

// fullKeys is the page the full query selects for f.
func (fx *rankedPageFixture) fullKeys(f Filter) []string {
	fx.t.Helper()
	query, args, err := listKeysQuery(f)
	require.NoError(fx.t, err)
	ids := []string{}
	require.NoError(fx.t, fx.r.ch.Select(fx.r.withListBudget(fx.ctx, f), func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, query, args...))
	return ids
}

// assertPage requires List to return want for f, the shortcut to prove the
// page exactly when fast, and a proven page to be the full query's page.
func (fx *rankedPageFixture) assertPage(f Filter, want []string, fast bool) []Finding {
	fx.t.Helper()
	keys, complete, e := fx.r.rankedListKeys(fx.ctx, f)
	require.NoError(fx.t, e)
	require.Equal(fx.t, fast, complete)
	if complete {
		require.Equal(fx.t, fx.fullKeys(f), append([]string{}, keys...), "the shortcut and the full query must select the same page")
	}
	rows, e := fx.r.List(fx.ctx, f)
	require.NoError(fx.t, e)
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	full := make([]string, len(want))
	for i, id := range want {
		full[i] = "ranked-test-" + id
	}
	require.Equal(fx.t, full, ids)
	return rows
}

func TestRankedPageLatestPrefixAndFallback(t *testing.T) {
	fx := newRankedPageFixture(t)
	ctx, r, base := fx.ctx, fx.r, fx.base
	write, enrich, assertPage := fx.write, fx.enrich, fx.assertPage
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
	_, err := r.List(ctx, Filter{SortByScore: true, Limit: 2, Cursor: "bad cursor"})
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

// The landing views are filtered on enrichment columns. A filter is applied to
// the stored rows the scan reads and again to each candidate's latest row, so a
// stale version can neither place a finding nor hide one.
func TestRankedPageEnrichmentFilters(t *testing.T) {
	fx := newRankedPageFixture(t)
	mustFix := Enrichment{MustFixClass: "must_fix"}
	with := func(e Enrichment, score uint8) Enrichment { e.Score = score; return e }
	for _, id := range []string{"mf-a", "mf-b", "mf-c", "demoted", "promoted", "rescored", "zero-mf", "plain", "unenriched", "safe-lo"} {
		fx.write(id, "a", 1, false)
	}
	fx.write("resolved-mf", "a", 1, true)
	everything := Enrichment{MustFixClass: "must_fix", SafetyClass: "safe", OwnerTeam: "payments", OwnerSource: "codeowners", Environment: "prod"}
	fx.enrichRow("mf-a", 1, Enrichment{Score: 90, MustFixClass: "must_fix", OwnerTeam: "payments", OwnerSource: "codeowners", Environment: "prod"})
	fx.enrichRow("mf-b", 1, Enrichment{Score: 80, MustFixClass: "must_fix", SafetyClass: "safe", Environment: "staging"})
	fx.enrichRow("mf-c", 1, Enrichment{Score: 80, MustFixClass: "must_fix", OwnerSource: "none"})
	// Older row matches every filter at the top score; the newer one matches none.
	fx.enrichRow("demoted", 1, with(everything, 99))
	fx.enrichRow("demoted", 2, Enrichment{Score: 99})
	// Older row matches nothing at a higher score; the newer one is must-fix and safe.
	fx.enrichRow("promoted", 1, Enrichment{Score: 95})
	fx.enrichRow("promoted", 2, Enrichment{Score: 70, MustFixClass: "must_fix", SafetyClass: "safe"})
	// Must-fix in both versions: the stale higher score must not place it.
	fx.enrichRow("rescored", 1, Enrichment{Score: 97, MustFixClass: "must_fix", Environment: "dev"})
	fx.enrichRow("rescored", 2, Enrichment{Score: 60, MustFixClass: "must_fix", Environment: "prod"})
	fx.enrichRow("zero-mf", 1, mustFix)
	fx.enrichRow("plain", 1, Enrichment{Score: 100})
	fx.enrichRow("safe-lo", 1, Enrichment{Score: 10, SafetyClass: "safe"})
	fx.enrichRow("resolved-mf", 1, with(everything, 98))
	fx.enrichRow("orphan-mf", 1, with(everything, 100))

	// Pages 1-3 are full, so each is proven from the scan's highest rows.
	f := Filter{SortByScore: true, MustFixOnly: true, Limit: 2}
	first := fx.assertPage(f, []string{"mf-a", "mf-c"}, true)
	f.Cursor = EncodeCursor(first[1], true)
	second := fx.assertPage(f, []string{"mf-b", "promoted"}, true)
	require.Equal(t, uint8(70), second[1].Score, "a promoted finding ranks at its latest score")
	f.Cursor = EncodeCursor(second[1], true)
	third := fx.assertPage(f, []string{"rescored", "zero-mf"}, true)
	require.Equal(t, uint8(60), third[0].Score)
	// A seek into the zero-score tail stays with the full query.
	f.Cursor = EncodeCursor(third[1], true)
	fx.assertPage(f, nil, false)

	// The landing request has no limit. Its page is short, and proven because
	// the scan ran out of stored must-fix rows before its own limit.
	mustFixPage := []string{"mf-a", "mf-c", "mf-b", "promoted", "rescored", "zero-mf"}
	fx.assertPage(Filter{SortByScore: true, MustFixOnly: true}, mustFixPage, true)
	fx.assertPage(Filter{SortByScore: true, SafeOnly: true, MinScore: 60}, []string{"mf-b", "promoted"}, true)
	fx.assertPage(Filter{SortByScore: true, SafeOnly: true}, []string{"mf-b", "promoted", "safe-lo"}, true)
	fx.assertPage(Filter{SortByScore: true, MinScore: 85}, []string{"plain", "demoted", "mf-a"}, true)
	fx.assertPage(Filter{SortByScore: true, Owner: "payments"}, []string{"mf-a"}, true)
	fx.assertPage(Filter{SortByScore: true, Owner: OwnerUnowned}, []string{"mf-c"}, true)
	fx.assertPage(Filter{SortByScore: true, Environment: "prod"}, []string{"mf-a", "rescored"}, true)
	fx.assertPage(Filter{SortByScore: true, Environment: "staging"}, []string{"mf-b"}, true)
	fx.assertPage(Filter{SortByScore: true, MustFixOnly: true, Owner: "payments", Environment: "prod"}, []string{"mf-a"}, true)
	// Only a superseded row is in dev: the empty page is proven, not assumed.
	fx.assertPage(Filter{SortByScore: true, Environment: "dev"}, nil, true)
	fx.assertPage(Filter{SortByScore: true, Owner: "nobody"}, nil, true)

	// Filters on the findings table are invisible to the scan.
	fx.assertPage(Filter{SortByScore: true, MustFixOnly: true, Source: "a"}, mustFixPage, false)
	fx.assertPage(Filter{SortByScore: true, MustFixOnly: true, Severity: SeverityHigh}, mustFixPage, false)
	fx.assertPage(Filter{SortByScore: true, MustFixOnly: true, IncludeResolved: true},
		append([]string{"resolved-mf"}, mustFixPage...), false)

	// Two rows at the same latest millisecond that disagree on the filter make
	// the answer ambiguous. A newer row settles it.
	fx.write("flap", "a", 1, false)
	fx.enrichRow("flap", 2, with(mustFix, 99))
	fx.enrichRow("flap", 2, Enrichment{Score: 99})
	_, complete, err := fx.r.rankedListKeys(fx.ctx, Filter{SortByScore: true, MustFixOnly: true})
	require.NoError(t, err)
	require.False(t, complete)
	fx.enrichRow("flap", 3, Enrichment{Score: 99})
	fx.assertPage(Filter{SortByScore: true, MustFixOnly: true}, mustFixPage, true)

	// Superseded must-fix rows crowd the top of a small sample. It is full and
	// holds no valid candidate, which proves nothing: the full query answers.
	// The default page samples enough rows to run out of them and stays proven.
	var crowd []Finding
	var was, now []Enrichment
	for i := range rankedPageCandidates {
		id := fmt.Sprintf("ranked-test-crowd-%03d", i)
		crowd = append(crowd, Finding{ID: id, Source: "a", Severity: SeverityHigh, DetectedAt: fx.base})
		was = append(was, Enrichment{ID: id, Score: 100, MustFixClass: "must_fix", EnrichedAt: fx.base.Add(time.Second)})
		now = append(now, Enrichment{ID: id, Score: 100, EnrichedAt: fx.base.Add(2 * time.Second)})
	}
	require.NoError(t, fx.r.Upsert(fx.ctx, crowd))
	require.NoError(t, fx.r.UpsertEnrichment(fx.ctx, was))
	require.NoError(t, fx.r.UpsertEnrichment(fx.ctx, now))
	fx.assertPage(Filter{SortByScore: true, MustFixOnly: true, Limit: 2}, []string{"mf-a", "mf-c"}, false)
	fx.assertPage(Filter{SortByScore: true, MustFixOnly: true}, mustFixPage, true)
}
