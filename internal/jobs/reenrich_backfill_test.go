package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

// fakeBackfiller records the pages it was asked to fill and serves drift.
type fakeBackfiller struct {
	pages   [][]string
	drifted []string
	done    int // 0: the whole page
	err     error
}

func (f *fakeBackfiller) BackfillPage(_ context.Context, _ enrichcache.Field, ids []string) (int, []string, error) {
	f.pages = append(f.pages, ids)
	done := len(ids)
	if f.done > 0 || f.err != nil {
		done = f.done
	}
	return done, f.drifted, f.err
}

// A pass backfills once no finding needs a re-score: the corpus walk ends,
// the backfilled field's due rows are filled in rounds under the same
// budget, a drifted row is admitted for a re-score at the corpus priority,
// and the pass is recorded complete only once nothing is due. While rows
// stay due after the walk it walks them again, a bounded number of times,
// and never records the pass complete over them.
func TestReenrichWorker_BackfillsOnceTheRescoresConverge(t *testing.T) {
	marker := &fakeMarker{pending: 3, backfillPages: map[enrichcache.Field][][]string{
		enrichcache.FieldDependents: {{"a", "b", "c"}},
	}}
	filler := &fakeBackfiller{drifted: []string{"b"}}
	pending := &fakePending{}
	w := &ReenrichWorker{findings: &fakePager{}, cache: marker, backfill: filler,
		pending: func(context.Context) reenrichPending { return pending }}

	next, err := w.round(batchCtx(t), corpusRound(""))
	require.NoError(t, err)
	require.NotNil(t, next)
	require.Equal(t, string(enrichcache.FieldDependents), next.Backfill, "the re-score walk is empty: backfill")
	require.Zero(t, next.Restarts)
	require.Zero(t, marker.marked, "a backfill is due")

	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, [][]string{{"a", "b", "c"}}, filler.pages)
	require.Equal(t, []string{"b"}, pending.ids, "a drifted row is re-scored")
	require.Equal(t, []int{reenrichPriority}, pending.priorities)
	require.GreaterOrEqual(t, reenrichPriority, enrichwork.RescorePriority, "a drifted row's re-score runs on the wave lane (reenrich_bulk)")
	require.Equal(t, "c", next.AfterID, "the cursor passes the filled rows")
	require.Equal(t, string(enrichcache.FieldDependents), next.Backfill)

	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, 1, next.Restarts, "still due after the walk: walked again")
	require.Equal(t, "", next.AfterID)
	require.Zero(t, marker.marked)

	marker.pending = 0
	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Nil(t, next)
	require.Equal(t, 1, marker.marked, "nothing due: the pass is complete")

	marker.pending = 3
	out := ReenrichAllArgs{Round: 9, Cutoff: time.Now().Unix(), Version: enrichcache.Signature(), Corpus: true,
		Backfill: string(enrichcache.FieldDependents), Restarts: reenrichMaxRestarts}
	next, err = w.round(batchCtx(t), out)
	require.NoError(t, err)
	require.Nil(t, next, "out of restarts: stop loudly")
	require.Equal(t, 1, marker.marked, "and never record complete over due rows")
}

// A failed backfill page keeps the cursor before it and spends a skip; a
// partly filled page advances past only what it filled. A due backfill with
// no backfiller wired, or an unread due count, never records the pass
// complete.
func TestReenrichWorker_BackfillFailureKeepsItsCursor(t *testing.T) {
	marker := &fakeMarker{pending: 3, backfillPages: map[enrichcache.Field][][]string{
		enrichcache.FieldDependents: {{"a", "b"}, {"a", "b"}},
	}}
	filler := &fakeBackfiller{err: errors.New("clickhouse down")}
	w := &ReenrichWorker{findings: &fakePager{}, cache: marker, backfill: filler,
		pending: func(context.Context) reenrichPending { return &fakePending{} }}
	args := corpusRound("f-0")
	args.Backfill = string(enrichcache.FieldDependents)
	next, err := w.round(batchCtx(t), args)
	require.NoError(t, err)
	require.Equal(t, "f-0", next.AfterID)
	require.Equal(t, 1, next.Skips)

	filler.done = 1
	next, err = w.round(batchCtx(t), args)
	require.NoError(t, err)
	require.Equal(t, "a", next.AfterID, "only the filled prefix is passed")

	unwired := &ReenrichWorker{findings: &fakePager{}, cache: &fakeMarker{pending: 3},
		pending: func(context.Context) reenrichPending { return &fakePending{} }}
	next, err = unwired.round(batchCtx(t), corpusRound(""))
	require.NoError(t, err)
	require.Nil(t, next)
	require.Zero(t, unwired.cache.(*fakeMarker).marked, "a backfill nothing here can run is not done")

	unread := &fakeMarker{pendingErr: errors.New("pg down")}
	w = &ReenrichWorker{findings: &fakePager{}, cache: unread, backfill: filler,
		pending: func(context.Context) reenrichPending { return &fakePending{} }}
	_, err = w.round(batchCtx(t), corpusRound(""))
	require.Error(t, err)
	require.Zero(t, unread.marked)
}

type fakeBackfillReader struct {
	rows  map[string]finding.Finding
	pages [][]string
	err   error
}

func (f *fakeBackfillReader) ByIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	f.pages = append(f.pages, ids)
	if f.err != nil {
		return nil, f.err
	}
	var out []finding.Finding
	for _, id := range ids {
		if r, ok := f.rows[id]; ok {
			out = append(out, r)
		}
	}
	return out, nil
}

type fakeBackfillEnricher struct {
	rows [][]string
	res  func([]finding.Finding) enrich.BackfillResult
}

func (f *fakeBackfillEnricher) Backfill(_ context.Context, _ enrichcache.Field, rows []finding.Finding) (enrich.BackfillResult, error) {
	var ids []string
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	f.rows = append(f.rows, ids)
	return f.res(rows), nil
}

// The runner reads each page fresh, leaves resolved, alert-only and vanished
// findings out (and clears their fingerprints, so they leave the due set),
// records each filled finding at its own key's version, never an unmeasured
// one, passes drift up, and stops starting pages once its budget is spent.
func TestBackfillRunner_FillsPagesAndRecordsOnlyWhatItFilled(t *testing.T) {
	rows := map[string]finding.Finding{}
	var ids []string
	for i := range 300 {
		id := fmt.Sprintf("f-%03d", i)
		ids = append(ids, id)
		rows[id] = finding.Finding{ID: id, Source: "cspm", CheckID: "c", Type: "misconfiguration"}
	}
	resolved := rows["f-001"]
	resolved.ResolvedAt = time.Now()
	rows["f-001"] = resolved
	delete(rows, "f-002")
	reader := &fakeBackfillReader{rows: rows}
	filler := &fakeBackfillEnricher{res: func(page []finding.Finding) enrich.BackfillResult {
		var r enrich.BackfillResult
		for _, f := range page {
			switch f.ID {
			case "f-003":
				r.Drifted = append(r.Drifted, f.ID)
			case "f-004":
				r.Unmeasured = append(r.Unmeasured, f.ID)
			default:
				r.Filled = append(r.Filled, f.ID)
			}
		}
		return r
	}}
	marker := &fakeMarker{}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clock := now
	runner := &backfillRunner{findings: reader, enrich: filler, cache: marker, now: func() time.Time { return clock }}

	done, drifted, err := runner.BackfillPage(t.Context(), enrichcache.FieldDependents, ids)
	require.NoError(t, err)
	require.Equal(t, 300, done)
	require.Equal(t, []string{"f-003"}, drifted)
	require.Len(t, reader.pages, 3, "pages of enrich.MaxBatchFindings")
	require.Len(t, reader.pages[0], enrich.MaxBatchFindings)
	require.ElementsMatch(t, []string{"f-001", "f-002"}, marker.invalidated, "resolved and vanished findings leave the due set")
	require.Len(t, marker.filled, 300-4)
	require.NotContains(t, marker.filled, "f-003")
	require.NotContains(t, marker.filled, "f-004", "an unmeasured finding stays due")
	require.Equal(t, enrichcache.Key{Source: "cspm", CheckID: "c", Type: "misconfiguration"}, marker.filled["f-000"])

	reader.pages = nil
	runner.now = func() time.Time { clock = clock.Add(backfillRoundBudget); return clock }
	done, _, err = runner.BackfillPage(t.Context(), enrichcache.FieldDependents, ids)
	require.NoError(t, err)
	require.Equal(t, enrich.MaxBatchFindings, done, "a spent budget starts no further page")
	require.Len(t, reader.pages, 1)

	reader.err = errors.New("clickhouse down")
	runner.now = nil
	done, _, err = runner.BackfillPage(t.Context(), enrichcache.FieldDependents, ids)
	require.Error(t, err)
	require.Zero(t, done)
}

// A drifted row is re-scored, not just admitted: its inputs did not move as
// the change gate sees them (no dependents count is hashed, and a backfilled
// field is not in the fingerprint prefix), so the round clears its
// fingerprint before admitting it, and the enrich visit then recomputes it
// instead of skipping it as fresh. A clear that fails admits nothing: the
// row stays due rather than burning a skipped visit.
func TestReenrichWorker_DriftedBackfillRowIsRecomputed(t *testing.T) {
	f := finding.Finding{ID: "b", Source: "cspm", CheckID: "c", Type: "misconfiguration", Severity: finding.SeverityHigh, Score: 40}
	cache := newFakeEnrichCache()
	cache.entries[f.ID] = cachedFP(f, time.Minute)
	enricher := &EnrichWorker{cache: cache, now: func() time.Time { return gateNow }}
	_, skip := enricher.prepareEnrichment(t.Context(), f, cache.entries[f.ID], true, "")
	require.True(t, skip, "before the backfill the row is fresh to the change gate")

	marker := &fakeMarker{pending: 1, forward: cache, backfillPages: map[enrichcache.Field][][]string{
		enrichcache.FieldDependents: {{f.ID}},
	}}
	pending := &fakePending{}
	w := &ReenrichWorker{findings: &fakePager{}, cache: marker, backfill: &fakeBackfiller{drifted: []string{f.ID}},
		pending: func(context.Context) reenrichPending { return pending }}
	args := corpusRound("")
	args.Backfill = string(enrichcache.FieldDependents)
	_, err := w.round(batchCtx(t), args)
	require.NoError(t, err)
	require.Equal(t, []string{f.ID}, pending.ids)
	_, skip = enricher.prepareEnrichment(t.Context(), f, cache.entries[f.ID], true, "")
	require.False(t, skip, "the admitted visit recomputes the drifted row")

	failing := &fakeMarker{pending: 1, invalidateErr: errors.New("pg down"), backfillPages: map[enrichcache.Field][][]string{
		enrichcache.FieldDependents: {{f.ID}},
	}}
	none := &fakePending{}
	w = &ReenrichWorker{findings: &fakePager{}, cache: failing, backfill: &fakeBackfiller{drifted: []string{f.ID}},
		pending: func(context.Context) reenrichPending { return none }}
	_, err = w.round(batchCtx(t), args)
	require.NoError(t, err)
	require.Empty(t, none.ids, "an uncleared drifted row would be skipped as fresh: none is admitted")
}
