package jobs

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/notify"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

type batchWorkReader struct {
	*fakeFetcher
	err error
}

func (r *batchWorkReader) ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error) {
	return r.BySourceIDs(ctx, "", ids)
}
func (r *batchWorkReader) BySourceIDs(_ context.Context, source string, ids []string) ([]finding.Finding, error) {
	if r.err != nil {
		return nil, r.err
	}
	var out []finding.Finding
	for _, id := range ids {
		if f, ok := r.findings[id]; ok && (source == "" || source == f.Source) {
			out = append(out, f)
		}
	}
	return out, nil
}

type batchWorkScorer struct {
	ids   []string
	after func()
	err   error
}

func (s *batchWorkScorer) Enrich(_ context.Context, f finding.Finding) (enrich.Score, error) {
	s.ids = append(s.ids, f.ID)
	if f.Severity == finding.SeverityCritical {
		return enrich.Score{Value: 90, Band: enrich.BandPage}, s.err
	}
	return enrich.Score{Value: 30, Band: enrich.BandMonitor}, s.err
}
func (s *batchWorkScorer) EnrichBatch(ctx context.Context, rows []finding.Finding) ([]enrich.Score, error) {
	var out []enrich.Score
	for _, f := range rows {
		score, err := s.Enrich(ctx, f)
		if err != nil {
			return nil, err
		}
		out = append(out, score)
	}
	if s.after != nil {
		s.after()
	}
	return out, nil
}

type batchWorkCache struct {
	*fakeEnrichCache
	reads, writes  int
	afterBegin     func()
	beforeComplete func()
}

func (c *batchWorkCache) GetBatch(_ context.Context, ids []string) (map[string]enrichcache.Entry, error) {
	c.reads++
	if c.getErr != nil {
		return nil, c.getErr
	}
	out := map[string]enrichcache.Entry{}
	for _, id := range ids {
		if e, ok := c.entries[id]; ok {
			out[id] = e
		}
	}
	return out, nil
}
func (c *batchWorkCache) PutBatch(ctx context.Context, entries []enrichcache.Entry) error {
	c.writes++
	for _, e := range entries {
		if err := c.Put(ctx, e); err != nil {
			return err
		}
	}
	return nil
}

func (c *batchWorkCache) BeginBatch(ctx context.Context, token string, expected []enrichcache.ExpectedEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, e := range expected {
		got, exists := c.entries[e.FindingID]
		if exists != e.Exists || (exists && !reflect.DeepEqual(got, e.Entry)) {
			return enrichcache.ErrBatchChanged
		}
	}
	c.writes++
	for _, e := range expected {
		entry := e.Entry
		entry.FindingID = e.FindingID
		entry.InputFP = token
		if !e.Exists {
			entry.EnrichedAt = time.Unix(0, 0).UTC()
		}
		c.entries[e.FindingID] = entry
	}
	if c.afterBegin != nil {
		c.afterBegin()
	}
	return nil
}

func (c *batchWorkCache) CompleteBatch(ctx context.Context, token string, entries []enrichcache.Entry) error {
	if c.beforeComplete != nil {
		c.beforeComplete()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, e := range entries {
		if c.entries[e.FindingID].InputFP == token {
			if err := c.Put(ctx, e); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestBatchWorkerMatchesSingletonCacheAndAlerts(t *testing.T) {
	rows := []finding.Finding{
		{ID: "fresh", Source: "one", Severity: finding.SeverityHigh, Score: 30},
		{ID: "changed", Source: "one", Severity: finding.SeverityCritical, Score: 30},
		{ID: "never", Source: "two", Severity: finding.SeverityHigh},
		{ID: "resolved", Source: "two", Severity: finding.SeverityCritical, ResolvedAt: gateNow},
		{ID: "version", Source: "two", Severity: finding.SeverityCritical, Score: 90},
	}
	baselineCache := newFakeEnrichCache()
	baselineCache.entries["fresh"] = cachedFP(rows[0], time.Minute)
	baselineCache.entries["never"] = cachedFP(rows[2], time.Minute) // A zero score still requires scoring.
	version := cachedFP(rows[4], time.Minute)
	version.InputFP = "old-logic"
	version.ContextFP = enrichcache.ContextFingerprint(fingerprintInput(rows[4]))
	version.ScoreBand = string(enrich.BandPage)
	baselineCache.entries["version"] = version
	candidateCache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
	candidateCache.entries = maps.Clone(baselineCache.entries)
	baseScore, candidateScore := &batchWorkScorer{}, &batchWorkScorer{}
	baseAlerts, candidateAlerts := &alertRecorder{}, &alertRecorder{}
	base := &EnrichWorker{findings: newFakeFetcher(rows...), enrich: baseScore, cache: baselineCache, notify: baseAlerts, now: func() time.Time { return gateNow }}
	reader := &batchWorkReader{fakeFetcher: newFakeFetcher(rows...)}
	candidate := &EnrichWorker{findings: reader, enrich: candidateScore, cache: candidateCache, notify: candidateAlerts, now: func() time.Time { return gateNow }}
	inputs := make([]enrichwork.Input, 0, len(rows)+1)
	for _, f := range rows {
		require.NoError(t, base.Work(t.Context(), &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: f.ID}}))
		inputs = append(inputs, enrichwork.Input{ID: f.ID, Source: f.Source})
	}
	inputs = append(inputs, enrichwork.Input{ID: "missing", Source: "one"})
	require.NoError(t, (&batchEnrichmentProcessor{worker: candidate, findings: reader}).ProcessEnrichment(t.Context(), inputs))
	require.Equal(t, []string{"changed", "never", "version"}, candidateScore.ids)
	require.Equal(t, baseScore.ids, candidateScore.ids)
	require.Equal(t, baselineCache.entries, candidateCache.entries)
	require.Equal(t, baselineCache.alerts, candidateCache.alerts)
	require.Len(t, baseAlerts.sent, 1)
	require.Len(t, candidateAlerts.sent, 1)
	require.Equal(t, baseAlerts.sent[0].Title, candidateAlerts.sent[0].Title)
	require.Equal(t, 1, candidateCache.reads)
	require.Equal(t, 1, candidateCache.writes)
}

func TestBatchWorkerResolveDeleteAndRecheckFailure(t *testing.T) {
	for _, mode := range []string{"resolved", "deleted", "read_error", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := finding.Finding{ID: "page", Source: "one", Severity: finding.SeverityCritical}
			reader := &batchWorkReader{fakeFetcher: newFakeFetcher(f)}
			cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
			alerts := &alertRecorder{}
			scorer := &batchWorkScorer{after: func() {
				switch mode {
				case "resolved":
					f.ResolvedAt = gateNow
					reader.findings[f.ID] = f
				case "deleted":
					delete(reader.findings, f.ID)
				case "read_error":
					reader.err = errors.New("unknown lifecycle")
				case "canceled":
					cancel()
				}
			}}
			w := &EnrichWorker{findings: reader, enrich: scorer, cache: cache, notify: alerts}
			err := (&batchEnrichmentProcessor{worker: w, findings: reader}).ProcessEnrichment(ctx, []enrichwork.Input{{ID: f.ID, Source: f.Source}})
			if mode == "read_error" || mode == "canceled" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.True(t, enrichcache.IsPendingBatch(cache.entries[f.ID].InputFP))
			require.True(t, cache.entries[f.ID].EnrichedAt.Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)))
			require.Empty(t, alerts.sent)
			require.Equal(t, 1, cache.writes)
		})
	}
}

type cancelBatchNotifier struct {
	recorder alertRecorder
	cancel   context.CancelFunc
	once     bool
}

func (n *cancelBatchNotifier) Deliver(ctx context.Context, msg notify.Notification) (int, error) {
	count, err := n.recorder.Deliver(ctx, msg)
	if !n.once {
		n.once = true
		n.cancel()
	}
	return count, err
}

func TestBatchWorkerRetriesUnfinishedCacheAndTails(t *testing.T) {
	for _, where := range []string{"after_begin", "mid_tail"} {
		t.Run(where, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rows := []finding.Finding{{ID: "first", Source: "one", Severity: finding.SeverityCritical}, {ID: "second", Source: "one", Severity: finding.SeverityCritical}}
			reader := &batchWorkReader{fakeFetcher: newFakeFetcher(rows...)}
			cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
			for _, f := range rows {
				cache.entries[f.ID] = cachedFP(f, time.Minute)
			} // Fresh FP plus score zero must still retry after publication.
			if where == "after_begin" {
				cache.afterBegin = cancel
			}
			scorer := &batchWorkScorer{after: func() {
				for _, f := range rows {
					f.Score = 90
					reader.findings[f.ID] = f
				}
			}}
			alerts := &cancelBatchNotifier{cancel: cancel, once: where != "mid_tail"}
			worker := &EnrichWorker{findings: reader, enrich: scorer, cache: cache, notify: alerts, now: func() time.Time { return gateNow }}
			batch := &batchEnrichmentProcessor{worker: worker, findings: reader}
			inputs := []enrichwork.Input{{ID: "first", Source: "one"}, {ID: "second", Source: "one"}}
			require.ErrorIs(t, batch.ProcessEnrichment(ctx, inputs), context.Canceled)
			for _, id := range []string{"first", "second"} {
				require.True(t, enrichcache.IsPendingBatch(cache.entries[id].InputFP))
				require.Equal(t, gateNow.Add(-time.Minute), cache.entries[id].EnrichedAt, "an unfinished marker preserves the prior legitimate timestamp")
			}
			cache.afterBegin = nil
			alerts.once = true
			require.NoError(t, batch.ProcessEnrichment(t.Context(), inputs))
			require.Equal(t, []string{"first", "second", "first", "second"}, scorer.ids)
			require.Len(t, alerts.recorder.sent, 2, "both tails run; the fake durable alert state suppresses the already delivered prefix")
			for _, f := range rows {
				require.Equal(t, enrichcache.Fingerprint(fingerprintInput(f)), cache.entries[f.ID].InputFP)
			}
		})
	}
}

func TestBatchCompletionPreservesAlertAndConcurrentInvalidation(t *testing.T) {
	for _, mode := range []string{"delivery_failed", "external_invalidation", "pending_is_not_version_only"} {
		t.Run(mode, func(t *testing.T) {
			f := finding.Finding{ID: "critical", Source: "one", Severity: finding.SeverityCritical, Score: 90}
			reader := &batchWorkReader{fakeFetcher: newFakeFetcher(f)}
			cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
			if mode == "pending_is_not_version_only" {
				entry := cachedFP(f, time.Minute)
				entry.InputFP = enrichcache.PendingBatchPrefix + "previous"
				entry.ContextFP = enrichcache.ContextFingerprint(fingerprintInput(f))
				entry.ScoreBand = string(enrich.BandPage)
				cache.entries[f.ID] = entry
			}
			alerts := &alertRecorder{failing: mode == "delivery_failed"}
			if mode == "external_invalidation" {
				cache.beforeComplete = func() { require.NoError(t, cache.InvalidateFingerprints(t.Context(), []string{f.ID})) }
			}
			w := &EnrichWorker{findings: reader, enrich: &batchWorkScorer{}, cache: cache, notify: alerts, now: func() time.Time { return gateNow }}
			require.NoError(t, (&batchEnrichmentProcessor{worker: w, findings: reader}).ProcessEnrichment(t.Context(), []enrichwork.Input{{ID: f.ID, Source: f.Source}}))
			require.Len(t, alerts.sent, 1, "an unfinished token is not an old logic-version fingerprint")
			if mode != "pending_is_not_version_only" {
				require.Empty(t, cache.entries[f.ID].InputFP, "conditional finalization must not erase explicit invalidation")
			}
		})
	}
}
