package jobs

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
)

// memoryChangeRuns is change_runs in memory.
type memoryChangeRuns struct {
	mu         sync.Mutex
	runs       map[int64]changeRun
	synced     map[int64]time.Time
	correlated map[int64]bool
	visible    map[int64]bool
	err        error
}

func newMemoryChangeRuns() *memoryChangeRuns {
	return &memoryChangeRuns{runs: map[int64]changeRun{}, synced: map[int64]time.Time{},
		correlated: map[int64]bool{}, visible: map[int64]bool{}}
}

func (m *memoryChangeRuns) Record(_ context.Context, run changeRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runs[run.ID] = run
	return m.err
}

func (m *memoryChangeRuns) Synced(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.synced[id] = time.Now()
	return m.err
}

func (m *memoryChangeRuns) Correlated(_ context.Context, ids []int64) ([]changeRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []changeRun
	for _, id := range ids {
		if r, ok := m.runs[id]; ok && !m.correlated[id] {
			m.correlated[id] = true
			out = append(out, r)
		}
	}
	return out, m.err
}

func (m *memoryChangeRuns) Visible(_ context.Context, readAt time.Time) ([]changeRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []changeRun
	for id, at := range m.synced {
		if at.Before(readAt) && !m.visible[id] {
			m.visible[id] = true
			out = append(out, m.runs[id])
		}
	}
	return out, m.err
}

func TestSyncTriggerAndChangeOrigin(t *testing.T) {
	start := time.UnixMilli(5_000_000)
	created := time.UnixMilli(4_000_000)
	job := func(args SyncConnectorArgs) *river.Job[SyncConnectorArgs] {
		return &river.Job[SyncConnectorArgs]{JobRow: &rivertype.JobRow{ID: 9, CreatedAt: created}, Args: args}
	}
	tests := []struct {
		name     string
		args     SyncConnectorArgs
		measured bool
		trigger  string
		origin   string
		ms       int64
	}{
		{"periodic", SyncConnectorArgs{Trigger: syncTriggerPeriodic}, false, syncTriggerPeriodic, obs.ChangeOriginSync, start.UnixMilli()},
		{"manual", SyncConnectorArgs{Trigger: syncTriggerManual}, false, syncTriggerManual, obs.ChangeOriginSync, start.UnixMilli()},
		{"webhook measures from its arrival", SyncConnectorArgs{Trigger: syncTriggerWebhook}, false, syncTriggerWebhook, obs.ChangeOriginWebhook, created.UnixMilli()},
		{"cloudtrail read in full", SyncConnectorArgs{Trigger: syncTriggerCloudTrail, ChangedAt: 1234}, true, syncTriggerCloudTrail, obs.ChangeOriginCloudTrail, 1234},
		{"cloudtrail that missed a scope measures the pipeline only", SyncConnectorArgs{Trigger: syncTriggerCloudTrail, ChangedAt: 1234}, false, syncTriggerCloudTrail, obs.ChangeOriginSync, start.UnixMilli()},
		{"a job from before triggers, probed", SyncConnectorArgs{ChangedAt: 1234}, true, syncTriggerCloudTrail, obs.ChangeOriginCloudTrail, 1234},
		{"a job from before triggers, scheduled", SyncConnectorArgs{}, false, syncTriggerPeriodic, obs.ChangeOriginSync, start.UnixMilli()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.trigger, syncTrigger(tt.args))
			origin, ms := syncChangeOrigin(job(tt.args), tt.measured, start)
			require.Equal(t, tt.origin, origin)
			require.Equal(t, tt.ms, ms)
		})
	}
}

// The coalescer's claim names every run behind it once, oldest first, and
// never more than a partial carries.
func TestClaimedIDsNameTheirRuns(t *testing.T) {
	ids, runs := claimedIDs([]sqlcgen.ClaimCorrelatePendingRow{
		{AssetID: "c", RunID: 7}, {AssetID: "a", RunID: 3}, {AssetID: "b", RunID: 7}, {AssetID: "d"},
	})
	require.Equal(t, []string{"a", "b", "c", "d"}, ids)
	require.Equal(t, []int64{3, 7}, runs, "an unnamed row names no run")

	many := make([]sqlcgen.ClaimCorrelatePendingRow, maxCorrelateRunIDs+10)
	for i := range many {
		many[i] = sqlcgen.ClaimCorrelatePendingRow{AssetID: "x", RunID: int64(len(many) - i)}
	}
	_, runs = claimedIDs(many)
	require.Len(t, runs, maxCorrelateRunIDs)
	require.Equal(t, int64(1), runs[0])
}

// A sync's run id reaches the partial correlate covering it: its log names
// the run, and the run's origin is measured once, at the first partial.
func TestPartialCorrelateLogsAndMeasuresItsRuns(t *testing.T) {
	runs := newMemoryChangeRuns()
	now := time.Now()
	require.NoError(t, runs.Record(t.Context(), changeRun{ID: 41, ConnectorID: "conn-a", Origin: obs.ChangeOriginWebhook, OriginMs: now.Add(-time.Minute).UnixMilli()}))
	metrics := obs.New()
	w := &CorrelateWorker{correlate: &fakeCorrelator{}, metrics: metrics, runs: runs}
	job := &river.Job[CorrelateArgs]{JobRow: &rivertype.JobRow{}, Args: CorrelateArgs{ChangedIDs: []string{"asset-1"}, RunIDs: []int64{41, 99}}}
	out := captureLog(t, func() { require.NoError(t, w.Work(t.Context(), job)) })

	require.Contains(t, out, `"sync_run_ids":[41,99]`)
	require.Contains(t, out, "partial correlation complete")
	line := logLineWith(t, out, "change latency: change to partial correlated")
	require.Contains(t, line, `"sync_run_id":41`)
	require.Contains(t, line, `"connector_id":"conn-a"`)
	require.Contains(t, line, `"origin":"webhook"`)
	require.Equal(t, 1, testutil.CollectAndCount(metrics.Registry(), "graph_change_latency_seconds"))

	out = captureLog(t, func() { require.NoError(t, w.Work(t.Context(), job)) })
	require.NotContains(t, out, "change latency", "a later partial over the same run is not a new sample")
}

// A sync's run id reaches the scored log: one line per run with its
// connector and count, and an input from before run ids is a CloudTrail one.
func TestScoredLineNamesTheRunAndItsConnector(t *testing.T) {
	now := time.Now()
	origin := now.Add(-10 * time.Minute).UnixMilli()
	inputs := []enrichwork.Input{
		{ID: "f1", ChangedAt: origin, RunID: 5, Origin: obs.ChangeOriginSync, ConnectorID: "conn-a"},
		{ID: "f2", ChangedAt: origin, RunID: 5, Origin: obs.ChangeOriginSync, ConnectorID: "conn-a"},
		{ID: "f3", ChangedAt: origin},
		{ID: "f4", ChangedAt: origin, RunID: 6},
		{ID: "f5"},
	}
	metrics := obs.New()
	out := captureLog(t, func() {
		(*ScoredLines)(nil).observe(t.Context(), metrics, scoredSamples(inputs), now)
	})
	lines := logLinesWith(out, "change latency: change to finding scored")
	require.Len(t, lines, 3, "one line per run, none per finding")
	require.Contains(t, lines[0], `"sync_run_id":5`)
	require.Contains(t, lines[0], `"connector_id":"conn-a"`)
	require.Contains(t, lines[0], `"count":2`)
	require.Contains(t, lines[0], `"origin":"sync"`)
	require.NotContains(t, lines[1], "sync_run_id", "a row from before run ids names no run")
	require.Contains(t, lines[1], `"origin":"cloudtrail"`, "and was a CloudTrail change")
	require.Contains(t, lines[2], `"sync_run_id":6`)
	require.Contains(t, lines[2], `"origin":"unknown"`, "a run without a kind is unknown, not measured")
	require.Equal(t, 2, testutil.CollectAndCount(metrics.Registry(), "graph_change_latency_seconds"), "sync and cloudtrail, not the unknown run")
}

// A large first sync scores its findings over hundreds of pages: the run's
// first page is logged at once, later pages fold into one line per interval,
// and the metric still counts every finding.
func TestScoredLinesFoldARunsPages(t *testing.T) {
	start := time.Now()
	origin := start.Add(-time.Minute).UnixMilli()
	page := func(run int64, n int) []changeRun {
		out := make([]changeRun, n)
		for i := range out {
			out[i] = changeRun{ID: run, ConnectorID: "conn-a", Origin: obs.ChangeOriginSync, OriginMs: origin}
		}
		return out
	}
	lines := NewScoredLines()
	metrics := obs.New()
	out := captureLog(t, func() {
		for i := range 500 {
			lines.observe(t.Context(), metrics, page(7, 128), start.Add(time.Duration(i)*100*time.Millisecond))
		}
	})
	got := logLinesWith(out, "finding scored")
	require.Len(t, got, 2, "50 seconds of pages: the first, and one fold after the interval")
	require.Contains(t, got[0], `"count":128`)
	require.Contains(t, got[1], `"count":38400`, "the 300 pages scored in the interval after the first")

	out = captureLog(t, func() {
		lines.observe(t.Context(), metrics, page(8, 1), start.Add(2*time.Minute))
	})
	got = logLinesWith(out, "finding scored")
	require.Len(t, got, 2, "another run's page logs the folded tail of run 7, and its own first page")
	require.Contains(t, got[0], `"sync_run_id":7`)
	require.Contains(t, got[0], `"count":25472`)
	require.Contains(t, got[1], `"sync_run_id":8`)
	require.Equal(t, uint64(500*128+1), histogramCount(t, metrics))
}

// A run's folded tail is logged on a quiet worker, once its interval has
// passed and never sooner, and what is still folded at stop is logged by Flush.
func TestScoredLinesFlushWithoutAnotherPage(t *testing.T) {
	start := time.Now()
	sample := []changeRun{{ID: 7, ConnectorID: "conn-a", Origin: obs.ChangeOriginSync, OriginMs: start.Add(-time.Minute).UnixMilli()}}
	lines := NewScoredLines()
	metrics := obs.New()
	out := captureLog(t, func() {
		lines.observe(t.Context(), metrics, sample, start)
		lines.observe(t.Context(), metrics, sample, start.Add(time.Second))
		lines.flushDue(t.Context(), start.Add(lines.every-time.Millisecond))
	})
	require.Len(t, logLinesWith(out, "finding scored"), 1, "the tail waits for its interval")
	out = captureLog(t, func() { lines.flushDue(t.Context(), start.Add(lines.every)) })
	got := logLinesWith(out, "finding scored")
	require.Len(t, got, 1, "a quiet worker logs the folded tail once its interval has passed")
	require.Contains(t, got[0], `"count":1`)
	out = captureLog(t, func() { lines.flushDue(t.Context(), start.Add(3*lines.every)) })
	require.Empty(t, logLinesWith(out, "finding scored"), "nothing folded, nothing logged")

	lines.observe(t.Context(), metrics, sample, start.Add(4*lines.every))
	out = captureLog(t, func() {
		lines.observe(t.Context(), metrics, sample, start.Add(4*lines.every+time.Second))
		lines.Flush(t.Context())
	})
	got = logLinesWith(out, "finding scored")
	require.Len(t, got, 1, "Flush logs the fold at stop, interval or not")
	require.Contains(t, got[0], `"sync_run_id":7`)
	out = captureLog(t, func() { lines.Flush(t.Context()) })
	require.Empty(t, logLinesWith(out, "finding scored"))
}

// Run ticks the flush until its context ends.
func TestScoredLinesRunFlushesOnItsTick(t *testing.T) {
	lines := NewScoredLines()
	lines.every = 10 * time.Millisecond
	sample := []changeRun{{ID: 9, Origin: obs.ChangeOriginSync, OriginMs: time.Now().Add(-time.Minute).UnixMilli()}}
	out := captureLog(t, func() {
		lines.observe(t.Context(), obs.New(), sample, time.Now())
		lines.observe(t.Context(), obs.New(), sample, time.Now())
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		lines.Run(ctx)
	})
	require.Len(t, logLinesWith(out, "finding scored"), 2, "the first page at once, the folded second on a tick")
}

func histogramCount(t *testing.T, metrics *obs.Metrics) uint64 {
	t.Helper()
	families, err := metrics.Registry().Gather()
	require.NoError(t, err)
	var n uint64
	for _, f := range families {
		if f.GetName() == "graph_change_latency_seconds" {
			for _, m := range f.GetMetric() {
				n += m.GetHistogram().GetSampleCount()
			}
		}
	}
	return n
}

// An engine sync counts a run visible when its writes landed before the sync
// read the load-set marker, after admission, not before the sync started. The
// measurement lives in EngineRefresher's sync path, so every engine sync (the
// loop's, the boot build, a tracked refresh) measures it.
func TestGraphRebuildVisibilityStartsAtTheMarkerRead(t *testing.T) {
	runs := newMemoryChangeRuns()
	now := time.Now()
	require.NoError(t, runs.Record(t.Context(), changeRun{ID: 3, ConnectorID: "conn-a", Origin: obs.ChangeOriginSync, OriginMs: now.UnixMilli()}))
	e := &fakeEngine{nodes: 1}
	e.err = func(int64) error {
		require.NoError(t, runs.Synced(t.Context(), 3)) // landed while the sync waited for admission
		e.setReadAt(time.Now().Add(time.Millisecond))
		return nil
	}
	r := newTestRefresher(e, &fakeRefreshCounter{}, &fakeLoadSetMarker{})
	r.measureVisibility(obs.New(), runs)
	out := captureLog(t, func() { require.NoError(t, r.Refresh(t.Context())) })
	require.Contains(t, logLineWith(t, out, "graph visible"), `"sync_run_id":3`)
}

// A sync that started after a run's writes landed makes it visible; one that
// started before does not.
func TestGraphRebuildMeasuresVisibleRuns(t *testing.T) {
	runs := newMemoryChangeRuns()
	now := time.Now()
	require.NoError(t, runs.Record(t.Context(), changeRun{ID: 8, ConnectorID: "conn-a", Origin: obs.ChangeOriginCloudTrail, OriginMs: now.Add(-time.Hour).UnixMilli()}))
	require.NoError(t, runs.Record(t.Context(), changeRun{ID: 9, ConnectorID: "conn-b", Origin: obs.ChangeOriginSync, OriginMs: now.UnixMilli()}))
	require.NoError(t, runs.Synced(t.Context(), 8))
	e := &fakeEngine{nodes: 1}
	e.err = func(int64) error {
		e.setReadAt(time.Now())
		require.NoError(t, runs.Synced(t.Context(), 9)) // landed after this sync read the marker
		return nil
	}
	r := newTestRefresher(e, &fakeRefreshCounter{}, &fakeLoadSetMarker{})
	r.measureVisibility(obs.New(), runs)
	out := captureLog(t, func() { require.NoError(t, r.Refresh(t.Context())) })
	lines := logLinesWith(out, "change latency: change to graph visible")
	require.Len(t, lines, 1)
	require.Contains(t, lines[0], `"sync_run_id":8`)
	require.Contains(t, lines[0], `"origin":"cloudtrail"`)
}

// Visibility compares the run's synced stamp only with the sync's own marker
// reading, both on the database clock. A sync that leaves no reading of its
// own (its marker read failed, so SyncReadAt is zero or still the previous
// sync's) measures nothing, rather than falling back to this process's clock;
// the next sync with a reading measures the run.
func TestGraphRebuildWithoutItsOwnMarkerReadMeasuresNothing(t *testing.T) {
	runs := newMemoryChangeRuns()
	require.NoError(t, runs.Record(t.Context(), changeRun{ID: 4, ConnectorID: "conn-a", Origin: obs.ChangeOriginSync, OriginMs: time.Now().UnixMilli()}))
	require.NoError(t, runs.Synced(t.Context(), 4))
	previous := time.Now().Add(time.Hour) // a database clock an hour ahead, read by an earlier sync
	e := &fakeEngine{nodes: 1, readAt: previous}
	r := newTestRefresher(e, &fakeRefreshCounter{}, &fakeLoadSetMarker{})
	r.measureVisibility(obs.New(), runs)
	out := captureLog(t, func() { require.NoError(t, r.Refresh(t.Context())) })
	require.Empty(t, logLinesWith(out, "graph visible"), "the earlier sync's reading is not this sync's")
	e.setReadAt(time.Time{})
	out = captureLog(t, func() { require.NoError(t, r.Refresh(t.Context())) })
	require.Empty(t, logLinesWith(out, "graph visible"), "no reading, no measurement")

	e.err = func(int64) error {
		e.setReadAt(previous.Add(time.Second))
		return nil
	}
	out = captureLog(t, func() { require.NoError(t, r.Refresh(t.Context())) })
	require.Contains(t, logLineWith(t, out, "graph visible"), `"sync_run_id":4`)
}

func logLinesWith(out, msg string) []string {
	return slices.DeleteFunc(strings.Split(out, "\n"), func(l string) bool { return !strings.Contains(l, msg) })
}

func logLineWith(t *testing.T, out, msg string) string {
	t.Helper()
	lines := logLinesWith(out, msg)
	require.NotEmpty(t, lines, "no %q line in %s", msg, out)
	return lines[0]
}
