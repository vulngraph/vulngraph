package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakeCorrelationSweep struct {
	current bool
	err     error
}

func (s fakeCorrelationSweep) CorrelationCurrent(context.Context) (bool, error) {
	return s.current, s.err
}

// A finding scored while a correlation sweep was current carries its blast
// radius in its stored factors. Once no sweep is current every blast walk is
// unmeasured, so the change gate must let the finding through to re-score and
// rewrite those factors, not serve "0 reachable assets" until the backstop.
// The new state is then stable: the next visit is a skip again. An unreadable
// marker is no measurement and moves nothing.
func TestEnrichWorker_CorrelationGoingStaleReScoresACachedFinding(t *testing.T) {
	f := finding.Finding{ID: "f1", CheckID: "c1", ResourceID: "role-1", Severity: finding.SeverityHigh, Score: enrich.ThresholdPipeline}
	cache := newFakeEnrichCache()
	cache.entries["f1"] = cachedFP(f, 10*time.Minute) // scored while a sweep was current
	e := &fakeEnricher{score: enrich.Score{Value: enrich.ThresholdPipeline - 1, Band: enrich.BandMonitor}}
	w := gatedWorker(e, cache, f)
	job := &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: f.ID}}

	w.sweep = fakeCorrelationSweep{current: true}
	require.NoError(t, w.Work(context.Background(), job))
	require.Zero(t, e.calls, "a current sweep leaves the fingerprint as it was")

	w.sweep = fakeCorrelationSweep{err: errors.New("marker unreadable")}
	require.NoError(t, w.Work(context.Background(), job))
	require.Zero(t, e.calls, "an unreadable marker is not a state change")

	w.sweep = fakeCorrelationSweep{current: false}
	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "no current sweep => re-score, so the stored factors are rewritten")

	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "the stale state is stable: the next visit is a skip")
}

// A failed marker read answers the last state read, so a transient error
// during an outage neither flips a stale fingerprint back nor, on the next
// good read, forward again. Before any read, a failure is still an error.
func TestEnrichWorker_UnreadableMarkerKeepsTheLastCorrelationState(t *testing.T) {
	f := finding.Finding{ID: "f1", CheckID: "c1", ResourceID: "role-1", Severity: finding.SeverityHigh, Score: enrich.ThresholdPipeline}
	cache := newFakeEnrichCache()
	cache.entries["f1"] = cachedFP(f, 10*time.Minute)
	e := &fakeEnricher{score: enrich.Score{Value: enrich.ThresholdPipeline - 1, Band: enrich.BandMonitor}}
	w := gatedWorker(e, cache, f)
	job := &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: f.ID}}
	src := &scriptedCorrelation{}
	w.sweep = &stickyCorrelation{src: src}

	src.next = fakeCorrelationSweep{err: errors.New("marker unreadable")}
	_, err := w.sweep.CorrelationCurrent(context.Background())
	require.Error(t, err, "nothing read yet: still an error")

	src.next = fakeCorrelationSweep{current: false}
	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "the outage re-scores once")

	src.next = fakeCorrelationSweep{err: errors.New("marker unreadable")}
	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "a failed read during the outage keeps it stale")
	src.next = fakeCorrelationSweep{current: false}
	require.NoError(t, w.Work(context.Background(), job))
	require.Equal(t, 1, e.calls, "and the next good read moves nothing")
}

type scriptedCorrelation struct{ next fakeCorrelationSweep }

func (s *scriptedCorrelation) CorrelationCurrent(ctx context.Context) (bool, error) {
	return s.next.CorrelationCurrent(ctx)
}
