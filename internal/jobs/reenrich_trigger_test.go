package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
)

type fakeStarter struct {
	running bool
	started []ReenrichAllArgs
	err     error
}

func (f *fakeStarter) active(context.Context) (bool, error) { return f.running, f.err }

func (f *fakeStarter) start(_ context.Context, first ReenrichAllArgs) (bool, error) {
	f.started = append(f.started, first)
	return true, nil
}

func runTrigger(t *testing.T, w *ReenrichTriggerWorker) error {
	t.Helper()
	return w.Work(t.Context(), &river.Job[ReenrichTriggerArgs]{})
}

// The periodic trigger never starts a whole-corpus pass. A pass that ended
// without converging leaves its completion unrecorded, and a fresh corpus
// pass from there re-walks every finding every 6 hours forever: with nothing
// stale left the trigger records completion; with findings still stale it
// walks only those, at most reenrichMaxRetriggers times per version.
func TestReenrichTrigger_RestartsOnlyTheStaleFindingsAndStops(t *testing.T) {
	fixed := time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)

	t.Run("recorded complete: nothing", func(t *testing.T) {
		starter := &fakeStarter{}
		marker := &fakeMarker{complete: true, stale: 5}
		require.NoError(t, runTrigger(t, &ReenrichTriggerWorker{cache: marker, starter: starter}))
		require.Empty(t, starter.started)
		require.Zero(t, marker.retriggers)
	})

	t.Run("nothing stale: the pass is recorded complete", func(t *testing.T) {
		starter := &fakeStarter{}
		marker := &fakeMarker{}
		require.NoError(t, runTrigger(t, &ReenrichTriggerWorker{cache: marker, starter: starter}))
		require.Equal(t, 1, marker.marked)
		require.Empty(t, starter.started, "a converged corpus is never walked again")
	})

	t.Run("stale left: a stale walk, never the corpus", func(t *testing.T) {
		starter := &fakeStarter{}
		marker := &fakeMarker{stale: 336}
		w := &ReenrichTriggerWorker{cache: marker, starter: starter, clock: func() time.Time { return fixed }}
		require.NoError(t, runTrigger(t, w))
		require.Equal(t, []ReenrichAllArgs{{Version: enrichcache.Signature(), Cutoff: fixed.Unix(), Corpus: true, StaleWalk: true}}, starter.started)
		require.Zero(t, marker.marked)
		require.Equal(t, 1, marker.retriggers)
	})

	t.Run("a backfill still due: a walk, never recorded complete", func(t *testing.T) {
		starter := &fakeStarter{}
		marker := &fakeMarker{pending: 12}
		w := &ReenrichTriggerWorker{cache: marker, starter: starter, clock: func() time.Time { return fixed }}
		require.NoError(t, runTrigger(t, w))
		require.Zero(t, marker.marked, "rows awaiting a backfill read unknown: the pass is not done")
		require.Len(t, starter.started, 1, "the restarted walk finds no re-score and moves on to the backfill")
	})

	t.Run("an unread backfill count starts nothing", func(t *testing.T) {
		starter := &fakeStarter{}
		marker := &fakeMarker{pendingErr: errors.New("pg down")}
		require.Error(t, runTrigger(t, &ReenrichTriggerWorker{cache: marker, starter: starter}))
		require.Zero(t, marker.marked)
		require.Empty(t, starter.started)
	})

	t.Run("a running pass owns convergence", func(t *testing.T) {
		starter := &fakeStarter{running: true}
		marker := &fakeMarker{stale: 336}
		require.NoError(t, runTrigger(t, &ReenrichTriggerWorker{cache: marker, starter: starter}))
		require.Empty(t, starter.started)
		require.Zero(t, marker.retriggers, "no restart happened, so none is counted")
	})

	t.Run("capped per version", func(t *testing.T) {
		starter := &fakeStarter{}
		marker := &fakeMarker{stale: 336}
		w := &ReenrichTriggerWorker{cache: marker, starter: starter}
		for range reenrichMaxRetriggers + 3 {
			require.NoError(t, runTrigger(t, w))
		}
		require.Len(t, starter.started, reenrichMaxRetriggers, "past the cap the trigger warns and starts nothing")
	})

	t.Run("unread state starts nothing", func(t *testing.T) {
		for name, marker := range map[string]*fakeMarker{
			"stale count":   {staleErr: errors.New("pg down")},
			"restart count": {stale: 3, retriggerErr: errors.New("pg down")},
			"version check": {neededErr: errors.New("pg down")},
		} {
			starter := &fakeStarter{}
			require.Error(t, runTrigger(t, &ReenrichTriggerWorker{cache: marker, starter: starter}), name)
			require.Empty(t, starter.started, name)
			require.Zero(t, marker.marked, "%s: unknown is not converged", name)
		}
		starter := &fakeStarter{err: errors.New("pg down")}
		require.Error(t, runTrigger(t, &ReenrichTriggerWorker{cache: &fakeMarker{stale: 3}, starter: starter}))
		require.Empty(t, starter.started)
	})
}
