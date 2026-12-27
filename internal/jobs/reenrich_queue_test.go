package jobs

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertest"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

// fakePending is the pending table: it records admissions and serves a depth.
type fakePending struct {
	depth      int
	ids        []string
	priorities []int
	// fullAfter refuses every admission once this many ids are pending; 0 never.
	fullAfter int
	// freshBacklog is the change-driven backlog served; freshErr fails its read.
	freshBacklog enrichwork.Backlog
	freshErr     error
}

func (f *fakePending) FreshBacklog(context.Context) (enrichwork.Backlog, error) {
	return f.freshBacklog, f.freshErr
}

func (f *fakePending) Enqueue(_ context.Context, _ *river.Client[pgx.Tx], inputs []enrichwork.Input, priority int) error {
	if f.fullAfter > 0 && len(f.ids)+len(inputs) > f.fullAfter {
		return fmt.Errorf("shard 0: %w", enrichwork.ErrFull)
	}
	for _, in := range inputs {
		f.ids = append(f.ids, in.ID)
		f.priorities = append(f.priorities, priority)
	}
	return nil
}

func (f *fakePending) Depth(context.Context) (int, error) { return f.depth, nil }

// batchCtx carries a River client with no database, so any River read or
// insert fails: a batch-mode round that touched River would skip or admit
// nothing.
func batchCtx(t *testing.T) context.Context {
	t.Helper()
	client, err := river.NewClient(riverpgxv5.New(nil), &river.Config{})
	require.NoError(t, err)
	return rivertest.WorkContext(t.Context(), client)
}

// batchWorker drives batch mode with a consumed reenrich_bulk lane; the
// River client batchCtx gives a worker has no database to read it from.
func batchWorker(pager reenrichPager, pending *fakePending) *ReenrichWorker {
	return &ReenrichWorker{findings: pager, cache: &fakeMarker{}, pending: func(context.Context) reenrichPending { return pending },
		waveLane: func(context.Context) laneConsumption { return laneConsumed }}
}

// corpusWorker is a batch-mode worker whose corpus walk serves pages.
func corpusWorker(pages [][]string, pending *fakePending) *ReenrichWorker {
	w := batchWorker(&fakePager{}, pending)
	w.cache = &fakeMarker{stalePages: pages}
	return w
}

func corpusRound(afterID string) ReenrichAllArgs {
	return ReenrichAllArgs{Round: 4, Cutoff: time.Now().Unix(), Version: enrichcache.Signature(), AfterID: afterID, Corpus: true}
}

// In production the enrichwork middleware runs, and River fetches by
// priority: batch wakeups at the default and drift priorities always hold the
// enrich lane, so per-finding jobs at reenrichPriority were never fetched,
// never reached the pending table, and filled the River depth the pass skipped
// on. A batch-mode round admits to the pending table at its own priority.
func TestReenrichWorker_BatchModeAdmitsThroughPendingNotRiver(t *testing.T) {
	pending := &fakePending{}
	w := corpusWorker([][]string{{"f-1", "f-2", "f-3"}}, pending)

	next, err := w.round(batchCtx(t), corpusRound("f-0"))
	require.NoError(t, err)
	require.Equal(t, []string{"f-1", "f-2", "f-3"}, pending.ids)
	require.Equal(t, []int{reenrichPriority, reenrichPriority, reenrichPriority}, pending.priorities)
	require.NotNil(t, next)
	require.Equal(t, "f-3", next.AfterID, "the cursor passes the admitted page")
	require.Equal(t, 5, next.Round)
	require.Zero(t, next.Skips)

	kev := &fakePending{}
	w = batchWorker(&fakePager{kevPages: [][]string{{"kev-1"}}}, kev)
	args := corpusRound("")
	args.Corpus = false
	_, err = w.round(batchCtx(t), args)
	require.NoError(t, err)
	require.Equal(t, []int{enrichSweepPriority}, kev.priorities, "known-exploited findings keep the drift priority")
}

// Backpressure in batch mode reads the pending table's depth, not the River
// enrich job count, which holds jobs nothing will run.
func TestReenrichWorker_BatchModeBackpressureReadsPendingDepth(t *testing.T) {
	full := &fakePending{depth: reenrichQueueCeiling}
	w := corpusWorker([][]string{{"f-1"}}, full)
	next, err := w.round(batchCtx(t), corpusRound("f-0"))
	require.NoError(t, err)
	require.Empty(t, full.ids, "a pending backlog at the ceiling admits nothing")
	require.Equal(t, ReenrichAllArgs{Round: 4, Skips: 1, Cutoff: next.Cutoff, Version: enrichcache.Signature(), AfterID: "f-0", Corpus: true}, *next,
		"a skipped round keeps its cursor and spends a skip")

	room := &fakePending{depth: reenrichQueueCeiling - 1}
	w = corpusWorker([][]string{{"f-1"}}, room)
	next, err = w.round(batchCtx(t), corpusRound("f-0"))
	require.NoError(t, err)
	require.Equal(t, []string{"f-1"}, room.ids)
	require.Equal(t, "f-1", next.AfterID)

	// A converged walk waits on the pending table to drain as well.
	busy := &fakePending{depth: reenrichDrainedDepth}
	w = batchWorker(&fakePager{}, busy)
	next, err = w.round(batchCtx(t), corpusRound("f-9"))
	require.NoError(t, err)
	require.Equal(t, 1, next.DrainWaits)
	drained := &fakePending{}
	marker := &fakeMarker{}
	w = &ReenrichWorker{findings: &fakePager{}, cache: marker, pending: func(context.Context) reenrichPending { return drained }}
	next, err = w.round(batchCtx(t), corpusRound("f-9"))
	require.NoError(t, err)
	require.Nil(t, next)
	require.Equal(t, 1, marker.marked, "a drained pending table lets the walk converge")
}

// A full shard stops admission part-way: the cursor passes only what landed,
// so the rest of the page is retried, never skipped.
func TestReenrichWorker_BatchModePartialAdmissionKeepsTheRest(t *testing.T) {
	ids := make([]string, reenrichChunk)
	for i := range ids {
		ids[i] = fmt.Sprintf("f-%04d", i)
	}
	pending := &fakePending{fullAfter: enrichwork.MaxRequestRows}
	w := corpusWorker([][]string{ids}, pending)
	next, err := w.round(batchCtx(t), corpusRound(""))
	require.NoError(t, err)
	require.Len(t, pending.ids, enrichwork.MaxRequestRows)
	require.Equal(t, ids[enrichwork.MaxRequestRows-1], next.AfterID)

	none := &fakePending{fullAfter: 1}
	w = corpusWorker([][]string{{"f-1", "f-2"}}, none)
	next, err = w.round(batchCtx(t), corpusRound("f-0"))
	require.NoError(t, err)
	require.Empty(t, none.ids)
	require.Equal(t, "f-0", next.AfterID, "nothing admitted keeps the cursor")
	require.Equal(t, 1, next.Skips)
}
