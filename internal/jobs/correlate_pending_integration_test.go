//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/migrations"
)

// correlatePendingFixture is the pending table and an insert-only River
// client in a fresh schema.
type correlatePendingFixture struct {
	pool   *pgxpool.Pool
	repo   *correlatePendingRepo
	client *river.Client[pgx.Tx]
}

func newCorrelatePendingFixture(t *testing.T, ctx context.Context) correlatePendingFixture {
	t.Helper()
	pool, schema := capacityFairnessPool(t, ctx)
	for _, file := range []string{"postgres/00063_correlate_pending.sql", "postgres/00065_change_runs.sql"} {
		data, err := migrations.FS.ReadFile(file)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, strings.Split(string(data), "-- +goose Down")[0])
		require.NoError(t, err)
	}
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema})
	require.NoError(t, err)
	return correlatePendingFixture{pool: pool, repo: newCorrelatePendingRepo(pool), client: client}
}

// age backdates every pending row: first added firstAgo ago, last lastAgo ago.
func (f correlatePendingFixture) age(t *testing.T, firstAgo, lastAgo time.Duration) {
	t.Helper()
	agePendingCorrelate(t, t.Context(), f.pool, firstAgo, lastAgo)
}

func agePendingCorrelate(t *testing.T, ctx context.Context, pool *pgxpool.Pool, firstAgo, lastAgo time.Duration) {
	t.Helper()
	_, err := pool.Exec(ctx, `UPDATE correlate_pending
		SET first_seen_at = now() - make_interval(secs => $1), last_seen_at = now() - make_interval(secs => $2)`,
		firstAgo.Seconds(), lastAgo.Seconds())
	require.NoError(t, err)
}

// flushCorrelatePendingNow is the pipeline tests' coalescer tick after the
// maximum wait: it ages every pending row past the hold rules and flushes
// once, so the batch goes out unless a pending full sweep covers it.
func flushCorrelatePendingNow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, client correlateClient) {
	t.Helper()
	agePendingCorrelate(t, ctx, pool, correlateCoalesceMaxWait, correlateCoalesceMaxWait)
	require.NoError(t, newCorrelatePendingRepo(pool).flush(ctx, client))
}

func (f correlatePendingFixture) pending(t *testing.T) []string {
	t.Helper()
	rows, err := f.pool.Query(t.Context(), "SELECT asset_id FROM correlate_pending ORDER BY asset_id")
	require.NoError(t, err)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return ids
}

// correlateJobs lists the enqueued correlate jobs' ChangedIDs, oldest first;
// a full sweep is an empty slice.
func (f correlatePendingFixture) correlateJobs(t *testing.T) [][]string {
	t.Helper()
	res, err := f.client.JobList(t.Context(), river.NewJobListParams().Kinds(CorrelateArgs{}.Kind()).First(100))
	require.NoError(t, err)
	out := make([][]string, 0, len(res.Jobs))
	for _, job := range res.Jobs {
		var args CorrelateArgs
		require.NoError(t, json.Unmarshal(job.EncodedArgs, &args))
		out = append(out, append([]string{}, args.ChangedIDs...))
	}
	return out
}

// A coalescer that dies between claiming and committing loses nothing: the
// claim and its enqueue roll back together, and the next process drains the
// same rows into one partial.
func TestCorrelatePending_CrashMidFlushLosesNothing(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	require.NoError(t, f.repo.Add(ctx, []string{"b", "a", "b"}, changeRun{}))
	f.age(t, correlateCoalesceQuiet, correlateCoalesceQuiet)

	tx, err := f.pool.Begin(ctx)
	require.NoError(t, err)
	claimed, err := flushCorrelatePendingTx(ctx, tx, f.client)
	require.NoError(t, err)
	require.True(t, claimed, "the dying process had claimed and enqueued")
	require.NoError(t, tx.Rollback(ctx)) // the process dies before commit

	require.Equal(t, []string{"a", "b"}, f.pending(t), "the rows survive the crash")
	require.Empty(t, f.correlateJobs(t), "the uncommitted enqueue went with it")

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.Error(t, f.repo.flush(cancelled, f.client), "a flush cut off by shutdown fails")
	require.Equal(t, []string{"a", "b"}, f.pending(t), "and leaves the rows pending")

	next := newCorrelatePendingRepo(f.pool) // the replacement process
	require.NoError(t, next.flush(ctx, f.client))
	require.Equal(t, [][]string{{"a", "b"}}, f.correlateJobs(t))
	require.Empty(t, f.pending(t))
}

// Many syncs completing together write overlapping ids concurrently. Every id
// lands once, a re-invalidation keeps the batch's age and moves its quiet
// period, and sorted writes never deadlock each other.
func TestCorrelatePending_ConcurrentWriters(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	require.NoError(t, f.repo.Add(ctx, []string{"shared-0"}, changeRun{}))
	f.age(t, 30*time.Second, 30*time.Second)

	const writers, perWriter = 16, 200
	want := map[string]bool{}
	batches := make([][]string, writers)
	for w := range writers {
		for i := range perWriter {
			// Each writer shares half its ids with every other, in a different order.
			id := fmt.Sprintf("own-%d-%d", w, i)
			if i%2 == 0 {
				id = fmt.Sprintf("shared-%d", (i+w*7)%perWriter)
			}
			batches[w] = append(batches[w], id)
			want[id] = true
		}
	}
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for _, batch := range batches {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- f.repo.Add(ctx, batch, changeRun{})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Len(t, f.pending(t), len(want))

	var firstAge, lastAge float64
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT extract(epoch FROM now() - first_seen_at), extract(epoch FROM now() - last_seen_at)
		FROM correlate_pending WHERE asset_id = 'shared-0'`).Scan(&firstAge, &lastAge))
	require.GreaterOrEqual(t, firstAge, 29.0, "a re-invalidation keeps the batch age")
	require.Less(t, lastAge, 29.0, "and restarts the quiet period")
}

// A sync that re-invalidates an asset while a flush holds its claim waits for
// the claim, then writes the row again: the newer change stays pending.
func TestCorrelatePending_WriteDuringClaimStaysPending(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	require.NoError(t, f.repo.Add(ctx, []string{"a", "b"}, changeRun{}))
	f.age(t, correlateCoalesceQuiet, correlateCoalesceQuiet)

	tx, err := f.pool.Begin(ctx)
	require.NoError(t, err)
	claimed, err := flushCorrelatePendingTx(ctx, tx, f.client)
	require.NoError(t, err)
	require.True(t, claimed)
	written := make(chan error, 1)
	go func() { written <- f.repo.Add(ctx, []string{"b", "c"}, changeRun{}) }()
	select {
	case err := <-written:
		t.Fatalf("the write of a claimed row must wait for the claim, returned %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	require.NoError(t, tx.Commit(ctx))
	require.NoError(t, <-written)

	require.Equal(t, [][]string{{"a", "b"}}, f.correlateJobs(t))
	require.Equal(t, []string{"b", "c"}, f.pending(t))
}

// Two control processes overlapping during a deploy: only one drains at a
// time, and the other's flush does nothing.
func TestCorrelatePending_OneCoalescerDrainsAtATime(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	require.NoError(t, f.repo.Add(ctx, []string{"a"}, changeRun{}))
	f.age(t, correlateCoalesceQuiet, correlateCoalesceQuiet)

	first, err := f.pool.Begin(ctx)
	require.NoError(t, err)
	claimed, err := flushCorrelatePendingTx(ctx, first, f.client)
	require.NoError(t, err)
	require.True(t, claimed)

	second, err := f.pool.Begin(ctx)
	require.NoError(t, err)
	claimed, err = flushCorrelatePendingTx(ctx, second, f.client)
	require.NoError(t, err)
	require.False(t, claimed, "the drain lock is held")
	require.NoError(t, second.Rollback(ctx))

	require.NoError(t, first.Commit(ctx))
	require.Equal(t, [][]string{{"a"}}, f.correlateJobs(t))
}

// The timing rules read from Postgres: hold while syncs still add, flush once
// quiet, hold on a busy lane until the maximum wait, and drop what a pending
// full sweep covers.
func TestCorrelatePending_TimingSemantics(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)

	require.NoError(t, f.repo.Add(ctx, []string{"a", "b"}, changeRun{}))
	require.NoError(t, f.repo.flush(ctx, f.client))
	require.Empty(t, f.correlateJobs(t), "a batch still collecting is held")
	require.Equal(t, []string{"a", "b"}, f.pending(t))

	f.age(t, correlateCoalesceQuiet, correlateCoalesceQuiet)
	require.NoError(t, f.repo.flush(ctx, f.client))
	require.Equal(t, [][]string{{"a", "b"}}, f.correlateJobs(t), "a quiet batch on an idle lane flushes")

	// The lane is busy with that partial, which covers nothing new.
	require.NoError(t, f.repo.Add(ctx, []string{"c"}, changeRun{}))
	f.age(t, correlateCoalesceQuiet, correlateCoalesceQuiet)
	require.NoError(t, f.repo.flush(ctx, f.client))
	require.Len(t, f.correlateJobs(t), 1, "a busy lane holds a batch younger than the maximum wait")
	require.Equal(t, []string{"c"}, f.pending(t))
	f.age(t, correlateCoalesceMaxWait, correlateCoalesceQuiet)
	require.NoError(t, f.repo.flush(ctx, f.client))
	require.Equal(t, [][]string{{"a", "b"}, {"c"}}, f.correlateJobs(t), "the maximum wait flushes despite the busy lane")

	_, err := f.client.Insert(ctx, CorrelateArgs{}, nil)
	require.NoError(t, err)
	require.NoError(t, f.repo.Add(ctx, []string{"d"}, changeRun{}))
	f.age(t, correlateCoalesceQuiet, correlateCoalesceQuiet)
	require.NoError(t, f.repo.flush(ctx, f.client))
	require.Len(t, f.correlateJobs(t), 3, "a pending full sweep covers the batch")
	require.Empty(t, f.pending(t))
}

// More ids than one partial carries promote to a single full follow-up.
func TestCorrelatePending_OverflowPromotesToFull(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	require.NoError(t, f.repo.Add(ctx, makeBatchIDs(maxPartialCorrelateIDs+5), changeRun{}))
	require.NoError(t, f.repo.flush(ctx, f.client))
	require.Equal(t, [][]string{{}}, f.correlateJobs(t))
	// The ids past the claim are covered by the still-pending follow-up.
	require.Len(t, f.pending(t), 4)
	f.age(t, correlateCoalesceQuiet, correlateCoalesceQuiet)
	require.NoError(t, f.repo.flush(ctx, f.client))
	require.Equal(t, [][]string{{}}, f.correlateJobs(t))
	require.Empty(t, f.pending(t))
}

// The loop itself: a quiet batch goes out on a tick, and cancelling the
// context stops the loop without a final flush.
func TestRunCorrelateCoalescer_DrainsOnTickAndStopsOnCancel(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	require.NoError(t, f.repo.Add(ctx, []string{"a"}, changeRun{}))
	f.age(t, correlateCoalesceQuiet, correlateCoalesceQuiet)

	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runCorrelateCoalescer(loopCtx, f.repo, f.client)
	}()
	require.Eventually(t, func() bool { return len(f.correlateJobs(t)) == 1 }, 3*correlateCoalesceInterval, 100*time.Millisecond)

	require.NoError(t, f.repo.Add(ctx, []string{"b"}, changeRun{}))
	cancel()
	<-done
	require.Equal(t, []string{"b"}, f.pending(t), "what arrives after the stop waits for the next coalescer")
}
