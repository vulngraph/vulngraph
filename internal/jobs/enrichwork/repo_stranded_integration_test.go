//go:build integration

package enrichwork

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
)

func legacyID(encoded []byte) (string, error) {
	var args legacyFindingArgs
	if err := json.Unmarshal(encoded, &args); err != nil {
		return "", err
	}
	return args.ID, nil
}

// strandedClient is never started: it inserts legacy jobs and forwards them.
func strandedClient(t *testing.T, repo *Repo, schema string) *river.Client[pgx.Tx] {
	t.Helper()
	workers := river.NewWorkers()
	river.AddWorker(workers, &legacyForwardWorker{repo: repo})
	river.AddWorker(workers, &Worker{Repo: repo})
	river.AddWorker(workers, &RescoreWorker{Repo: repo})
	client, err := river.NewClient(riverpgxv5.New(repo.pool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{"enrich": {MaxWorkers: 1}}})
	require.NoError(t, err)
	return client
}

// strand inserts a legacy per-finding job and backdates it past the forward
// cutoff, as a job River never fetched would be.
func strand(t *testing.T, ctx context.Context, repo *Repo, client *river.Client[pgx.Tx], id string, priority int) {
	t.Helper()
	res, err := client.Insert(ctx, legacyFindingArgs{ID: id}, &river.InsertOpts{Priority: priority})
	require.NoError(t, err)
	_, err = repo.pool.Exec(ctx, "UPDATE river_job SET scheduled_at = now() - interval '1 hour' WHERE id = $1", res.Job.ID)
	require.NoError(t, err)
}

func TestForwardStrandedAdmitsAtTheJobPriorityOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := strandedClient(t, repo, schema)
	for _, id := range []string{"stranded-a", "stranded-b", "stranded-c"} {
		strand(t, ctx, repo, client, id, 3)
	}
	strand(t, ctx, repo, client, "stranded-urgent", 1)
	fresh, err := client.Insert(ctx, legacyFindingArgs{ID: "fresh"}, &river.InsertOpts{Priority: 3})
	require.NoError(t, err)

	n, err := repo.ForwardStranded(ctx, client, legacyFindingArgs{}.Kind(), 10*time.Minute, legacyID)
	require.NoError(t, err)
	require.Equal(t, Forwarded{Forwarded: 4}, n)

	priorities := map[string]int{}
	rows, err := repo.pool.Query(ctx, "SELECT finding_id, priority FROM enrichment_pending")
	require.NoError(t, err)
	for rows.Next() {
		var id string
		var priority int
		require.NoError(t, rows.Scan(&id, &priority))
		priorities[id] = priority
	}
	require.NoError(t, rows.Err())
	require.Equal(t, map[string]int{"stranded-a": 3, "stranded-b": 3, "stranded-c": 3, "stranded-urgent": 1}, priorities,
		"each stranded finding is admitted at its own job's priority; the fresh job is left to River")
	var left []int64
	rows, err = repo.pool.Query(ctx, "SELECT id FROM river_job WHERE kind = $1", legacyFindingArgs{}.Kind())
	require.NoError(t, err)
	for rows.Next() {
		var id int64
		require.NoError(t, rows.Scan(&id))
		left = append(left, id)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []int64{fresh.Job.ID}, left, "forwarded jobs are deleted with their admission")
	depth, err := repo.Depth(ctx)
	require.NoError(t, err)
	require.Equal(t, 4, depth)

	n, err = repo.ForwardStranded(ctx, client, legacyFindingArgs{}.Kind(), 10*time.Minute, legacyID)
	require.NoError(t, err)
	require.Equal(t, Forwarded{}, n, "a second run finds nothing left to forward")
	depth, err = repo.Depth(ctx)
	require.NoError(t, err)
	require.Equal(t, 4, depth)
}

// In production one full shard rolled back every page, so none of 8,954
// stranded jobs ever moved. A full shard now keeps only its own jobs on River:
// the rest are forwarded across pages, a repeat run loses nothing, and once
// the shard drains its jobs follow.
func TestForwardStrandedAdmitsEveryShardWithRoomPastAFullOne(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := strandedClient(t, repo, schema)
	var filler []Input
	var blocked, others []string
	for i := 0; len(filler) < routineShardRows || len(blocked) < 3 || len(others) < PageRows+20; i++ {
		id := fmt.Sprintf("job-%d", i)
		switch {
		case shardFor(id) != 0 && len(others) < PageRows+20:
			others = append(others, id)
		case shardFor(id) == 0 && len(filler) < routineShardRows:
			filler = append(filler, Input{ID: id})
		case shardFor(id) == 0 && len(blocked) < 3:
			blocked = append(blocked, id)
		}
	}
	for start := 0; start < len(filler); start += PageRows {
		require.NoError(t, repo.Enqueue(ctx, client, filler[start:min(start+PageRows, len(filler))], 2))
	}
	// The blocked jobs come first in id order, so the first page meets the
	// full shard before any shard with room.
	for _, id := range blocked {
		strand(t, ctx, repo, client, id, 3)
	}
	for _, id := range others {
		strand(t, ctx, repo, client, id, 3)
	}
	pendingOf := func(ids []string) int {
		var n int
		require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending WHERE finding_id = ANY($1)", ids).Scan(&n))
		return n
	}
	availableOf := func(ids []string) int {
		var n int
		require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind = $1 AND state = 'available' AND args->>'id' = ANY($2)",
			legacyFindingArgs{}.Kind(), ids).Scan(&n))
		return n
	}

	got, err := repo.ForwardStranded(ctx, client, legacyFindingArgs{}.Kind(), 10*time.Minute, legacyID)
	require.NoError(t, err)
	require.Equal(t, Forwarded{Forwarded: len(others), Left: len(blocked)}, got)
	require.Equal(t, len(others), pendingOf(others), "every shard with room admits its jobs, across pages")
	require.Zero(t, availableOf(others))
	require.Zero(t, pendingOf(blocked))
	require.Equal(t, len(blocked), availableOf(blocked), "the full shard's jobs stay queued on River, not dropped")

	got, err = repo.ForwardStranded(ctx, client, legacyFindingArgs{}.Kind(), 10*time.Minute, legacyID)
	require.NoError(t, err)
	require.Equal(t, Forwarded{Left: len(blocked)}, got, "a repeat run while the shard is full changes nothing")

	// The batch worker drains the shard; the next run forwards what was left.
	page, err := repo.Page(ctx, 0)
	require.NoError(t, err)
	done, err := Ack(ctx, repo, &river.Job[EnrichBatchArgs]{JobRow: &rivertype.JobRow{ID: -1, State: rivertype.JobStateRunning}, Args: EnrichBatchArgs{Shard: 0}}, page)
	require.NoError(t, err)
	require.False(t, done)
	got, err = repo.ForwardStranded(ctx, client, legacyFindingArgs{}.Kind(), 10*time.Minute, legacyID)
	require.NoError(t, err)
	require.Equal(t, Forwarded{Forwarded: len(blocked)}, got)
	require.Equal(t, len(blocked), pendingOf(blocked))
	require.Zero(t, availableOf(blocked))
}

// A stranded job naming no finding used to fail the whole forward, and paging
// restarts from the lowest id, so every job after it stayed stranded. It is
// cancelled, once, and the jobs after it are still forwarded.
func TestForwardStrandedCancelsAJobNamingNoFinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := strandedClient(t, repo, schema)
	strand(t, ctx, repo, client, "", 3)
	strand(t, ctx, repo, client, "after-poison", 3)

	got, err := repo.ForwardStranded(ctx, client, legacyFindingArgs{}.Kind(), 10*time.Minute, legacyID)
	require.NoError(t, err)
	require.Equal(t, Forwarded{Forwarded: 1, Cancelled: 1}, got)
	var states []string
	rows, err := repo.pool.Query(ctx, "SELECT state::text FROM river_job WHERE kind = $1", legacyFindingArgs{}.Kind())
	require.NoError(t, err)
	for rows.Next() {
		var state string
		require.NoError(t, rows.Scan(&state))
		states = append(states, state)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{string(rivertype.JobStateCancelled)}, states, "the forwarded job is deleted, the poison one cancelled")

	got, err = repo.ForwardStranded(ctx, client, legacyFindingArgs{}.Kind(), 10*time.Minute, legacyID)
	require.NoError(t, err)
	require.Equal(t, Forwarded{}, got, "a cancelled job is not listed, or warned about, again")
}
