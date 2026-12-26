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
	require.Equal(t, 4, n)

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
	require.Zero(t, n, "a second run finds nothing left to forward")
	depth, err = repo.Depth(ctx)
	require.NoError(t, err)
	require.Equal(t, 4, depth)
}

func TestForwardStrandedKeepsTheJobWhenItsShardIsFull(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := strandedClient(t, repo, schema)
	var inputs []Input
	for i := 0; len(inputs) <= routineShardRows; i++ {
		if id := fmt.Sprintf("full-%d", i); shardFor(id) == 0 {
			inputs = append(inputs, Input{ID: id})
		}
	}
	require.NoError(t, repo.Enqueue(ctx, client, inputs[:routineShardRows], 2))
	strand(t, ctx, repo, client, inputs[routineShardRows].ID, 3)

	_, err := repo.ForwardStranded(ctx, client, legacyFindingArgs{}.Kind(), 10*time.Minute, legacyID)
	require.ErrorIs(t, err, ErrFull)
	var state string
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT state FROM river_job WHERE kind = $1", legacyFindingArgs{}.Kind()).Scan(&state))
	require.Equal(t, "available", state, "a refused admission rolls back the job's deletion")
	depth, err := repo.Depth(ctx)
	require.NoError(t, err)
	require.Equal(t, routineShardRows, depth)
}
