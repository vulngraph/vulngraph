//go:build integration

package enrichwork

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
)

// laneClient consumes only the given lane's queue. Both kinds are
// registered, as on every production process (River refuses to insert a kind
// a client has no worker for), but only the lane's queue is fetched from.
func laneClient(t *testing.T, repo *Repo, schema string, lane Lane, process processFunc) *river.Client[pgx.Tx] {
	t.Helper()
	workers := river.NewWorkers()
	river.AddWorker(workers, &Worker{Repo: repo, Processor: process})
	river.AddWorker(workers, &RescoreWorker{Repo: repo, Processor: process})
	queue := QueueFresh
	if lane == RescoreLane {
		queue = QueueRescore
	}
	client, err := river.NewClient(riverpgxv5.New(repo.pool), &river.Config{Schema: schema, Workers: workers,
		Queues:        map[string]river.QueueConfig{queue: {MaxWorkers: 2}},
		FetchCooldown: time.Millisecond, FetchPollInterval: 10 * time.Millisecond})
	require.NoError(t, err)
	return client
}

// sameShardIDs returns n ids that hash to one shard, so both lanes' rows share it.
func sameShardIDs(prefix string, n int) []string {
	var ids []string
	for i := 0; len(ids) < n; i++ {
		if id := fmt.Sprintf("%s-%d", prefix, i); shardFor(id) == shardFor(prefix+"-0") {
			ids = append(ids, id)
		}
	}
	return ids
}

type seenInputs struct {
	mu   sync.Mutex
	seen map[string]int
}

func (s *seenInputs) process(_ context.Context, inputs []Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, in := range inputs {
		s.seen[in.ID]++
	}
	return nil
}

func pendingIDs(t *testing.T, ctx context.Context, repo *Repo) []string {
	t.Helper()
	rows, err := repo.pool.Query(ctx, "SELECT finding_id FROM enrichment_pending ORDER BY finding_id")
	require.NoError(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		out = append(out, id)
	}
	require.NoError(t, rows.Err())
	return out
}

// A re-score wave's rows are worked only on their own lane: a process that
// consumes only the change-driven lane scores the fresh change sharing the
// shard and completes, leaving the wave pending for the wave's lane, which
// then drains it alone.
func TestRescoreWaveRunsOnItsOwnLane(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	ids := sameShardIDs("lane", 2)
	fresh, wave := ids[0], ids[1]

	freshSeen := &seenInputs{seen: map[string]int{}}
	freshOnly := laneClient(t, repo, schema, FreshLane, freshSeen.process)
	require.NoError(t, repo.Enqueue(ctx, freshOnly, []Input{{ID: wave, Source: "s"}}, RescorePriority))
	require.NoError(t, repo.Enqueue(ctx, freshOnly, []Input{{ID: fresh, Source: "s"}}, 1))

	batches, err := freshOnly.JobList(ctx, river.NewJobListParams().Kinds(EnrichBatchArgs{}.Kind(), RescoreBatchArgs{}.Kind()))
	require.NoError(t, err)
	queues := map[string]string{}
	for _, job := range batches.Jobs {
		queues[job.Kind] = job.Queue
	}
	require.Equal(t, map[string]string{"enrich_batch": QueueFresh, "reenrich_batch": QueueRescore}, queues)

	startPending(t, ctx, freshOnly)
	require.Eventually(t, func() bool {
		ids := pendingIDs(t, ctx, repo)
		return len(ids) == 1 && ids[0] == wave
	}, 10*time.Second, 10*time.Millisecond, "the fresh change is scored and the wave is left to its lane")
	require.Eventually(t, func() bool {
		jobs, e := freshOnly.JobList(ctx, river.NewJobListParams().Kinds(EnrichBatchArgs{}.Kind()).States(rivertype.JobStateCompleted))
		return e == nil && len(jobs.Jobs) == 1
	}, 5*time.Second, 10*time.Millisecond, "the change-driven job is done once its lane is empty")
	freshSeen.mu.Lock()
	require.Equal(t, map[string]int{fresh: 1}, freshSeen.seen)
	freshSeen.mu.Unlock()

	waveSeen := &seenInputs{seen: map[string]int{}}
	startPending(t, ctx, laneClient(t, repo, schema, RescoreLane, waveSeen.process))
	requireEmpty(t, ctx, repo)
	waveSeen.mu.Lock()
	defer waveSeen.mu.Unlock()
	require.Equal(t, map[string]int{wave: 1}, waveSeen.seen)
}

// A wave row re-admitted as a fresh change moves to the change-driven lane:
// the row keeps its most urgent priority, so the fresh lane alone scores it.
func TestFreshChangeTakesAWaveRowOntoItsLane(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	seen := &seenInputs{seen: map[string]int{}}
	client := laneClient(t, repo, schema, FreshLane, seen.process)
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "moved", Source: "s"}}, RescorePriority))
	page, err := repo.Page(ctx, shardFor("moved"))
	require.NoError(t, err)
	require.Empty(t, page, "a wave row is not on the change-driven lane")
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "moved"}}, 1))
	startPending(t, ctx, client)
	requireEmpty(t, ctx, repo)
	seen.mu.Lock()
	defer seen.mu.Unlock()
	require.Equal(t, map[string]int{"moved": 1}, seen.seen)
}
