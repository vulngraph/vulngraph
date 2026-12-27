//go:build integration

package enrichwork

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertest"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/migrations"
)

type processFunc func(context.Context, []Input) error

func (f processFunc) ProcessEnrichment(ctx context.Context, inputs []Input) (int, error) {
	if err := f(ctx, inputs); err != nil {
		return 0, err
	}
	return len(inputs), nil
}

// pendingMigrations are the migrations that build the pending tables, in order.
var pendingMigrations = []string{
	"postgres/00012_enrichment_pending.sql",
	"postgres/00045_enrichment_pending_change_origin.sql",
	"postgres/00061_enrichment_pending_first_admitted_at.sql",
	"postgres/00066_enrichment_pending_change_run.sql",
}

func pendingStore(t *testing.T) (*Repo, string) {
	t.Helper()
	return pendingStoreAt(t, pendingMigrations...)
}

// applyMigration runs one migration file's Up (up) or Down section.
func applyMigration(t *testing.T, pool *pgxpool.Pool, file string, up bool) {
	t.Helper()
	data, err := migrations.FS.ReadFile(file)
	require.NoError(t, err)
	parts := strings.Split(string(data), "-- +goose Down")
	section := parts[0]
	if !up {
		section = parts[1]
	}
	_, err = pool.Exec(t.Context(), section)
	require.NoError(t, err)
}

// pendingStoreAt builds the River and pending tables in a fresh schema,
// applying only the given pending migrations.
func pendingStoreAt(t *testing.T, files ...string) (*Repo, string) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("requires PostgreSQL")
	}
	admin, err := pgxpool.New(t.Context(), url)
	require.NoError(t, err)
	schema := "pending_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = admin.Exec(t.Context(), "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	config, err := pgxpool.ParseConfig(url)
	require.NoError(t, err)
	config.MaxConns = 2
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, e := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		require.NoError(t, e)
		admin.Close()
	})
	rm, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{Schema: schema})
	require.NoError(t, err)
	_, err = rm.Migrate(t.Context(), rivermigrate.DirectionUp, nil)
	require.NoError(t, err)
	for _, file := range files {
		applyMigration(t, pool, file, true)
	}
	return NewRepo(pool), schema
}

func pendingClient(t *testing.T, repo *Repo, schema string, process processFunc) *river.Client[pgx.Tx] {
	t.Helper()
	workers := river.NewWorkers()
	river.AddWorker(workers, &Worker{Repo: repo, Processor: process})
	river.AddWorker(workers, &RescoreWorker{Repo: repo, Processor: process})
	client, err := river.NewClient(riverpgxv5.New(repo.pool), &river.Config{Schema: schema, Workers: workers,
		Queues:        map[string]river.QueueConfig{QueueFresh: {MaxWorkers: 2}, QueueRescore: {MaxWorkers: 2}},
		FetchCooldown: time.Millisecond, FetchPollInterval: 10 * time.Millisecond})
	require.NoError(t, err)
	return client
}

func startPending(t *testing.T, ctx context.Context, client *river.Client[pgx.Tx]) {
	t.Helper()
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.StopAndCancel(stop))
	})
}

func requireEmpty(t *testing.T, ctx context.Context, repo *Repo) {
	t.Helper()
	require.Eventually(t, func() bool {
		var n int
		err := repo.pool.QueryRow(ctx, "SELECT sum(rows_pending+bytes_pending) FROM enrichment_pending_shards").Scan(&n)
		return err == nil && n == 0
	}, 10*time.Second, 10*time.Millisecond)
	var n int
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending").Scan(&n))
	require.Zero(t, n)
}

func TestRunningBatchPreservesLaterInvalidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	client := pendingClient(t, repo, schema, func(ctx context.Context, inputs []Input) error {
		if len(inputs) != 1 || inputs[0].ID != "target" {
			return fmt.Errorf("unexpected inputs: %v", inputs)
		}
		// A callback may use the same tiny pool. Admission never holds its tx.
		var one int
		if err := repo.pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
			return err
		}
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "target", Source: "source"}}, 2))
	startPending(t, ctx, client)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	before, err := repo.Page(ctx, shardFor("target"))
	require.NoError(t, err)
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "target"}}, 1))
	after, err := repo.Page(ctx, shardFor("target"))
	require.NoError(t, err)
	require.Greater(t, after[0].Revision, before[0].Revision)
	require.Equal(t, "source", after[0].Source)
	close(release)
	requireEmpty(t, ctx, repo)
	require.Equal(t, int64(2), calls.Load())
	// A post-EOF request must create a new execution, not dedupe into the old one.
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "target"}}, 2))
	requireEmpty(t, ctx, repo)
	require.Equal(t, int64(3), calls.Load())
}

func TestFailedBatchRemainsDurableAndCanRecover(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	failed := pendingClient(t, repo, schema, func(context.Context, []Input) error { return errors.New("retained scoring failure") })
	require.NoError(t, repo.Enqueue(ctx, failed, []Input{{ID: "durable"}}, 2))
	_, err := repo.pool.Exec(ctx, "UPDATE river_job SET max_attempts=1")
	require.NoError(t, err)
	startPending(t, ctx, failed)
	require.Eventually(t, func() bool {
		var n int
		err := repo.pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE state='discarded'").Scan(&n)
		return err == nil && n == 1
	}, 10*time.Second, 10*time.Millisecond)
	require.NoError(t, failed.StopAndCancel(ctx))
	page, err := repo.Page(ctx, shardFor("durable"))
	require.NoError(t, err)
	require.Len(t, page, 1)
	var recovered atomic.Int64
	next := pendingClient(t, repo, schema, func(context.Context, []Input) error { recovered.Add(1); return nil })
	require.NoError(t, repo.Wake(ctx, next))
	startPending(t, ctx, next)
	requireEmpty(t, ctx, repo)
	require.Equal(t, int64(1), recovered.Load())
}

func TestPendingCapacityAndCompletionRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, nil)
	inputs := make([]Input, 0, maxShardRows+1)
	for i := 0; len(inputs) <= maxShardRows; i++ {
		id := fmt.Sprintf("bounded-%d", i)
		if shardFor(id) == 0 {
			inputs = append(inputs, Input{ID: id, Source: "source"})
		}
	}
	// Routine work stops at its share of the shard; fresh changes fill the rest.
	require.NoError(t, repo.Enqueue(ctx, client, inputs[:routineShardRows], 2))
	require.ErrorIs(t, repo.Enqueue(ctx, client, inputs[routineShardRows:routineShardRows+1], 3), ErrFull)
	require.NoError(t, repo.Enqueue(ctx, client, inputs[:1], 3), "re-invalidating a pending row adds nothing and is not refused")
	require.NoError(t, repo.Enqueue(ctx, client, inputs[routineShardRows:maxShardRows], 1))
	require.ErrorIs(t, repo.Enqueue(ctx, client, inputs[maxShardRows:], 1), ErrFull)
	var count int
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending").Scan(&count))
	require.Equal(t, maxShardRows, count)
	// EOF completion failure must roll back deletion and shard accounting.
	one := Input{ID: "other-shard"}
	require.NotEqual(t, int16(0), shardFor(one.ID))
	require.NoError(t, repo.Enqueue(ctx, client, []Input{one}, 2))
	page, err := repo.Page(ctx, shardFor(one.ID))
	require.NoError(t, err)
	workctx := rivertest.WorkContext(ctx, client)
	done, err := Ack(workctx, repo, &river.Job[EnrichBatchArgs]{JobRow: &rivertype.JobRow{ID: -1, State: rivertype.JobStateRunning}, Args: EnrichBatchArgs{Shard: shardFor(one.ID)}}, page)
	require.Error(t, err)
	require.False(t, done)
	after, err := repo.Page(ctx, shardFor(one.ID))
	require.NoError(t, err)
	require.Equal(t, page, after)
	var rows, bytes int
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT rows_pending,bytes_pending FROM enrichment_pending_shards WHERE shard=$1", shardFor(one.ID)).Scan(&rows, &bytes))
	require.Equal(t, 1, rows)
	require.Equal(t, len(one.ID), bytes)
}

func TestEnumerationCheckpointIsAtomicWithAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, nil)
	before, err := repo.Progress(ctx, "drift")
	require.NoError(t, err)
	require.NoError(t, repo.EnqueuePage(ctx, client, "drift", before, "page-one", []Input{{ID: "one"}}, 2))
	after, err := repo.Progress(ctx, "drift")
	require.NoError(t, err)
	require.Equal(t, Progress{Cursor: "page-one", Revision: before.Revision + 1}, after)
	require.ErrorIs(t, repo.EnqueuePage(ctx, client, "drift", before, "stale", []Input{{ID: "stale"}}, 2), ErrProgressConflict)
	var exists bool
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM enrichment_pending WHERE finding_id='stale')").Scan(&exists))
	require.False(t, exists)
	canceled, stop := context.WithCancel(ctx)
	stop()
	require.ErrorIs(t, repo.EnqueuePage(canceled, client, "drift", after, "canceled", []Input{{ID: "canceled"}}, 2), context.Canceled)
	unchanged, err := repo.Progress(ctx, "drift")
	require.NoError(t, err)
	require.Equal(t, after, unchanged)
	// Wakeup rejection rolls back both data and checkpoint, not just the job.
	wrong, err := river.NewClient(riverpgxv5.New(repo.pool), &river.Config{Schema: "missing_schema"})
	require.NoError(t, err)
	require.Error(t, repo.EnqueuePage(ctx, wrong, "drift", after, "failed-wake", []Input{{ID: "failed-wake"}}, 2))
	unchanged, err = repo.Progress(ctx, "drift")
	require.NoError(t, err)
	require.Equal(t, after, unchanged)
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM enrichment_pending WHERE finding_id='failed-wake')").Scan(&exists))
	require.False(t, exists)
}

func TestPendingBytesAndSourceAccounting(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, nil)
	// Large source hints count against the shard payload ceiling. Findings use
	// bounded indexed IDs; oversized IDs are refused before PostgreSQL's index.
	ids := make([]Input, 0, 3)
	for i := 0; len(ids) < 3; i++ {
		id := fmt.Sprintf("payload-%d", i)
		if shardFor(id) == 0 {
			ids = append(ids, Input{ID: id, Source: strings.Repeat("x", 400000)})
		}
	}
	require.NoError(t, repo.Enqueue(ctx, client, ids[:1], 2))
	require.ErrorIs(t, repo.Enqueue(ctx, client, ids[1:2], 2), ErrFull, "routine work leaves a quarter of the payload to fresh changes")
	require.NoError(t, repo.Enqueue(ctx, client, ids[1:2], 1))
	require.ErrorIs(t, repo.Enqueue(ctx, client, ids[2:], 1), ErrFull)
	var rows, bytes int
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT rows_pending,bytes_pending FROM enrichment_pending_shards WHERE shard=0").Scan(&rows, &bytes))
	require.Equal(t, 2, rows)
	require.Equal(t, len(ids[0].ID)+len(ids[1].ID)+800000, bytes)
	ids[0].Source = ""
	require.NoError(t, repo.Enqueue(ctx, client, ids[:1], 1))
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT bytes_pending FROM enrichment_pending_shards WHERE shard=0").Scan(&bytes))
	require.Equal(t, len(ids[0].ID)+len(ids[1].ID)+800000, bytes)
	ids[0].Source = "different"
	require.Error(t, repo.Enqueue(ctx, client, ids[:1], 1))
	require.Error(t, repo.Enqueue(ctx, client, []Input{{ID: strings.Repeat("x", 1025)}}, 2))
}

func TestMultiShardAdmissionPreservesAccountingAndRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, nil)
	inputs := make([]Input, MaxRequestRows)
	for i := range inputs {
		inputs[i] = Input{ID: fmt.Sprintf("multi-%04d", i)}
		if i%2 == 0 {
			inputs[i].Source = "source"
		}
	}
	require.NoError(t, repo.Enqueue(ctx, client, inputs, 3))
	check := func() {
		t.Helper()
		var mismatches, count int
		require.NoError(t, repo.pool.QueryRow(ctx, `SELECT count(*) FROM enrichment_pending_shards s
		LEFT JOIN (SELECT shard,count(*) AS n,sum(octet_length(finding_id)+octet_length(source)) AS bytes FROM enrichment_pending GROUP BY shard) p USING(shard)
		WHERE s.rows_pending<>coalesce(p.n,0) OR s.bytes_pending<>coalesce(p.bytes,0)`).Scan(&mismatches))
		require.Zero(t, mismatches)
		require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending").Scan(&count))
		require.Equal(t, MaxRequestRows, count)
	}
	check()
	for i := range inputs {
		inputs[i].Source = "source"
	}
	for i, j := 0, len(inputs)-1; i < j; i, j = i+1, j-1 {
		inputs[i], inputs[j] = inputs[j], inputs[i]
	}
	require.NoError(t, repo.Enqueue(ctx, client, inputs, 1))
	check()
	var before, after int64
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT sum(revision) FROM enrichment_pending").Scan(&before))
	bad := []Input{{ID: "new-before-conflict", Source: "source"}, {ID: inputs[len(inputs)-1].ID, Source: "different"}}
	require.ErrorContains(t, repo.Enqueue(ctx, client, bad, 1), "source changed")
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT sum(revision) FROM enrichment_pending").Scan(&after))
	require.Equal(t, before, after, "failure cannot partially advance revisions in other shards")
	check()
	var newRow bool
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM enrichment_pending WHERE finding_id='new-before-conflict')").Scan(&newRow))
	require.False(t, newRow)
}

type legacyFindingArgs struct {
	ID string `json:"id"`
}

func (legacyFindingArgs) Kind() string { return "pending_test_legacy" }
func (legacyFindingArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: "enrich", UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: []rivertype.JobState{rivertype.JobStateAvailable, rivertype.JobStateRunning, rivertype.JobStateScheduled, rivertype.JobStateRetryable, rivertype.JobStatePending}}}
}

type legacyForwardWorker struct {
	river.WorkerDefaults[legacyFindingArgs]
	repo *Repo
}

func (w *legacyForwardWorker) Work(ctx context.Context, job *river.Job[legacyFindingArgs]) error {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return err
	}
	return Forward(ctx, w.repo, client, job, []Input{{ID: job.Args.ID, Source: "source"}}, 2)
}

func TestLegacyHandoffPreservesUpdateAfterBatchRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	workers := river.NewWorkers()
	river.AddWorker(workers, &legacyForwardWorker{repo: repo})
	river.AddWorker(workers, &Worker{Repo: repo, Processor: processFunc(func(ctx context.Context, inputs []Input) error {
		if len(inputs) != 1 || inputs[0].ID != "handoff" {
			return fmt.Errorf("unexpected inputs %v", inputs)
		}
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})})
	client, err := river.NewClient(riverpgxv5.New(repo.pool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{"enrich": {MaxWorkers: 2}}, FetchCooldown: time.Millisecond, FetchPollInterval: 10 * time.Millisecond})
	require.NoError(t, err)
	original, err := client.Insert(ctx, legacyFindingArgs{ID: "handoff"}, nil)
	require.NoError(t, err)
	startPending(t, ctx, client)
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// The finding is already in scoring, but the legacy handoff is atomically
	// complete, so a new legacy invalidation cannot dedupe into the old job.
	var state string
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT state FROM river_job WHERE id=$1", original.Job.ID).Scan(&state))
	require.Equal(t, "completed", state)
	before, err := repo.Page(ctx, shardFor("handoff"))
	require.NoError(t, err)
	require.Len(t, before, 1)
	later, err := client.Insert(ctx, legacyFindingArgs{ID: "handoff"}, nil)
	require.NoError(t, err)
	require.NotEqual(t, original.Job.ID, later.Job.ID)
	require.Eventually(t, func() bool {
		page, e := repo.Page(ctx, shardFor("handoff"))
		return e == nil && len(page) == 1 && page[0].Revision > before[0].Revision
	}, 5*time.Second, 10*time.Millisecond)
	close(release)
	requireEmpty(t, ctx, repo)
	require.Equal(t, int64(2), calls.Load())
	// Failed legacy completion rolls back its pending write as well.
	err = Forward(rivertest.WorkContext(ctx, client), repo, client, &river.Job[legacyFindingArgs]{JobRow: &rivertype.JobRow{ID: -1, State: rivertype.JobStateRunning}}, []Input{{ID: "must-rollback"}}, 2)
	require.Error(t, err)
	page, err := repo.Page(ctx, shardFor("must-rollback"))
	require.NoError(t, err)
	require.Empty(t, page)
}

func TestQueuedAndSnoozedWakeupsPromoteUrgentWork(t *testing.T) {
	for _, snoozed := range []bool{false, true} {
		t.Run(fmt.Sprint(snoozed), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			repo, schema := pendingStore(t)
			client := pendingClient(t, repo, schema, func(context.Context, []Input) error { return river.JobSnooze(time.Hour) })
			// Routine change-driven work, promoted within its lane.
			require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "priority", Source: "source"}}, 2))
			old, err := client.JobList(ctx, river.NewJobListParams().Kinds("enrich_batch"))
			require.NoError(t, err)
			require.Len(t, old.Jobs, 1)
			oldID := old.Jobs[0].ID
			if snoozed {
				startPending(t, ctx, client)
				require.Eventually(t, func() bool {
					j, e := client.JobGet(ctx, oldID)
					return e == nil && j.State == rivertype.JobStateScheduled
				}, 5*time.Second, 10*time.Millisecond)
				require.NoError(t, client.StopAndCancel(ctx))
			}
			require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "priority"}}, 1))
			previous, err := client.JobGet(ctx, oldID)
			require.NoError(t, err)
			require.Equal(t, rivertype.JobStateCancelled, previous.State)
			var metadata struct {
				Output struct {
					Next     int64 `json:"enrichment_promoted_to"`
					Priority int   `json:"priority"`
				} `json:"output"`
			}
			require.NoError(t, json.Unmarshal(previous.Metadata, &metadata))
			require.Positive(t, metadata.Output.Next)
			require.Equal(t, 1, metadata.Output.Priority)
			next, err := client.JobGet(ctx, metadata.Output.Next)
			require.NoError(t, err)
			require.Equal(t, 1, next.Priority)
			require.Equal(t, rivertype.JobStateAvailable, next.State)
			require.NotEqual(t, oldID, next.ID)
			require.Empty(t, previous.Errors)
			page, err := repo.Page(ctx, shardFor("priority"))
			require.NoError(t, err)
			require.Len(t, page, 1)
			recovered := pendingClient(t, repo, schema, func(context.Context, []Input) error { return nil })
			startPending(t, ctx, recovered)
			requireEmpty(t, ctx, repo)
		})
	}
}

func TestRunningWakeupHandsUrgentPriorityToNextSlice(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	var calls atomic.Int64
	var client *river.Client[pgx.Tx]
	client = pendingClient(t, repo, schema, func(ctx context.Context, inputs []Input) error {
		n := calls.Add(1)
		if n <= 16 {
			priority := 2
			if n == 16 {
				priority = 1
			}
			return repo.Enqueue(ctx, client, inputs, priority)
		}
		return nil
	})
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "handoff-priority"}}, 2))
	// Jobs inherit the start context's deadline; this test's 20 seconds would
	// leave less than pageReserve, so every slice would yield after one page.
	startPending(t, t.Context(), client)
	requireEmpty(t, ctx, repo)
	require.Equal(t, int64(17), calls.Load())
	jobs, err := client.JobList(ctx, river.NewJobListParams().Kinds("enrich_batch"))
	require.NoError(t, err)
	require.Len(t, jobs.Jobs, 2)
	priorities := []int{}
	for _, job := range jobs.Jobs {
		require.Equal(t, rivertype.JobStateCompleted, job.State)
		require.Empty(t, job.Errors)
		priorities = append(priorities, job.Priority)
	}
	require.ElementsMatch(t, []int{2, 1}, priorities)
}

type chainArgs struct {
	Step int `json:"step"`
}

func (chainArgs) Kind() string { return "pending_test_chain" }
func (chainArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: "enrich", MaxAttempts: 3, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: []rivertype.JobState{rivertype.JobStateAvailable, rivertype.JobStateRunning, rivertype.JobStateScheduled, rivertype.JobStateRetryable, rivertype.JobStatePending}}}
}

type chainWorker struct {
	river.WorkerDefaults[chainArgs]
	repo   *Repo
	steps  chan int
	failed atomic.Bool
}

func (w *chainWorker) Work(ctx context.Context, job *river.Job[chainArgs]) error {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return err
	}
	w.steps <- job.Args.Step
	if job.Args.Step == 1 && w.failed.CompareAndSwap(false, true) {
		return errors.New("crash before the handoff")
	}
	if job.Args.Step == 3 {
		return nil
	}
	return Handoff(ctx, w.repo, client, job, chainArgs{Step: job.Args.Step + 1}, nil)
}

func (*chainWorker) NextRetry(*river.Job[chainArgs]) time.Time { return time.Now() }

// A paging producer's cursor lives in its successor's arguments. A failed
// slice retries from the cursor it was given; a completed one cannot be
// repeated, and a refused completion inserts no successor.
func TestHandoffCarriesProducerCursorAcrossFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	worker := &chainWorker{repo: repo, steps: make(chan int, 16)}
	workers := river.NewWorkers()
	river.AddWorker(workers, worker)
	client, err := river.NewClient(riverpgxv5.New(repo.pool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{"enrich": {MaxWorkers: 2}}, FetchCooldown: time.Millisecond, FetchPollInterval: 10 * time.Millisecond})
	require.NoError(t, err)
	_, err = client.Insert(ctx, chainArgs{}, nil)
	require.NoError(t, err)
	startPending(t, ctx, client)
	var steps []int
	for len(steps) < 5 {
		select {
		case step := <-worker.steps:
			steps = append(steps, step)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	require.Equal(t, []int{0, 1, 1, 2, 3}, steps, "the failed slice repeats from its own cursor, nothing else does")
	require.Eventually(t, func() bool {
		var open int
		e := repo.pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind='pending_test_chain' AND state <> 'completed'").Scan(&open)
		return e == nil && open == 0
	}, 5*time.Second, 10*time.Millisecond)
	var total int
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind='pending_test_chain'").Scan(&total))
	require.Equal(t, 4, total, "one job per cursor")

	err = Handoff(rivertest.WorkContext(ctx, client), repo, client, &river.Job[chainArgs]{JobRow: &rivertype.JobRow{ID: -1, State: rivertype.JobStateRunning}}, chainArgs{Step: 99}, nil)
	require.Error(t, err)
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind='pending_test_chain' AND args->>'step'='99'").Scan(&total))
	require.Zero(t, total, "a failed completion rolls its successor back")
}

// firstOnly handles one input per page, the way the batch processor reports a
// page its preparation budget cut after the first finding.
type firstOnly struct {
	mu   sync.Mutex
	seen map[string]int
}

func (p *firstOnly) ProcessEnrichment(_ context.Context, inputs []Input) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen[inputs[0].ID]++
	return 1, nil
}

// A page the processor cut is acknowledged only up to what it handled: the
// rest stays pending, the slice yields to a successor, and every finding is
// scored exactly once, none passed as done unscored.
func TestCutPageAcknowledgesOnlyHandledInputs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	var ids []string
	for i := 0; len(ids) < 3; i++ {
		if id := fmt.Sprintf("cut-%d", i); shardFor(id) == shardFor("cut-0") {
			ids = append(ids, id)
		}
	}
	proc := &firstOnly{seen: map[string]int{}}
	workers := river.NewWorkers()
	river.AddWorker(workers, &Worker{Repo: repo, Processor: proc})
	client, err := river.NewClient(riverpgxv5.New(repo.pool), &river.Config{Schema: schema, Workers: workers,
		Queues: map[string]river.QueueConfig{"enrich": {MaxWorkers: 2}}, FetchCooldown: time.Millisecond, FetchPollInterval: 10 * time.Millisecond})
	require.NoError(t, err)
	inputs := make([]Input, len(ids))
	for i, id := range ids {
		inputs[i] = Input{ID: id, Source: "source"}
	}
	require.NoError(t, repo.Enqueue(ctx, client, inputs, 2))
	startPending(t, ctx, client)
	requireEmpty(t, ctx, repo)
	proc.mu.Lock()
	defer proc.mu.Unlock()
	require.Equal(t, map[string]int{ids[0]: 1, ids[1]: 1, ids[2]: 1}, proc.seen)
}

// A pending row keeps the earliest known change behind it across later
// invalidations, with or without a change of their own, so the measured
// latency is never shortened by a later write.
func TestChangeOriginKeepsTheEarliestChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, nil)
	id := "origin-1"
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: id, Source: "cspm"}}, 2))
	page, err := repo.Page(ctx, shardFor(id))
	require.NoError(t, err)
	require.Zero(t, page[0].ChangedAt, "routine work has no change to measure")
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: id, ChangedAt: 2000, RunID: 7}, {ID: id, ChangedAt: 3000, RunID: 8}}, 1))
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: id}}, 3))
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: id, ChangedAt: 5000, RunID: 9}}, 1))
	page, err = repo.Page(ctx, shardFor(id))
	require.NoError(t, err)
	require.Equal(t, int64(2000), page[0].ChangedAt)
	require.Equal(t, int64(7), page[0].RunID, "the run of the kept origin is kept with it")
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: id, ChangedAt: 1000, RunID: 10}}, 1))
	page, err = repo.Page(ctx, shardFor(id))
	require.NoError(t, err)
	require.Equal(t, int64(1000), page[0].ChangedAt)
	require.Equal(t, int64(10), page[0].RunID, "an earlier origin brings its own run")
	require.Error(t, repo.Enqueue(ctx, client, []Input{{ID: id, ChangedAt: -1}}, 1))
}

// A periodic sync at 10:05 admits a finding, then a CloudTrail-measured sync
// at 10:10 re-admits it before it is scored: the pending row keeps the
// CloudTrail change, its run, kind and connector, or the cloudtrail latency
// would lose exactly its slowest samples behind the periodic sync's start.
func TestChangeOriginPrefersAMeasuredChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, nil)
	at := func(hhmm string) int64 {
		tm, err := time.Parse("2006-01-02 15:04", "2026-12-26 "+hhmm)
		require.NoError(t, err)
		return tm.UnixMilli()
	}
	id := "origin-2"
	periodic := Input{ID: id, Source: "cspm", ChangedAt: at("10:05"), RunID: 1, Origin: OriginSync, ConnectorID: "conn-a"}
	cloudtrail := Input{ID: id, Source: "cspm", ChangedAt: at("10:10"), RunID: 2, Origin: "cloudtrail", ConnectorID: "conn-a"}
	require.NoError(t, repo.Enqueue(ctx, client, []Input{periodic}, 1))
	require.NoError(t, repo.Enqueue(ctx, client, []Input{cloudtrail}, 1))
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: id, Source: "cspm", ChangedAt: at("09:00"), RunID: 3, Origin: OriginSync, ConnectorID: "conn-b"}}, 1))
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: id, Source: "cspm", ChangedAt: at("10:20"), RunID: 4, Origin: "webhook", ConnectorID: "conn-b"}}, 1))
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: id}}, 3))
	page, err := repo.Page(ctx, shardFor(id))
	require.NoError(t, err)
	require.Equal(t, cloudtrail, page[0].Input)
}
