//go:build integration

package jobs

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertest"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/migrations"
)

type batchSweepFixture struct {
	mu        sync.Mutex
	ids       []string
	measured  map[string]int
	failed    bool
	requested []int
}

func (f *batchSweepFixture) List(context.Context, finding.Filter) ([]finding.Finding, error) {
	return nil, errors.New("legacy full finding paging is forbidden")
}
func (f *batchSweepFixture) SweepRanges(context.Context) ([]finding.SweepRange, error) {
	return []finding.SweepRange{{Source: "fixture", ThroughID: f.ids[len(f.ids)-1]}}, nil
}
func (f *batchSweepFixture) SweepKeys(_ context.Context, scope finding.SweepRange, after string, limit int) (finding.SweepKeyPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed {
		return finding.SweepKeyPage{}, errors.New("injected source read failure")
	}
	start := sort.SearchStrings(f.ids, after)
	for start < len(f.ids) && f.ids[start] <= after {
		start++
	}
	var page finding.SweepKeyPage
	for i := start; i < len(f.ids) && len(page.IDs) < limit && f.ids[i] <= scope.ThroughID; i++ {
		page.IDs = append(page.IDs, f.ids[i])
		page.AfterID = f.ids[i]
	}
	page.Done = len(page.IDs) < limit
	return page, nil
}
func (f *batchSweepFixture) EligibleSweepKeys(_ context.Context, _ string, ids []string, filter finding.Filter) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, id := range ids {
		if filter.Unenriched && filter.Severity == finding.SeverityCritical && f.measured[id] == 0 {
			out = append(out, id)
		}
	}
	return out, nil
}
func (f *batchSweepFixture) SweepCandidates(ctx context.Context, scope finding.SweepRange, after string, limit int, filter finding.Filter) (finding.SweepKeyPage, []string, error) {
	f.mu.Lock()
	f.requested = append(f.requested, limit)
	f.mu.Unlock()
	page, err := f.SweepKeys(ctx, scope, after, limit)
	if err != nil {
		return finding.SweepKeyPage{}, nil, err
	}
	eligible, err := f.EligibleSweepKeys(ctx, scope.Source, page.IDs, filter)
	return page, eligible, err
}

func (f *batchSweepFixture) ProcessEnrichment(_ context.Context, inputs []enrichwork.Input) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, input := range inputs {
		f.measured[input.ID]++
	}
	return len(inputs), nil
}

func TestBatchSweepHotShardRestartsWithoutSkippingKeys(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer admin.Close()
	schema := "batchsweep_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	config, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	config.MaxConns = 4
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	defer func() {
		pool.Close()
		_, e := admin.Exec(context.WithoutCancel(ctx), "DROP SCHEMA "+schema+" CASCADE")
		require.NoError(t, e)
	}()
	rm, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{Schema: schema})
	require.NoError(t, err)
	_, err = rm.Migrate(ctx, rivermigrate.DirectionUp, nil)
	require.NoError(t, err)
	applyPendingSchema(t, ctx, pool)
	fixture := &batchSweepFixture{measured: map[string]int{}}
	for i := 0; len(fixture.ids) < 1024; i++ {
		id := fmt.Sprintf("hot-%08d", i)
		h := fnv.New64a()
		_, err := h.Write([]byte(id))
		require.NoError(t, err)
		if h.Sum64()%64 == 0 {
			fixture.ids = append(fixture.ids, id)
		}
	}
	repo := enrichwork.NewRepo(pool)
	workers := river.NewWorkers()
	river.AddWorker(workers, &enrichwork.Worker{Repo: repo, Processor: fixture})
	river.AddWorker(workers, &enrichwork.RescoreWorker{Repo: repo, Processor: fixture})
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{"enrich": {MaxWorkers: 2}}, FetchCooldown: time.Millisecond, FetchPollInterval: 10 * time.Millisecond})
	require.NoError(t, err)
	workctx := rivertest.WorkContext(ctx, client)
	job := &river.Job[EnrichSweepArgs]{Args: EnrichSweepArgs{BackfillOnly: true}}
	first := &EnrichSweepWorker{findings: fixture}
	err = first.workBatchSweep(workctx, job, repo)
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, err, &snooze)
	before, err := repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	require.Contains(t, before.Cursor, fixture.ids[511])
	require.NotContains(t, before.Cursor, fixture.ids[512])
	var pending int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending").Scan(&pending))
	require.Equal(t, 512, pending)
	fixture.failed = true
	require.ErrorContains(t, first.workBatchSweep(workctx, job, repo), "injected source")
	unchanged, err := repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	require.Equal(t, before, unchanged)
	fixture.failed = false
	require.NoError(t, client.Start(ctx))
	defer func() {
		stop, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		require.NoError(t, client.StopAndCancel(stop))
	}()
	drain := func() {
		t.Helper()
		require.Eventually(t, func() bool {
			var n int
			e := pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending").Scan(&n)
			return e == nil && n == 0
		}, 10*time.Second, 10*time.Millisecond)
	}
	drain()
	// Recreate both owner objects: the checkpoint lives only in PostgreSQL.
	restarted := &EnrichSweepWorker{findings: fixture}
	err = restarted.workBatchSweep(workctx, job, enrichwork.NewRepo(pool))
	require.ErrorAs(t, err, &snooze)
	drain()
	require.NoError(t, restarted.workBatchSweep(workctx, job, enrichwork.NewRepo(pool)))
	after, err := repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	require.Empty(t, after.Cursor)
	require.NoError(t, client.StopAndCancel(ctx))
	// Larger source pages must not increase a continuation's enumeration budget.
	// Already-measured rows admit no jobs, but still consume requested key slots.
	large := &batchSweepFixture{measured: map[string]int{}}
	for i := range 530_000 {
		id := fmt.Sprintf("measured-%08d", i)
		large.ids = append(large.ids, id)
		large.measured[id] = 1
	}
	bounded := &EnrichSweepWorker{findings: large}
	err = bounded.workBatchSweep(workctx, job, repo)
	require.ErrorAs(t, err, &snooze)
	// A slow host may hit the soft time slice before the hard key ceiling.
	// Both must leave the exact committed prefix and no undiscovered admissions.
	require.NotEmpty(t, large.requested)
	require.LessOrEqual(t, len(large.requested), 64)
	for _, limit := range large.requested {
		require.Equal(t, 8192, limit)
	}
	boundedProgress, err := repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	requested := len(large.requested) * 8192
	require.Contains(t, boundedProgress.Cursor, large.ids[requested-1])
	require.NotContains(t, boundedProgress.Cursor, large.ids[requested])
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending").Scan(&pending))
	require.Zero(t, pending)
	// Start a separate pass. A slow first page must commit, yield, and resume
	// from its durable key, rather than discard it or keep scanning until512K.
	require.NoError(t, repo.EnqueuePage(ctx, client, "backfill", boundedProgress, "", nil, 2))
	slow := &slowSweepFixture{batchSweepFixture: &batchSweepFixture{ids: large.ids[:16384], measured: large.measured}}
	timed := &EnrichSweepWorker{findings: slow}
	err = timed.workBatchSweep(workctx, job, repo)
	require.ErrorAs(t, err, &snooze)
	require.Equal(t, []int{8192}, slow.requested)
	timedProgress, err := repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	require.Contains(t, timedProgress.Cursor, large.ids[8191])
	require.NotContains(t, timedProgress.Cursor, large.ids[8192])
	// Recreating the worker does not lose or reset the checkpoint.
	restartedTimed := &EnrichSweepWorker{findings: slow}
	require.NoError(t, restartedTimed.workBatchSweep(workctx, job, repo))
	timedDone, err := repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	require.Empty(t, timedDone.Cursor)
	seed := sourceSweepCursor{Ranges: []finding.SweepRange{{Source: "fixture", ThroughID: large.ids[16383]}}, Before: time.Now().UTC().Truncate(time.Millisecond)}
	require.NoError(t, saveSourceSweep(ctx, repo, client, "backfill", &timedDone, seed, nil, 2))
	short, cancel := context.WithCancel(workctx)
	canceledPage := &slowSweepFixture{batchSweepFixture: slow.batchSweepFixture, onPage: cancel}
	canceled := &EnrichSweepWorker{findings: canceledPage}
	err = canceled.workBatchSweep(short, job, repo)
	cancel()
	require.True(t, canceledPage.delayed, "cancellation must happen inside the source page")
	require.ErrorIs(t, err, context.Canceled)
	unchangedAfterCancel, err := repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	require.Equal(t, timedDone, unchangedAfterCancel, "an interrupted page must not advance progress")
	// A promotion within the enrich lane: priority 2 (drift) to a fresh change.
	require.NoError(t, repo.Enqueue(ctx, client, []enrichwork.Input{{ID: "promotion-proof"}}, 2))
	require.NoError(t, repo.Enqueue(ctx, client, []enrichwork.Input{{ID: "promotion-proof"}}, 1))
	classified := func() map[string]int {
		t.Helper()
		rows, e := pool.Query(ctx, envelopeQueueStatesQ, []string{"enrich"})
		require.NoError(t, e)
		defer rows.Close()
		counts := map[string]int{}
		for rows.Next() {
			var queue, state string
			var n int
			require.NoError(t, rows.Scan(&queue, &state, &n))
			counts[state] += n
		}
		require.NoError(t, rows.Err())
		return counts
	}
	require.Equal(t, 1, classified()["priority_promoted"])
	require.Zero(t, classified()["cancelled"])
	var oldID int64
	require.NoError(t, pool.QueryRow(ctx, "SELECT id FROM river_job WHERE state='cancelled'").Scan(&oldID))
	// A claimed promotion with no valid successor remains a failure. The original
	// cancelled job is retained; no state is relabelled in the database.
	_, err = client.JobUpdate(ctx, oldID, &river.JobUpdateParams{Output: map[string]any{"enrichment_promoted_to": oldID, "priority": 1}})
	require.NoError(t, err)
	require.Equal(t, 1, classified()["cancelled"])
	require.Zero(t, classified()["priority_promoted"])
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	require.Len(t, fixture.measured, 1024)
	for _, id := range fixture.ids {
		require.Equal(t, 1, fixture.measured[id], id)
	}
}

// A completed page crossing the soft deadline still owns a durable checkpoint.
// The delay is confined to this real-store boundary test; no production clock
// or budget is changed to accelerate it.
type slowSweepFixture struct {
	*batchSweepFixture
	delayed bool
	onPage  func()
}

func (f *slowSweepFixture) SweepCandidates(ctx context.Context, scope finding.SweepRange, after string, limit int, filter finding.Filter) (finding.SweepKeyPage, []string, error) {
	page, eligible, err := f.batchSweepFixture.SweepCandidates(ctx, scope, after, limit, filter)
	if err != nil || f.delayed {
		return page, eligible, err
	}
	f.delayed = true
	if f.onPage != nil {
		f.onPage()
	}
	timer := time.NewTimer(5*time.Second + 20*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
		return page, eligible, nil
	case <-ctx.Done():
		return finding.SweepKeyPage{}, nil, ctx.Err()
	}
}

// applyPendingSchema creates the pending enrichment tables in pool's schema:
// the table and every later migration of it.
func applyPendingSchema(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	for _, file := range []string{"postgres/00012_enrichment_pending.sql", "postgres/00045_enrichment_pending_change_origin.sql", "postgres/00061_enrichment_pending_first_admitted_at.sql", "postgres/00066_enrichment_pending_change_run.sql"} {
		data, err := migrations.FS.ReadFile(file)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, strings.Split(string(data), "-- +goose Down")[0])
		require.NoError(t, err)
	}
}
