//go:build integration

package jobs

import (
	"context"
	"errors"
	"os"
	"strings"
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

type driftCheckFixture struct{ *batchSweepFixture }

func (f *driftCheckFixture) SweepCandidates(ctx context.Context, scope finding.SweepRange, after string, limit int, _ finding.Filter) (finding.SweepKeyPage, []string, error) {
	page, err := f.SweepKeys(ctx, scope, after, limit)
	return page, page.IDs, err
}

type sweepCheckFunc func(context.Context, finding.SweepRange, string, int, time.Time) (finding.SweepKeyPage, []string, error)

func (f sweepCheckFunc) Page(ctx context.Context, scope finding.SweepRange, after string, limit int, before time.Time) (finding.SweepKeyPage, []string, error) {
	return f(ctx, scope, after, limit, before)
}

func TestDriftPrecheckPreservesPendingAndFailedCheckpoint(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer admin.Close()
	schema := "driftcheck_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
	data, err := migrations.FS.ReadFile("postgres/00012_enrichment_pending.sql")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, strings.Split(string(data), "-- +goose Down")[0])
	require.NoError(t, err)
	fixture := &driftCheckFixture{&batchSweepFixture{ids: []string{"a-fresh", "b-dirty", "c-fresh-pending"}, measured: map[string]int{}}}
	repo := enrichwork.NewRepo(pool)
	workers := river.NewWorkers()
	river.AddWorker(workers, enrichwork.NewWorker(repo, fixture))
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{"enrich": {MaxWorkers: 1}}})
	require.NoError(t, err)
	workctx := rivertest.WorkContext(ctx, client)
	require.NoError(t, repo.Enqueue(ctx, client, []enrichwork.Input{{ID: "c-fresh-pending", Source: "fixture"}}, 1))
	var pendingRevision int64
	require.NoError(t, pool.QueryRow(ctx, "SELECT revision FROM enrichment_pending WHERE finding_id='c-fresh-pending'").Scan(&pendingRevision))
	progress, err := repo.Progress(ctx, "drift")
	require.NoError(t, err)
	start := sourceSweepCursor{Ranges: []finding.SweepRange{{Source: "fixture", ThroughID: "c-fresh-pending"}}, Before: time.Now().UTC().Truncate(time.Millisecond)}
	require.NoError(t, saveSourceSweep(ctx, repo, client, "drift", &progress, start, nil, 2))
	worker := &EnrichSweepWorker{findings: fixture, checker: sweepCheckFunc(func(context.Context, finding.SweepRange, string, int, time.Time) (finding.SweepKeyPage, []string, error) {
		return finding.SweepKeyPage{}, nil, errors.New("injected precheck failure")
	})}
	job := &river.Job[EnrichSweepArgs]{}
	require.ErrorContains(t, worker.workBatchSweep(workctx, job, repo), "injected precheck")
	after, err := repo.Progress(ctx, "drift")
	require.NoError(t, err)
	require.Equal(t, progress, after, "failed precheck cannot skip a raw key")
	worker.checker = sweepCheckFunc(func(ctx context.Context, scope finding.SweepRange, after string, limit int, before time.Time) (finding.SweepKeyPage, []string, error) {
		page, ids, err := fixture.SweepCandidates(ctx, scope, after, limit, finding.Filter{EnrichedBefore: before})
		require.NoError(t, err)
		require.Equal(t, "fixture", scope.Source)
		require.Equal(t, fixture.ids, ids)
		return page, []string{"b-dirty"}, nil
	})
	require.NoError(t, worker.workBatchSweep(workctx, job, repo))
	var ids []string
	rows, err := pool.Query(ctx, "SELECT finding_id FROM enrichment_pending ORDER BY finding_id")
	require.NoError(t, err)
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		ids = append(ids, id)
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.Equal(t, []string{"b-dirty", "c-fresh-pending"}, ids)
	var unchangedRevision int64
	require.NoError(t, pool.QueryRow(ctx, "SELECT revision FROM enrichment_pending WHERE finding_id='c-fresh-pending'").Scan(&unchangedRevision))
	require.Equal(t, pendingRevision, unchangedRevision, "a cache hit cannot acknowledge or overwrite a pending invalidation")
	after, err = repo.Progress(ctx, "drift")
	require.NoError(t, err)
	require.Empty(t, after.Cursor)

	// Cache-hit-only pages still finish the original raw range, without
	// manufacturing scoring completion or touching existing pending work.
	progress = after
	require.NoError(t, saveSourceSweep(ctx, repo, client, "drift", &progress, start, nil, 2))
	worker.checker = sweepCheckFunc(func(ctx context.Context, scope finding.SweepRange, after string, limit int, before time.Time) (finding.SweepKeyPage, []string, error) {
		page, _, err := fixture.SweepCandidates(ctx, scope, after, limit, finding.Filter{EnrichedBefore: before})
		return page, nil, err
	})
	require.NoError(t, worker.workBatchSweep(workctx, job, repo))
	after, err = repo.Progress(ctx, "drift")
	require.NoError(t, err)
	require.Empty(t, after.Cursor)
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending").Scan(&count))
	require.Equal(t, 2, count)

	// The cold path must not call the drift checker.
	cold, err := repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	start.Severity = len(backfillSeverities) - 1
	require.NoError(t, saveSourceSweep(ctx, repo, client, "backfill", &cold, start, nil, 1))
	worker.checker = sweepCheckFunc(func(context.Context, finding.SweepRange, string, int, time.Time) (finding.SweepKeyPage, []string, error) {
		t.Fatal("cold precheck")
		return finding.SweepKeyPage{}, nil, nil
	})
	err = worker.workBatchSweep(workctx, &river.Job[EnrichSweepArgs]{Args: EnrichSweepArgs{BackfillOnly: true}}, repo)
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, err, &snooze)
	cold, err = repo.Progress(ctx, "backfill")
	require.NoError(t, err)
	require.Empty(t, cold.Cursor)
}
