//go:build integration

package jobs

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertest"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/migrations"
)

// The production stall, end to end on Postgres: batch mode, more stranded
// priority-3 enrich jobs than the reenrich ceiling, and a round that must
// still admit its page to the pending table. The enrich sweep's forward then
// moves every stranded job into the pending table and off River.
func TestReenrichBatchModeAdmitsPastStrandedJobsAndTheSweepForwardsThem(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool, schema := capacityFairnessPool(t, ctx)
	for _, file := range []string{"postgres/00012_enrichment_pending.sql", "postgres/00045_enrichment_pending_change_origin.sql", "postgres/00061_enrichment_pending_first_admitted_at.sql", "postgres/00066_enrichment_pending_change_run.sql"} {
		data, err := migrations.FS.ReadFile(file)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, strings.Split(string(data), "-- +goose Down")[0])
		require.NoError(t, err)
	}
	repo := enrichwork.NewRepo(pool)
	workers := river.NewWorkers()
	river.AddWorker(workers, &EnrichWorker{})
	river.AddWorker(workers, &ReenrichWorker{})
	river.AddWorker(workers, enrichwork.NewWorker(repo, nil))
	river.AddWorker(workers, enrichwork.NewRescoreWorker(repo, nil))
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema, Workers: workers})
	require.NoError(t, err)

	stranded := reenrichQueueCeiling + 1
	params := make([]river.InsertManyParams, 0, stranded)
	for i := range stranded {
		params = append(params, river.InsertManyParams{Args: EnrichArgs{FindingID: fmt.Sprintf("stranded-%05d", i)}, InsertOpts: &river.InsertOpts{Priority: reenrichPriority}})
	}
	_, err = client.InsertMany(ctx, params)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE river_job SET scheduled_at = now() - interval '1 hour' WHERE kind = 'enrich'")
	require.NoError(t, err)

	w := &ReenrichWorker{findings: &fakePager{}, cache: &fakeMarker{stalePages: [][]string{{"round-1", "round-2"}}}}
	job := &river.Job[ReenrichAllArgs]{Args: ReenrichAllArgs{Round: 1, Cutoff: time.Now().Unix(), Version: enrichcache.Signature(), Corpus: true}}
	workCtx := rivertest.WorkContext(ctx, client)
	mw := &enrichwork.Middleware{Repo: repo}
	require.NoError(t, mw.Work(workCtx, nil, func(ctx context.Context) error { return w.Work(ctx, job) }))

	pendingCount := func(where string, args ...any) int {
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM enrichment_pending WHERE "+where, args...).Scan(&n))
		return n
	}
	riverEnrich := func() int {
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind = 'enrich'").Scan(&n))
		return n
	}
	require.Equal(t, 2, pendingCount("finding_id IN ('round-1', 'round-2') AND priority = $1", reenrichPriority),
		"stranded River jobs do not hold back a batch-mode round, and it admits to the pending table")
	require.Equal(t, stranded, riverEnrich(), "the round queued no per-finding River job")

	require.NoError(t, mw.Work(workCtx, nil, func(ctx context.Context) error {
		forwardStrandedEnrich(ctx, repo, client)
		return nil
	}))
	require.Zero(t, riverEnrich(), "every stranded job is forwarded off River")
	require.Equal(t, stranded, pendingCount("finding_id LIKE 'stranded-%' AND priority = $1", reenrichPriority),
		"and none is dropped: each finding is pending at its job's priority")
	depth, err := repo.Depth(ctx)
	require.NoError(t, err)
	require.Equal(t, stranded+2, depth)
}
