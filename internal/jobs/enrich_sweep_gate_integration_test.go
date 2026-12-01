//go:build integration

package jobs

import (
	"context"
	"errors"
	"fmt"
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

// gatedSweepFixture is a corpus the drift walk enumerates, plus the two calls
// a targeted recheck makes.
type gatedSweepFixture struct {
	*batchSweepFixture
	recheckFindings
}

func (f *gatedSweepFixture) ChangedFindingsPage(context.Context, string, string, int) ([]finding.ObservedRef, error) {
	return nil, nil
}

// The drift sweep walks, then skips while the graph is unchanged, then offers
// only the findings on changed resources, and walks again whenever it cannot
// be sure. The periodic job is the only thing that runs it, so this drives the
// same entry point with real pending-work and River tables.
func TestDriftSweepWalksSkipsOrRechecks(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	defer admin.Close()
	schema := "driftgate_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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

	fixture := &gatedSweepFixture{batchSweepFixture: &batchSweepFixture{measured: map[string]int{}}}
	for i := range 64 {
		fixture.ids = append(fixture.ids, fmt.Sprintf("f-%04d", i))
	}
	fixture.byResource = map[string][]finding.Finding{
		"lb-1": {{ID: "f-0001", Source: "fixture"}, {ID: "f-0002", Source: "fixture"}},
	}
	repo := enrichwork.NewRepo(pool)
	workers := river.NewWorkers()
	river.AddWorker(workers, &EnrichChangesWorker{changes: fixture})
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema, Workers: workers})
	require.NoError(t, err)

	graph := &fakeSignalGraph{gen: 4, ok: true, deltaOK: true}
	// recent, when set, makes the checker report a finding enriched after the
	// pass's cutoff on every page, as an enrichment in flight at its start does.
	recent := false
	checker := sweepCheckFunc(func(ctx context.Context, scope finding.SweepRange, after string, limit int, _ time.Time) (finding.SweepKeyPage, []string, error) {
		fixture.mu.Lock()
		fixture.requested = append(fixture.requested, limit)
		fixture.mu.Unlock()
		page, err := fixture.SweepKeys(ctx, scope, after, limit)
		page.EnrichedAfterCutoff = recent
		return page, nil, err
	})
	worker := &EnrichSweepWorker{findings: fixture, checker: checker, gate: newDriftSweepGate(graph)}
	// run reports whether the sweep walked the corpus.
	run := func() bool {
		t.Helper()
		fixture.mu.Lock()
		fixture.requested = nil
		fixture.mu.Unlock()
		workctx := rivertest.WorkContext(ctx, client)
		require.NoError(t, (&enrichwork.Middleware{Repo: repo}).Work(workctx, nil, func(ctx context.Context) error {
			return worker.workBatchSweep(ctx, &river.Job[EnrichSweepArgs]{}, repo)
		}))
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		return len(fixture.requested) > 0
	}
	changeJobs := func() int {
		t.Helper()
		var n int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind = 'enrich_changes'").Scan(&n))
		return n
	}

	require.True(t, run(), "nothing has completed in this process: walk")
	require.False(t, run(), "the graph serves what the completed walk checked: skip")
	require.Zero(t, changeJobs())

	graph.gen, graph.delta = 6, []string{"lb-1"}
	require.False(t, run(), "the graph named what changed: no walk")
	require.Equal(t, 1, changeJobs())
	require.Len(t, fixture.recorded, 1)
	for _, refs := range fixture.recorded {
		require.ElementsMatch(t, []finding.ObservedRef{{ID: "f-0001", Source: "fixture"}, {ID: "f-0002", Source: "fixture"}}, refs)
	}
	require.False(t, run(), "and the recheck brought the gate up to date")

	graph.gen, graph.deltaOK = 8, false
	require.True(t, run(), "the graph cannot name what changed: walk")
	graph.deltaOK = true
	require.False(t, run())

	// A pass that met a finding enriched after it began did not check it, so
	// it is not trusted: the next tick walks again.
	graph.gen, graph.deltaOK = 9, false
	recent = true
	require.True(t, run())
	graph.deltaOK = true
	require.True(t, run(), "the pass before this one left a finding unchecked")
	recent = false
	require.True(t, run())
	require.False(t, run())

	graph.gen, graph.delta = 10, []string{"lb-1"}
	fixture.recordErr = errors.New("clickhouse down")
	require.True(t, run(), "the changed findings could not be recorded: walk")
	require.Equal(t, 1, changeJobs(), "no job is started for a batch that was not recorded")
}
