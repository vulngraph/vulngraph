//go:build integration

package jobs

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/migrations"
)

// change_runs over Postgres: each stage measures a run once, a rebuild only
// the runs whose writes landed before it started, and a retried attempt
// starts its run over.
func TestChangeRunsRepo_StagesMeasureEachRunOnce(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	runs := changeRunsFor(f.pool)
	now := time.Now()
	require.NoError(t, runs.Record(ctx, changeRun{ID: 1, ConnectorID: "conn-a", Origin: obs.ChangeOriginCloudTrail, OriginMs: now.Add(-time.Hour).UnixMilli()}))
	require.NoError(t, runs.Record(ctx, changeRun{ID: 2, ConnectorID: "conn-b", Origin: obs.ChangeOriginSync, OriginMs: now.UnixMilli()}))

	correlated, err := runs.Correlated(ctx, []int64{1, 3})
	require.NoError(t, err)
	require.Equal(t, []changeRun{{ID: 1, ConnectorID: "conn-a", Origin: obs.ChangeOriginCloudTrail, OriginMs: now.Add(-time.Hour).UnixMilli()}}, correlated)
	correlated, err = runs.Correlated(ctx, []int64{1})
	require.NoError(t, err)
	require.Empty(t, correlated, "only the first partial over a run measures it")

	require.NoError(t, runs.Synced(ctx, 1))
	visible, err := runs.Visible(ctx, now.Add(-time.Minute))
	require.NoError(t, err)
	require.Empty(t, visible, "a rebuild that started before the writes landed does not serve them")
	visible, err = runs.Visible(ctx, time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.Len(t, visible, 1, "run 2 wrote no change, so it has nothing to become visible")
	require.Equal(t, int64(1), visible[0].ID)
	visible, err = runs.Visible(ctx, time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.Empty(t, visible)

	require.NoError(t, runs.Record(ctx, changeRun{ID: 1, ConnectorID: "conn-a", Origin: obs.ChangeOriginSync, OriginMs: now.UnixMilli()}))
	correlated, err = runs.Correlated(ctx, []int64{1})
	require.NoError(t, err)
	require.Len(t, correlated, 1, "a retried attempt starts its run over")

	_, err = f.pool.Exec(ctx, "UPDATE change_runs SET created_at = now() - interval '25 hours' WHERE run_id = 2")
	require.NoError(t, err)
	require.NoError(t, runs.Record(ctx, changeRun{ID: 3, ConnectorID: "conn-c", Origin: obs.ChangeOriginWebhook, OriginMs: now.UnixMilli()}))
	var kept int
	require.NoError(t, f.pool.QueryRow(ctx, "SELECT count(*) FROM change_runs WHERE run_id = 2").Scan(&kept))
	require.Zero(t, kept, "a run older than a day is dropped")
}

// A run is visible to a rebuild whose load-set marker read came after its
// synced stamp, both on the Postgres clock: the marker reading is the cutoff
// the engine refresher passes to Visible.
func TestChangeRunsRepo_VisibleComparesTheDatabaseClock(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	// The fixture's schema holds only change_runs' own migrations; the marker
	// the refresher reads needs its table too.
	for _, file := range []string{"postgres/00015_load_set_marker.sql", "postgres/00016_load_set_written_at.sql"} {
		data, err := migrations.FS.ReadFile(file)
		require.NoError(t, err)
		_, err = f.pool.Exec(ctx, strings.Split(string(data), "-- +goose Down")[0])
		require.NoError(t, err)
	}
	runs := changeRunsFor(f.pool)
	marker := loadset.NewPGRepo(f.pool)
	now := time.Now()
	require.NoError(t, runs.Record(ctx, changeRun{ID: 11, ConnectorID: "conn-a", Origin: obs.ChangeOriginSync, OriginMs: now.UnixMilli()}))
	require.NoError(t, runs.Record(ctx, changeRun{ID: 12, ConnectorID: "conn-b", Origin: obs.ChangeOriginSync, OriginMs: now.UnixMilli()}))
	require.NoError(t, runs.Synced(ctx, 11))
	read, err := marker.State(ctx)
	require.NoError(t, err)
	require.NoError(t, runs.Synced(ctx, 12))
	var dbNow time.Time
	require.NoError(t, f.pool.QueryRow(ctx, "SELECT now()").Scan(&dbNow))
	require.False(t, read.ReadAt.IsZero())
	require.False(t, read.ReadAt.After(dbNow), "the reading is the database's clock")
	visible, err := runs.Visible(ctx, read.ReadAt)
	require.NoError(t, err)
	require.Len(t, visible, 1, "only the run synced before the marker read")
	require.Equal(t, int64(11), visible[0].ID)
}

// A sync run's id rides on its correlate invalidations into the partial the
// coalescer enqueues; the latest run to change an asset names it.
func TestCorrelatePending_PartialNamesItsRuns(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	now := time.Now()
	require.NoError(t, f.repo.Add(ctx, []string{"a", "b"}, changeRun{ID: 11, Origin: obs.ChangeOriginSync, OriginMs: now.Add(-time.Minute).UnixMilli()}))
	require.NoError(t, f.repo.Add(ctx, []string{"b", "c"}, changeRun{ID: 12, Origin: obs.ChangeOriginSync, OriginMs: now.UnixMilli()}))
	require.NoError(t, f.repo.Add(ctx, []string{"d"}, changeRun{}))
	flushCorrelatePendingNow(t, ctx, f.pool, f.client)

	res, err := f.client.JobList(ctx, river.NewJobListParams().Kinds(CorrelateArgs{}.Kind()).First(10))
	require.NoError(t, err)
	require.Len(t, res.Jobs, 1)
	var args CorrelateArgs
	require.NoError(t, json.Unmarshal(res.Jobs[0].EncodedArgs, &args))
	require.Equal(t, []string{"a", "b", "c", "d"}, args.ChangedIDs)
	require.Equal(t, []int64{11, 12}, args.RunIDs, "b keeps the earlier sync's run")
}

// A periodic sync at 10:05 then a CloudTrail-measured one at 10:10 over the
// same asset: the row keeps the measured run, so the cloudtrail latency is
// not hidden behind the periodic sync's start. A later measured change does
// not replace an earlier one, and nothing replaces a run with none.
func TestCorrelatePending_KeepsTheMeasuredRun(t *testing.T) {
	ctx := t.Context()
	f := newCorrelatePendingFixture(t, ctx)
	at := func(hhmm string) int64 {
		tm, err := time.Parse("2006-01-02 15:04", "2026-12-26 "+hhmm)
		require.NoError(t, err)
		return tm.UnixMilli()
	}
	require.NoError(t, f.repo.Add(ctx, []string{"a"}, changeRun{ID: 1, Origin: obs.ChangeOriginSync, OriginMs: at("10:05")}))
	require.NoError(t, f.repo.Add(ctx, []string{"a"}, changeRun{ID: 2, Origin: obs.ChangeOriginCloudTrail, OriginMs: at("10:10")}))
	require.NoError(t, f.repo.Add(ctx, []string{"a"}, changeRun{ID: 3, Origin: obs.ChangeOriginSync, OriginMs: at("09:00")}))
	require.NoError(t, f.repo.Add(ctx, []string{"a"}, changeRun{ID: 4, Origin: obs.ChangeOriginCloudTrail, OriginMs: at("10:20")}))
	require.NoError(t, f.repo.Add(ctx, []string{"a"}, changeRun{}))
	var run int64
	var origin string
	require.NoError(t, f.pool.QueryRow(ctx, "SELECT run_id, run_origin FROM correlate_pending WHERE asset_id = 'a'").Scan(&run, &origin))
	require.Equal(t, int64(2), run)
	require.Equal(t, obs.ChangeOriginCloudTrail, origin)
}
