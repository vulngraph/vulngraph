//go:build integration

package enrichwork

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func admittedAt(t *testing.T, ctx context.Context, repo *Repo, id string) (time.Time, int64) {
	t.Helper()
	var at time.Time
	var revision int64
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT first_admitted_at, revision FROM enrichment_pending WHERE finding_id = $1", id).Scan(&at, &revision))
	return at, revision
}

// A re-admission bumps the revision (so a running batch cannot ack the newer
// invalidation) but keeps the first admission: resetting it would make work
// that has waited an hour read as fresh to the autoscaler.
func TestReadmissionKeepsTheFirstAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, func(context.Context, []Input) error { return nil })

	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "old", Source: "s"}}, 3))
	first, firstRevision := admittedAt(t, ctx, repo, "old")
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "old", Source: "s"}, {ID: "new", Source: "s"}}, 1))

	again, againRevision := admittedAt(t, ctx, repo, "old")
	require.True(t, first.Equal(again), "re-admission must keep first_admitted_at: %v became %v", first, again)
	require.Greater(t, againRevision, firstRevision)
	newAt, _ := admittedAt(t, ctx, repo, "new")
	require.True(t, newAt.After(first))

	lanes, err := repo.Backlog(ctx)
	require.NoError(t, err)
	require.Zero(t, lanes.Rescore.Rows, "the re-admission at the default priority took old onto the fresh lane")
	backlog := lanes.Fresh
	require.Equal(t, int64(2), backlog.Rows)
	var dbNow time.Time
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT now()").Scan(&dbNow))
	require.GreaterOrEqual(t, backlog.OldestAge, newAt.Sub(first), "the age runs from the oldest admission, not the newest")
	require.LessOrEqual(t, backlog.OldestAge, dbNow.Sub(first))
	var shardRows int64
	for _, s := range backlog.Shards {
		shardRows += s.Rows
		require.Positive(t, s.Rows)
	}
	require.Equal(t, backlog.Rows, shardRows)
}

func TestBacklogOfAnEmptyTableIsMeasuredEmpty(t *testing.T) {
	repo, _ := pendingStore(t)
	lanes, err := repo.Backlog(t.Context())
	require.NoError(t, err)
	for _, backlog := range []Backlog{lanes.Fresh, lanes.Rescore} {
		require.Zero(t, backlog.Rows)
		require.Zero(t, backlog.OldestAge)
		require.Empty(t, backlog.Shards)
	}
}

// Each lane's backlog counts only its own rows: a re-score wave nothing
// drains yet is not the enrich lane's backlog, and its age is its own.
func TestBacklogIsSplitByLane(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, nil)
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "wave-1", Source: "s"}, {ID: "wave-2", Source: "s"}, {ID: "wave-3", Source: "s"}}, RescorePriority))
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "drift-1", Source: "s"}}, 2))
	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "change-1", Source: "s"}}, 1))
	lanes, err := repo.Backlog(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(2), lanes.Fresh.Rows)
	require.Equal(t, int64(3), lanes.Rescore.Rows)
	require.Greater(t, lanes.Rescore.OldestAge, lanes.Fresh.OldestAge, "the wave waited longer, and only the wave's age shows it")
}

// A failed read is an error, never an empty Backlog.
func TestBacklogReadErrorIsNotEmpty(t *testing.T) {
	repo, _ := pendingStore(t)
	_, err := repo.pool.Exec(t.Context(), "DROP TABLE enrichment_pending")
	require.NoError(t, err)
	_, err = repo.Backlog(t.Context())
	require.Error(t, err)
	_, err = repo.FreshBacklog(t.Context())
	require.Error(t, err)
}

// The fresh backlog counts only default-priority rows, the change-driven work
// the logic re-score pass yields to, and measures zero when there are none.
func TestFreshBacklogCountsOnlyChangeDrivenRows(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	repo, schema := pendingStore(t)
	client := pendingClient(t, repo, schema, func(context.Context, []Input) error { return nil })

	fresh, err := repo.FreshBacklog(ctx)
	require.NoError(t, err)
	require.Zero(t, fresh.Rows)
	require.Zero(t, fresh.OldestAge)

	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "rescore-1", Source: "s"}, {ID: "rescore-2", Source: "s"}}, 3))
	fresh, err = repo.FreshBacklog(ctx)
	require.NoError(t, err)
	require.Zero(t, fresh.Rows, "routine work is not change-driven")

	require.NoError(t, repo.Enqueue(ctx, client, []Input{{ID: "change-1", Source: "s"}}, 1))
	time.Sleep(20 * time.Millisecond)
	fresh, err = repo.FreshBacklog(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(1), fresh.Rows)
	require.Positive(t, fresh.OldestAge)
}

// The migration runs against rows already pending: it must give every one of
// them a non-null admission no later than the migration itself, leave the
// work (priority, revision, change origin) untouched, and survive a
// down-and-up replay.
func TestFirstAdmittedAtMigrationBackfillsPendingRows(t *testing.T) {
	ctx := t.Context()
	repo, _ := pendingStoreAt(t, pendingMigrations[:2]...)
	_, err := repo.pool.Exec(ctx, `
		INSERT INTO enrichment_pending (finding_id, source, shard, priority, change_origin_ms)
		VALUES ('a', 's', 1, 1, 0), ('b', 's', 2, 3, 1234), ('c', '', 2, 2, 0)`)
	require.NoError(t, err)
	type row struct {
		priority int16
		revision int64
		origin   int64
	}
	read := func() map[string]row {
		rs, err := repo.pool.Query(ctx, "SELECT finding_id, priority, revision, change_origin_ms FROM enrichment_pending")
		require.NoError(t, err)
		defer rs.Close()
		out := map[string]row{}
		for rs.Next() {
			var id string
			var r row
			require.NoError(t, rs.Scan(&id, &r.priority, &r.revision, &r.origin))
			out[id] = r
		}
		require.NoError(t, rs.Err())
		return out
	}
	before := read()
	var start time.Time
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&start))

	applyMigration(t, repo.pool, pendingMigrations[2], true)

	require.Equal(t, before, read(), "the migration must not change pending work")
	var nulls, early int
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE first_admitted_at IS NULL), count(*) FILTER (WHERE first_admitted_at < $1) FROM enrichment_pending", start).Scan(&nulls, &early))
	require.Zero(t, nulls)
	require.Zero(t, early)
	lanes, err := repo.Backlog(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(2), lanes.Fresh.Rows)
	require.Equal(t, int64(1), lanes.Rescore.Rows)

	applyMigration(t, repo.pool, pendingMigrations[2], false)
	applyMigration(t, repo.pool, pendingMigrations[2], true)
	applyMigration(t, repo.pool, pendingMigrations[2], true)
	require.Equal(t, before, read())
}
