//go:build integration

package costdata

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
func testRepo(t *testing.T) (*PGRepo, *pgxpool.Pool) {
	t.Helper()
	pool, err := db.NewPool(context.Background(), testPGDSN(), db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return NewPGRepo(pool), pool
}

// insertConnector creates a throwaway AWS connector and deletes it (and, by
// cascade, its status row) at cleanup.
func insertConnector(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	ctx := context.Background()
	var id string
	name := "costdata-it-" + time.Now().Format("150405.000000000")
	require.NoError(t, pool.QueryRow(ctx,
		`INSERT INTO connectors (type, name, config_enc) VALUES ('aws', $1, '\x00') RETURNING id::text`, name,
	).Scan(&id))
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", id) })
	return id
}

func statusOf(t *testing.T, repo *PGRepo, id string) (CollectStatus, bool) {
	t.Helper()
	statuses, err := repo.ListStatuses(context.Background())
	require.NoError(t, err)
	var found []CollectStatus
	for _, st := range statuses {
		if st.ConnectorID == id {
			found = append(found, st)
		}
	}
	require.LessOrEqual(t, len(found), 1, "one row per connector: the latest attempt")
	if len(found) == 0 {
		return CollectStatus{}, false
	}
	return found[0], true
}

// The worker writes the attempt and serve reads it, so the outcome must
// round-trip through Postgres, and a later attempt must replace the earlier one.
func TestPGRepo_CollectStatusRoundTrip(t *testing.T) {
	ctx := context.Background()
	repo, pool := testRepo(t)
	id := insertConnector(t, pool)

	first := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, repo.SaveStatus(ctx, CollectStatus{ConnectorID: id, Outcome: OutcomeCredentialError, AttemptAt: first}))
	later := first.Add(time.Hour)
	require.NoError(t, repo.SaveStatus(ctx, CollectStatus{
		ConnectorID: id, AccountID: "123456789012", Outcome: OutcomeOK, Fetched: 42, AttemptAt: later,
	}))

	got, ok := statusOf(t, repo, id)
	require.True(t, ok)
	require.Equal(t, OutcomeOK, got.Outcome)
	require.Equal(t, "123456789012", got.AccountID)
	require.Equal(t, 42, got.Fetched)
	require.True(t, later.Equal(got.AttemptAt))

	// Not attempted keeps the last real attempt time, which orders the next run.
	require.NoError(t, repo.MarkNotAttempted(ctx, []string{id}))
	got, _ = statusOf(t, repo, id)
	require.Equal(t, OutcomeNotAttempted, got.Outcome)
	require.True(t, later.Equal(got.AttemptAt))
	require.Equal(t, "123456789012", got.AccountID)

	// Never attempted: the row exists with no attempt time.
	fresh := insertConnector(t, pool)
	require.NoError(t, repo.MarkNotAttempted(ctx, []string{fresh}))
	got, ok = statusOf(t, repo, fresh)
	require.True(t, ok)
	require.True(t, got.AttemptAt.IsZero())
}

// A disabled connector is not reported, and a deleted one's row is gone.
func TestPGRepo_StatusesFollowTheConnector(t *testing.T) {
	ctx := context.Background()
	repo, pool := testRepo(t)
	id := insertConnector(t, pool)
	require.NoError(t, repo.SaveStatus(ctx, CollectStatus{ConnectorID: id, Outcome: OutcomeOK, AttemptAt: time.Now()}))
	require.NoError(t, repo.SaveSnapshots(ctx, []CostSnapshot{{
		ConnectorID: id, AccountID: "123456789012", Service: "Amazon EC2", CostUSD: 1, PeriodDate: time.Now().UTC().Truncate(24 * time.Hour),
	}}))
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM cost_snapshots WHERE connector_id = $1", id) })
	counts, err := repo.SnapshotCounts(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, counts[id].Rows)

	_, err = pool.Exec(ctx, "UPDATE connectors SET enabled = false WHERE id = $1", id)
	require.NoError(t, err)
	_, ok := statusOf(t, repo, id)
	require.False(t, ok, "a disabled connector is not reported")
	counts, err = repo.SnapshotCounts(ctx)
	require.NoError(t, err)
	require.NotContains(t, counts, id)

	_, err = pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", id)
	require.NoError(t, err)
	var left int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM cost_collect_status WHERE connector_id = $1", id).Scan(&left))
	require.Zero(t, left, "the status row is deleted with its connector")
}

// An organization's management connector stores every member account under
// its own connector id; ListWindow returns each (connector, account) row, reads
// only the current basis, and pruning drops rows past retention.
func TestPGRepo_ListWindowByAccountCurrentBasisAndPrune(t *testing.T) {
	ctx := context.Background()
	repo, pool := testRepo(t)
	mgmt, member := insertConnector(t, pool), insertConnector(t, pool)
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM cost_snapshots WHERE connector_id = ANY($1)", []string{mgmt, member})
	})
	today := time.Now().UTC().Truncate(24 * time.Hour)
	require.NoError(t, repo.SaveSnapshots(ctx, []CostSnapshot{
		{ConnectorID: mgmt, AccountID: "111111111111", Service: "Amazon S3", CostUSD: 5, PeriodDate: today},
		{ConnectorID: mgmt, AccountID: "222222222222", Service: "Amazon S3", CostUSD: 7, PeriodDate: today},
		{ConnectorID: member, AccountID: "222222222222", Service: "Amazon S3", CostUSD: 7, PeriodDate: today},
		{ConnectorID: member, AccountID: "222222222222", Service: "Amazon S3", CostUSD: 3, PeriodDate: today.AddDate(0, 0, -(SnapshotRetentionDays + 5))},
	}))
	_, err := pool.Exec(ctx, `INSERT INTO cost_snapshots (connector_id, account_id, service, cost_usd, period_date, metric)
		VALUES ($1, '111111111111', 'Amazon EC2', 99, $2, 'unblended_usage')`, mgmt, today)
	require.NoError(t, err)

	rows, err := repo.ListWindow(ctx, 30)
	require.NoError(t, err)
	var mine []CostSnapshot
	for _, r := range rows {
		if r.ConnectorID == mgmt || r.ConnectorID == member {
			mine = append(mine, r)
		}
	}
	require.Len(t, mine, 3, "one row per connector and account; the earlier basis and rows past retention are not read")
	for _, r := range mine {
		require.NotEqual(t, "Amazon EC2", r.Service)
	}

	require.NoError(t, repo.PruneSnapshots(ctx, member, SnapshotRetentionDays))
	var left int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM cost_snapshots WHERE connector_id = $1", member).Scan(&left))
	require.Equal(t, 1, left, "the row past retention is deleted")
}

func TestPGRepo_RunState(t *testing.T) {
	ctx := context.Background()
	repo, _ := testRepo(t)
	before, err := repo.LoadRun(ctx)
	require.NoError(t, err)
	if before.Known {
		t.Cleanup(func() { _ = repo.SaveRun(ctx, before) })
	}

	ran := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, repo.SaveRun(ctx, RunState{Enabled: false, RanAt: ran}))
	got, err := repo.LoadRun(ctx)
	require.NoError(t, err)
	require.True(t, got.Known)
	require.False(t, got.Enabled)
	require.True(t, ran.Equal(got.RanAt))

	require.NoError(t, repo.SaveRun(ctx, RunState{Enabled: true, RanAt: ran.Add(time.Hour)}))
	got, err = repo.LoadRun(ctx)
	require.NoError(t, err)
	require.True(t, got.Enabled, "one row, replaced by each run")
}

func testPGDSN() string {
	if v := os.Getenv("GRAPH_TEST_PG_DSN"); v != "" {
		return v
	}
	return "postgres://graph:graph@localhost:5432/graph?sslmode=disable"
}
