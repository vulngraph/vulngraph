//go:build integration

package costdata

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The worker writes the attempt and serve reads it, so the outcome must
// round-trip through Postgres, and a later attempt must replace the earlier one.
// Requires `docker compose up` and applied migrations (graph migrate).
func TestPGRepo_CollectStatusRoundTrip(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, testPGDSN(), db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	id := "costdata-it-" + time.Now().Format("150405.000000")
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM cost_collect_status WHERE connector_id = $1", id) })
	repo := NewPGRepo(pool)

	first := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, repo.SaveStatus(ctx, CollectStatus{
		ConnectorID: id, Outcome: OutcomeCredentialError, AttemptAt: first,
	}))
	later := first.Add(time.Hour)
	require.NoError(t, repo.SaveStatus(ctx, CollectStatus{
		ConnectorID: id, AccountID: "123456789012", Outcome: OutcomeOK, Fetched: 42, AttemptAt: later,
	}))

	statuses, err := repo.ListStatuses(ctx)
	require.NoError(t, err)
	var got []CollectStatus
	for _, st := range statuses {
		if st.ConnectorID == id {
			got = append(got, st)
		}
	}
	require.Len(t, got, 1, "one row per connector: the latest attempt")
	require.Equal(t, OutcomeOK, got[0].Outcome)
	require.Equal(t, "123456789012", got[0].AccountID)
	require.Equal(t, 42, got[0].Fetched)
	require.True(t, later.Equal(got[0].AttemptAt))
}

func testPGDSN() string {
	if v := os.Getenv("GRAPH_TEST_PG_DSN"); v != "" {
		return v
	}
	return "postgres://graph:graph@localhost:5432/graph?sslmode=disable"
}
