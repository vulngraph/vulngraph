//go:build integration

package graphstore

import (
	"cmp"
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// TestPGRefreshRequestRepo_Counts: each full request returns the next number,
// a partial request moves only the partial counter, and a read returns both.
// A recorded replica is listed while it is live, with what it covers.
func TestPGRefreshRequestRepo_Counts(t *testing.T) {
	ctx := context.Background()
	dsn := cmp.Or(os.Getenv("GRAPH_TEST_PG_DSN"), "postgres://graph:graph@localhost:5432/graph?sslmode=disable")
	pool, err := db.NewPool(ctx, dsn, db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	repo := NewPGRefreshRequestRepo(pool)

	full, partial, err := repo.RefreshRequested(ctx)
	require.NoError(t, err)
	n, err := repo.RequestRefresh(ctx)
	require.NoError(t, err)
	require.Equal(t, full+1, n)
	require.NoError(t, repo.RequestPartialRefresh(ctx))
	gotFull, gotPartial, err := repo.RefreshRequested(ctx)
	require.NoError(t, err)
	require.Equal(t, n, gotFull)
	require.Equal(t, partial+1, gotPartial)

	id := "test-replica-" + time.Now().Format("150405.000000")
	require.NoError(t, repo.RecordReplica(ctx, id, n))
	live, err := repo.LiveReplicas(ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, n, live[id])
	// A stale beat (read before a newer sync recorded more) cannot regress it.
	require.NoError(t, repo.RecordReplica(ctx, id, -1))
	live, err = repo.LiveReplicas(ctx, time.Minute)
	require.NoError(t, err)
	require.Equal(t, n, live[id], "coverage never goes back")
	require.NoError(t, repo.DeregisterReplica(ctx, id))
	live, err = repo.LiveReplicas(ctx, time.Minute)
	require.NoError(t, err)
	require.NotContains(t, live, id, "a deregistered replica is no longer waited for")

	// A replica silent for longer than the window is not live.
	require.NoError(t, repo.RecordReplica(ctx, id, n))
	_, err = pool.Exec(ctx, "UPDATE graph_engine_replicas SET seen_at = now() - interval '20 minutes' WHERE engine_id = $1", id)
	require.NoError(t, err)
	live, err = repo.LiveReplicas(ctx, 15*time.Minute)
	require.NoError(t, err)
	require.NotContains(t, live, id)
	require.NoError(t, repo.DeregisterReplica(ctx, id))
}
