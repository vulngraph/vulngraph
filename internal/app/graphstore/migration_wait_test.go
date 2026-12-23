package graphstore

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

func waitServer(t *testing.T, wait *MigrationWait) *explore.EngineRPCRepo {
	t.Helper()
	mux := http.NewServeMux()
	NewMigrationWaitHandler(wait).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return explore.NewEngineRPCRepo(srv.URL, "")
}

// While the worker waits for migrations it serves a status serve can read
// through the same RPC client as a built graph: the waiting state with the
// pending sets, and no readiness, node count or build time to misread.
func TestMigrationWaitHandler_ReportsWaitingThroughRPCRepo(t *testing.T) {
	wait := NewMigrationWait()
	rpc := waitServer(t, wait)

	_, err := rpc.GraphHealth(t.Context())
	require.Error(t, err, "before the migration status is read the worker's state is unknown, not healthy")

	wait.Set([]string{"clickhouse 34<35"})
	hl, err := rpc.GraphHealth(t.Context())
	require.NoError(t, err)
	require.NotNil(t, hl.WaitingForMigrations, "the waiting state must reach serve, not be dropped to unknown")
	require.Equal(t, []string{"clickhouse 34<35"}, hl.WaitingForMigrations.Pending)
	require.False(t, hl.WaitingForMigrations.Since.IsZero())
	require.False(t, hl.Ready)
	require.Nil(t, hl.WorkerCapacity)

	wait.Clear()
	_, err = rpc.GraphHealth(t.Context())
	require.Error(t, err, "a finished wait is no longer reported")
}

func TestMigrationWaitHandler_RefusesEveryOtherRouteWithTheReason(t *testing.T) {
	wait := NewMigrationWait()
	wait.Set([]string{"postgres 40<41"})
	rpc := waitServer(t, wait)

	_, err := rpc.RunCypher(t.Context(), "MATCH (n) RETURN n", 10, 10)
	require.ErrorIs(t, err, explore.ErrWaitingForMigrations)
	_, _, _, err = rpc.Neighbors(t.Context(), []string{"a"}, nil, explore.DirectionOut)
	require.ErrorIs(t, err, explore.ErrWaitingForMigrations)
}

// Before the migration status is read the worker does not know why it is idle,
// so it must not tell the caller to run the migrate job.
func TestMigrationWaitHandler_RefusalNamesMigrationsOnlyWhileWaiting(t *testing.T) {
	rpc := waitServer(t, NewMigrationWait())
	_, err := rpc.RunCypher(t.Context(), "MATCH (n) RETURN n", 10, 10)
	require.Error(t, err)
	require.NotErrorIs(t, err, explore.ErrWaitingForMigrations)
}

func TestMigrationWait_SinceSpansTheWholeWait(t *testing.T) {
	wait := NewMigrationWait()
	require.False(t, wait.Waiting())
	wait.Set([]string{"a"})
	first, _ := wait.snapshot()
	wait.Set([]string{"a", "b"})
	second, waiting := wait.snapshot()
	require.True(t, waiting)
	require.Equal(t, first.Since, second.Since)
	require.Equal(t, []string{"a", "b"}, second.Pending)
	wait.Clear()
	require.False(t, wait.Waiting())
}
