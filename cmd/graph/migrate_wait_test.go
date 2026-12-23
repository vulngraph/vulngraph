package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	zlog "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/migrate"
)

type scriptedStatus struct {
	steps []func() ([]migrate.DBStatus, error)
	calls int
}

func (s *scriptedStatus) status(context.Context) ([]migrate.DBStatus, error) {
	step := s.steps[min(s.calls, len(s.steps)-1)]
	s.calls++
	return step()
}

func caughtUp() ([]migrate.DBStatus, error) {
	return []migrate.DBStatus{{DB: "postgres", Applied: 40, Target: 40}, {DB: "clickhouse", Applied: 36, Target: 35}}, nil
}

func chPending() ([]migrate.DBStatus, error) {
	return []migrate.DBStatus{{DB: "postgres", Applied: 40, Target: 40}, {DB: "clickhouse", Applied: 34, Target: 35, Pending: true}}, nil
}

func unreachable() ([]migrate.DBStatus, error) { return nil, errors.New("connection refused") }

func timing(minBackoff, maxBackoff, warnAfter time.Duration) migrationWaitTiming {
	return migrationWaitTiming{minBackoff: minBackoff, maxBackoff: maxBackoff, warnAfter: warnAfter}
}

func TestWaitForMigrations_ReturnsAtOnceWhenApplied(t *testing.T) {
	s := &scriptedStatus{steps: []func() ([]migrate.DBStatus, error){caughtUp}}
	require.NoError(t, waitForMigrations(context.Background(), s.status, timing(time.Hour, time.Hour, time.Hour), graphstore.NewMigrationWait()))
	require.Equal(t, 1, s.calls, "no sleep when nothing is pending — and a DB ahead of the binary is not pending")
}

func TestWaitForMigrations_RetriesErrorsAndPendingUntilApplied(t *testing.T) {
	s := &scriptedStatus{steps: []func() ([]migrate.DBStatus, error){unreachable, chPending, chPending, caughtUp}}
	require.NoError(t, waitForMigrations(context.Background(), s.status, timing(time.Millisecond, 2*time.Millisecond, time.Hour), graphstore.NewMigrationWait()))
	require.Equal(t, 4, s.calls)
}

func TestWaitForMigrations_BoundedByContext(t *testing.T) {
	s := &scriptedStatus{steps: []func() ([]migrate.DBStatus, error){chPending}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := waitForMigrations(ctx, s.status, timing(time.Millisecond, 5*time.Millisecond, time.Hour), graphstore.NewMigrationWait())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Greater(t, s.calls, 1, "it polls while waiting")
}

func TestPendingMigrations(t *testing.T) {
	statuses, _ := chPending()
	require.Equal(t, []string{"clickhouse 34<35"}, pendingMigrations(statuses))
	statuses, _ = caughtUp()
	require.Empty(t, pendingMigrations(statuses))
}

// The wait the status endpoint and the gauge read follows the loop: set while
// migrations are behind, cleared once they are applied.
func TestWaitForMigrations_MirrorsTheWaitForTheStatusEndpoint(t *testing.T) {
	wait := graphstore.NewMigrationWait()
	var sawWaiting bool
	s := &scriptedStatus{steps: []func() ([]migrate.DBStatus, error){
		unreachable,
		chPending,
		func() ([]migrate.DBStatus, error) { sawWaiting = wait.Waiting(); return chPending() },
		func() ([]migrate.DBStatus, error) { sawWaiting = sawWaiting && wait.Waiting(); return caughtUp() },
	}}
	require.False(t, wait.Waiting())
	require.NoError(t, waitForMigrations(context.Background(), s.status, timing(time.Millisecond, time.Millisecond, time.Hour), wait))
	require.True(t, sawWaiting, "pending migrations must show as waiting while the loop runs")
	require.False(t, wait.Waiting(), "applied migrations must end the wait")
}

func TestWaitForMigrations_UnreadableStatusIsNotAMigrationWait(t *testing.T) {
	wait := graphstore.NewMigrationWait()
	s := &scriptedStatus{steps: []func() ([]migrate.DBStatus, error){unreachable}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.Error(t, waitForMigrations(ctx, s.status, timing(time.Millisecond, time.Millisecond, time.Hour), wait))
	require.False(t, wait.Waiting(), "an unreachable database says nothing about pending migrations")
}

func TestWaitForMigrations_LogsWarnOnceTheWaitIsLong(t *testing.T) {
	run := func(t *testing.T, warnAfter time.Duration) string {
		t.Helper()
		var buf bytes.Buffer
		prev := zlog.Logger
		zlog.Logger = zlog.Output(&buf)
		t.Cleanup(func() { zlog.Logger = prev })
		s := &scriptedStatus{steps: []func() ([]migrate.DBStatus, error){chPending, caughtUp}}
		require.NoError(t, waitForMigrations(context.Background(), s.status, timing(time.Millisecond, time.Millisecond, warnAfter), graphstore.NewMigrationWait()))
		return buf.String()
	}
	require.Contains(t, run(t, 0), `"level":"warn"`)
	short := run(t, time.Hour)
	require.Contains(t, short, `"level":"info"`)
	require.NotContains(t, short, `"level":"warn"`)
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	require.NoError(t, ln.Close())
	return port
}

// The worker answers serve's health read while it waits, keeps the shared
// secret on it, and gives the port back before the real graph RPC server binds it.
func TestStartMigrationWaitStatus_ServesHealthThenFreesThePort(t *testing.T) {
	port := freePort(t)
	env := map[string]string{"GRAPH_RPC_PORT": port, "GRAPH_RPC_SECRET": "s3cret"}
	wait := graphstore.NewMigrationWait()
	wait.Set([]string{"clickhouse 34<35"})
	stop := startMigrationWaitStatus(context.Background(), func(k string) string { return env[k] }, wait)

	rpc := explore.NewEngineRPCRepo("http://127.0.0.1:"+port, "s3cret")
	require.Eventually(t, func() bool {
		hl, err := rpc.GraphHealth(context.Background())
		return err == nil && hl.WaitingForMigrations != nil
	}, 5*time.Second, 10*time.Millisecond)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:"+port+"/internal/graph/health", nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req) //nolint:forbidigo // test against a local listener
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)

	stop()
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	require.NoError(t, err, "stop must leave the port free for the real RPC server")
	require.NoError(t, ln.Close())
}

func TestStartMigrationWaitStatus_NoGraphEngineStartsNothing(t *testing.T) {
	stop := startMigrationWaitStatus(context.Background(), func(string) string { return "" }, graphstore.NewMigrationWait())
	stop()
}
