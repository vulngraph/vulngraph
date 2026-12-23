package explore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const waitingHealth = `{"ready":false,"node_count":0,"waiting_for_migrations":{"pending":["clickhouse 34<35"],"since":"2026-10-01T12:00:00Z"}}`

// A worker held for migrations is its own state, not "unknown" and not a
// not_ready graph of zero nodes: the operator action is in the state itself.
func TestStatus_WorkerWaitingForMigrationsIsItsOwnState(t *testing.T) {
	rpc := NewEngineRPCRepo(fakeWorker(t, waitingHealth).URL, "")
	out := getStatus(t, NewHandler(NewService(graph()), rpc).WithNodeStats(rpc))
	require.Equal(t, graphStateWaitingForMigrations, out["state"])
	require.Equal(t, false, out["ready"])
	require.Equal(t, []any{"clickhouse 34<35"}, out["pending_migrations"])
	require.NotContains(t, out, "node_count", "a graph that was never built has no count, not zero")
	require.NotContains(t, out, "worker_capacity", "the worker has measured no capacity yet")
	require.NotContains(t, out, "last_built_at")
}

func TestStats_WorkerWaitingForMigrationsIs503WithTheReason(t *testing.T) {
	rpc := NewEngineRPCRepo(fakeWorker(t, waitingHealth).URL, "")
	rec := httptest.NewRecorder()
	NewHandler(NewService(graph()), rpc).WithNodeStats(rpc).
		Stats(rec, httptest.NewRequest(http.MethodGet, "/api/graph/stats", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
	require.Contains(t, rec.Body.String(), WaitingForMigrationsMessage)
}

// The worker refuses a query with the fixed reason; the serve pod turns it
// back into the same sentinel and answers the caller with it, not a bare 500.
func TestCypher_WorkerWaitingForMigrationsIs503WithTheReason(t *testing.T) {
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": 503, "detail": WaitingForMigrationsMessage, "err_code": "UNAVAILABLE",
		})
	}))
	t.Cleanup(worker.Close)
	rpc := NewEngineRPCRepo(worker.URL, "")

	_, err := rpc.RunCypher(context.Background(), "MATCH (n) RETURN n", 10, 10)
	require.ErrorIs(t, err, ErrWaitingForMigrations)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n) RETURN n"}`))
	NewHandler(NewService(graph()), rpc).Cypher(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Contains(t, rec.Body.String(), WaitingForMigrationsMessage)
}

// On Helm the query URL lists ready pods only, so a waiting worker is
// unreachable there while the status URL still answers. A failed call then
// carries the migration reason, not a connection error.
func TestRPC_SplitURLsMapAnUnreachableWorkerToTheMigrationWait(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	waiting := NewEngineRPCRepo(deadURL, "").WithHealthURL(fakeWorker(t, waitingHealth).URL)
	_, err := waiting.RunCypher(context.Background(), "MATCH (n) RETURN n", 10, 10)
	require.ErrorIs(t, err, ErrWaitingForMigrations)
	_, _, _, err = waiting.Neighbors(context.Background(), []string{"a"}, nil, DirectionOut)
	require.ErrorIs(t, err, ErrWaitingForMigrations)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n) RETURN n"}`))
	NewHandler(NewService(graph()), waiting).Cypher(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Contains(t, rec.Body.String(), WaitingForMigrationsMessage)

	notWaiting := NewEngineRPCRepo(deadURL, "").WithHealthURL(fakeWorker(t, `{"ready":true,"node_count":5}`).URL)
	_, err = notWaiting.RunCypher(context.Background(), "MATCH (n) RETURN n", 10, 10)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrWaitingForMigrations, "a worker that is not waiting keeps its own failure")
}

// Another 503 from the worker keeps its generic classification: only the fixed
// migration reason is carried back.
func TestCypher_OtherWorker503StaysGeneric(t *testing.T) {
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": 503, "detail": "graph not ready", "err_code": "UNAVAILABLE",
		})
	}))
	t.Cleanup(worker.Close)
	rpc := NewEngineRPCRepo(worker.URL, "")
	_, err := rpc.RunCypher(context.Background(), "MATCH (n) RETURN n", 10, 10)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrWaitingForMigrations)
}
