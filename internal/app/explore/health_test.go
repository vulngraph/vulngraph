package explore

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeStats struct {
	health    GraphHealth
	healthErr error
	assets    int64
}

func TestWorkerHealthRemainsVisibleBeforeGraphReadiness(t *testing.T) {
	queryCalls, healthCalls := 0, 0
	query := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queryCalls++
		require.Equal(t, "/internal/graph/stats", r.URL.Path)
		require.Equal(t, "secret", r.Header.Get(EngineRPCAuthHeader))
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer query.Close()
	status := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		healthCalls++
		require.Equal(t, "/internal/graph/health", r.URL.Path)
		require.Equal(t, "secret", r.Header.Get(EngineRPCAuthHeader))
		_, _ = w.Write([]byte(`{"ready":false,"worker_capacity":{"state":"capacity_blocked","reason":"replacement needs headroom"}}`))
	}))
	defer status.Close()
	rpc := NewEngineRPCRepo(query.URL, "secret").WithHealthURL(status.URL)
	out := getStatus(t, NewHandler(NewService(graph()), rpc).WithNodeStats(rpc))
	require.Equal(t, graphStateNotReady, out["state"])
	require.Equal(t, "capacity_blocked", out["worker_capacity"].(map[string]any)["state"])
	_, _, _, err := rpc.NodeCounts(t.Context())
	require.Error(t, err)
	require.Equal(t, 1, queryCalls)
	require.Equal(t, 1, healthCalls)
	status.Close()
	out = getStatus(t, NewHandler(NewService(graph()), rpc).WithNodeStats(rpc))
	require.Equal(t, graphStateUnknown, out["state"])
	require.Equal(t, "unknown", out["worker_capacity"].(map[string]any)["state"])
}

func (f *fakeStats) NodeCounts(context.Context) (assets, roles, repos int64, err error) {
	return f.assets, 0, 0, nil
}

func (f *fakeStats) GraphHealth(context.Context) (GraphHealth, error) {
	return f.health, f.healthErr
}

func getStatus(t *testing.T, h *Handler) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	h.Status(rec, httptest.NewRequest(http.MethodGet, "/api/graph/status", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var out map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// ready used to be `cypher != nil` — a startup wiring fact — so a wired engine
// with no loaded graph read as ready and the Explore banner never showed.
func TestStatus_ReadyOnlyWithALoadedGraph(t *testing.T) {
	built := time.Now().Add(-time.Hour).UTC()
	for name, tc := range map[string]struct {
		cypher    CypherRunner
		stats     NodeStatsProvider
		wantReady bool
		wantState string
		wantBuilt bool
	}{
		"no engine":           {nil, nil, false, graphStateNotConfigured, false},
		"runner but no stats": {&fakeCypher{}, nil, false, graphStateUnknown, false},
		"health unreadable":   {&fakeCypher{}, &fakeStats{healthErr: errors.New("worker down")}, false, graphStateUnknown, false},
		"wired, never built":  {&fakeCypher{}, &fakeStats{}, false, graphStateNotReady, false},
		"built but empty":     {&fakeCypher{}, &fakeStats{health: GraphHealth{LastBuiltAt: built}}, false, graphStateNotReady, true},
		"built and serving":   {&fakeCypher{}, &fakeStats{health: GraphHealth{Ready: true, NodeCount: 9, LastBuiltAt: built}}, true, graphStateReady, true},
	} {
		t.Run(name, func(t *testing.T) {
			out := getStatus(t, NewHandler(NewService(graph()), tc.cypher).WithNodeStats(tc.stats))
			require.Equal(t, tc.wantReady, out["ready"])
			require.Equal(t, tc.wantState, out["state"])
			_, hasBuilt := out["last_built_at"]
			require.Equal(t, tc.wantBuilt, hasBuilt, "a build time is reported only when one exists")
			_, hasCount := out["node_count"]
			require.Equal(t, tc.wantState == graphStateNotReady || tc.wantState == graphStateReady, hasCount,
				"node_count only when the engine answered")
		})
	}
}

func TestStats_NoEngineIs503NotZeroCounts(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler(NewService(graph()), nil).Stats(rec, httptest.NewRequest(http.MethodGet, "/api/graph/stats", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
}

// fakeWorker serves the graphstore internal RPC routes the serve pod reads.
func fakeWorker(t *testing.T, health string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/graph/stats", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"assets":5,"roles":2,"repos":1}`))
	})
	mux.HandleFunc("GET /internal/graph/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(health))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// The default deployment reads stats over the worker RPC. That provider used to
// expose no readiness, so /api/graph/stats said ready: true and last_rebuilt:
// now on every poll — a never-built graph looked freshly rebuilt.
func TestStats_RPCProvider_ReportsWorkerBuildState(t *testing.T) {
	get := func(t *testing.T, health string) map[string]any {
		t.Helper()
		rpc := NewEngineRPCRepo(fakeWorker(t, health).URL, "")
		h := NewHandler(NewService(graph()), rpc).WithNodeStats(rpc)
		rec := httptest.NewRecorder()
		h.Stats(rec, httptest.NewRequest(http.MethodGet, "/api/graph/stats", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var out map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}

	out := get(t, `{"ready":false,"node_count":0}`)
	require.Equal(t, false, out["ready"])
	require.Contains(t, out, "last_rebuilt")
	require.Nil(t, out["last_rebuilt"], "never built is null, not now")

	out = get(t, `{"ready":true,"node_count":5,"last_built":"2026-10-01T12:00:00Z"}`)
	require.Equal(t, true, out["ready"])
	require.Equal(t, "2026-10-01T12:00:00Z", out["last_rebuilt"])
	require.Equal(t, map[string]any{"assets": 5.0, "roles": 2.0, "repos": 1.0}, out["nodes"])
}

func TestStatus_RPCProvider_UnreachableWorkerIsUnknown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler()) // e.g. an older worker without /internal/graph/health
	t.Cleanup(srv.Close)
	rpc := NewEngineRPCRepo(srv.URL, "")
	out := getStatus(t, NewHandler(NewService(graph()), rpc).WithNodeStats(rpc))
	require.Equal(t, false, out["ready"])
	require.Equal(t, graphStateUnknown, out["state"])
}

// A worker that cannot report its build state (unreachable, or one that
// predates /internal/graph/health mid rolling upgrade) is a temporary 503,
// never counts with a guessed readiness.
func TestStats_UnreadableBuildStateIs503(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	rpc := NewEngineRPCRepo(srv.URL, "")
	rec := httptest.NewRecorder()
	NewHandler(NewService(graph()), rpc).WithNodeStats(rpc).
		Stats(rec, httptest.NewRequest(http.MethodGet, "/api/graph/stats", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
}

// The Graph page said "check its last build time" while nothing reported how
// far a 2h-old projection lagged. The worker now reports its sweep cadence
// over the RPC, and the status says whether the build is behind it; an old
// worker that reports no cadence leaves behind absent, never false.
func TestStatus_BehindIsMeasuredAgainstTheRefreshCadence(t *testing.T) {
	ago := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }
	for name, tc := range map[string]struct {
		health     string
		wantBehind any
	}{
		"current":         {`{"ready":true,"node_count":5,"refresh_interval_seconds":1800,"last_built":"` + ago(20*time.Minute) + `"}`, false},
		"missed sweeps":   {`{"ready":true,"node_count":5,"refresh_interval_seconds":1800,"last_built":"` + ago(2*time.Hour) + `"}`, true},
		"cadence unknown": {`{"ready":true,"node_count":5,"last_built":"` + ago(2*time.Hour) + `"}`, nil},
		"never built":     {`{"ready":false,"node_count":0,"refresh_interval_seconds":1800}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			rpc := NewEngineRPCRepo(fakeWorker(t, tc.health).URL, "")
			out := getStatus(t, NewHandler(NewService(graph()), rpc).WithNodeStats(rpc))
			if tc.wantBehind == nil {
				require.NotContains(t, out, "behind")
				require.NotContains(t, out, "refresh_interval_seconds")
				return
			}
			require.Equal(t, tc.wantBehind, out["behind"])
			require.Equal(t, 1800., out["refresh_interval_seconds"])
		})
	}
}

func TestStatusCarriesWorkerPressureWithoutCallingGraphUnready(t *testing.T) {
	rpc := NewEngineRPCRepo(fakeWorker(t, `{"ready":true,"node_count":5,"last_built":"2026-10-01T12:00:00Z","worker_capacity":{"state":"capacity_blocked","reason":"graph replacement needs more memory","memory_limit_bytes":4096,"memory_used_bytes":3000,"required_free_bytes":2048}}`).URL, "")
	out := getStatus(t, NewHandler(NewService(graph()), rpc).WithNodeStats(rpc))
	require.Equal(t, true, out["ready"], "last good graph remains available")
	capacity, ok := out["worker_capacity"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "capacity_blocked", capacity["state"])
	require.Equal(t, 2048., capacity["required_free_bytes"])
	old := NewEngineRPCRepo(fakeWorker(t, `{"ready":true,"node_count":5}`).URL, "")
	unknown := getStatus(t, NewHandler(NewService(graph()), old).WithNodeStats(old))
	require.NotContains(t, unknown, "worker_capacity", "an old worker does not fabricate spare capacity")
}
