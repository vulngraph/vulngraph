package graphstore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/jobs"
)

// sharedLoadSet is ClickHouse plus Postgres as every engine replica sees them:
// one load set, its marker, and the graph_refresh_requests counter.
type sharedLoadSet struct {
	mu        sync.Mutex
	assets    []asset.Asset
	edges     []asset.Edge
	sigs      map[string]NodeSignals
	version   uint64
	requested int64
	partial   int64
}

func (s *sharedLoadSet) LoadSetState(context.Context) (uint64, bool, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version, false, time.Now(), nil
}

func (s *sharedLoadSet) ListAll(context.Context, asset.SyncProjection) (asset.AssetSyncResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return asset.AssetSyncResult{Assets: correlatedFixture(slices.Clone(s.assets))}, nil
}

func (s *sharedLoadSet) AllEdges(ctx context.Context, p asset.SyncProjection) (asset.EdgeSyncResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return stubEdges{slices.Clone(s.edges)}.AllEdges(ctx, p)
}

func (s *sharedLoadSet) VerifyDepartedAssets(context.Context, []string) (map[string]bool, error) {
	return map[string]bool{}, nil
}

func (s *sharedLoadSet) SignalsByResource(context.Context) (map[string]NodeSignals, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sigs, nil
}

func (s *sharedLoadSet) RequestRefresh(context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requested++
	return s.requested, nil
}

func (s *sharedLoadSet) RequestPartialRefresh(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.partial++
	return nil
}

func (s *sharedLoadSet) RefreshRequested(context.Context) (int64, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requested, s.partial, nil
}

// write changes the load set as a sync does: rows, then a marker bump.
func (s *sharedLoadSet) write(fn func(*sharedLoadSet)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
	s.version++
}

// replica is one engine process: its own graph and its own refresher.
type replica struct {
	svc     *Service
	refresh *jobs.EngineRefresher
}

func newReplica(t *testing.T, shared *sharedLoadSet) replica {
	t.Helper()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	t.Cleanup(svc.Close)
	sync := jobs.EngineSyncFn(func(ctx context.Context) error {
		return svc.SyncIfLoadSetChanged(ctx, shared, shared, shared, shared)
	})
	return replica{svc: svc, refresh: jobs.NewEngineRefresher(sync, svc, shared, shared, nil)}
}

func assetIDs(t *testing.T, svc *Service) []string {
	t.Helper()
	res, err := svc.RunCypher(context.Background(), `MATCH (n:Asset) RETURN n.id AS id ORDER BY id`, 100, 100)
	require.NoError(t, err)
	ids := make([]string, 0, len(res.Rows))
	for _, row := range res.Rows {
		ids = append(ids, row["id"].(string))
	}
	return ids
}

// Two engine replicas, each rebuilding itself from the same ClickHouse, end up
// serving the same load set: a correlate's request reaches both, and each
// pulls the change on its own.
func TestTwoReplicasConvergeOnTheSameLoadSet(t *testing.T) {
	ctx := context.Background()
	shared := &sharedLoadSet{version: 1}
	shared.assets, shared.edges, shared.sigs = digestFixture()
	a, b := newReplica(t, shared), newReplica(t, shared)
	for _, r := range []replica{a, b} {
		require.NoError(t, r.refresh.Refresh(ctx))
		require.True(t, r.svc.Ready())
	}
	require.Equal(t, assetIDs(t, a.svc), assetIDs(t, b.svc))
	before := assetIDs(t, a.svc)

	shared.write(func(s *sharedLoadSet) {
		s.assets = append(s.assets, asset.Asset{ID: "lb-2", Name: "api", Type: "load_balancer", Provider: "aws", Region: "eu-west-1", RiskScore: 30})
	})
	// Until a sweep asks, neither replica rebuilds on a marker move alone.
	for _, r := range []replica{a, b} {
		synced, _, err := r.refresh.Poll(ctx)
		require.NoError(t, err)
		require.False(t, synced)
	}
	_, err := shared.RequestRefresh(ctx) // the correlate sweep completed
	require.NoError(t, err)
	for _, r := range []replica{a, b} {
		synced, reason, err := r.refresh.Poll(ctx)
		require.NoError(t, err)
		require.True(t, synced)
		require.Equal(t, "requested", reason)
	}
	got := assetIDs(t, a.svc)
	require.Equal(t, got, assetIDs(t, b.svc), "both replicas serve the same load set")
	require.Contains(t, got, "lb-2")
	require.Len(t, got, len(before)+1)
	require.NotNil(t, a.svc.lastDigest.Load())
	require.Equal(t, *a.svc.lastDigest.Load(), *b.svc.lastDigest.Load(), "and the same digest of it")
}

// /internal/graph/ready is the replica's container health check: 503 until a
// build has completed with a graph to serve, 200 after. An empty first build is
// not ready (a ClickHouse blip reads the same), so ECS or Kubernetes never
// routes to, or keeps, a replica with nothing to serve.
func TestReadyGatesTheReplica(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	ready := func() int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/internal/graph/ready", nil))
		return rec.Code
	}
	require.Equal(t, http.StatusServiceUnavailable, ready(), "nothing built")

	empty := &fidelityEdges{res: asset.EdgeSyncResult{}}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{nil}, empty, stubSignals{nil}))
	require.Equal(t, http.StatusServiceUnavailable, ready(), "one empty build is not a graph")

	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	require.Equal(t, http.StatusOK, ready())
	require.Empty(t, httptestHeader(mux, "/internal/graph/ready").Get(explore.EngineIDHeader),
		"the unauthenticated probe carries no build stamp")
}

func httptestHeader(mux *http.ServeMux, path string) http.Header {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Header()
}

// Every RPC response names its engine, generation and build time, so serve can
// tell replicas apart and report the oldest build.
func TestRPCResponsesCarryGenerationAndBuiltAt(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)

	h := httptestHeader(mux, "/internal/graph/health")
	require.NotEmpty(t, h.Get(explore.EngineIDHeader))
	require.Equal(t, "0", h.Get(explore.EngineGenerationHeader))
	require.Empty(t, h.Get(explore.EngineBuiltAtHeader), "a graph never built has no build time")

	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	gen, _ := svc.SignalGeneration()
	for _, path := range []string{"/internal/graph/health", "/internal/graph/stats", "/internal/graph/queries"} {
		h := httptestHeader(mux, path)
		require.Equal(t, strconv.FormatUint(gen, 10), h.Get(explore.EngineGenerationHeader), path)
		require.Equal(t, strconv.FormatInt(svc.LastBuiltAt().UnixNano(), 10), h.Get(explore.EngineBuiltAtHeader), path)
	}
}
