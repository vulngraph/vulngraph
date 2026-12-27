package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/internal/jobs"
)

// remoteTopology is a small synced graph: a can_assume chain of roles and a
// repository deploying to a function.
func remoteTopology(t *testing.T) *graphstore.Service {
	t.Helper()
	svc, err := graphstore.Open(64, 0, "")
	require.NoError(t, err)
	t.Cleanup(svc.Close)
	syncRemoteTopology(t, svc, nil)
	return svc
}

func syncRemoteTopology(t *testing.T, svc *graphstore.Service, extra []asset.Edge) {
	t.Helper()
	assets := []asset.Asset{
		{ID: "role-1", Name: "role-1", Type: "iam_role", Provider: "aws", AccountID: "111111111111"},
		{ID: "role-2", Name: "role-2", Type: "iam_role", Provider: "aws", AccountID: "111111111111"},
		{ID: "role-3", Name: "role-3", Type: "iam_role", Provider: "aws", AccountID: "222222222222"},
		{ID: "repo-1", Name: "repo-1", Type: "github_repo", Provider: "github"},
		{ID: "fn-1", Name: "fn-1", Type: "lambda_function", Provider: "aws", AccountID: "111111111111"},
		{ID: "eip-1", Name: "eip-1", Type: "elastic_ip", Provider: "aws", AccountID: "111111111111", RiskScore: 40},
	}
	edges := append([]asset.Edge{
		{SrcID: "role-1", SrcType: "iam_role", DstID: "role-2", DstType: "iam_role", EdgeType: "can_assume"},
		{SrcID: "role-2", SrcType: "iam_role", DstID: "role-3", DstType: "iam_role", EdgeType: "can_assume"},
		{SrcID: "repo-1", SrcType: "github_repo", DstID: "fn-1", DstType: "lambda_function", EdgeType: "deploys_to"},
	}, extra...)
	require.NoError(t, svc.SyncFromSources(context.Background(), 0, equivAssets{assets}, equivEdges{edges}, nil))
	require.True(t, svc.Ready())
}

// countingEngine serves svc's internal RPC and counts its lane calls.
func countingEngine(t *testing.T, svc *graphstore.Service) (*remoteEngine, *atomic.Int64) {
	t.Helper()
	mux := http.NewServeMux()
	graphstore.NewHandler(svc).Register(mux)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return newRemoteEngine(srv.URL, "", nil), &calls
}

var remoteParityIDs = []string{"role-1", "role-2", "role-3", "repo-1", "fn-1", "eip-1", "not-in-graph"}

// The remote engine answers every enrich and respond read as the in-process
// engine does over the same graph, inside a page and outside one.
func TestRemoteEngine_ParityWithInProcess(t *testing.T) {
	svc := remoteTopology(t)
	remote, _ := countingEngine(t, svc)
	ctx := context.Background()
	page := remote.PreloadGraphPage(ctx, remoteParityIDs)

	// The topology answers every kind of blast read, so parity is not vacuous.
	outcomes := map[graphstore.BlastWalkOutcome]bool{}
	for _, id := range remoteParityIDs {
		outcomes[graphstore.WalkBlast(svc, id, 2, engineBlastMaxNodes).Outcome] = true
	}
	require.Equal(t, map[graphstore.BlastWalkOutcome]bool{
		graphstore.BlastWalkComplete: true, graphstore.BlastWalkSeedOnly: true,
		graphstore.BlastWalkSeedMissing: true, graphstore.BlastWalkUnwalkable: true,
	}, outcomes)

	for _, id := range remoteParityIDs {
		want, wantErr := svc.TryNodeSignals(ctx, id)
		for name, c := range map[string]context.Context{"page": page, "alone": ctx} {
			got, err := remote.TryNodeSignals(c, id)
			require.Equal(t, wantErr == nil, err == nil, "%s %s", name, id)
			require.Equal(t, want, got, "signals %s %s", name, id)

			n, lb, err := remote.BlastRadiusMeasure(c, id, graphschema.BlastDepthBySeed)
			wn, wlb, werr := svc.BlastRadiusMeasure(ctx, id, graphschema.BlastDepthBySeed)
			require.Equal(t, wn, n, "blast count %s %s", name, id)
			require.Equal(t, wlb, lb, "lower bound %s %s", name, id)
			require.Equal(t, werr == nil, err == nil, "blast error %s %s: %v vs %v", name, id, werr, err)
			require.Equal(t, errors.Is(werr, graphstore.ErrBlastSeedMissing), errors.Is(err, graphstore.ErrBlastSeedMissing), "%s %s", name, id)
			require.Equal(t, asset.BlastUnwalkableReason(werr), asset.BlastUnwalkableReason(err), "%s %s", name, id)
		}
		for depth := 0; depth <= 3; depth++ {
			got, err := remote.BlastWalk(ctx, id, depth)
			require.NoError(t, err)
			require.Equal(t, graphstore.WalkBlast(svc, id, depth, engineBlastMaxNodes), got, "walk %s depth %d", id, depth)

			ch := &stubBlastAssets{br: asset.BlastRadius{Assets: []asset.Asset{{ID: id}}}}
			local, lerr := (&engineBlastProvider{graph: svc, assets: ch}).BlastRadius(ctx, id, depth)
			rem, rerr := (&engineBlastProvider{remote: remote, assets: ch}).BlastRadius(ctx, id, depth)
			require.Equal(t, lerr, rerr, "respond blast error %s depth %d", id, depth)
			require.Equal(t, local, rem, "respond blast %s depth %d", id, depth)
		}
	}
	for _, repos := range [][]string{{"repo-1"}, {"role-1", "repo-1"}, {"not-in-graph"}} {
		wd, we, werr := svc.DeployedWorkloadExposed(ctx, repos)
		for _, c := range []context.Context{page, ctx} {
			d, e, err := remote.DeployedWorkloadExposed(c, repos)
			require.Equal(t, [3]any{wd, we, werr == nil}, [3]any{d, e, err == nil}, "deploy %v", repos)
		}
	}
}

// A remote engine that answered and does not hold a node is a measured miss
// (the resource left the inventory), as the in-process engine's is; a node
// it holds is found. Only an unanswered call is no measurement.
func TestRemoteGraphCtx_AnsweredMissIsMeasured(t *testing.T) {
	svc := remoteTopology(t)
	remote, _ := countingEngine(t, svc)
	gc := remoteGraphCtx{engineGraphCtx: &engineGraphCtx{graph: remote, assetsFallback: &stubExposedFallback{}, findingsFallback: &stubFindingsFallback{}}, remote: remote}
	local := &engineGraphCtx{graph: svc, assetsFallback: &stubExposedFallback{}, findingsFallback: &stubFindingsFallback{}}
	ctx := context.Background()
	page := gc.PreloadGraphPage(ctx, remoteParityIDs)
	for _, id := range remoteParityIDs {
		wh, wf, wm, werr := local.InternetHopsMeasured(ctx, id)
		for _, c := range []context.Context{page, ctx} {
			h, f, m, err := gc.InternetHopsMeasured(c, id)
			require.Equal(t, [4]any{wh, wf, wm, werr == nil}, [4]any{h, f, m, err == nil}, id)
		}
	}
	_, found, measured, err := gc.InternetHopsMeasured(ctx, "not-in-graph")
	require.NoError(t, err)
	require.False(t, found)
	require.True(t, measured, "an answered miss on a built graph is a measurement")
}

// One enrich page reads its whole graph context in one call: every
// fingerprint, reach and blast read of its resources is answered from it.
func TestRemoteEngine_OnePageIsOneCall(t *testing.T) {
	svc := remoteTopology(t)
	remote, calls := countingEngine(t, svc)
	fallback := &stubExposedFallback{}
	gc := remoteGraphCtx{engineGraphCtx: &engineGraphCtx{graph: remote, assetsFallback: fallback, findingsFallback: &stubFindingsFallback{}}, remote: remote}
	var preloader jobs.GraphPagePreloader = gc
	ids := []string{"role-1", "role-2", "role-3", "fn-1"}

	ctx := preloader.PreloadGraphPage(context.Background(), ids)
	for _, id := range ids {
		_, _ = gc.IsExposedEdge(ctx, id)
		_, _ = gc.PrivescBucket(ctx, id)
		_, _, _ = gc.InternetHops(ctx, id)
		_, _, _ = engineBlastCounter{graph: remote}.BlastRadiusMeasure(ctx, id, graphschema.BlastDepthBySeed)
	}
	require.Equal(t, int64(1), calls.Load(), "a page of %d resources must be one RPC", len(ids))
}

// A remote engine that does not answer reads exactly as an unavailable
// in-process engine: ClickHouse answers exposure, privesc, blast and the
// respond walk, internet reach is unknown, and no read is a 0 or a clean
// answer. A failed page costs one call, not one per read.
func TestRemoteEngine_FailureIsUnknownNeverZero(t *testing.T) {
	slow := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}
	cases := map[string]struct {
		handler http.HandlerFunc
		reason  string
		calls   int64 // per call: a retried failure is two
	}{
		"not ready": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":503,"detail":"graph not ready"}`))
		}, remoteFallbackNotReady, 1},
		// A replica still building says so: another behind the same address
		// may be ready, so it is asked once more before falling back.
		"replica not ready": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(explore.EngineReadyHeader, "false")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":503,"detail":"graph not ready"}`))
		}, remoteFallbackNotReady, 2},
		"lane full": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":503,"detail":"` + graphstore.EnrichLaneFullMessage + `"}`))
		}, remoteFallbackBusy, 1},
		"server error": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, remoteFallbackUnavailable, 2},
		// The engine's own deadline passed: a retry would only wait it out again.
		"engine deadline": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGatewayTimeout) }, remoteFallbackUnavailable, 1},
		"timeout":         {slow, remoteFallbackUnavailable, 2},
		"bad body":        {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{")) }, remoteFallbackUnavailable, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				tc.handler(w, r)
			}))
			defer srv.Close()
			var reasons []string
			remote := newRemoteEngine(srv.URL, "s", func(r string) { reasons = append(reasons, r) })
			remote.enrich.Timeout, remote.walk.Timeout = 100*time.Millisecond, 100*time.Millisecond
			assertUnavailable(t, remote, &calls, tc.calls)
			require.NotEmpty(t, reasons)
			require.Equal(t, tc.reason, reasons[0])
		})
	}
	t.Run("unreachable", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		srv.Close()
		var none atomic.Int64
		assertUnavailable(t, newRemoteEngine(srv.URL, "", nil), &none, 0)
	})
}

func assertUnavailable(t *testing.T, remote *remoteEngine, calls *atomic.Int64, perCall int64) {
	t.Helper()
	fallback := &stubExposedFallback{exposed: true}
	findings := &stubFindingsFallback{findings: []finding.Finding{{Type: "ciem_privesc", ResourceID: "role-1"}}}
	gc := remoteGraphCtx{engineGraphCtx: &engineGraphCtx{graph: remote, assetsFallback: fallback, findingsFallback: findings}, remote: remote}

	ctx := gc.PreloadGraphPage(context.Background(), []string{"role-1"})
	require.Equal(t, perCall, calls.Load(), "the page read")

	exposed, err := gc.IsExposedEdge(ctx, "role-1")
	require.NoError(t, err)
	require.True(t, exposed, "exposure is ClickHouse's answer, not a clean false")
	require.Equal(t, 1, fallback.calls)
	bucket, err := gc.PrivescBucket(ctx, "role-1")
	require.NoError(t, err)
	require.Equal(t, "1", bucket, "privesc is ClickHouse's count, not 0")
	hops, ok, err := gc.InternetHops(ctx, "role-1")
	require.NoError(t, err)
	require.False(t, ok, "internet reach is unknown")
	require.Zero(t, hops)
	// An engine that did not answer is no measurement: the enrichment
	// fingerprint carries the last reach forward rather than re-scoring the
	// whole estate on every outage and again on recovery.
	_, found, measured, err := gc.InternetHopsMeasured(ctx, "role-1")
	require.NoError(t, err)
	require.False(t, found)
	require.False(t, measured, "a transport failure is never a measured miss")
	n, _, err := engineBlastCounter{graph: remote}.BlastRadiusMeasure(ctx, "role-1", graphschema.BlastDepthBySeed)
	require.Error(t, err, "a blast count the engine did not give is an error, never 0 reachable")
	require.ErrorIs(t, err, graphstore.ErrEngineUnavailable)
	require.NotErrorIs(t, err, enrich.ErrBlastSeedUnloaded)
	require.Zero(t, n)
	_, _, err = remote.DeployedWorkloadExposed(ctx, []string{"repo-1"})
	require.Error(t, err, "deploy exposure falls back to ClickHouse")
	require.Equal(t, perCall, calls.Load(), "a failed page answers every read without another call")

	// Outside a page each read is its own call, and still never a clean answer.
	sig, err := remote.TryNodeSignals(context.Background(), "role-1")
	require.ErrorIs(t, err, graphstore.ErrEngineUnavailable, "an unanswered read says so, never a node the engine cannot place")
	require.Equal(t, graphstore.ReachUnknown, sig.InternetHops)
	_, _, measured, err = gc.InternetHopsMeasured(context.Background(), "role-1")
	require.NoError(t, err)
	require.False(t, measured)

	ch := &stubBlastAssets{br: asset.BlastRadius{Assets: []asset.Asset{{ID: "role-1"}, {ID: "role-2"}}}}
	br, err := (&engineBlastProvider{remote: remote, assets: ch}).BlastRadius(context.Background(), "role-1", 2)
	require.NoError(t, err)
	require.Len(t, br.Assets, 2, "respond's walk is ClickHouse's")
	require.Equal(t, 1, ch.calls)
}

// A page is scored against one graph: once the graph changes, a read the
// page did not already hold is refused (409) instead of being answered from
// the new graph, and falls back. The page's own answers stand.
func TestRemoteEngine_GenerationPinning(t *testing.T) {
	svc := remoteTopology(t)
	remote, calls := countingEngine(t, svc)
	before, _ := svc.SignalGeneration()
	ctx := remote.PreloadGraphPage(context.Background(), []string{"role-1"})
	page := remotePageFrom(ctx)
	require.NotNil(t, page.pin)
	require.Equal(t, before, page.pin.Generation)

	held, err := remote.TryNodeSignals(ctx, "role-1")
	require.NoError(t, err)

	syncRemoteTopology(t, svc, []asset.Edge{{SrcID: "role-3", SrcType: "iam_role", DstID: "role-1", DstType: "iam_role", EdgeType: "can_assume"}})
	after, _ := svc.SignalGeneration()
	require.NotEqual(t, before, after, "the rebuild moves the generation")

	again, err := remote.TryNodeSignals(ctx, "role-1")
	require.NoError(t, err)
	require.Equal(t, held, again, "the page's answer is the page's graph")

	n, _, err := remote.BlastRadiusMeasure(ctx, "role-2", graphschema.BlastDepthBySeed)
	require.ErrorIs(t, err, errRemoteGenerationMoved, "a miss is never answered from a newer graph")
	require.ErrorIs(t, err, graphstore.ErrEngineUnavailable)
	require.Zero(t, n)
	sig, err := remote.TryNodeSignals(ctx, "role-2")
	require.ErrorIs(t, err, graphstore.ErrEngineUnavailable, "a moved generation is no answer, never a measured miss")
	require.Equal(t, graphstore.ReachUnknown, sig.InternetHops)
	_, _, err = remote.DeployedWorkloadExposed(ctx, []string{"repo-1"})
	require.ErrorIs(t, err, errRemoteGenerationMoved)
	require.Equal(t, int64(4), calls.Load())

	fresh := remote.PreloadGraphPage(context.Background(), []string{"role-2"})
	require.Equal(t, after, remotePageFrom(fresh).pin.Generation, "a new page reads the new graph")
}

// Two engine replicas behind one address, as Service Connect balances them:
// each request goes to the next replica in turn (always, when stuck is set,
// to the second). Each replica is its own engine process with its own id.
func replicatedEngine(t *testing.T, svc *graphstore.Service, stuck bool) (*remoteEngine, *[]string) {
	t.Helper()
	replicas := []*http.ServeMux{http.NewServeMux(), http.NewServeMux()}
	for _, mux := range replicas {
		graphstore.NewHandler(svc).Register(mux)
	}
	var next atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := next.Add(1) - 1
		if stuck && i > 0 {
			i = 1
		}
		replicas[i%2].ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	var fallbacks []string
	return newRemoteEngine(srv.URL, "", func(reason string) { fallbacks = append(fallbacks, reason) }), &fallbacks
}

// A pinned follow-up read that lands on the sibling replica is asked again
// until it reaches the replica that pinned the page: the page's graph has not
// moved, so it must not fall back as if it had. A replica that is never
// reached falls back as other_replica, never as generation_moved.
func TestRemoteEngine_PinnedReadsFindTheirReplica(t *testing.T) {
	svc := remoteTopology(t)
	remote, fallbacks := replicatedEngine(t, svc, false)
	ctx := remote.PreloadGraphPage(context.Background(), []string{"role-1"})
	require.NotNil(t, remotePageFrom(ctx).pin)

	n, _, err := remote.BlastRadiusMeasure(ctx, "role-2", graphschema.BlastDepthBySeed)
	require.NoError(t, err, "a node the page did not preload is read from the page's replica")
	require.Positive(t, n)
	deployed, _, err := remote.DeployedWorkloadExposed(ctx, []string{"repo-1"})
	require.NoError(t, err, "a supply-chain read inside a page reaches the page's replica")
	require.True(t, deployed)
	require.Empty(t, *fallbacks)

	gone, fallbacks := replicatedEngine(t, svc, true)
	ctx = gone.PreloadGraphPage(context.Background(), []string{"role-1"})
	_, _, err = gone.DeployedWorkloadExposed(ctx, []string{"repo-1"})
	require.ErrorIs(t, err, errRemoteOtherReplica)
	require.NotErrorIs(t, err, errRemoteGenerationMoved)
	require.Equal(t, []string{remoteFallbackOtherReplica}, *fallbacks)
}

// With the default configuration (the graph in process) every adapter is the
// in-process one, and GRAPH_RPC_URL does not change that: the remote client is
// only for a worker that does not hold the graph.
func TestEngineAdapters_DefaultIsInProcess(t *testing.T) {
	svc, err := graphstore.Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	ctx := context.Background()
	env := envFrom(map[string]string{"GRAPH_RPC_PORT": "8090", "GRAPH_RPC_URL": "http://worker:8090"})

	var assets *asset.Service
	var findings *finding.Service
	remote := workerRemoteEngine(ctx, env, svc, nil)
	require.Nil(t, remote)
	a := newEngineAdapters(svc, remote, assets, findings)
	require.Equal(t, engineBlastCounter{graph: svc}, a.counter)
	require.Equal(t, svc, a.population)
	require.Equal(t, &engineBlastProvider{graph: svc, assets: assets}, a.respondBlast)
	require.Equal(t, &engineDeployGraph{graph: svc}, a.deploy)
	require.Equal(t, &engineGraphCtx{graph: svc}, a.reach)
	require.Equal(t, &engineGraphCtx{graph: svc, assetsFallback: assets, findingsFallback: findings}, a.graphCtx)
	_, batched := a.graphCtx.(jobs.GraphPagePreloader)
	require.False(t, batched, "the in-process engine reads each finding as it goes")

	off := newEngineAdapters(nil, workerRemoteEngine(ctx, noEnv, nil, nil), assets, findings)
	require.Equal(t, engineAdapters{graphCtx: &graphCtxSvc{assets: assets, findings: findings}}, off, "no engine: ClickHouse alone")

	remote = workerRemoteEngine(ctx, envFrom(map[string]string{"GRAPH_RPC_URL": "http://graph-engine:8090"}), nil, nil)
	require.NotNil(t, remote)
	r := newEngineAdapters(nil, remote, assets, findings)
	require.Nil(t, r.population)
	_, batched = r.graphCtx.(jobs.GraphPagePreloader)
	require.True(t, batched)
}

// Each client timeout outlasts the engine's own deadline for that call, so a
// slow read answers as the engine's 504, not as a client timeout.
func TestRemoteEngine_ClientOutlastsTheEngineDeadline(t *testing.T) {
	require.Greater(t, remoteEnrichTimeout, graphstore.EnrichContextDeadline)
	require.Greater(t, remoteWalkTimeout, graphstore.BlastWalkDeadline)
}
