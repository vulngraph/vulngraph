package graphstore

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// verifyScopeFixture is a load set whose missing endpoints split into the ones
// a loaded rel table can classify (targets to dead pods and to ids nothing
// holds) and many more that only unrouted rows reference (in_vpc, whose rel is
// not loaded): the production shape where the unrouted rows outnumber the
// loadable ones.
func verifyScopeFixture() ([]asset.Asset, []asset.Edge) {
	const nSvc, nPods, nDead, nGhost, nVPC = 200, 100, 50, 10, 2000
	var assets []asset.Asset
	for i := 0; i < nSvc; i++ {
		assets = append(assets, asset.Asset{ID: fmt.Sprintf("svc-%d", i), Name: "svc", Type: "k8s_service", Provider: asset.ProviderKubernetes})
	}
	for i := 0; i < nPods; i++ {
		assets = append(assets, asset.Asset{ID: fmt.Sprintf("pod-%d", i), Name: "pod", Type: "k8s_pod", Provider: asset.ProviderKubernetes})
	}
	var edges []asset.Edge
	edge := func(src, srcType, dst, dstType, typ string) {
		edges = append(edges, asset.Edge{SrcID: src, SrcType: srcType, DstID: dst, DstType: dstType, EdgeType: typ,
			Properties: map[string]string{"via": "synthetic"}})
	}
	for i := 0; i < nSvc; i++ {
		svc := fmt.Sprintf("svc-%d", i)
		edge(svc, "k8s_service", fmt.Sprintf("pod-%d", i%nPods), "k8s_pod", "targets")
		edge(svc, "k8s_service", fmt.Sprintf("dead-pod-%d", i%nDead), "k8s_pod", "targets")
		edge(svc, "k8s_service", fmt.Sprintf("ghost-%d", i%nGhost), "k8s_pod", "targets")
		for j := 0; j < nVPC/nSvc; j++ {
			edge(svc, "k8s_service", fmt.Sprintf("vpc-%d", i*(nVPC/nSvc)+j), "vpc", "in_vpc")
		}
	}
	return assets, edges
}

// TestLoadGraphVerifiesOnlyClassifiableEndpoints pins the COPY phase's one
// ClickHouse read to the endpoints a loaded rel table can classify. Before,
// every endpoint missing from the graph was asked about, unrouted rows
// included, and each 500 ids is a sequential deletion-proof round trip.
//
// It also proves the narrowing changes nothing: the build whose verifier
// answers for the old, full candidate set (every missing endpoint, all
// "expired", so the extra answers are as loud as they can be) loads the same
// graph and the same accounting as the build that answers only what it is
// asked.
func TestLoadGraphVerifiesOnlyClassifiableEndpoints(t *testing.T) {
	assets, edges := verifyScopeFixture()
	require.Empty(t, relTableForEdge(asset.Edge{EdgeType: "in_vpc", SrcType: "k8s_service", DstType: "vpc"}),
		"the fixture needs an edge type whose rel is not loaded")

	loaded := map[string]bool{}
	for _, a := range assets {
		loaded[a.ID] = true
	}
	oldCandidates := map[string]bool{}
	for _, e := range edges {
		for _, id := range []string{e.SrcID, e.DstID} {
			if !loaded[id] {
				oldCandidates[id] = true
			}
		}
	}

	// A dead pod is a verified corpse; a ghost id has no asset row at all.
	expired := func(id string) bool { return len(id) > 9 && id[:9] == "dead-pod-" || len(id) > 4 && id[:4] == "vpc-" }
	run := func(answerFullSet bool) (copyStats, []string, *testConn) {
		var asked []string
		calls := 0
		verify := func(_ context.Context, ids []string) (map[string]bool, error) {
			calls++
			asked = append(asked, ids...)
			out := map[string]bool{}
			src := ids
			if answerFullSet {
				src = src[:0:0]
				for id := range oldCandidates {
					src = append(src, id)
				}
			}
			for _, id := range src {
				if expired(id) {
					out[id] = true
				}
			}
			return out, nil
		}
		_, wc := openTestDB(t)
		stats, err := bulkSyncCopy(context.Background(), wc, assets, edges, newReachOverlay(nil, edges, time.Time{}), nil, true, verify, nil)
		require.NoError(t, err)
		require.Equal(t, 1, calls)
		sort.Strings(asked)
		return stats, asked, wc
	}

	narrow, asked, narrowDB := run(false)
	full, _, fullDB := run(true)

	want := []string{}
	for i := 0; i < 50; i++ {
		want = append(want, fmt.Sprintf("dead-pod-%d", i))
	}
	for i := 0; i < 10; i++ {
		want = append(want, fmt.Sprintf("ghost-%d", i))
	}
	sort.Strings(want)
	require.Equal(t, want, asked, "only endpoints of rows a loaded rel table classifies are verified")
	require.Len(t, oldCandidates, 2060, "the old candidate set was every missing endpoint")

	require.Equal(t, full, narrow, "the accounting must not depend on the unrouted endpoints")
	require.Equal(t, 200, narrow.byType["targets"].loaded)
	require.Equal(t, 200, narrow.byType["targets"].endpointExpired)
	require.Equal(t, 200, narrow.byType["targets"].endpointAbsent)
	require.Equal(t, 2000, narrow.byType["in_vpc"].notLoaded())

	for _, q := range []string{
		`MATCH (n) RETURN count(n)`,
		`MATCH ()-[r]->() RETURN count(r)`,
	} {
		require.Equal(t, countQuery(t, fullDB, q), countQuery(t, narrowDB, q), q)
	}
}

// BenchmarkLoadGraphVerifyCandidates reports how many ids the COPY phase's
// verification read carries for a load set dominated by unrouted rows (the
// verify_ids metric). Each 500 ids is one sequential deletion-proof read.
func BenchmarkLoadGraphVerifyCandidates(b *testing.B) {
	assets, edges := verifyScopeFixture()
	ids := 0
	verify := func(_ context.Context, asked []string) (map[string]bool, error) {
		ids = len(asked)
		return map[string]bool{}, nil
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		eng, err := openNative(1024, 0)
		require.NoError(b, err)
		ld, err := eng.Load()
		require.NoError(b, err)
		_, err = loadGraph(context.Background(), ld, assets, edges, newReachOverlay(nil, edges, time.Time{}), nil, true, verify, nil)
		ld.Close()
		eng.Close()
		require.NoError(b, err)
	}
	b.ReportMetric(float64(ids), "verify_ids")
}
