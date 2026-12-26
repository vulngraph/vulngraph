package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

// stubSignalGraph implements signalGraph. sig is returned verbatim (err==nil) on
// every TryNodeSignals call when found=true; when found=false it returns the
// exact "not found" zero-value nodeSignalByID produces — NodeSignals{InternetHops:
// ReachUnknown} — with a nil error, reproducing what a pruned/not-yet-loaded
// resource ID looks like to a caller that only checks err.
type stubSignalGraph struct {
	ready bool
	found bool
	sig   graphstore.NodeSignals
}

func (s *stubSignalGraph) Ready() bool { return s.ready }

func (s *stubSignalGraph) TryNodeSignals(context.Context, string) (graphstore.NodeSignals, error) {
	if !s.found {
		return graphstore.NodeSignals{InternetHops: graphstore.ReachUnknown}, nil
	}
	return s.sig, nil
}

// A resource TryNodeSignals cannot find (err==nil, zero-value NodeSignals) must
// fall back to ClickHouse rather than being fingerprinted as "not exposed" /
// "zero privesc findings" — a false negative: nodeSignalByID only queries Asset/IamRole, so
// a pruned dns_record or a not-yet-loaded resource returns this same shape, and
// IsExposedEdge/PrivescBucket used to trust it as a confirmed answer.
func TestEngineGraphCtx_NotFoundFallsBackToClickHouse(t *testing.T) {
	fallbackAssets := &stubExposedFallback{exposed: true}
	fallbackFindings := &stubFindingsFallback{findings: []finding.Finding{
		{Type: "ciem_privesc", ResourceID: "r-1"}, {Type: "ciem_privesc", ResourceID: "r-1"},
	}}
	g := &engineGraphCtx{
		graph:            &stubSignalGraph{ready: true, found: false},
		assetsFallback:   fallbackAssets,
		findingsFallback: fallbackFindings,
	}

	exposed, err := g.IsExposedEdge(context.Background(), "r-1")
	require.NoError(t, err)
	require.True(t, exposed, "a not-found the graph engine lookup must defer to the ClickHouse fallback, not report false")
	require.Equal(t, 1, fallbackAssets.calls)

	bucket, err := g.PrivescBucket(context.Background(), "r-1")
	require.NoError(t, err)
	require.NotEqual(t, "0", bucket, "a not-found the graph engine lookup must count real findings via the ClickHouse fallback, not report zero")
}

// A resource the graph engine does have signals for is trusted directly — no ClickHouse call.
func TestEngineGraphCtx_FoundUsesEngineSignalsDirectly(t *testing.T) {
	fallbackAssets := &stubExposedFallback{exposed: false}
	g := &engineGraphCtx{
		graph:          &stubSignalGraph{ready: true, found: true, sig: graphstore.NodeSignals{Exposed: true, InternetHops: 1}},
		assetsFallback: fallbackAssets,
	}

	exposed, err := g.IsExposedEdge(context.Background(), "r-1")
	require.NoError(t, err)
	require.True(t, exposed)
	require.Zero(t, fallbackAssets.calls, "a found node must not pay for a ClickHouse fallback")
}

// stubExposedFallback answers ClickHouse exposure: every id is exposed when
// exposed is set, or only the ids in exposedIDs. calls counts single reads;
// batches records each page read's ids.
type stubExposedFallback struct {
	exposed    bool
	exposedIDs map[string]bool
	err        error
	calls      int
	batches    [][]string
}

func (s *stubExposedFallback) IsExposedEdge(_ context.Context, id string) (bool, error) {
	s.calls++
	return s.exposed || s.exposedIDs[id], s.err
}

func (s *stubExposedFallback) ConfirmedExposureIDs(_ context.Context, ids []string) ([]string, error) {
	s.batches = append(s.batches, ids)
	if s.err != nil {
		return nil, s.err
	}
	var out []string
	for _, id := range ids {
		if s.exposed || s.exposedIDs[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

// stubFindingsFallback counts the open privesc findings among findings, as
// finding.Service.OpenPrivescCounts does, and records each call's resources.
type stubFindingsFallback struct {
	findings []finding.Finding
	err      error
	calls    [][]string
}

func (s *stubFindingsFallback) OpenPrivescCounts(_ context.Context, ids []string) (map[string]int, error) {
	s.calls = append(s.calls, slices.Clone(ids))
	if s.err != nil {
		return nil, s.err
	}
	out := map[string]int{}
	for _, f := range s.findings {
		if f.Type == finding.PrivescType && !f.Resolved() && slices.Contains(ids, f.ResourceID) {
			out[f.ResourceID]++
		}
	}
	return out, nil
}

type stubBlastGraph struct {
	built          bool // adjacency built (mirrors blastAdj != nil)
	seed           asset.Asset
	seedOK         bool
	edges          []asset.Edge
	nodes          []asset.Asset
	hopUnavailable bool
	lowerBound     bool // the frontier lost neighbours to pruning
}

func (s *stubBlastGraph) BlastSeed(string) (asset.Asset, bool) {
	if !s.built {
		return asset.Asset{}, false
	}
	return s.seed, s.seedOK
}

func (s *stubBlastGraph) TryBlastExpand([]string) ([]asset.Edge, []asset.Asset, bool, bool) {
	if !s.built || s.hopUnavailable {
		return nil, nil, false, false
	}
	return s.edges, s.nodes, s.lowerBound, true
}

type stubBlastAssets struct {
	br    asset.BlastRadius
	err   error
	calls int
	// staleErr fails BlastCorrelated: no current correlation sweep covers the seed.
	staleErr error
	// rows are the members' current rows ByIDs serves; rowsErr fails it.
	rows    map[string]asset.Asset
	rowsErr error
}

func (s *stubBlastAssets) BlastCorrelated(context.Context, string) error { return s.staleErr }

func (s *stubBlastAssets) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	if s.rowsErr != nil {
		return nil, s.rowsErr
	}
	var out []asset.Asset
	for _, id := range ids {
		if r, ok := s.rows[id]; ok {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *stubBlastAssets) BlastRadius(_ context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	s.calls++
	if s.err != nil {
		return asset.BlastRadius{}, s.err
	}
	br := s.br
	br.SeedID = seedID
	return br, nil
}

func (s *stubBlastAssets) ResolveID(_ context.Context, id string) (string, error) { return id, nil }

// A seed that filterEngineAssets pruned (no retention edge, no risk score) must be
// answered by the ClickHouse BFS, not by the Go-adjacency walk's empty result.
// A pruned population can still carry open findings; a seed miss that fell
// through to a typeless one-asset blast radius with a nil error would let
// respond size a real compromise as zero-blast, since its recovery path only
// retries on err != nil.
func TestEngineBlastProvider_PrunedSeedFallsBackToClickHouse(t *testing.T) {
	graph := &stubBlastGraph{built: true} // pruned: BlastSeed reports not found
	assets := &stubBlastAssets{br: asset.BlastRadius{
		Assets: []asset.Asset{{ID: "rec-1", Type: "dns_record"}, {ID: "zone-1", Type: "dns_zone"}},
		Edges:  []asset.Edge{{SrcID: "rec-1", DstID: "zone-1", EdgeType: "member_of_zone"}},
	}}
	p := &engineBlastProvider{graph: graph, assets: assets}

	br, err := p.BlastRadius(context.Background(), "rec-1", 2)
	require.NoError(t, err)
	require.Equal(t, 1, assets.calls, "a pruned seed must reach the ClickHouse BFS")
	require.Len(t, br.Assets, 2)
	require.Equal(t, "dns_record", br.Assets[0].Type,
		"the seed must carry its type — a typeless seed is what the reasoner was being handed")
}

// A seed the retained adjacency does hold is walked in Go, with zero ClickHouse
// reads — the whole point of the provider.
func TestEngineBlastProvider_LoadedSeedStaysInAdjacency(t *testing.T) {
	graph := &stubBlastGraph{
		built:  true,
		seed:   asset.Asset{ID: "i-1", Type: "ec2_instance", Provider: "aws"},
		seedOK: true,
		edges:  []asset.Edge{{SrcID: "i-1", DstID: "sg-1", EdgeType: "connected_via_sg"}},
		nodes:  []asset.Asset{{ID: "sg-1", Type: "security_group"}},
	}
	assets := &stubBlastAssets{}
	p := &engineBlastProvider{graph: graph, assets: assets}

	br, err := p.BlastRadius(context.Background(), "i-1", 1)
	require.NoError(t, err)
	require.Zero(t, assets.calls, "a loaded seed must not pay for a ClickHouse BFS")
	require.Len(t, br.Assets, 2)
	require.Len(t, br.Edges, 1)
}

// The adjacency walk of a seed that executes as an AWS role is a floor, as
// the ClickHouse walk of the same assets is; one without such an identity is not.
func TestEngineBlastProvider_AWSIdentityIsALowerBound(t *testing.T) {
	graph := &stubBlastGraph{
		built:  true,
		seed:   asset.Asset{ID: "i-1", Type: "ec2_instance", Provider: "aws"},
		seedOK: true,
		edges:  []asset.Edge{{SrcID: "i-1", DstID: "role-1", EdgeType: "executes_as"}},
		nodes:  []asset.Asset{{ID: "role-1", Type: "iam_role"}},
	}
	br, err := (&engineBlastProvider{graph: graph, assets: &stubBlastAssets{}}).BlastRadius(context.Background(), "i-1", 1)
	require.NoError(t, err)
	require.NotEmpty(t, br.LowerBound)

	graph.nodes = []asset.Asset{{ID: "sg-1", Type: "security_group"}}
	br, err = (&engineBlastProvider{graph: graph, assets: &stubBlastAssets{}}).BlastRadius(context.Background(), "i-1", 1)
	require.NoError(t, err)
	require.Empty(t, br.LowerBound)
}

func TestEngineBlastProvider_HopUnavailableAndNotBuiltFallBack(t *testing.T) {
	assets := &stubBlastAssets{br: asset.BlastRadius{Assets: []asset.Asset{{ID: "i-1"}}}}

	// Adjacency not built yet (pre-sync startup).
	p := &engineBlastProvider{graph: &stubBlastGraph{}, assets: assets}
	_, err := p.BlastRadius(context.Background(), "i-1", 2)
	require.NoError(t, err)
	require.Equal(t, 1, assets.calls)

	// Hop unavailable mid-walk.
	p = &engineBlastProvider{
		graph:  &stubBlastGraph{built: true, seed: asset.Asset{ID: "i-1"}, seedOK: true, hopUnavailable: true},
		assets: assets,
	}
	_, err = p.BlastRadius(context.Background(), "i-1", 2)
	require.NoError(t, err)
	require.Equal(t, 2, assets.calls)
}

// An empty adjacency walk is not proof the seed touches nothing: the retained
// adjacency drops edges whose far endpoint was pruned. ClickHouse decides, and
// a seed it does not hold either is unmeasured, never a zero radius.
func TestEngineBlastProvider_SeedOnlyWalkIsConfirmedByClickHouse(t *testing.T) {
	seedOnly := &stubBlastGraph{built: true, seed: asset.Asset{ID: "svc-1", Type: "ecs_service"}, seedOK: true}

	t.Run("ClickHouse finds neighbours the adjacency lacks", func(t *testing.T) {
		assets := &stubBlastAssets{br: asset.BlastRadius{
			Assets: []asset.Asset{{ID: "svc-1", Type: "ecs_service"}, {ID: "role-1", Type: "iam_role"}, {ID: "sg-1", Type: "security_group"}},
		}}
		p := &engineBlastProvider{graph: seedOnly, assets: assets}
		br, err := p.BlastRadius(context.Background(), "svc-1", 2)
		require.NoError(t, err)
		require.Equal(t, 1, assets.calls)
		require.Len(t, br.Assets, 3)
	})

	t.Run("seed missing in ClickHouse too is an error, not a zero radius", func(t *testing.T) {
		assets := &stubBlastAssets{err: asset.ErrNotFound}
		p := &engineBlastProvider{graph: seedOnly, assets: assets}
		_, err := p.BlastRadius(context.Background(), "svc-1", 2)
		require.ErrorIs(t, err, asset.ErrNotFound)
	})

	t.Run("both agree the seed touches nothing", func(t *testing.T) {
		assets := &stubBlastAssets{br: asset.BlastRadius{Assets: []asset.Asset{{ID: "svc-1", Type: "ecs_service"}}}}
		p := &engineBlastProvider{graph: seedOnly, assets: assets}
		br, err := p.BlastRadius(context.Background(), "svc-1", 2)
		require.NoError(t, err)
		require.Len(t, br.Assets, 1)
	})
}

// A seed that kept one neighbour and lost three to pruning would otherwise
// report a measured count of one. The walk falls back to ClickHouse, which
// holds the pruned assets, and an unmeasured result is an error, not the count.
func TestEngineBlastProvider_PrunedNeighboursFallBackToClickHouse(t *testing.T) {
	pruned := &stubBlastGraph{
		built: true, lowerBound: true,
		seed:   asset.Asset{ID: "svc-1", Type: "ecs_service"},
		seedOK: true,
		edges:  []asset.Edge{{SrcID: "svc-1", DstID: "role-1", EdgeType: "executes_as"}},
		nodes:  []asset.Asset{{ID: "role-1", Type: "iam_role"}},
	}

	t.Run("ClickHouse holds the full radius", func(t *testing.T) {
		full := asset.BlastRadius{Assets: []asset.Asset{
			{ID: "svc-1"}, {ID: "role-1"}, {ID: "sg-1"}, {ID: "sg-2"}, {ID: "sg-3"},
		}}
		assets := &stubBlastAssets{br: full}
		p := &engineBlastProvider{graph: pruned, assets: assets}
		br, err := p.BlastRadius(context.Background(), "svc-1", 2)
		require.NoError(t, err)
		require.Equal(t, 1, assets.calls)
		require.Len(t, br.Assets, 5, "the lower-bound adjacency count must not be the answer")
	})

	t.Run("ClickHouse failing too is unmeasured", func(t *testing.T) {
		assets := &stubBlastAssets{err: errors.New("clickhouse: timeout")}
		p := &engineBlastProvider{graph: pruned, assets: assets}
		_, err := p.BlastRadius(context.Background(), "svc-1", 2)
		require.Error(t, err)
	})

	t.Run("no pruning keeps the in-memory walk", func(t *testing.T) {
		clean := *pruned
		clean.lowerBound = false
		assets := &stubBlastAssets{}
		p := &engineBlastProvider{graph: &clean, assets: assets}
		br, err := p.BlastRadius(context.Background(), "svc-1", 1)
		require.NoError(t, err)
		require.Zero(t, assets.calls)
		require.Len(t, br.Assets, 2)
	})
}

// The retained adjacency is loaded from the same graph_edges the ClickHouse
// walk reads: with no current correlation sweep behind the seed, its walk is
// unmeasured, never a count, on the in-memory path and at the node budget.
func TestEngineBlastProvider_StaleSweepIsUnmeasured(t *testing.T) {
	stale := &asset.BlastStaleError{Why: asset.StaleNoSweep}
	graph := &stubBlastGraph{
		built:  true,
		seed:   asset.Asset{ID: "svc-1", Type: "ecs_service"},
		seedOK: true,
		edges:  []asset.Edge{{SrcID: "svc-1", DstID: "role-1", EdgeType: "executes_as"}},
		nodes:  []asset.Asset{{ID: "role-1", Type: "iam_role"}},
	}
	assets := &stubBlastAssets{staleErr: stale}
	p := &engineBlastProvider{graph: graph, assets: assets}
	br, err := p.BlastRadius(context.Background(), "svc-1", 1)
	require.ErrorIs(t, err, asset.ErrBlastStale)
	require.Len(t, br.Assets, 1, "the seed alone")
	require.Empty(t, br.Edges)
	require.Zero(t, assets.calls)

	wide := *graph
	wide.nodes = make([]asset.Asset, engineBlastMaxNodes)
	for i := range wide.nodes {
		wide.nodes[i] = asset.Asset{ID: fmt.Sprintf("n-%d", i), Type: "iam_role"}
	}
	br, err = (&engineBlastProvider{graph: &wide, assets: assets}).BlastRadius(context.Background(), "svc-1", 1)
	require.ErrorIs(t, err, asset.ErrBlastStale)
	require.Len(t, br.Assets, 1)
}
