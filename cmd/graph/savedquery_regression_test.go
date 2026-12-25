package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/cypher/corpus"
	"github.com/vulngraph/vulngraph/internal/testutil/golden"
	"github.com/vulngraph/vulngraph/internal/testutil/graphparity"
)

// The saved-query and in-process half of the graph regression suite: the
// detection keys savedQueryCypherAdapter derives, and the graph answers
// cmd/graph's adapters serve (propagated scores, internet hops, blast
// radius), are checked against golden files in testdata/golden, so a change
// that would re-fire a scheduled detection fails here first. Rewrite them
// with -update-golden and review the diff.

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden from the current answers")

type paritySignals map[string]graphstore.NodeSignals

func (s paritySignals) SignalsByResource(context.Context) (map[string]graphstore.NodeSignals, error) {
	return s, nil
}

// regressionService syncs the seeded synthetic graph into a Service.
func regressionService(t *testing.T) (*graphstore.Service, []asset.Asset) {
	t.Helper()
	assets, edges, sigs := graphparity.SyntheticGraph(7, 40, 60)
	ns := paritySignals{}
	for id, s := range sigs {
		ns[id] = graphstore.NodeSignals{HasKEV: s.HasKEV, Exploitable: s.Exploitable, MaxScore: s.MaxScore, PrivescCount: s.PrivescCount}
	}
	svc, err := graphstore.Open(256, 0, "")
	require.NoError(t, err)
	t.Cleanup(svc.Close)
	// The sync gets its own copy: it filters its input in place.
	require.NoError(t, svc.SyncFromSources(t.Context(), 1, equivAssets{slices.Clone(assets)}, equivEdges{slices.Clone(edges)}, ns))
	return svc, assets
}

var corpusParam = regexp.MustCompile(`\$(\w+)`)

// TestSavedQueryDetectionKeys runs every corpus query through the
// saved-query adapter and checks the node ids, edge keys and row encodings
// hashResult hashes against the golden file.
func TestSavedQueryDetectionKeys(t *testing.T) {
	svc, assets := regressionService(t)
	entries, err := corpus.ReadFiles("../../internal/cypher/testdata/corpus/*.cypher")
	require.NoError(t, err)
	seed := assets[3].ID
	got := map[string]string{}
	for _, e := range entries {
		q := corpusParam.ReplaceAllString(e.Query, "'"+seed+"'")
		res, err := savedQueryCypherAdapter{runner: svc}.RunForSavedQuery(context.Background(), q)
		if err != nil {
			got[e.ID] = "error: " + err.Error()
			continue
		}
		slices.Sort(res.NodeIDs)
		slices.Sort(res.EdgeKeys)
		slices.Sort(res.Rows)
		enc, err := json.Marshal([]any{res.NodeIDs, res.EdgeKeys, res.Rows, res.Truncated})
		require.NoError(t, err)
		sum := sha256.Sum256(enc)
		got[e.ID] = fmt.Sprintf("nodes=%d edges=%d rows=%d truncated=%v sha=%s", len(res.NodeIDs), len(res.EdgeKeys), len(res.Rows), res.Truncated, hex.EncodeToString(sum[:8]))
	}
	require.Greater(t, len(got), 100)
	golden.Check(t, filepath.Join("testdata", "golden", "detection_keys.json"), got, *updateGolden)
}

// TestGraphAnswers: PropagatedRiskScores, InternetHops and the
// retained-adjacency blast radius for every asset, against the golden file.
func TestGraphAnswers(t *testing.T) {
	svc, assets := regressionService(t)
	ids := make([]string, 0, len(assets))
	for _, a := range assets {
		ids = append(ids, a.ID)
	}
	ids = append(ids, "nope", graphparity.InternetNodeID)
	ans := map[string]any{}
	{
		scores, err := (&engineRiskScores{tiers: []explore.Repo{svc}}).PropagatedRiskScores(t.Context(), ids)
		require.NoError(t, err)
		ans["PropagatedRiskScores"] = scores
		hops := &engineGraphCtx{graph: svc}
		blast := &engineBlastProvider{graph: svc, assets: seedOnlyConfirmer{svc: svc}}
		for _, id := range ids {
			h, ok, err := hops.InternetHops(t.Context(), id)
			ans["InternetHops "+id] = []any{h, ok, err}
			// A seed outside the retained adjacency falls back to ClickHouse,
			// which this test has none of. A loaded seed with no neighbour is
			// confirmed by ClickHouse too; seedOnlyConfirmer stands in for a
			// ClickHouse that agrees, so the golden pins the adjacency answer.
			if _, loaded := svc.BlastSeed(id); !loaded {
				continue
			}
			for depth := 1; depth <= 3; depth++ {
				br, err := blast.BlastRadius(t.Context(), id, depth)
				if errors.Is(err, errNeedsClickHouse) {
					// A walk through a pruned neighbour is ClickHouse's answer,
					// not the adjacency's. Pinned, so a seed starting or ceasing
					// to need it shows up in the golden diff.
					ans[fmt.Sprintf("BlastRadius %s %d", id, depth)] = "needs_clickhouse"
					continue
				}
				if err != nil {
					ans[fmt.Sprintf("BlastRadius %s %d", id, depth)] = err.Error()
					continue
				}
				slices.SortFunc(br.Assets, func(a, b asset.Asset) int { return compareStrings(a.ID, b.ID) })
				slices.SortFunc(br.Edges, func(a, b asset.Edge) int {
					return compareStrings(a.SrcID+"|"+a.EdgeType+"|"+a.DstID, b.SrcID+"|"+b.EdgeType+"|"+b.DstID)
				})
				ans[fmt.Sprintf("BlastRadius %s %d", id, depth)] = br
			}
		}
	}
	got := make(map[string]string, len(ans))
	for k, v := range ans {
		enc, err := json.Marshal(v)
		require.NoError(t, err)
		sum := sha256.Sum256(enc)
		got[k] = hex.EncodeToString(sum[:8])
	}
	golden.Check(t, filepath.Join("testdata", "golden", "graph_answers.json"), got, *updateGolden)
}

// errNeedsClickHouse marks a walk the adjacency could not answer alone.
var errNeedsClickHouse = errors.New("answered by ClickHouse, which this test has none of")

// seedOnlyConfirmer is a ClickHouse stand-in that agrees with the adjacency
// when the seed is there and reaches nothing, and has no answer otherwise (a
// walk that lost neighbours to pruning is ClickHouse's to measure).
type seedOnlyConfirmer struct{ svc *graphstore.Service }

// BlastCorrelated stands in for a correlation sweep that covers every seed.
func (seedOnlyConfirmer) BlastCorrelated(context.Context, string) error { return nil }

// ByIDs has no rows: the members keep the adjacency's facts.
func (seedOnlyConfirmer) ByIDs(context.Context, []string) ([]asset.Asset, error) { return nil, nil }

func (c seedOnlyConfirmer) BlastRadius(_ context.Context, seedID string, maxDepth int) (asset.BlastRadius, error) {
	seed, _ := c.svc.BlastSeed(seedID)
	_, nodes, lowerBound, _ := c.svc.TryBlastExpand([]string{seedID})
	if lowerBound || len(nodes) > 0 {
		return asset.BlastRadius{}, errNeedsClickHouse
	}
	return asset.BlastRadius{SeedID: seedID, Assets: []asset.Asset{seed}, MaxDepth: maxDepth}, nil
}

func (c seedOnlyConfirmer) ResolveID(_ context.Context, id string) (string, error) { return id, nil }

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// TestStableValueHashesListsAsSets: a collect() comes back in whatever order
// the engine built it, which a rebuild can change, so every list, of scalars
// or of entities, hashes as a multiset.
func TestStableValueHashesListsAsSets(t *testing.T) {
	for _, pair := range [][2][]any{
		{{"b", "a", "a"}, {"a", "b", "a"}},
		{{int64(2), int64(1)}, {int64(1), int64(2)}},
		{{[]any{"y", "x"}, "z"}, {"z", []any{"x", "y"}}},
		{{explore.NodeValue{Label: "Asset", Properties: map[string]any{"id": "b"}}, explore.NodeValue{Label: "Asset", Properties: map[string]any{"id": "a"}}},
			{explore.NodeValue{Label: "Asset", Properties: map[string]any{"id": "a"}}, explore.NodeValue{Label: "Asset", Properties: map[string]any{"id": "b"}}}},
	} {
		a, err := json.Marshal(stableValue(pair[0], nil))
		require.NoError(t, err)
		b, err := json.Marshal(stableValue(pair[1], nil))
		require.NoError(t, err)
		require.Equal(t, string(a), string(b), "%v", pair)
	}
}
