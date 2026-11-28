package graphstore

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"runtime/pprof"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func riskCostFixture(n int, shape string) ([]asset.Asset, []asset.Edge) {
	assets := make([]asset.Asset, n)
	for i := range assets {
		assets[i] = asset.Asset{ID: fmt.Sprintf("risk-%08d", i), Type: "ec2_instance", RiskScore: uint8(i % 101)}
	}
	degree := 1
	if shape == "dense" {
		degree = 8
	}
	edges := make([]asset.Edge, 0, n*degree)
	for i := range assets {
		for j := 1; j <= degree; j++ {
			dst := (i + j) % n
			if shape == "hubs" {
				dst = i / 1000 * 1000
			}
			edges = append(edges, asset.Edge{SrcID: assets[i].ID, DstID: assets[dst].ID, EdgeType: "has_role"})
		}
	}
	return assets, edges
}

// The reference retains the original per-walk map/frontier implementation,
// independently of production traversal scratch storage and worker scheduling.
func referenceRiskBoost(id string, scores map[string]uint8, adjacency adjIndex) float64 {
	type entry struct {
		id     string
		weight float64
	}
	seen := map[string]bool{id: true}
	frontier := []entry{{id, 1}}
	propagated := 0.0
	for depth := 0; depth < 4 && len(frontier) > 0 && len(seen) < 20; depth++ {
		var next []entry
		for _, node := range frontier {
			if len(seen) >= 20 {
				break
			}
			for _, edge := range adjacency[node.id] {
				if len(seen) >= 20 {
					break
				}
				if seen[edge.neighborID] {
					continue
				}
				seen[edge.neighborID] = true
				weight := node.weight * edgeWeight(edge.edgeType) * 0.7
				propagated += float64(scores[edge.neighborID]) * weight
				if len(seen) < 20 {
					next = append(next, entry{edge.neighborID, weight})
				}
			}
		}
		frontier = next
	}
	return math.Min(30, math.Max(0, propagated/300*100))
}

func referenceRiskScores(assets []asset.Asset, edges []asset.Edge) map[string]uint8 {
	scores := make(map[string]uint8, len(assets))
	for _, a := range assets {
		scores[a.ID] = a.RiskScore
	}
	adjacency := buildAdjIndex(edges, scores)
	out := map[string]uint8{}
	for _, a := range assets {
		boost := referenceRiskBoost(a.ID, scores, adjacency)
		if score := uint8(math.Min(100, float64(a.RiskScore)+boost)); score > a.RiskScore {
			out[a.ID] = score
		}
	}
	return out
}

func TestRiskPropagationMatchesSerialReference(t *testing.T) {
	for _, shape := range []string{"sparse", "dense", "hubs"} {
		t.Run(shape, func(t *testing.T) {
			assets, edges := riskCostFixture(2031, shape)
			// Add a self-loop, an unknown endpoint, and parallel edge types.
			edges = append(edges, asset.Edge{SrcID: assets[0].ID, DstID: assets[0].ID, EdgeType: "has_role"},
				asset.Edge{SrcID: assets[4].ID, DstID: "uncollected", EdgeType: "can_assume"},
				asset.Edge{SrcID: assets[4].ID, DstID: assets[5].ID, EdgeType: "can_assume"})
			want := referenceRiskScores(assets, edges)
			require.NotEmpty(t, want)
			for range 3 {
				got, err := computeBoostedScores(t.Context(), assets, edges)
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
		})
	}
}

func TestRiskPropagationAllocationBudget(t *testing.T) {
	assets, edges := riskCostFixture(2000, "dense")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := computeBoostedScores(t.Context(), assets, edges)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	require.NotEmpty(t, got)
	require.LessOrEqual(t, after.TotalAlloc-before.TotalAlloc, uint64(2<<20), "bounded walks must reuse scratch storage and size adjacency by nodes")
}

func BenchmarkRiskPropagation(b *testing.B) {
	for _, shape := range []string{"sparse", "dense", "hubs"} {
		b.Run(shape, func(b *testing.B) {
			assets, edges := riskCostFixture(100000, shape)
			want := referenceRiskScores(assets, edges)
			require.NotEmpty(b, want)
			var got map[string]uint8
			var err error
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				pprof.Do(b.Context(), pprof.Labels("risk_phase", "measured"), func(ctx context.Context) { got, err = computeBoostedScores(ctx, assets, edges) })
				if err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			require.Equal(b, want, got)
		})
	}
}
