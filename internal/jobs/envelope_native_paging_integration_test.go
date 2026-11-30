//go:build integration

package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

func TestEnvelopeDenseNativePagesPastQueryBudget(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	ctx := t.Context()
	scopes, err := envelopeScopes(`{"aws":1,"kubernetes":1,"github":1}`, 3)
	require.NoError(t, err)
	// K8sWorkload finishes on an exact page boundary; Asset and Repo have short
	// last pages. AWS also exceeds the public graph API's hard 2,000-row cap.
	sizes := []int{2501, 2001, 1518}
	plan, err := newEnvelopeDense("20", sizes)
	require.NoError(t, err)
	graph, err := graphstore.Open("", 128, 2, 2, "")
	require.NoError(t, err)
	defer graph.Close()
	for _, wave := range []int{0, 2, 4, 5} {
		var assets []asset.Asset
		var edges []asset.Edge
		for c, n := range sizes {
			for i := range n {
				if wave == 4 && i == 1 {
					continue
				}
				a := asset.Asset{ID: envelopeID(c, i), Metadata: map[string]string{}, LastSeen: time.Now()}
				scopes[c].observation(&a, i)
				if envelopeDenseExpectedCount(plan.Offsets[c]+i) > 0 {
					a.RiskScore = 60
					if wave >= 2 && i%100 == 1 {
						a.RiskScore = 80
					}
				}
				assets = append(assets, a)
				if i > 0 {
					target, targetType, edgeType := scopes[c].target()
					edges = append(edges, asset.Edge{SrcID: a.ID, SrcType: a.Type, DstID: target, DstType: targetType, EdgeType: edgeType})
				}
			}
		}
		source := envelopeNativePageSource{assets: assets, edges: edges}
		require.NoError(t, graph.SyncFromSources(ctx, 0, source, source, nil))
		limited, err := graph.RunCypher(ctx, "MATCH (a:Asset) WHERE a.id STARTS WITH 'envelope-0000-' RETURN a.id AS id", 10000, 10000)
		require.NoError(t, err)
		require.Len(t, limited.Rows, 2000, "the checker must respect the actual public API cap")
		envelopeVerifyDenseNative(t, ctx, graph, sizes, scopes, plan, wave)
	}
}

type envelopeNativePageSource struct {
	assets []asset.Asset
	edges  []asset.Edge
}

func (s envelopeNativePageSource) ListAll(context.Context, asset.SyncProjection) (asset.AssetSyncResult, error) {
	return asset.AssetSyncResult{Assets: s.assets}, nil
}

func (s envelopeNativePageSource) AllEdges(context.Context, asset.SyncProjection) (asset.EdgeSyncResult, error) {
	return asset.EdgeSyncResult{Edges: s.edges}, nil
}

func (envelopeNativePageSource) VerifyDepartedAssets(context.Context, []string) (map[string]bool, error) {
	return map[string]bool{}, nil
}
