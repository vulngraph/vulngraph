package graphstore

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Final scores arrive with the load. A failed load must preserve both the
// published graph and its score/digest baselines; a retry must still load it.
func TestFailedScoredCopyKeepsPublishedGraph(t *testing.T) {
	for _, fromSnapshot := range []bool{false, true} {
		name := "sources"
		if fromSnapshot {
			name = "snapshot"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "graph.snapshot")
			svc, err := Open(64, 0, path)
			require.NoError(t, err)
			defer svc.Close()
			assets, edges := boostFixture(10)
			require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
			oldScores, oldDigest := svc.lastScores.Load(), svc.lastDigest.Load()
			oldRole := nodeScore(t, svc, NodeIamRole, "role-1")
			moved := correlatedFixture(assets)
			moved[0].Name = "changed-topology"
			moved[0].RiskScore = 99
			ov := newReachOverlay(moved, edges, fixtureSweepView)
			ov.targetGates = asset.TargetGates(moved)
			digest, err := computeLoadDigest(moved, edges, ov, nil, true)
			require.NoError(t, err)
			require.NoError(t, WriteSnapshot(path, GraphSnapshot{SchemaVersion: SchemaVersion, TopoDigest: digest.Topo, BuiltAt: time.Now(), Assets: moved, Edges: edges, ReachComplete: true, TargetGates: ov.targetGates, ExposureView: fixtureSweepView, EdgeFetchComplete: true, AssetFetchComplete: true}))
			load := func() error {
				if fromSnapshot {
					return svc.LoadFromSnapshot(ctx, nil)
				}
				return svc.SyncFromSources(ctx, 0, stubAssets{moved}, stubEdges{edges}, stubSignals{})
			}
			healthy := svc.newEngine
			svc.newEngine = func() (GraphEngine, error) {
				eng, err := healthy()
				if err != nil {
					return nil, err
				}
				return &faultEngine{GraphEngine: eng, failLoad: true}, nil
			}
			require.ErrorIs(t, load(), errInjected)
			require.Same(t, oldScores, svc.lastScores.Load())
			require.Same(t, oldDigest, svc.lastDigest.Load())
			require.Equal(t, oldRole, nodeScore(t, svc, NodeIamRole, "role-1"))
			svc.newEngine = healthy
			require.NoError(t, load())
			require.Greater(t, nodeScore(t, svc, NodeIamRole, "role-1"), oldRole)
			require.Equal(t, int(referenceRiskScores(moved, edges)["role-1"]), nodeScore(t, svc, NodeIamRole, "role-1"))
			require.NotSame(t, oldDigest, svc.lastDigest.Load())
			require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{moved}, stubEdges{edges}, stubSignals{}))
			require.Equal(t, syncPathNoop, svc.LastSyncPath())
		})
	}
}
