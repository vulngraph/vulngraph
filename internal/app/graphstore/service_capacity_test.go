package graphstore

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

type testWorkCapacity struct {
	rejectAdmission, rejectAllocation bool
	runs, checks                      int
}

func (g *testWorkCapacity) Run(ctx context.Context, class worklimit.Class, work func(context.Context) error) error {
	g.runs++
	if g.rejectAdmission {
		return worklimit.ErrDeferred
	}
	return work(ctx)
}
func (g *testWorkCapacity) CheckHeadroom(context.Context, int64) error {
	g.checks++
	if g.rejectAllocation {
		return worklimit.ErrDeferred
	}
	return nil
}
func (*testWorkCapacity) Status() worklimit.Status {
	return worklimit.Status{State: "capacity_blocked"}
}

func TestCapacityAdmissionPrecedesEveryGraphSource(t *testing.T) {
	gate := &testWorkCapacity{rejectAdmission: true}
	svc := (&Service{}).WithWorkCapacity(gate)
	// Nil sources would panic if read; no database/snapshot should be opened.
	require.ErrorIs(t, svc.SyncFromSources(context.Background(), 0, nil, nil, nil), worklimit.ErrDeferred)
	require.ErrorIs(t, svc.LoadFromSnapshot(context.Background(), nil), worklimit.ErrDeferred)
	require.ErrorIs(t, svc.RefreshSignals(context.Background(), nil), worklimit.ErrDeferred)
	require.Equal(t, 3, gate.runs)
	require.Zero(t, gate.checks)
}

func TestNativeHeadroomRefusalPreservesServingGraphAndRetry(t *testing.T) {
	for _, snapshot := range []bool{false, true} {
		name := "sources"
		if snapshot {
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
			moved := append([]asset.Asset(nil), assets...)
			moved[0].Name = "changed"
			moved[0].RiskScore = 99
			digest, err := computeLoadDigest(moved, edges, newReachOverlay(nil, edges, time.Time{}), nil, true)
			require.NoError(t, err)
			require.NoError(t, WriteSnapshot(path, GraphSnapshot{SchemaVersion: SchemaVersion, TopoDigest: digest.Topo, BuiltAt: time.Now(), Assets: moved, Edges: edges, ReachComplete: true, EdgeFetchComplete: true, AssetFetchComplete: true}))
			gate := &testWorkCapacity{rejectAllocation: true}
			svc.WithWorkCapacity(gate)
			load := func() error {
				if snapshot {
					return svc.LoadFromSnapshot(ctx, nil)
				}
				return svc.SyncFromSources(ctx, 0, stubAssets{moved}, stubEdges{edges}, stubSignals{})
			}
			require.ErrorIs(t, load(), worklimit.ErrDeferred)
			require.Equal(t, 1, gate.checks)
			require.Same(t, oldScores, svc.lastScores.Load())
			require.Same(t, oldDigest, svc.lastDigest.Load())
			require.Equal(t, oldRole, nodeScore(t, svc, NodeIamRole, "role-1"))
			gate.rejectAllocation = false
			require.NoError(t, load())
			require.Equal(t, int(referenceRiskScores(moved, edges)["role-1"]), nodeScore(t, svc, NodeIamRole, "role-1"))
		})
	}
}
