package assetctx

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestWorkloadReach(t *testing.T) {
	role := asset.Asset{ID: "prod/clusterrole/payments-secrets-reader", Type: "k8s_cluster_role"}
	secret := asset.Asset{ID: "prod/secret/shop/db", Type: "k8s_secret"}
	g := fakeGraph{pods: []asset.Asset{ownedPod, otherPod}, outReach: []asset.Asset{role, secret}}
	reach := func(g fakeGraph, seed asset.Asset) (asset.BlastRadius, int, bool, error) {
		return NewWorkloadReach(g).WorkloadReach(context.Background(), seed, 3, asset.DirOut)
	}

	t.Run("a workload reaches what its own pods reach", func(t *testing.T) {
		br, pods, ok, err := reach(g, deployment)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, 1, pods, "only the pod this workload owns")
		require.Equal(t, deployID, br.SeedID)
		require.Equal(t, []string{deployID, podID, role.ID, secret.ID}, []string{br.Assets[0].ID, br.Assets[1].ID, br.Assets[2].ID, br.Assets[3].ID})
		require.False(t, br.Truncated)
		require.Contains(t, br.Edges, asset.Edge{SrcID: deployID, DstID: podID, EdgeType: "has_pod"})
		require.Contains(t, br.Edges, asset.Edge{SrcID: podID, DstID: role.ID, EdgeType: "can_access"})
	})

	t.Run("a workload with no pods reaches nothing and says it walked none", func(t *testing.T) {
		br, pods, ok, err := reach(fakeGraph{}, deployment)
		require.NoError(t, err)
		require.True(t, ok)
		require.Zero(t, pods)
		require.Len(t, br.Assets, 1)
		require.False(t, br.Truncated)
	})

	t.Run("an asset that is not a workload is not handled", func(t *testing.T) {
		_, _, ok, err := reach(g, ownedPod)
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("a truncated pod walk truncates the reach", func(t *testing.T) {
		g := g
		g.outTrunc = true
		br, _, _, err := reach(g, deployment)
		require.NoError(t, err)
		require.True(t, br.Truncated)
	})

	t.Run("more pods than are walked truncates the reach", func(t *testing.T) {
		g := g
		g.pods = manyPods(maxWorkloadPods + 1)
		br, pods, _, err := reach(g, deployment)
		require.NoError(t, err)
		require.Equal(t, maxWorkloadPods, pods)
		require.True(t, br.Truncated)
	})

	t.Run("unreadable pods are an error, not an empty reach", func(t *testing.T) {
		_, _, ok, err := reach(fakeGraph{podsErr: errors.New("db down")}, deployment)
		require.ErrorIs(t, err, asset.ErrWorkloadPods)
		require.True(t, ok)
	})

	t.Run("a failed pod walk is an error, not an empty reach", func(t *testing.T) {
		g := g
		g.outErr = errors.New("walk failed")
		_, _, _, err := reach(g, deployment)
		require.ErrorIs(t, err, asset.ErrWorkloadWalk)
	})

	t.Run("pods that all left the inventory are an error, not a known zero", func(t *testing.T) {
		g := g
		g.outErr = fmt.Errorf("BlastRadius: seed: %w", asset.ErrNotFound)
		_, _, _, err := reach(g, deployment)
		require.ErrorIs(t, err, asset.ErrWorkloadWalk)
	})
}

// One definition of a workload's blast radius on every surface: what its pods
// reach, the pods themselves not counted. investigate_resource counts its
// reach list; the asset page's reachable and get_asset_context's blast_radius
// are ReachableCount over this WorkloadReach walk. They were 3, 4 and
// unmeasured for one workload.
func TestWorkloadBlastIsOneCountOnEverySurface(t *testing.T) {
	role := asset.Asset{ID: "prod/clusterrole/payments-secrets-reader", Type: "k8s_cluster_role"}
	secret := asset.Asset{ID: "prod/secret/shop/db", Type: "k8s_secret"}
	sa := asset.Asset{ID: "prod/namespace/shop/serviceaccount/payments", Type: "k8s_service_account"}
	reach := []asset.Asset{sa, role, secret}
	g := fakeGraph{pods: []asset.Asset{ownedPod, otherPod}, reach: reach, outReach: reach}

	br, pods, ok, err := NewWorkloadReach(g).WorkloadReach(context.Background(), deployment, 3, asset.DirAttack)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 1, pods)
	require.Equal(t, []string{podID}, br.Via)

	investigated := investigateWorkload(g, &fakeImageFindings{})
	require.Equal(t, 3, br.ReachableCount(), "the pods' reach, never the pod or the workload")
	require.Equal(t, br.ReachableCount(), investigated["blast_radius_count"])
}
