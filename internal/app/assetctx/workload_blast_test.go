package assetctx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type seedRows map[string]asset.Asset

func (s seedRows) Get(_ context.Context, id string) (asset.Asset, error) {
	if id == "broken" {
		return asset.Asset{}, errors.New("ch down")
	}
	a, ok := s[id]
	if !ok {
		return asset.Asset{}, asset.ErrNotFound
	}
	return a, nil
}

// The finding surfaces ask WorkloadBlast before their own walk: a workload
// controller is its pods' reach, anything else is walked as itself, a seed
// that cannot be read is an error, and a workload with no pod is unmeasured,
// never a reach of 0.
func TestWorkloadBlast(t *testing.T) {
	role := asset.Asset{ID: "prod/clusterrole/payments-secrets-reader", Type: "k8s_cluster_role"}
	g := fakeGraph{pods: []asset.Asset{ownedPod}, reach: []asset.Asset{role}, outReach: []asset.Asset{role}}
	rows := seedRows{deployment.ID: deployment, "i-0example": {ID: "i-0example", Type: "ec2_instance"}}
	wb := NewWorkloadBlast(rows, NewWorkloadReach(g))

	br, ok, err := wb.WorkloadBlastRadius(context.Background(), deployment.ID, "")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 1, br.ReachableCount())

	_, ok, err = wb.WorkloadBlastRadius(context.Background(), "i-0example", "")
	require.NoError(t, err)
	require.False(t, ok)
	_, ok, err = wb.WorkloadBlastRadius(context.Background(), "anything", "ec2_instance")
	require.NoError(t, err)
	require.False(t, ok, "a held row that is not a workload is never read again")

	_, _, err = wb.WorkloadBlastRadius(context.Background(), "broken", "")
	require.Error(t, err)

	empty := NewWorkloadBlast(rows, NewWorkloadReach(fakeGraph{}))
	_, ok, err = empty.WorkloadBlastRadius(context.Background(), deployment.ID, "k8s_deployment")
	require.True(t, ok)
	require.NotEmpty(t, asset.BlastUnwalkableReason(err), "no pod is unmeasured, never 0")
}

// An enrichment holding the seed row (asset.WithCurrentRow) does not read it
// again to learn whether it is a workload.
func TestWorkloadBlast_HeldSeedRowIsNotReadAgain(t *testing.T) {
	role := asset.Asset{ID: "prod/clusterrole/payments-secrets-reader", Type: "k8s_cluster_role"}
	g := fakeGraph{pods: []asset.Asset{ownedPod}, reach: []asset.Asset{role}, outReach: []asset.Asset{role}}
	wb := NewWorkloadBlast(seedRows{}, NewWorkloadReach(g))
	br, ok, err := wb.WorkloadBlastRadius(asset.WithCurrentRow(context.Background(), deployment), deployment.ID, deployment.Type)
	require.NoError(t, err)
	require.True(t, ok, "answered from the held row; the empty reader would say not found")
	require.Equal(t, 1, br.ReachableCount())
}
