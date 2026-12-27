package assetctx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A pod running as a role the inventory does not hold walks to nothing past
// itself: its walk's floor names the role. The workload's reach is its pods'
// union, so it carries that floor; before, the union recomputed the floor
// from its assets alone and the role was lost. The pods' walks share one
// context, so their declared identities are read once for the workload.
func TestWorkloadReach_CarriesThePodsFloor(t *testing.T) {
	floor := graphschema.BlastExecRoleMissingReason([]string{"arn:aws:iam::111111111111:role/gone"})
	var ctxs []context.Context
	g := fakeGraph{pods: []asset.Asset{ownedPod, ownedPod}, outFloor: floor, walkCtxs: &ctxs}
	g.pods[1].ID = podID + "-2"

	br, _, ok, err := NewWorkloadReach(g).WorkloadReach(context.Background(), deployment, 3, asset.DirAttack)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, floor, br.LowerBound)
	require.Len(t, ctxs, 2)
	require.Equal(t, ctxs[0], ctxs[1], "one shared context: one read of the declared identities")

	ctxs = nil
	out := investigateWorkload(g, &fakeImageFindings{})
	require.Equal(t, true, out["blast_radius_lower_bound"])
	require.Equal(t, floor, out["blast_radius_lower_bound_reason"])
	// The exposure reads walk too; the two reach walks are the last.
	require.GreaterOrEqual(t, len(ctxs), 2)
	require.Equal(t, ctxs[len(ctxs)-2], ctxs[len(ctxs)-1], "the pods' reach walks share one context")

	g.outFloor = ""
	br, _, _, err = NewWorkloadReach(g).WorkloadReach(context.Background(), deployment, 3, asset.DirAttack)
	require.NoError(t, err)
	require.Empty(t, br.LowerBound, "no pod floor, nothing added")
}
