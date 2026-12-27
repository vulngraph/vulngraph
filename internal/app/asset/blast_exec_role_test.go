package asset

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A Lambda whose execution role was not collected has no executes_as edge
// (correlate draws it only to an inventoried principal), so its walk reaches
// nothing. That 0 read as "touches nothing" with blast_radius_known true; it
// is a floor naming the role, and a role the inventory holds is none.
func TestBlastRadius_ExecutionRoleNotInTheInventoryIsAFloor(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["fn"] = Asset{ID: "fn", Type: "lambda_function", Provider: ProviderAWS,
		Metadata: map[string]string{MetaExecRole: "arn:aws:iam::111111111111:role/forwarder"}}
	repo.assets["task"] = Asset{ID: "task", Type: "ecs_task_definition", Provider: ProviderAWS,
		Metadata: map[string]string{MetaExecRole: "arn:aws:iam::111111111111:role/held"}}
	repo.assets["arn:aws:iam::111111111111:role/held"] = Asset{ID: "arn:aws:iam::111111111111:role/held", Type: "iam_role", Provider: ProviderAWS}
	repo.assets["vm"] = Asset{ID: "vm", Type: "ec2_instance", Provider: ProviderAWS}
	svc := NewService(repo)

	br, err := svc.BlastRadius(t.Context(), "fn", 0)
	require.NoError(t, err)
	assert.Equal(t, 0, br.ReachableCount())
	assert.Equal(t, "runs as arn:aws:iam::111111111111:role/forwarder, which is not in the inventory, so what that identity can reach is not counted", br.LowerBound)

	// The role is inventoried but the walk did not reach it (no edge, or a
	// refused claim): not this floor.
	br, err = svc.BlastRadius(t.Context(), "task", 0)
	require.NoError(t, err)
	assert.Empty(t, br.LowerBound)

	// The account summary enrichment scores from states the same floor.
	counts, err := svc.BlastRadiusAccounts(t.Context(), "fn", 0)
	require.NoError(t, err)
	assert.Equal(t, "runs as arn:aws:iam::111111111111:role/forwarder, which is not in the inventory, so what that identity can reach is not counted", counts.LowerBound)
	counts, err = svc.BlastRadiusAccounts(t.Context(), "task", 0)
	require.NoError(t, err)
	assert.Empty(t, counts.LowerBound)

	br, err = svc.BlastRadius(t.Context(), "vm", 0)
	require.NoError(t, err)
	assert.Empty(t, br.LowerBound, "no declared identity: a measured zero")

	// The identity read failing is unmeasured, never a clean zero.
	repo.byIDsErr = errors.New("clickhouse down")
	_, err = svc.BlastRadius(t.Context(), "fn", 0)
	require.Error(t, err)
}

// Under WithExecRoleMemo the walks of one request read a declared identity
// once: a workload's pods all run as one role.
func TestExecRoleMemo_ReadsEachIdentityOnce(t *testing.T) {
	repo := newFakeRepo()
	for _, id := range []string{"pod-1", "pod-2", "pod-3"} {
		repo.assets[id] = Asset{ID: id, Type: "k8s_pod", Metadata: map[string]string{MetaExecRole: "arn:aws:iam::111111111111:role/gone"}}
	}
	svc := NewService(repo)
	ctx := WithExecRoleMemo(t.Context())
	before := len(repo.byIDsCallSizes)
	for _, id := range []string{"pod-1", "pod-2", "pod-3"} {
		why, err := svc.missingExecRoleFloor(ctx, []Asset{repo.assets[id]})
		require.NoError(t, err)
		assert.Contains(t, why, "role/gone")
	}
	assert.Equal(t, 1, len(repo.byIDsCallSizes)-before, "one read for the role, not one per pod")
}

func TestBlastExecRoleMissingReason(t *testing.T) {
	assert.Empty(t, graphschema.BlastExecRoleMissingReason(nil))
	assert.Equal(t, "runs as r1 and 2 other identities that are not in the inventory, so what they can reach is not counted",
		graphschema.BlastExecRoleMissingReason([]string{"r1", "r2", "r3"}))
}
