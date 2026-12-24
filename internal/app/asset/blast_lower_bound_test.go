package asset

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A role's walk reaches only what has an edge: a role with s3:* on a bucket
// and an assume grant into an uninventoried account reads one secret. That is a
// floor, and the walk says so, as does every walk that holds the role; a walk
// with no AWS identity in it is a full measurement.
func TestBlastRadius_AWSIdentityIsALowerBound(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.assets["sec"] = Asset{ID: "sec", Type: "secretsmanager_secret"}
	repo.assets["vm"] = Asset{ID: "vm", Type: "ec2_instance"}
	repo.assets["sg-vm"] = Asset{ID: "sg-vm", Type: "ec2_instance"}
	repo.assets["peer"] = Asset{ID: "peer", Type: "ec2_instance"}
	repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: "sec", DstType: "secretsmanager_secret", EdgeType: "accesses_secret"}}
	repo.edges["vm"] = []Edge{{SrcID: "vm", SrcType: "ec2_instance", DstID: "role", DstType: "iam_role", EdgeType: "executes_as"}}
	repo.edges["sg-vm"] = []Edge{{SrcID: "sg-vm", SrcType: "ec2_instance", DstID: "peer", DstType: "ec2_instance", EdgeType: "connected_via_sg"}}
	svc := NewService(repo)

	for _, seed := range []string{"role", "vm"} {
		br, err := svc.BlastRadius(t.Context(), seed, 0)
		require.NoError(t, err)
		assert.Contains(t, br.LowerBound, "not modelled", seed)
		counts, err := svc.BlastRadiusAccounts(t.Context(), seed, 0)
		require.NoError(t, err)
		assert.Equal(t, br.LowerBound, counts.LowerBound, "the account summary agrees with the full walk for %s", seed)
	}
	br, err := svc.BlastRadius(t.Context(), "sg-vm", 0)
	require.NoError(t, err)
	assert.Empty(t, br.LowerBound, "no AWS identity in the walk: a full measurement")
	counts, err := svc.BlastRadiusAccounts(t.Context(), "sg-vm", 0)
	require.NoError(t, err)
	assert.Empty(t, counts.LowerBound)

	rec := blastRequest(NewHandler(svc, nil), "role", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		LowerBound       bool   `json:"lower_bound"`
		LowerBoundReason string `json:"lower_bound_reason"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.True(t, body.LowerBound)
	assert.Contains(t, body.LowerBoundReason, "sts:AssumeRole")
}
