package asset

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A role's walk reaches only what has an edge: a role with s3:* on a bucket
// and an assume grant into an uninventoried account reads one secret. That is a
// floor, and the walk says so, as does every walk that holds the role; a walk
// with no AWS identity in it is a full measurement.
func TestBlastRadius_AWSIdentityIsALowerBound(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role", Provider: ProviderAWS}
	repo.assets["sec"] = Asset{ID: "sec", Type: "secretsmanager_secret", Provider: ProviderAWS}
	repo.assets["vm"] = Asset{ID: "vm", Type: "ec2_instance", Provider: ProviderAWS}
	repo.assets["sg-vm"] = Asset{ID: "sg-vm", Type: "ec2_instance", Provider: ProviderAWS}
	repo.assets["peer"] = Asset{ID: "peer", Type: "ec2_instance", Provider: ProviderAWS}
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

// A role whose grants have no edge at all walks nothing, and that empty walk
// is a floor of 0, not "reaches no other asset": its kms:Decrypt or wildcard
// sts:AssumeRole are what the walk cannot see. The account summary the score
// reads says the same, and an inward walk asks a different question.
func TestBlastRadius_EmptyWalkFromAnAWSIdentityIsAFloor(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.assets["vm"] = Asset{ID: "vm", Type: "ec2_instance"}
	svc := NewService(repo)

	br, err := svc.BlastRadius(t.Context(), "role", 0)
	require.NoError(t, err)
	require.Len(t, br.Assets, 1, "the walk reaches nothing modelled")
	assert.Contains(t, br.LowerBound, "sts:AssumeRole", "an empty walk from a role is a floor")
	counts, err := svc.BlastRadiusAccounts(t.Context(), "role", 0)
	require.NoError(t, err)
	assert.Equal(t, counts.LowerBound, br.LowerBound, "the full walk and the account summary agree on the floor")

	out, err := svc.BlastRadiusDir(t.Context(), "role", 0, DirOut)
	require.NoError(t, err)
	assert.NotEmpty(t, out.LowerBound)
	in, err := svc.BlastRadiusDir(t.Context(), "role", 0, DirIn)
	require.NoError(t, err)
	assert.Empty(t, in.LowerBound, "inward, unmodelled grants are not what is asked")

	vm, err := svc.BlastRadius(t.Context(), "vm", 0)
	require.NoError(t, err)
	assert.Empty(t, vm.LowerBound, "a VM that reaches nothing is a measured zero")
}

// Nothing modelled reaching a cloud bucket is not "nobody reaches it": an
// identity policy can grant it without an edge. A repository's ways in are
// all modelled.
func TestBlastRadius_InwardWalkOfACloudResourceIsALowerBound(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket", Provider: "aws"}
	repo.assets["org/app"] = Asset{ID: "org/app", Type: "github_repo", Provider: "github"}
	svc := NewService(repo)

	for _, dir := range []Direction{DirIn, DirBoth} {
		br, err := svc.BlastRadiusDir(t.Context(), "bucket", 0, dir)
		require.NoError(t, err)
		assert.Equal(t, graphschema.BlastInwardNote, br.LowerBound, dir)
	}
	br, err := svc.BlastRadiusDir(t.Context(), "bucket", 0, DirOut)
	require.NoError(t, err)
	assert.Empty(t, br.LowerBound, "outward, a bucket holds no identity")
	br, err = svc.BlastRadiusDir(t.Context(), "org/app", 0, DirIn)
	require.NoError(t, err)
	assert.Empty(t, br.LowerBound)

	rec := blastRequest(NewHandler(svc, nil), "bucket", "?direction=in")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"lower_bound":true`)
}

// The count the asset page shows is the server's: the internet sentinel and the
// seed are drawn but never counted, so the page and MCP's blast_radius agree.
func TestReachableCount(t *testing.T) {
	br := BlastRadius{
		SeedID:    "sg-0example",
		Assets:    []Asset{{ID: "sg-0example"}, {ID: "i-0example"}, {ID: "arn:aws:iam::111111111111:role/example"}},
		Sentinels: []Asset{{ID: "internet"}},
	}
	assert.Equal(t, 2, br.ReachableCount())
	assert.Zero(t, BlastRadius{SeedID: "x", Assets: []Asset{{ID: "x"}}}.ReachableCount())
}
