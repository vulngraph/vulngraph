package asset

import (
	"encoding/json"
	"net/http"
	"strings"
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

// The audit bug: an instance whose role reads every secret (an
// accesses_secret edge to the secret:* sentinel) read "at least 2", and the
// reason named only data-plane and assume grants. The sentinel stands in for
// every secret the grant reads and the count leaves it out, so the reason now
// names the wildcard grant first, on the full walk and the account summary
// alike; a walk without it does not mention it, and neither does an inward
// walk.
func TestBlastRadius_WildcardSecretGrantIsNamed(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role", Provider: ProviderAWS}
	repo.assets["vm"] = Asset{ID: "vm", Type: "ec2_instance", Provider: ProviderAWS}
	repo.assets["sg"] = Asset{ID: "sg", Type: "security_group", Provider: ProviderAWS}
	repo.assets["role-plain"] = Asset{ID: "role-plain", Type: "iam_role", Provider: ProviderAWS}
	repo.assets["sec"] = Asset{ID: "sec", Type: "secretsmanager_secret", Provider: ProviderAWS}
	repo.edges["vm"] = []Edge{
		{SrcID: "vm", SrcType: "ec2_instance", DstID: "role", DstType: "iam_role", EdgeType: "has_role"},
		{SrcID: "vm", SrcType: "ec2_instance", DstID: "sg", DstType: "security_group", EdgeType: "connected_via_sg"},
	}
	repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: graphschema.SecretWildcardNodeID,
		DstType: "secret_wildcard", EdgeType: "accesses_secret"}}
	repo.edges["role-plain"] = []Edge{{SrcID: "role-plain", SrcType: "iam_role", DstID: "sec", DstType: "secretsmanager_secret", EdgeType: "accesses_secret"}}
	svc := NewService(repo)

	br, err := svc.BlastRadius(t.Context(), "vm", 0)
	require.NoError(t, err)
	assert.Equal(t, 2, br.ReachableCount(), "the sentinel is not counted")
	assert.Equal(t, graphschema.WithSecretWildcard(graphschema.BlastLowerBoundNote), br.LowerBound)
	assert.True(t, strings.HasPrefix(br.LowerBound, "a grant it reaches covers every secret (secret:*)"), br.LowerBound)
	counts, err := svc.BlastRadiusAccounts(t.Context(), "vm", 0)
	require.NoError(t, err)
	assert.Equal(t, br.LowerBound, counts.LowerBound, "the account summary agrees with the full walk")

	plain, err := svc.BlastRadius(t.Context(), "role-plain", 0)
	require.NoError(t, err)
	assert.Equal(t, graphschema.BlastLowerBoundNote, plain.LowerBound, "no wildcard grant, no wildcard note")
	in, err := svc.BlastRadiusDir(t.Context(), "role", 0, DirIn)
	require.NoError(t, err)
	assert.NotContains(t, in.LowerBound, "secret:*", "what reaches the role says nothing of what it reads")

	assert.Equal(t, graphschema.BlastLowerBoundJoin(graphschema.BlastBudgetNote, graphschema.BlastSecretWildcardNote, graphschema.BlastIdentityAlsoNote),
		graphschema.BlastFloorReason(true, br.LowerBound),
		"a walk cut at its budget keeps the wildcard grant in its reason, the identity gap shortened")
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
	vmOut, err := svc.BlastRadiusDir(t.Context(), "vm", 0, DirOut)
	require.NoError(t, err)
	assert.Empty(t, vmOut.LowerBound, "a VM is no blast sink, so its structural walk is measured too")
}

// The structural walks from a seed the attacker walk calls unmeasured (a
// blast sink) are a floor in every direction, never a measured 0.
func TestBlastRadiusDir_SinkSeedIsAFloorEveryWay(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["secret"] = Asset{ID: "secret", Type: "secretsmanager_secret", Provider: "aws"}
	svc := NewService(repo)
	_, err := svc.BlastRadiusDir(t.Context(), "secret", 0, DirAttack)
	require.NotEmpty(t, BlastUnmeasuredReason(err), "the attacker walk does not measure a sink")
	for _, dir := range []Direction{DirOut, DirBoth} {
		br, err := svc.BlastRadiusDir(t.Context(), "secret", 0, dir)
		require.NoError(t, err)
		assert.Contains(t, br.LowerBound, graphschema.BlastSinkReason("secretsmanager_secret", "secret"), dir)
	}
	// A VPC only contains what it holds: every structural edge is recorded,
	// so its out walk is complete, never "at least".
	repo.assets["vpc-1"] = Asset{ID: "vpc-1", Type: "vpc", Provider: "aws"}
	br, err := svc.BlastRadiusDir(t.Context(), "vpc-1", 0, DirOut)
	require.NoError(t, err)
	assert.Empty(t, br.LowerBound)
}

// Nothing modelled reaching a cloud bucket is not "nobody reaches it": an
// identity policy can grant it without an edge. A repository's ways in are
// all modelled.
func TestBlastRadius_InwardWalkOfACloudResourceIsALowerBound(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket", Provider: "aws"}
	repo.assets["org/app"] = Asset{ID: "org/app", Type: "github_repo", Provider: "github"}
	svc := NewService(repo)

	br, err := svc.BlastRadiusDir(t.Context(), "bucket", 0, DirIn)
	require.NoError(t, err)
	assert.Equal(t, graphschema.BlastInwardNote, br.LowerBound)
	br, err = svc.BlastRadiusDir(t.Context(), "bucket", 0, DirBoth)
	require.NoError(t, err)
	assert.Contains(t, br.LowerBound, graphschema.BlastInwardNote)
	br, err = svc.BlastRadiusDir(t.Context(), "bucket", 0, DirOut)
	require.NoError(t, err)
	assert.Equal(t, graphschema.BlastSinkReason("s3_bucket", "bucket"), br.LowerBound,
		"outward, what a bucket's contents unlock is unmeasured, as the attacker walk says")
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
