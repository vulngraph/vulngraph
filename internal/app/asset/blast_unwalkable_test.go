package asset

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A seed the graph cannot walk out of has an unmeasured blast radius, never a
// measured zero; a walkable seed with no neighbour is a real zero.
func TestBlastRadius_UnwalkableSeedIsUnmeasured(t *testing.T) {
	cases := []struct {
		seedType  string
		unwalked  bool
		reasonHas string
	}{
		{"package", true, "a package has no blast radius of its own; its reach is that of the workloads running it"},
		{"elastic_ip", true, "Elastic IP"},
		{"subnet", true, "none of its relationships is a step an attacker can take"},
		{"cloud_account", true, "every resource in it"},
		{"iam_policy", true, "its reach is that of the users and roles holding it"},
		{"dns_zone", true, "a DNS zone has no blast radius of its own"},
		{"ec2_instance", false, ""},
		{"iam_role", false, ""},
	}
	for _, c := range cases {
		t.Run(c.seedType, func(t *testing.T) {
			repo := newFakeRepo()
			repo.assets["seed"] = Asset{ID: "seed", Type: c.seedType}
			svc := NewService(repo)

			br, err := svc.BlastRadius(t.Context(), "seed", 2)
			counts, accErr := svc.BlastRadiusAccounts(t.Context(), "seed", 2)
			if !c.unwalked {
				require.NoError(t, err)
				require.NoError(t, accErr)
				assert.Len(t, br.Assets, 1)
				assert.Zero(t, counts.Total)
				return
			}
			require.ErrorIs(t, err, ErrBlastUnwalkable)
			require.ErrorIs(t, accErr, ErrBlastUnwalkable)
			reason := BlastUnwalkableReason(err)
			assert.Contains(t, reason, c.reasonHas)
			// The reason is for a person: no snake_case type or edge name.
			assert.NotContains(t, reason, "_")
			assert.Contains(t, err.Error(), "unmeasured")
			// The seed is still returned: it carries the provenance.
			require.Len(t, br.Assets, 1)
			assert.Equal(t, "seed", br.Assets[0].ID)
		})
	}
}

// The AWS root user is an iam_user row, a walkable type, but no edge stands
// behind its authority: its walk is unmeasured, never "0 reachable", and no
// one can read its dependents from the graph either.
func TestBlastRadius_AccountRootIsUnmeasured(t *testing.T) {
	const root = "arn:aws:iam::123456789012:root"
	repo := newFakeRepo()
	repo.assets[root] = Asset{ID: root, Type: "iam_user", Region: "global", Metadata: map[string]string{"root": "true"}}
	svc := NewService(repo)

	br, err := svc.BlastRadius(t.Context(), root, 2)
	require.ErrorIs(t, err, ErrBlastUnwalkable)
	assert.Contains(t, BlastUnwalkableReason(err), "the root user holds every permission")
	assert.NotContains(t, BlastUnwalkableReason(err), "iam_user")
	require.Len(t, br.Assets, 1)

	_, err = svc.BlastRadiusAccounts(t.Context(), root, 2)
	require.ErrorIs(t, err, ErrBlastUnwalkable)

	assert.True(t, DependentsUnread(repo.assets[root]))
	assert.False(t, DependentsUnread(Asset{ID: "arn:aws:iam::123456789012:user/alice", Type: "iam_user"}))
}

// A pod reaches its cloud identity's data through its service account: pod →
// service account → role → secret is three hops, and a pod seed walks at its
// own depth (graphschema.BlastDepthFor), while a VM seed stays at two.
func TestBlastRadius_DepthIsTheSeedsOwn(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["pod"] = Asset{ID: "pod", Type: "k8s_pod"}
	repo.assets["sa"] = Asset{ID: "sa", Type: "k8s_service_account"}
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.assets["secret"] = Asset{ID: "secret", Type: "secretsmanager_secret"}
	repo.edges["pod"] = []Edge{{SrcID: "pod", SrcType: "k8s_pod", DstID: "sa", DstType: "k8s_service_account", EdgeType: "executes_as"}}
	repo.edges["sa"] = []Edge{{SrcID: "sa", SrcType: "k8s_service_account", DstID: "role", DstType: "iam_role", EdgeType: "executes_as"}}
	repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: "secret", DstType: "secretsmanager_secret", EdgeType: "accesses_secret"}}
	repo.assets["vm"] = Asset{ID: "vm", Type: "ec2_instance"}
	repo.edges["vm"] = []Edge{{SrcID: "vm", SrcType: "ec2_instance", DstID: "sa", DstType: "k8s_service_account", EdgeType: "executes_as"}}
	svc := NewService(repo)

	ids := func(br BlastRadius) []string {
		out := make([]string, 0, len(br.Assets))
		for _, a := range br.Assets {
			out = append(out, a.ID)
		}
		return out
	}
	pod, err := svc.BlastRadius(t.Context(), "pod", graphschema.BlastDepthBySeed)
	require.NoError(t, err)
	assert.Equal(t, graphschema.BlastDepthK8sWorkload, pod.MaxDepth)
	assert.ElementsMatch(t, []string{"pod", "sa", "role", "secret"}, ids(pod), "the IRSA data reach is counted")

	vm, err := svc.BlastRadius(t.Context(), "vm", graphschema.BlastDepthBySeed)
	require.NoError(t, err)
	assert.Equal(t, graphschema.BlastDepth, vm.MaxDepth)
	assert.ElementsMatch(t, []string{"vm", "sa", "role"}, ids(vm))

	counts, err := svc.BlastRadiusAccounts(t.Context(), "pod", graphschema.BlastDepthBySeed)
	require.NoError(t, err)
	assert.Equal(t, 3, counts.Total, "the account summary walks to the same depth")
}

// A walkable seed whose only reach is sentinels is unmeasured per instance:
// a role that reads every secret reaches secret:*, not "nothing".
func TestBlastRadius_OnlySentinelsIsUnmeasured(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: "secret:*", DstType: "secret_wildcard", EdgeType: "accesses_secret"}}
	svc := NewService(repo)
	br, err := svc.BlastRadius(t.Context(), "role", 0)
	require.ErrorIs(t, err, ErrBlastUnwalkable)
	assert.Contains(t, BlastUnwalkableReason(err), "connects only to placeholders")
	require.Len(t, br.Sentinels, 1)
	_, err = svc.BlastRadiusAccounts(t.Context(), "role", 0)
	require.ErrorIs(t, err, ErrBlastUnwalkable)

	repo.assets["lonely"] = Asset{ID: "lonely", Type: "iam_role"}
	lonely, err := svc.BlastRadius(t.Context(), "lonely", 0)
	require.NoError(t, err, "a walkable seed that reaches nothing is a measured 0")
	assert.Len(t, lonely.Assets, 1)
}

// The account summary classifies sentinels by the hydrated type, as the full
// walk does, not by the type an edge producer stamped on the endpoint.
func TestBlastRadiusAccounts_SentinelsByHydratedType(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.assets["all-secrets"] = Asset{ID: "all-secrets", Type: "secret_wildcard"}
	repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: "all-secrets", DstType: "secretsmanager_secret", EdgeType: "accesses_secret"}}
	svc := NewService(repo)
	_, fullErr := svc.BlastRadius(t.Context(), "role", 0)
	_, accErr := svc.BlastRadiusAccounts(t.Context(), "role", 0)
	require.ErrorIs(t, fullErr, ErrBlastUnwalkable)
	require.ErrorIs(t, accErr, ErrBlastUnwalkable, "the summary agrees with the full walk")
}

// defined_in is not an attacker step: a bucket declared in a repository does
// not reach the repository, so it stays unmeasured like one that is not.
func TestBlastRadius_DefinedInIsNotFollowed(t *testing.T) {
	for _, declared := range []bool{false, true} {
		repo := newFakeRepo()
		repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket"}
		repo.assets["repo"] = Asset{ID: "repo", Type: "github_repo"}
		if declared {
			repo.edges["bucket"] = []Edge{{SrcID: "bucket", SrcType: "s3_bucket", DstID: "repo", DstType: "github_repo", EdgeType: "defined_in"}}
		}
		_, err := NewService(repo).BlastRadius(t.Context(), "bucket", 0)
		require.ErrorIs(t, err, ErrBlastUnwalkable, "declared=%v", declared)
	}
	// A walk that arrives at a declared resource does not leave by defined_in.
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.assets["sec"] = Asset{ID: "sec", Type: "secretsmanager_secret"}
	repo.assets["repo"] = Asset{ID: "repo", Type: "github_repo"}
	repo.edges["role"] = []Edge{{SrcID: "role", SrcType: "iam_role", DstID: "sec", DstType: "secretsmanager_secret", EdgeType: "accesses_secret"}}
	repo.edges["sec"] = []Edge{{SrcID: "sec", SrcType: "secretsmanager_secret", DstID: "repo", DstType: "github_repo", EdgeType: "defined_in"}}
	br, err := NewService(repo).BlastRadius(t.Context(), "role", 2)
	require.NoError(t, err)
	assert.Len(t, br.Assets, 2, "role and its secret, not the secret's repository")
}

// A detection rule quoting a role's ARN is not a path out of the role: the
// structural walk the asset page used followed it into the repository and on
// to its workflows and packages ("at least 12 reachable"). A declaration is
// still followed there.
func TestBlastRadiusDir_IdentifierMentionIsNotFollowed(t *testing.T) {
	const role = "arn:aws:iam::111111111111:role/example"
	for _, tc := range []struct {
		name  string
		props map[string]string
		want  []string
	}{
		{"mention", map[string]string{"confidence": "low", "match": "identifier_mention", "path": "rules/example.yaml"}, []string{role}},
		{"declaration", map[string]string{"confidence": "high"}, []string{role, "acme/rules", "wf"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			repo.assets[role] = Asset{ID: role, Type: "iam_role"}
			repo.assets["acme/rules"] = Asset{ID: "acme/rules", Type: "github_repo"}
			repo.assets["wf"] = Asset{ID: "wf", Type: "github_workflow"}
			repo.addEdge(Edge{SrcID: role, SrcType: "iam_role", DstID: "acme/rules", DstType: "github_repo", EdgeType: "defined_in", Properties: tc.props})
			repo.addEdge(Edge{SrcID: "acme/rules", SrcType: "github_repo", DstID: "wf", DstType: "github_workflow", EdgeType: "has_workflow"})
			for _, dir := range []Direction{DirOut, DirBoth} {
				br, err := NewService(repo).BlastRadiusDir(t.Context(), role, 3, dir)
				require.NoError(t, err)
				ids := make([]string, 0, len(br.Assets))
				for _, a := range br.Assets {
					ids = append(ids, a.ID)
				}
				assert.ElementsMatch(t, tc.want, ids, "direction %v", dir)
			}
		})
	}
}

// The ClickHouse walk follows only the edges the engine walks
// (graphschema.BlastWalked), so an instance's VPC and subnet, which the engine
// never loads, are not counted on one page and missing on another.
func TestBlastRadius_UnwalkedEdgesAreNotFollowed(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["i-1"] = Asset{ID: "i-1", Type: "ec2_instance"}
	repo.assets["vpc-1"] = Asset{ID: "vpc-1", Type: "vpc"}
	repo.assets["sub-1"] = Asset{ID: "sub-1", Type: "subnet"}
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.edges["i-1"] = []Edge{
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "vpc-1", DstType: "vpc", EdgeType: "in_vpc"},
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "sub-1", DstType: "subnet", EdgeType: "in_subnet"},
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "role", DstType: "iam_role", EdgeType: "has_role"},
	}
	br, err := NewService(repo).BlastRadius(t.Context(), "i-1", 0)
	require.NoError(t, err)
	ids := make([]string, 0, len(br.Assets))
	for _, a := range br.Assets {
		ids = append(ids, a.ID)
	}
	assert.ElementsMatch(t, []string{"i-1", "role"}, ids)
}

// The ClickHouse edge read itself excludes the unwalked types, so it does not
// even fetch them.
func TestAttackDirectionTypes_OnlyWalkedEdges(t *testing.T) {
	out, in := attackDirectionTypes()
	for _, typ := range []string{"in_vpc", "in_subnet", "defined_in", "owns", "runs_package", "peered_with"} {
		assert.Contains(t, out, typ, "%s must not be followed outward", typ)
		assert.NotContains(t, in, typ, "%s must not be followed inward", typ)
	}
	assert.NotContains(t, out, "executes_as")
	assert.Contains(t, in, "sg_allows_from")
}

// Owning is not reaching: a walk that arrives at an account does not fan out
// along owns to every resource in it.
func TestBlastRadius_OwnsIsNotFollowed(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["ps"] = Asset{ID: "ps", Type: "sso_permission_set"}
	repo.assets["acct"] = Asset{ID: "acct", Type: "cloud_account"}
	repo.assets["i-1"] = Asset{ID: "i-1", Type: "ec2_instance"}
	repo.edges["ps"] = []Edge{{SrcID: "ps", SrcType: "sso_permission_set", DstID: "acct", DstType: "cloud_account", EdgeType: "grants_access_to"}}
	repo.edges["acct"] = []Edge{{SrcID: "acct", SrcType: "cloud_account", DstID: "i-1", DstType: "ec2_instance", EdgeType: "owns"}}
	br, err := NewService(repo).BlastRadius(t.Context(), "ps", 3)
	require.NoError(t, err)
	ids := make([]string, 0, len(br.Assets))
	for _, a := range br.Assets {
		ids = append(ids, a.ID)
	}
	assert.ElementsMatch(t, []string{"ps", "acct"}, ids)
}

// Structural walks (the graph view) are not gated: only the attacker-direction
// blast radius claims a reach.
func TestBlastRadiusDir_StructuralWalkOfUnwalkableSeedRuns(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["pkg"] = Asset{ID: "pkg", Type: "package"}
	repo.assets["img"] = Asset{ID: "img", Type: "container_image"}
	repo.link("img", "pkg", "runs_package")
	br, err := NewService(repo).BlastRadiusDir(t.Context(), "pkg", 2, DirIn)
	require.NoError(t, err)
	assert.Len(t, br.Assets, 2)
}

// Sentinel nodes (the wildcard secret, a data class, the internet) are
// concepts, not assets: they are listed apart and never counted.
func TestBlastRadius_SentinelsAreNotCounted(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role", AccountID: "a"}
	repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket", AccountID: "a"}
	repo.edges["role"] = []Edge{
		{SrcID: "role", SrcType: "iam_role", DstID: "secret:*", DstType: "secret_wildcard", EdgeType: "accesses_secret"},
		{SrcID: "role", SrcType: "iam_role", DstID: "bucket", DstType: "s3_bucket", EdgeType: "accesses"},
	}
	repo.edges["bucket"] = []Edge{
		{SrcID: "bucket", SrcType: "s3_bucket", DstID: "dataclass:credentials", DstType: "data_class", EdgeType: "contains_data"},
	}
	svc := NewService(repo)
	br, err := svc.BlastRadius(t.Context(), "role", 2)
	require.NoError(t, err)
	ids := make([]string, 0, len(br.Assets))
	for _, a := range br.Assets {
		ids = append(ids, a.ID)
	}
	assert.ElementsMatch(t, []string{"role", "bucket"}, ids)
	sentinels := make([]string, 0, len(br.Sentinels))
	for _, a := range br.Sentinels {
		sentinels = append(sentinels, a.ID)
	}
	assert.ElementsMatch(t, []string{"secret:*", "dataclass:credentials"}, sentinels)

	counts, err := svc.BlastRadiusAccounts(t.Context(), "role", 2)
	require.NoError(t, err)
	assert.Equal(t, 1, counts.Total, "the account summary counts what the full walk counts")
}
