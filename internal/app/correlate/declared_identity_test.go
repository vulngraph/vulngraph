package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
)

func declaredIdentity(repo, path, kind, value string) asset.Asset {
	return asset.Asset{
		ID:   "declared_cloud_identity:" + repo + ":" + path + ":" + value,
		Type: "declared_cloud_identity",
		Name: value,
		Metadata: map[string]string{
			"repo": repo, "path": path, "kind": kind, "value": value,
		},
	}
}

// TestDeclaredIdentityKindsMatchCollector pins the hand-copied contract. correlate
// does not import internal/collect (the convention tf_ownership follows), so the
// kind strings are restated here — this fails if either side renames one,
// instead of the rule silently matching nothing.
func TestDeclaredIdentityKindsMatchCollector(t *testing.T) {
	require.Equal(t, iac.IdentityIamRole, kindIamRole)
	require.Equal(t, iac.IdentityIamUser, kindIamUser)
	require.Equal(t, iac.IdentityGCPSA, kindGCPSA)
	require.Equal(t, iac.IdentityGitHubOIDC, kindGitHubOIDC)
	require.Equal(t, iac.IdentityAccessKey, kindAccessKey)
}

// Whichever repo's text names a live identity gets an edge. One rule, no
// per-tool parser and no pinned repo — the identifier is the join. The harvest
// cannot tell a definition from a mention, so the edge says mention.
func TestDeclaredIdentityOwnership_JoinsAnyRepoAnyTool(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/messaging-api"
	const saID = "serviceAccount:app-publisher@example-project.iam.gserviceaccount.com"

	g := NewGraph([]asset.Asset{
		{ID: roleARN, Type: "iam_role", Name: "messaging-api"},
		{ID: saID, Type: "gcp_service_account", Name: "app-publisher@example-project.iam.gserviceaccount.com"},
		{ID: "example-corp/iam-config", Type: "github_repo"},
		{ID: "example-corp/infra-terraform", Type: "github_repo"},
		// Raw IAM policy JSON in one org…
		declaredIdentity("example-corp/iam-config", "policies/x.json", kindIamRole, roleARN),
		// …and a Terraform repo in another, whose state we cannot even read (GCS).
		declaredIdentity("example-corp/infra-terraform", "gcp/example-project/iam.tf", kindGCPSA, saID),
	})

	edges := DeclaredIdentityOwnership{}.Correlate(g)
	require.Len(t, edges, 2)

	byDst := map[string]asset.Edge{}
	for _, e := range edges {
		require.Equal(t, EdgeMentionedIn, e.EdgeType, "a mention is never a defined_in")
		require.Equal(t, "low", e.Properties["confidence"], "an exact identifier, but only a mention of it")
		require.Equal(t, "identifier_mention", e.Properties["match"])
		require.Equal(t, "1", e.Properties["referencing_repos"])
		require.Equal(t, "identifier_harvest", e.Properties["provenance"])
		byDst[e.DstID] = e
	}
	require.Equal(t, roleARN, byDst["example-corp/iam-config"].SrcID)
	require.Equal(t, "policies/x.json", byDst["example-corp/iam-config"].Properties["path"])
	require.Equal(t, saID, byDst["example-corp/infra-terraform"].SrcID)
}

// An identity nobody collected is skipped, never guessed at: no live node means
// either the account is not monitored or the reference is stale, and inventing an
// edge to a nonexistent node is how topology gets fabricated.
func TestDeclaredIdentityOwnership_SkipsUnknownIdentities(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "example-corp/iam-config", Type: "github_repo"},
		declaredIdentity("example-corp/iam-config", "policies/x.json", kindIamRole,
			"arn:aws:iam::999999999999:role/not-collected"),
	})
	require.Empty(t, DeclaredIdentityOwnership{}.Correlate(g))
}

// The federation half: a trust policy naming an OIDC subject grants THAT repo's CI
// the role the same file defines. This is the authoritative IAM-side version of
// the workflow-file heuristic — an IAM-config repo can hold hundreds of these.
func TestDeclaredIdentityOwnership_TrustPolicyGrantsSubjectRepo(t *testing.T) {
	const roleARN = "arn:aws:iam::555555555555:role/orders-api-build"
	g := NewGraph([]asset.Asset{
		{ID: roleARN, Type: "iam_role", Name: "orders-api-build"},
		{ID: "example-corp/iam-config", Type: "github_repo"},
		{ID: "example-corp/orders-api", Type: "github_repo"},
		declaredIdentity("example-corp/iam-config", "roles/orders-api-build.json", kindIamRole, roleARN),
		declaredIdentity("example-corp/iam-config", "roles/orders-api-build.json", kindGitHubOIDC, "example-corp/orders-api"),
	})

	var fed []asset.Edge
	for _, e := range (DeclaredIdentityOwnership{}).Correlate(g) {
		if e.EdgeType == EdgeFederatedAccess {
			fed = append(fed, e)
		}
	}
	require.Len(t, fed, 1)
	require.Equal(t, "example-corp/orders-api", fed[0].SrcID, "the app repo whose CI may assume the role")
	require.Equal(t, roleARN, fed[0].DstID)
	require.Equal(t, "iac_trust_policy", fed[0].Properties["provenance"])
	require.Equal(t, "medium", fed[0].Properties["confidence"],
		"the harvest records the file a subject sits in, not the role block")
	require.Equal(t, "inferred_same_file", fed[0].Properties["pairing"])
	require.Equal(t, "example-corp/iam-config", fed[0].Properties["declared_in"], "which repo defines the grant")
}

// A subject with no role in the same file has no target to point at, and a
// subject naming a repo we do not collect cannot be an edge source.
func TestDeclaredIdentityOwnership_OIDCNeedsBothEnds(t *testing.T) {
	const roleARN = "arn:aws:iam::555555555555:role/r"

	noRole := NewGraph([]asset.Asset{
		{ID: "example-corp/iam-config", Type: "github_repo"},
		{ID: "example-corp/orders-api", Type: "github_repo"},
		declaredIdentity("example-corp/iam-config", "docs/README.md", kindGitHubOIDC, "example-corp/orders-api"),
	})
	require.Empty(t, DeclaredIdentityOwnership{}.Correlate(noRole))

	unknownRepo := NewGraph([]asset.Asset{
		{ID: roleARN, Type: "iam_role"},
		{ID: "example-corp/iam-config", Type: "github_repo"},
		declaredIdentity("example-corp/iam-config", "roles/x.json", kindIamRole, roleARN),
		declaredIdentity("example-corp/iam-config", "roles/x.json", kindGitHubOIDC, "example-corp/never-collected"),
	})
	for _, e := range (DeclaredIdentityOwnership{}).Correlate(unknownRepo) {
		require.NotEqual(t, EdgeFederatedAccess, e.EdgeType)
	}
}

// Two files naming the same role must not produce duplicate ownership edges.
func TestDeclaredIdentityOwnership_DedupesEdges(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/app"
	g := NewGraph([]asset.Asset{
		{ID: roleARN, Type: "iam_role"},
		{ID: "org/repo", Type: "github_repo"},
		declaredIdentity("org/repo", "a.tf", kindIamRole, roleARN),
		declaredIdentity("org/repo", "b.tf", kindIamRole, roleARN),
	})
	require.Len(t, DeclaredIdentityOwnership{}.Correlate(g), 1)
}

// Thirty repos that reference role/deploy do not each define it. Every mention
// is low confidence and carries how many repos share it; two files in one repo
// count once.
func TestDeclaredIdentityOwnership_MentionsAreNotDefinitions(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/deploy"
	assets := []asset.Asset{{ID: roleARN, Type: "iam_role"}}
	for _, repo := range []string{"org/app-a", "org/app-b", "org/infra"} {
		assets = append(assets,
			asset.Asset{ID: repo, Type: "github_repo"},
			declaredIdentity(repo, ".github/workflows/deploy.yml", kindIamRole, roleARN))
	}
	assets = append(assets, declaredIdentity("org/infra", "iam/deploy.tf", kindIamRole, roleARN))

	edges := DeclaredIdentityOwnership{}.Correlate(NewGraph(assets))
	require.Len(t, edges, 3)
	for _, e := range edges {
		require.Equal(t, EdgeMentionedIn, e.EdgeType)
		require.Equal(t, "low", e.Properties["confidence"], e.DstID)
		require.Equal(t, "3", e.Properties["referencing_repos"], e.DstID)
	}
}

// A definition Terraform state proves is the only defined_in: the text
// mention of the same identity in the same repo is a mentioned_in beside it,
// never a second ownership claim.
func TestDeclaredIdentityOwnership_TerraformStateDefinitionWins(t *testing.T) {
	const roleARN = "arn:aws:iam::123456789012:role/deploy"
	g := NewGraph([]asset.Asset{
		{ID: roleARN, Type: "iam_role"},
		{ID: "org/infra", Type: "github_repo"},
		declaredIdentity("org/infra", "iam/deploy.tf", kindIamRole, roleARN),
		{ID: "declared_tf_resource:org/infra:aws_iam_role.deploy", Type: "declared_tf_resource",
			Metadata: map[string]string{"repo": "org/infra", "target_arn": roleARN, "address": "aws_iam_role.deploy"}},
	})
	edges := dedupe(append(DeclaredIdentityOwnership{}.Correlate(g), TFOwnership{}.Correlate(g)...))
	var defined, mentioned []asset.Edge
	for _, e := range edges {
		switch e.EdgeType {
		case EdgeDefinedIn:
			defined = append(defined, e)
		case EdgeMentionedIn:
			mentioned = append(mentioned, e)
		}
	}
	require.Len(t, defined, 1)
	require.Equal(t, "tf_ownership", defined[0].Properties["rule"])
	require.Equal(t, "high", defined[0].Properties["confidence"])
	require.Len(t, mentioned, 1)
}

// A repo holding a working key pair for a live user is joined on the key's
// public id: the user's blast radius becomes the repo's. A revoked key, an
// unknown id, or a repo outside the view yields nothing.
func TestDeclaredIdentityOwnership_AccessKeyExposure(t *testing.T) {
	const userARN = "arn:aws:iam::123456789012:user/deployer"
	g := NewGraph([]asset.Asset{
		{ID: userARN, Type: "iam_user", Name: "deployer", Metadata: map[string]string{"access_key_ids": "AKIAAAAAAAAAAAAAAAAA,AKIABBBBBBBBBBBBBBBB"}},
		{ID: "example-corp/api", Type: "github_repo"},
		declaredIdentity("example-corp/api", ".gitlab-ci.yml", kindAccessKey, "AKIABBBBBBBBBBBBBBBB"),
		declaredIdentity("example-corp/api", "old.yml", kindAccessKey, "AKIACCCCCCCCCCCCCCCC"),
		declaredIdentity("example-corp/missing", "ci.yml", kindAccessKey, "AKIAAAAAAAAAAAAAAAAA"),
	})
	edges := DeclaredIdentityOwnership{}.Correlate(g)
	require.Len(t, edges, 1)
	e := edges[0]
	require.Equal(t, EdgeKeyExposedIn, e.EdgeType)
	require.Equal(t, userARN, e.SrcID)
	require.Equal(t, "example-corp/api", e.DstID)
	require.Equal(t, ".gitlab-ci.yml", e.Properties["path"])
}
