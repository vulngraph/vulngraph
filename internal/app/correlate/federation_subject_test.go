package correlate

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func githubIDTrustRole(id, operator, sub string) asset.Asset {
	doc := fmt.Sprintf(`{"Statement":{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity",
		"Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},
		"Condition":{%q:{"token.actions.githubusercontent.com:sub":%q,"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}}`, operator, sub)
	return asset.Asset{ID: "arn:aws:iam::111111111111:role/" + id, Type: "iam_role", Metadata: map[string]string{"trust_policy": doc}}
}

func githubRepoWithIDs(full, ownerID, id string) asset.Asset {
	meta := map[string]string{}
	if ownerID != "" {
		meta[asset.MetaGitHubOwnerID] = ownerID
	}
	if id != "" {
		meta[asset.MetaGitHubRepositoryID] = id
	}
	return asset.Asset{ID: full, Type: "github_repo", Metadata: meta}
}

// The live shape: 7 of 18 GitHub OIDC roles trusted subs in GitHub's
// immutable-identifier form (repo:org@<owner id>/name@<repository id>:...), or
// a customised claim set naming repository_owner_id and repository_id. The
// sub was cut at the first ':' and looked up as a full name, so
// "example-org@1001/deployer@2002" matched no repo and no FederatedAccess
// edge existed: a CI role that can apply production read as unreachable.
// Both forms resolve through the repository's immutable id; a repo whose
// recorded id differs is another repository, even under the same name.
func TestFederationTrust_ImmutableIdentifierSubjects(t *testing.T) {
	deployer := githubRepoWithIDs("example-org/deployer", "1001", "2002")
	other := githubRepoWithIDs("example-org/other", "1001", "3003")
	recreated := githubRepoWithIDs("example-org/recreated", "1001", "9999")
	legacy := githubRepoWithIDs("example-org/legacy", "", "") // listed before ids were collected
	graph := func(roles ...asset.Asset) Graph {
		return NewGraph(append(roles, deployer, other, recreated, legacy))
	}
	sources := func(roles ...asset.Asset) map[string]asset.Edge {
		out := map[string]asset.Edge{}
		for _, e := range (FederationTrust{}).Correlate(graph(roles...)) {
			out[e.SrcID+" -> "+e.DstID] = e
		}
		return out
	}
	edge := func(repo asset.Asset, role asset.Asset) string { return repo.ID + " -> " + role.ID }

	for _, tc := range []struct {
		name, operator, sub string
		want                []asset.Asset
		unverified          bool
	}{
		{"immutable form, exact", "StringEquals", "repo:example-org@1001/deployer@2002:environment:prod-apply", []asset.Asset{deployer}, false},
		{"immutable form, pattern", "StringLike", "repo:example-org@1001/deployer@2002:*", []asset.Asset{deployer}, false},
		{"claim set by id", "StringEquals", "repository_owner_id:1001:repository_id:2002:environment:prod", []asset.Asset{deployer}, false},
		{"repository_id alone", "StringLike", "repository_id:3003:*", []asset.Asset{other}, false},
		{"owner id only, every repo of the owner", "StringLike", "repository_owner_id:1001:*", []asset.Asset{deployer, other, recreated}, false},
		{"owner-wide immutable pattern", "StringLike", "repo:example-org@1001/*", []asset.Asset{deployer, other, recreated}, false},
		{"same name, another repository id", "StringEquals", "repo:example-org@1001/recreated@4004:ref:refs/heads/main", nil, false},
		{"id of a renamed repository", "StringEquals", "repo:example-org@1001/old-name@2002:ref:refs/heads/main", nil, false},
		{"ids not collected for the repo", "StringEquals", "repo:example-org@1001/legacy@5005:ref:refs/heads/main", []asset.Asset{legacy}, true},
		{"default form still resolves", "StringEquals", "repo:example-org/deployer:ref:refs/heads/main", []asset.Asset{deployer}, false},
		{"repository outside the inventory", "StringEquals", "repo:external-org@7777/tool@8888:environment:release", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := githubIDTrustRole("ci", tc.operator, tc.sub)
			got := sources(role)
			require.Len(t, got, len(tc.want), "%v", got)
			for _, repo := range tc.want {
				e, ok := got[edge(repo, role)]
				require.True(t, ok, "missing %s", repo.ID)
				require.Equal(t, EdgeFederatedAccess, e.EdgeType)
				if tc.unverified {
					require.Equal(t, confidenceMedium, e.Properties["confidence"], "an id the inventory cannot check is not an exact match")
				}
			}
		})
	}
}

func TestParseGitHubSubject(t *testing.T) {
	for _, tc := range []struct {
		sub  string
		want githubSubjectRef
	}{
		{"repo:org/name:ref:refs/heads/main", githubSubjectRef{full: "org/name"}},
		{"repo:org/name:pull_request", githubSubjectRef{full: "org/name"}},
		{"repo:org@1/name@2:environment:prod", githubSubjectRef{full: "org/name", ownerID: "1", id: "2"}},
		{"repository_owner_id:1:repository_id:2:environment:prod", githubSubjectRef{ownerID: "1", id: "2"}},
		{"repository_owner_id:1:repo:org/name:ref:refs/heads/main", githubSubjectRef{full: "org/name", ownerID: "1"}},
		{"*", githubSubjectRef{}},
	} {
		require.Equal(t, tc.want, parseGitHubSubject(tc.sub), tc.sub)
	}
}

// A Deny is credited against the tokens the Allow admits: an Allow and a Deny
// both in the default form remove the repo, though its ids are known, while a
// Deny in the default form leaves a repo the Allow admits in the immutable
// form assumable.
func TestFederationTrust_DenyCoversTheTokensTheAllowAdmits(t *testing.T) {
	deployer := githubRepoWithIDs("example-org/deployer", "1001", "2002")
	trust := func(allow, deny string) asset.Asset {
		doc := fmt.Sprintf(`{"Statement":[
			{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},
			 "Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":%q}}},
			{"Effect":"Deny","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},
			 "Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":%q}}}]}`, allow, deny)
		return asset.Asset{ID: "arn:aws:iam::111111111111:role/ci", Type: "iam_role", Metadata: map[string]string{"trust_policy": doc}}
	}
	edges := FederationTrust{}.Correlate(NewGraph([]asset.Asset{trust("repo:example-org/deployer:*", "repo:example-org/deployer:*"), deployer}))
	require.Empty(t, edges, "the Deny covers every token the Allow admits")

	edges = FederationTrust{}.Correlate(NewGraph([]asset.Asset{trust("repo:example-org@1001/*", "repo:example-org/deployer:*"), deployer}))
	require.Len(t, edges, 1, "the Allow admits immutable-form tokens the Deny does not cover")
}
