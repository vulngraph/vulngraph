package ciem

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGitHubSubjectScopes(t *testing.T) {
	cases := map[int][]string{
		3: {"*", "**", "*:*", "*/*", "?*", "repo:*", "repo:*:*", "repo:*/*:*", "repo:*/*", "repo:org*/*:*", "repository:*", "job_workflow_ref:*", "repository_owner:*:*", "repository_owner_id:*:*", "repository_id:*", "ref:refs/heads/main"},
		2: {"repo:my-org/*", "repo:my-org/*:*", "repo:my-org/prefix-*:*", "repository_owner:my-org:*", "repository_owner_id:12345:*", "repository:my-org/*"},
		1: {"repo:org/app:*", "repo:org/app:**", "repo:org/app:ref:refs/heads/*", "repo:org/app:ref:*", "repo:org/app:environment:*", "repo:org@111/app@222:*", "repository:org/app:*", "repository_id:222:*"},
		0: {"repo:org/app:ref:refs/heads/main", "repo:org/app:environment:prod", "repository_id:222:ref:refs/heads/main"},
	}
	for want, patterns := range cases {
		for _, pattern := range patterns {
			t.Run(pattern, func(t *testing.T) { require.Equal(t, want, githubSubjectScope(pattern)) })
		}
	}
}

func TestGitHubOIDCDeniesAndOperators(t *testing.T) {
	const provider = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
	const sub = "token.actions.githubusercontent.com:sub"
	allow := func(condition any) map[string]any {
		return map[string]any{"Effect": "Allow", "Principal": map[string]any{"Federated": provider}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": condition}
	}
	deny := func(principalKey string, principal, action, condition any) map[string]any {
		return map[string]any{"Effect": "Deny", principalKey: principal, "Action": action, "Condition": condition}
	}
	cases := []struct {
		name                string
		statements          []map[string]any
		unscoped, repo, ref bool
	}{
		{"negative like", []map[string]any{allow(map[string]any{"StringNotLike": map[string]any{sub: "repo:org/*"}})}, true, false, false},
		{"negative equals", []map[string]any{allow(map[string]any{"StringNotEquals": map[string]any{sub: "repo:org/app:ref:main"}})}, true, false, false},
		{"literal equals wildcard", []map[string]any{allow(map[string]any{"StringEquals": map[string]any{sub: "*"}})}, false, false, false},
		{"arn not a string operator", []map[string]any{allow(map[string]any{"ArnEquals": map[string]any{sub: "repo:org/app:*"}})}, true, false, false},
		{"null condition", []map[string]any{allow(nil)}, true, false, false},
		{"unconditional deny", []map[string]any{allow(nil), deny("Principal", "*", "sts:AssumeRoleWithWebIdentity", nil)}, false, false, false},
		{"deny other action", []map[string]any{allow(nil), deny("Principal", "*", "sts:AssumeRole", nil)}, true, false, false},
		{"deny not principal exempt", []map[string]any{allow(nil), deny("NotPrincipal", map[string]any{"Federated": provider}, "sts:AssumeRoleWithWebIdentity", nil)}, true, false, false},
		{"deny not principal string exempt", []map[string]any{allow(nil), deny("NotPrincipal", provider, "sts:AssumeRoleWithWebIdentity", nil)}, true, false, false},
		{"deny not principal reaches", []map[string]any{allow(nil), deny("NotPrincipal", map[string]any{"Federated": "arn:aws:iam::111111111111:oidc-provider/other"}, "sts:AssumeRoleWithWebIdentity", nil)}, false, false, false},
		{"confining deny like", []map[string]any{allow(nil), deny("Principal", "*", "sts:AssumeRoleWithWebIdentity", map[string]any{"StringNotLike": map[string]any{sub: "repo:org/*:*"}})}, false, true, false},
		{"confining deny ref", []map[string]any{allow(nil), deny("Principal", "*", "sts:AssumeRoleWithWebIdentity", map[string]any{"StringNotLike": map[string]any{sub: "repo:org/app:*"}})}, false, false, true},
		{"confining deny equals", []map[string]any{allow(nil), deny("Principal", "*", "sts:AssumeRoleWithWebIdentity", map[string]any{"StringNotEquals": map[string]any{sub: "repo:org/app:ref:main"}})}, false, false, false},
		{"deny second predicate is not confining", []map[string]any{allow(nil), deny("Principal", "*", "sts:AssumeRoleWithWebIdentity", map[string]any{"StringNotLike": map[string]any{sub: "repo:org/*", "aws:SourceIp": "1.2.3.4"}})}, true, false, false},
		{"multiple allowed subjects", []map[string]any{allow(map[string]any{"StringLike": map[string]any{sub: []string{"repo:org/app:*", "repo:*/*:*"}}})}, true, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := json.Marshal(map[string]any{"Statement": tc.statements})
			require.NoError(t, err)
			p := InspectGitHubOIDCTrust(string(doc))
			require.True(t, p.Read)
			require.Equal(t, tc.unscoped, p.Unscoped)
			require.Equal(t, tc.repo, p.WildcardRepo)
			require.Equal(t, tc.ref, p.WildcardRef)
		})
	}
}
