package aws

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
)

func TestGitHubOIDCTrustPosture(t *testing.T) {
	const subKey = "token.actions.githubusercontent.com:sub"
	const audKey = "token.actions.githubusercontent.com:aud"
	tests := []struct {
		name, sub, effect, provider  string
		aud                          bool
		unscoped, repo, ref, missing bool
	}{
		{"branch", "repo:example-org/example-app:ref:refs/heads/main", "Allow", "token.actions.githubusercontent.com", true, false, false, false, false},
		{"environment", "repo:example-org/example-app:environment:production", "Allow", "token.actions.githubusercontent.com", true, false, false, false, false},
		{"any ref", "repo:example-org/example-app:*", "Allow", "token.actions.githubusercontent.com", true, false, false, true, false},
		{"repo wildcard", "repo:example-org/service-*:*", "Allow", "token.actions.githubusercontent.com", true, false, true, false, false},
		{"any repo", "repo:*", "Allow", "token.actions.githubusercontent.com", true, true, false, false, false},
		{"all subjects", "*", "Allow", "token.actions.githubusercontent.com", true, true, false, false, false},
		{"no subject", "", "Allow", "token.actions.githubusercontent.com", true, true, false, false, false},
		{"no audience", "repo:example-org/example-app:ref:refs/heads/main", "Allow", "token.actions.githubusercontent.com", false, false, false, false, true},
		{"deny", "*", "Deny", "token.actions.githubusercontent.com", false, false, false, false, false},
		{"other provider", "*", "Allow", "oidc.example.invalid", false, false, false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cond := map[string]any{}
			if tt.sub != "" {
				cond["StringLike"] = map[string]string{subKey: tt.sub}
			}
			if tt.aud {
				cond["StringEquals"] = map[string]string{audKey: "sts.amazonaws.com"}
			}
			doc, err := json.Marshal(map[string]any{"Statement": map[string]any{"Effect": tt.effect, "Action": "sts:AssumeRoleWithWebIdentity", "Principal": map[string]any{"Federated": "arn:aws:iam::111111111111:oidc-provider/" + tt.provider}, "Condition": cond}})
			require.NoError(t, err)
			meta := map[string]string{}
			stampGitHubOIDC(meta, ciem.InspectGitHubOIDCTrust(string(doc)))
			require.Equal(t, tt.unscoped, meta["github_oidc_unscoped_subject"] == "true")
			require.Equal(t, tt.repo, meta["github_oidc_wildcard_repo"] == "true")
			require.Equal(t, tt.ref, meta["github_oidc_wildcard_ref"] == "true")
			require.Equal(t, tt.missing, meta["github_oidc_missing_aud"] == "true")
			require.Contains(t, meta, "github_oidc_missing_aud")
		})
	}
	for _, doc := range []string{"", "{", `{ "Statement": [{"Effect":"Allow"}] }`, `{"Statement":null}`} {
		meta := map[string]string{}
		stampGitHubOIDC(meta, ciem.InspectGitHubOIDCTrust(doc))
		require.Empty(t, meta, doc)
	}
}

func TestGitHubOIDCTrustOperatorsAndStatements(t *testing.T) {
	docs := []struct {
		name, doc                string
		unscoped, repo, ref, aud bool
	}{
		{"literal wildcard is not a wildcard grant", `{"Statement":{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/example-app:*","token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}}`, false, false, false, false},
		{"not action allows web identity", `{"Statement":{"Effect":"Allow","NotAction":"sts:AssumeRole","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}}}`, true, false, false, true},
		{"not action excludes web identity", `{"Statement":{"Effect":"Allow","NotAction":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}}}`, false, false, false, false},
		{"other action", `{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}}}`, false, false, false, false},
		{"broad and narrow statements", `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/example-app:*"},"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}},{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/*:*","token.actions.githubusercontent.com:aud":"*"}}}]}`, false, true, true, true},
		{"excluded subjects", `{"Statement":{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},"Condition":{"StringNotLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/*"},"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}}`, true, false, false, false},
	}
	for _, tt := range docs {
		t.Run(tt.name, func(t *testing.T) {
			p := ciem.InspectGitHubOIDCTrust(tt.doc)
			require.True(t, p.Read)
			require.Equal(t, tt.unscoped, p.Unscoped)
			require.Equal(t, tt.repo, p.WildcardRepo)
			require.Equal(t, tt.ref, p.WildcardRef)
			require.Equal(t, tt.aud, p.MissingAudience)
		})
	}
}
