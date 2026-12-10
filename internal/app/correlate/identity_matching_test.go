package correlate

import (
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func githubTrustRole(id, condition string) asset.Asset {
	doc := `{"Statement":{"Effect":"Allow",` +
		`"Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},` +
		`"Action":"sts:AssumeRoleWithWebIdentity"` + condition + `}}`
	return asset.Asset{ID: id, Type: "iam_role",
		Metadata: map[string]string{"policies": `[{"type":"trust","document":` + strconv.Quote(doc) + `}]`}}
}

func federatedRepos(g Graph) []string {
	var out []string
	for _, e := range (FederationTrust{}).Correlate(g) {
		out = append(out, e.SrcID)
	}
	sort.Strings(out)
	return out
}

func TestFederationTrust_SubjectMatching(t *testing.T) {
	repos := []asset.Asset{
		{ID: "acme/infra", Type: "github_repo"},
		{ID: "acme/api", Type: "github_repo"},
		{ID: "otherorg/infra", Type: "github_repo"},
		{ID: "acme-labs/tool", Type: "github_repo"},
	}
	cases := []struct {
		name      string
		condition string
		want      []string
	}{
		{"exact subject needs the full owner/name",
			`,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:otherorg/infra:ref:refs/heads/main"}}`,
			[]string{"otherorg/infra"}},
		{"unknown full name does not fall back to the short name",
			`,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:stranger/infra:ref:refs/heads/main"}}`,
			nil},
		{"org wildcard matches every repo of that org only",
			`,"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*:ref:refs/heads/main"}}`,
			[]string{"acme/api", "acme/infra"}},
		{"leading wildcard can span the org",
			`,"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme*"}}`,
			[]string{"acme-labs/tool", "acme/api", "acme/infra"}},
		// IAM's * also matches ":" and "/", so "repo:*/infra" is satisfied by
		// "repo:acme/api:ref:refs/heads/x/infra" — anyone who can push a branch
		// named x/infra to any repo can assume the role. The loose pattern
		// really is that broad, and is reported as such.
		{"a star before the name is as broad as IAM makes it",
			`,"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:*/infra"}}`,
			[]string{"acme-labs/tool", "acme/api", "acme/infra", "otherorg/infra"}},
		// AWS compares a StringEquals value literally, so these name a sub
		// containing a star character, which GitHub never issues.
		{"a star in the repo under StringEquals matches nothing",
			`,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}`,
			nil},
		{"a star in the ref under StringEquals matches nothing",
			`,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/api:*"}}`,
			nil},
		{"a qualified StringLike is still a pattern",
			`,"Condition":{"ForAnyValue:StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*:ref:refs/heads/main"}}`,
			[]string{"acme/api", "acme/infra"}},
		// Conditions of one statement are ANDed: only a sub that satisfies both.
		{"a literal and a pattern on sub admit only what satisfies both",
			`,"Condition":{` +
				`"StringEquals":{"token.actions.githubusercontent.com:sub":["repo:acme/api:ref:refs/heads/main","repo:acme/infra:ref:refs/heads/main"]},` +
				`"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/api:*"}}`,
			[]string{"acme/api"}},
		{"two patterns on sub admit only repos both can match",
			`,"Condition":{` +
				`"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"},` +
				`"StringLikeIfExists":{"token.actions.githubusercontent.com:sub":"repo:acme/a*"}}`,
			[]string{"acme/api"}},
		{"no sub condition trusts every repo",
			`,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}`,
			[]string{"acme-labs/tool", "acme/api", "acme/infra", "otherorg/infra"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := NewGraph(append([]asset.Asset{githubTrustRole("arn:aws:iam::1:role/ci", tc.condition)}, repos...))
			require.Equal(t, tc.want, federatedRepos(g))
		})
	}
}

// Two pattern conditions are checked one at a time, which cannot prove a single
// token satisfies both, so that edge says it is approximate. A repo an exact
// statement also admits keeps the exact edge.
func TestFederationTrust_TwoPatternConditionsAreMediumConfidence(t *testing.T) {
	const twoPatterns = `{"Effect":"Allow",` +
		`"Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},` +
		`"Condition":{` +
		`"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"},` +
		`"StringLikeIfExists":{"token.actions.githubusercontent.com:sub":"repo:*:ref:refs/heads/main"}}}`
	const exact = `{"Effect":"Allow",` +
		`"Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},` +
		`"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/api:ref:refs/heads/main"}}}`
	doc := `{"Statement":[` + twoPatterns + `,` + exact + `]}`
	role := asset.Asset{ID: "arn:aws:iam::1:role/ci", Type: "iam_role", Metadata: map[string]string{"trust_policy": doc}}
	g := NewGraph([]asset.Asset{role, {ID: "acme/api", Type: "github_repo"}, {ID: "acme/infra", Type: "github_repo"}})

	confidence := map[string]string{}
	for _, e := range (FederationTrust{}).Correlate(g) {
		confidence[e.SrcID] = e.Properties["confidence"]
	}
	require.Equal(t, map[string]string{"acme/api": "", "acme/infra": confidenceMedium}, confidence)
}

func TestGitHubSubjectMatchesRepo(t *testing.T) {
	require.True(t, githubSubjectMatchesRepo("repo:Acme/API:ref:refs/heads/main", "acme/api"))
	require.True(t, githubSubjectMatchesRepo("*", "acme/api"))
	require.True(t, githubSubjectMatchesRepo("repo:acme/a?i:*", "acme/api"))
	require.False(t, githubSubjectMatchesRepo("repo:acme/api-*", "acme/api"))
	require.False(t, githubSubjectMatchesRepo("repo:acme/api:*", "acme/api2"))
	require.False(t, githubSubjectMatchesRepo("org/acme/api", "acme/api"))
}

func TestDeclaredIdentityOwnership_OIDCPairsOnlyTheFilesOwnRole(t *testing.T) {
	const (
		roleA = "arn:aws:iam::1:role/app-a"
		roleB = "arn:aws:iam::1:role/other"
	)
	base := []asset.Asset{
		{ID: roleA, Type: "iam_role", Name: "app-a"},
		{ID: roleB, Type: "iam_role", Name: "other"},
		{ID: "acme/iam", Type: "github_repo"},
		{ID: "acme/app", Type: "github_repo"},
	}
	fedDsts := func(extra ...asset.Asset) []string {
		var out []string
		for _, e := range (DeclaredIdentityOwnership{}).Correlate(NewGraph(append(append([]asset.Asset{}, base...), extra...))) {
			if e.EdgeType == EdgeFederatedAccess {
				out = append(out, e.DstID)
			}
		}
		return out
	}

	require.Empty(t, fedDsts(
		declaredIdentity("acme/iam", "main.tf", kindIamRole, roleA),
		declaredIdentity("acme/iam", "main.tf", kindIamRole, roleB),
		declaredIdentity("acme/iam", "main.tf", kindGitHubOIDC, "acme/app"),
	), "a subject in a file naming two roles cannot be attributed to either")

	require.Equal(t, []string{roleA}, fedDsts(
		declaredIdentity("acme/iam", "roles/a.json", kindIamRole, roleA),
		declaredIdentity("acme/iam", "roles/a.json", kindGitHubOIDC, "acme/app"),
	), "a subject in a file naming exactly one role is that role's trust grant")
}

func TestHumanIdentityFederation_NoOwnershipFromEmailLocalPart(t *testing.T) {
	g := NewGraph([]asset.Asset{
		{ID: "human:alice", Type: "human_identity", Domain: "alice@example.com"},
		{ID: "someorg/alice", Type: "github_repo"},
	})
	require.Empty(t, HumanIdentityFederation{}.Correlate(g))
}

// A trust sub under a negated operator names the person kept OUT; it must not
// link that person to the role.
func TestExtractOIDCSubs_NegatedSubIsNotASubject(t *testing.T) {
	doc := `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},
		"Condition":{"StringNotEquals":{"accounts.google.com:sub":"alice@example.com"},
		"StringEquals":{"accounts.google.com:sub":"bob@example.com"}}}]}`
	policies, err := json.Marshal([]map[string]string{{"type": "trust", "document": doc}})
	require.NoError(t, err)

	require.Equal(t, []string{"bob@example.com"},
		extractOIDCSubs(asset.Asset{Type: "iam_role", Metadata: map[string]string{"policies": string(policies)}}))
}

// A token always carries sub, so StringEqualsIfExists names the subject as
// StringEquals does.
func TestExtractOIDCSubs_IfExistsSubIsASubject(t *testing.T) {
	doc := `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},
		"Condition":{"StringEqualsIfExists":{"accounts.google.com:sub":"carol@example.com"}}}]}`
	policies, err := json.Marshal([]map[string]string{{"type": "trust", "document": doc}})
	require.NoError(t, err)

	require.Equal(t, []string{"carol@example.com"},
		extractOIDCSubs(asset.Asset{Type: "iam_role", Metadata: map[string]string{"policies": string(policies)}}))
}

// A Deny's sub names who is refused, and a role with one trust statement
// stores it as a single object rather than an array.
func TestExtractOIDCSubs_EffectAndStatementShape(t *testing.T) {
	const allow = `{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},` +
		`"Condition":{"StringEquals":{"accounts.google.com:sub":"dana@example.com"}}}`
	const deny = `{"Effect":"Deny","Principal":{"Federated":"accounts.google.com"},` +
		`"Condition":{"StringEquals":{"accounts.google.com:sub":"erin@example.com"}}}`
	tests := []struct {
		name string
		doc  string
		want []string
	}{
		{"a Deny's sub is not a subject", `{"Statement":[` + allow + `,` + deny + `]}`, []string{"dana@example.com"}},
		{"a Deny alone admits nobody", `{"Statement":[` + deny + `]}`, nil},
		{"single-object Statement", `{"Statement":` + allow + `}`, []string{"dana@example.com"}},
		{"percent-encoded document", url.PathEscape(`{"Statement":` + allow + `}`), []string{"dana@example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			role := asset.Asset{Type: "iam_role", Metadata: map[string]string{"trust_policy": tt.doc}}
			require.Equal(t, tt.want, extractOIDCSubs(role))
		})
	}
}

// Two identities can share an email (one per IdP); which one a role's sub
// links to must not depend on the order the view returns them in.
func TestHumanByEmail_IsIndependentOfViewOrder(t *testing.T) {
	okta := asset.Asset{ID: "okta:user/1", Type: "human_identity", Domain: "Dana@example.com"}
	google := asset.Asset{ID: "google:user/9", Type: "human_identity", Domain: "dana@example.com"}
	for _, view := range [][]asset.Asset{{okta, google}, {google, okta}} {
		got, ok := NewGraph(view).HumanByEmail("dana@example.com")
		require.True(t, ok)
		require.Equal(t, "google:user/9", got.ID)
	}
}

// Only a statement that covers sts:AssumeRoleWithWebIdentity grants federated
// entry, and a Deny that removes every token of a repo removes its edge.
func TestFederationTrust_NonWebIdentityActionNoEdge(t *testing.T) {
	const provider = "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"
	const sub = `"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}`
	repos := []asset.Asset{{ID: "acme/api", Type: "github_repo"}, {ID: "acme/infra", Type: "github_repo"}}
	role := func(statements ...string) asset.Asset {
		doc := `{"Statement":[` + strings.Join(statements, ",") + `]}`
		return asset.Asset{ID: "arn:aws:iam::1:role/ci", Type: "iam_role",
			Metadata: map[string]string{"policies": `[{"type":"trust","document":` + strconv.Quote(doc) + `}]`}}
	}
	allow := func(action string) string {
		return `{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":` + action + `,` + sub + `}`
	}
	tests := []struct {
		name string
		role asset.Asset
		want []string
	}{
		{"AssumeRole is not web-identity entry", role(allow(`"sts:AssumeRole"`)), nil},
		{"TagSession is not entry", role(allow(`"sts:TagSession"`)), nil},
		{"SAML is not web-identity entry", role(allow(`"sts:AssumeRoleWithSAML"`)), nil},
		{"web identity", role(allow(`"sts:AssumeRoleWithWebIdentity"`)), []string{"acme/api", "acme/infra"}},
		{"sts wildcard covers web identity", role(allow(`"sts:AssumeRole*"`)), []string{"acme/api", "acme/infra"}},
		{"NotAction excluding web identity", role(`{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"NotAction":"sts:AssumeRoleWithWebIdentity",` + sub + `}`), nil},
		{"Deny of one repo's every token", role(allow(`"sts:AssumeRoleWithWebIdentity"`),
			`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:*"}}}`),
			[]string{"acme/api"}},
		{"Deny of one branch leaves the repo", role(allow(`"sts:AssumeRoleWithWebIdentity"`),
			`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/dev"}}}`),
			[]string{"acme/api", "acme/infra"}},
		{"Deny with an unmodelled condition is not credited", role(allow(`"sts:AssumeRoleWithWebIdentity"`),
			`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:*"},"Bool":{"aws:SecureTransport":"false"}}}`),
			[]string{"acme/api", "acme/infra"}},
		{"Deny of another method", role(allow(`"sts:AssumeRoleWithWebIdentity"`),
			`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}`),
			[]string{"acme/api", "acme/infra"}},
		{"unconditional Deny of the provider", role(allow(`"sts:AssumeRoleWithWebIdentity"`),
			`{"Effect":"Deny","Principal":{"Federated":"`+provider+`"},"Action":"sts:*"}`),
			nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, federatedRepos(NewGraph(append([]asset.Asset{tt.role}, repos...))))
		})
	}
}
