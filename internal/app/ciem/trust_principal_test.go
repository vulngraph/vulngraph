package ciem

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTrust_PrincipalsUseTheirOwnAssumptionMethod(t *testing.T) {
	const alice = "arn:aws:iam::111122223333:user/alice"
	const saml = "arn:aws:iam::111122223333:saml-provider/Okta"
	const oidc = "arn:aws:iam::111122223333:oidc-provider/accounts.google.com"
	for _, principal := range []struct {
		kind, value, method string
	}{
		{"AWS", alice, "sts:AssumeRole"},
		{"Service", "ec2.amazonaws.com", "sts:AssumeRole"},
		{"Federated", saml, "sts:AssumeRoleWithSAML"},
		{"Federated", oidc, "sts:AssumeRoleWithWebIdentity"},
	} {
		for _, method := range []string{"sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity"} {
			t.Run(principal.value+"/"+method, func(t *testing.T) {
				doc := fmt.Sprintf(`{"Statement":{"Effect":"Allow","Principal":{%q:%q},"Action":%q}}`, principal.kind, principal.value, method)
				eval := EvaluateTrustPolicy(doc)
				if method != principal.method {
					require.Equal(t, TrustEvaluation{}, eval)
					return
				}
				require.NotEmpty(t, eval.EntryClass(selfAccount))
			})
		}
	}
}

func TestTrust_MixedPrincipalDenyOnlyRemovesMatchingPath(t *testing.T) {
	const alice = "arn:aws:iam::111122223333:user/alice"
	const saml = "arn:aws:iam::111122223333:saml-provider/Okta"
	const oidc = "arn:aws:iam::111122223333:oidc-provider/accounts.google.com"
	tests := []struct {
		name, denyPrincipal, denyAction, federationKind string
		aws, service                                    bool
	}{
		{"named AWS", `{"AWS":"` + alice + `"}`, "sts:AssumeRole", "saml", false, true},
		{"named SAML", `{"Federated":"` + saml + `"}`, "sts:AssumeRoleWithSAML", "oidc", true, true},
		{"named OIDC", `{"Federated":"` + oidc + `"}`, "sts:AssumeRoleWithWebIdentity", "saml", true, true},
		{"named service", `{"Service":"ec2.amazonaws.com"}`, "sts:AssumeRole", "saml", true, false},
		{"global AssumeRole", `"*"`, "sts:AssumeRole", "saml", false, false},
		{"wrong method", `{"Federated":"` + saml + `"}`, "sts:AssumeRole", "saml", true, true},
		{"wrong principal kind", `{"AWS":"` + saml + `"}`, "sts:AssumeRoleWithSAML", "saml", true, true},
		{"unrelated service", `{"Service":"lambda.amazonaws.com"}`, "sts:AssumeRole", "saml", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := fmt.Sprintf(`{"Statement":[
				{"Effect":"Allow","Principal":{"AWS":%q,"Federated":[%q,%q],"Service":"ec2.amazonaws.com"},"Action":"sts:*"},
				{"Effect":"Deny","Principal":%s,"Action":%q}]}`, alice, saml, oidc, tt.denyPrincipal, tt.denyAction)
			eval := EvaluateTrustPolicy(doc)
			require.Equal(t, tt.aws, len(eval.AWSPrincipals) > 0)
			require.Equal(t, tt.service, eval.HasService)
			require.True(t, eval.HasFederated)
			require.Equal(t, tt.federationKind, eval.FederationKind)
		})
	}
}

func TestTrust_NamedDenyEnforcesMFAOnlyForItsPrincipal(t *testing.T) {
	const alice = "arn:aws:iam::111122223333:user/alice"
	const bob = "arn:aws:iam::111122223333:user/bob"
	for _, tt := range []struct {
		name, allowed, denied, action string
		wantMFA                       bool
	}{
		{"one principal", `"` + alice + `"`, `"` + alice + `"`, "sts:AssumeRole", true},
		{"array of one principal", `["` + alice + `"]`, `["` + alice + `"]`, "sts:AssumeRole", true},
		{"another principal ungated", `["` + alice + `","` + bob + `"]`, `"` + alice + `"`, "sts:AssumeRole", false},
		{"both principals gated", `["` + alice + `","` + bob + `"]`, `["` + alice + `","` + bob + `"]`, "sts:AssumeRole", true},
		{"deny names another principal", `"` + alice + `"`, `"` + bob + `"`, "sts:AssumeRole", false},
		{"deny names another action", `"` + alice + `"`, `"` + alice + `"`, "sts:TagSession", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc := fmt.Sprintf(`{"Statement":[
				{"Effect":"Allow","Principal":{"AWS":%s},"Action":"sts:AssumeRole"},
				{"Effect":"Deny","Principal":{"AWS":%s},"Action":%q,"Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":false}}}]}`, tt.allowed, tt.denied, tt.action)
			eval := EvaluateTrustPolicy(doc)
			require.Equal(t, tt.wantMFA, eval.RequiresMFA)
			require.NotEmpty(t, eval.AWSPrincipals)
		})
	}
}

func TestTrust_NamedDeniesRemoveFederatedAndServiceEntries(t *testing.T) {
	for _, principal := range []string{
		`{"Federated":"arn:aws:iam::111122223333:saml-provider/Okta"}`,
		`{"Federated":"arn:aws:iam::111122223333:oidc-provider/accounts.google.com"}`,
		`{"Service":"ec2.amazonaws.com"}`,
	} {
		doc := fmt.Sprintf(`{"Statement":[
			{"Effect":"Allow","Principal":%s,"Action":"sts:*"},
			{"Effect":"Deny","Principal":%s,"Action":"sts:*"}]}`, principal, principal)
		require.Equal(t, TrustEvaluation{}, EvaluateTrustPolicy(doc), principal)
	}
}

func TestTrust_BlockedWildcardDoesNotClassifySurvivingEntry(t *testing.T) {
	eval := EvaluateTrustPolicy(`{"Statement":[
		{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithSAML"},
		{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithSAML"},
		{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:user/alice"},"Action":"sts:AssumeRole"}]}`)
	require.False(t, eval.HasWildcard)
	require.Equal(t, TrustEntrySameAcct, eval.EntryClass(selfAccount))
}

// "Deny NotPrincipal X" denies everyone except X. It is how a trust is pinned
// to X, so it must not remove X's own entry.
func TestTrust_DenyNotPrincipalExemptsTheListedPrincipals(t *testing.T) {
	const ci = "arn:aws:iam::111122223333:role/ci"
	const dev = "arn:aws:iam::111122223333:role/dev"
	const saml = "arn:aws:iam::111122223333:saml-provider/Okta"
	tests := []struct {
		name         string
		allow        string
		notPrincipal string
		denyAction   string
		want         []string
		federated    bool
	}{
		{"the listed role keeps its entry", `{"AWS":"` + ci + `"}`, `{"AWS":"` + ci + `"}`, "sts:AssumeRole", []string{ci}, false},
		{"a role that is not listed is denied", `{"AWS":["` + ci + `","` + dev + `"]}`, `{"AWS":"` + ci + `"}`, "sts:AssumeRole", []string{ci}, false},
		{"every listed role keeps its entry", `{"AWS":["` + ci + `","` + dev + `"]}`, `{"AWS":["` + ci + `","` + dev + `"]}`, "sts:AssumeRole", []string{ci, dev}, false},
		{"a listing of another kind exempts nothing", `{"AWS":"` + ci + `"}`, `{"Federated":"` + ci + `"}`, "sts:AssumeRole", nil, false},
		{"an account root does not exempt its roles", `{"AWS":"` + ci + `"}`, `{"AWS":"arn:aws:iam::111122223333:root"}`, "sts:AssumeRole", nil, false},
		{"a Deny of another method leaves every entry", `{"AWS":"` + dev + `"}`, `{"AWS":"` + ci + `"}`, "sts:AssumeRoleWithSAML", []string{dev}, false},
		{"a listed federated provider keeps its entry", `{"Federated":"` + saml + `"}`, `{"Federated":"` + saml + `"}`, "sts:AssumeRoleWithSAML", nil, true},
		{"a federated provider that is not listed is denied", `{"Federated":"` + saml + `"}`, `{"AWS":"` + ci + `"}`, "sts:AssumeRoleWithSAML", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := fmt.Sprintf(`{"Statement":[
				{"Effect":"Allow","Principal":%s,"Action":"sts:*"},
				{"Effect":"Deny","NotPrincipal":%s,"Action":%q}]}`, tt.allow, tt.notPrincipal, tt.denyAction)
			eval := EvaluateTrustPolicy(doc)
			require.ElementsMatch(t, tt.want, eval.AWSPrincipals)
			require.Equal(t, tt.federated, eval.HasFederated)
		})
	}
}

// A wildcard Allow is not a named principal, so no NotPrincipal listing
// exempts it: the public path stays blocked.
func TestTrust_DenyNotPrincipalStillBlocksAWildcardAllow(t *testing.T) {
	eval := EvaluateTrustPolicy(`{"Statement":[
		{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"},
		{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::111122223333:role/ci"},"Action":"sts:AssumeRole"}]}`)
	require.False(t, eval.PublicEntry)
}

// "Allow *" with "Deny NotPrincipal X" pins the trust to X. X can assume and
// nobody else can: the listed principals are the entry, and the trust is not
// public only because the Deny is unconditional and reaches the wildcard.
func TestTrust_WildcardAllowPinnedByDenyNotPrincipal(t *testing.T) {
	const ci = "arn:aws:iam::111122223333:role/ci"
	const dev = "arn:aws:iam::999999999999:role/dev"
	const saml = "arn:aws:iam::111122223333:saml-provider/Okta"
	deny := func(notPrincipal, rest string) string {
		return `{"Effect":"Deny","NotPrincipal":` + notPrincipal + `,"Action":"sts:AssumeRole"` + rest + `}`
	}
	tests := []struct {
		name       string
		allow      string
		statements []string
		want       []string
		public     bool
		class      string
	}{
		{name: "one listed role", allow: `"*"`, statements: []string{deny(`{"AWS":"`+ci+`"}`, "")},
			want: []string{ci}, class: TrustEntrySameAcct},
		{name: "object-form wildcard", allow: `{"AWS":"*"}`, statements: []string{deny(`{"AWS":["`+ci+`","`+dev+`"]}`, "")},
			want: []string{ci, dev}, class: TrustEntryCrossAcct},
		{name: "a listed principal another Deny names is not an entry", allow: `"*"`,
			statements: []string{deny(`{"AWS":["`+ci+`","`+dev+`"]}`, ""), `{"Effect":"Deny","Principal":{"AWS":"` + dev + `"},"Action":"sts:*"}`},
			want:       []string{ci}, class: TrustEntrySameAcct},
		{name: "a principal must be exempt from every such Deny", allow: `"*"`,
			statements: []string{deny(`{"AWS":["`+ci+`","`+dev+`"]}`, ""), deny(`{"AWS":"`+ci+`"}`, "")},
			want:       []string{ci}, class: TrustEntrySameAcct},
		{name: "a listed provider cannot use sts:AssumeRole", allow: `"*"`, statements: []string{deny(`{"Federated":"`+saml+`"}`, "")}},
		{name: "an AWS wildcard admits no listed service", allow: `{"AWS":"*"}`, statements: []string{deny(`{"Service":"ec2.amazonaws.com"}`, "")}},

		// The public verdict must not be lost to a Deny that leaves the public in.
		{name: "conditional Deny leaves the trust public", allow: `"*"`, public: true, class: TrustEntryPublic, want: []string{ci},
			statements: []string{deny(`{"AWS":"`+ci+`"}`, `,"Condition":{"StringNotEquals":{"aws:PrincipalTag/team":"sec"}}`)}},
		{name: "Deny of another method leaves the trust public", allow: `"*"`, public: true, class: TrustEntryPublic,
			statements: []string{`{"Effect":"Deny","NotPrincipal":{"AWS":"` + ci + `"},"Action":"sts:AssumeRoleWithSAML"}`}},
		{name: "Deny exempting everyone leaves the trust public", allow: `"*"`, public: true, class: TrustEntryPublic,
			statements: []string{deny(`"*"`, "")}},
		{name: "Deny exempting every AWS principal leaves the trust public", allow: `"*"`, public: true, class: TrustEntryPublic,
			statements: []string{deny(`{"AWS":["`+ci+`","*"]}`, "")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := `{"Statement":[{"Effect":"Allow","Principal":` + tt.allow + `,"Action":"sts:AssumeRole"}`
			for _, st := range tt.statements {
				doc += "," + st
			}
			eval := EvaluateTrustPolicy(doc + "]}")
			require.Equal(t, tt.want, eval.AWSPrincipals)
			require.Equal(t, tt.public, eval.PublicEntry)
			require.Equal(t, tt.class, eval.EntryClass(selfAccount))
		})
	}
}

// An Allow with NotPrincipal admits everyone it does not list. It is public
// minus the listed principals, never "trusts nobody".
func TestTrust_AllowNotPrincipalIsPublicMinusTheListed(t *testing.T) {
	const ci = "arn:aws:iam::111122223333:role/ci"
	const dev = "arn:aws:iam::111122223333:role/dev"
	tests := []struct {
		name     string
		doc      string
		public   bool
		wildcard bool
		class    string
		want     []string
	}{
		{name: "everyone but one role", public: true, wildcard: true, class: TrustEntryPublic,
			doc: `{"Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"` + ci + `"},"Action":"sts:AssumeRole"}]}`},
		{name: "single statement object", public: true, wildcard: true, class: TrustEntryPublic,
			doc: `{"Statement":{"Effect":"Allow","NotPrincipal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}}`},
		{name: "confined to an organization", wildcard: true, class: TrustEntryCrossAcct,
			doc: `{"Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"` + ci + `"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}]}`},
		{name: "everyone but everyone is nobody",
			doc: `{"Statement":[{"Effect":"Allow","NotPrincipal":"*","Action":"sts:AssumeRole"}]}`},
		{name: "pinned by a Deny: the principal the Allow leaves out is not an entry", wildcard: false, class: TrustEntrySameAcct, want: []string{dev},
			doc: `{"Statement":[{"Effect":"Allow","NotPrincipal":{"AWS":"` + ci + `"},"Action":"sts:AssumeRole"},
				{"Effect":"Deny","NotPrincipal":{"AWS":["` + ci + `","` + dev + `"]},"Action":"sts:AssumeRole"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eval := EvaluateTrustPolicy(tt.doc)
			require.Equal(t, tt.public, eval.PublicEntry)
			require.Equal(t, tt.wildcard, eval.HasWildcard)
			require.Equal(t, tt.class, eval.EntryClass(selfAccount))
			require.Equal(t, tt.want, eval.AWSPrincipals)
		})
	}
}
