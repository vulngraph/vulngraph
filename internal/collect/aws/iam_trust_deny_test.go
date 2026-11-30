package aws

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The four trust-policy signals the collector writes to asset metadata all now
// route through the shared deny-aware evaluator. These pin the behaviour at the
// collector boundary, because it is the metadata — not the evaluator's return
// value — that reaches the CSPM check, the enrich score/suppression, must-fix
// demotion, the graph node column and the assistant's prompt.

const orgConfinedTrust = `{"Statement":[
	{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"},
	{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole",
	 "Condition":{"StringNotEqualsIfExists":{"aws:PrincipalOrgID":"o-abc123"}}}]}`

const mfaEnforcedByDenyTrust = `{"Statement":[
	{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"},
	{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole",
	 "Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}]}`

// An organization-confined wildcard trust is not a public trust. Graded public it
// fired a critical "account-takeover" CSPM finding and left the privesc score
// uncapped.
func TestTrustSignals_OrgConfinedWildcardNotPublic(t *testing.T) {
	require.False(t, trustHasWildcardPrincipal(orgConfinedTrust))

	class, _ := trustEntryClass(orgConfinedTrust, "111122223333")
	require.Equal(t, trustEntryCrossAcct, class,
		"entry is confined to the organization, not open to anyone")
}

// A genuinely public trust must still be flagged.
func TestTrustSignals_UnconfinedWildcardStillPublic(t *testing.T) {
	doc := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}`
	require.True(t, trustHasWildcardPrincipal(doc))

	class, _ := trustEntryClass(doc, "111122223333")
	require.Equal(t, trustEntryPublic, class)
}

// MFA enforced by a Deny guardrail is the dominant real idiom and was previously
// invisible, discarding a compensating control that hard-suppresses the finding.
func TestTrustSignals_MFAEnforcedByDenyIsDetected(t *testing.T) {
	require.True(t, trustRequiresMFA(mfaEnforcedByDenyTrust))
}

// A revoked principal must not appear in trust_principals — that list becomes
// can_assume graph edges and narrative evidence.
func TestTrustSignals_DeniedPrincipalExcludedFromEntryList(t *testing.T) {
	doc := `{"Statement":[
		{"Effect":"Allow","Principal":{"AWS":[
			"arn:aws:iam::111122223333:role/allowed",
			"arn:aws:iam::111122223333:role/revoked"]},"Action":"sts:AssumeRole"},
		{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::111122223333:role/revoked"},
		 "Action":"sts:AssumeRole"}]}`

	class, principals := trustEntryClass(doc, "111122223333")
	require.Equal(t, trustEntrySameAcct, class)
	require.Equal(t, []string{"arn:aws:iam::111122223333:role/allowed"}, principals)
}

// "Allow *" pinned by "Deny NotPrincipal X" trusts X and nobody else: X must
// be the entry, and the role must not read as trusting nobody or as public.
func TestTrustSignals_WildcardPinnedByDenyNotPrincipal(t *testing.T) {
	const ci = "arn:aws:iam::111122223333:role/ci"
	doc := `{"Statement":[
		{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"},
		{"Effect":"Deny","NotPrincipal":{"AWS":"` + ci + `"},"Action":"sts:AssumeRole"}]}`
	require.False(t, trustHasWildcardPrincipal(doc))
	class, principals := trustEntryClass(doc, "111122223333")
	require.Equal(t, trustEntrySameAcct, class)
	require.Equal(t, []string{ci}, principals)
}

// The public verdict survives every NotPrincipal shape that leaves the public
// in: a conditional Deny, a Deny that exempts everyone, and an Allow that
// admits everyone it does not list.
func TestTrustSignals_NotPrincipalDoesNotHideAPublicTrust(t *testing.T) {
	const ci = `{"AWS":"arn:aws:iam::111122223333:role/ci"}`
	const allowAll = `{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`
	for name, statements := range map[string]string{
		"conditional deny":        allowAll + `,{"Effect":"Deny","NotPrincipal":` + ci + `,"Action":"sts:AssumeRole","Condition":{"StringNotEquals":{"aws:PrincipalTag/team":"sec"}}}`,
		"deny exempts everyone":   allowAll + `,{"Effect":"Deny","NotPrincipal":"*","Action":"sts:AssumeRole"}`,
		"allow with NotPrincipal": `{"Effect":"Allow","NotPrincipal":` + ci + `,"Action":"sts:AssumeRole"}`,
	} {
		t.Run(name, func(t *testing.T) {
			doc := `{"Statement":[` + statements + `]}`
			require.True(t, trustHasWildcardPrincipal(doc))
			class, _ := trustEntryClass(doc, "111122223333")
			require.Equal(t, trustEntryPublic, class)
		})
	}
}
