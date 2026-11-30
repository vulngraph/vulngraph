package ciem

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAccountDelegations(t *testing.T) {
	const (
		root  = "arn:aws:iam::111111111111:root"
		alice = "arn:aws:iam::111111111111:user/alice"
		ci    = "arn:aws:iam::111111111111:role/ci"
		allow = `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + root + `"}}`
	)
	doc := func(statements ...string) string {
		out := `{"Statement":[`
		for i, st := range statements {
			if i > 0 {
				out += ","
			}
			out += st
		}
		return out + `]}`
	}
	tests := []struct {
		name        string
		doc         string
		delegations int
		conditional bool
		admits      []string
		refuses     []string
	}{
		{name: "account root", doc: doc(allow), delegations: 1, admits: []string{alice, ci},
			refuses: []string{"arn:aws:iam::222222222222:user/alice", "arn:aws-cn:iam::111111111111:user/alice", "not-an-arn"}},
		{name: "bare account id", doc: doc(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"111111111111"}}`),
			delegations: 1, admits: []string{alice, "arn:aws-us-gov:iam::111111111111:role/ci"}, refuses: []string{"arn:aws:iam::222222222222:role/ci"}},
		{name: "statement as object", doc: `{"Statement":` + allow + `}`, delegations: 1, admits: []string{alice}},
		{name: "condition on the allow", delegations: 1, conditional: true, admits: []string{alice},
			doc: doc(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + root + `"},"Condition":{"StringEquals":{"sts:ExternalId":"x"}}}`)},
		{name: "named principal is not a delegation", doc: doc(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + alice + `"}}`)},
		{name: "wildcard is not a delegation", doc: doc(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"*"}`)},
		{name: "allow of another method", doc: doc(`{"Effect":"Allow","Action":"sts:AssumeRoleWithSAML","Principal":{"AWS":"` + root + `"}}`)},
		{name: "deny of everyone", doc: doc(allow, `{"Effect":"Deny","Action":"sts:AssumeRole","Principal":"*"}`)},
		{name: "deny of the account", doc: doc(allow, `{"Effect":"Deny","Action":"sts:*","Principal":{"AWS":"`+root+`"}}`)},
		{name: "deny of one principal", doc: doc(allow, `{"Effect":"Deny","Action":"sts:AssumeRole","Principal":{"AWS":"`+alice+`"}}`),
			delegations: 1, admits: []string{ci}, refuses: []string{alice}},
		{name: "conditional deny of one principal", delegations: 1, admits: []string{alice, ci},
			doc: doc(allow, `{"Effect":"Deny","Action":"sts:AssumeRole","Principal":{"AWS":"`+alice+`"},"Condition":{"StringNotEquals":{"aws:PrincipalTag/team":"sec"}}}`)},
		{name: "deny of another method", delegations: 1, admits: []string{alice},
			doc: doc(allow, `{"Effect":"Deny","Action":"sts:AssumeRoleWithSAML","Principal":{"AWS":"`+alice+`"}}`)},
		{name: "deny exempting only the account", delegations: 1, refuses: []string{alice, ci},
			doc: doc(allow, `{"Effect":"Deny","Action":"sts:AssumeRole","NotPrincipal":{"AWS":"`+root+`"}}`)},
		{name: "deny exempting the account and one principal", delegations: 1, admits: []string{ci}, refuses: []string{alice},
			doc: doc(allow, `{"Effect":"Deny","Action":"sts:AssumeRole","NotPrincipal":{"AWS":["`+root+`","`+ci+`"]}}`)},
		{name: "deny exempting one principal but not its account", doc: doc(allow, `{"Effect":"Deny","Action":"sts:AssumeRole","NotPrincipal":{"AWS":"`+ci+`"}}`)},
		{name: "not a policy", doc: "{"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AccountDelegations(tt.doc)
			require.Len(t, got, tt.delegations)
			// The delegation survives exactly when the evaluator keeps the account
			// among the principals that may assume.
			require.Equal(t, tt.delegations > 0, slices.ContainsFunc(EvaluateTrustPolicy(tt.doc).AWSPrincipals, func(p string) bool {
				_, _, ok := accountPrincipal(p)
				return ok
			}))
			if tt.delegations == 0 {
				return
			}
			require.Equal(t, "111111111111", got[0].AccountID)
			require.Equal(t, tt.conditional, got[0].Conditional)
			for _, p := range tt.admits {
				require.True(t, got[0].Admits(p), p)
			}
			for _, p := range tt.refuses {
				require.False(t, got[0].Admits(p), p)
			}
		})
	}
}
