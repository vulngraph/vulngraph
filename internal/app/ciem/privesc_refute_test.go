package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func allow(action, resource string) EffectivePermission {
	return EffectivePermission{Action: action, Resource: resource, Effect: EffectAllow}
}

func deny(action, resource string) EffectivePermission {
	return EffectivePermission{Action: action, Resource: resource, Effect: EffectDeny}
}

func TestContained(t *testing.T) {
	approx := allow("s3:GetObject", "*")
	approx.Approximate = true
	notAction := allow("", "*")
	notAction.NotActions = []string{"iam:*"}
	tests := []struct {
		name           string
		holder, target []EffectivePermission
		want           bool
	}{
		{"same grant", []EffectivePermission{allow("s3:GetObject", "*")}, []EffectivePermission{allow("s3:GetObject", "*")}, true},
		{"wider action pattern covers", []EffectivePermission{allow("s3:*", "*")}, []EffectivePermission{allow("s3:GetObject", "*"), allow("s3:Get*", "*")}, true},
		{"narrower action pattern does not", []EffectivePermission{allow("s3:Get*", "*")}, []EffectivePermission{allow("s3:*", "*")}, false},
		{"wider resource covers", []EffectivePermission{allow("s3:GetObject", "arn:aws:s3:::b/*")}, []EffectivePermission{allow("s3:GetObject", "arn:aws:s3:::b/k")}, true},
		{"narrower resource does not", []EffectivePermission{allow("s3:GetObject", "arn:aws:s3:::b/k")}, []EffectivePermission{allow("s3:GetObject", "arn:aws:s3:::b/*")}, false},
		{"another service is not covered", []EffectivePermission{allow("s3:GetObject", "*")}, []EffectivePermission{allow("dynamodb:PutItem", "*")}, false},
		{"empty target is contained", []EffectivePermission{allow("s3:GetObject", "*")}, nil, true},
		{"target denies only narrow it", []EffectivePermission{allow("s3:*", "*")}, []EffectivePermission{allow("s3:*", "*"), deny("s3:DeleteObject", "*")}, true},
		{"a holder deny the target lacks escapes", []EffectivePermission{allow("*", "*"), deny("iam:*", "*")}, []EffectivePermission{allow("iam:CreateUser", "*")}, false},
		{"a deny both share (one SCP) is no escape", []EffectivePermission{allow("*", "*"), deny("iam:*", "*")}, []EffectivePermission{allow("iam:CreateUser", "*"), deny("iam:*", "*")}, true},
		{"an approximate holder grant proves nothing", []EffectivePermission{approx}, []EffectivePermission{allow("s3:GetObject", "*")}, false},
		{"an approximate target grant proves nothing", []EffectivePermission{allow("*", "*")}, []EffectivePermission{approx}, false},
		{"a negated target grant needs an unrestricted holder", []EffectivePermission{allow("s3:*", "*")}, []EffectivePermission{notAction}, false},
		{"an unrestricted holder covers a negated grant", []EffectivePermission{allow("*", "*")}, []EffectivePermission{notAction}, true},
		{"a holder grant with a policy variable covers nothing", []EffectivePermission{allow("s3:*", "arn:aws:s3:::${aws:username}/*")}, []EffectivePermission{allow("s3:GetObject", "arn:aws:s3:::alice/k")}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, contained(tc.holder, tc.target))
		})
	}
}

func TestScopeAccount(t *testing.T) {
	for scope, want := range map[string]string{
		"arn:aws:iam::111111111111:role/x":      "111111111111",
		"arn:aws:iam::111111111111:role/*":      "111111111111",
		"arn:aws:iam::*:role/x":                 "",
		"arn:aws:iam::1111111111?1:role/x":      "",
		"*":                                     "",
		"arn:aws:iam::111111111111":             "",
		"arn:aws-cn:iam::222222222222:role/a/b": "222222222222",
	} {
		require.Equal(t, want, scopeAccount(scope), scope)
	}
}

func TestIdentityAdmin(t *testing.T) {
	all := Policy{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`}
	observed := map[string]string{"policies": "[]", "permission_boundary_complete": "true"}
	tests := []struct {
		name string
		p    Principal
		want bool
		meta map[string]string // the asset's metadata; nil is an observed role
	}{
		{"allow everything", Principal{Provider: "aws", Policies: []Policy{all}}, true, nil},
		{"a narrow guardrail deny does not make it less", Principal{Provider: "aws", Policies: []Policy{all,
			{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Deny","Action":"organizations:LeaveOrganization","Resource":"*"}]}`}}}, true, nil},
		{"own policies not read", Principal{Provider: "aws", Policies: []Policy{all}}, false, map[string]string{"permission_boundary_complete": "true"}},
		{"own policies empty", Principal{Provider: "aws", Policies: []Policy{all}}, false, map[string]string{"policies": "", "permission_boundary_complete": "true"}},
		{"an SCP does not make it less than admin", Principal{Provider: "aws", Policies: []Policy{all,
			{Type: PolicySCP, Document: `{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`}}}, true, nil},
		{"a boundary does", Principal{Provider: "aws", Policies: []Policy{all,
			{Type: PolicyBoundary, Document: `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`}}}, false, nil},
		{"an identity deny does", Principal{Provider: "aws", Policies: []Policy{all,
			{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`}}}, false, nil},
		{"one service on everything is not", Principal{Provider: "aws", Policies: []Policy{
			{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`}}}, false, nil},
		{"everything on one resource is not", Principal{Provider: "aws", Policies: []Policy{
			{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::b"}]}`}}}, false, nil},
		{"not AWS", Principal{Provider: "gcp", Policies: []Policy{all}}, false, nil},
		{"no policies", Principal{Provider: "aws"}, false, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			meta := tc.meta
			if meta == nil {
				meta = observed
			}
			a := asset.Asset{ID: "arn:aws:iam::111:role/r", Type: "iam_role", Provider: asset.ProviderAWS, Metadata: meta}
			require.Equal(t, tc.want, identityAdmin(a, tc.p))
		})
	}
}
