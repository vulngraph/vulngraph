package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"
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
	tests := []struct {
		name string
		p    Principal
		want bool
	}{
		{"allow everything", Principal{Provider: "aws", Policies: []Policy{all}}, true},
		{"an SCP does not make it less than admin", Principal{Provider: "aws", Policies: []Policy{all,
			{Type: PolicySCP, Document: `{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`}}}, true},
		{"a boundary does", Principal{Provider: "aws", Policies: []Policy{all,
			{Type: PolicyBoundary, Document: `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`}}}, false},
		{"an identity deny does", Principal{Provider: "aws", Policies: []Policy{all,
			{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`}}}, false},
		{"one service on everything is not", Principal{Provider: "aws", Policies: []Policy{
			{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`}}}, false},
		{"everything on one resource is not", Principal{Provider: "aws", Policies: []Policy{
			{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::b"}]}`}}}, false},
		{"not AWS", Principal{Provider: "gcp", Policies: []Policy{all}}, false},
		{"no policies", Principal{Provider: "aws"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, identityAdmin(tc.p))
		})
	}
}
