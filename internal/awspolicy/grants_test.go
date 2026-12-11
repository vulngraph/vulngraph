package awspolicy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIdentityGrants(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want GrantFacts
		ok   bool
	}{
		{"full admin", `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`, GrantFacts{FullAdmin: true, KMSDecryptAll: true}, true},
		{"*:* is full admin", `{"Statement":[{"Effect":"Allow","Action":"*:*","Resource":"*"}]}`, GrantFacts{FullAdmin: true, KMSDecryptAll: true}, true},
		{"admin scoped to a resource is not full admin", `{"Statement":{"Effect":"Allow","Action":["*"],"Resource":"arn:aws:s3:::b"}}`, GrantFacts{}, true},
		{"service wildcards", `{"Statement":[{"Effect":"Allow","Action":["S3:*","ec2:Describe*","iam:*","s3:*"],"Resource":"arn:aws:s3:::b"}]}`, GrantFacts{ServiceWildcards: []string{"iam:*", "s3:*"}}, true},
		{"kms decrypt on all keys", `{"Statement":[{"Effect":"Allow","Action":"kms:Decrypt","Resource":["*"]}]}`, GrantFacts{KMSDecryptAll: true}, true},
		{"kms wildcard covers decrypt", `{"Statement":[{"Effect":"Allow","Action":"kms:*","Resource":"*"}]}`, GrantFacts{KMSDecryptAll: true, ServiceWildcards: []string{"kms:*"}}, true},
		{"kms decrypt on one key", `{"Statement":[{"Effect":"Allow","Action":"kms:Decrypt","Resource":"arn:aws:kms:us-east-1:111:key/k"}]}`, GrantFacts{}, true},
		{"deny is not a grant", `{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`, GrantFacts{}, true},
		{"NotAction is not read as *", `{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`, GrantFacts{}, true},
		{"unparseable", `{`, GrantFacts{}, false},
		{"empty", ``, GrantFacts{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := IdentityGrants(tt.doc)
			require.Equal(t, tt.ok, ok)
			require.Equal(t, tt.want, got)
		})
	}
}
