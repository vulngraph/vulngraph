package checks

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestForeignAccountTrustWithoutExternalID(t *testing.T) {
	role := func(trust string) asset.Asset {
		pol, _ := json.Marshal([]iamPolicyEntry{{Name: "t", Type: "trust", Document: trust}})
		return asset.Asset{ID: "arn:aws:iam::111111111111:role/r", AccountID: "111111111111", Metadata: map[string]string{"policies": string(pol)}}
	}
	stmt := func(principal, cond string) string {
		return `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole"` + cond + `}]}`
	}
	other := "arn:aws:iam::999999999999:root"
	tests := []struct {
		name string
		a    asset.Asset
		want bool
	}{
		{"foreign account, no condition", role(stmt(other, "")), true},
		{"foreign account bare id", role(stmt("999999999999", "")), true},
		{"external id pinned", role(stmt(other, `,"Condition":{"StringEquals":{"sts:ExternalId":"abc"}}`)), false},
		{"org pinned", role(stmt(other, `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abcdefghij"}}`)), false},
		{"same account", role(stmt("arn:aws:iam::111111111111:root", "")), false},
		{"service principal", role(`{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`), false},
		{"unreadable policies", asset.Asset{AccountID: "111111111111", Metadata: map[string]string{}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, foreignAccountTrustWithoutExternalID(tc.a))
		})
	}
}
