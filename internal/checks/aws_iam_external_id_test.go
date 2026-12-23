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

// The live shape: a StackSets execution role in a member account trusts
// AWSServiceRoleForCloudFormationStackSetsOrgAdmin in the organization's
// management account. That is AWS's own in-organization pattern, not a vendor.
// Organization membership the collector did not read is unknown: the finding
// stays, and says so.
func TestForeignAccountTrustWithoutExternalID_InOrganization(t *testing.T) {
	const member, mgmt, vendor = "222222222222", "333333333333", "999999999999"
	orgAdminSLR := "arn:aws:iam::" + mgmt + ":role/aws-service-role/stacksets.cloudformation.amazonaws.com/AWSServiceRoleForCloudFormationStackSetsOrgAdmin"
	membership := func(account, management, reason string) string {
		raw, _ := json.Marshal(map[string]any{"account_id": account, "management_account_id": management, "reason": reason, "observed_at": "2026-12-23T08:00:00Z"})
		return string(raw)
	}
	role := func(principal, membershipJSON string) asset.Asset {
		trust := `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole"}]}`
		pol, _ := json.Marshal([]iamPolicyEntry{{Name: "t", Type: "trust", Document: trust}})
		meta := map[string]string{"policies": string(pol)}
		if membershipJSON != "" {
			meta["organization_membership"] = membershipJSON
		}
		return asset.Asset{ID: "arn:aws:iam::" + member + ":role/stacksets-exec-abc123", Type: "iam_role", AccountID: member, Metadata: meta}
	}
	tests := []struct {
		name       string
		a          asset.Asset
		want       bool
		wantUnread bool
	}{
		{"stacksets org admin SLR in the management account", role(orgAdminSLR, membership(member, mgmt, "")), false, false},
		{"stacksets org admin SLR, membership unread", role(orgAdminSLR, ""), false, false},
		{"management account root", role("arn:aws:iam::"+mgmt+":root", membership(member, mgmt, "")), false, false},
		{"management account role", role("arn:aws:iam::"+mgmt+":role/deployer", membership(member, mgmt, "")), false, false},
		{"management account, membership unread", role("arn:aws:iam::"+mgmt+":root", ""), true, true},
		{"management account, membership of another account", role("arn:aws:iam::"+mgmt+":root", membership("444444444444", mgmt, "")), true, true},
		{"management account, membership unparseable", role("arn:aws:iam::"+mgmt+":root", "{"), true, true},
		{"vendor account in an organization", role("arn:aws:iam::"+vendor+":root", membership(member, mgmt, "")), true, false},
		{"vendor account, standalone", role("arn:aws:iam::"+vendor+":root", membership(member, "", "standalone")), true, false},
		{"vendor role faking the service-linked path", role("arn:aws:iam::"+vendor+":role/aws-service-role/x.amazonaws.com/operator", membership(member, mgmt, "")), true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, foreignAccountTrustWithoutExternalID(tc.a))
			ev := awsIAMRoleThirdPartyNoExternalID.EvidenceFor(tc.a)
			if tc.wantUnread {
				assert.Equal(t, externalIDUnreadMembership, ev["organization_membership"])
			} else {
				assert.NotContains(t, ev, "organization_membership")
			}
		})
	}
}
