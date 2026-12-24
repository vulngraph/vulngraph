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

// A role trusting accounts this estate operates (a connector covers them, or
// the organization lists them) is not the vendor confused-deputy case. Any
// trusted account the estate does not know still fires, and the finding says
// whether it is a third party or its ownership was not read.
func TestForeignAccountTrustWithoutExternalID_EstateAccounts(t *testing.T) {
	const self, sibling, sibling2, vendor = "111111111111", "222222222222", "333333333333", "999999999999"
	role := func(ownership, known string, principals ...string) asset.Asset {
		quoted, _ := json.Marshal(principals)
		trust := `{"Statement":[{"Effect":"Allow","Principal":{"AWS":` + string(quoted) + `},"Action":"sts:AssumeRole"}]}`
		pol, _ := json.Marshal([]iamPolicyEntry{{Name: "t", Type: "trust", Document: trust}})
		meta := map[string]string{"policies": string(pol)}
		if ownership != "" {
			meta[MetaAccountOwnership] = ownership
			meta[MetaTrustedAccountsKnown] = known
		}
		return asset.Asset{ID: "arn:aws:iam::" + self + ":role/r", Type: "iam_role", AccountID: self, Metadata: meta}
	}
	arn := func(acct string) string { return "arn:aws:iam::" + acct + ":role/ingest" }
	tests := []struct {
		name           string
		a              asset.Asset
		want           bool
		wantPrincipals string
		wantOwnership  string
		wantNotListed  string
	}{
		{name: "sibling covered by a connector", a: role(AccountOwnershipConnectors, sibling, arn(sibling))},
		{name: "sibling listed by the organization", a: role(AccountOwnershipOrganization, sibling, arn(sibling))},
		{name: "two siblings, both known", a: role(AccountOwnershipOrganization, sibling+","+sibling2, arn(sibling), arn(sibling2))},
		{name: "bare-id sibling", a: role(AccountOwnershipConnectors, sibling, sibling)},
		{name: "vendor with the member list read is a third party", a: role(AccountOwnershipOrganization, "", arn(vendor)),
			want: true, wantPrincipals: arn(vendor), wantOwnership: externalIDThirdParty},
		{name: "vendor with only connectors read may be a member", a: role(AccountOwnershipConnectors, "", arn(vendor)),
			want: true, wantPrincipals: arn(vendor), wantOwnership: externalIDMemberListUnread},
		{name: "ownership never stamped is unknown", a: role("", "", arn(sibling)),
			want: true, wantPrincipals: arn(sibling), wantOwnership: externalIDOwnershipUnknown},
		{name: "sibling known, vendor reported alone", a: role(AccountOwnershipOrganization, sibling, arn(sibling), arn(vendor)),
			want: true, wantPrincipals: arn(vendor), wantOwnership: externalIDThirdParty, wantNotListed: sibling},
		{name: "an unknown mode is never organization-complete", a: role("something-else", "", arn(vendor)),
			want: true, wantPrincipals: arn(vendor), wantOwnership: externalIDMemberListUnread},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, foreignAccountTrustWithoutExternalID(tc.a))
			if !tc.want {
				return
			}
			ev := awsIAMRoleThirdPartyNoExternalID.EvidenceFor(tc.a)
			assert.Equal(t, tc.wantPrincipals, ev["trusted_principals"])
			assert.Equal(t, tc.wantOwnership, ev["trusted_account_ownership"])
			assert.Equal(t, tc.wantNotListed, ev["trusted_estate_accounts_not_reported"])
		})
	}
}
