package checks

// aws_iam_external_id.go — a role another account can assume with no
// sts:ExternalId, the confused-deputy guard for third-party access.

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const externalIDProbe = `[{"name":"r-trust","type":"trust","managed":false,"document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::999999999999:root\"},\"Action\":\"sts:AssumeRole\"}]}"}]`

var principalAccount = regexp.MustCompile(`^(?:arn:aws[a-z-]*:iam::)?([0-9]{12})(?::|$)`)

// serviceLinkedPrincipal matches a service-linked role ARN: the reserved
// /aws-service-role/<service>/ path and AWSServiceRoleFor name prefix. Only
// its AWS service holds that role's credentials, so no third party can make
// it act for them — the confused deputy ExternalId guards against.
var serviceLinkedPrincipal = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/aws-service-role/[^/*?]+/AWSServiceRoleFor[^/*?]+$`)

// externalIDUnreadMembership is the finding detail when the role's own
// organization membership was not collected: the trusted account may be a
// member of the same organization, which this sweep could not tell.
const externalIDUnreadMembership = "unread — the trusted account may belong to this role's AWS Organization; membership was not collected this sweep, so it is reported as a third party"

// roleOrganizationManagement returns the management account of the role's AWS
// Organization from the collector's organization_membership evidence. read is
// false when that evidence is absent or unusable; a standalone account is read,
// with no management account.
func roleOrganizationManagement(a asset.Asset) (management string, read bool) {
	raw := a.Metadata["organization_membership"]
	if raw == "" {
		return "", false
	}
	var m struct {
		AccountID           string `json:"account_id"`
		ManagementAccountID string `json:"management_account_id"`
		Reason              string `json:"reason"`
	}
	if json.Unmarshal([]byte(raw), &m) != nil || m.AccountID != a.AccountID {
		return "", false
	}
	if m.Reason == "standalone" {
		return "", true
	}
	return m.ManagementAccountID, m.ManagementAccountID != ""
}

// unguardedForeignTrust returns the principals in other accounts that an Allow
// statement lets assume the role with neither an sts:ExternalId nor an
// organisation condition. Wildcard principals are other checks' business. A
// service-linked role (only its AWS service holds the credentials, so nobody
// can turn it into a confused deputy) and the role's own organization
// management account (inside the organization) are left out; membershipUnread
// reports that the
// management account could not be recognised because membership was unread.
func unguardedForeignTrust(a asset.Asset) (principals []string, membershipUnread bool) {
	stmts, _, ok := roleTrust(a)
	if !ok || a.AccountID == "" || isServiceLinkedRole(a) {
		return nil, false
	}
	management, read := roleOrganizationManagement(a)
	for _, s := range stmts {
		if s.text("Effect") != "Allow" || !mentionsAssumeRole(s) {
			continue
		}
		principal, isObject := s.object("Principal")
		if !isObject {
			continue
		}
		var foreign []string
		for _, p := range jsonStringList(principal["AWS"]) {
			m := principalAccount.FindStringSubmatch(p)
			if m == nil || m[1] == a.AccountID || serviceLinkedPrincipal.MatchString(p) {
				continue
			}
			if read && management != "" && m[1] == management {
				continue
			}
			foreign = append(foreign, p)
		}
		if len(foreign) == 0 {
			continue
		}
		cond, parsed := parseCondition(s)
		if !parsed || conditionPinsExternalID(cond) {
			continue
		}
		principals = append(principals, foreign...)
	}
	slices.Sort(principals)
	return slices.Compact(principals), len(principals) > 0 && !read
}

func foreignAccountTrustWithoutExternalID(a asset.Asset) bool {
	principals, _ := unguardedForeignTrust(a)
	return len(principals) > 0
}

func conditionPinsExternalID(cond iamCondition) bool {
	for _, keys := range cond {
		for k := range keys {
			if k == "sts:externalid" || strings.HasPrefix(k, "aws:principalorg") {
				return true
			}
		}
	}
	return false
}

var awsIAMRoleThirdPartyNoExternalID = Check{
	ID:          "aws-iam-role-cross-account-no-external-id",
	Title:       "IAM role trusts another account without an ExternalId",
	Description: "This role's trust policy lets a specific other account assume it and requires neither sts:ExternalId nor an organisation condition. When that account belongs to a vendor, any other customer of the vendor can make the vendor assume this role for them (the confused deputy). Neither fires: a trusted service-linked role, in any account, whose credentials only its AWS service holds, so no other customer can make it act for them; and the role's own AWS Organization management account, which is inside the organization. Other member accounts of the same organization cannot be told from a vendor here, so a role trusting a sibling account you operate is a deliberate exception, not a defect.",
	Remediation: "Add a Condition to the trust statement: `\"StringEquals\": {\"sts:ExternalId\": \"<unique value from the vendor>\"}`, or `aws:PrincipalOrgID` for an account in your own organisation. CLI: `aws iam update-assume-role-policy --role-name NAME --policy-document file://trust.json`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderAWS,
	AssetType:   "iam_role",
	Violates:    foreignAccountTrustWithoutExternalID,
	EvidenceFor: func(a asset.Asset) map[string]string {
		principals, unread := unguardedForeignTrust(a)
		ev := map[string]string{"trusted_principals": strings.Join(principals, ",")}
		if unread {
			ev["organization_membership"] = externalIDUnreadMembership
		}
		return ev
	},
	TableProbes: []string{externalIDProbe},
}
