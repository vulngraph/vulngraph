package checks

// aws_iam_external_id.go — a role another account can assume with no
// sts:ExternalId, the confused-deputy guard for third-party access.

import (
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const externalIDProbe = `[{"name":"r-trust","type":"trust","managed":false,"document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::999999999999:root\"},\"Action\":\"sts:AssumeRole\"}]}"}]`

var principalAccount = regexp.MustCompile(`^(?:arn:aws[a-z-]*:iam::)?([0-9]{12})(?::|$)`)

// foreignAccountTrustWithoutExternalID reports whether an Allow statement lets
// a specific other account assume the role with neither an sts:ExternalId nor
// an organisation condition. Wildcard principals are other checks' business.
func foreignAccountTrustWithoutExternalID(a asset.Asset) bool {
	stmts, _, ok := roleTrust(a)
	if !ok || a.AccountID == "" || isServiceLinkedRole(a) {
		return false
	}
	for _, s := range stmts {
		if s.text("Effect") != "Allow" || !mentionsAssumeRole(s) {
			continue
		}
		principal, isObject := s.object("Principal")
		if !isObject {
			continue
		}
		foreign := slices.ContainsFunc(jsonStringList(principal["AWS"]), func(p string) bool {
			m := principalAccount.FindStringSubmatch(p)
			return m != nil && m[1] != a.AccountID
		})
		if !foreign {
			continue
		}
		cond, parsed := parseCondition(s)
		if !parsed {
			continue
		}
		if !conditionPinsExternalID(cond) {
			return true
		}
	}
	return false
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
	Description: "This role's trust policy lets a specific other account assume it and requires neither sts:ExternalId nor an organisation condition. When that account belongs to a vendor, any other customer of the vendor can make the vendor assume this role for them (the confused deputy). The check cannot tell a vendor from your own sibling account, so a role trusting an account you operate is a deliberate exception, not a defect.",
	Remediation: "Add a Condition to the trust statement: `\"StringEquals\": {\"sts:ExternalId\": \"<unique value from the vendor>\"}`, or `aws:PrincipalOrgID` for an account in your own organisation. CLI: `aws iam update-assume-role-policy --role-name NAME --policy-document file://trust.json`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderAWS,
	AssetType:   "iam_role",
	Violates:    foreignAccountTrustWithoutExternalID,
	TableProbes: []string{externalIDProbe},
}
