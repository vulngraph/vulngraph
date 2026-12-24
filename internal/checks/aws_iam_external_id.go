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

// Trusted-account ownership, stamped on a role at the sync chokepoint
// (internal/jobs/sync_account_owners.go) from what the whole estate knows:
// MetaTrustedAccountsKnown lists the accounts the role trusts that a connector
// or the role's AWS Organization covers; MetaAccountOwnership says whether
// the organization's member list was part of that.
const (
	MetaTrustedAccountsKnown = "trusted_accounts_known"
	MetaAccountOwnership     = "account_ownership"

	AccountOwnershipOrganization = "organization_and_connectors"
	AccountOwnershipConnectors   = "connectors_only"
)

// externalIDOwnershipUnknown and externalIDNotMember are the finding detail
// for a trusted account the estate does not know as its own: its ownership was
// not read at all, or the organization's member list was not, so it may still
// be a sibling account; or it is known to be outside both.
const (
	externalIDOwnershipUnknown = "unknown account ownership — which trusted accounts belong to this estate was not read this sweep, so every one is reported as a possible third party"
	externalIDMemberListUnread = "unknown account ownership — the trusted accounts are not connected, and the organization's member list was not read, so they may be member accounts you operate"
	externalIDThirdParty       = "the trusted accounts are neither connected nor members of the organization: third-party accounts"
)

// trustedOwnership reads the stamped ownership. read is false when the sync
// stamped nothing, so no account can be called the estate's own.
func trustedOwnership(a asset.Asset) (known map[string]bool, orgListed, read bool) {
	mode, ok := a.Metadata["account_ownership"]
	if !ok {
		return nil, false, false
	}
	known = map[string]bool{}
	for _, acct := range strings.Split(a.Metadata["trusted_accounts_known"], ",") {
		if acct != "" {
			known[acct] = true
		}
	}
	return known, mode == AccountOwnershipOrganization, true
}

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
// can turn it into a confused deputy), the role's own organization management
// account, and any account the estate knows as its own (trustedOwnership: a
// connected account or an organization member) are left out; membershipUnread
// reports that the management account could not be recognised because
// membership was unread.
func unguardedForeignTrust(a asset.Asset) (principals []string, membershipUnread bool) {
	stmts, _, ok := roleTrust(a)
	if !ok || a.AccountID == "" || isServiceLinkedRole(a) {
		return nil, false
	}
	management, read := roleOrganizationManagement(a)
	ours, _, _ := trustedOwnership(a)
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
			if ours[m[1]] {
				continue // an account this estate operates (trustedOwnership)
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
	Description: "This role's trust policy lets a specific other account assume it and requires neither sts:ExternalId nor an organisation condition. When that account belongs to a vendor, any other customer of the vendor can make the vendor assume this role for them (the confused deputy). Neither fires: a trusted service-linked role, in any account, whose credentials only its AWS service holds, so no other customer can make it act for them; and the role's own AWS Organization management account, which is inside the organization. Nor does an account this estate operates: one a connector covers, or a member of the organization when its member list was read. A trusted account the estate does not know as its own still fires, and the finding says whether that is because it is a third party or because its ownership was not read.",
	Remediation: "Add a Condition to the trust statement: `\"StringEquals\": {\"sts:ExternalId\": \"<unique value from the vendor>\"}`, or `aws:PrincipalOrgID` for an account in your own organisation. CLI: `aws iam update-assume-role-policy --role-name NAME --policy-document file://trust.json`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderAWS,
	AssetType:   "iam_role",
	Violates:    foreignAccountTrustWithoutExternalID,
	// The policies settle it. Organization membership and trusted-account
	// ownership only ever exempt an account, so their absence makes the check
	// fire more, never less: silence on a role with readable policies is a
	// clean answer whatever else was read.
	Settles: func(a asset.Asset) (evaluable, settled bool) {
		_, ok := iamPolicies(a)
		return ok, true
	},
	EvidenceFor: func(a asset.Asset) map[string]string {
		principals, unread := unguardedForeignTrust(a)
		ev := map[string]string{"trusted_principals": strings.Join(principals, ",")}
		if unread {
			ev["organization_membership"] = externalIDUnreadMembership
		}
		switch _, orgListed, read := trustedOwnership(a); {
		case !read:
			ev["trusted_account_ownership"] = externalIDOwnershipUnknown
		case !orgListed:
			ev["trusted_account_ownership"] = externalIDMemberListUnread
		default:
			ev["trusted_account_ownership"] = externalIDThirdParty
		}
		if ours := a.Metadata["trusted_accounts_known"]; ours != "" {
			ev["trusted_estate_accounts_not_reported"] = ours
		}
		return ev
	},
	TableProbes: []string{externalIDProbe},
}
