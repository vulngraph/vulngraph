package checks

// aws_iam_external_id.go — a role another account can assume with no
// sts:ExternalId, the confused-deputy guard for third-party access.

import (
	"encoding/json"
	"fmt"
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

// MetaTrustedAccountOwnership carries what the whole estate knows about the
// accounts a role trusts, stamped at the sync chokepoint
// (internal/jobs/sync_account_owners.go) as an encoded AccountOwnership. One
// key, so an absent stamp is one unknown.
const MetaTrustedAccountOwnership = "trusted_account_ownership"

// AccountOwnership is the stamp. Members are trusted accounts that belong to
// an organization a management sweep read: operated by the estate, and so
// exempt. Connectors are trusted accounts only a connector reads (account →
// connector id): Vulngraph sees them, which does not show who operates them,
// so they still fire, at low. MembersRead says whether a complete organization
// member list was read; without it, an unlisted account may still be a member.
type AccountOwnership struct {
	MembersRead bool              `json:"members_read"`
	Members     []string          `json:"members,omitempty"`
	Connectors  map[string]string `json:"connectors,omitempty"`
}

// Encode renders the stamp.
func (o AccountOwnership) Encode() string {
	raw, _ := json.Marshal(o)
	return string(raw)
}

// The finding detail for the trusted accounts that remain. A connector-read
// account is named as what it is: an account Vulngraph reads, not one it
// knows the estate operates.
const (
	externalIDOwnershipUnknown = "unknown account ownership — which trusted accounts belong to this estate was not read this sweep, so every one is reported as a possible third party"
	externalIDMemberListUnread = "unknown account ownership — the trusted accounts are not members of an organization whose member list was read, and that list was not read, so they may be member accounts you operate"
	externalIDThirdParty       = "the trusted accounts are not members of any organization whose member list was read: possibly third-party accounts"
	externalIDConnectorOnly    = "trusts an account Vulngraph reads (%s); reading an account does not show who operates it, so whether it is a sibling or a vendor is unknown"
)

// trustedOwnership reads the stamp. read is false when the sync stamped
// nothing, or the stamp does not parse: then no account is exempt.
func trustedOwnership(a asset.Asset) (own AccountOwnership, read bool) {
	raw, ok := a.Metadata["trusted_account_ownership"] // MetaTrustedAccountOwnership, spelled out: keyscan derives RequiredKeys from literal lookups only
	if !ok || json.Unmarshal([]byte(raw), &own) != nil {
		return AccountOwnership{}, false
	}
	return own, true
}

// connectorOnly reports whether every reported principal sits in an account
// only a connector reads, and names those connectors.
func connectorOnly(a asset.Asset, principals []string) (only bool, readers string) {
	own, read := trustedOwnership(a)
	if !read || len(principals) == 0 {
		return false, ""
	}
	var named []string
	for _, p := range principals {
		m := principalAccount.FindStringSubmatch(p)
		if m == nil || own.Connectors[m[1]] == "" {
			return false, ""
		}
		named = append(named, "account "+m[1]+", connector "+own.Connectors[m[1]])
	}
	slices.Sort(named)
	return true, strings.Join(slices.Compact(named), "; ")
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
// account, and a member of an organization whose member list was read
// (trustedOwnership) are left out; membershipUnread
// reports that the management account could not be recognised because
// membership was unread.
func unguardedForeignTrust(a asset.Asset) (principals []string, membershipUnread bool) {
	stmts, _, ok := roleTrust(a)
	if !ok || a.AccountID == "" || isServiceLinkedRole(a) {
		return nil, false
	}
	management, read := roleOrganizationManagement(a)
	own, _ := trustedOwnership(a)
	ours := map[string]bool{}
	for _, acct := range own.Members {
		ours[acct] = true
	}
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
				continue // a member of an organization the estate operates (trustedOwnership)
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
	Description: "This role's trust policy lets a specific other account assume it and requires neither sts:ExternalId nor an organisation condition. When that account belongs to a vendor, any other customer of the vendor can make the vendor assume this role for them (the confused deputy). Neither fires: a trusted service-linked role, in any account, whose credentials only its AWS service holds, so no other customer can make it act for them; and the role's own AWS Organization management account, which is inside the organization. Nor does a member of an organization whose member list a management sweep read recently. A trusted account only a connector reads still fires, at low: Vulngraph reading an account does not show who operates it. Any other trusted account fires at medium, and the finding says whether it is outside every organization read or its ownership was not read.",
	Remediation: "Add a Condition to the trust statement: `\"StringEquals\": {\"sts:ExternalId\": \"<unique value from the vendor>\"}`, or `aws:PrincipalOrgID` for an account in your own organisation. CLI: `aws iam update-assume-role-policy --role-name NAME --policy-document file://trust.json`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderAWS,
	AssetType:   "iam_role",
	Violates:    foreignAccountTrustWithoutExternalID,
	SeverityFor: func(a asset.Asset) finding.Severity {
		principals, _ := unguardedForeignTrust(a)
		if only, _ := connectorOnly(a, principals); only {
			return finding.SeverityLow
		}
		return finding.SeverityMedium
	},
	EvidenceFor: func(a asset.Asset) map[string]string {
		principals, unread := unguardedForeignTrust(a)
		ev := map[string]string{"trusted_principals": strings.Join(principals, ",")}
		if unread {
			ev["organization_membership"] = externalIDUnreadMembership
		}
		own, read := trustedOwnership(a)
		only, readers := connectorOnly(a, principals)
		switch {
		case only:
			ev["account_ownership"] = fmt.Sprintf(externalIDConnectorOnly, readers)
		case !read:
			ev["account_ownership"] = externalIDOwnershipUnknown
		case !own.MembersRead:
			ev["account_ownership"] = externalIDMemberListUnread
		default:
			ev["account_ownership"] = externalIDThirdParty
		}
		if len(own.Members) > 0 {
			ev["trusted_organization_members_not_reported"] = strings.Join(own.Members, ",")
		}
		return ev
	},
	TableProbes: []string{externalIDProbe},
}
