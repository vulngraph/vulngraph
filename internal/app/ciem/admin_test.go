package ciem

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const adminAccount = "111"

// policySet renders a collected policy list ({name,type,document}) the way the
// AWS collector stores it in metadata["policies"].
func policySet(t *testing.T, entries ...map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(entries)
	require.NoError(t, err)
	return string(raw)
}

func policyEntry(t *testing.T, typ string, statements ...map[string]any) map[string]any {
	t.Helper()
	doc, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
	require.NoError(t, err)
	return map[string]any{"name": typ + "-policy", "type": typ, "document": string(doc)}
}

func allowStatement(action, resource any) map[string]any {
	return map[string]any{"Effect": "Allow", "Action": action, "Resource": resource}
}

var (
	allowAll     = allowStatement("*", "*")
	allowIAM     = allowStatement("iam:*", "*")
	allowS3Read  = allowStatement("s3:GetObject", "*")
	allowAllMFA  = map[string]any{"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": map[string]any{"Bool": map[string]any{"aws:MultiFactorAuthPresent": "true"}}}
	allowNotIAM  = map[string]any{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}
	denyS3Delete = map[string]any{"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}
	denyIAM      = map[string]any{"Effect": "Deny", "Action": "iam:*", "Resource": "*"}
	denyPassRole = map[string]any{"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"}
	// denyIAMOnOneRole guards one role: whether it takes admin away depends on
	// what the principal would write, so it is unknown.
	denyIAMOnOneRole = map[string]any{"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::111:role/security-audit"}
	denyIAMNoMFA     = map[string]any{"Effect": "Deny", "Action": "iam:*", "Resource": "*",
		"Condition": map[string]any{"BoolIfExists": map[string]any{"aws:MultiFactorAuthPresent": "false"}}}
	denyOnlyS3  = map[string]any{"Effect": "Deny", "NotAction": "s3:*", "Resource": "*"}
	denyLogsMFA = map[string]any{"Effect": "Deny", "Action": "logs:DeleteLogGroup", "Resource": "*",
		"Condition": map[string]any{"Bool": map[string]any{"aws:MultiFactorAuthPresent": "false"}}}
)

// SCP documents: the common guardrails a member account sits under.
const (
	scpGuardrails = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},` +
		`{"Effect":"Deny","Action":["organizations:LeaveOrganization","cloudtrail:DeleteTrail","cloudtrail:StopLogging"],"Resource":"*"}]}`
	scpRegionLock = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},` +
		`{"Effect":"Deny","NotAction":["iam:*","organizations:*","sts:*","support:*","cloudfront:*","route53:*"],"Resource":"*",` +
		`"Condition":{"StringNotEquals":{"aws:RequestedRegion":["eu-west-1"]}}}]}`
	// scpRegionLockAll locks every action to one region, IAM and STS included:
	// whether the principal keeps admin depends on the region it calls.
	scpRegionLockAll = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},` +
		`{"Effect":"Deny","NotAction":["support:*"],"Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["eu-west-1"]}}}]}`
	scpDenyIAM = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`
	// The same allow-list written two ways: an unconditional "Deny every
	// action but these" and an Allow of only these. Both cap the principal
	// to IAM, STS and Organizations, which keeps iam:*: it can attach
	// AdministratorAccess to itself, so both leave admin unknown.
	scpAllowListByDeny = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},` +
		`{"Effect":"Deny","NotAction":["iam:*","sts:*","organizations:*"],"Resource":"*"}]}`
	scpAllowListByAllow  = `{"Statement":[{"Effect":"Allow","Action":["iam:*","sts:*","organizations:*"],"Resource":"*"}]}`
	scpDenyOrganizations = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"organizations:*","Resource":"*"}]}`
)

func adminPrincipal(id, typ string, policies string, meta map[string]string) asset.Asset {
	m := map[string]string{"permission_boundary_complete": "true"}
	if typ == "iam_user" {
		m[MetaGroupPoliciesComplete], m[MetaGroupPolicies] = "true", "[]" // read: in no group
	}
	if policies != "" {
		m["policies"] = policies
	}
	for k, v := range meta {
		m[k] = v
	}
	return asset.Asset{ID: id, Name: id, Type: typ, Provider: asset.ProviderAWS, AccountID: adminAccount, Metadata: m}
}

// The admin signal of an AWS role or user: admin only from an unrestricted
// grant read in full, unknown whenever an unread or approximated piece of
// evidence could be the difference, and "not admin" only when no grant could
// be admin whatever the unread caps say.
func TestAnalyze_AdminVerdict(t *testing.T) {
	standalone := orgAsset(t, AWSOrganizationEvidence{AccountID: adminAccount, Applicability: "exempt", Reason: "standalone", Complete: true})
	memberCapped := func(scp string) asset.Asset {
		return orgAsset(t, orgMember(orgLevel(adminAccount, "r-root", scp), orgLevel("r-root", "", orgFullDocument)))
	}
	unknown := AdminVerdict{}
	// Unknown, though the principal's own policies hold an admin-wide grant:
	// an unconfirmed admin, not merely unread.
	grant := AdminVerdict{Grant: true}
	// Unknown only because the SCPs were not read: admin policies, unconfirmed.
	unlessSCP := AdminVerdict{UnlessSCP: true, Grant: true}
	admin := AdminVerdict{IsAdmin: true, Known: true}
	notAdmin := AdminVerdict{Known: true}
	const slr = "arn:aws:iam::111:role/aws-service-role/sso.amazonaws.com/AWSServiceRoleForSSO"

	for _, tc := range []struct {
		name string
		typ  string
		id   string
		pol  func(t *testing.T) string
		meta map[string]string
		org  *asset.Asset // nil: no organization evidence for the account
		want AdminVerdict
	}{
		{name: "*:* identity grant", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) }, org: &standalone, want: admin},
		{name: "AdministratorAccess as an action list", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowStatement([]string{"*"}, []string{"*"})))
		}, org: &standalone, want: admin},
		{name: "iam user with *:*", typ: "iam_user", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) }, org: &standalone, want: admin},
		{name: "iam:* can attach AdministratorAccess to itself, so it is never not admin", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowIAM)) }, org: &standalone, want: grant},
		{name: "a policy write on itself is admin-equivalent", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowStatement("iam:AttachRolePolicy", "*")))
		}, org: &standalone, want: grant},
		{name: "a policy write only on other roles is not", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowStatement("iam:AttachRolePolicy", "arn:aws:iam::111:role/other")))
		}, org: &standalone, want: notAdmin},
		{name: "NotAction allow widens to * but is not proof", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowNotIAM)) }, org: &standalone, want: grant},
		{name: "conditional *:* is not proof", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAllMFA)) }, org: &standalone, want: grant},
		// Denies: a narrow one leaves admin and is noted; one covering a
		// privilege-relevant action whole takes admin away; one that may or may
		// not (a Condition, a resource scope) leaves it unknown.
		{name: "narrow identity deny stays admin", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyS3Delete)) },
			org: &standalone, want: adminWith("s3:DeleteBucket")},
		{name: "guardrail SCP stays admin", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(scpGuardrails)), want: adminWith("cloudtrail:DeleteTrail", "cloudtrail:StopLogging", "organizations:LeaveOrganization")},
		{name: "region-lock SCP exempting IAM, STS and Organizations stays admin", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(scpRegionLock)), want: adminWith("all but iam:*|organizations:*|sts:*|support:*|cloudfront:*|route53:* (conditional)")},
		{name: "region-lock SCP over IAM too is unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(scpRegionLockAll)), want: grant},
		{name: "conditional deny on a narrow action stays admin", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyLogsMFA)) },
			org: &standalone, want: adminWith("logs:DeleteLogGroup (conditional)")},
		{name: "iam:* deny leaves sts:AssumeRole, so admin is unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyIAM)) }, org: &standalone, want: grant},
		{name: "iam:* deny in a read SCP leaves admin unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(scpDenyIAM)), want: grant},
		{name: "PassRole deny leaves policy writes, so admin is unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyPassRole)) }, org: &standalone, want: grant},
		// Only a Deny of every action, unconditional and on every resource,
		// removes every route to admin.
		{name: "deny of every action on every resource is not admin", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll, map[string]any{"Effect": "Deny", "Action": "*", "Resource": "*"}))
		}, org: &standalone, want: notAdmin},
		{name: "deny of every action outside one role (NotResource) is unknown", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll, map[string]any{"Effect": "Deny", "Action": "*", "NotResource": "arn:aws:iam::111:role/break-glass"}))
		}, org: &standalone, want: grant},
		{name: "deny of all but s3 is not admin", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyOnlyS3)) }, org: &standalone, want: notAdmin},
		{name: "conditional iam deny is unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyIAMNoMFA)) }, org: &standalone, want: grant},
		{name: "iam deny on one role is unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyIAMOnOneRole)) }, org: &standalone, want: grant},
		{name: "iam deny outside one role (NotResource) is unknown", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll, map[string]any{"Effect": "Deny", "Action": "iam:*", "NotResource": "arn:aws:iam::111:role/break-glass"}))
		}, org: &standalone, want: grant},
		{name: "allow-list SCP written as a NotAction Deny that keeps iam:* leaves admin unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(scpAllowListByDeny)), want: grant},
		{name: "the same allow-list SCP written as an Allow leaves admin unknown, as the Deny form does", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(scpAllowListByAllow)), want: grant},
		{name: "organizations:* deny alone is unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(scpDenyOrganizations)), want: grant},
		{name: "sts:AssumeRole deny alone is unknown", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll, map[string]any{"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": "*"}))
		}, org: &standalone, want: grant},
		{name: "Put{Role,User,Group}Policy denied together leave other routes, so admin is unknown", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll, map[string]any{"Effect": "Deny", "Action": []string{"iam:PutRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy"}, "Resource": "*"}))
		}, org: &standalone, want: grant},
		{name: "two of the three Put*Policy denied stays admin", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll, map[string]any{"Effect": "Deny", "Action": []string{"iam:PutRolePolicy", "iam:PutUserPolicy"}, "Resource": "*"}))
		}, org: &standalone, want: adminWith("iam:PutRolePolicy", "iam:PutUserPolicy")},
		{name: "*:* action is near everything: unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowStatement("*:*", "*"))) }, org: &standalone, want: grant},
		{name: "arn:* resource is near everything: unknown", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowStatement("*", "arn:*")))
		}, org: &standalone, want: grant},
		// With its own policy writes denied it cannot grant itself admin, so only
		// the grant's width keeps it unknown.
		{name: "*:* with its own policy writes denied is still near everything: unknown", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowStatement("*:*", "*"),
				map[string]any{"Effect": "Deny", "Action": []string{"iam:AttachRolePolicy", "iam:PutRolePolicy"}, "Resource": "*"}))
		}, org: &standalone, want: grant},
		{name: "admin through a group", typ: "iam_user", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowS3Read)) },
			meta: map[string]string{MetaGroupPolicies: policySet(t, policyEntry(t, "identity", allowAll))}, org: &standalone, want: admin},
		{name: "group Deny on iam leaves admin unknown", typ: "iam_user", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			meta: map[string]string{MetaGroupPolicies: policySet(t, policyEntry(t, "identity", denyIAM))}, org: &standalone, want: grant},
		{name: "user in no group with a read-only grant", typ: "iam_user", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowS3Read)) },
			org: &standalone, want: notAdmin},
		{name: "user whose groups were not read", typ: "iam_user", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowS3Read)) },
			meta: map[string]string{MetaGroupPoliciesComplete: "false", MetaGroupPolicies: ""}, org: &standalone, want: unknown},
		{name: "legacy user with no group evidence", typ: "iam_user", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowS3Read)) },
			meta: map[string]string{MetaGroupPoliciesComplete: "", MetaGroupPolicies: ""}, org: &standalone, want: unknown},
		{name: "boundary deny on iam leaves admin unknown", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll), policyEntry(t, "boundary", allowAll, denyIAM))
		}, org: &standalone, want: grant},
		{name: "boundary limits *:* to s3", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll), policyEntry(t, "boundary", allowStatement("s3:*", "*")))
		}, org: &standalone, want: notAdmin},
		{name: "boundary of *:* leaves *:* whole", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll), policyEntry(t, "boundary", allowAll))
		}, org: &standalone, want: admin},
		{name: "boundary unread over *:*", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			meta: map[string]string{"permission_boundary_complete": "false"}, org: &standalone, want: grant},
		{name: "boundary unread over a read-only grant", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowS3Read)) },
			meta: map[string]string{"permission_boundary_complete": "false"}, org: &standalone, want: notAdmin},
		{name: "SCP unknown over *:*", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) }, want: unlessSCP},
		{name: "SCP unknown over *:* with a narrow deny", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyS3Delete)) }, want: unlessSCP},
		{name: "SCP unknown over a user's *:* through a group", typ: "iam_user", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowS3Read)) },
			meta: map[string]string{MetaGroupPolicies: policySet(t, policyEntry(t, "identity", allowAll))}, want: unlessSCP},
		// Only the unread SCPs may be what keeps it unknown.
		{name: "SCP unknown and the boundary unread", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			meta: map[string]string{"permission_boundary_complete": "false"}, want: grant},
		{name: "SCP unknown and a conditional iam deny", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyIAMNoMFA)) }, want: grant},
		{name: "SCP unknown and an iam:* deny leaves admin unknown", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll, denyIAM)) }, want: grant},
		{name: "SCP unknown and a boundary capping to s3", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowAll), policyEntry(t, "boundary", allowStatement("s3:*", "*")))
		}, want: notAdmin},
		{name: "SCP unknown and a conditional *:* grant", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAllMFA)) }, want: grant},
		{name: "SCP unknown over a read-only grant", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowS3Read)) }, want: notAdmin},
		{name: "SCP read and permitting everything", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(orgFullDocument)), want: admin},
		{name: "SCP read and capping to one action", pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			org: ptr(memberCapped(orgLambdaDocument)), want: notAdmin},
		{name: "policies never read", pol: func(*testing.T) string { return "" }, org: &standalone, want: unknown},
		{name: "policies unparseable", pol: func(*testing.T) string { return `{not json` }, org: &standalone, want: unknown},
		{name: "an identity policy was unread", pol: func(t *testing.T) string {
			return policySet(t, policyEntry(t, "identity", allowS3Read), map[string]any{"name": "unread", "type": "identity", "incomplete": true})
		}, org: &standalone, want: unknown},
		{name: "no grants at all", pol: func(*testing.T) string { return "[]" }, org: &standalone, want: notAdmin},
		{name: "service-linked role: SCPs do not apply, *:* is admin", id: slr, pol: func(t *testing.T) string { return policySet(t, policyEntry(t, "identity", allowAll)) },
			meta: map[string]string{"trust_entry": TrustEntryServiceOnly}, want: admin},
		{name: "service-linked role: scoped grant is not admin without SCP evidence", id: slr, pol: func(t *testing.T) string { return scopedTrustPolicies(t, ssoReservedRoles) },
			meta: map[string]string{"trust_entry": TrustEntryServiceOnly}, want: notAdmin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			typ, id := tc.typ, tc.id
			if typ == "" {
				typ = "iam_role"
			}
			if id == "" {
				id = "arn:aws:iam::111:" + typ[4:] + "/subject"
			}
			principal := adminPrincipal(id, typ, tc.pol(t), tc.meta)
			in := []asset.Asset{principal}
			if tc.org != nil {
				in = append(in, *tc.org)
			}
			res := AnalyzeIAMAssets(context.Background(), in)
			got, ok := res.Admin[id]
			require.True(t, ok, "every AWS role and user gets an admin verdict")
			require.Equal(t, tc.want, got)
			if res.Tiers[id].Tier == TierAdmin {
				require.True(t, got.IsAdmin, "an admin-tier principal is always is_admin")
			}

			stamped := []asset.Asset{principal}
			StampAdmin(stamped, res.Admin)
			isAdmin, known := asset.AdminVerdict(stamped[0])
			require.Equal(t, AdminVerdict{IsAdmin: tc.want.IsAdmin, Known: tc.want.Known}, AdminVerdict{IsAdmin: isAdmin, Known: known}, "the stamp reads back as the verdict")
			require.Equal(t, strings.Join(tc.want.Denies, ", "), stamped[0].Metadata[asset.MetaAdminDenies])
			if !known {
				require.NotContains(t, stamped[0].Metadata, asset.MetaIsAdmin, "an unknown principal carries no is_admin to misread")
			}
			if tc.want.UnlessSCP {
				require.Equal(t, "true", stamped[0].Metadata[asset.MetaAdminUnlessSCP])
				require.False(t, isAdmin, "admin unless SCP is never admin")
			} else {
				require.NotContains(t, stamped[0].Metadata, asset.MetaAdminUnlessSCP)
			}
			// admin_grant is what the identity census counts an unconfirmed
			// admin by, beside admin_unless_scp: one definition for every reader.
			if tc.want.Grant {
				require.Equal(t, "true", stamped[0].Metadata[asset.MetaAdminGrant])
			} else {
				require.NotContains(t, stamped[0].Metadata, asset.MetaAdminGrant)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func adminWith(denies ...string) AdminVerdict {
	return AdminVerdict{IsAdmin: true, Known: true, Denies: denies}
}

// The signal is stated for AWS roles and users only. A GCP service account,
// an Azure principal or an IAM group gets no verdict, and the reader says
// unknown for it whatever its metadata holds.
// One definition of admin: a role with AdministratorAccess and a guardrail
// Deny (organizations:LeaveOrganization) is admin by its admin signal, by its
// own tier and as the source of its paths, so it raises no self-escalation
// finding (only an assume chain that may leave its account, as any identity
// admin does) and no "can escalate" tier; and as a target it is an admin, so an
// assume chain into it is a proven escalation to admin. A guardrail SCP over
// the account changes none of it.
func TestAnalyze_AdminWithAGuardrailDenyIsOneAdmin(t *testing.T) {
	const target = "arn:aws:iam::111:role/ops-admin"
	leaveOrg := map[string]any{"Effect": "Deny", "Action": "organizations:LeaveOrganization", "Resource": "*"}
	stopLoggingNoMFA := map[string]any{"Effect": "Deny", "Action": "cloudtrail:StopLogging", "Resource": "*",
		"Condition": map[string]any{"BoolIfExists": map[string]any{"aws:MultiFactorAuthPresent": "false"}}}
	assume := allowStatement("sts:AssumeRole", target)
	standalone := orgAsset(t, AWSOrganizationEvidence{AccountID: adminAccount, Applicability: "exempt", Reason: "standalone", Complete: true})
	for _, tc := range []struct {
		name string
		org  asset.Asset
		deny map[string]any // the admin's own guardrail
	}{
		{"standalone account", standalone, leaveOrg},
		{"guardrail SCP", orgAsset(t, orgMember(orgLevel(adminAccount, "r-root", scpGuardrails), orgLevel("r-root", "", orgFullDocument))), leaveOrg},
		// Condition-gated guardrails that cover no privilege-relevant action:
		// the tier weighs them as the admin signal does.
		{"conditional region-lock SCP", orgAsset(t, orgMember(orgLevel(adminAccount, "r-root", scpRegionLock), orgLevel("r-root", "", orgFullDocument))), leaveOrg},
		{"conditional cloudtrail:StopLogging deny", standalone, stopLoggingNoMFA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trust := `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111:role/hopper"},"Action":"sts:AssumeRole"}]}`
			admin := adminPrincipal(target, "iam_role", policySet(t, policyEntry(t, "identity", allowAll, tc.deny)), map[string]string{"trust_policy": trust})
			hopper := adminPrincipal("arn:aws:iam::111:role/hopper", "iam_role", policySet(t, policyEntry(t, "identity", assume)), nil)
			res := AnalyzeIAMAssets(context.Background(), []asset.Asset{admin, hopper, tc.org})

			require.True(t, res.Admin[target].IsAdmin)
			require.Equal(t, TierAdmin, res.Tiers[target].Tier, "never can_escalate_to_admin: it is admin")
			for _, f := range res.Findings {
				if f.PrincipalID == target {
					// Only an assume chain that may leave the account is kept, as
					// for any identity admin.
					require.NotEmpty(t, assumeChainRules[f.RuleID], "an admin raises no self-escalation (%s)", f.RuleID)
				}
			}

			require.Equal(t, TierCanEscalateToAdmin, res.Tiers[hopper.ID].Tier)
			var chain *PrivescFinding
			for i := range res.Findings {
				if res.Findings[i].PrincipalID == hopper.ID && res.Findings[i].RuleID == "aws-privesc-15" {
					chain = &res.Findings[i]
				}
			}
			require.NotNil(t, chain)
			require.Equal(t, EscalationProven, chain.Escalation, "a chain into an admin is proven, not unknown: %s", chain.EscalationDetail)
		})
	}
}

// A Condition-gated Deny of iam:* (MFA-gated) may stop a policy-write
// escalation, so that escalation is not proven: the holder grades high, not
// can_escalate_to_admin. A conditional Deny on no privilege-relevant action
// (a region lock exempting IAM) leaves it proven.
func TestAnalyze_ConditionalIAMDenyLeavesEscalationUnproven(t *testing.T) {
	standalone := orgAsset(t, AWSOrganizationEvidence{AccountID: adminAccount, Applicability: "exempt", Reason: "standalone", Complete: true})
	write := allowStatement("iam:CreatePolicyVersion", "*")
	for _, tc := range []struct {
		name string
		deny map[string]any
		want string
	}{
		{"MFA-gated deny of iam:*", denyIAMNoMFA, TierHigh},
		{"conditional deny of logs only", denyLogsMFA, TierCanEscalateToAdmin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := adminPrincipal("arn:aws:iam::111:role/writer", "iam_role", policySet(t, policyEntry(t, "identity", write, tc.deny)), nil)
			res := AnalyzeIAMAssets(context.Background(), []asset.Asset{r, standalone})
			require.Equal(t, tc.want, res.Tiers[r.ID].Tier)
		})
	}
}

// A user whose own policies were not read is no admin, whatever its groups
// hold: an unread policy may carry the Deny that makes it less. Its tier and
// admin signal are unknown and it is no identity admin, so nothing is dropped
// on its account.
func TestAnalyze_UnreadOwnPoliciesAreNeverAdminFromGroups(t *testing.T) {
	standalone := orgAsset(t, AWSOrganizationEvidence{AccountID: adminAccount, Applicability: "exempt", Reason: "standalone", Complete: true})
	u := adminPrincipal("arn:aws:iam::111:user/grouped", "iam_user", "", map[string]string{
		MetaGroupPolicies: policySet(t, policyEntry(t, "identity", allowAll)),
	})
	res := AnalyzeIAMAssets(context.Background(), []asset.Asset{u, standalone})
	require.Equal(t, AdminVerdict{}, res.Admin[u.ID])
	require.Equal(t, TierVerdict{TierUnknown, TierSourceNoPermData}, res.Tiers[u.ID])
	require.False(t, res.proof.identityAdmin[u.ID], "never an identity admin, so no finding or chain of its account is dropped")
	p, err := principalFromAsset(u)
	require.NoError(t, err)
	require.True(t, slices.ContainsFunc(p.Policies, func(pol Policy) bool { return pol.Name == "unread own policies" && pol.Incomplete }),
		"the unread own policies are an unread policy beside the groups' grants, never nothing")

	// What its groups grant is still an escalation found: a group granting
	// iam:CreatePolicyVersion raises aws-privesc-01 though the user's own
	// policies were not read.
	writer := adminPrincipal("arn:aws:iam::111:user/writer", "iam_user", "", map[string]string{
		MetaGroupPolicies: policySet(t, policyEntry(t, "identity", allowStatement("iam:CreatePolicyVersion", "*"))),
	})
	res = AnalyzeIAMAssets(context.Background(), []asset.Asset{writer, standalone})
	require.True(t, slices.ContainsFunc(res.Findings, func(f PrivescFinding) bool { return f.PrincipalID == writer.ID && f.RuleID == "aws-privesc-01" }),
		"a group's escalation is found whether or not the user's own policies were read")
	require.Equal(t, TierUnknown, res.Tiers[writer.ID].Tier)

	// An empty own-policies value with an admin group: the group grant is
	// evaluated, but the principal is not graded admin, so its findings keep
	// their severity rather than being capped as an admin's.
	empty := adminPrincipal("arn:aws:iam::111:user/empty", "iam_user", "", map[string]string{
		"policies": "", MetaGroupPolicies: policySet(t, policyEntry(t, "identity", allowAll)),
	})
	res = AnalyzeIAMAssets(context.Background(), []asset.Asset{empty, standalone})
	require.Equal(t, AdminVerdict{}, res.Admin[empty.ID])
	require.Equal(t, TierUnknown, res.Tiers[empty.ID].Tier)
	require.False(t, res.proof.identityAdmin[empty.ID])
	require.NotEmpty(t, res.Findings)
	require.True(t, slices.ContainsFunc(res.Findings, func(f PrivescFinding) bool { return f.Severity != SeverityLow }),
		"an unobserved principal is never capped as an admin")
}

func TestAnalyze_AdminVerdictOnlyForAWSRolesAndUsers(t *testing.T) {
	group := adminPrincipal("arn:aws:iam::111:group/admins", "iam_group", `[]`, nil)
	sa := asset.Asset{ID: "sa", Type: "gcp_service_account", Provider: asset.ProviderGCP, AccountID: "proj",
		Metadata: map[string]string{"roles": "roles/owner", "permissions": "resourcemanager.projects.setIamPolicy", "permissions_complete": "true"}}
	res := AnalyzeIAMAssets(context.Background(), []asset.Asset{group, sa})
	require.Empty(t, res.Admin)

	sa.Metadata[asset.MetaAdminKnown], sa.Metadata[asset.MetaIsAdmin] = "true", "true"
	_, known := asset.AdminVerdict(sa)
	require.False(t, known, "the reader never states the signal for a principal it does not apply to")
}

// The scored copies the sync folds into the observation carry the admin
// signal, as they carry the tier.
func TestAnalyze_ScoredAssetsCarryAdminSignal(t *testing.T) {
	standalone := orgAsset(t, AWSOrganizationEvidence{AccountID: adminAccount, Applicability: "exempt", Reason: "standalone", Complete: true})
	putter := adminPrincipal("arn:aws:iam::111:role/putter", "iam_role", policySet(t, policyEntry(t, "identity", allowStatement("iam:PutRolePolicy", "*"))), nil)
	res := AnalyzeIAMAssets(context.Background(), []asset.Asset{putter, standalone})
	require.NotEmpty(t, res.ScoredAssets)
	// iam:PutRolePolicy on every role can write a policy onto itself: an
	// unconfirmed admin grant, never "not admin".
	require.Equal(t, AdminVerdict{Grant: true}, res.Admin[putter.ID])
	for _, s := range res.ScoredAssets {
		require.Equal(t, "false", s.Metadata[asset.MetaAdminKnown])
		require.Equal(t, "true", s.Metadata[asset.MetaAdminGrant])
		require.NotContains(t, s.Metadata, asset.MetaIsAdmin)
	}
}

// StampAdmin copies metadata, and a principal that turns unknown loses an
// is_admin left from an earlier verdict.
func TestStampAdmin_CopiesAndClears(t *testing.T) {
	shared := map[string]string{asset.MetaIsAdmin: "true", asset.MetaAdminKnown: "true", asset.MetaAdminDenies: "s3:DeleteBucket"}
	assets := []asset.Asset{{ID: "a", Metadata: shared}, {ID: "b", Metadata: shared}, {ID: "c", Metadata: shared}}
	StampAdmin(assets, map[string]AdminVerdict{"a": {}, "c": {Known: true}})
	require.Equal(t, "false", assets[0].Metadata[asset.MetaAdminKnown])
	require.NotContains(t, assets[0].Metadata, asset.MetaIsAdmin)
	require.NotContains(t, assets[0].Metadata, asset.MetaAdminDenies)
	require.Equal(t, "false", assets[2].Metadata[asset.MetaIsAdmin])
	require.NotContains(t, assets[2].Metadata, asset.MetaAdminDenies, "a principal no longer admin keeps no deny note")
	require.Equal(t, "true", shared[asset.MetaIsAdmin], "stamping one asset must not leak through a shared map")
	require.Equal(t, "true", assets[1].Metadata[asset.MetaIsAdmin])
}

// A user whose groups were not read holds an unknown share of its grants:
// its tier is unknown and it is not graded, never standard with no paths,
// so a throttled group read cannot resolve the findings its groups give it.
func TestAnalyze_UserWithUnreadGroupsIsNotGraded(t *testing.T) {
	standalone := orgAsset(t, AWSOrganizationEvidence{AccountID: adminAccount, Applicability: "exempt", Reason: "standalone", Complete: true})
	for _, tc := range []struct {
		name   string
		meta   map[string]string
		tier   string
		graded bool
	}{
		{"groups read, in none", nil, TierStandard, true},
		{"groups not read", map[string]string{MetaGroupPoliciesComplete: "false", MetaGroupPolicies: ""}, TierUnknown, false},
		{"stored before groups were read", map[string]string{MetaGroupPoliciesComplete: "", MetaGroupPolicies: ""}, TierUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := adminPrincipal("arn:aws:iam::111:user/reader", "iam_user", policySet(t, policyEntry(t, "identity", allowS3Read)), tc.meta)
			res := AnalyzeIAMAssets(context.Background(), []asset.Asset{u, standalone})
			require.Equal(t, tc.tier, res.Tiers[u.ID].Tier)
			stamped := []asset.Asset{u}
			StampAWSOrganizationCoverage(stamped, res.OrganizationPolicyCoverage)
			StampTiers(stamped, res.Tiers)
			require.Equal(t, tc.graded, Graded(stamped[0]))
		})
	}
}

// An empty policies value is no observation: a user holding it is unknown,
// whether or not its groups were read, and an unread group set is an unread
// policy whatever its own policies hold.
func TestAnalyze_EmptyPoliciesUserIsUnknown(t *testing.T) {
	standalone := orgAsset(t, AWSOrganizationEvidence{AccountID: adminAccount, Applicability: "exempt", Reason: "standalone", Complete: true})
	for _, tc := range []struct {
		name string
		meta map[string]string
		tier string
	}{
		{"groups not read", map[string]string{"policies": "", MetaGroupPoliciesComplete: "false", MetaGroupPolicies: ""}, TierUnknown},
		// Neither the tier nor the admin signal is stated from an empty value
		// (Graded alone keeps reading presence, for compliance's projection).
		{"groups read, in none", map[string]string{"policies": ""}, TierUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := adminPrincipal("arn:aws:iam::111:user/blank", "iam_user", "", tc.meta)
			res := AnalyzeIAMAssets(context.Background(), []asset.Asset{u, standalone})
			require.Equal(t, AdminVerdict{}, res.Admin[u.ID], "an empty policy list read nothing, so admin is unknown")
			require.Equal(t, tc.tier, res.Tiers[u.ID].Tier)
		})
	}

	u := adminPrincipal("arn:aws:iam::111:user/blank", "iam_user", "", map[string]string{"policies": "", MetaGroupPoliciesComplete: "false", MetaGroupPolicies: ""})
	p, err := principalFromAsset(u)
	require.NoError(t, err)
	require.True(t, slices.ContainsFunc(p.Policies, func(pol Policy) bool { return pol.Type == PolicyIdentity && pol.Incomplete }),
		"the unread group policies join the principal even when its own policies are empty")
}

// A user whose groups were not read is never graded and never an identity
// admin, whatever tier a stored row carries and whatever its own policies
// grant.
func TestUserWithUnreadGroupsIsNeitherGradedNorIdentityAdmin(t *testing.T) {
	u := asset.Asset{ID: "arn:aws:iam::111:user/u", Type: "iam_user", Provider: asset.ProviderAWS, Metadata: map[string]string{
		MetaPrivilegeTier: TierStandard, "policies": "[]", MetaAWSOrganizationComplete: "true", MetaGroupPoliciesComplete: "false",
	}}
	require.False(t, Graded(u), "a stored standard tier does not grade a user whose groups were not read")

	all := Policy{Type: PolicyIdentity, Document: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`}
	require.False(t, identityAdmin(u, Principal{Provider: "aws", Policies: []Policy{all}}))
	u.Metadata[MetaGroupPoliciesComplete] = "true"
	require.True(t, Graded(u))
	require.True(t, identityAdmin(u, Principal{Provider: "aws", Policies: []Policy{all}}))
}
