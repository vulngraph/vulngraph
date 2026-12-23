package ciem

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func trustNaming(principal, condition string) map[string]string {
	return map[string]string{"trust_policy": `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole"` + condition + `}]}`}
}

// The live shape: staging-web holds sts:AssumeRole on one role whose own
// privilege tier is unknown. An assume-chain path is proven when a principal
// it can reach is known to be of a higher tier, disproven only when every
// principal it reaches grants nothing the holder does not already hold, and
// unknown otherwise. A sideways move into wider data access (s3:* where the
// holder has none) is a real escalation of reach, so it is unknown, never
// disproven: AWS tiers do not model data access.
func TestAnalyze_AssumeChainEscalationVerdict(t *testing.T) {
	const acct, noSCP = "111111111111", "333333333333"
	arn := func(account, name string) string { return "arn:aws:iam::" + account + ":role/" + name }
	stmt := func(action, resource string) string {
		return `{\"Effect\":\"Allow\",\"Action\":\"` + action + `\",\"Resource\":\"` + resource + `\"}`
	}
	assume := func(target string, more ...string) string {
		return identityPolicy(stmt("sts:AssumeRole", target) + joinStatements(more))
	}
	rewrite := func(target string, more ...string) string {
		return identityPolicy(stmt("iam:UpdateAssumeRolePolicy", target) + joinStatements(more))
	}
	allowAll := identityPolicy(stmt("*", "*"))
	readS3 := stmt("s3:GetObject", "*")
	accountRoot := trustNaming("arn:aws:iam::"+acct+":root", "")
	fixtures := func() []asset.Asset {
		gateway := roleAsset(arn(acct, "external-gateway"), accountRoot, "")
		delete(gateway.Metadata, "policies") // the target's permission set was not read
		in := []asset.Asset{
			roleAsset(arn(acct, "admin"), trustNaming(arn(acct, "hopper"), ""), allowAll),
			roleAsset(arn(acct, "admin-for-ci"), trustNaming(arn(acct, "ci"), ""), allowAll),
			roleAsset(arn(acct, "admin-gated"), trustNaming(arn(acct, "hopper-gated"), `,"Condition":{"StringEquals":{"sts:ExternalId":"x"}}`), allowAll),
			roleAsset(arn(acct, "reader"), accountRoot, identityPolicy(readS3)),
			roleAsset(arn(acct, "data"), accountRoot, identityPolicy(stmt("s3:*", "*")+","+stmt("secretsmanager:GetSecretValue", "*"))),
			roleAsset(arn(acct, "putter"), accountRoot, identityPolicy(stmt("iam:PutRolePolicy", "*"))),
			gateway,
		}
		for i := range in {
			in[i].AccountID = acct
		}
		// Policies read, SCP coverage unread: an upper bound, not a measurement.
		for _, r := range []asset.Asset{roleAsset(arn(noSCP, "reader"), trustNaming("*", ""), identityPolicy(readS3)), roleAsset(arn(noSCP, "admin"), trustNaming("*", ""), allowAll)} {
			r.AccountID = noSCP
			in = append(in, r)
		}
		return in
	}
	w15, w16 := proofDetails["aws-privesc-15"], proofDetails["aws-privesc-16"]

	tests := []struct {
		name   string
		source asset.Asset
		rule   string
		want   string
		detail string
	}{
		{"assume a role whose tier is unknown (live staging-web)", roleAsset(arn(acct, "staging-web"), nil, assume(arn(acct, "external-gateway"))), "aws-privesc-15", EscalationUnknown, w15.unknown},
		{"assume an admin role that trusts it", roleAsset(arn(acct, "hopper"), nil, assume(arn(acct, "admin"))), "aws-privesc-15", EscalationProven, w15.proven},
		{"assume a role with data access it lacks", roleAsset(arn(acct, "ci-plain"), nil, assume(arn(acct, "data"))), "aws-privesc-15", EscalationUnknown, w15.unknown},
		{"assume a role whose grants it already holds", roleAsset(arn(acct, "hopper-superset"), nil, assume(arn(acct, "reader"), readS3)), "aws-privesc-15", EscalationDisproven, w15.disproven},
		{"assume a read role it holds less than", roleAsset(arn(acct, "hopper-plain"), nil, assume(arn(acct, "reader"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume an admin whose trust does not admit it", roleAsset(arn(acct, "outsider"), nil, assume(arn(acct, "admin-for-ci"))), "aws-privesc-15", EscalationDisproven, ""},
		{"assume an admin whose trust admits it only under a Condition", roleAsset(arn(acct, "hopper-gated"), nil, assume(arn(acct, "admin-gated"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a role with escalation paths it lacks", roleAsset(arn(acct, "hopper-putter"), nil, assume(arn(acct, "putter"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a role whose escalation paths it already holds", roleAsset(arn(acct, "hopper-putter-2"), nil, assume(arn(acct, "putter"), stmt("iam:PutRolePolicy", "*"))), "aws-privesc-15", EscalationDisproven, ""},
		{"assume a read role whose SCP coverage was not read", roleAsset(arn(acct, "hopper-noscp"), nil, assume(arn(noSCP, "reader"), readS3)), "aws-privesc-15", EscalationUnknown, ""},
		{"assume an admin whose SCP coverage was not read", roleAsset(arn(acct, "hopper-noscp-admin"), nil, assume(arn(noSCP, "admin"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a role outside the sweep", roleAsset(arn(acct, "hopper-far"), nil, assume("arn:aws:iam::999999999999:role/vendor")), "aws-privesc-15", EscalationUnknown, ""},
		{"assume any role, and an admin's trust admits it", roleAsset(arn(acct, "ci"), nil, assume("*")), "aws-privesc-15", EscalationProven, ""},
		{"assume any role, only a conditional admin trust admits it", roleAsset(arn(acct, "hopper-gated"), nil, assume("*")), "aws-privesc-15", EscalationUnknown, ""},
		{"assume any role, no admin's trust admits it", roleAsset(arn(acct, "hopper-any"), nil, assume("*")), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a pattern covering an admitting admin", roleAsset(arn(acct, "ci"), nil, assume(arn(acct, "admin-*"))), "aws-privesc-15", EscalationProven, ""},
		{"admin holder's wildcard grant is never disproven", roleAsset(arn(acct, "root-like"), nil, allowAll), "aws-privesc-15", EscalationUnknown, ""},
		{"rewrite any trust in an account holding an admin", roleAsset(arn(acct, "trust-writer"), nil, rewrite("*")), "aws-privesc-16", EscalationProven, w16.proven},
		{"rewrite the trust of an unread role", roleAsset(arn(acct, "trust-writer-one"), nil, rewrite(arn(acct, "external-gateway"))), "aws-privesc-16", EscalationUnknown, w16.unknown},
		{"rewrite the trust of a role with grants it lacks", roleAsset(arn(acct, "trust-writer-two"), nil, rewrite(arn(acct, "reader"))), "aws-privesc-16", EscalationUnknown, w16.unknown},
		{"rewrite the trust of a role whose grants it holds", roleAsset(arn(acct, "trust-writer-three"), nil, rewrite(arn(acct, "reader"), readS3)), "aws-privesc-16", EscalationDisproven, w16.disproven},
		{"a grant-writing technique is an escalation by construction", roleAsset(arn(acct, "putter-2"), nil,
			identityPolicy(stmt("iam:PutRolePolicy", "*"))), "aws-privesc-06", EscalationProven, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.source.AccountID = acct
			in := append(fixtures(), tc.source)
			for i := range in {
				in[i].Metadata["permission_boundary_complete"] = "true"
			}
			in = append(in, orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true}))
			found := findingFor(t, AnalyzeIAMAssets(context.Background(), in), tc.source.ID, tc.rule)
			require.Equal(t, tc.want, found.Escalation)
			if tc.detail != "" {
				require.Equal(t, tc.detail, found.EscalationDetail)
			}
		})
	}
}

func joinStatements(more []string) string {
	out := ""
	for _, m := range more {
		out += "," + m
	}
	return out
}

// Trust admission counts only an unconditional Allow of sts:AssumeRole: by
// name, by an unconditional public "*", or by account delegation.
func TestTrustAdmits(t *testing.T) {
	const holder = "arn:aws:iam::111111111111:role/ci"
	role := func(meta map[string]string) asset.Asset {
		return asset.Asset{ID: "r", Type: "iam_role", Metadata: meta}
	}
	tests := []struct {
		name string
		role asset.Asset
		want admission
	}{
		{"named", role(trustNaming(holder, "")), admissionGranted},
		{"account root", role(trustNaming("arn:aws:iam::111111111111:root", "")), admissionGranted},
		{"public", role(trustNaming("*", "")), admissionGranted},
		{"public with an org condition", role(trustNaming("*", `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}`)), admissionUnknown},
		{"named with ExternalId", role(trustNaming(holder, `,"Condition":{"StringEquals":{"sts:ExternalId":"x"}}`)), admissionUnknown},
		{"named with MFA", role(trustNaming(holder, `,"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}`)), admissionUnknown},
		{"account root with SourceArn", role(trustNaming("arn:aws:iam::111111111111:root", `,"Condition":{"ArnLike":{"aws:SourceArn":"arn:aws:x"}}`)), admissionUnknown},
		{"another principal", role(trustNaming("arn:aws:iam::111111111111:role/other", "")), admissionRefused},
		{"another account", role(trustNaming("arn:aws:iam::222222222222:root", "")), admissionRefused},
		{"no trust policy", role(map[string]string{}), admissionUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, trustAdmits(tc.role, holder))
		})
	}
}

// A role in another account, read and graded by that account's connector,
// decides a cross-account assume-chain path: CIEM runs per sweep. An admin
// grade proves whatever its age; a read disproves only when fresh and only
// when its grants are contained in the holder's.
func TestResolveExternalTargets_UsesOtherConnectorsGrades(t *testing.T) {
	const acct = "111111111111"
	now := time.Unix(1_800_000_000, 0)
	vendor := "arn:aws:iam::999999999999:role/vendor"
	holder := "arn:aws:iam::" + acct + ":role/hopper-far"
	readS3 := `{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}`
	source := roleAsset(holder, map[string]string{"permission_boundary_complete": "true"},
		identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+vendor+`\"},`+readS3))
	source.AccountID = acct
	org := orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true})
	stored := func(tier, policies string, age time.Duration) asset.Asset {
		meta := trustNaming(holder, "")
		meta[MetaPrivilegeTier], meta["policies"], meta[MetaAWSOrganizationComplete] = tier, policies, "true"
		return asset.Asset{ID: vendor, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "999999999999", Metadata: meta, LastSeen: now.Add(-age)}
	}
	contained, wider := identityPolicy(readS3), identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"s3:*\",\"Resource\":\"*\"}`)
	ungraded := stored(TierAdmin, contained, 0)
	delete(ungraded.Metadata, "policies")

	tests := []struct {
		name   string
		stored []asset.Asset
		want   string
	}{
		{"graded admin", []asset.Asset{stored(TierAdmin, contained, 0)}, EscalationProven},
		{"graded admin, stale", []asset.Asset{stored(TierAdmin, contained, 72*time.Hour)}, EscalationProven},
		{"graded can_escalate_to_admin", []asset.Asset{stored(TierCanEscalateToAdmin, contained, 0)}, EscalationProven},
		{"graded standard, fresh, contained", []asset.Asset{stored(TierStandard, contained, time.Hour)}, EscalationDisproven},
		{"graded standard, stale", []asset.Asset{stored(TierStandard, contained, 72*time.Hour)}, EscalationUnknown},
		{"graded standard, wider data access", []asset.Asset{stored(TierStandard, wider, time.Hour)}, EscalationUnknown},
		{"graded high", []asset.Asset{stored(TierHigh, contained, 0)}, EscalationUnknown},
		{"stored but not graded", []asset.Asset{ungraded}, EscalationUnknown},
		{"not stored", nil, EscalationUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := AnalyzeIAMAssets(context.Background(), []asset.Asset{source, org})
			require.Equal(t, EscalationUnknown, findingFor(t, res, source.ID, "aws-privesc-15").Escalation)
			require.Equal(t, []string{vendor}, res.ExternalTargetIDs())
			res.ResolveExternalTargets(tc.stored, now)
			require.Equal(t, tc.want, findingFor(t, res, source.ID, "aws-privesc-15").Escalation)
		})
	}
}

func findingFor(t *testing.T, res AnalysisResult, principal, rule string) PrivescFinding {
	t.Helper()
	for _, f := range res.Findings {
		if f.PrincipalID == principal && f.RuleID == rule {
			return f
		}
	}
	require.FailNow(t, "the path is still detected and reported", "%s %s", principal, rule)
	return PrivescFinding{}
}
