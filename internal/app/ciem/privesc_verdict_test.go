package ciem

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The live shape: staging-web holds sts:AssumeRole on one role whose own
// privilege tier is unknown. An assume-chain path is proven when a principal it
// reaches is known to be more privileged, disproven only when every principal
// it reaches was fully read and none is, and unknown otherwise — including a
// target whose policies were read but whose SCP coverage was not, a target in
// another account, and a wildcard grant with no admitting admin in the sweep.
func TestAnalyze_AssumeChainEscalationVerdict(t *testing.T) {
	const acct, noSCP = "111111111111", "333333333333"
	arn := func(account, name string) string { return "arn:aws:iam::" + account + ":role/" + name }
	assume := func(target string) string {
		return identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"` + target + `\"}`)
	}
	rewrite := func(target string) string {
		return identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"iam:UpdateAssumeRolePolicy\",\"Resource\":\"` + target + `\"}`)
	}
	allowAll := identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}`)
	readS3 := identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}`)
	trusting := func(principal string) map[string]string {
		return map[string]string{"trust_policy": `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole"}]}`}
	}
	fixtures := func() []asset.Asset {
		gateway := roleAsset(arn(acct, "external-gateway"), nil, "")
		delete(gateway.Metadata, "policies") // the target's permission set was not read
		in := []asset.Asset{
			roleAsset(arn(acct, "admin"), nil, allowAll),
			roleAsset(arn(acct, "admin-for-ci"), trusting(arn(acct, "ci")), allowAll),
			roleAsset(arn(acct, "reader"), nil, readS3),
			roleAsset(arn(acct, "putter"), nil, identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"iam:PutRolePolicy\",\"Resource\":\"*\"}`)),
			gateway,
		}
		for i := range in {
			in[i].AccountID = acct
		}
		// Policies read, SCP coverage unread: an upper bound, not a measurement.
		for _, r := range []asset.Asset{roleAsset(arn(noSCP, "reader"), nil, readS3), roleAsset(arn(noSCP, "admin"), nil, allowAll)} {
			r.AccountID = noSCP
			in = append(in, r)
		}
		return in
	}

	tests := []struct {
		name   string
		source asset.Asset
		rule   string
		want   string
		detail string
	}{
		{"assume a role whose tier is unknown (live staging-web)", roleAsset(arn(acct, "staging-web"), nil, assume(arn(acct, "external-gateway"))), "aws-privesc-15", EscalationUnknown, proofDetails["aws-privesc-15"].unknown},
		{"assume an admin role", roleAsset(arn(acct, "hopper"), nil, assume(arn(acct, "admin"))), "aws-privesc-15", EscalationProven, proofDetails["aws-privesc-15"].proven},
		{"assume a fully read role no more privileged", roleAsset(arn(acct, "hopper-plain"), nil, assume(arn(acct, "reader"))), "aws-privesc-15", EscalationDisproven, proofDetails["aws-privesc-15"].disproven},
		{"assume a role with escalation paths of its own", roleAsset(arn(acct, "hopper-putter"), nil, assume(arn(acct, "putter"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a read role whose SCP coverage was not read", roleAsset(arn(acct, "hopper-noscp"), nil, assume(arn(noSCP, "reader"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume an admin whose SCP coverage was not read", roleAsset(arn(acct, "hopper-noscp-admin"), nil, assume(arn(noSCP, "admin"))), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a role outside the sweep", roleAsset(arn(acct, "hopper-far"), nil, assume("arn:aws:iam::999999999999:role/vendor")), "aws-privesc-15", EscalationUnknown, ""},
		{"assume any role, and an admin's trust admits it", roleAsset(arn(acct, "ci"), nil, assume("*")), "aws-privesc-15", EscalationProven, ""},
		{"assume any role, no admin's trust admits it", roleAsset(arn(acct, "hopper-any"), nil, assume("*")), "aws-privesc-15", EscalationUnknown, ""},
		{"assume a pattern covering an admitting admin", roleAsset(arn(acct, "ci"), nil, assume(arn(acct, "admin-*"))), "aws-privesc-15", EscalationProven, ""},
		{"already admin", roleAsset(arn(acct, "root-like"), nil, allowAll), "aws-privesc-15", EscalationDisproven, proofSourceAdmin},
		{"rewrite any trust in an account holding an admin", roleAsset(arn(acct, "trust-writer"), nil, rewrite("*")), "aws-privesc-16", EscalationProven, proofDetails["aws-privesc-16"].proven},
		{"rewrite the trust of an unread role", roleAsset(arn(acct, "trust-writer-one"), nil, rewrite(arn(acct, "external-gateway"))), "aws-privesc-16", EscalationUnknown, proofDetails["aws-privesc-16"].unknown},
		{"rewrite the trust of a fully read reader", roleAsset(arn(acct, "trust-writer-two"), nil, rewrite(arn(acct, "reader"))), "aws-privesc-16", EscalationDisproven, proofDetails["aws-privesc-16"].disproven},
		{"a grant-writing technique is an escalation by construction", roleAsset(arn(acct, "putter-2"), nil,
			identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"iam:PutRolePolicy\",\"Resource\":\"*\"}`)), "aws-privesc-06", EscalationProven, ""},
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

// A role in another account, read and graded by that account's connector, is
// what decides a cross-account assume-chain path: CIEM runs per sweep, so
// without this every cross-account AssumeRole stayed unknown.
func TestResolveExternalTargets_UsesOtherConnectorsGrades(t *testing.T) {
	const acct = "111111111111"
	vendor := "arn:aws:iam::999999999999:role/vendor"
	source := roleAsset("arn:aws:iam::"+acct+":role/hopper-far", map[string]string{"permission_boundary_complete": "true"},
		identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"`+vendor+`\"}`))
	source.AccountID = acct
	org := orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true})
	graded := func(tier string) asset.Asset {
		return asset.Asset{ID: vendor, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "999999999999",
			Metadata: map[string]string{MetaPrivilegeTier: tier, "policies": "[]", MetaAWSOrganizationComplete: "true"}}
	}
	ungraded := graded(TierAdmin)
	delete(ungraded.Metadata, "policies")

	tests := []struct {
		name   string
		stored []asset.Asset
		want   string
	}{
		{"other connector graded it admin", []asset.Asset{graded(TierAdmin)}, EscalationProven},
		{"other connector graded it standard", []asset.Asset{graded(TierStandard)}, EscalationDisproven},
		{"other connector graded it high", []asset.Asset{graded(TierHigh)}, EscalationUnknown},
		{"stored but not graded", []asset.Asset{ungraded}, EscalationUnknown},
		{"not stored", nil, EscalationUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := AnalyzeIAMAssets(context.Background(), []asset.Asset{source, org})
			require.Equal(t, EscalationUnknown, findingFor(t, res, source.ID, "aws-privesc-15").Escalation)
			require.Equal(t, []string{vendor}, res.ExternalTargetIDs())
			res.ResolveExternalTargets(tc.stored)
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
