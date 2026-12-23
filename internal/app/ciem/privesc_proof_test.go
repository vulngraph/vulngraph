package ciem

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The live shape: staging-web holds sts:AssumeRole on one role, and that role's
// own privilege tier is unknown (its permissions were not fully read). That is
// a privilege-escalation candidate, not a proven escalation. An assume-chain
// path is proven only when a target it reaches is known to be more privileged.
func TestAnalyze_AssumeChainEscalationNeedsAKnownHigherTarget(t *testing.T) {
	const acct = "111111111111"
	arn := func(name string) string { return "arn:aws:iam::" + acct + ":role/" + name }
	assume := func(target string) string {
		return identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"` + target + `\"}`)
	}
	admin := roleAsset(arn("admin"), nil, identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}`))
	reader := roleAsset(arn("reader"), nil, identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}`))
	gateway := roleAsset(arn("external-gateway"), nil, "")
	delete(gateway.Metadata, "policies") // the target's permission set was not read: tier unknown

	tests := []struct {
		name       string
		source     asset.Asset
		rule       string
		wantProven bool
	}{
		{"assume a role whose tier is unknown (live staging-web)", roleAsset(arn("staging-web"), nil, assume(arn("external-gateway"))), "aws-privesc-15", false},
		{"assume an admin role", roleAsset(arn("hopper"), nil, assume(arn("admin"))), "aws-privesc-15", true},
		{"assume a role no more privileged", roleAsset(arn("hopper-plain"), nil, assume(arn("reader"))), "aws-privesc-15", false},
		{"assume a role outside the sweep", roleAsset(arn("hopper-far"), nil, assume("arn:aws:iam::999999999999:role/vendor")), "aws-privesc-15", false},
		{"assume any role", roleAsset(arn("hopper-any"), nil, assume("*")), "aws-privesc-15", false},
		{"rewrite any trust in an account holding an admin", roleAsset(arn("trust-writer"), nil,
			identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"iam:UpdateAssumeRolePolicy\",\"Resource\":\"*\"}`)), "aws-privesc-16", true},
		{"rewrite the trust of a role whose tier is unknown", roleAsset(arn("trust-writer-one"), nil,
			identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"iam:UpdateAssumeRolePolicy\",\"Resource\":\"`+arn("external-gateway")+`\"}`)), "aws-privesc-16", false},
		{"a grant-writing technique is an escalation by construction", roleAsset(arn("putter"), nil,
			identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"iam:PutRolePolicy\",\"Resource\":\"*\"}`)), "aws-privesc-06", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := []asset.Asset{tc.source, admin, reader, gateway}
			for i := range in {
				in[i].AccountID = acct
				in[i].Metadata["permission_boundary_complete"] = "true"
			}
			in = append(in, orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true}))
			res := AnalyzeIAMAssets(context.Background(), in)
			var found *PrivescFinding
			for i, f := range res.Findings {
				if f.PrincipalID == tc.source.ID && f.RuleID == tc.rule {
					found = &res.Findings[i]
				}
			}
			require.NotNil(t, found, "the path is still detected and reported")
			require.Equal(t, tc.wantProven, found.EscalationProven)
			if assumeChainRules[tc.rule] {
				require.NotEmpty(t, found.EscalationDetail)
			}
			if !tc.wantProven {
				require.Equal(t, proofTargetUnknown, found.EscalationDetail)
			}
		})
	}
}
