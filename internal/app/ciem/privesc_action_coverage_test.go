package ciem

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestContainedActionPatterns(t *testing.T) {
	for _, tc := range []struct {
		holder, target string
		want           bool
	}{
		{"s3:Get?", "s3:Get*", false},
		{"s3:Get*", "s3:Get?", true},
		{"s3:Get?", "s3:Get?", true},
		{"s3:*", "s3:Get*", true},
		{"*", "s3:Get?", true},
		{"s3:Get?", "s3:GetX", true},
		{"s3:Get?", "s3:Get", false},
		{"s3:Get?", "s3:GetXX", false},
		{"S3:GET*", "s3:get?", true},
		{"s3:Get?X", "s3:Get*X", false},
		{"s3:Get*", "s3:Put*", false},
	} {
		t.Run(tc.holder+"_"+tc.target, func(t *testing.T) {
			require.Equal(t, tc.want, contained([]EffectivePermission{allow(tc.holder, "*")}, []EffectivePermission{allow(tc.target, "*")}))
		})
	}
}

func TestAnalyzeAssumeChainWildcardTargetNotContained(t *testing.T) {
	const acct = "111111111111"
	const source = "arn:aws:iam::111111111111:role/example"
	const target = "arn:aws:iam::111111111111:role/reader"
	stmt := func(action, resource string) string {
		return `{\"Effect\":\"Allow\",\"Action\":\"` + action + `\",\"Resource\":\"` + resource + `\"}`
	}
	input := []asset.Asset{
		roleAsset(source, nil, identityPolicy(stmt("sts:AssumeRole", target)+","+stmt("s3:Get?", "*"))),
		roleAsset(target, trustNaming(source, ""), identityPolicy(stmt("s3:Get*", "*"))),
	}
	for i := range input {
		input[i].AccountID = acct
		input[i].Metadata["permission_boundary_complete"] = "true"
		input[i].Metadata[MetaAWSRoleListingComplete] = "true"
	}
	input = append(input, orgAsset(t, AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true}))
	f := findingFor(t, AnalyzeIAMAssets(context.Background(), input), source, "aws-privesc-15")
	require.Equal(t, EscalationUnknown, f.Escalation)
	require.Contains(t, f.EscalationDetail, "grants permissions this principal does not hold")
}

func TestContainedNotActionDoesNotCoverIntersectingTargetPattern(t *testing.T) {
	h := allow("", "*")
	h.NotActions = []string{"s3:GetObject"}
	require.False(t, contained([]EffectivePermission{h}, []EffectivePermission{allow("s3:Get*", "*")}))
}
