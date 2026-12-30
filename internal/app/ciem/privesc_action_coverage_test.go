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

// Soundness property: whenever contained reports holder covers target, every
// concrete action matched by target must also be matched by holder.
func TestContainedActionPatternSoundnessProperty(t *testing.T) {
	alphabet := []string{"a", "b", "?", "*"}
	var patterns []string
	var build func(cur string, depth int)
	build = func(cur string, depth int) {
		if cur != "" {
			patterns = append(patterns, "s:"+cur)
		}
		if depth == 3 {
			return
		}
		for _, ch := range alphabet {
			build(cur+ch, depth+1)
		}
	}
	build("", 0)

	var concrete []string
	var buildConcrete func(cur string, depth int)
	buildConcrete = func(cur string, depth int) {
		concrete = append(concrete, "s:"+cur)
		if depth == 4 {
			return
		}
		for _, ch := range []string{"a", "b"} {
			buildConcrete(cur+ch, depth+1)
		}
	}
	buildConcrete("", 0)

	for _, hp := range patterns {
		h := []EffectivePermission{allow(hp, "*")}
		for _, tp := range patterns {
			if !contained(h, []EffectivePermission{allow(tp, "*")}) {
				continue
			}
			for _, s := range concrete {
				if WildcardMatch(tp, s) {
					require.Truef(t, WildcardMatch(hp, s),
						"unsound coverage: holder %q claimed to cover target %q, but concrete %q matches target and not holder", hp, tp, s)
				}
			}
		}
	}
}
