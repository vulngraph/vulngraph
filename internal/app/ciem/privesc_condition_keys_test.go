package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A Condition proves nothing either way unless it restricts the holder. A key
// the attacker sets on its own request (a request tag, the tag keys, the
// region) or one every request meets (aws:SecureTransport) is as good as no
// condition, so the path stays proven. aws:PrincipalTag is judged from the
// holder's own tags when they were read: met, the path is proven; failed,
// the grant never applies and there is no path; unread, it is unknown. Only
// the restricting keys (an iam:PolicyARN pin, aws:CalledVia, a source IP or
// VPC, a resource tag) leave a path unproven.
func TestAnalyze_OnlyRestrictingConditionKeysLeaveAPathUnproven(t *testing.T) {
	cond := func(op, key, value string) map[string]any { return map[string]any{op: map[string]any{key: value}} }
	for _, tc := range []struct {
		name      string
		condition map[string]any
		tags      map[string]string
		want      string // "" = no path
	}{
		{"request tag", cond("StringEquals", "aws:RequestTag/team", "ops"), nil, EscalationProven},
		{"tag keys", cond("ForAllValues:StringEquals", "aws:TagKeys", "team"), nil, EscalationProven},
		{"requested region", cond("StringEquals", "aws:RequestedRegion", "eu-west-1"), nil, EscalationProven},
		{"secure transport", cond("Bool", "aws:SecureTransport", "true"), nil, EscalationProven},
		{"principal tag met", cond("StringEquals", "aws:PrincipalTag/team", "security"), map[string]string{"team": "security"}, EscalationProven},
		{"principal tag failed", cond("StringEquals", "aws:PrincipalTag/team", "security"), map[string]string{"team": "web"}, ""},
		{"principal tag absent from read tags", cond("StringEquals", "aws:PrincipalTag/team", "security"), map[string]string{"env": "prod"}, ""},
		{"principal tags unread", cond("StringEquals", "aws:PrincipalTag/team", "security"), nil, EscalationUnknown},
		{"policy pin", cond("ArnEquals", "iam:PolicyARN", "arn:aws:iam::aws:policy/ReadOnlyAccess"), nil, EscalationUnknown},
		{"called via", cond("ForAnyValue:StringEquals", "aws:CalledVia", "cloudformation.amazonaws.com"), nil, EscalationUnknown},
		{"source ip", cond("IpAddress", "aws:SourceIp", "203.0.113.0/24"), nil, EscalationUnknown},
		{"source vpc", cond("StringEquals", "aws:SourceVpc", "vpc-0example"), nil, EscalationUnknown},
		{"resource tag", cond("StringEquals", "aws:ResourceTag/team", "ops"), nil, EscalationUnknown},
		{"service resource tag", cond("StringEquals", "iam:ResourceTag/team", "ops"), nil, EscalationUnknown},
		{"existing object tag", cond("StringEquals", "s3:ExistingObjectTag/team", "ops"), nil, EscalationUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := conditionRole(t, "holder", condAllow("iam:AttachRolePolicy", "*", tc.condition))
			role.Tags = tc.tags
			got := findingsByRule(AnalyzeIAMAssets(t.Context(), []asset.Asset{role}), role.ID)
			f, ok := got["aws-privesc-04"]
			if tc.want == "" {
				require.False(t, ok, "a grant whose condition the holder fails never applies to it")
				return
			}
			require.True(t, ok)
			require.Equal(t, tc.want, f.Escalation)
		})
	}
}

// A role may change attributes only of the instance tagged with its own name
// (ec2:ResourceTag/Name), the instance it already runs on. That grant was
// read as unconditional and graded a proven escalation. A service-prefixed
// resource tag restricts the holder as aws:ResourceTag does, so the path is
// unknown, at most medium, unless the holder can set the tag itself: a free
// Allow of the service's tag action over the gated scope lets it tag any
// instance and then modify it, so the path stays proven.
func TestAnalyze_ResourceTagConditionRestrictsUnlessTheHolderSetsTheTag(t *testing.T) {
	const instances = "arn:aws:ec2:us-east-2:111111111111:instance/*"
	tagged := func(key, value string) map[string]any {
		return map[string]any{"StringEquals": map[string]any{key: value}}
	}
	modify := condAllow("ec2:ModifyInstanceAttribute", instances, tagged("ec2:ResourceTag/Name", "web-1"))
	for _, tc := range []struct {
		name       string
		rule       string
		statements []map[string]any
		want       string
		severity   string
		detail     string
	}{
		{"no tag grant", "aws-privesc-18", []map[string]any{modify},
			EscalationUnknown, SeverityMedium, "ec2:ModifyInstanceAttribute (ec2:ResourceTag/Name)"},
		{"unconditional ec2:CreateTags", "aws-privesc-18", []map[string]any{modify, condAllow("ec2:CreateTags", "*", nil)},
			EscalationProven, SeverityHigh, ""},
		// AWS authorizes tag:TagResources only for a caller that also holds
		// the service's own tag action, so on its own it sets no tag.
		{"tag:TagResources alone", "aws-privesc-18", []map[string]any{modify, condAllow("tag:TagResources", "*", nil)},
			EscalationUnknown, SeverityMedium, "ec2:ModifyInstanceAttribute (ec2:ResourceTag/Name)"},
		{"tag:TagResources with ec2:CreateTags", "aws-privesc-18",
			[]map[string]any{modify, condAllow("tag:TagResources", "*", nil), condAllow("ec2:CreateTags", "*", nil)},
			EscalationProven, SeverityHigh, ""},
		{"ec2:CreateTags under its own resource tag", "aws-privesc-18",
			[]map[string]any{modify, condAllow("ec2:CreateTags", "*", tagged("ec2:ResourceTag/Name", "web-1"))},
			EscalationUnknown, SeverityMedium, "ec2:ModifyInstanceAttribute (ec2:ResourceTag/Name)"},
		{"ec2:CreateTags on a narrower scope", "aws-privesc-18",
			[]map[string]any{modify, condAllow("ec2:CreateTags", "arn:aws:ec2:us-east-2:111111111111:instance/i-0example", nil)},
			EscalationUnknown, SeverityMedium, "ec2:ModifyInstanceAttribute (ec2:ResourceTag/Name)"},
		{"another service's tag action", "aws-privesc-18",
			[]map[string]any{modify, condAllow("iam:TagRole", "*", nil)},
			EscalationUnknown, SeverityMedium, "ec2:ModifyInstanceAttribute (ec2:ResourceTag/Name)"},
		{"aws:ResourceTag takes the gated action's service", "aws-privesc-04",
			[]map[string]any{condAllow("iam:AttachRolePolicy", "*", tagged("aws:ResourceTag/team", "ops")), condAllow("iam:TagRole", "*", nil)},
			EscalationProven, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := conditionRole(t, "instance-role", tc.statements...)
			f, ok := findingsByRule(AnalyzeIAMAssets(t.Context(), []asset.Asset{role}), role.ID)[tc.rule]
			require.True(t, ok)
			require.Equal(t, tc.want, f.Escalation)
			if tc.severity != "" {
				require.Equal(t, tc.severity, f.Severity)
			}
			if tc.detail != "" {
				require.Contains(t, f.EscalationDetail, tc.detail)
			}
		})
	}
}

func TestResourceTagKey(t *testing.T) {
	for key, want := range map[string]bool{
		"aws:resourcetag/team":         true,
		"ec2:resourcetag/name":         true,
		"secretsmanager:resourcetag/x": true,
		"s3:existingobjecttag/env":     true,
		"aws:requesttag/team":          false,
		"aws:principaltag/team":        false,
		"ec2:resourcetag":              false,
		":resourcetag/team":            false,
		"resourcetag/team":             false,
		"aws:tagkeys":                  false,
	} {
		require.Equal(t, want, resourceTagKey(key), key)
	}
}
