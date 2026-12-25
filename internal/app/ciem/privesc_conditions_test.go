package ciem

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// conditionRole is an AWS role holding one identity policy built from
// statements, with its permissions boundary observed absent.
func conditionRole(t *testing.T, name string, statements ...map[string]any) asset.Asset {
	t.Helper()
	doc, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
	require.NoError(t, err)
	policies, err := json.Marshal([]map[string]any{{"name": "p", "type": "identity", "document": string(doc)}})
	require.NoError(t, err)
	a := roleAsset("arn:aws:iam::111111111111:role/"+name, map[string]string{"permission_boundary_complete": "true"}, string(policies))
	a.AccountID = "111111111111"
	return a
}

func condAllow(action, resource string, condition map[string]any) map[string]any {
	st := map[string]any{"Effect": "Allow", "Action": action, "Resource": resource}
	if condition != nil {
		st["Condition"] = condition
	}
	return st
}

func findingsByRule(result AnalysisResult, principal string) map[string]PrivescFinding {
	out := map[string]PrivescFinding{}
	for _, f := range result.Findings {
		if f.PrincipalID == principal {
			out[f.RuleID] = f
		}
	}
	return out
}

// The live shape: an AWS-managed QuickSetup execution policy grants
// iam:AttachRolePolicy only for one named, non-admin managed policy
// (ArnEquals iam:PolicyARN), iam:PassRole only to SSM, and
// lambda:CreateFunction only via CloudFormation. Read without its conditions
// it was "attach an administrator policy to any role", critical and proven.
// A grant that holds only under an unevaluated Condition is not proven, and a
// PassRole pinned to another service cannot carry a Lambda or EC2 technique.
func TestAnalyze_AllowConditionsGateEscalation(t *testing.T) {
	policyPin := map[string]any{"ArnEquals": map[string]any{"iam:PolicyARN": "arn:aws:iam::aws:policy/AmazonSSMManagedEC2InstanceDefaultPolicy"}}
	toSSM := map[string]any{"StringEquals": map[string]any{"iam:PassedToService": "ssm.amazonaws.com"}}
	calledVia := map[string]any{"ForAnyValue:StringEquals": map[string]any{"aws:CalledVia": "cloudformation.amazonaws.com"}}

	quickSetup := conditionRole(t, "AWS-QuickSetup-SSM-LocalExecutionRole",
		condAllow("iam:AttachRolePolicy", "arn:aws:iam::*:role/AWS-QuickSetup-*", policyPin),
		condAllow("iam:PassRole", "arn:aws:iam::*:role/AWS-QuickSetup-*", toSSM),
		condAllow("lambda:CreateFunction", "arn:aws:lambda:*:*:function:aws-quicksetup-lifecycle*", calledVia),
		condAllow("lambda:InvokeFunction", "*", nil),
		condAllow("ec2:RunInstances", "*", nil),
	)
	result := AnalyzeIAMAssets(t.Context(), []asset.Asset{quickSetup})
	got := findingsByRule(result, quickSetup.ID)

	attach, ok := got["aws-privesc-04"]
	require.True(t, ok, "the grant is real and is still reported")
	require.Equal(t, EscalationUnknown, attach.Escalation, "a Condition-pinned AttachRolePolicy is not a proven escalation")
	require.Contains(t, attach.EscalationDetail, "iam:AttachRolePolicy (iam:PolicyARN)")
	require.Equal(t, SeverityMedium, attach.Severity, "an unproven path is not graded critical")

	require.NotContains(t, got, "aws-privesc-10", "a role passable only to SSM cannot be handed to a Lambda")
	require.NotContains(t, got, "aws-privesc-11", "nor to an EC2 instance")
	require.LessOrEqual(t, result.ScoredAssets[0].RiskScore, uint8(unprovenScoreCap), "no proven path, so no proven-path score")

	// Controls: the same actions unconditioned are proven and keep their grade.
	open := conditionRole(t, "open",
		condAllow("iam:AttachRolePolicy", "*", nil),
		condAllow("iam:PassRole", "*", map[string]any{"StringEquals": map[string]any{"iam:PassedToService": "lambda.amazonaws.com"}}),
		condAllow("lambda:CreateFunction", "*", nil),
		condAllow("lambda:InvokeFunction", "*", nil),
	)
	got = findingsByRule(AnalyzeIAMAssets(t.Context(), []asset.Asset{open}), open.ID)
	require.Equal(t, EscalationProven, got["aws-privesc-04"].Escalation)
	require.Equal(t, SeverityCritical, got["aws-privesc-04"].Severity)
	lambda, ok := got["aws-privesc-10"]
	require.True(t, ok, "a PassRole pinned to Lambda carries the Lambda technique")
	require.Equal(t, EscalationProven, lambda.Escalation, "a satisfied iam:PassedToService pin gates nothing")
}

func TestPassedToServiceAdmits(t *testing.T) {
	lambda := []string{"lambda.amazonaws.com"}
	for _, tc := range []struct {
		name            string
		cond            map[string]map[string][]string
		admits, decided bool
	}{
		{"no condition", nil, true, true},
		{"other key only", map[string]map[string][]string{"StringEquals": {"aws:CalledVia": {"x"}}}, true, true},
		{"pinned elsewhere", map[string]map[string][]string{"StringEquals": {"iam:PassedToService": {"ssm.amazonaws.com"}}}, false, true},
		{"pinned here", map[string]map[string][]string{"StringEquals": {"iam:PassedToService": {"ssm.amazonaws.com", "lambda.amazonaws.com"}}}, true, true},
		{"key case-insensitive", map[string]map[string][]string{"StringEquals": {"iam:passedtoservice": {"ssm.amazonaws.com"}}}, false, true},
		{"like", map[string]map[string][]string{"StringLike": {"iam:PassedToService": {"lambda.*"}}}, true, true},
		{"not equals excludes", map[string]map[string][]string{"StringNotEquals": {"iam:PassedToService": {"lambda.amazonaws.com"}}}, false, true},
		{"for any value", map[string]map[string][]string{"ForAnyValue:StringEquals": {"iam:PassedToService": {"ec2.amazonaws.com"}}}, false, true},
		{"if exists", map[string]map[string][]string{"StringEqualsIfExists": {"iam:PassedToService": {"lambda.amazonaws.com"}}}, true, true},
		{"unknown operator", map[string]map[string][]string{"ArnLike": {"iam:PassedToService": {"x"}}}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admits, decided := passedToServiceAdmits(tc.cond, lambda)
			require.Equal(t, tc.decided, decided)
			if decided {
				require.Equal(t, tc.admits, admits)
			}
		})
	}
}
