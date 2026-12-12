package executor

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// Each AWS action's session allows exactly the calls its implementation
// makes, on the one resource its params name.
func TestAWSSessionPolicy(t *testing.T) {
	for _, c := range []struct {
		action    Action
		params    map[string]string
		calls     []string
		resources []string
	}{
		{ActionSGRuleRemove, map[string]string{ParamRegion: "eu-west-1", ParamGroupID: "sg-0abc"},
			[]string{"ec2:RevokeSecurityGroupIngress"}, []string{"arn:*:ec2:eu-west-1:*:security-group/sg-0abc"}},
		{ActionIAMKeyDisable, map[string]string{ParamUsername: "ci-bot"},
			[]string{"iam:UpdateAccessKey"}, []string{"arn:*:iam::*:user/ci-bot", "arn:*:iam::*:user/*/ci-bot"}},
		{ActionIAMKeyDisable, map[string]string{ParamUsername: "ci-bot", ParamDeleteKey: "true"},
			[]string{"iam:UpdateAccessKey", "iam:DeleteAccessKey"}, []string{"arn:*:iam::*:user/ci-bot", "arn:*:iam::*:user/*/ci-bot"}},
		{ActionEC2Stop, map[string]string{ParamRegion: "us-east-1", ParamInstanceID: "i-1"},
			[]string{"ec2:StopInstances"}, []string{"arn:*:ec2:us-east-1:*:instance/i-1"}},
		{ActionEC2Start, map[string]string{ParamRegion: "us-east-1", ParamInstanceID: "i-1"},
			[]string{"ec2:StartInstances"}, []string{"arn:*:ec2:us-east-1:*:instance/i-1"}},
		{ActionS3BlockPublic, map[string]string{ParamRegion: "us-east-1", ParamBucketName: "logs"},
			[]string{"s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock"}, []string{"arn:*:s3:::logs"}},
	} {
		raw, err := awsSessionPolicy(c.action, c.params)
		require.NoError(t, err, c.action)
		var doc policyDocument
		require.NoError(t, json.Unmarshal([]byte(raw), &doc))
		if c.action == ActionEC2Start {
			require.Len(t, doc.Statement, 2, "starting an instance may decrypt its EBS volumes")
			kms := doc.Statement[1]
			assert.Contains(t, kms.Action, "kms:CreateGrant")
			assert.Equal(t, map[string]any{"StringEquals": map[string]any{"kms:ViaService": "ec2.us-east-1.amazonaws.com"}}, kms.Condition,
				"only EC2 in the instance's region may use the key for the session")
		} else {
			require.Len(t, doc.Statement, 1, c.action)
		}
		assert.Equal(t, "Allow", doc.Statement[0].Effect)
		assert.Equal(t, c.calls, doc.Statement[0].Action, c.action)
		assert.Equal(t, c.resources, doc.Statement[0].Resource, c.action)
	}
}

// Every AWS action in the registry has a session policy, so none runs with the
// execution role's full permissions.
func TestEveryAWSActionHasASessionPolicy(t *testing.T) {
	for action, spec := range specs {
		if spec.connectorType != "aws" {
			continue
		}
		_, ok := sessionPolicyParams[action]
		assert.True(t, ok, "%s has no session policy", action)
	}
}

// A missing id or an IAM wildcard would widen the session past the plan.
func TestAWSSessionPolicyRefusesWideResources(t *testing.T) {
	for _, p := range []map[string]string{
		{ParamRegion: "eu-west-1", ParamInstanceID: ""},
		{ParamRegion: "eu-west-1", ParamInstanceID: "i-*"},
		{ParamRegion: "*", ParamInstanceID: "i-1"},
		{ParamRegion: "eu-west-1", ParamInstanceID: "i-?"},
	} {
		_, err := awsSessionPolicy(ActionEC2Stop, p)
		assert.ErrorIs(t, err, ErrBadParams, "%v", p)
	}
	_, err := awsSessionPolicy(ActionGCPFirewallRemove, nil)
	assert.ErrorIs(t, err, ErrCapabilityMissing)
	assert.Equal(t, "vulngraph-exec-sg_rule_remove", awsSessionName(ActionSGRuleRemove))
}

func TestExecutionAccount(t *testing.T) {
	for _, c := range []struct {
		c    connector.Connector
		want string
	}{
		{connector.Connector{Type: connector.TypeAWS, Config: map[string]string{ConfigExecuteRoleARN: "arn:aws:iam::123456789012:role/vg-exec"}}, "123456789012"},
		{connector.Connector{Type: connector.TypeAWS, Config: map[string]string{ConfigExecuteRoleARN: "arn:aws-us-gov:iam::210987654321:role/x"}}, "210987654321"},
		{connector.Connector{Type: connector.TypeAWS, Config: map[string]string{ConfigExecuteRoleARN: "arn:aws:iam::12345:role/short"}}, ""},
		{connector.Connector{Type: connector.TypeAWS, Config: map[string]string{ConfigExecuteRoleARN: "arn:aws:sts::123456789012:assumed-role/x"}}, ""},
		{connector.Connector{Type: connector.TypeAWS}, ""},
		{connector.Connector{Type: connector.TypeGCP, Config: map[string]string{"project_id": "prod-1"}}, "prod-1"},
		{connector.Connector{Type: connector.TypeAzure, Config: map[string]string{"subscription_id": "sub-1"}}, "sub-1"},
		{connector.Connector{Type: connector.TypeGitHub}, ""},
	} {
		assert.Equal(t, c.want, executionAccount(c.c), "%v", c.c.Config)
	}
}
