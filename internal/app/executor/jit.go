package executor

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Execution credentials are minted just in time and scoped to the one change
// being made. The execution role a connector names is sized for every action
// the executor might run; each execution assumes it with an inline session
// policy that allows only the API calls this action makes, on this action's
// resource, for awsSessionDuration. AWS grants the intersection of the role's
// policy and the session policy, so even a broad execution role cannot touch
// another resource through a session the executor opened. GCP impersonation
// tokens are short-lived the same way (gcpTokenLifetime); GCP and Azure have
// no per-call resource scoping the executor can attach.
const (
	// awsSessionDuration is STS's minimum. One execution's cloud calls take
	// well under ExecutionTimeout.
	awsSessionDuration = 15 * time.Minute
	// gcpTokenLifetime bounds the impersonated execution token.
	gcpTokenLifetime = 10 * time.Minute
)

// sessionNameRE is what STS accepts in RoleSessionName.
var sessionNameRE = regexp.MustCompile(`[^\w+=,.@-]`)

// awsSessionName names the execution session after the action, so CloudTrail
// shows which change a session made. At most 64 characters.
func awsSessionName(action Action) string {
	name := sessionNameRE.ReplaceAllString("vulngraph-exec-"+string(action), "-")
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

// sessionPolicyParams are the resolved params each AWS session policy puts in
// a resource ARN.
var sessionPolicyParams = map[Action][]string{
	ActionSGRuleRemove:  {ParamRegion, ParamGroupID},
	ActionIAMKeyDisable: {ParamUsername},
	ActionEC2Stop:       {ParamRegion, ParamInstanceID},
	ActionEC2Start:      {ParamRegion, ParamInstanceID},
	ActionS3BlockPublic: {ParamBucketName},
}

type policyStatement struct {
	Effect    string         `json:"Effect"`
	Action    []string       `json:"Action"`
	Resource  []string       `json:"Resource"`
	Condition map[string]any `json:"Condition,omitempty"`
}

type policyDocument struct {
	Version   string            `json:"Version"`
	Statement []policyStatement `json:"Statement"`
}

// awsSessionPolicy is the inline session policy for one resolved AWS action:
// exactly the calls its implementation in service.go makes, on its resource.
// Partition and account are wildcards (the execution role's own account
// bounds them); region and resource ids come from the resolved params, which
// the registry has already validated. An action without a policy here is
// refused, so a new AWS action cannot run with the role's full permissions.
func awsSessionPolicy(action Action, p map[string]string) (string, error) {
	region := p[ParamRegion]
	var st policyStatement
	switch action {
	case ActionSGRuleRemove:
		st = policyStatement{
			Action:   []string{"ec2:RevokeSecurityGroupIngress"},
			Resource: []string{fmt.Sprintf("arn:*:ec2:%s:*:security-group/%s", region, p[ParamGroupID])},
		}
	case ActionIAMKeyDisable:
		user := p[ParamUsername]
		calls := []string{"iam:UpdateAccessKey"}
		if p[ParamDeleteKey] == "true" {
			calls = append(calls, "iam:DeleteAccessKey")
		}
		// An IAM user's ARN carries its path: user/name or user/path/name.
		st = policyStatement{
			Action:   calls,
			Resource: []string{"arn:*:iam::*:user/" + user, "arn:*:iam::*:user/*/" + user},
		}
	case ActionEC2Stop, ActionEC2Start:
		call := "ec2:StopInstances"
		if action == ActionEC2Start {
			call = "ec2:StartInstances"
		}
		st = policyStatement{
			Action:   []string{call},
			Resource: []string{fmt.Sprintf("arn:*:ec2:%s:*:instance/%s", region, p[ParamInstanceID])},
		}
	case ActionS3BlockPublic:
		st = policyStatement{
			Action:   []string{"s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock"},
			Resource: []string{"arn:*:s3:::" + p[ParamBucketName]},
		}
	default:
		return "", fmt.Errorf("%w: %s has no execution session policy", ErrCapabilityMissing, action)
	}
	// The registry validated these ids; an empty one or an IAM wildcard in one
	// would widen the session to resources the plan does not name.
	for _, key := range sessionPolicyParams[action] {
		if v := p[key]; v == "" || strings.ContainsAny(v, "*?") {
			return "", fmt.Errorf("%w: %s %s %q does not name one resource", ErrBadParams, action, key, v)
		}
	}
	st.Effect = "Allow"
	statements := []policyStatement{st}
	if action == ActionEC2Start {
		// EC2 decrypts an instance's customer-managed-key EBS volumes with
		// the caller's credentials when it starts; without these calls the
		// start is accepted and the instance falls back to stopped. Only EC2
		// in this region may make them on the session's behalf.
		statements = append(statements, policyStatement{
			Effect:    "Allow",
			Action:    []string{"kms:CreateGrant", "kms:Decrypt", "kms:DescribeKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:ReEncryptFrom", "kms:ReEncryptTo"},
			Resource:  []string{"*"},
			Condition: map[string]any{"StringEquals": map[string]string{"kms:ViaService": "ec2." + region + ".amazonaws.com"}},
		})
	}
	doc, err := json.Marshal(policyDocument{Version: "2012-10-17", Statement: statements})
	if err != nil {
		return "", fmt.Errorf("awsSessionPolicy: %w", err)
	}
	return string(doc), nil
}
