package ciem

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// controlPlaneServices are AWS service principals that assume a role for the
// service's own control plane. No customer code runs with the credential, so
// compromising a customer workload never yields it: the EKS cluster role is
// held by the EKS control plane. The way in is passing the role
// (iam:PassRole), which is the passer's path, not the role's own.
//
// Services that run customer code under the role (ec2, lambda, ecs-tasks,
// pods.eks, codebuild, glue, sagemaker, ssm automation's aws:executeScript,
// ...) are deliberately absent, and so is any service not listed: an
// unlisted service keeps the role's paths. So are services that reuse a role
// already attached without a new PassRole, which lets anyone who can drive
// the service act as the role: CloudFormation runs UpdateStack and change
// sets under a stack's existing service role (aws-privesc-29/-30), and
// EventBridge and EventBridge Scheduler fire existing targets with theirs.
var controlPlaneServices = map[string]bool{
	"eks.amazonaws.com":           true,
	"config.amazonaws.com":        true,
	"backup.amazonaws.com":        true,
	"cloudtrail.amazonaws.com":    true,
	"vpc-flow-logs.amazonaws.com": true,
	"delivery.logs.amazonaws.com": true,
}

// isControlPlaneServiceRole reports a customer-created role that no principal
// in scope can assume: its trust entry is service-only and every Allow in its
// read trust policy names only control-plane services (controlPlaneServices).
// An unread or unparseable trust policy, a NotPrincipal, the "*" principal or
// any other principal type keeps the role's paths. A Condition on a service
// trust (aws:SourceArn, aws:SourceAccount) only narrows it further.
func isControlPlaneServiceRole(a asset.Asset) bool {
	if a.Type != "iam_role" || a.Metadata["trust_entry"] != TrustEntryServiceOnly {
		return false
	}
	services := 0
	for _, st := range parseTrustStatements(a.Metadata["trust_policy"]) {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		principals := st.principalMap()
		if len(st.NotPrincipal) > 0 || len(principals) == 0 {
			return false
		}
		for kind, values := range principals {
			if !strings.EqualFold(kind, "Service") {
				return false
			}
			for _, v := range values {
				if !controlPlaneServices[strings.ToLower(v)] {
					return false
				}
				services++
			}
		}
	}
	return services > 0
}

// unassumableInScope reports a role no attacker in scope can hold the
// credentials of: a service-linked role only its service assumes, or a role
// only control-plane services assume. Its paths are not escalations anyone
// can take.
func unassumableInScope(a asset.Asset) bool {
	return isServiceOnlyLinkedRole(a) || isControlPlaneServiceRole(a)
}
