package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The live shape: a customer-created EKS cluster role (path "/", so not a
// service-linked role) whose trust admits only eks.amazonaws.com, holding
// PassRole and RunInstances. The EKS control plane holds its credential; no
// principal in scope can assume it, so it raises no path. A role a workload
// service assumes (EC2, Pod Identity) still does: a compromised workload
// yields its credential.
func TestAnalyze_ControlPlaneServiceRoleRaisesNothing(t *testing.T) {
	const grants = `[{"name":"p","type":"identity","document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"iam:PassRole\",\"ec2:RunInstances\"],\"Resource\":\"*\"}]}"}]`
	trust := func(principal string) string {
		return `{"Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":["sts:AssumeRole","sts:TagSession"]}]}`
	}
	for _, tc := range []struct {
		name, trustEntry, trustPolicy string
		raises                        bool
	}{
		{"EKS cluster role", TrustEntryServiceOnly, trust(`{"Service":"eks.amazonaws.com"}`), false},
		{"control-plane services only", TrustEntryServiceOnly, trust(`{"Service":["eks.amazonaws.com","config.amazonaws.com"]}`), false},
		// CloudFormation reuses a stack's service role on UpdateStack and change
		// sets, EventBridge and Scheduler fire existing targets with theirs, all
		// without a PassRole: anyone driving the service acts as the role.
		{"CloudFormation service role", TrustEntryServiceOnly, trust(`{"Service":"cloudformation.amazonaws.com"}`), true},
		{"EventBridge role", TrustEntryServiceOnly, trust(`{"Service":"events.amazonaws.com"}`), true},
		{"Scheduler role", TrustEntryServiceOnly, trust(`{"Service":"scheduler.amazonaws.com"}`), true},
		{"EC2 instance role", TrustEntryServiceOnly, trust(`{"Service":"ec2.amazonaws.com"}`), true},
		{"EKS Pod Identity role", TrustEntryServiceOnly, trust(`{"Service":"pods.eks.amazonaws.com"}`), true},
		{"control plane beside a workload service", TrustEntryServiceOnly, trust(`{"Service":["eks.amazonaws.com","ec2.amazonaws.com"]}`), true},
		{"trust policy unread", TrustEntryServiceOnly, "", true},
		{"trust entry not service-only", TrustEntrySameAcct, trust(`{"Service":"eks.amazonaws.com"}`), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := roleAsset("arn:aws:iam::111111111111:role/cluster", map[string]string{
				"trust_entry": tc.trustEntry, "trust_policy": tc.trustPolicy, "permission_boundary_complete": "true",
			}, grants)
			role.AccountID = "111111111111"
			res := AnalyzeIAMAssets(t.Context(), []asset.Asset{role})
			require.Equal(t, tc.raises, privescRuleIDs(res)["aws-privesc-11"])
			require.Equal(t, !tc.raises, PrivescNotApplicable(role), "the lifecycle resolves exactly what the engine stops raising")
		})
	}
}
