package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// A CIEM finding on a service-linked role only its AWS service can assume is
// resolved even on a partial sweep: the engine skips that principal on its ARN
// and trust entry alone, which is a definite "not applicable", not "unread".
// Large accounts are partial on most sweeps, so withholding these kept open
// the findings on SSO, StackSets, AutoScaling and EKS node-group
// service-linked roles after the engine stopped raising them.
func TestReconcileResolvedFindings_PartialResolvesNotApplicablePrincipals(t *testing.T) {
	const acct = "111122223333"
	slr := func(service, name, trust string) asset.Asset {
		meta := map[string]string{"path": "/aws-service-role/" + service + "/"}
		if trust != "" {
			meta["trust_entry"] = trust
		}
		return asset.Asset{
			ID:   "arn:aws:iam::" + acct + ":role/aws-service-role/" + service + "/" + name,
			Type: "iam_role", Provider: asset.ProviderAWS, AccountID: acct, Metadata: meta,
		}
	}
	tests := []struct {
		name        string
		role        asset.Asset
		wantResolve bool
	}{
		{"sso service-linked role", slr("sso.amazonaws.com", "AWSServiceRoleForSSO", ciem.TrustEntryServiceOnly), true},
		{"stacksets org member", slr("member.org.stacksets.cloudformation.amazonaws.com", "AWSServiceRoleForCloudFormationStackSetsOrgMember", ciem.TrustEntryServiceOnly), true},
		{"autoscaling", slr("autoscaling.amazonaws.com", "AWSServiceRoleForAutoScaling", ciem.TrustEntryServiceOnly), true},
		{"eks node group", slr("eks-nodegroup.amazonaws.com", "AWSServiceRoleForAmazonEKSNodegroup", ciem.TrustEntryServiceOnly), true},
		{"service-linked role, trust entry unread", slr("sso.amazonaws.com", "AWSServiceRoleForSSO", ""), false},
		{"service-linked role, same-account trust", slr("sso.amazonaws.com", "AWSServiceRoleForSSO", ciem.TrustEntrySameAcct), false},
		{"customer workload role, service-only trust", asset.Asset{
			ID: "arn:aws:iam::" + acct + ":role/app-task", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: acct,
			Metadata: map[string]string{"trust_entry": ciem.TrustEntryServiceOnly},
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stale := []finding.Finding{
				{ID: "p04", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-04", ResourceID: tc.role.ID},
				{ID: "p16", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-16", ResourceID: tc.role.ID},
			}
			svc := &fakeLifecycler{stored: stale}
			reconcileResolvedFindings(context.Background(), svc, checks.Default(), []asset.Asset{tc.role}, nil, true)
			if tc.wantResolve {
				require.Len(t, svc.resolved, 2)
				require.Equal(t, []finding.ResolutionReason{finding.ReasonFixed}, svc.reasons)
				return
			}
			require.Empty(t, svc.resolved, "a principal the engine still evaluates stays withheld on a partial sweep")
		})
	}

	t.Run("principal not read this sweep", func(t *testing.T) {
		role := slr("sso.amazonaws.com", "AWSServiceRoleForSSO", ciem.TrustEntryServiceOnly)
		svc := &fakeLifecycler{stored: []finding.Finding{
			{ID: "p04", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-04", ResourceID: role.ID},
		}}
		other := asset.Asset{ID: "b-1", Type: "s3_bucket", Provider: asset.ProviderAWS}
		reconcileResolvedFindings(context.Background(), svc, checks.Default(), []asset.Asset{other}, nil, true)
		require.Empty(t, svc.resolved)
	})
}

// Every CIEM finding states whether its path is a proven escalation, and a
// change in that verdict is a change enrichment re-reads: must-fix counts only
// a proven escalation as exploitable.
func TestCIEMFindings_StampEscalationProof(t *testing.T) {
	got := ciemFindings([]ciem.PrivescFinding{
		{PrincipalID: "r1", RuleID: "aws-privesc-15", EscalationProven: false, EscalationDetail: "target tier unknown"},
		{PrincipalID: "r2", RuleID: "aws-privesc-06", EscalationProven: true},
	}, nil, time.Now())
	require.Len(t, got, 2)
	require.Equal(t, finding.EscalationUnproven, got[0].Metadata[finding.EscalationKey])
	require.Equal(t, "target tier unknown", got[0].Metadata[finding.EscalationDetailKey])
	require.Equal(t, finding.EscalationProven, got[1].Metadata[finding.EscalationKey])
	require.NotContains(t, got[1].Metadata, finding.EscalationDetailKey)

	require.Contains(t, observationMetadataKeys(), finding.EscalationKey)
	before, after := got[0], got[0]
	after.Metadata = map[string]string{finding.EscalationKey: finding.EscalationProven}
	require.False(t, observationUnchanged(before, after), "a proof change re-enriches the finding")
}

// The predicate the lifecycle trusts is the same one the engine skips on: a
// service-only service-linked role with permissions that would otherwise fire
// raises nothing.
func TestPrivescNotApplicableMatchesTheEngineSkip(t *testing.T) {
	role := asset.Asset{
		ID:   "arn:aws:iam::111122223333:role/aws-service-role/sso.amazonaws.com/AWSServiceRoleForSSO",
		Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "111122223333",
		Metadata: map[string]string{
			"path": "/aws-service-role/sso.amazonaws.com/", "trust_entry": ciem.TrustEntryServiceOnly,
			"policies": `[{"name":"p","type":"identity","document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"iam:AttachRolePolicy\",\"iam:PutRolePolicy\",\"iam:UpdateAssumeRolePolicy\"],\"Resource\":\"*\"}]}"}]`,
		},
	}
	require.True(t, ciem.PrivescNotApplicable(role))
	require.Empty(t, ciem.AnalyzeIAMAssets(context.Background(), []asset.Asset{role}).Findings)

	role.Metadata["trust_entry"] = ciem.TrustEntrySameAcct
	require.False(t, ciem.PrivescNotApplicable(role))
	require.NotEmpty(t, ciem.AnalyzeIAMAssets(context.Background(), []asset.Asset{role}).Findings)
}
