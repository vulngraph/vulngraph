package jobs

import (
	"context"
	"encoding/json"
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

// Every CIEM finding states its escalation verdict, in the vocabulary
// enrichment reads, and a change in that verdict is a change enrichment
// re-reads: must-fix weighs it.
func TestCIEMFindings_StampEscalationProof(t *testing.T) {
	require.Equal(t, []string{finding.EscalationProven, finding.EscalationUnknown},
		[]string{ciem.EscalationProven, ciem.EscalationUnknown})
	got := ciemFindings([]ciem.PrivescFinding{
		{PrincipalID: "r1", RuleID: "aws-privesc-15", Escalation: ciem.EscalationUnknown, EscalationDetail: "target tier unknown"},
		{PrincipalID: "r2", RuleID: "aws-privesc-06", Escalation: ciem.EscalationProven},
	}, nil, time.Now())
	require.Len(t, got, 2)
	require.Equal(t, finding.EscalationUnknown, got[0].Metadata[finding.EscalationKey])
	require.Equal(t, "target tier unknown", got[0].Metadata[finding.EscalationDetailKey])
	require.Equal(t, finding.EscalationProven, got[1].Metadata[finding.EscalationKey])
	require.NotContains(t, got[1].Metadata, finding.EscalationDetailKey)

	require.Contains(t, observationMetadataKeys(), finding.EscalationKey)
	before, after := got[0], got[0]
	after.Metadata = map[string]string{finding.EscalationKey: finding.EscalationProven}
	require.False(t, observationUnchanged(before, after), "a proof change re-enriches the finding")
}

// storedPrincipals serves analyzeIAM's reads: the SCP sets and the principals
// other connectors already read.
type storedPrincipals struct {
	byID map[string]asset.Asset
	err  error
}

func (s storedPrincipals) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	if s.err != nil {
		return nil, s.err
	}
	var out []asset.Asset
	for _, id := range ids {
		if a, ok := s.byID[id]; ok {
			out = append(out, a)
		}
	}
	return out, nil
}

// A sweep's AssumeRole into another account's role is decided by what that
// account's connector already read and graded, and a failed read leaves it
// unknown.
func TestAnalyzeIAM_CrossAccountAssumeChainUsesStoredGrades(t *testing.T) {
	const acct, other = "111111111111", "999999999999"
	target := "arn:aws:iam::" + other + ":role/deployer"
	source := func() asset.Asset {
		doc, _ := json.Marshal(map[string]any{"Statement": []any{map[string]any{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": target}}})
		policies, _ := json.Marshal([]map[string]string{{"name": "p", "type": "identity", "document": string(doc)}})
		return asset.Asset{ID: "arn:aws:iam::" + acct + ":role/ci", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: acct,
			Metadata: map[string]string{"policies": string(policies), "permission_boundary_complete": "true"}}
	}
	scp, _ := json.Marshal(ciem.AWSOrganizationEvidence{AccountID: acct, Applicability: "exempt", Reason: "standalone", Complete: true, ObservedAt: time.Now()})
	scpSet := asset.Asset{ID: "aws_scp:" + acct, Type: "aws_scp_set", Provider: asset.ProviderAWS, AccountID: acct,
		Metadata: map[string]string{ciem.MetaAWSOrganization: string(scp)}}
	admin := asset.Asset{ID: target, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: other,
		Metadata: map[string]string{ciem.MetaPrivilegeTier: ciem.TierAdmin, "policies": "[]", ciem.MetaAWSOrganizationComplete: "true",
			"trust_policy": `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"sts:AssumeRole"}]}`}}

	verdict := func(store storedPrincipals) string {
		_, res, _, err := analyzeIAM(context.Background(), store, nil, []asset.Asset{source()})
		require.NoError(t, err)
		for _, f := range res.Findings {
			if f.RuleID == "aws-privesc-15" {
				return f.Escalation
			}
		}
		require.FailNow(t, "no aws-privesc-15 finding")
		return ""
	}
	require.Equal(t, ciem.EscalationProven, verdict(storedPrincipals{byID: map[string]asset.Asset{scpSet.ID: scpSet, target: admin}}))
	require.Equal(t, ciem.EscalationUnknown, verdict(storedPrincipals{byID: map[string]asset.Asset{scpSet.ID: scpSet}}))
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

// The live shape: an SSO administrator role holds AdministratorAccess (Allow
// * on *), but its account's SCPs were not read, so its tier is unknown and it
// is never Graded. The engine stopped raising its in-account techniques once
// it learned identity admins have nothing to escalate to, yet the findings
// written before stayed open on every sweep, partial or complete: 28 rules on
// each such principal. An in-account technique on an identity admin is not
// applicable whatever its SCPs say; an assume chain out of its account still
// is, and a principal that is not admin keeps both withheld.
func TestReconcileResolvedFindings_IdentityAdminInAccountFindingsResolve(t *testing.T) {
	const acct = "111122223333"
	principal := func(statement string) asset.Asset {
		return asset.Asset{
			ID:   "arn:aws:iam::" + acct + ":role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AccountAdministrators_0example",
			Type: "iam_role", Provider: asset.ProviderAWS, AccountID: acct,
			Metadata: map[string]string{
				"policies":                     `[{"name":"AdministratorAccess","type":"identity","document":"{\"Statement\":[` + statement + `]}"}]`,
				"permission_boundary_complete": "true",
				"trust_entry":                  ciem.TrustEntryFederated,
				ciem.MetaPrivilegeTier:         ciem.TierUnknown,
			},
		}
	}
	admin := principal(`{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}`)
	narrow := principal(`{\"Effect\":\"Allow\",\"Action\":[\"iam:AttachRolePolicy\",\"sts:AssumeRole\"],\"Resource\":\"*\"}`)
	stale := func(id string) []finding.Finding {
		return []finding.Finding{
			{ID: "p04", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-04", ResourceID: id},
			{ID: "p15", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-15", ResourceID: id},
		}
	}
	for _, partial := range []bool{true, false} {
		svc := &fakeLifecycler{stored: stale(admin.ID)}
		reconcileResolvedFindings(context.Background(), svc, checks.Default(), []asset.Asset{admin}, nil, partial)
		require.Len(t, svc.resolved, 1, "partial=%v", partial)
		require.Equal(t, "p04", svc.resolved[0].ID, "an assume chain out of the account is still a path")

		svc = &fakeLifecycler{stored: stale(narrow.ID)}
		reconcileResolvedFindings(context.Background(), svc, checks.Default(), []asset.Asset{narrow}, nil, partial)
		require.Empty(t, svc.resolved, "a principal that is not admin keeps its findings withheld")
	}

	require.True(t, ciem.PrivescRuleNotApplicable(admin, "aws-privesc-04"))
	require.False(t, ciem.PrivescRuleNotApplicable(admin, "aws-privesc-15"))
	for _, f := range ciem.AnalyzeIAMAssets(context.Background(), []asset.Asset{admin}).Findings {
		require.False(t, ciem.PrivescRuleNotApplicable(admin, f.RuleID), "the lifecycle resolves only what the engine stopped raising: %s", f.RuleID)
	}
}
