package ciem

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The live shape: a stacksets-exec-* role in a member account carries
// AdministratorAccess. CIEM read its policies and raised 20+ privesc ids from
// them, but no organization-policy (SCP) evidence for the account reached the
// sweep, so the grants are an upper bound and the tier is unknown. The tier
// source said no_permission_data, contradicting the findings CIEM had just
// raised from those very permissions; it now names what is missing.
func TestAnalyze_TierSourceNamesUnreadOrganizationPolicy(t *testing.T) {
	const member = "222222222222"
	exec := roleAsset("arn:aws:iam::"+member+":role/stacksets-exec-0a1b2c3d", map[string]string{"permission_boundary_complete": "true"},
		identityPolicy(`{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}`))
	exec.AccountID = member
	unread := roleAsset("arn:aws:iam::"+member+":role/unread", map[string]string{"permission_boundary_complete": "true"}, "")
	delete(unread.Metadata, "policies")
	unread.AccountID = member

	res := AnalyzeIAMAssets(context.Background(), []asset.Asset{exec, unread})
	rules := map[string]bool{}
	for _, p := range res.Paths {
		if p.SourcePrincipal == exec.ID {
			rules[p.Rule.ID] = true
		}
	}
	require.Greater(t, len(rules), 20, "fixture: CIEM raised its candidates from the read permissions")
	for _, f := range res.Findings {
		if f.PrincipalID == exec.ID {
			require.Contains(t, assumeChainRules, f.RuleID, "an identity that already grants everything reports only chains out of its account")
		}
	}
	require.Equal(t, TierVerdict{TierUnknown, TierSourceOrgPolicyUnread}, res.Tiers[exec.ID])
	require.Equal(t, TierVerdict{TierUnknown, TierSourceNoPermData}, res.Tiers[unread.ID], "an unread permission set is still no_permission_data")

	withOrg := AnalyzeIAMAssets(context.Background(), []asset.Asset{exec,
		orgAsset(t, AWSOrganizationEvidence{AccountID: member, Applicability: "exempt", Reason: "standalone", Complete: true})})
	require.Equal(t, TierVerdict{TierAdmin, TierSourceCIEM}, withOrg.Tiers[exec.ID], "with the coverage read, the same grants state a tier")
}
