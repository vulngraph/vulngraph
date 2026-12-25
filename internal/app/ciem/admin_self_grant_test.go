package ciem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// An Allow of iam:* (without "*") can attach AdministratorAccess to the
// principal itself, so it is admin-equivalent: never "not admin", and the
// self-attach path is a proven escalation. The same cap written as an Allow
// of iam:* and as "Deny every action but iam:*" reads the same.
func TestAnalyze_IAMWildcardIsAdminEquivalent(t *testing.T) {
	allowForm := conditionRole(t, "iam-admin", condAllow("iam:*", "*", nil))
	denyForm := conditionRole(t, "iam-admin-by-deny",
		condAllow("*", "*", nil),
		map[string]any{"Effect": "Deny", "NotAction": "iam:*", "Resource": "*"})
	for _, role := range []asset.Asset{allowForm, denyForm} {
		standalone := orgAsset(t, AWSOrganizationEvidence{AccountID: role.AccountID, Applicability: "exempt", Reason: "standalone", Complete: true})
		res := AnalyzeIAMAssets(t.Context(), []asset.Asset{role, standalone})
		require.Equal(t, AdminVerdict{Grant: true}, res.Admin[role.ID], "%s: an unconfirmed admin, never known not admin", role.ID)
		f, ok := findingsByRule(res, role.ID)["aws-privesc-04"]
		require.True(t, ok, role.ID)
		require.Equal(t, EscalationProven, f.Escalation, "%s: attaching an administrator policy to itself is proven", role.ID)
	}
}
