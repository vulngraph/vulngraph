package ciem

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const (
	ssoServiceLinkedARN = "arn:aws:iam::111122223333:role/aws-service-role/sso.amazonaws.com/AWSServiceRoleForSSO"
	ssoReservedRoles    = "arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*"
)

// scopedTrustPolicies is the permission set AWS gives the IAM Identity Center
// service-linked role: role-policy writes scoped to the roles AWS reserves for
// Identity Center.
func scopedTrustPolicies(t *testing.T, resource string) string {
	t.Helper()
	doc, err := json.Marshal(map[string]any{"Statement": []any{map[string]any{
		"Effect":   "Allow",
		"Action":   []string{"iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy", "iam:PutRolePolicy"},
		"Resource": resource,
	}}})
	require.NoError(t, err)
	raw, err := json.Marshal([]map[string]any{{"name": "p", "type": "identity", "document": string(doc)}})
	require.NoError(t, err)
	return string(raw)
}

func privescRuleIDs(res AnalysisResult) map[string]bool {
	ids := map[string]bool{}
	for _, f := range res.Findings {
		ids[f.RuleID] = true
	}
	return ids
}

// A service-linked role that only its AWS service can assume is not an
// escalation anyone can take, so it raises no path. Every other combination
// keeps its finding: the exemption needs the reserved ARN AND a service-only
// trust entry that was actually read.
func TestAnalyze_ServiceLinkedRoleOnlyAssumableByServiceRaisesNothing(t *testing.T) {
	tests := []struct {
		name      string
		id        string
		accountID string
		trust     string
		wantFlag  bool
	}{
		{"service-linked, service-only trust", ssoServiceLinkedARN, "111122223333", TrustEntryServiceOnly, false},
		{"service-linked, trust entry unread", ssoServiceLinkedARN, "111122223333", "", true},
		{"service-linked, publicly assumable trust", ssoServiceLinkedARN, "111122223333", TrustEntryPublic, true},
		{"service-linked, same-account principals", ssoServiceLinkedARN, "111122223333", TrustEntrySameAcct, true},
		{"workload role with service-only trust", "arn:aws:iam::111122223333:role/app-task", "111122223333", TrustEntryServiceOnly, true},
		{"role faking the reserved path", "arn:aws:iam::111122223333:role/aws-service-role/sso.amazonaws.com/operator", "111122223333", TrustEntryServiceOnly, true},
		{"reserved path in another account", ssoServiceLinkedARN, "999999999999", TrustEntryServiceOnly, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := map[string]string{
				"policies": scopedTrustPolicies(t, ssoReservedRoles),
				"path":     "/aws-service-role/sso.amazonaws.com/",
			}
			if tt.trust != "" {
				meta["trust_entry"] = tt.trust
			}
			role := asset.Asset{ID: tt.id, Name: "r", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: tt.accountID, Metadata: meta}

			res := AnalyzeIAMAssets(t.Context(), []asset.Asset{role})

			require.Equal(t, tt.wantFlag, privescRuleIDs(res)["aws-privesc-16"])
			if !tt.wantFlag {
				require.Empty(t, res.Findings)
				require.Empty(t, res.Paths)
				require.Empty(t, res.ScoredAssets, "an unreachable role gets no risk bump to propagate")
			}
		})
	}
}

// The same grant on a principal an attacker can reach stays a critical path,
// whatever the resource scope: a role that may rewrite the trust of Identity
// Center's reserved roles can become them.
func TestAnalyze_ScopedTrustGrantOnReachableRoleStaysFlagged(t *testing.T) {
	role := asset.Asset{
		ID: "arn:aws:iam::111122223333:role/ops", Name: "ops", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "111122223333",
		Metadata: map[string]string{"policies": scopedTrustPolicies(t, ssoReservedRoles), "trust_entry": TrustEntryPublic},
	}
	res := AnalyzeIAMAssets(t.Context(), []asset.Asset{role})
	require.Equal(t, SeverityCritical, findSeverity(res.Findings, "aws-privesc-16"))
}

func TestIsServiceOnlyLinkedRole(t *testing.T) {
	linked := func(trust string) asset.Asset {
		return asset.Asset{ID: ssoServiceLinkedARN, Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "111122223333",
			Metadata: map[string]string{"trust_entry": trust}}
	}
	require.True(t, isServiceOnlyLinkedRole(linked(TrustEntryServiceOnly)))
	require.False(t, isServiceOnlyLinkedRole(linked(TrustEntryMixed)))
	require.False(t, isServiceOnlyLinkedRole(linked("")))
	require.False(t, isServiceOnlyLinkedRole(asset.Asset{ID: "arn:aws:iam::111122223333:role/app", Type: "iam_role", AccountID: "111122223333",
		Metadata: map[string]string{"trust_entry": TrustEntryServiceOnly}}))
}
