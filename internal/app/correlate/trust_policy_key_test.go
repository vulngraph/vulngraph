package correlate

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// trustDocumentOf unwraps the single trust document from a `policies` blob
// built by the existing test helpers.
func trustDocumentOf(t *testing.T, policiesJSON string) string {
	t.Helper()
	var stored []struct {
		Document string `json:"document"`
	}
	require.NoError(t, json.Unmarshal([]byte(policiesJSON), &stored))
	require.Len(t, stored, 1)
	return stored[0].Document
}

// A role whose identity-policy read was incomplete carries no `policies` key,
// only trust_policy; a role stored before trust_policy existed carries the
// trust document only inside `policies`. Every trust-reading rule must derive
// the same edge from both.
func TestTrustRules_ReadTrustDocumentFromEitherKey(t *testing.T) {
	const roleID = "arn:aws:iam::111122223333:role/target"
	canAssume := roleWithTrust(roleID, map[string]any{"AWS": "arn:aws:iam::111122223333:user/dev"}).Metadata["policies"]

	tests := []struct {
		name     string
		rule     Rule
		policies string
		extra    map[string]string
		others   []asset.Asset
		wantSrc  string
		wantType string
	}{
		{
			name: "can_assume", rule: IAMCanAssume{}, policies: canAssume,
			wantSrc: "arn:aws:iam::111122223333:user/dev", wantType: EdgeCanAssume,
		},
		{
			name: "federation_trust", rule: FederationTrust{}, policies: githubTrustPolicy("repo:example/api:*"),
			others:  []asset.Asset{{ID: "example/api", Type: "github_repo"}},
			wantSrc: "example/api", wantType: EdgeFederatedAccess,
		},
		{
			name: "irsa_trust", rule: IRSATrust{},
			policies: irsaTrustPolicy(testOIDCProvider, "system:serviceaccount:payments:api"),
			extra:    map[string]string{"federated_provider": testOIDCProvider},
			others:   []asset.Asset{eksCluster("prod"), k8sSA("prod", "payments", "api")},
			wantSrc:  "prod/namespace/payments/serviceaccount/api", wantType: EdgeFederatedAccess,
		},
		{
			name: "human_identity_federation", rule: HumanIdentityFederation{},
			policies: humanOIDCTrustPolicy("person@example.com"),
			others:   []asset.Asset{{ID: "human-1", Type: "human_identity", Domain: "person@example.com"}},
			wantSrc:  "human-1", wantType: EdgeFederatedAccess,
		},
	}
	for _, tt := range tests {
		shapes := map[string]map[string]string{
			"incomplete identity policies": {"trust_policy": trustDocumentOf(t, tt.policies)},
			"stored before trust_policy":   {"policies": tt.policies},
		}
		for shape, meta := range shapes {
			t.Run(tt.name+"/"+shape, func(t *testing.T) {
				for k, v := range tt.extra {
					meta[k] = v
				}
				role := asset.Asset{ID: roleID, Type: "iam_role", Provider: asset.ProviderAWS, Metadata: meta}
				edges := tt.rule.Correlate(NewGraph(append([]asset.Asset{role}, tt.others...)))
				require.Len(t, edges, 1)
				require.Equal(t, tt.wantSrc, edges[0].SrcID)
				require.Equal(t, roleID, edges[0].DstID)
				require.Equal(t, tt.wantType, edges[0].EdgeType)
			})
		}
	}
}

// The trust document alone grants nothing: permission rules must keep emitting
// no edge for a role whose identity policies were not all read.
func TestPermissionRules_TrustPolicyKeyIsNotAGrant(t *testing.T) {
	role := asset.Asset{ID: "arn:aws:iam::111122223333:role/target", Type: "iam_role", Provider: asset.ProviderAWS,
		Metadata: map[string]string{"trust_policy": `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Principal":{"AWS":"*"}}]}`}}
	g := NewGraph([]asset.Asset{role, {ID: "arn:aws:secretsmanager:eu-west-1:111122223333:secret:s", Type: "secretsmanager_secret", Provider: asset.ProviderAWS, AccountID: "111122223333"}})
	require.Empty(t, IAMEffectivePermissions{}.Correlate(g))
	require.Empty(t, SecretAccess{}.Correlate(g))
}

// One policy granting several danger categories yields one edge per category
// with the same (src, type, dst); the stored one must not depend on map order.
func TestCorrelate_AllowsActionCategoryIsStable(t *testing.T) {
	role := asset.Asset{ID: "arn:aws:iam::111122223333:role/wide", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: "111122223333",
		Metadata: map[string]string{"permission_boundary_complete": "true", "policies": `[{"name":"wide","type":"identity","managed":false,` +
			`"document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:PutObject\",\"iam:PassRole\",\"iam:CreateUser\",\"sts:AssumeRole\",\"iam:CreateAccessKey\"],\"Resource\":\"*\"}]}"}]`}}
	require.Greater(t, len(IAMEffectivePermissions{}.Correlate(NewGraph([]asset.Asset{role}))), 1, "the rule must offer several categories for dedupe to choose between")

	for range 50 {
		w := &fakeWriter{}
		svc := NewService(scopedLoader{view: []asset.Asset{role}}, w, []Rule{IAMEffectivePermissions{}})
		n, err := svc.Correlate(context.Background())
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Equal(t, "iam-admin", w.got[0].Properties["category"])
	}
}
