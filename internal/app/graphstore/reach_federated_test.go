package graphstore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A privesc role trusted only by EKS service accounts, in clusters no
// Kubernetes connector reads, was served ReachNone and its findings were
// demoted for "no internet path". The pods that can enter it are not in the
// graph, so its reach is unknown; once a read ServiceAccount federates into
// it, or a drawn path reaches it, the graph measures it again.
func TestReach_RoleEnteredFromAnUnreadEKSClusterIsUnknown(t *testing.T) {
	const eksProvider = "arn:aws:iam::111111111111:oidc-provider/oidc.eks.us-east-2.amazonaws.com/id/EXAMPLE"
	role := func(id, trust, provider string) asset.Asset {
		meta := map[string]string{}
		if trust != "" {
			meta["federated_trust"], meta["federated_provider"] = trust, provider
		}
		return asset.Asset{ID: id, Type: "iam_role", AccountID: "111111111111", Metadata: meta,
			FirstDiscoveredAt: fixtureSweepView.Add(-24 * time.Hour)}
	}
	irsa := func(sa, roleID string) asset.Edge {
		return asset.Edge{SrcID: sa, SrcType: "k8s_service_account", DstID: roleID, DstType: "iam_role", EdgeType: "federated_access"}
	}
	for _, tc := range []struct {
		name  string
		role  asset.Asset
		edges []asset.Edge
		want  int
	}{
		{"EKS trust, cluster not read", role("r", "oidc", eksProvider), nil, ReachUnknown},
		{"EKS trust as an issuer URL", role("r", "oidc", "https://oidc.eks.us-east-2.amazonaws.com/id/EXAMPLE"), nil, ReachUnknown},
		{"EKS trust, a read ServiceAccount federates in", role("r", "oidc", eksProvider), []asset.Edge{irsa("cluster/namespace/ns/serviceaccount/sa", "r")}, ReachNone},
		{"EKS trust, a repository federates in", role("r", "oidc", eksProvider),
			[]asset.Edge{{SrcID: "repo", SrcType: "github_repo", DstID: "r", DstType: "iam_role", EdgeType: "federated_access"}}, ReachUnknown},
		{"EKS trust, an exposed instance runs as it", role("r", "oidc", eksProvider), []asset.Edge{
			exposedEdge("i-web", "ec2_instance", map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}),
			{SrcID: "i-web", SrcType: "ec2_instance", DstID: "r", DstType: "iam_role", EdgeType: "executes_as"},
		}, 1},
		{"GitHub OIDC trust", role("r", "oidc", "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"), nil, ReachNone},
		{"SAML trust", role("r", "saml", "arn:aws:iam::111111111111:saml-provider/idp"), nil, ReachNone},
		{"no federated trust", role("r", "", ""), nil, ReachNone},
		{"not a role", asset.Asset{ID: "r", Type: "iam_user", FirstDiscoveredAt: fixtureSweepView.Add(-24 * time.Hour),
			Metadata: map[string]string{"federated_trust": "oidc", "federated_provider": eksProvider}}, nil, ReachNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ov := newReachOverlay([]asset.Asset{tc.role}, tc.edges, fixtureSweepView)
			require.Equal(t, tc.want, ov.signalsFor("r", NewNodeSignals(), nil, ReachNone).InternetHops)
		})
	}
}
