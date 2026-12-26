package graphstore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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
	cluster := func(issuer string, seen time.Time) asset.Asset {
		return asset.Asset{ID: "k8s/" + issuer, Type: "k8s_cluster", LastSeen: seen, FirstDiscoveredAt: fixtureSweepView.Add(-24 * time.Hour),
			Metadata: map[string]string{"oidc_issuer": issuer, asset.MetaServiceAccountsComplete: "true"}}
	}
	partial := cluster("https://oidc.eks.us-east-2.amazonaws.com/id/EXAMPLE", fixtureSweepView.Add(-time.Hour))
	delete(partial.Metadata, asset.MetaServiceAccountsComplete)
	fresh, stale := fixtureSweepView.Add(-time.Hour), fixtureSweepView.Add(-graphschema.EdgeFreshnessWindow-time.Hour)
	// A ServiceAccount of cluster "apps" (its Region), whose own issuer the
	// role does not trust first, and that cluster read in full or in part.
	sa := asset.Asset{ID: "apps/namespace/ns/serviceaccount/sa", Type: "k8s_service_account", Region: "apps"}
	appsCluster := func(complete bool) asset.Asset {
		c := cluster("https://oidc.eks.eu-west-1.amazonaws.com/id/APPS", fresh)
		c.Region = "apps"
		if !complete {
			delete(c.Metadata, asset.MetaServiceAccountsComplete)
		}
		return c
	}
	type row struct {
		name     string
		role     asset.Asset
		edges    []asset.Edge
		want     int
		clusters []asset.Asset
	}
	rows := []row{
		{name: "EKS trust, its cluster read and no ServiceAccount federates in", role: role("r", "oidc", eksProvider), want: ReachNone,
			clusters: []asset.Asset{cluster("https://oidc.eks.us-east-2.amazonaws.com/id/EXAMPLE/", fresh)}},
		{name: "EKS trust, its cluster read but a ServiceAccount list failed", role: role("r", "oidc", eksProvider), want: ReachUnknown,
			clusters: []asset.Asset{partial}},
		{name: "EKS trust, its cluster's read is stale", role: role("r", "oidc", eksProvider), want: ReachUnknown,
			clusters: []asset.Asset{cluster("https://oidc.eks.us-east-2.amazonaws.com/id/EXAMPLE", stale)}},
		{name: "EKS trust, another cluster read", role: role("r", "oidc", eksProvider), want: ReachUnknown,
			clusters: []asset.Asset{cluster("https://oidc.eks.us-east-2.amazonaws.com/id/OTHER", fresh)}},
		{name: "EKS trust, a ServiceAccount of a read cluster federates in", role: role("r", "oidc", eksProvider), want: ReachNone,
			edges: []asset.Edge{irsa(sa.ID, "r")}, clusters: []asset.Asset{sa, appsCluster(true)}},
		{name: "EKS trust, a ServiceAccount of a partly read cluster federates in", role: role("r", "oidc", eksProvider), want: ReachUnknown,
			edges: []asset.Edge{irsa(sa.ID, "r")}, clusters: []asset.Asset{sa, appsCluster(false)}},
		{name: "EKS trust, a ServiceAccount of an unread cluster federates in", role: role("r", "oidc", eksProvider), want: ReachUnknown,
			edges: []asset.Edge{irsa(sa.ID, "r")}, clusters: []asset.Asset{sa}},
	}
	for _, tc := range []struct {
		name  string
		role  asset.Asset
		edges []asset.Edge
		want  int
	}{
		{"EKS trust, cluster not read", role("r", "oidc", eksProvider), nil, ReachUnknown},
		{"EKS trust as an issuer URL", role("r", "oidc", "https://oidc.eks.us-east-2.amazonaws.com/id/EXAMPLE"), nil, ReachUnknown},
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
		rows = append(rows, row{name: tc.name, role: tc.role, edges: tc.edges, want: tc.want})
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			ov := newReachOverlay(append([]asset.Asset{tc.role}, tc.clusters...), tc.edges, fixtureSweepView)
			sig := ov.signalsFor("r", NewNodeSignals(), nil, ReachNone)
			require.Equal(t, tc.want, sig.InternetHops)
			if tc.want == ReachUnknown {
				require.Equal(t, reachWhyEKSTrustUnread, sig.ReachUnknownReason)
			} else {
				require.Empty(t, sig.ReachUnknownReason)
			}
		})
	}
}

// A k8s_cluster naming its issuer whose ServiceAccounts were all listed is
// loaded, so the snapshot path, which rebuilds the overlay from the loaded
// assets, sees the read cluster too.
func TestFilterEngineAssets_KeepsClustersNamingAnIssuer(t *testing.T) {
	kept := filterEngineAssets([]asset.Asset{
		{ID: "named", Type: "k8s_cluster", Metadata: map[string]string{"oidc_issuer": "https://oidc.eks.us-east-2.amazonaws.com/id/EXAMPLE", asset.MetaServiceAccountsComplete: "true"}},
		{ID: "partial", Type: "k8s_cluster", Metadata: map[string]string{"oidc_issuer": "https://oidc.eks.us-east-2.amazonaws.com/id/EXAMPLE"}},
		{ID: "bare", Type: "k8s_cluster"},
	}, nil)
	require.Len(t, kept, 1)
	require.Equal(t, "named", kept[0].ID)
}
