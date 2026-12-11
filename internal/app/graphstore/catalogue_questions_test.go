package graphstore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Each catalogue question below runs through RunCypherBudget, the path the
// console and run_cypher take, over a fixture built so the question has rows
// it must return beside near misses it must not: a federated role beside a
// public one, a namespaced RoleBinding to cluster-admin, an image without KEV,
// a store holding only the internal floor, a declared exposed asset.

func catalogueAsset(id, typ string, meta map[string]string) asset.Asset {
	return asset.Asset{ID: id, Name: id, Type: typ, Provider: "aws", RiskScore: 10, Metadata: meta}
}

func exposedEdge(id, typ string, props map[string]string) asset.Edge {
	if props == nil {
		props = map[string]string{}
	}
	return asset.Edge{SrcID: id, SrcType: typ, DstID: InternetNodeID, DstType: "internet",
		EdgeType: "exposed_to_internet", Properties: props}
}

type truncatedEdges struct{ stubEdges }

func (s truncatedEdges) AllEdges(ctx context.Context, p asset.SyncProjection) (asset.EdgeSyncResult, error) {
	res, err := s.stubEdges.AllEdges(ctx, p)
	res.TruncatedTypes = map[string]bool{"routes_to": true}
	return res, err
}

func syncCatalogueFixture(t *testing.T, assets []asset.Asset, edges EdgeSource, sigs map[string]NodeSignals) *Service {
	t.Helper()
	svc, err := Open("", 128, 0, 0, "")
	require.NoError(t, err)
	t.Cleanup(svc.Close)
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, edges, stubSignals{sigs}))
	return svc
}

func catalogueNodeIDs(t *testing.T, svc *Service, id string) []string {
	t.Helper()
	res, err := svc.RunCypherBudget(t.Context(), uiCypherExample(t, id), DefaultBudget)
	require.NoError(t, err, id)
	require.False(t, res.Truncated, id)
	ids := make([]string, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		ids = append(ids, n.ID)
	}
	return ids
}

func catalogueRows(t *testing.T, svc *Service, id string) []map[string]any {
	t.Helper()
	res, err := svc.RunCypherBudget(t.Context(), uiCypherExample(t, id), DefaultBudget)
	require.NoError(t, err, id)
	return res.Rows
}

func catalogueMainFixture() ([]asset.Asset, []asset.Edge, map[string]NodeSignals) {
	a := catalogueAsset
	assets := []asset.Asset{
		// Exposed workloads and the identities they run as.
		a("ec2-esc", "ec2_instance", nil), a("ec2-safe", "ec2_instance", nil), a("lambda-int", "lambda_function", nil),
		a("role-esc", "iam_role", nil), a("role-safe", "iam_role", nil), a("user-esc", "iam_user", nil),
		// Trust classes.
		a("role-public", "iam_role", map[string]string{"trust_entry": "public"}),
		a("role-public-clean", "iam_role", map[string]string{"trust_entry": "public"}),
		a("role-fed", "iam_role", map[string]string{"trust_entry": "federated"}),
		a("role-mixed", "iam_role", map[string]string{"trust_entry": "mixed"}),
		a("role-admin", "iam_role", nil), a("role-secret", "iam_role", nil), a("secret-1", "secretsmanager_secret", nil),
		// Federation sources: people, a workflow, repos.
		a("fed-alice", "human_identity", nil), a("fed-bob", "human_identity", nil), a("fed-erin", "human_identity", nil),
		a("wf-1", "github_workflow", nil), a("repo-a", "github_repo", nil), a("repo-b", "github_repo", nil),
		// Data stores.
		a("b-pub", "s3_bucket", map[string]string{"public": "true", "public_access": "confirmed", "encryption": "AES256"}),
		a("b-poss", "s3_bucket", map[string]string{"public": "true", "public_access": "possible", "encryption": ""}),
		a("b-pub-internal", "s3_bucket", map[string]string{"public": "true", "public_access": "confirmed", "encryption": "AES256"}),
		a("b-unenc", "s3_bucket", map[string]string{"encryption": ""}),
		a("b-unenc-internal", "s3_bucket", map[string]string{"encryption": ""}),
		a("rds-unknown-enc", "rds_instance", nil),
		a("b-unknown", "s3_bucket", map[string]string{"public_access": "unknown", "encryption": "AES256"}),
		a("b-unknown-internal", "s3_bucket", map[string]string{"public_access": "unknown", "encryption": "AES256"}),
		a("b-pub-unenc-noclass", "s3_bucket", map[string]string{"public": "true", "public_access": "possible", "encryption": ""}),
		a("b-priv-enc", "s3_bucket", map[string]string{"encryption": "AES256"}),
		// Kubernetes RBAC.
		a("pod-admin", "k8s_pod", nil), a("sa-admin", "k8s_service_account", nil), a("crb-admin", "k8s_cluster_role_binding", nil),
		a("pod-exp-admin", "k8s_pod", nil), a("sa-exp", "k8s_service_account", nil), a("crb-exp", "k8s_cluster_role_binding", nil),
		a("svc-lb", "k8s_service", nil),
		a("pod-behind", "k8s_pod", nil), a("sa-behind", "k8s_service_account", nil), a("crb-behind", "k8s_cluster_role_binding", nil),
		a("pod-view", "k8s_pod", nil), a("sa-view", "k8s_service_account", nil), a("crb-view", "k8s_cluster_role_binding", nil),
		a("pod-ns", "k8s_pod", nil), a("sa-ns", "k8s_service_account", nil), a("rb-ns", "k8s_role_binding", nil),
		a("pod-fake", "k8s_pod", nil), a("sa-fake", "k8s_service_account", nil), a("rb-fake", "k8s_role_binding", nil),
		{ID: "cr-admin", Name: "cluster-admin", Type: "k8s_cluster_role", RiskScore: 10},
		{ID: "cr-view", Name: "view", Type: "k8s_cluster_role", RiskScore: 10},
		{ID: "role-fake", Name: "cluster-admin", Type: "k8s_role", RiskScore: 10},
		// Pods mapped to cloud identities through their ServiceAccount.
		a("pod-wif", "k8s_pod", nil), a("sa-wif", "k8s_service_account", nil), a("gsa-1", "gcp_service_account", nil),
		a("pod-irsa", "k8s_pod", nil), a("sa-irsa", "k8s_service_account", nil), a("role-irsa", "iam_role", nil),
		a("pod-cold", "k8s_pod", nil), a("sa-cold", "k8s_service_account", nil), a("role-cold", "iam_role", nil),
		// Images.
		a("pod-kev", "k8s_pod", nil), a("pod-kev-behind", "k8s_pod", nil), a("pod-int", "k8s_pod", nil), a("pod-exp-clean", "k8s_pod", nil),
		a("ecs-kev", "ecs_service", nil), a("ecs-clean", "ecs_service", nil), a("ecs-int", "ecs_service", nil),
		a("lb-front", "load_balancer", nil), a("ecs-behind", "ecs_service", nil),
		a("img-kev", "container_image", nil), a("img-kev2", "container_image", nil), a("img-clean", "container_image", nil),
		// Ownership.
		a("lb-undeclared", "load_balancer", nil), a("lb-declared", "load_balancer", nil), a("repo-iac", "github_repo", nil),
		// SSO.
		a("okta:alice", "human_identity", nil), a("okta:carol", "human_identity", nil), a("okta:bob", "human_identity", nil),
		a("okta:group:g1", "sso_group", nil), a("okta:group:g2", "sso_group", nil), a("okta:group:g3", "sso_group", nil),
		a("sso_group:Admins", "sso_group", nil), a("sso_group:Billing", "sso_group", nil),
		a("sso_group:ReadOnly", "sso_group", nil), a("sso_group:Orphan", "sso_group", nil),
		a("ps-admin", "sso_permission_set", map[string]string{"grants_admin": "true"}),
		a("ps-billing-admin", "sso_permission_set", map[string]string{"grants_admin": "true"}),
		a("ps-ro", "sso_permission_set", map[string]string{"grants_admin": "false"}),
		{ID: "aws:111", Name: "prod", Type: "cloud_account", RiskScore: 10},
		{ID: "aws:222", Name: "staging", Type: "cloud_account", RiskScore: 10},
		{ID: "aws:333", Name: "billing", Type: "cloud_account", RiskScore: 10},
	}
	assets[slicesIndex(assets, "okta:alice")].Name = "alice"
	assets[slicesIndex(assets, "okta:carol")].Name = "carol"
	assets[slicesIndex(assets, "okta:bob")].Name = "bob"

	types := map[string]string{}
	for _, x := range assets {
		types[x.ID] = x.Type
	}
	types["dataclass:pii"], types["dataclass:financial"], types["dataclass:credentials"] = "data_class", "data_class", "data_class"
	types["dataclass:health"], types["dataclass:internal"] = "data_class", "data_class"
	e := func(src, kind, dst string) asset.Edge { return pathEdge(src, types[src], dst, types[dst], kind) }
	chain := func(pod, sa, binding, role string) []asset.Edge {
		return []asset.Edge{e(pod, "executes_as", sa), e(sa, "binds", binding), e(binding, "binds", role)}
	}

	var edges []asset.Edge
	for _, id := range []string{"ec2-esc", "ec2-safe", "lb-undeclared", "lb-declared", "svc-lb", "pod-exp-admin",
		"pod-view", "pod-ns", "pod-fake", "pod-wif", "pod-irsa", "pod-kev", "pod-exp-clean", "ecs-kev", "ecs-clean", "lb-front"} {
		edges = append(edges, exposedEdge(id, types[id], nil))
	}
	edges = append(edges,
		e("ec2-esc", "has_role", "role-esc"), e("ec2-safe", "has_role", "role-safe"), e("lambda-int", "executes_as", "role-esc"),
		e("fed-alice", "federated_access", "role-fed"), e("role-fed", "can_escalate_to", "role-admin"),
		e("fed-bob", "federated_access", "role-safe"),
		e("fed-erin", "federated_access", "role-secret"), e("role-secret", "accesses_secret", "secret-1"),
		e("wf-1", "federated_access", "role-fed"), e("wf-1", "federated_access", "role-secret"),
		e("repo-a", "federated_access", "role-public"), e("repo-b", "federated_access", "role-fed"),
		e("b-pub", "contains_data", "dataclass:pii"), e("b-poss", "contains_data", "dataclass:financial"),
		e("b-pub-internal", "contains_data", "dataclass:internal"), e("b-unenc", "contains_data", "dataclass:credentials"),
		e("b-unenc-internal", "contains_data", "dataclass:internal"), e("rds-unknown-enc", "contains_data", "dataclass:pii"),
		e("b-unknown", "contains_data", "dataclass:health"), e("b-unknown-internal", "contains_data", "dataclass:internal"),
		e("b-priv-enc", "contains_data", "dataclass:pii"),
		e("svc-lb", "targets", "pod-behind"),
		e("sa-wif", "executes_as", "gsa-1"), e("sa-wif", "federated_access", "gsa-1"),
		e("sa-irsa", "federated_access", "role-irsa"), e("sa-cold", "federated_access", "role-cold"),
		e("pod-wif", "executes_as", "sa-wif"), e("pod-irsa", "executes_as", "sa-irsa"), e("pod-cold", "executes_as", "sa-cold"),
		e("pod-kev", "runs_image", "img-kev"), e("svc-lb", "targets", "pod-kev-behind"), e("pod-kev-behind", "runs_image", "img-kev"), e("pod-int", "runs_image", "img-kev2"), e("pod-exp-clean", "runs_image", "img-clean"),
		e("ecs-kev", "runs_image", "img-kev"), e("lb-front", "routes_to", "ecs-behind"), e("ecs-behind", "runs_image", "img-kev"), e("ecs-int", "runs_image", "img-kev2"), e("ecs-clean", "runs_image", "img-clean"),
		e("lb-declared", "defined_in", "repo-iac"), e("lb-front", "defined_in", "repo-iac"), e("svc-lb", "defined_in", "repo-iac"),
		e("ecs-kev", "defined_in", "repo-iac"), e("ecs-clean", "defined_in", "repo-iac"),
		e("okta:alice", "member_of", "okta:group:g1"), e("okta:carol", "member_of", "okta:group:g1"),
		e("okta:carol", "member_of", "okta:group:g3"), e("okta:bob", "member_of", "okta:group:g2"),
		e("okta:group:g1", "member_of", "sso_group:Admins"), e("okta:group:g3", "member_of", "sso_group:Billing"),
		e("okta:group:g2", "member_of", "sso_group:ReadOnly"),
		e("sso_group:Admins", "assigned_to", "ps-admin"), e("sso_group:Orphan", "assigned_to", "ps-admin"),
		e("sso_group:Billing", "assigned_to", "ps-billing-admin"), e("sso_group:ReadOnly", "assigned_to", "ps-ro"),
		e("ps-admin", "grants_admin", "aws:111"), e("ps-admin", "grants_admin", "aws:222"),
		e("ps-billing-admin", "grants_admin", "aws:333"), e("ps-ro", "grants_access_to", "aws:111"),
	)
	edges = append(edges, chain("pod-admin", "sa-admin", "crb-admin", "cr-admin")...)
	edges = append(edges, chain("pod-exp-admin", "sa-exp", "crb-exp", "cr-admin")...)
	edges = append(edges, chain("pod-behind", "sa-behind", "crb-behind", "cr-admin")...)
	edges = append(edges, chain("pod-view", "sa-view", "crb-view", "cr-view")...)
	edges = append(edges, chain("pod-ns", "sa-ns", "rb-ns", "cr-admin")...)
	edges = append(edges, chain("pod-fake", "sa-fake", "rb-fake", "role-fake")...)

	sigs := map[string]NodeSignals{
		"role-esc":    {PrivescCount: 2},
		"user-esc":    {PrivescCount: 5},
		"role-public": {PrivescCount: 3},
		"img-kev":     {HasKEV: true},
		"img-kev2":    {HasKEV: true},
	}
	return assets, edges, sigs
}

func slicesIndex(assets []asset.Asset, id string) int {
	for i := range assets {
		if assets[i].ID == id {
			return i
		}
	}
	panic(id)
}

// catalogueReachFixture is an exposure ring: lb-ring (confirmed, 0 hops)
// routes through h1..h4, so h4 sits past the 3-hop cap; bucket-poss is a
// possible-tier entry point; sg-1 takes h1's distance as h1's security group;
// iso is reached by nothing.
func catalogueReachFixture() ([]asset.Asset, []asset.Edge) {
	a := catalogueAsset
	assets := []asset.Asset{
		a("lb-ring", "load_balancer", nil), a("h1", "load_balancer", nil), a("h2", "load_balancer", nil),
		a("h3", "load_balancer", nil), a("h4", "load_balancer", nil), a("bucket-poss", "s3_bucket", nil),
		a("sg-1", "security_group", nil), a("iso", "load_balancer", nil),
	}
	edges := []asset.Edge{
		exposedEdge("lb-ring", "load_balancer", nil),
		exposedEdge("bucket-poss", "s3_bucket", map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}),
		pathEdge("lb-ring", "load_balancer", "h1", "load_balancer", "routes_to"),
		pathEdge("h1", "load_balancer", "h2", "load_balancer", "routes_to"),
		pathEdge("h2", "load_balancer", "h3", "load_balancer", "routes_to"),
		pathEdge("h3", "load_balancer", "h4", "load_balancer", "routes_to"),
		pathEdge("h1", "load_balancer", "sg-1", "security_group", "connected_via_sg"),
	}
	return assets, edges
}

func TestNewCatalogueQuestionsReturnExactlyTheirRows(t *testing.T) {
	assets, edges, sigs := catalogueMainFixture()
	svc := syncCatalogueFixture(t, assets, stubEdges{edges}, sigs)

	for _, tc := range []struct {
		id    string
		nodes []string
	}{
		{"exposed-running-as-escalating-identity", []string{"ec2-esc", "role-esc"}},
		{"roles-anyone-can-assume", []string{"role-public", "role-public-clean"}},
		{"public-trust-roles-that-escalate", []string{"role-public"}},
		{"identities-most-escalation-findings", []string{"user-esc", "role-public", "role-esc"}},
		{"people-federating-into-escalating-roles", []string{"fed-alice", "role-fed", "role-admin"}},
		{"repos-federating-into-public-roles", []string{"repo-a", "role-public"}},
		{"public-stores-sensitive-data", []string{"b-pub", "dataclass:pii", "b-poss", "dataclass:financial"}},
		{"unencrypted-stores-sensitive-data", []string{"b-poss", "dataclass:financial", "b-unenc", "dataclass:credentials"}},
		{"public-unencrypted-stores", []string{"b-poss", "b-pub-unenc-noclass"}},
		{"store-exposure-unknown", []string{"b-unknown", "dataclass:health"}},
		{"k8s-pods-cluster-admin", []string{"pod-admin", "sa-admin", "crb-admin", "pod-exp-admin", "sa-exp", "crb-exp",
			"pod-behind", "sa-behind", "crb-behind", "cr-admin"}},
		{"k8s-reachable-pods-cluster-admin", []string{"pod-exp-admin", "sa-exp", "crb-exp", "pod-behind", "sa-behind",
			"crb-behind", "cr-admin"}},
		{"k8s-reachable-pods-cloud-role", []string{"pod-wif", "sa-wif", "gsa-1", "pod-irsa", "sa-irsa", "role-irsa"}},
		{"sso-okta-users-cloud-admin", []string{"okta:alice", "okta:carol", "okta:group:g1", "okta:group:g3",
			"sso_group:Admins", "sso_group:Billing", "ps-admin", "ps-billing-admin", "aws:111", "aws:222", "aws:333"}},
		{"people-who-can-read-secrets", []string{"fed-erin", "role-secret", "secret-1"}},
		{"reachable-pods-kev-images", []string{"pod-kev", "pod-kev-behind", "img-kev"}},
		{"reachable-services-kev-images", []string{"ecs-kev", "ecs-behind", "img-kev"}},
		{"exposed-assets-no-declaring-repo", []string{"lb-undeclared"}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			require.ElementsMatch(t, tc.nodes, catalogueNodeIDs(t, svc, tc.id))
		})
	}

	t.Run("sso-people-admin-reach", func(t *testing.T) {
		rows := catalogueRows(t, svc, "sso-people-admin-reach")
		require.Len(t, rows, 2)
		require.Equal(t, "carol", rows[0]["person"])
		require.EqualValues(t, 3, rows[0]["admin_accounts"])
		require.ElementsMatch(t, []any{"prod", "staging", "billing"}, rows[0]["accounts"])
		require.Equal(t, "alice", rows[1]["person"])
		require.EqualValues(t, 2, rows[1]["admin_accounts"])
		require.ElementsMatch(t, []any{"prod", "staging"}, rows[1]["accounts"])
	})
	t.Run("sso-admin-reach-per-account", func(t *testing.T) {
		rows := catalogueRows(t, svc, "sso-admin-reach-per-account")
		got := make([][2]any, 0, len(rows))
		for _, r := range rows {
			got = append(got, [2]any{r["account"], r["admins"]})
		}
		require.Equal(t, [][2]any{{"prod", int64(2)}, {"staging", int64(2)}, {"billing", int64(1)}}, got)
	})
	t.Run("identities-most-escalation-findings order", func(t *testing.T) {
		require.Equal(t, []string{"user-esc", "role-public", "role-esc"},
			catalogueNodeIDs(t, svc, "identities-most-escalation-findings"))
	})

	ringAssets, ringEdges := catalogueReachFixture()
	ring := syncCatalogueFixture(t, ringAssets, stubEdges{ringEdges}, nil)
	t.Run("second-ring-reachable", func(t *testing.T) {
		require.ElementsMatch(t, []string{"h1", "h2", "h3", "bucket-poss"}, catalogueNodeIDs(t, ring, "second-ring-reachable"))
	})
	t.Run("exposure-not-measured on a complete build", func(t *testing.T) {
		require.Empty(t, catalogueNodeIDs(t, ring, "exposure-not-measured"))
	})

	// -2 only reaches a served graph on a cold start: the fidelity gate refuses
	// a truncated fetch and publishes the same shape only once the refusal is
	// older than minRepeatAge with nothing else being served.
	partial, err := Open("", 128, 0, 0, "")
	require.NoError(t, err)
	t.Cleanup(partial.Close)
	ringAssets, ringEdges = catalogueReachFixture()
	require.ErrorIs(t, partial.SyncFromSources(t.Context(), 0, stubAssets{ringAssets}, truncatedEdges{stubEdges{ringEdges}}, nil), ErrRebuildRefused)
	partial.fidelity.mu.Lock()
	partial.fidelity.lastRefusalUnix -= int64((minRepeatAge + time.Minute).Seconds())
	partial.fidelity.mu.Unlock()
	ringAssets, ringEdges = catalogueReachFixture()
	require.NoError(t, partial.SyncFromSources(t.Context(), 0, stubAssets{ringAssets}, truncatedEdges{stubEdges{ringEdges}}, nil))
	t.Run("exposure-not-measured on a truncated build", func(t *testing.T) {
		require.ElementsMatch(t, []string{"h4", "iso"}, catalogueNodeIDs(t, partial, "exposure-not-measured"))
		require.ElementsMatch(t, []string{"h1", "h2", "h3", "bucket-poss"}, catalogueNodeIDs(t, partial, "second-ring-reachable"))
	})
}
