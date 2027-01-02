package graphstore

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// Each catalogue question below runs through RunCypherBudget, the path the
// console and run_cypher take, over a fixture built so the question has rows
// it must return beside near misses it must not: a federated role beside a
// public one, a namespaced RoleBinding to cluster-admin, an image without KEV,
// a store holding only the internal floor, a declared exposed asset.

func catalogueAsset(id, typ string, meta map[string]string) asset.Asset {
	return asset.Asset{ID: id, Name: id, Type: typ, Provider: "aws", RiskScore: 10, Metadata: meta}
}

func scoredAsset(id, typ string, score uint8, meta map[string]string) asset.Asset {
	a := catalogueAsset(id, typ, meta)
	a.RiskScore = score
	return a
}

func exposedEdge(id, typ string, props map[string]string) asset.Edge {
	if props == nil {
		props = map[string]string{}
	}
	if _, ok := props[asset.EdgePropPublicAccess]; !ok {
		props[asset.EdgePropPublicAccess] = asset.PublicAccessConfirmed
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
	svc, err := Open(128, 0, "")
	require.NoError(t, err)
	t.Cleanup(svc.Close)
	require.NoError(t, svc.SyncFromSources(t.Context(), 0, stubAssets{assets}, edges, stubSignals{sigs}))
	return svc
}

// catalogueGraph runs a catalogue question through RunCypherBudget and returns
// its node ids and its "src -Rel-> dst" edges, both deduplicated as the
// console receives them.
func catalogueGraph(t *testing.T, svc *Service, id string) (nodes, edges []string) {
	t.Helper()
	res, err := svc.RunCypherBudget(t.Context(), uiCypherExample(t, id), DefaultBudget)
	require.NoError(t, err, id)
	require.False(t, res.Truncated, id)
	for _, n := range res.Nodes {
		nodes = append(nodes, n.ID)
	}
	for _, e := range res.Edges {
		edges = append(edges, e.SrcID+" -"+e.EdgeType+"-> "+e.DstID)
	}
	return nodes, edges
}

// catalogueNodeTuples runs a catalogue question on the cypher pool and returns
// each row's node ids in RETURN order. The console view deduplicates nodes and
// edges; these tuples keep every row, so wrong pairings and duplicates show.
func catalogueNodeTuples(t *testing.T, svc *Service, id string) []string {
	t.Helper()
	var out []string
	require.NoError(t, svc.withCypher(t.Context(), func(q GraphQuerier) error {
		rows, err := querierRows(q, uiCypherExample(t, id))
		for _, row := range rows {
			var ids []string
			for _, v := range row {
				if n, ok := v.(explore.NodeValue); ok {
					ids = append(ids, strVal(n.Properties["id"]))
				}
			}
			out = append(out, strings.Join(ids, " "))
		}
		return err
	}), id)
	return out
}

// querierRows reads every row of a caller-supplied query.
func querierRows(q GraphQuerier, cypher string) ([][]any, error) {
	res, err := q.QueryUntrusted(cypher, cypherResultBudget)
	if err != nil {
		return nil, err
	}
	defer res.Close()
	var out [][]any
	for res.HasNext() {
		row, err := res.Next()
		if err != nil {
			return out, err
		}
		out = append(out, row)
	}
	return out, nil
}

// catalogueRow is one expected result row: the node ids it returns, in RETURN
// order, and the relationship between each consecutive pair.
type catalogueRow struct {
	ids  []string
	rels []string
}

func row(ids []string, rels ...string) catalogueRow { return catalogueRow{ids: ids, rels: rels} }

// expected derives the console's node and edge sets and the per-row tuples.
func expected(rows []catalogueRow) (nodes, edges, tuples []string) {
	for _, r := range rows {
		for i, id := range r.ids {
			if !slices.Contains(nodes, id) {
				nodes = append(nodes, id)
			}
			if i < len(r.rels) {
				if e := id + " -" + r.rels[i] + "-> " + r.ids[i+1]; !slices.Contains(edges, e) {
					edges = append(edges, e)
				}
			}
		}
		tuples = append(tuples, strings.Join(r.ids, " "))
	}
	return nodes, edges, tuples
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
		// Distinct scores order the public-stores question within a tier.
		scoredAsset("b-pub", "s3_bucket", 40, map[string]string{"public": "true", "public_access": "confirmed", "encryption": "AES256"}),
		scoredAsset("b-poss", "s3_bucket", 50, map[string]string{"public": "true", "public_access": "possible", "encryption": ""}),
		a("b-pub-internal", "s3_bucket", map[string]string{"public": "true", "public_access": "confirmed", "encryption": "AES256"}),
		a("b-unenc", "s3_bucket", map[string]string{"encryption": ""}),
		a("b-unenc-internal", "s3_bucket", map[string]string{"encryption": ""}),
		a("ddb-unknown-enc", "dynamodb_table", map[string]string{"public_access": "none"}),
		a("rds-unenc", "rds_instance", map[string]string{"storage_encrypted": "false", "publicly_accessible": "false"}),
		scoredAsset("gcs-pub", "gcs_bucket", 30, map[string]string{"public": "true", "public_access": "confirmed"}),
		scoredAsset("ddb-pub", "dynamodb_table", 20, map[string]string{"public_access": "confirmed"}),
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
		a("pod-wif", "k8s_pod", nil), a("pod-wif2", "k8s_pod", nil), a("sa-wif", "k8s_service_account", nil), scoredAsset("gsa-1", "gcp_service_account", 50, nil),
		a("pod-irsa", "k8s_pod", nil), a("sa-irsa", "k8s_service_account", nil), scoredAsset("role-irsa", "iam_role", 40, nil),
		// An IRSA annotation whose trust policy could not be read: executes_as only.
		a("pod-annot", "k8s_pod", nil), a("sa-annot", "k8s_service_account", nil), scoredAsset("role-annot", "iam_role", 30, nil),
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
	for _, user := range []string{"alice", "carol", "bob"} {
		assets[slicesIndex(assets, "okta:"+user)].Name = user + "@example.com" // the Okta collector names a user by email
	}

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
		"pod-view", "pod-ns", "pod-fake", "pod-wif", "pod-wif2", "pod-irsa", "pod-annot", "pod-kev", "pod-exp-clean", "ecs-kev", "ecs-clean", "lb-front"} {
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
		e("b-unenc-internal", "contains_data", "dataclass:internal"), e("ddb-unknown-enc", "contains_data", "dataclass:pii"), e("rds-unenc", "contains_data", "dataclass:pii"),
		e("gcs-pub", "contains_data", "dataclass:pii"), e("ddb-pub", "contains_data", "dataclass:financial"),
		e("b-unknown", "contains_data", "dataclass:health"), e("b-unknown-internal", "contains_data", "dataclass:internal"),
		e("b-priv-enc", "contains_data", "dataclass:pii"),
		e("svc-lb", "targets", "pod-behind"),
		e("sa-wif", "executes_as", "gsa-1"), e("sa-wif", "federated_access", "gsa-1"),
		e("sa-irsa", "federated_access", "role-irsa"), e("sa-irsa", "executes_as", "role-irsa"), e("sa-cold", "federated_access", "role-cold"),
		e("pod-annot", "executes_as", "sa-annot"), e("sa-annot", "executes_as", "role-annot"),
		// The same claim recorded twice, as two correlation rules can: via names it once.
		withProps(e("sa-annot", "executes_as", "role-annot"), map[string]string{"rule": "repeat"}),
		e("pod-wif", "executes_as", "sa-wif"), e("pod-wif2", "executes_as", "sa-wif"), e("pod-irsa", "executes_as", "sa-irsa"), e("pod-cold", "executes_as", "sa-cold"),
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

func withProps(e asset.Edge, props map[string]string) asset.Edge {
	e.Properties = props
	return e
}

func slicesIndex(assets []asset.Asset, id string) int {
	for i := range assets {
		if assets[i].ID == id {
			return i
		}
	}
	panic(id)
}

// catalogueReachFixture is an exposure ring. lb-ring (confirmed, 0 hops)
// routes through h1..h4, so h4 sits past the 3-hop cap; bucket-poss is a
// possible-tier entry point; sg-1 takes h1's distance as h1's security group.
// lb-ring routes to a k8s Service whose pod (2 hops) runs as a ServiceAccount
// (3); lb-ring and h2 run as roles (1 and 3 hops) and h3's role is past the
// cap. exp-pod is directly exposed; iso and cold-pod are reached by nothing.
func catalogueReachFixture() ([]asset.Asset, []asset.Edge) {
	a := catalogueAsset
	assets := []asset.Asset{
		a("lb-ring", "load_balancer", nil), scoredAsset("h1", "load_balancer", 20, nil), a("h2", "load_balancer", nil),
		a("h3", "load_balancer", nil), a("h4", "load_balancer", nil), a("bucket-poss", "s3_bucket", nil),
		a("sg-1", "security_group", nil), a("iso", "load_balancer", nil),
		scoredAsset("ksvc", "k8s_service", 30, nil), a("ring-pod", "k8s_pod", nil), a("ring-sa", "k8s_service_account", nil),
		a("exp-pod", "k8s_pod", nil), a("cold-pod", "k8s_pod", nil),
		a("ring-role", "iam_role", nil), a("role-3", "iam_role", nil), a("far-role", "iam_role", nil),
	}
	edges := []asset.Edge{
		exposedEdge("lb-ring", "load_balancer", nil),
		exposedEdge("bucket-poss", "s3_bucket", map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}),
		exposedEdge("exp-pod", "k8s_pod", nil),
		pathEdge("lb-ring", "load_balancer", "h1", "load_balancer", "routes_to"),
		pathEdge("h1", "load_balancer", "h2", "load_balancer", "routes_to"),
		pathEdge("h2", "load_balancer", "h3", "load_balancer", "routes_to"),
		pathEdge("h3", "load_balancer", "h4", "load_balancer", "routes_to"),
		pathEdge("h1", "load_balancer", "sg-1", "security_group", "connected_via_sg"),
		pathEdge("lb-ring", "load_balancer", "ksvc", "k8s_service", "routes_to"),
		pathEdge("ksvc", "k8s_service", "ring-pod", "k8s_pod", "targets"),
		pathEdge("ring-pod", "k8s_pod", "ring-sa", "k8s_service_account", "executes_as"),
		pathEdge("lb-ring", "load_balancer", "ring-role", "iam_role", "executes_as"),
		pathEdge("h2", "load_balancer", "role-3", "iam_role", "executes_as"),
		pathEdge("h3", "load_balancer", "far-role", "iam_role", "executes_as"),
	}
	return assets, edges
}

func TestNewCatalogueQuestionsReturnExactlyTheirRows(t *testing.T) {
	assets, edges, sigs := catalogueMainFixture()
	svc := syncCatalogueFixture(t, assets, stubEdges{edges}, sigs)

	clusterAdmin := func(pod, sa, binding string) catalogueRow {
		return row([]string{pod, sa, binding, "cr-admin"}, "ExecutesAsK8sServiceAccount", "BindsK8sWorkload", "Binds")
	}
	oktaAdmin := func(user, oktaGroup, group, permSet, account string) catalogueRow {
		return row([]string{user, oktaGroup, group, permSet, account}, "MemberOf", "MemberOfGroup", "AssignedTo", "GrantsAdmin")
	}
	contains := func(store, class string) catalogueRow {
		return row([]string{store, "dataclass:" + class}, "ContainsData")
	}
	one := func(id string) catalogueRow { return row([]string{id}) }
	// ordered: the fixture makes the query's ORDER BY deterministic, so the
	// rows must come back in exactly this order.
	for _, tc := range []struct {
		id      string
		ordered bool
		rows    []catalogueRow
	}{
		{"exposed-running-as-escalating-identity", false, []catalogueRow{row([]string{"ec2-esc", "role-esc"}, "HasRole")}},
		{"roles-anyone-can-assume", false, []catalogueRow{one("role-public"), one("role-public-clean")}},
		{"public-trust-roles-that-escalate", false, []catalogueRow{one("role-public")}},
		{"identities-most-escalation-findings", true, []catalogueRow{one("user-esc"), one("role-public"), one("role-esc")}},
		{"people-federating-into-escalating-roles", false, []catalogueRow{
			row([]string{"fed-alice", "role-fed", "role-admin"}, "FederatedAccessAsset", "CanEscalateTo")}},
		{"repos-federating-into-public-roles", false, []catalogueRow{row([]string{"repo-a", "role-public"}, "FederatedAccess")}},
		{"public-stores-sensitive-data", true, []catalogueRow{
			contains("b-pub", "pii"), contains("gcs-pub", "pii"), contains("ddb-pub", "financial"), contains("b-poss", "financial")}},
		{"unencrypted-stores-sensitive-data", false, []catalogueRow{
			contains("b-poss", "financial"), contains("b-unenc", "credentials"), contains("rds-unenc", "pii")}},
		{"public-unencrypted-stores", false, []catalogueRow{one("b-poss"), one("b-pub-unenc-noclass")}},
		{"store-exposure-unknown", false, []catalogueRow{contains("b-unknown", "health")}},
		{"k8s-pods-cluster-admin", false, []catalogueRow{clusterAdmin("pod-admin", "sa-admin", "crb-admin"),
			clusterAdmin("pod-exp-admin", "sa-exp", "crb-exp"), clusterAdmin("pod-behind", "sa-behind", "crb-behind")}},
		{"k8s-reachable-pods-cluster-admin", true, []catalogueRow{
			clusterAdmin("pod-exp-admin", "sa-exp", "crb-exp"), clusterAdmin("pod-behind", "sa-behind", "crb-behind")}},
		{"sso-okta-users-cloud-admin", false, []catalogueRow{
			oktaAdmin("okta:alice", "okta:group:g1", "sso_group:Admins", "ps-admin", "aws:111"),
			oktaAdmin("okta:alice", "okta:group:g1", "sso_group:Admins", "ps-admin", "aws:222"),
			oktaAdmin("okta:carol", "okta:group:g1", "sso_group:Admins", "ps-admin", "aws:111"),
			oktaAdmin("okta:carol", "okta:group:g1", "sso_group:Admins", "ps-admin", "aws:222"),
			oktaAdmin("okta:carol", "okta:group:g3", "sso_group:Billing", "ps-billing-admin", "aws:333")}},
		{"people-who-can-read-secrets", false, []catalogueRow{
			row([]string{"fed-erin", "role-secret", "secret-1"}, "FederatedAccessAsset", "AccessesSecret")}},
		{"reachable-pods-kev-images", true, []catalogueRow{
			row([]string{"pod-kev", "img-kev"}, "RunsImage"), row([]string{"pod-kev-behind", "img-kev"}, "RunsImage")}},
		{"reachable-services-kev-images", true, []catalogueRow{
			row([]string{"ecs-kev", "img-kev"}, "RunsImageAsset"), row([]string{"ecs-behind", "img-kev"}, "RunsImageAsset")}},
		{"exposed-assets-no-declaring-repo", false, []catalogueRow{one("ec2-esc"), one("ec2-safe"), one("lb-undeclared")}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			wantNodes, wantEdges, wantTuples := expected(tc.rows)
			nodes, edges := catalogueGraph(t, svc, tc.id)
			require.ElementsMatch(t, wantNodes, nodes)
			require.ElementsMatch(t, wantEdges, edges)
			if tc.ordered {
				require.Equal(t, wantTuples, catalogueNodeTuples(t, svc, tc.id))
			} else {
				require.ElementsMatch(t, wantTuples, catalogueNodeTuples(t, svc, tc.id))
			}
		})
	}

	// sa-wif and sa-irsa each carry an executes_as beside the federation edge,
	// as the GKE and IRSA correlators emit, and sa-annot only executes_as, twice;
	// pod-wif and pod-wif2 share sa-wif. One row per pod and identity, in
	// identity-score order, each carrying the federation link when there is one
	// and naming each kind of link once.
	t.Run("k8s-reachable-pods-cloud-role", func(t *testing.T) {
		const q = "k8s-reachable-pods-cloud-role"
		tuples := catalogueNodeTuples(t, svc, q)
		require.Len(t, tuples, 4)
		require.ElementsMatch(t, []string{"pod-wif sa-wif gsa-1", "pod-wif2 sa-wif gsa-1"}, tuples[:2], "the two gsa-1 rows tie on score")
		require.Equal(t, []string{"pod-irsa sa-irsa role-irsa", "pod-annot sa-annot role-annot"}, tuples[2:])

		// Base scores 50, 50, 40, 30; the served score is after BFS propagation,
		// so the order is pinned, with the gsa-1 tie, rather than the values.
		var scores []int64
		require.NoError(t, svc.withCypher(t.Context(), func(gq GraphQuerier) error {
			rows, err := querierRows(gq, uiCypherExample(t, q))
			for _, row := range rows {
				scores = append(scores, int64(row[3].(explore.NodeValue).Properties["score"].(int32)))
			}
			return err
		}))
		require.Len(t, scores, 4)
		require.Equal(t, scores[0], scores[1], "both gsa-1 rows carry its score")
		require.Greater(t, scores[1], scores[2])
		require.Greater(t, scores[2], scores[3])

		nodes, edges := catalogueGraph(t, svc, q)
		require.ElementsMatch(t, []string{"pod-wif", "pod-wif2", "sa-wif", "gsa-1", "pod-irsa", "sa-irsa", "role-irsa",
			"pod-annot", "sa-annot", "role-annot"}, nodes)
		require.ElementsMatch(t, []string{
			"pod-wif -ExecutesAsK8sServiceAccount-> sa-wif", "pod-wif2 -ExecutesAsK8sServiceAccount-> sa-wif",
			"pod-irsa -ExecutesAsK8sServiceAccount-> sa-irsa", "pod-annot -ExecutesAsK8sServiceAccount-> sa-annot",
			"sa-wif -FederatedAccessK8sWorkload-> gsa-1", "sa-irsa -FederatedAccessK8sWorkload-> role-irsa",
			"sa-annot -ExecutesAsK8sWorkload-> role-annot",
		}, edges)

		var via [][]any
		for _, r := range catalogueRows(t, svc, q) {
			via = append(via, r["via"].([]any))
		}
		both := []any{"ExecutesAsK8sWorkload", "FederatedAccessK8sWorkload"}
		require.Equal(t, []any{"ExecutesAsK8sWorkload"}, via[3], "two executes_as links to role-annot are named once")
		require.Equal(t, [][]any{both, both, both}, via[:3])
	})
	t.Run("sso-people-admin-reach", func(t *testing.T) {
		rows := catalogueRows(t, svc, "sso-people-admin-reach")
		require.Len(t, rows, 2)
		require.Equal(t, "carol@example.com", rows[0]["person"])
		require.EqualValues(t, 3, rows[0]["admin_accounts"])
		require.ElementsMatch(t, []any{"prod", "staging", "billing"}, rows[0]["accounts"])
		require.Equal(t, "alice@example.com", rows[1]["person"])
		require.EqualValues(t, 2, rows[1]["admin_accounts"])
		require.ElementsMatch(t, []any{"prod", "staging"}, rows[1]["accounts"])
	})
	t.Run("sso-admin-reach-per-account", func(t *testing.T) {
		var got [][3]any
		for _, r := range catalogueRows(t, svc, "sso-admin-reach-per-account") {
			got = append(got, [3]any{r["account_id"], r["account"], r["admins"]})
		}
		require.Equal(t, [][3]any{{"aws:111", "prod", int64(2)}, {"aws:222", "staging", int64(2)}, {"aws:333", "billing", int64(1)}}, got)
	})

	ringAssets, ringEdges := catalogueReachFixture()
	ring := syncCatalogueFixture(t, ringAssets, stubEdges{ringEdges}, nil)
	secondRings := func(t *testing.T, svc *Service) {
		t.Helper()
		// In ORDER BY order: hops, then score (ksvc 30, h1 20, bucket-poss 10).
		for id, want := range map[string][]string{
			"second-ring-reachable":     {"ksvc", "h1", "bucket-poss", "h2", "h3"},
			"second-ring-identities":    {"ring-role", "role-3"},
			"second-ring-k8s-workloads": {"ring-pod", "ring-sa"},
		} {
			nodes, _ := catalogueGraph(t, svc, id)
			require.Equal(t, want, nodes, id)
		}
	}
	t.Run("second rings on a complete build", func(t *testing.T) { secondRings(t, ring) })
	t.Run("exposure-not-measured on a complete build", func(t *testing.T) {
		require.Empty(t, catalogueRows(t, ring, "exposure-not-measured"))
	})

	// An incomplete edge read, one of the ways a node reads -2, reaches a served
	// graph only on a cold start: the fidelity gate refuses
	// a truncated fetch and publishes the same shape only once the refusal is
	// older than minRepeatAge with nothing else being served.
	partial, err := Open(128, 0, "")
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
		var got [][3]any
		for _, r := range catalogueRows(t, partial, "exposure-not-measured") {
			got = append(got, [3]any{r["label"], r["type"], r["n"]})
		}
		require.ElementsMatch(t, [][3]any{
			{"Asset", "load_balancer", int64(2)}, // h4, iso
			{"IamRole", "iam_role", int64(1)},    // far-role
			{"K8sWorkload", "k8s_pod", int64(1)}, // cold-pod
		}, got)
	})
	t.Run("second rings on a truncated build", func(t *testing.T) { secondRings(t, partial) })
}

// Both questions are about a chain (workloads sharing a role; workload → role
// → secret). They returned the nodes without the relationships, so the
// console drew disconnected dots and nothing showed which workload shares
// which role. Each now returns its links; role-solo has one workload and is
// not shared, and ec2-int is not exposed.
func TestChainQuestionsReturnTheirRelationships(t *testing.T) {
	a := catalogueAsset
	assets := []asset.Asset{
		a("ec2-exp", "ec2_instance", nil), a("lambda-b", "lambda_function", nil), a("ec2-int", "ec2_instance", nil),
		scoredAsset("role-shared", "iam_role", 40, nil), a("role-solo", "iam_role", nil), a("secret-x", "secretsmanager_secret", nil),
	}
	edges := []asset.Edge{
		exposedEdge("ec2-exp", "ec2_instance", nil),
		pathEdge("ec2-exp", "ec2_instance", "role-shared", "iam_role", "has_role"),
		pathEdge("lambda-b", "lambda_function", "role-shared", "iam_role", "executes_as"),
		pathEdge("ec2-int", "ec2_instance", "role-solo", "iam_role", "has_role"),
		pathEdge("role-shared", "iam_role", "secret-x", "secretsmanager_secret", "accesses_secret"),
	}
	svc := syncCatalogueFixture(t, assets, stubEdges{edges}, nil)

	nodes, got := catalogueGraph(t, svc, "shared-iam-identity")
	require.ElementsMatch(t, []string{"role-shared", "ec2-exp", "lambda-b"}, nodes)
	require.ElementsMatch(t, []string{"ec2-exp -HasRole-> role-shared", "lambda-b -ExecutesAs-> role-shared"}, got)

	nodes, got = catalogueGraph(t, svc, "exposed-workload-to-secret")
	require.ElementsMatch(t, []string{"ec2-exp", "role-shared", "secret-x"}, nodes)
	require.ElementsMatch(t, []string{"ec2-exp -HasRole-> role-shared", "role-shared -AccessesSecret-> secret-x"}, got)
}
