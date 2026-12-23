package graphstore

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func pathEdge(src, srcType, dst, dstType, typ string) asset.Edge {
	e := asset.Edge{SrcID: src, SrcType: srcType, DstID: dst, DstType: dstType, EdgeType: typ}
	if typ == "exposed_to_internet" {
		e.Properties = map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}
	}
	return e
}

func runNamedQueryIDs(t *testing.T, svc *Service, name string) map[string]bool {
	t.Helper()
	res, err := svc.RunNamedQuery(context.Background(), name, nil)
	require.NoError(t, err, name)
	ids := map[string]bool{}
	for _, n := range res.Nodes {
		ids[n.ID] = true
	}
	return ids
}

// A public EC2 instance reaches its IAM role through its instance profile
// (has_role), not executes_as. Every internet → workload → role query must
// return that path.
func TestNamedQueries_EC2InstanceRoleOnAttackPaths(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()

	assets := []asset.Asset{
		{ID: "i-web", Name: "web", Type: "ec2_instance", Provider: "aws", PublicIP: "203.0.113.10", RiskScore: 50},
		{ID: "role-app", Name: "app", Type: "iam_role", Provider: "aws", RiskScore: 30},
		{ID: "role-admin", Name: "admin", Type: "iam_role", Provider: "aws", RiskScore: 80},
	}
	edges := []asset.Edge{
		pathEdge("i-web", "ec2_instance", "internet", "internet", "exposed_to_internet"),
		pathEdge("i-web", "ec2_instance", "role-app", "iam_role", "has_role"),
		pathEdge("role-app", "iam_role", "role-admin", "iam_role", "can_assume"),
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))

	for _, name := range []string{
		"attack_path_internet_to_iam",
		"ciem_full_attack_chain",
		"iam_privilege_escalation",
		"two_hop_privesc_from_internet",
		"internet_to_high_risk_role_3hop",
	} {
		ids := runNamedQueryIDs(t, svc, name)
		for _, want := range []string{"i-web", "role-app", "role-admin"} {
			require.True(t, ids[want], "%s: missing %s in %v", name, want, ids)
		}
	}
}

// Every named query that follows ExecutesAs from an Asset also follows HasRole,
// the only edge an EC2 instance has to its role. cross_cloud_iam_lateral_movement
// is Lambda-only, and Lambda roles are executes_as.
func TestNamedQueries_WorkloadRoleHopIncludesHasRole(t *testing.T) {
	for _, nq := range NamedQueries {
		if nq.Name == "cross_cloud_iam_lateral_movement" {
			continue
		}
		for _, line := range strings.Split(nq.Query, "\n") {
			if strings.Contains(line, ":ExecutesAs]") {
				t.Errorf("%s follows ExecutesAs without HasRole: %s", nq.Name, strings.TrimSpace(line))
			}
		}
	}
}

// sgFixture: three ways an internet-exposed instance relates to a database.
//
//   - i-web and rds-shared are both in sg-shared, which has no rule naming
//     itself: sharing the SG is not a path.
//   - rds-cross is in sg-db, whose ingress rule names sg-web, i-web's other
//     SG: a path.
//   - i-self and rds-self are in sg-self, whose ingress rule names sg-self: a
//     path through the self-loop.
func sgFixture() ([]asset.Asset, []asset.Edge) {
	assets := []asset.Asset{
		{ID: "i-web", Name: "web", Type: "ec2_instance", Provider: "aws", PublicIP: "203.0.113.10", RiskScore: 50},
		{ID: "i-self", Name: "self", Type: "ec2_instance", Provider: "aws", PublicIP: "203.0.113.11", RiskScore: 50},
		{ID: "rds-shared", Name: "shared", Type: "rds_instance", Provider: "aws"},
		{ID: "rds-cross", Name: "cross", Type: "rds_instance", Provider: "aws"},
		{ID: "rds-self", Name: "self-db", Type: "rds_instance", Provider: "aws"},
		{ID: "sg-web", Name: "web", Type: "security_group", Provider: "aws"},
		{ID: "sg-shared", Name: "shared", Type: "security_group", Provider: "aws"},
		{ID: "sg-db", Name: "db", Type: "security_group", Provider: "aws"},
		{ID: "sg-self", Name: "self", Type: "security_group", Provider: "aws"},
	}
	member := func(id, typ, sg string) asset.Edge {
		return pathEdge(id, typ, sg, "security_group", "connected_via_sg")
	}
	edges := []asset.Edge{
		pathEdge("i-web", "ec2_instance", "internet", "internet", "exposed_to_internet"),
		pathEdge("i-self", "ec2_instance", "internet", "internet", "exposed_to_internet"),
		member("i-web", "ec2_instance", "sg-web"),
		member("i-web", "ec2_instance", "sg-shared"),
		member("rds-shared", "rds_instance", "sg-shared"),
		member("rds-cross", "rds_instance", "sg-db"),
		member("i-self", "ec2_instance", "sg-self"),
		member("rds-self", "rds_instance", "sg-self"),
		pathEdge("sg-db", "security_group", "sg-web", "security_group", "sg_allows_from"),
		pathEdge("sg-self", "security_group", "sg-self", "security_group", "sg_allows_from"),
	}
	return assets, edges
}

func TestNamedQueries_SGReachabilityFollowsAllowRules(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges := sgFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))

	for _, name := range []string{"lateral_movement_via_sg", "databases_reachable_from_internet"} {
		ids := runNamedQueryIDs(t, svc, name)
		require.False(t, ids["rds-shared"], "%s: a shared SG with no rule naming it is not a path: %v", name, ids)
		require.False(t, ids["sg-shared"], "%s: %v", name, ids)
		require.True(t, ids["rds-cross"], "%s: sg-db admits sg-web, so i-web reaches rds-cross: %v", name, ids)
		require.True(t, ids["sg-web"] && ids["sg-db"], "%s: the path names both SGs: %v", name, ids)
		require.True(t, ids["rds-self"], "%s: sg-self admits its own members: %v", name, ids)
		require.True(t, ids["i-self"] && ids["sg-self"], "%s: %v", name, ids)
	}
}

// A function URL whose authentication was not verified still has a topology
// edge and a positive reach distance. Direct-exposure queries must keep it
// distinct from a function whose URL is confirmed public.
func TestNamedDirectExposureRequiresConfirmedEntry(t *testing.T) {
	ctx := t.Context()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	var assets []asset.Asset
	var edges []asset.Edge
	for _, access := range []string{asset.PublicAccessPossible, asset.PublicAccessConfirmed, ""} {
		id := "fn-" + access
		if access == "" {
			id = "fn-legacy"
		}
		assets = append(assets, asset.Asset{ID: id, Name: id, Type: "lambda_function", Provider: "aws", RiskScore: 80})
		e := pathEdge(id, "lambda_function", "internet", "internet", "exposed_to_internet")
		e.Properties = nil
		if access != "" {
			e.Properties = map[string]string{asset.EdgePropPublicAccess: access}
		}
		edges = append(edges, e)
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, nil))
	sig, err := svc.NodeSignals(ctx, "fn-"+asset.PublicAccessPossible)
	require.NoError(t, err)
	require.False(t, sig.Exposed)
	require.Positive(t, sig.InternetHops)
	ui, err := svc.RunCypherBudget(ctx, uiCypherExample(t, "all-exposed"), DefaultBudget)
	require.NoError(t, err)
	require.Contains(t, nodeIDs(ui.Nodes), "fn-"+asset.PublicAccessConfirmed)
	require.NotContains(t, nodeIDs(ui.Nodes), "fn-"+asset.PublicAccessPossible)
	// The entry-point queries match the edge at every tier; the node's exposed
	// flag is what says which one it is.
	ids := runNamedQueryIDs(t, svc, "internet_exposed_high_risk")
	require.Contains(t, ids, "fn-"+asset.PublicAccessConfirmed)
	require.Contains(t, ids, "fn-"+asset.PublicAccessPossible)
	require.Contains(t, ids, "fn-legacy", "an untiered edge is possible, still an entry point")
	res, err := svc.RunNamedQuery(ctx, "internet_exposed_high_risk", nil)
	require.NoError(t, err)
	exposed := map[string]bool{}
	for _, n := range res.Nodes {
		exposed[n.ID] = n.Exposed
	}
	require.True(t, exposed["fn-"+asset.PublicAccessConfirmed])
	require.False(t, exposed["fn-"+asset.PublicAccessPossible])
	require.False(t, exposed["fn-legacy"])
}

func TestNamedPackageExposureUsesDirectEvidence(t *testing.T) {
	ctx := t.Context()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	const pkg = "pkg:npm/sample@1"
	assets := []asset.Asset{{ID: pkg, Type: "package"}, {ID: "repo", Type: "github_repo"}}
	edges := []asset.Edge{pathEdge("repo", "github_repo", pkg, "package", "depends_on")}
	for _, id := range []string{"direct", "possible", "downstream"} {
		assets = append(assets, asset.Asset{ID: id, Name: id, Type: "lambda_function", RiskScore: 80, Provider: "aws"})
		edges = append(edges, pathEdge(id, "lambda_function", pkg, "package", "runs_package"))
	}
	confirmed := pathEdge("direct", "lambda_function", "internet", "internet", "exposed_to_internet")
	confirmed.Properties = map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}
	possible := pathEdge("possible", "lambda_function", "internet", "internet", "exposed_to_internet")
	possible.Properties = map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}
	edges = append(edges, confirmed, possible, pathEdge("direct", "lambda_function", "downstream", "lambda_function", "routes_to"))
	inv := fixtureInventory{assets: slices.Clone(assets), edges: slices.Clone(edges)}
	// The package inventory also knows one host absent from the topology. A
	// reverse KEV lookup must preserve that incomplete-evidence indication.
	inv.assets = append(inv.assets, asset.Asset{ID: "unseen", Type: "lambda_function"})
	inv.edges = append(inv.edges, pathEdge("unseen", "lambda_function", pkg, "package", "runs_package"))
	svc.WithPackageInventory(inv, inv)
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{map[string]NodeSignals{pkg: {HasKEV: true}}}))
	for _, id := range []string{"possible", "downstream"} {
		sig, err := svc.NodeSignals(ctx, id)
		require.NoError(t, err)
		require.Positive(t, sig.InternetHops, id)
		require.False(t, sig.Exposed, id)
	}
	for _, name := range []string{"supply_chain_exposure", "high_risk_package_dependents", "kev_packages_on_exposed_assets"} {
		t.Run(name, func(t *testing.T) {
			result, err := svc.RunNamedQuery(ctx, name, nil)
			require.NoError(t, err)
			ids := nodeIDs(result.Nodes)
			require.Contains(t, ids, "direct")
			require.Contains(t, ids, pkg)
			require.NotContains(t, ids, "possible")
			require.NotContains(t, ids, "downstream")
			require.NotContains(t, ids, "unseen")
			if name == "kev_packages_on_exposed_assets" {
				require.True(t, result.Truncated)
			}
		})
	}
}
