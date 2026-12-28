package explore

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func TestCoverageTypes_FixedLabelTypes(t *testing.T) {
	cases := []struct {
		query string
		types []string
	}{
		{"MATCH (n:CloudAccount) WHERE n.id = 'x' RETURN n", []string{"cloud_account"}},
		{"MATCH (n:`Group`) WHERE n.id CONTAINS 'x' RETURN n", []string{"sso_group"}},
		{"MATCH (:PermissionSet) RETURN count(*)", []string{"sso_permission_set"}},
		{"MATCH (n:Repo) RETURN n", []string{"github_repo"}},
		{"MATCH (n:DataClass) RETURN n", nil},
		{"MATCH (n:Package) RETURN n", nil},
		{"MATCH (n:IamRole) RETURN n", nil},
		{"MATCH (n:K8sWorkload) RETURN n", nil},
		{"MATCH (n:IamRole {type:'iam_role'}) RETURN n", []string{"iam_role"}},
		{"MATCH (n:K8sWorkload {type:'k8s_pod'}) RETURN n", []string{"k8s_pod"}},
		{"MATCH (g:`Group`)-[:AssignedTo]->(p:PermissionSet), (g:`Group`) RETURN p", []string{"sso_group", "sso_permission_set"}},
		{"MATCH (n:CloudAccount|PermissionSet) RETURN n", []string{"cloud_account", "sso_permission_set"}},
		{"MATCH (n:Asset {type:'ec2_instance'})-[:CloudAccount]->(b:Asset) RETURN n", []string{"ec2_instance"}},
		{"MATCH (n:Asset) WHERE n.name = '(x:CloudAccount)' RETURN n // (g:Group)", nil},
	}
	for _, tc := range cases {
		t.Run(tc.query, func(t *testing.T) {
			require.Equal(t, tc.types, CoverageTypes(tc.query).Types)
		})
	}
}

type labelInventory struct{ coveredClusters }

func (labelInventory) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"cloud_account": 5, "sso_group": 5, "sso_permission_set": 5, "github_repo": 5}}, nil
}

type labelGraph struct{ queries []string }

func (g *labelGraph) RunCypher(_ context.Context, q string, _, _ int) (Result, error) {
	g.queries = append(g.queries, q)
	return Result{Rows: []map[string]any{{"c": int64(0)}}}, nil
}

func TestPrunedCoverage_FixedLabelTypes(t *testing.T) {
	for _, tc := range []struct{ label, typ string }{
		{graphschema.NodeCloudAccount, "cloud_account"},
		{graphschema.NodeSSOGroup, "sso_group"},
		{graphschema.NodeSSOPermSet, "sso_permission_set"},
		{graphschema.NodeRepo, "github_repo"},
	} {
		for _, op := range []string{"=", "CONTAINS", "STARTS WITH", "=~"} {
			t.Run(tc.label+" "+op, func(t *testing.T) {
				label := graphschema.CypherLabel(tc.label)
				q := "MATCH (n:" + label + ") WHERE n.id " + op + " 'x' RETURN count(n)"
				g := &labelGraph{}
				warnings := PrunedCoverage(context.Background(), labelInventory{}, g, CoverageTypes(q), assetsPageCount)
				require.Contains(t, strings.Join(warnings, "\n"), "the graph holds 0 of the inventory's 5 "+tc.typ+" assets")
				require.Equal(t, []string{"MATCH (n:" + label + ") RETURN count(n) AS c"}, g.queries)
			})
		}
	}
	warnings := PrunedCoverage(context.Background(), nil, nil, CoverageTypes("MATCH (n:CloudAccount) RETURN n"), assetsPageCount)
	require.Contains(t, strings.Join(warnings, "\n"), "cloud_account asset could not be checked")
}

func TestCoverage_QuotedVariables(t *testing.T) {
	q := "MATCH (`pod node`:K8sWorkload) RETURN count(*)"
	warnings := PrunedCoverage(context.Background(), nil, nil, CoverageTypes(q), assetsPageCount)
	require.Contains(t, warnings, asset.ClusterCoverageUnreadGap)

	q = "MATCH (`n`:CloudAccount) WHERE `n`.id = 'x' RETURN count(*)"
	warnings = PrunedCoverage(context.Background(), labelInventory{}, &labelGraph{}, CoverageTypes(q), assetsPageCount)
	require.Contains(t, strings.Join(warnings, "\n"), "the graph holds 0 of the inventory's 5 cloud_account assets")

	for _, q := range []string{
		"MATCH (`pod node`:Asset) WHERE `pod node`.type = 'k8s_pod' RETURN count(*)",
		"MATCH (`pod node`:Asset) WHERE `pod node`.`type` = 'k8s_pod' RETURN count(*)",
		"MATCH (`pod node`:Asset) WHERE `pod node`['type'] = 'k8s_pod' RETURN count(*)",
		"MATCH (`pod node`:Asset) WHERE `pod node`.type IN ['k8s_pod'] RETURN count(*)",
	} {
		require.Equal(t, []string{"k8s_pod"}, CoverageTypes(q).Types, q)
	}
	q = "MATCH (`pod node`:Asset) WHERE `pod node`.type = $type RETURN count(*)"
	require.NotEmpty(t, CoverageTypes(q).Opaque)
	q = "MATCH (`pod node`:Asset) WHERE `pod node`.type STARTS WITH 'k8s_' RETURN count(*)"
	require.Len(t, CoverageTypes(q).Patterns, 1)
	require.True(t, CoverageTypes(q).Patterns[0].Matches("k8s_pod"))
	q = "MATCH (`pod node`:Asset) WHERE NOT (`pod node`.type = 'k8s_pod') RETURN count(*)"
	require.NotEmpty(t, CoverageTypes(q).Opaque)
	q = "MATCH (`pod node`:Asset) WHERE `pod node`.type = 'k8s_pod' RETURN `pod node`.type"
	require.Empty(t, CoverageTypes(q).Opaque)

	q = "MATCH (n:Asset) WHERE n.name = '(`pod node`:K8sWorkload)' RETURN n"
	require.NotContains(t, CoverageTypes(q).labels, graphschema.NodeK8sWorkload)
	require.Equal(t, "MATCH (n:Asset) WHERE n.`foo bar`.type = '`pod node`'", normalizeQuotedVariables("MATCH (n:Asset) WHERE n.`foo bar`.type = '`pod node`'"))
}
