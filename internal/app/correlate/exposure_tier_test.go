package correlate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// publicManagedProducers is every asset type that can reach g.publicManaged,
// with the evidence its producer sets when it carries no tier of its own.
// TestPublicManagedProducersAreListed keeps it in step with domain.go.
var publicManagedProducers = map[string]asset.Asset{
	"cloudfront_distribution": {Metadata: map[string]string{"public": "true"}},
	"cloudsql_instance":       {Metadata: map[string]string{"public": "true"}},
	"cloudrun_service":        {Metadata: map[string]string{"public": "true"}},
	"cloud_function":          {Metadata: map[string]string{"public": "true"}},
	"gcp_forwarding_rule":     {Metadata: map[string]string{"public": "true"}},
	"api_gateway":             {Metadata: map[string]string{"public": "true"}},
	"ecs_service":             {Metadata: map[string]string{"public": "true"}},
	"lambda_function":         {Metadata: map[string]string{"public": "true"}},
	"azure_webapp":            {Metadata: map[string]string{"public": "true"}},
	"azure_app_gateway":       {Metadata: map[string]string{"public": "true"}},
	"azure_storage_account":   {Metadata: map[string]string{"public": "true"}},
	"azure_sql_server":        {Metadata: map[string]string{"public": "true"}},
	"azure_sql_database":      {Metadata: map[string]string{"public": "true"}},
	"azure_function":          {Metadata: map[string]string{"public": "true"}},
	"s3_bucket":               {Metadata: map[string]string{"public": "true"}},
	"gcs_bucket":              {Metadata: map[string]string{"public": "true"}},
	"load_balancer":           {Metadata: map[string]string{"public": "true"}},
	"k8s_ingress":             {Metadata: map[string]string{"public": "true"}},
	"azure_public_ip":         {PublicIP: "198.51.100.7"},
	// These three are admitted only when the collector graded the tier, so the
	// untiered case cannot occur; the possible grade must still come out possible.
	"oci_instance": {Metadata: map[string]string{"public_access": asset.PublicAccessPossible}},
	"eks_cluster":  {Metadata: map[string]string{"public_access": asset.PublicAccessPossible}},
	"gke_cluster":  {Metadata: map[string]string{"public_access": asset.PublicAccessPossible}},
}

// A producer that says nothing about its tier must never be read as confirmed:
// confirmation is something a collector has to say.
func TestPublicManagedProducersNeverDefaultToConfirmed(t *testing.T) {
	for typ, proto := range publicManagedProducers {
		t.Run(typ, func(t *testing.T) {
			a := proto
			a.ID, a.Type = "x/"+typ, typ
			g := NewGraph([]asset.Asset{a})
			require.Len(t, g.PublicManaged(), 1, "the producer no longer reaches publicManaged; update the list")

			var tiers []string
			for _, e := range (InternetReachability{}).Correlate(g) {
				tiers = append(tiers, e.Properties[asset.EdgePropPublicAccess])
			}
			require.Equal(t, []string{asset.PublicAccessPossible}, tiers,
				"an exposure without an explicit confirmed tier must be possible")
		})
	}
}

// caseLabelsAppendingTo returns, per Graph field, the string case labels of
// every clause in domain.go whose body appends to that field.
func caseLabelsAppendingTo(t *testing.T, fields ...string) map[string]map[string]bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "domain.go", nil, 0)
	require.NoError(t, err)
	out := map[string]map[string]bool{}
	for _, f := range fields {
		out[f] = map[string]bool{}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		clause, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, f := range fields {
			if !appendsTo(clause, f) {
				continue
			}
			for _, expr := range clause.List {
				if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					typ, err := strconv.Unquote(lit.Value)
					require.NoError(t, err)
					out[f][typ] = true
				}
			}
		}
		return true
	})
	return out
}

// The list above must name every type domain.go feeds into publicManaged, so a
// new producer cannot slip in without this test covering it.
func TestPublicManagedProducersAreListed(t *testing.T) {
	found := caseLabelsAppendingTo(t, "publicManaged")["publicManaged"]
	var want, got []string
	for typ := range found {
		want = append(want, typ)
	}
	for typ := range publicManagedProducers {
		got = append(got, typ)
	}
	sort.Strings(want)
	sort.Strings(got)
	require.Equal(t, want, got)
}

// A type an exposure producer reads is a type whose "no edge" means "not
// exposed" only because the rule looked: every such label must be declared in
// graphschema.ExposureEvaluatedTypes, which the asset API reads before it says
// "none" and which InterestedIn is derived from.
func TestExposureProducerTypesAreDeclaredEvaluated(t *testing.T) {
	fields := []string{"publicManaged", "publicResourcePolicies", "publicSnapshots", "publicAWSInstances", "gceInstances", "publicAzureVMs", "publicRDSInstances"}
	labels := caseLabelsAppendingTo(t, fields...)
	for _, f := range fields {
		got := labels[f]
		if f == "publicRDSInstances" {
			// The clause also lists data stores that have no exposure producer.
			got = map[string]bool{"rds_instance": got["rds_instance"]}
		}
		require.NotEmpty(t, got, f)
		for typ := range got {
			require.Truef(t, graphschema.IsExposureEvaluated(typ), "%s feeds %s but is not in graphschema.ExposureEvaluatedTypes", typ, f)
		}
	}
	interested := (InternetReachability{}).InterestedIn()
	for _, typ := range graphschema.ExposureEvaluatedTypes {
		require.Contains(t, interested, typ)
	}
	for _, typ := range graphschema.K8sExposureWorkloadTypes {
		require.Contains(t, (K8sServiceTargets{}).InterestedIn(), typ)
		require.True(t, graphschema.IsExposureEvaluated(typ))
	}
}

func appendsTo(clause *ast.CaseClause, field string) bool {
	hit := false
	for _, stmt := range clause.Body {
		ast.Inspect(stmt, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok {
				for _, lhs := range as.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == field {
						hit = true
					}
				}
			}
			return !hit
		})
	}
	return hit
}
