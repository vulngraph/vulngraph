package explore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// coveredClusters is an estate whose managed clusters a Kubernetes connector
// all reads inside (none known).
type coveredClusters struct{}

func (coveredClusters) ClusterCoverage(context.Context) (asset.ClusterCoverageReport, error) {
	return asset.ClusterCoverageReport{}, nil
}

type sgInventory struct{ coveredClusters }

func (sgInventory) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"security_group": 369, "elastic_ip": 40}}, nil
}

// sgCypher holds 308 of the inventory's security groups and no elastic IP.
type sgCypher struct{}

func (sgCypher) RunCypher(_ context.Context, q string, _, _ int) (Result, error) {
	switch {
	case strings.Contains(q, "n.type = 'security_group' RETURN count(n) AS c"):
		return Result{Rows: []map[string]any{{"c": int64(308)}}, Columns: []string{"c"}}, nil
	case strings.Contains(q, "n.type = 'elastic_ip' RETURN count(n) AS c"):
		return Result{Rows: []map[string]any{{"c": int64(0)}}, Columns: []string{"c"}}, nil
	}
	return Result{}, nil
}

func cypherWarningsFor(t *testing.T, h *Handler, query string) []string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"query": query})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(string(body))))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out struct {
		Warnings []string `json:"warnings"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out.Warnings
}

// The Explore page's Cypher answer carries the graph-coverage caveat MCP
// run_cypher does, and neither warns on a filter the load rule keeps whole.
func TestCypherHandler_CarriesGraphCoverage(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}), sgCypher{}).WithInventoryCounts(sgInventory{})

	w := cypherWarningsFor(t, h, "MATCH (e:Asset {type: 'elastic_ip'}) RETURN e LIMIT 10")
	require.Len(t, w, 1)
	require.Contains(t, w[0], "the graph holds 0 of the inventory's 40 elastic_ip assets")
	require.Contains(t, w[0], "the Assets page filtered to type elastic_ip")

	require.Empty(t, cypherWarningsFor(t, h, "MATCH (sg:Asset {type: 'security_group'}) WHERE sg.public_tier = 1 RETURN sg LIMIT 500"),
		"the load rule always keeps a world-open security group")
	require.NotEmpty(t, cypherWarningsFor(t, h, "MATCH (sg:Asset {type: 'security_group'}) RETURN sg LIMIT 500"))

	unwired := NewHandler(NewService(&fakeRepo{}), sgCypher{})
	w = cypherWarningsFor(t, unwired, "MATCH (e:Asset {type: 'elastic_ip'}) RETURN e LIMIT 10")
	require.Len(t, w, 1)
	require.Contains(t, w[0], "could not be checked", "no inventory to compare is unknown, never silence")
}

func TestCoverageTypes(t *testing.T) {
	require.Equal(t, []string{"security_group"}, CoverageTypes("MATCH (sg:Asset {type:'security_group'}) RETURN sg").Types)
	require.Empty(t, CoverageTypes("MATCH (sg:Asset {type:'security_group'}) WHERE sg.public_tier = 1 RETURN sg").Types)
	require.Empty(t, CoverageTypes("MATCH (sg:Asset {type:'security_group', public_tier: 1}) RETURN sg").Types)
	require.Equal(t, []string{"ec2_instance"}, CoverageTypes(
		"MATCH (sg:Asset {type:'security_group'})<-[:ConnectedViaSG]-(i:Asset {type:'ec2_instance'}) WHERE sg.public_tier >= 1 RETURN i").Types,
		"only the security groups are kept whole")
}

// docdbInventory holds docdb clusters, elastic IPs, KMS keys and instances.
type docdbInventory struct{ coveredClusters }

func (docdbInventory) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"docdb_cluster": 5, "elastic_ip": 130, "kms_key": 9, "ec2_instance": 3}}, nil
}

// noneLoaded counts 0 nodes of every type, and records the types it counted.
type noneLoaded struct{ counted []string }

func (c *noneLoaded) RunCypher(_ context.Context, q string, _, _ int) (Result, error) {
	if _, rest, ok := strings.Cut(q, "n.type = '"); ok {
		typ, _, _ := strings.Cut(rest, "'")
		c.counted = append(c.counted, typ)
	}
	return Result{Rows: []map[string]any{{"c": int64(0)}}, Columns: []string{"c"}}, nil
}

// A type filter the literal reader does not parse is resolved against the
// inventory's types, or gets the load rule's caveat: a 0 for a pruned type
// never reads as "none in the estate".
func TestPrunedCoverage_PatternTypeFilters(t *testing.T) {
	cases := []struct {
		name, query string
		counted     []string // the types resolved and compared
		opaque      bool     // the generic caveat is given
	}{
		{"contains", "MATCH (a:Asset) WHERE a.type CONTAINS 'elastic_ip' RETURN count(a)", []string{"elastic_ip"}, false},
		{"starts with", "MATCH (a:Asset) WHERE a.type STARTS WITH 'docdb' RETURN count(a)", []string{"docdb_cluster"}, false},
		{"ends with", "MATCH (a:Asset) WHERE a.type ENDS WITH '_key' RETURN count(a)", []string{"kms_key"}, false},
		{"regex", "MATCH (a:Asset) WHERE a.type =~ 'kms.*' RETURN count(a)", []string{"kms_key"}, false},
		{"toLower contains", "MATCH (a:Asset) WHERE toLower(a.type) CONTAINS 'DocDB' RETURN a", []string{"docdb_cluster"}, false},
		{"toLower equality", "MATCH (a:Asset) WHERE toLower(a.type) = 'Elastic_IP' RETURN a", []string{"elastic_ip"}, false},
		{"several types", "MATCH (a:Asset) WHERE a.type CONTAINS 'e' RETURN a", []string{"docdb_cluster", "ec2_instance", "elastic_ip", "kms_key"}, false},
		{"negated", "MATCH (a:Asset) WHERE NOT a.type CONTAINS 'elastic' RETURN count(a)", nil, true},
		{"not equal", "MATCH (a:Asset) WHERE a.type <> 'elastic_ip' RETURN count(a)", nil, true},
		{"parameter", "MATCH (a:Asset) WHERE a.type IN $types RETURN count(a)", nil, true},
		{"uncompilable regex", "MATCH (a:Asset) WHERE a.type =~ '(?<=x)kms' RETURN count(a)", nil, true},
		{"upper-cased", "MATCH (a:Asset) WHERE toUpper(a.type) = 'KMS_KEY' RETURN count(a)", []string{"kms_key"}, false},
		{"upper-cased contains", "MATCH (a:Asset) WHERE toUpper(a.type) CONTAINS 'DOCDB' RETURN count(a)", []string{"docdb_cluster"}, false},
		// Every type reference outside a read comparison is opaque.
		{"WITH alias", "MATCH (a:Asset) WITH a, a.type AS t WHERE t = 'kms_key' RETURN count(a)", nil, true},
		{"coalesce", "MATCH (a:Asset) WHERE coalesce(a.type, '') = 'kms_key' RETURN count(a)", nil, true},
		{"substring", "MATCH (a:Asset) WHERE substring(a.type, 0, 3) = 'kms' RETURN count(a)", nil, true},
		{"left", "MATCH (a:Asset) WHERE left(a.type, 3) = 'kms' RETURN count(a)", nil, true},
		{"backtick", "MATCH (a:Asset) WHERE a.`type` = 'kms_key' RETURN count(a)", []string{"kms_key"}, false},
		{"bracket", "MATCH (a:Asset) WHERE a['type'] STARTS WITH 'docdb' RETURN count(a)", []string{"docdb_cluster"}, false},
		{"bracket in a function", `MATCH (a:Asset) WHERE size(a["type"]) > 3 RETURN count(a)`, nil, true},
		{"CASE in WHERE", "MATCH (a:Asset) WHERE CASE WHEN a.type = 'kms_key' THEN true ELSE false END RETURN count(a)", nil, true},
		{"CASE in RETURN", "MATCH (a:Asset) RETURN CASE a.type WHEN 'kms_key' THEN 1 ELSE 0 END AS k", nil, true},
		{"NOT group", "MATCH (a:Asset) WHERE NOT (a.type = 'elastic_ip') RETURN count(a)", nil, true},
		{"NOT group of several", "MATCH (a:Asset) WHERE NOT (a.type = 'elastic_ip' OR a.type STARTS WITH 'kms') RETURN count(a)", nil, true},
		{"NOT IN list", "MATCH (a:Asset) WHERE NOT a.type IN ['elastic_ip', 'kms_key'] RETURN count(a)", nil, true},
		{"map parameter", "MATCH (a:Asset {type: $t}) RETURN count(a)", nil, true},
		{"group by type", "MATCH (a:Asset) RETURN a.type, count(a) ORDER BY a.type", nil, true},
		// A filter nested in RETURN filters, beside a read literal too: only
		// a bare projection item is exempt.
		{"list comprehension in RETURN", "MATCH (i:Asset {type:'ec2_instance'})-[:ConnectedViaSG]->(g:Asset) RETURN size([x IN collect(g) WHERE x.type <> 'security_group'])", []string{"ec2_instance"}, true},
		{"count subquery in RETURN", "MATCH (i:Asset {type:'ec2_instance'}) RETURN count { (i)-->(b) WHERE b.type <> 'kms_key' }", []string{"ec2_instance"}, true},
		{"pattern comprehension in RETURN", "MATCH (i:Asset {type:'ec2_instance'}) RETURN [ (i)-->(b) WHERE coalesce(b.type,'') CONTAINS 'kms' | b.id ]", []string{"ec2_instance"}, true},
		{"bare items beside a literal", "MATCH (i:Asset {type:'ec2_instance'}) RETURN DISTINCT i.type AS t, i.id ORDER BY i.type DESC LIMIT 5", []string{"ec2_instance"}, false},
		// Escapes are read as Cypher reads them.
		{"escaped regex", `MATCH (a:Asset) WHERE a.type =~ 'kms\\_key' RETURN count(a)`, []string{"kms_key"}, false},
		{"folded regex class", `MATCH (a:Asset) WHERE toLower(a.type) =~ 'EC\\d_INSTANCE' RETURN count(a)`, []string{"ec2_instance"}, false},
		{"escaped quote", `MATCH (a:Asset) WHERE a.type CONTAINS 'ip\'s' OR a.type = 'kms_key' RETURN count(a)`, []string{"kms_key"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cy := &noneLoaded{}
			w := PrunedCoverage(context.Background(), docdbInventory{}, cy, CoverageTypes(tc.query), assetsPageCount)
			require.ElementsMatch(t, tc.counted, cy.counted)
			require.NotEmpty(t, w, "a 0 under a type filter always carries a caveat")
			all := strings.Join(w, "\n")
			require.Equal(t, tc.opaque, strings.Contains(all, "cannot read"), w)
			for _, typ := range tc.counted {
				require.Contains(t, all, "the graph holds 0 of the inventory's")
				require.Contains(t, all, typ+" assets")
			}
		})
	}
}

// A pattern that matches no inventory type has nothing to leave out, and the
// type read back in RETURN or ORDER BY beside a read filter adds nothing.
func TestPrunedCoverage_PatternWithNothingInTheInventory(t *testing.T) {
	cy := &noneLoaded{}
	require.Empty(t, PrunedCoverage(context.Background(), docdbInventory{}, cy,
		CoverageTypes("MATCH (a:Asset) WHERE a.type CONTAINS 'lambda' RETURN a"), assetsPageCount))
	require.Empty(t, cy.counted)
	f := CoverageTypes("MATCH (a:Asset {type:'kms_key'}) RETURN a.id, a.type ORDER BY a.type")
	require.Equal(t, []string{"kms_key"}, f.Types)
	require.Empty(t, f.Opaque)
	require.Empty(t, CoverageTypes("MATCH (a:Asset) WHERE NOT (a.type = 'kms_key') RETURN a").Types, "a negated literal filters no type in")
}

type wideInventory struct{ coveredClusters }

func (wideInventory) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"t1": 1, "t2": 1, "t3": 1, "t4": 1, "t5": 1, "t6": 1}}, nil
}

// A pattern resolving to more types than one answer checks names the ones it
// left unchecked, never drops them silently.
func TestPrunedCoverage_TooManyTypesSaysWhichWereNotChecked(t *testing.T) {
	cy := &noneLoaded{}
	w := PrunedCoverage(context.Background(), wideInventory{}, cy,
		CoverageTypes("MATCH (a:Asset) WHERE a.type STARTS WITH 't' RETURN a"), assetsPageCount)
	require.Len(t, cy.counted, maxCoverageTypes)
	require.Contains(t, w[0], "only 5 were checked")
	require.Contains(t, w[0], "t6")
}

func TestQuestionTypes(t *testing.T) {
	got := QuestionTypes("How many RDS clusters, IAM policies and S3 buckets?")
	for _, want := range []string{"rds_cluster", "iam_policy", "s3_bucket"} {
		require.Contains(t, got, want)
	}
	require.Equal(t, "address", singular("addresses"))
	require.Equal(t, "access", singular("access"))
}

// A label-only query cannot have swapped a type: the asked type is matched by
// the label, or nothing was filtered on at all.
func TestPrunedCoverage_AskedTypeNeedsATypeFilterToBeSwapped(t *testing.T) {
	cy := &noneLoaded{}
	f := CoverageTypes("MATCH (a:Asset) RETURN count(a)")
	f.Asked = QuestionTypes("how many docdb clusters")
	require.Empty(t, PrunedCoverage(context.Background(), docdbInventory{}, cy, f, assetsPageCount))

	f = CoverageTypes("MATCH (a:Asset {type:'ec2_instance'}) RETURN count(a)")
	f.Asked = QuestionTypes("how many docdb clusters")
	w := PrunedCoverage(context.Background(), docdbInventory{}, cy, f, assetsPageCount)
	require.Contains(t, strings.Join(w, "\n"), "the question names docdb_cluster, but the query filters on ec2_instance instead")
}

type lbInventory struct{ coveredClusters }

func (lbInventory) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"load_balancer": 4, "ec2_instance": 3, "rds_cluster": 2}}, nil
}

// A question naming several types whose query filters one of them and
// reaches the other without a literal is no substitution; one whose query
// filters none of the named types is.
func TestPrunedCoverage_SubstitutionNeedsNoNamedTypeReached(t *testing.T) {
	cy := &noneLoaded{}
	f := CoverageTypes("MATCH (lb:Asset {type:'load_balancer'})-[:RoutesTo]->(i) RETURN i")
	f.Asked = QuestionTypes("which ec2 instances sit behind load balancers")
	require.NotContains(t, strings.Join(PrunedCoverage(context.Background(), lbInventory{}, cy, f, assetsPageCount), "\n"), "the question names")

	f = CoverageTypes("MATCH (a:Asset {type:'load_balancer'}) RETURN count(a)")
	f.Asked = QuestionTypes("how many ec2 instances and rds clusters")
	all := strings.Join(PrunedCoverage(context.Background(), lbInventory{}, cy, f, assetsPageCount), "\n")
	require.Contains(t, all, "the question names ec2_instance")
	require.Contains(t, all, "the question names rds_cluster")
}

// A scoped caller is told a pattern's caveat without another account's count.
func TestPrunedCoverage_PatternForScopedCaller(t *testing.T) {
	sc, ok := estatescope.New([]string{"111111111111"})
	require.True(t, ok)
	cy := &noneLoaded{}
	w := PrunedCoverage(estatescope.With(context.Background(), sc), docdbInventory{}, cy,
		CoverageTypes("MATCH (a:Asset) WHERE a.type CONTAINS 'docdb' RETURN a"), assetsPageCount)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "type CONTAINS 'docdb'")
	require.Empty(t, cy.counted)
}
