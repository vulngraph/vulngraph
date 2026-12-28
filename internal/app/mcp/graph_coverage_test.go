package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// perTypeCypher answers the one-type count prunedCoverage runs from loaded,
// and every other query with rows.
type perTypeCypher struct {
	loaded  map[string]int64
	err     error
	rows    []map[string]any
	queries []string
}

func (c *perTypeCypher) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	c.queries = append(c.queries, q)
	for t, n := range c.loaded {
		label := "MATCH (n:" + graphschema.CypherLabel(graphschema.LabelForAssetType(t)) + ") RETURN count(n) AS c"
		if strings.Contains(q, "n.type = '"+t+"' RETURN count(n) AS c") || q == label {
			if c.err != nil {
				return explore.Result{}, c.err
			}
			return explore.Result{Rows: []map[string]any{{"c": n}}, Columns: []string{"c"}}, nil
		}
	}
	return explore.Result{Rows: c.rows, Columns: []string{"n"}}, nil
}

func TestQueryTypes(t *testing.T) {
	require.Equal(t, []string{"security_group", "ec2_instance", "elastic_ip"}, explore.QueryTypes(
		"MATCH (a:Asset {type:'security_group'}) WHERE a.type = \"ec2_instance\" OR a.type IN ['elastic_ip', 'internet'] RETURN count(a)"),
		"literals, IN lists, first occurrence order, sentinels left out")
	require.Empty(t, explore.QueryTypes("MATCH (r:IamRole) RETURN count(r)"))
}

// The load rule always keeps a world-open security group, so a query filtered
// to them reads every one and carries no coverage warning.
func TestRunCypher_WorldOpenSecurityGroupsAreLoadedWhole(t *testing.T) {
	cy := &perTypeCypher{loaded: map[string]int64{"security_group": 298}, rows: []map[string]any{{"n": int64(12)}}}
	h := cypherHandler(cy).WithAssetSummary(typeSummary{})
	out := toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (sg:Asset {type: 'security_group'}) WHERE sg.public_tier = 1 RETURN count(sg) AS n"})
	require.NotContains(t, out, "warnings", "every world-open security group is loaded")
	out = toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (sg:Asset {type: 'security_group'}) WHERE sg.public_tier = 0 RETURN count(sg) AS n"})
	require.Contains(t, out, "warnings", "a filter the load rule does not keep whole still warns")
}

// A count of a type the load rule prunes says how much of the inventory the
// graph holds, so the graph's count is not read as the estate's.
func TestRunCypher_CountOfAPrunedTypeSaysHowMuchTheGraphHolds(t *testing.T) {
	cy := &perTypeCypher{loaded: map[string]int64{"security_group": 298, "github_repo": 3}, rows: []map[string]any{{"n": int64(298)}}}
	h := cypherHandler(cy).WithAssetSummary(typeSummary{})
	out := toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (a:Asset {type:'security_group'}) RETURN count(a) AS n"})
	w := out["warnings"].([]any)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "the graph holds 298 of the inventory's 368 security_group assets")
	require.Contains(t, w[0], "list_assets type=security_group")

	out = toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (r:Repo) WHERE r.type = 'github_repo' RETURN count(r) AS n"})
	require.NotContains(t, out, "warnings", "every github_repo is loaded: nothing to say")
	out = toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (r:IamRole) RETURN count(r) AS n"})
	require.NotContains(t, out, "warnings", "no type filter, no comparison")
}

// A comparison that cannot be read is said to be unknown: no warning would
// read as "the graph holds every one".
func TestPrunedCoverage_UnreadComparisonIsUnknown(t *testing.T) {
	ctx := context.Background()
	types := explore.TypeFilter{Types: []string{"security_group"}}

	h := &Handler{assetSummary: typeSummary{err: errors.New("clickhouse down")}}
	w := h.prunedCoverage(ctx, &perTypeCypher{}, types)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "could not be checked (the inventory counts could not be read)")

	h = &Handler{assetSummary: typeSummary{}}
	w = h.prunedCoverage(ctx, &perTypeCypher{loaded: map[string]int64{"security_group": 1}, err: errors.New("engine down")}, types)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "could not be checked (its graph count failed); the inventory holds 368")

	w = (&Handler{}).prunedCoverage(ctx, &perTypeCypher{}, types)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "could not be checked")
}

// The inventory counts span every account, so a credential limited to some
// is told the load rule and never another account's count.
func TestPrunedCoverage_ScopedCallerGetsNoEstateCounts(t *testing.T) {
	sc, ok := estatescope.New([]string{"111111111111"})
	require.True(t, ok)
	ctx := estatescope.With(context.Background(), sc)
	cy := &perTypeCypher{loaded: map[string]int64{"security_group": 298}}
	w := (&Handler{assetSummary: typeSummary{}}).prunedCoverage(ctx, cy, explore.TypeFilter{Types: []string{"security_group"}})
	require.Len(t, w, 1)
	require.NotContains(t, w[0], "368")
	require.Contains(t, w[0], "limited to some")
	require.Empty(t, cy.queries, "no count is read for a scoped caller")
}

// A type from a model-written spec is used as a Cypher literal only when it
// has the shape of an asset type.
func TestPrunedCoverage_RefusesTypesThatAreNotNames(t *testing.T) {
	cy := &perTypeCypher{}
	require.Empty(t, (&Handler{assetSummary: typeSummary{}}).prunedCoverage(context.Background(), cy, explore.TypeFilter{Types: []string{"x' OR 1=1 //"}}))
	require.Empty(t, cy.queries)
}
