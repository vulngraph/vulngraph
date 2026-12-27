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
)

type sgInventory struct{}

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
	require.Equal(t, []string{"security_group"}, CoverageTypes("MATCH (sg:Asset {type:'security_group'}) RETURN sg"))
	require.Empty(t, CoverageTypes("MATCH (sg:Asset {type:'security_group'}) WHERE sg.public_tier = 1 RETURN sg"))
	require.Empty(t, CoverageTypes("MATCH (sg:Asset {type:'security_group', public_tier: 1}) RETURN sg"))
	require.Equal(t, []string{"ec2_instance"}, CoverageTypes(
		"MATCH (sg:Asset {type:'security_group'})<-[:ConnectedViaSG]-(i:Asset {type:'ec2_instance'}) WHERE sg.public_tier >= 1 RETURN i"),
		"only the security groups are kept whole")
}
