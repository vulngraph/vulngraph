package explore

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type rdsInventory struct{ coveredClusters }

func (rdsInventory) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"rds_instance": 51, "rds_cluster": 20}}, nil
}

// Ask AI carries the coverage and substitution caveat MCP graph_query gives
// the same answer: "rds clusters" counted as rds_instance says so, and the
// graph's rds_cluster count is compared with the inventory's.
func TestNL_CarriesTheCoverageCaveatGraphQueryGives(t *testing.T) {
	tr := CypherTranslation{Cypher: "MATCH (a:Asset {type: 'rds_instance'}) RETURN count(a) AS n"}
	h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{tr: tr})), &noneLoaded{}).
		WithInventoryCounts(rdsInventory{})
	rec := postNL(t, h, "how many rds clusters are there")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got struct {
		Warnings []string `json:"warnings"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	all := strings.Join(got.Warnings, "\n")
	require.Contains(t, all, "the question names rds_cluster, but the query filters on rds_instance instead")
	require.NotContains(t, all, "rds_cluster assets", "the asked type is not the query's, so no count of it is compared")
	require.Equal(t, PrunedCoverage(context.Background(), rdsInventory{}, &noneLoaded{},
		NLCoverage("how many rds clusters are there", tr.Cypher), assetsPageCount), got.Warnings, "the caveat MCP computes")

	tr.Cypher = "MATCH (n:IamRole) RETURN n LIMIT 5"
	h = NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{tr: tr})), &noneLoaded{}).
		WithInventoryCounts(rdsInventory{})
	rec = postNL(t, h, "list roles")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"warnings":[]`, "nothing to say is an empty list, never null")
}
