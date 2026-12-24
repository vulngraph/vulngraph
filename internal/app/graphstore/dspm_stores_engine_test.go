package graphstore

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// TestDSPMStoresPageRunsOnTheEngine runs the Data page worklist on the engine:
// the page is limited on stores, then every class of each store comes back.
func TestDSPMStoresPageRunsOnTheEngine(t *testing.T) {
	var assets []asset.Asset
	var edges []asset.Edge
	for _, c := range []string{"pii", "financial", "internal"} {
		assets = append(assets, catalogueAsset("dataclass:"+c, "data_class", nil))
	}
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("bucket-%02d", i)
		assets = append(assets, catalogueAsset(id, "s3_bucket", nil))
		edges = append(edges,
			pathEdge(id, "s3_bucket", "dataclass:pii", "data_class", "contains_data"),
			pathEdge(id, "s3_bucket", "dataclass:internal", "data_class", "contains_data"))
		if i%2 == 0 {
			edges = append(edges, pathEdge(id, "s3_bucket", "dataclass:financial", "data_class", "contains_data"))
		}
	}
	svc := syncCatalogueFixture(t, assets, stubEdges{edges}, nil)
	h := explore.NewHandler(explore.NewService(nil), svc)

	page := func(lens string) (stores int, classEdges int) {
		rec := httptest.NewRecorder()
		h.DSPMStores(rec, httptest.NewRequest(http.MethodGet, "/api/dspm/stores?lens="+lens, nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var body explore.Result
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		require.False(t, body.Truncated)
		for _, n := range body.Nodes {
			if !strings.HasPrefix(n.ID, "dataclass:") {
				stores++
			}
		}
		return stores, len(body.Edges)
	}

	stores, classEdges := page("all")
	require.Equal(t, 12, stores)
	require.Equal(t, 12*2+6, classEdges, "every class of every store")

	stores, classEdges = page("sensitive")
	require.Equal(t, 12, stores)
	require.Equal(t, 12+6, classEdges, "the sensitive lens keeps only the sensitive classes")
}
