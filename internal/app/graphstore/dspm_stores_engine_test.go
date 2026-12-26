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

// TestDSPMConfidenceCountsEachStoreOnceOnTheEngine runs the summary on the
// engine: a bucket with a tagged and a name-guessed class is one asserted
// store, so the split sums to the sensitive store count, and a store whose
// only class is the internal floor is not in it.
func TestDSPMConfidenceCountsEachStoreOnceOnTheEngine(t *testing.T) {
	var assets []asset.Asset
	for _, c := range []string{"pii", "financial", "internal"} {
		assets = append(assets, catalogueAsset("dataclass:"+c, "data_class", nil))
	}
	class := func(store, c, confidence string) asset.Edge {
		e := pathEdge(store, "s3_bucket", "dataclass:"+c, "data_class", "contains_data")
		e.Properties = map[string]string{"confidence": confidence}
		return e
	}
	for _, id := range []string{"two-class", "guessed", "floor-only"} {
		assets = append(assets, catalogueAsset(id, "s3_bucket", nil))
	}
	edges := []asset.Edge{
		class("two-class", "pii", "medium"), class("two-class", "financial", "high"), class("two-class", "internal", "low"),
		class("guessed", "pii", "medium"), class("guessed", "internal", "low"),
		class("floor-only", "internal", "low"),
	}
	svc := syncCatalogueFixture(t, assets, stubEdges{edges}, nil)

	got, err := explore.DSPMSummaryFrom(t.Context(), svc)
	require.NoError(t, err)
	require.Equal(t, 2, got.Stores.Sensitive)
	require.Equal(t, explore.DSPMConfidenceCounts{Asserted: 1, Inferred: 1}, got.Confidence)
}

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
