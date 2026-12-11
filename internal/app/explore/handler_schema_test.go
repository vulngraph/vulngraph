package explore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func getSchema(t *testing.T, h *Handler, url, etag string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	rec := httptest.NewRecorder()
	h.GraphSchema(rec, req)
	return rec
}

func TestGraphSchema_JSON(t *testing.T) {
	named := graphschema.Example{ID: "named_one", Title: "named_one", Category: "Named queries", Cypher: "MATCH (a:Asset) RETURN a LIMIT 1", Source: graphschema.ExampleSourceNamedQuery}
	h := NewHandler(NewService(&fakeRepo{}), nil).WithExamples(append(graphschema.CypherExamples(), named))
	rec := getSchema(t, h, "/api/graph/schema", "")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var resp struct {
		Schema struct {
			Fingerprint string `json:"fingerprint"`
			Nodes       []struct {
				Name string `json:"name"`
			} `json:"nodes"`
			Rels []any `json:"rels"`
		} `json:"schema"`
		Examples []exampleResponse `json:"examples"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	fp, err := graphschema.Fingerprint()
	require.NoError(t, err)
	require.Equal(t, fp, resp.Schema.Fingerprint)
	require.Len(t, resp.Schema.Nodes, len(graphschema.NodeLabels))
	require.Len(t, resp.Examples, len(graphschema.CypherExamples())+1)
	require.Equal(t, "named_query", resp.Examples[len(resp.Examples)-1].Source)

	etag := rec.Header().Get("ETag")
	require.NotEmpty(t, etag)
	rec = getSchema(t, h, "/api/graph/schema", etag)
	require.Equal(t, http.StatusNotModified, rec.Code)
	require.Empty(t, rec.Body.String())
	require.Equal(t, http.StatusOK, getSchema(t, h, "/api/graph/schema", `"stale"`).Code)
}

func TestGraphSchema_Digest(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}), nil)
	rec := getSchema(t, h, "/api/graph/schema?format=digest", "")
	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, strings.HasPrefix(rec.Header().Get("Content-Type"), "text/markdown"))
	require.Equal(t, graphschema.Digest(), rec.Body.String())
	require.NotEqual(t, getSchema(t, h, "/api/graph/schema", "").Header().Get("ETag"), rec.Header().Get("ETag"))

	rec = getSchema(t, h, "/api/graph/schema?format=xml", "")
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
