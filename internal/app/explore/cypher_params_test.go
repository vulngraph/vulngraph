package explore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// POST /api/graph/cypher takes no parameter values, so a pasted named query
// that references $id is the caller's to fix: an RFC 9457 400 naming every
// missing parameter, refused before the worker round trip, never a 500.
func TestCypherHandler_UnboundParametersAre400(t *testing.T) {
	runner := &countingCypher{}
	h := NewHandler(NewService(&fakeRepo{}), runner)
	for q, want := range map[string]string{
		`MATCH (a:Asset {id: $id}) RETURN a`:                           "references $id,",
		`MATCH (s {id: $src_id}), (d {id: $dst_id}) RETURN s, d`:       "references $src_id, $dst_id,",
		`MATCH (r:Repo) WHERE r.id STARTS WITH $org RETURN r LIMIT 10`: "references $org,",
	} {
		body, _ := json.Marshal(map[string]string{"query": q})
		rec := httptest.NewRecorder()
		h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(string(body))))
		require.Equal(t, http.StatusBadRequest, rec.Code, q)
		require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"), q)
		require.Contains(t, rec.Body.String(), want, q)
	}
	require.Zero(t, runner.calls, "a query with an unbound parameter reached the engine")

	// A $ inside a string literal is no parameter.
	rec := httptest.NewRecorder()
	h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (a:Asset) WHERE a.name = '$id' RETURN a"}`)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, 1, runner.calls)
}
