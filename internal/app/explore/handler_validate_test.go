package explore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypherlint"
)

func postValidate(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	// No engine: validate never runs the query.
	NewHandler(NewService(&fakeRepo{}), nil).ValidateCypher(rec,
		httptest.NewRequest(http.MethodPost, "/api/graph/cypher/validate", strings.NewReader(body)))
	return rec
}

func TestValidateCypher(t *testing.T) {
	rec := postValidate(t, `{"query":"MATCH (a:Asset) RETURN a LIMIT 1"}`)
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"ok":true,"errors":[]}`, rec.Body.String())

	rec = postValidate(t, `{"query":"MATCH (a:Assett) WHERE a.exposed = true RETURN a LIMIT 1"}`)
	require.Equal(t, http.StatusOK, rec.Code)
	var resp validateResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.False(t, resp.OK)
	require.Len(t, resp.Errors, 1)
	require.Equal(t, validateIssueResponse{Pos: 9, Line: 1, Col: 10, Code: cypherlint.CodeUnknownLabel,
		Message: `node label "Assett" does not exist`, Hint: "did you mean Asset?"}, resp.Errors[0])

	rec = postValidate(t, `{"query":"MATCH (n) DETACH DELETE n"}`)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.False(t, resp.OK)
	require.Equal(t, cypherlint.CodeNotReadOnly, resp.Errors[0].Code)

	for _, body := range []string{`{"query":""}`, `{}`, `not json`} {
		rec = postValidate(t, body)
		require.Equal(t, http.StatusBadRequest, rec.Code, body)
		require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
	}
}

// A 400 from /api/graph/cypher carries the linter's account as violations next
// to the engine's own reason.
func TestCypherHandler_RejectionCarriesLintViolations(t *testing.T) {
	const q = "MATCH (w:K8sWorkload)-[:ExecutesAs]->(r:IamRole) RETURN w LIMIT 1"
	h := NewHandler(NewService(&fakeRepo{}), &perQueryCypher{errFor: map[string]error{q: &QueryRejection{Reason: "Binder exception"}}})
	rec := httptest.NewRecorder()
	h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"`+q+`"}`)))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	var p struct {
		Detail     string `json:"detail"`
		Violations []struct {
			Field       string `json:"field"`
			Description string `json:"description"`
		} `json:"violations"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p))
	require.Equal(t, "Binder exception", p.Detail)
	require.Len(t, p.Violations, 1)
	require.Equal(t, "query", p.Violations[0].Field)
	require.Contains(t, p.Violations[0].Description, "ExecutesAsK8sWorkload")

	rec = httptest.NewRecorder()
	h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n:Nope) SET n.x = 1"}`)))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), `node label \"Nope\" does not exist`)
}
