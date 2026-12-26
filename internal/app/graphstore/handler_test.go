package graphstore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// An oversize RPC body is refused with 413 before it is decoded, on every
// route that reads one. The handler has no service: a refused body never
// reaches it.
func TestRPCBodiesAreSizeLimited(t *testing.T) {
	mux := http.NewServeMux()
	NewHandler(nil).Register(mux)
	ids := `"` + strings.Repeat("x", int(rpcMaxBodyBytes)) + `"`
	for path, body := range map[string]string{
		"/internal/graph/cypher":                 `{"query":` + ids + `}`,
		"/internal/graph/seed":                   `{"ids":[` + ids + `]}`,
		"/internal/graph/neighbors":              `{"ids":[` + ids + `]}`,
		"/internal/graph/queries/exposed_assets": `{"params":{"id":` + ids + `}}`,
		"/internal/graph/enrich-context":         `{"ids":[` + ids + `]}`,
		"/internal/graph/blast-walk":             `{"seed_id":` + ids + `}`,
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code, path)
		require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"), path)
		var problem struct {
			Status int `json:"status"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem), path)
		require.Equal(t, http.StatusRequestEntityTooLarge, problem.Status, path)
	}
}
