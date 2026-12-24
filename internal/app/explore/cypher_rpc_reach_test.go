package explore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Old workers omitted both real zero and missing reach. The serve pod cannot
// recover that information and even an exposed flag is no hop measurement.
func TestCypherRPC_OmittedLegacyReachIsUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"nodes":[{"id":"omitted","exposed":true},{"id":"null","internet_hops":null},{"id":"malformed","internet_hops":"0"},{"id":"overflow","internet_hops":9223372036854775808},{"id":"far","internet_hops":4},{"id":"old-none","internet_hops":-1},{"id":"old-three","internet_hops":3}],"edges":[]}`))
	}))
	defer srv.Close()
	rpc := NewEngineRPCRepo(srv.URL, "")
	h := NewHandler(NewService(graph()), rpc)
	rec := httptest.NewRecorder()
	h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n:Asset) RETURN n"}`)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Nodes []struct {
			ID   string `json:"id"`
			Hops *int   `json:"internet_hops"`
		} `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	got := map[string]int{}
	for _, n := range body.Nodes {
		require.NotNil(t, n.Hops, n.ID)
		got[n.ID] = *n.Hops
	}
	require.Equal(t, map[string]int{"omitted": -2, "null": -2, "malformed": -2, "overflow": -2, "far": -2, "old-none": -1, "old-three": 3}, got)
	// Inventory/ClickHouse fallbacks construct nodes without a reach projection.
	b, err := json.Marshal(Node{ID: "inventory"})
	require.NoError(t, err)
	require.Contains(t, string(b), `"internet_hops":-2`)
}

// The worker's result row count crosses the RPC; an older worker that sends
// none leaves it absent (unknown), never 0.
func TestCypherRPC_ResultRowsCrossTheRPC(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"counted":   {`{"nodes":[],"edges":[],"result_rows":50}`, `"result_rows":50`},
		"uncounted": {`{"nodes":[],"edges":[]}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.body)) }))
			defer srv.Close()
			h := NewHandler(NewService(graph()), NewEngineRPCRepo(srv.URL, ""))
			rec := httptest.NewRecorder()
			h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n:Asset) RETURN n"}`)))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			if tc.want == "" {
				require.NotContains(t, rec.Body.String(), "result_rows")
				return
			}
			require.Contains(t, rec.Body.String(), tc.want)
		})
	}
}
