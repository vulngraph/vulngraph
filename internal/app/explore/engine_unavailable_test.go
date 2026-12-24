package explore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A worker that is starting or restarting (a deploy) answers 503, with a
// problem body from its own handler or a bare one from the proxy in front of
// it. Every graph page then answers 503 naming that, never a 500 the UI reads
// as "the graph is not ready" or a summary of zeros.
func TestGraphCalls_UnavailableWorkerIs503WithTheReason(t *testing.T) {
	for name, worker := range map[string]http.HandlerFunc{
		"worker problem body": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 503, "detail": "worker is starting", "err_code": "UNAVAILABLE"})
		},
		"bare proxy 503": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("no healthy upstream"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(worker)
			t.Cleanup(srv.Close)
			rpc := NewEngineRPCRepo(srv.URL, "")

			_, err := rpc.RunCypher(context.Background(), "MATCH (n) RETURN n", 10, 10)
			require.ErrorIs(t, err, ErrEngineUnavailable)
			require.NotErrorIs(t, err, ErrInvalidQuery)

			h := NewHandler(NewService(graph()), rpc)
			for path, serve := range map[string]func(http.ResponseWriter, *http.Request){
				"/api/graph/cypher":               h.Cypher,
				"/api/dspm/summary":               h.DSPMSummary,
				"/api/dspm/stores?lens=sensitive": h.DSPMStores,
			} {
				rec := httptest.NewRecorder()
				serve(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"query":"MATCH (n) RETURN n"}`)))
				require.Equal(t, http.StatusServiceUnavailable, rec.Code, path)
				require.Contains(t, rec.Body.String(), "graph engine unavailable", path)
			}
		})
	}
}

// A worker 500 is still a failure, not an unavailable engine.
func TestEngineRPCRepo_Worker500IsNotUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	_, err := NewEngineRPCRepo(srv.URL, "").RunCypher(context.Background(), "q", 1, 1)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrEngineUnavailable)
}
