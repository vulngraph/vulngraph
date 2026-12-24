package explore

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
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

// On Helm a restarting worker is not behind a proxy that answers 503: the
// connection is refused. That is the same unavailable engine, so every graph
// page answers 503 with the reason, not a 500.
func TestGraphCalls_RefusedConnectionIs503(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close()) // nothing listens there now

	rpc := NewEngineRPCRepo("http://"+addr, "")
	_, err = rpc.RunCypher(context.Background(), "MATCH (n) RETURN n", 10, 10)
	require.ErrorIs(t, err, ErrEngineUnavailable)
	require.Contains(t, err.Error(), "refused the connection")

	h := NewHandler(NewService(graph()), rpc)
	for path, serve := range map[string]func(http.ResponseWriter, *http.Request){
		"/api/graph/cypher":               h.Cypher,
		"/api/dspm/summary":               h.DSPMSummary,
		"/api/dspm/stores?lens=sensitive": h.DSPMStores,
	} {
		rec := httptest.NewRecorder()
		serve(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"query":"MATCH (n) RETURN n"}`)))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, path)
		require.Contains(t, rec.Body.String(), "refused the connection", path)
	}
}

// A caller that went away is not an unavailable engine.
func TestTransportError_CancelledCallerIsNotUnavailable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := transportError(ctx, "/x", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED})
	require.NotErrorIs(t, err, ErrEngineUnavailable)

	for _, e := range []error{
		&net.OpError{Op: "read", Err: syscall.ECONNRESET},
		&net.DNSError{Err: "no such host", Name: "worker"},
		&net.OpError{Op: "dial", Err: errors.New("i/o timeout")},
	} {
		require.ErrorIs(t, transportError(context.Background(), "/x", e), ErrEngineUnavailable, e.Error())
	}
	require.NotErrorIs(t, transportError(context.Background(), "/x", errors.New("boom")), ErrEngineUnavailable)
}
