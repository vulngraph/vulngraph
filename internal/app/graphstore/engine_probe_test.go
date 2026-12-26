package graphstore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// An empty estate is confirmed by any second sync that proves the same empty
// graph: the digest no-op path, the in-place signal refresh, and the cheap
// path that skips the read. Otherwise a replica whose finding signals keep
// moving would report not ready forever, and its health check would fail.
func TestEmptyEstateIsConfirmedWhenSignalsMove(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	empty := &fidelityEdges{res: asset.EdgeSyncResult{}}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{nil}, empty, stubSignals{nil}))
	require.False(t, svc.Ready(), "one empty build is not a graph")
	moved := map[string]NodeSignals{"finding-on-unloaded-resource": {HasKEV: true, MaxScore: 90}}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{nil}, empty, stubSignals{moved}))
	require.Equal(t, syncPathSignals, svc.LastSyncPath())
	require.True(t, svc.Ready(), "the same empty topology twice is an empty estate")
}

// /internal/graph/live answers 200 whatever the build state, without the
// secret: it is the container health check, so a long first build is never a
// restart. /internal/graph/ready still gates routing.
func TestLiveAnswersBeforeAnyBuild(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	h := requireRPCSecret("s3cret", mux)
	for path, want := range map[string]int{
		"/internal/graph/live":  http.StatusOK,
		"/internal/graph/ready": http.StatusServiceUnavailable,
		// The bypass is the exact path only: anything longer needs the secret.
		"/internal/graph/lives":       http.StatusForbidden,
		"/internal/graph/live/health": http.StatusForbidden,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, want, rec.Code, path)
	}
}

// The cheap path (no writer moved the load set since a recorded load) also
// confirms an empty estate: it proves the same empty graph a second time.
func TestEmptyEstateIsConfirmedOnTheUnreadPath(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	empty := &fidelityEdges{res: asset.EdgeSyncResult{}}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{nil}, empty, stubSignals{nil}))
	require.False(t, svc.Ready())
	// A load recorded at marker version 3 that left the graph empty and
	// unconfirmed, as a warm start or an emptied estate can.
	svc.recordLoad(3)
	marker := &stubMarker{version: 3}
	require.NoError(t, svc.SyncIfLoadSetChanged(ctx, marker, stubAssets{nil}, empty, stubSignals{nil}))
	require.Equal(t, syncPathUnread, svc.LastSyncPath())
	require.True(t, svc.Ready(), "the unchanged empty load set is an empty estate")
}

// Every RPC answer says whether its replica is ready, so a caller retries a
// 503 from a replica that is still building.
func TestRPCResponsesCarryReadiness(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/internal/graph/health", nil))
	require.Equal(t, "false", rec.Header().Get(explore.EngineReadyHeader))
}
