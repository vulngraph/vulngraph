package explore

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// A replica still building answers 503 with X-Graph-Ready: false; serve asks
// once more (another replica behind the same address may be ready) before it
// reads the engine as unavailable. Any other 503 is not repeated.
func TestEngineRPC_RetriesAReplicaThatIsNotReady(t *testing.T) {
	for name, tc := range map[string]struct {
		notReadyFirst bool
		wantCalls     int64
		wantOK        bool
	}{
		"not-ready replica, then a ready one": {true, 2, true},
		"plain 503 is not repeated":           {false, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					if tc.notReadyFirst {
						w.Header().Set(EngineReadyHeader, "false")
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set(EngineReadyHeader, "true")
				_, _ = w.Write([]byte(`{"nodes":[],"edges":[]}`))
			}))
			defer srv.Close()
			_, err := NewEngineRPCRepo(srv.URL, "").RunCypher(t.Context(), "MATCH (n) RETURN n", 10, 10)
			require.Equal(t, tc.wantCalls, calls.Load())
			if tc.wantOK {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
