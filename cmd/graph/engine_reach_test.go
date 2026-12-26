package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

// The asset page reads reach from the worker's graph with the reason the
// build recorded, and a call that did not answer is an error the page states
// as "the graph engine could not be read", never a bare unknown.
func TestEngineReach_ReadsReasonAndFailsLoudly(t *testing.T) {
	const why = "pods of an EKS cluster no Kubernetes connector reads can assume it"
	for name, tc := range map[string]struct {
		body    string
		status  int
		want    asset.GraphReach
		wantErr bool
	}{
		"not measured, with reason": {`{"engine":"e","generation":1,"nodes":{"r":{"signals":{"internet_hops":-2,"reach_unknown_reason":"` + why + `"},"blast":{"status":"ok"}}}}`,
			http.StatusOK, asset.GraphReach{Hops: asset.GraphReachUnknown, Reason: why}, false},
		"reachable": {`{"engine":"e","generation":1,"nodes":{"r":{"signals":{"internet_hops":1},"blast":{"status":"ok"}}}}`,
			http.StatusOK, asset.GraphReach{Hops: 1}, false},
		"signal read failed": {`{"engine":"e","generation":1,"nodes":{"r":{"signals_error":"boom","blast":{"status":"ok"}}}}`,
			http.StatusOK, asset.GraphReach{Hops: asset.GraphReachUnknown}, true},
		"engine down": {``, http.StatusInternalServerError, asset.GraphReach{Hops: asset.GraphReachUnknown}, true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req graphstore.EnrichContextRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				if !req.SignalsOnly {
					t.Errorf("the page's reach read must not ask for a blast walk")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			got, err := engineReach{engine: newRemoteEngine(srv.URL, "s", nil)}.InternetReach(t.Context(), "r")
			require.Equal(t, tc.wantErr, err != nil, "%v", err)
			require.Equal(t, tc.want, got)
		})
	}
	require.Nil(t, serveReachReader(func(string) string { return "" }), "no GRAPH_RPC_URL: no reader, so no claim either way")
}
