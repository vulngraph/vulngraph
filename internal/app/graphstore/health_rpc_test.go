package graphstore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// The serve pod reads the worker's build state through explore.EngineRPCRepo.
// Round-trip it against the real internal handler: before a build the worker
// must report not ready with no build time (the serve pod used to show
// last_rebuilt: now), and after one, ready with the real build time.
func TestInternalHealth_RoundTripsThroughRPCRepo(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rpc := explore.NewEngineRPCRepo(srv.URL, "")

	hl, err := rpc.GraphHealth(ctx)
	require.NoError(t, err)
	require.False(t, hl.Ready)
	require.True(t, hl.LastBuiltAt.IsZero(), "never built must not read as a build time")

	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))

	hl, err = rpc.GraphHealth(ctx)
	require.NoError(t, err)
	require.True(t, hl.Ready)
	require.Positive(t, hl.NodeCount)
	require.True(t, hl.LastBuiltAt.Equal(svc.LastBuiltAt()), "the worker's own build time crosses the RPC")
	require.Zero(t, hl.RefreshInterval, "a worker that never said its cadence reports none")

	svc.WithRefreshInterval(30 * time.Minute)
	hl, err = rpc.GraphHealth(ctx)
	require.NoError(t, err)
	require.Equal(t, 30*time.Minute, hl.RefreshInterval, "the sweep cadence crosses the RPC, so the serve pod can say whether the build is behind")

	nAssets, _, _, err := rpc.NodeCounts(ctx)
	require.NoError(t, err)
	require.Positive(t, nAssets)
}

// Real native projections travel through the worker RPC, the serve reader and
// the public HTTP responses. The point lookup (including its try-read variant)
// must interpret NULL and invalid values identically to seed and Cypher reads.
func TestGraphRoutesPreserveReachEvidence(t *testing.T) {
	ctx := t.Context()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	ids := []string{"reach-direct", "reach-inherited", "reach-none", "reach-unknown", "reach-null", "reach-invalid", "reach-transitive"}
	for _, id := range ids {
		assets = append(assets, asset.Asset{ID: id, Type: "ec2_instance", Provider: "aws", RiskScore: 1})
	}
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	setNodeColumns(t, svc.db, NodeAsset, []string{"internet_hops", "exposed"}, []map[string]any{
		{"id": "reach-direct", "internet_hops": int32(0), "exposed": int32(1)},
		{"id": "reach-inherited", "internet_hops": int32(0), "exposed": int32(0)},
		{"id": "reach-none", "internet_hops": int32(-1), "exposed": nil},
		{"id": "reach-unknown", "internet_hops": int32(-2), "exposed": nil},
		{"id": "reach-null", "internet_hops": nil, "exposed": nil},
		{"id": "reach-invalid", "internet_hops": int32(99), "exposed": nil},
		{"id": "reach-transitive", "internet_hops": int32(2), "exposed": nil},
	})
	want := map[string]int{"reach-direct": 0, "reach-inherited": 0, "reach-none": -1, "reach-unknown": -2, "reach-null": -2, "reach-invalid": -2, "reach-transitive": 2}
	t.Run("point", func(t *testing.T) {
		for id, hops := range want {
			for _, read := range []func(context.Context, string) (NodeSignals, error){svc.NodeSignals, svc.TryNodeSignals} {
				svc.nodeSignalsCache.Delete(id)
				sig, err := read(ctx, id)
				require.NoError(t, err)
				require.Equal(t, hops, sig.InternetHops, id)
			}
		}
	})
	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rpc := explore.NewEngineRPCRepo(srv.URL, "")
	h := explore.NewHandler(explore.NewService(rpc), rpc)
	cases := []struct {
		route  string
		handle http.HandlerFunc
		body   string
	}{
		{"query", h.Query, `{"seed":{"ids":["reach-direct","reach-inherited","reach-none","reach-unknown","reach-null","reach-invalid","reach-transitive"]}}`},
		{"cypher", h.Cypher, `{"query":"MATCH (n:Asset) WHERE n.id STARTS WITH 'reach-' RETURN n"}`},
	}
	for _, tc := range cases {
		t.Run(tc.route, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.handle(rec, httptest.NewRequest(http.MethodPost, "/api/graph/"+tc.route, strings.NewReader(tc.body)))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var body struct {
				Nodes []struct {
					ID      string `json:"id"`
					Hops    *int   `json:"internet_hops"`
					Exposed bool   `json:"exposed"`
				} `json:"nodes"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			got := map[string]int{}
			for _, n := range body.Nodes {
				require.NotNil(t, n.Hops, n.ID)
				got[n.ID] = *n.Hops
				require.Equal(t, n.ID == "reach-direct", n.Exposed, n.ID)
			}
			require.Equal(t, want, got)
		})
	}
}
