package graphstore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// The serve pod reads the worker's build state through explore.LadybugRPCRepo.
// Round-trip it against the real internal handler: before a build the worker
// must report not ready with no build time (the serve pod used to show
// last_rebuilt: now), and after one, ready with the real build time.
func TestInternalHealth_RoundTripsThroughRPCRepo(t *testing.T) {
	ctx := context.Background()
	svc, err := Open("", 64, 0, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rpc := explore.NewLadybugRPCRepo(srv.URL, "")

	hl, err := rpc.GraphHealth(ctx)
	require.NoError(t, err)
	require.False(t, hl.Ready)
	require.True(t, hl.LastBuiltAt.IsZero(), "never built must not read as a build time")
	_, known := hl.MultiHopMayBeIncomplete()
	require.False(t, known, "never built: the multi-hop guard is unknown, not clean")

	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))

	hl, err = rpc.GraphHealth(ctx)
	require.NoError(t, err)
	require.True(t, hl.Ready)
	require.Positive(t, hl.NodeCount)
	require.True(t, hl.LastBuiltAt.Equal(svc.LastBuiltAt()), "the worker's own build time crosses the RPC")

	incomplete, known := hl.MultiHopMayBeIncomplete()
	require.True(t, known)
	require.False(t, incomplete)

	nAssets, _, _, err := rpc.NodeCounts(ctx)
	require.NoError(t, err)
	require.Positive(t, nAssets)

	// The upgraded worker must not send legacy incomplete warnings just
	// because a table spans more than one storage node group.
	svc.mu.Lock()
	svc.publishNodeTableRows(map[string]int64{NodePackage: LadybugNodeGroupRows + 1})
	svc.mu.Unlock()
	hl, err = rpc.GraphHealth(ctx)
	require.NoError(t, err)
	incomplete, known = hl.MultiHopMayBeIncomplete()
	require.True(t, known)
	require.False(t, incomplete)
	require.Empty(t, hl.OversizedNodeTables)
	res, err := rpc.RunCypher(ctx, `MATCH (n:Asset) RETURN n LIMIT 1`, 10, 10)
	require.NoError(t, err)
	require.False(t, res.MultiHopMayBeIncomplete)
}

// Real native projections travel through the worker RPC, the serve reader and
// the public HTTP responses. The point lookup (including its try-read variant)
// must interpret NULL and invalid values identically to seed and Cypher reads.
func TestGraphRoutesPreserveReachEvidence(t *testing.T) {
	ctx := t.Context()
	svc, err := Open("", 64, 0, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	conn, err := svc.db.(*ladybugDB).newWriteConn()
	require.NoError(t, err)
	qr, err := conn.Query(`CREATE (:Asset {id:'reach-direct', internet_hops:0, exposed:1}),
 (:Asset {id:'reach-inherited', internet_hops:0, exposed:0}),
 (:Asset {id:'reach-none', internet_hops:-1}), (:Asset {id:'reach-unknown', internet_hops:-2}),
 (:Asset {id:'reach-null'}), (:Asset {id:'reach-invalid', internet_hops:99}),
 (:Asset {id:'reach-transitive', internet_hops:2})`)
	require.NoError(t, err)
	qr.Close()
	conn.Close()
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
	rpc := explore.NewLadybugRPCRepo(srv.URL, "")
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
