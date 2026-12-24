package graphstore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// A caller-supplied query that references a parameter is a rejection naming
// it, at the service chokepoint and across the worker RPC, so the serve pod
// answers 400 / invalid params instead of a 500. The engine's own check
// ("Parameter id not found.") is a rejection too, for any path that reaches
// it with a value missing.
func TestCypher_UnboundParametersAreRejections(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))

	var rej *explore.QueryRejection
	_, err = svc.RunCypher(ctx, `MATCH (seed:Asset {id: $id})-[r]->(x) RETURN seed, r, x`, 10, 10)
	require.ErrorAs(t, err, &rej)
	require.Contains(t, rej.Reason, "references $id,")

	err = svc.withCypher(ctx, func(q GraphQuerier) error {
		_, e := execCypher(q, `MATCH (a:Asset {id: $id}) RETURN a`, DefaultBudget)
		return e
	})
	require.ErrorAs(t, err, &rej, "the engine's missing-parameter error is the caller's query")
	require.Contains(t, rej.Reason, "Parameter id not found")

	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, err = explore.NewEngineRPCRepo(srv.URL, "").RunCypher(ctx, `MATCH p = (src {id: $src_id})-[*1..2]->(d) RETURN p`, 10, 10)
	require.ErrorAs(t, err, &rej, "the rejection survives the pod boundary")
	require.Contains(t, rej.Reason, "references $src_id,")
}
