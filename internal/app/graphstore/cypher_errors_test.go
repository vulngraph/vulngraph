package graphstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/pkg/errs"
)

// Pins the error classes: if the engine stops classifying an error, bad
// Cypher would silently go back to being a 500.
func TestExecCypher_ClassifiesEngineErrors(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))

	for _, q := range []string{
		`MATCH (n:Asset RETURN n`,
		`MATCH (n:NoSuchLabel) RETURN n`,
		`MATCH (n:Asset) RETURN m`,
		`MATCH (n:Asset) RETURN no_such_function(n)`,
	} {
		_, err := svc.RunCypher(ctx, q, 10, 10)
		var rej *explore.QueryRejection
		require.ErrorAs(t, err, &rej, q)
		require.NotEmpty(t, rej.Reason)
	}

	_, err = svc.RunCypher(ctx, `MATCH (n) DETACH DELETE n`, 10, 10)
	require.ErrorIs(t, err, ErrReadOnly)
	require.ErrorIs(t, err, explore.ErrInvalidQuery, "the read-only guard is a rejection too")

	for q, reason := range resourceLimitQueries {
		_, err = svc.RunCypher(ctx, q, 10, 10)
		var lim *explore.QueryResourceLimit
		require.ErrorAs(t, err, &lim, q)
		require.Contains(t, lim.Reason, reason, q)
		require.NotErrorIs(t, err, explore.ErrInvalidQuery, q)
	}

	_, err = svc.RunCypher(ctx, `MATCH (n:Asset) RETURN n`, 10, 10)
	require.NoError(t, err)
}

// resourceLimitQueries are valid queries past a bound the engine keeps,
// with the reason each is stopped for: the value depth cap, and the cypher
// lane's memory pool (half of Open's 64 MB).
var resourceLimitQueries = map[string]string{
	"WITH list_reduce(range(1, 100), (acc, y) -> [acc]) AS z RETURN size(to_string(z)) AS s":       "value nested deeper than 64 levels",
	"RETURN size(list_reduce(list_transform(range(1, 40), x -> 'a'), (acc, x) -> acc + acc)) AS s": "buffer pool is full",
	"UNWIND range(1, 40) AS x RETURN collect(repeat('a', 16000000)) AS s":                          "buffer pool is full",
}

// An already-expired deadline is a timeout, not an engine failure.
func TestRunCypher_DeadlineIsATimeout(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(context.Background(), 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))

	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	_, err = svc.RunCypher(ctx, `MATCH (n:Asset) RETURN n`, 10, 10)
	require.ErrorIs(t, err, explore.ErrQueryTimeout)
}

func TestWriteQueryError_StatusAndCode(t *testing.T) {
	cases := []struct {
		err    error
		status int
		code   string
		detail string
	}{
		{fmt.Errorf("execCypher: %w", &explore.QueryRejection{Reason: "Binder exception: x"}), http.StatusBadRequest, "INVALID_INPUT", "Binder exception: x"},
		{fmt.Errorf("execCypher: %w: Interrupted.", explore.ErrQueryTimeout), http.StatusGatewayTimeout, "TIMEOUT", "graph query timed out"},
		{fmt.Errorf("execCypher: %w", &explore.QueryResourceLimit{Reason: "Runtime exception: value nested deeper than 64 levels."}),
			http.StatusUnprocessableEntity, "UNPROCESSABLE", "Runtime exception: value nested deeper than 64 levels."},
		{errors.New("Runtime exception: boom"), http.StatusInternalServerError, "INTERNAL", "Runtime exception: boom"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		writeQueryError(rec, httptest.NewRequest(http.MethodPost, "/internal/graph/cypher", nil), c.err, "test")
		require.Equal(t, c.status, rec.Code)
		var p errs.ErrorResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p))
		require.Equal(t, c.code, p.ErrCode)
		require.Equal(t, c.detail, p.Detail)
	}
}

// End to end across the pod boundary: the worker's handler and the serve pod's
// RPC client agree, so a bad query reaches the API layer as a rejection.
func TestCypherRPC_RejectionSurvivesThePodBoundary(t *testing.T) {
	ctx := context.Background()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))

	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rpc := explore.NewEngineRPCRepo(srv.URL, "")

	_, err = rpc.RunCypher(ctx, `MATCH (n:NoSuchLabel) RETURN n`, 10, 10)
	var rej *explore.QueryRejection
	require.ErrorAs(t, err, &rej)
	require.Contains(t, rej.Reason, "Binder exception")

	// The structural caps are rejections too: the binder's slot cap, and the
	// length cap, which the worker applies before lexing.
	stars := "WITH 1 AS a, 2 AS b, 3 AS c " + strings.Repeat("WITH * ", 3400) + "RETURN a"
	_, err = rpc.RunCypher(ctx, stars, 10, 10)
	require.ErrorAs(t, err, &rej)
	require.Contains(t, rej.Reason, "variables and projected items, the limit")
	_, err = rpc.RunCypher(ctx, "RETURN 1"+strings.Repeat(" + 1", 1<<17)+" AS s", 10, 10)
	require.ErrorAs(t, err, &rej)
	require.Contains(t, rej.Reason, "over the limit of 65536 bytes")

	// A resource limit stays one across the boundary, with its reason.
	for q, reason := range resourceLimitQueries {
		_, err = rpc.RunCypher(ctx, q, 10, 10)
		var lim *explore.QueryResourceLimit
		require.ErrorAs(t, err, &lim, q)
		require.Contains(t, lim.Reason, reason, q)
	}

	_, err = rpc.RunCypher(ctx, `MATCH (n:Asset) RETURN n`, 10, 10)
	require.NoError(t, err)
}
