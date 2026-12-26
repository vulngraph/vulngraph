package explore

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// runsGraph answers the unconfirmed runs_image count with n (or err).
type runsGraph struct {
	n   int64
	err error
}

func (g runsGraph) RunCypher(_ context.Context, q string, _, _ int) (Result, error) {
	if q != UnconfirmedRunsCountQuery {
		return Result{}, nil
	}
	if g.err != nil {
		return Result{}, g.err
	}
	return Result{Columns: []string{"n"}, Rows: []map[string]any{{"n": g.n}}}, nil
}

// POST /api/graph/cypher on a query naming a runs_image rel says how many of
// those edges are unconfirmed, and that the count could not be read when it
// could not; any other query carries no such note.
func TestCypherHandler_RunsImageQueryCarriesUnconfirmedNote(t *testing.T) {
	post := func(g CypherRunner, q string) []string {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"query": q})
		rec := httptest.NewRecorder()
		NewHandler(NewService(&fakeRepo{}), g).Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(string(body))))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got struct {
			Warnings []string `json:"warnings"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		return got.Warnings
	}
	q := "MATCH (w:Asset)-[r:RunsImageAsset]->(i:Asset) RETURN w, r, i LIMIT 5"
	got := post(runsGraph{n: 2}, q)
	require.Len(t, got, 1)
	require.Contains(t, got[0], "2 runs_image edges are unconfirmed")
	require.Contains(t, post(runsGraph{err: errors.New("down")}, q)[0], "could not be read", "an unread count is said, never none")
	require.Empty(t, post(runsGraph{}, q))
	require.Empty(t, post(runsGraph{n: 2}, "MATCH (a:Asset) RETURN a LIMIT 5"))
	require.Equal(t, "MATCH ()-[r:RunsImage|RunsImageAsset]->() WHERE r.confirmed = 'false' RETURN count(r) AS n", UnconfirmedRunsCountQuery)
}
