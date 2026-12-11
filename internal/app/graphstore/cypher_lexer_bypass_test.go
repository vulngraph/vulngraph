package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// countAssetNodes returns the number of Asset nodes in the live graph.
func countAssetNodes(t *testing.T, s *Service) int64 {
	t.Helper()
	return countRows(t, s, "MATCH (n:Asset) RETURN count(n)")
}

// countRows runs a single-count query on the read lane and returns the count.
func countRows(t *testing.T, s *Service, query string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, s.db.Read(context.Background(), defaultQueryTimeout, func(q GraphQuerier) error {
		res, err := q.Query(query, nil)
		if err != nil {
			return err
		}
		defer res.Close()
		vals, err := res.Next()
		if err != nil {
			return err
		}
		n = vals[0].(int64)
		return nil
	}))
	return n
}

// TestRunCypherBudget_LexerBypassesWriteNothing runs the comment-lexing
// bypasses through RunCypherBudget: each is refused and the graph is left
// untouched.
func TestRunCypherBudget_LexerBypassesWriteNothing(t *testing.T) {
	bypasses := []string{
		`MATCH (n:Asset) /* **/ ' */ DETACH DELETE n //'`,
		`RETURN 1 /* **/ ' */; CREATE (:Asset {id:'evil'}) //'`,
	}
	for _, q := range bypasses {
		t.Run(q, func(t *testing.T) {
			s := openSeededGraph(t)
			before := countAssetNodes(t, s)
			_, err := s.RunCypherBudget(context.Background(), q, QueryBudget{})
			require.ErrorIs(t, err, ErrReadOnly)
			require.Equal(t, before, countAssetNodes(t, s), "a refused query must not have written")
		})
	}
}

// openSeededGraph opens a graph holding two Asset nodes joined by one
// ExposedToInternet edge.
func openSeededGraph(t *testing.T) *Service {
	t.Helper()
	s, err := Open(128, 1, "")
	require.NoError(t, err)
	t.Cleanup(s.Close)
	assets := []asset.Asset{{ID: "a1", Type: "load_balancer", RiskScore: 7}}
	edges := []asset.Edge{{SrcID: "a1", SrcType: "load_balancer", DstID: InternetNodeID, DstType: "internet", EdgeType: "exposed_to_internet"}}
	require.NoError(t, s.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))
	return s
}

// graphFingerprint is the state a refused write must leave unchanged.
func graphFingerprint(t *testing.T, s *Service) [3]int64 {
	t.Helper()
	return [3]int64{
		countAssetNodes(t, s),
		countRows(t, s, "MATCH ()-[r]->() RETURN count(r)"),
		countRows(t, s, "MATCH (n:Asset) WHERE n.score = 7 RETURN count(n)"),
	}
}

// TestExecCypher_EngineRefusesWrites is the engine-side half of read-only
// enforcement: execCypher is called directly, as if graphquery.IsReadOnly had
// been bypassed, and must still refuse every write the engine plans — before
// executing it. The digit-glued keywords are the shape that once slipped past
// the guard's \b boundary.
func TestExecCypher_EngineRefusesWrites(t *testing.T) {
	writes := []string{
		"MATCH (n:Asset) WHERE 1=1SET n.score=0 RETURN n",
		"MATCH ()-[r]->() WHERE 1=1DELETE r",
		"MATCH (n:Asset) DETACH DELETE n",
		"CREATE (:Asset {id:'evil'})",
		"MERGE (:Asset {id:'evil'})",
	}
	for _, q := range writes {
		t.Run(q, func(t *testing.T) {
			s := openSeededGraph(t)
			before := graphFingerprint(t, s)
			err := s.withCypher(context.Background(), func(gq GraphQuerier) error {
				_, e := execCypher(gq, q, DefaultBudget)
				return e
			})
			require.ErrorIs(t, err, ErrReadOnly)
			var rej *explore.QueryRejection
			require.ErrorAs(t, err, &rej, "an engine refusal is the caller's 400, like the guard's")
			require.Equal(t, before, graphFingerprint(t, s), "a refused query must not have written")
		})
	}
}

// TestRunCypherBudget_DigitGluedWritesWriteNothing runs the guard-bypass shapes
// end to end end to end: refused, and the graph left unchanged.
func TestRunCypherBudget_DigitGluedWritesWriteNothing(t *testing.T) {
	s := openSeededGraph(t)
	before := graphFingerprint(t, s)
	for _, q := range []string{
		"MATCH (n:Asset) WHERE 1=1SET n.score=0 RETURN n",
		"MATCH ()-[r]->() WHERE 1=1DELETE r",
		"MATCH (n:Asset) WITH n LIMIT 1CREATE (:Asset {id:'evil'})",
	} {
		_, err := s.RunCypherBudget(context.Background(), q, QueryBudget{})
		require.ErrorIs(t, err, ErrReadOnly, q)
	}
	require.Equal(t, before, graphFingerprint(t, s))
}

// TestRunCypherBudget_ReadsStillRunThroughEngineCheck pins that preparing and
// checking every query does not refuse ordinary reads.
func TestRunCypherBudget_ReadsStillRunThroughEngineCheck(t *testing.T) {
	s := openSeededGraph(t)
	tests := []struct {
		query string
		nodes int
		rows  int
	}{
		{"MATCH (n:Asset) WHERE n.id IN ['a1', 'internet'] RETURN n", 2, 0},
		{"MATCH (a:Asset {id:'a1'})-[*1..2]->(b) RETURN b", 1, 0},
		{"MATCH (n:Asset {id:'a1'}) RETURN label(n) AS l", 0, 1},
		{"MATCH (n:Asset {id:'a1'}) RETURN n.id AS id UNION MATCH (m:Asset {id:'internet'}) RETURN m.id AS id", 0, 2},
		{"MATCH (n:Asset) RETURN count(n) AS c", 0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			res, err := s.RunCypherBudget(context.Background(), tt.query, QueryBudget{})
			require.NoError(t, err)
			require.Len(t, res.Nodes, tt.nodes)
			require.Len(t, res.Rows, tt.rows)
		})
	}
}
