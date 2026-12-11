package graphstore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// The answers ADR 101 deliberately keeps where the dialect's reference
// engine returned wrong data or crashed (docs/adr/101-native-graph-engine.md,
// "Deliberate deviations"), and the interruption behaviour a query must have.

// TestDeviation_LimitIsExact: ORDER BY … LIMIT 30 over a two-MATCH join (the
// shipped github_oidc_full_chain) returns exactly the 30 rows of the sorted
// prefix, each row's rel joining its own nodes.
func TestDeviation_LimitIsExact(t *testing.T) {
	w := serviceWorlds()[1]
	svc := regressionService(t, w)
	require.NoError(t, syncSteps(w)[0].run(t.Context(), svc))
	q := "MATCH (repo:Repo)-[f:FederatedAccess]->(entry:IamRole) MATCH (entry)-[:CanAssume]->(target:IamRole) " +
		"WHERE entry.score >= 40 RETURN repo, f, entry, target ORDER BY entry.score DESC LIMIT 30"
	inconsistent := func(r parityResult) int {
		n := 0
		for _, row := range r.rows {
			if row[1].(explore.RelValue).SourceID != row[0].(explore.NodeValue).ID {
				n++
			}
		}
		return n
	}
	nat := runParityQuery(svc.db, q, nil, true)
	require.Equal(t, "ok", nat.class)
	assert.Len(t, nat.rows, 30)
	assert.Zero(t, inconsistent(nat))
	full := runParityQuery(svc.db, strings.TrimSuffix(q, " LIMIT 30"), nil, true)
	require.Greater(t, len(full.rows), 30)
	for i, row := range nat.rows {
		assert.Equal(t, cellString(full.rows[i][2]), cellString(row[2]), "row %d is the sorted prefix's", i)
	}
}

// TestDeviation_AllShortestToNoNode: * ALL SHORTEST whose destination
// matches no node, or is the source, is answered (the reference engine
// crashed the process on it).
func TestDeviation_AllShortestToNoNode(t *testing.T) {
	assets, edges, sigs := parityFixture()
	eng, err := openNative(64, 0)
	require.NoError(t, err)
	loadEngine(t, eng, assets, edges, sigs)
	for _, q := range []string{
		"MATCH p = (a {id: 'lb-1'})-[r* ALL SHORTEST 1..5]->(b {id: 'nope'}) RETURN count(*) AS n",
		"MATCH p = (a {id: 'sg-2'})-[r* ALL SHORTEST 1..2]->(b {id: 'sg-2'}) RETURN count(*) AS n",
	} {
		r := runParityQuery(eng, q, nil, true)
		require.Equal(t, "ok", r.class, "%s: %s", q, r.err)
		require.Len(t, r.rows, 1, q)
	}
}

// TestInterruptMidRun: a heavy query already running stops promptly, as a
// cancellation or a timeout, when its context is cancelled or its timeout
// passes.
func TestInterruptMidRun(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a large graph")
	}
	assets, edges, sigs := syntheticGraph(11, 300, 500)
	eng := openRegressionEngine(t, assets, edges, sigs)
	// sum(1), not count(*): a count takes the walks counted (graphnative
	// walkcount.go), and this run must enumerate them to stay heavy.
	const heavy = "MATCH (a)-[*1..6]-(b) RETURN sum(1) AS n"
	run := func(ctx context.Context, eng GraphEngine, timeout time.Duration) (time.Duration, error) {
		start := time.Now()
		err := eng.ReadCypher(ctx, timeout, func(q GraphQuerier) error {
			res, err := q.QueryUntrusted(heavy, cypherResultBudget)
			if err != nil {
				return err
			}
			defer res.Close()
			for res.HasNext() {
				if _, err := res.Next(); err != nil {
					return err
				}
			}
			return nil
		})
		return time.Since(start), err
	}
	{
		t.Run("cancel", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(100*time.Millisecond, cancel)
			took, err := run(ctx, eng, time.Minute)
			require.Error(t, err)
			assert.True(t, errors.Is(err, context.Canceled), "%v", err)
			assert.Less(t, took, 10*time.Second)
		})
		t.Run("timeout", func(t *testing.T) {
			took, err := run(context.Background(), eng, 150*time.Millisecond)
			require.Error(t, err)
			assert.Equal(t, "timeout", errorClass(err), "%v", err)
			assert.Less(t, took, 10*time.Second)
		})
	}
}
