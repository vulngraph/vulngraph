package graphstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// Deliberate deviations: Ladybug bugs the native engine does not copy, pinned
// on both engines so the maintainer's decision to keep them is visible, and
// the interruption behaviour both engines must share.

// TestParityDeviation_LadybugLimitOverrun: ORDER BY … LIMIT 30 over a
// two-MATCH join (the shipped github_oidc_full_chain) returns more than 30
// rows on Ladybug, and not in key order. The native engine returns the 30
// rows of the sorted prefix.
func TestParityDeviation_LadybugLimitOverrun(t *testing.T) {
	w := serviceWorlds()[1]
	svcs := parityServices(t, w, ladybugFactory(256, 0, 0), nativeFactory(256, 0))
	for _, svc := range svcs {
		require.NoError(t, syncSteps(w)[0].run(t.Context(), svc))
	}
	engs := []GraphEngine{svcs[0].db, svcs[1].db}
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
	lb, nat := runParityQuery(engs[0], q, nil, true), runParityQuery(engs[1], q, nil, true)
	require.Equal(t, "ok", lb.class)
	require.Equal(t, "ok", nat.class)
	assert.Greater(t, len(lb.rows), 30, "Ladybug overruns the LIMIT (when this fails, Ladybug was fixed or upgraded)")
	assert.Len(t, nat.rows, 30)
	assert.Zero(t, inconsistent(nat))
	assert.Empty(t, diffEngines(engs, q, nil, true), "the comparator holds native to Ladybug's sorted, unlimited prefix")
}

// TestParityDeviation_AllShortestToNoNode: * ALL SHORTEST whose destination
// matches no node, or is the source, kills the process inside liblbug (a
// segmentation fault; any user's run_cypher could take the worker down). It
// cannot run on Ladybug in a test process; the native engine answers it.
func TestParityDeviation_AllShortestToNoNode(t *testing.T) {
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

// TestParity_InterruptMidRun: a heavy query already running stops promptly,
// with the same error class on both engines, when its context is cancelled
// or its timeout passes.
func TestParity_InterruptMidRun(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a large graph")
	}
	assets, edges, sigs := syntheticGraph(11, 300, 500)
	engs := openParityEngines(t, assets, edges, sigs)
	const heavy = "MATCH (a)-[*1..6]-(b) RETURN count(*) AS n"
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
	for i, eng := range engs {
		name := parityEngines[i].name
		t.Run(name+"/cancel", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(100*time.Millisecond, cancel)
			took, err := run(ctx, eng, time.Minute)
			require.Error(t, err)
			assert.True(t, errors.Is(err, context.Canceled), "%v", err)
			assert.Less(t, took, 10*time.Second)
		})
		t.Run(name+"/timeout", func(t *testing.T) {
			took, err := run(context.Background(), eng, 150*time.Millisecond)
			require.Error(t, err)
			assert.Equal(t, "timeout", errorClass(err), "%v", err)
			assert.Less(t, took, 10*time.Second)
		})
	}
}
