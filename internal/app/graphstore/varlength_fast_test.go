package graphstore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An undirected variable-length rel whose walks are only counted stays fast
// on the synced world: generated query 0254 took over two seconds when every
// one of its 6.8 million walks was pushed as a row, and real graphs have far
// more walks than this one. Counted (graphnative/walkcount.go) it takes
// about 15 ms; the bound only has to catch a return to enumeration.
func TestUndirectedVarLengthCountStaysFast(t *testing.T) {
	assets, edges, sigs := syntheticGraph(7, 40, 60)
	w := serviceWorld{name: "synced", assets: assets, edges: edges, sigs: sigs}
	svc := regressionService(t, w)
	require.NoError(t, syncSteps(w)[0].run(t.Context(), svc))
	const q = "MATCH (a1:Asset)-[:GitHubWorkflowCall]->(n2:Asset)-[*2..3]-(n3)-[r4:AccessesK8sWorkload]->(n5) " +
		"WITH CASE n2.id WHEN 'cloud_account-36' THEN 1 ELSE 0 END AS k, count(*) AS v RETURN k AS k, v AS v"
	start := time.Now()
	r := runParityQuery(svc.db, q, nil, true)
	elapsed := time.Since(start)
	require.Equal(t, "ok", r.class, r.err)
	assert.Equal(t, [][]any{{int64(0), int64(11281704)}}, r.rows)
	assert.Less(t, elapsed, 500*time.Millisecond*raceSlowdown, q)
}
