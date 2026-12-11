package graphnative

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphmem"
)

// TestConcurrentReadersDuringRefreshAndPublish runs plans on the store's
// current snapshot while a writer refreshes scores in place and publishes
// whole rebuilds, as the worker's score refresh and correlate sweep do
// beside serving reads. Under -race it proves the readers share nothing
// mutable with the writer; in every run it proves each reader sees one
// whole generation (a refresh's two scores together, never half of one)
// and that every run hands its pool memory back.
func TestConcurrentReadersDuringRefreshAndPublish(t *testing.T) {
	cat := testCatalog(t)
	var st graphmem.Store
	_, err := st.Publish(testGraph(t))
	require.NoError(t, err)

	queries := []string{
		"MATCH (n:Asset) RETURN n ORDER BY n.score",
		"MATCH (a)-[*1..3]-(b) RETURN DISTINCT a.id, b.score",
		"MATCH (n) WITH n.id AS id, collect(n) AS c RETURN id, size(c)",
		"MATCH (n:Asset) WHERE n.name =~ 'a.*' RETURN n.name UNION MATCH (r:IamRole) RETURN r.id AS `n.name`",
		"MATCH p=(a:Asset)-[*1..2]->(b) RETURN p, nodes(p), rels(p)",
		"MATCH (n:Asset) RETURN list_transform([n.score, n.score], x -> x + 1), regexp_matches(n.id, '^a')",
	}
	plans := make([]*Plan, len(queries))
	for i, q := range queries {
		plans[i], err = Compile(context.Background(), cat, q, Options{})
		require.NoError(t, err, q)
	}
	pair, err := Compile(context.Background(), cat, "MATCH (a:Asset {id: 'a'}), (b:Asset {id: 'b'}) RETURN a.score, b.score", Options{})
	require.NoError(t, err)

	const (
		readers     = 8
		minReads    = 25  // each reader runs at least this many plans
		refreshes   = 200 // the writer's in-place score refreshes
		publishEach = 50  // a whole rebuild is published every publishEach refreshes
	)
	pool := NewMemPool(64 << 20)
	var writerDone atomic.Bool
	var wg sync.WaitGroup
	errs := make(chan error, readers)
	for w := range readers {
		wg.Go(func() {
			for n := 0; n < minReads || !writerDone.Load(); n++ {
				if err := readOnce(plans[(w+n)%len(plans)], pair, st.Current(), pool); err != nil {
					errs <- err
					return
				}
			}
		})
	}

	for i := 1; i <= refreshes; i++ {
		v := int32(i % 100)
		_, err := st.ApplyUpdates([]graphmem.UpdateBatch{{
			Label: "Asset",
			Cols:  []string{"score"},
			Rows: []graphmem.NodeUpdate{
				{ID: "a", Values: []graphmem.Value{graphmem.Int(v)}},
				{ID: "b", Values: []graphmem.Value{graphmem.Int(v % 7)}},
			},
		}})
		require.NoError(t, err)
		if i%publishEach == 0 {
			_, err := st.Publish(testGraph(t))
			require.NoError(t, err)
		}
	}
	writerDone.Store(true)
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}
	assert.Zero(t, pool.Used(), "every run returns its pool memory")
}

// readOnce runs p to completion, then checks that one snapshot shows a
// whole generation: testGraph's own scores or one refresh's pair.
func readOnce(p, pair *Plan, snap *graphmem.Snapshot, pool *MemPool) error {
	ctx := context.Background()
	opts := RunOptions{Pool: pool, MaxCells: 1 << 20}
	rows, err := p.Run(ctx, snap, nil, opts)
	if err != nil {
		return err
	}
	for rows.HasNext() {
		if _, err := rows.Next(); err != nil {
			return err
		}
	}
	rows, err = pair.Run(ctx, snap, nil, opts)
	if err != nil {
		return err
	}
	if !rows.HasNext() {
		return fmt.Errorf("generation %d: no row for nodes a and b", snap.Generation())
	}
	vals, err := rows.Next()
	if err != nil {
		return err
	}
	a, b := fmt.Sprint(vals[0]), fmt.Sprint(vals[1])
	if a == "60" && b == "10" {
		return nil
	}
	var av int
	if _, err := fmt.Sscan(a, &av); err != nil {
		return fmt.Errorf("generation %d: a.score %q: %w", snap.Generation(), a, err)
	}
	if b != fmt.Sprint(av%7) {
		return fmt.Errorf("generation %d: a.score %s with b.score %s is half of a refresh", snap.Generation(), a, b)
	}
	return nil
}
