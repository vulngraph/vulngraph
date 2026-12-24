package graphstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphnative"
)

// testConn runs queries on a test's native engine and hands back rows the
// way the tests read them: Query, then Next and GetValue or GetAsSlice.
type testConn struct{ eng *nativeEngine }

// openTestDB opens a fresh native engine for a test.
func openTestDB(t *testing.T) (*nativeEngine, *testConn) {
	t.Helper()
	eng, err := openNative(1024, 0)
	require.NoError(t, err)
	t.Cleanup(eng.Close)
	return eng, &testConn{eng: eng}
}

// bulkSyncCopy is loadGraph through the engine's loader, the production
// load path.
func bulkSyncCopy(ctx context.Context, c *testConn, assets []asset.Asset, edges []asset.Edge, ov reachOverlay, sigByResource map[string]NodeSignals, reachComplete bool, verifyExpired expiredEphemeralVerifier, boosted map[string]uint8) (copyStats, error) {
	ld, err := c.eng.Load()
	if err != nil {
		return copyStats{}, err
	}
	defer ld.Close()
	return loadGraph(ctx, ld, assets, edges, ov, sigByResource, reachComplete, verifyExpired, boosted)
}

// testRows is a query's materialised result.
type testRows struct {
	cols []string
	rows [][]any
	next int
}

// testRow is one row of testRows.
type testRow []any

// Query runs q on the trusted lane.
func (c *testConn) Query(q string) (*testRows, error) { return c.QueryParams(q, nil) }

// QueryParams runs q on the trusted lane with params bound.
func (c *testConn) QueryParams(q string, params map[string]any) (*testRows, error) {
	out := &testRows{}
	err := c.eng.Read(context.Background(), defaultQueryTimeout, func(gq GraphQuerier) error {
		res, err := gq.Query(q, params)
		if err != nil {
			return err
		}
		defer res.Close()
		out.cols = res.Columns()
		for res.HasNext() {
			vals, err := res.Next()
			if err != nil {
				return err
			}
			out.rows = append(out.rows, vals)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *testRows) HasNext() bool { return r.next < len(r.rows) }

func (r *testRows) Next() (testRow, error) {
	if !r.HasNext() {
		return nil, errors.New("no more rows")
	}
	r.next++
	return r.rows[r.next-1], nil
}

func (r *testRows) Close() {}

func (r testRow) GetValue(i int) (any, error) {
	if i >= len(r) {
		return nil, errors.New("no such column")
	}
	return r[i], nil
}

func (r testRow) GetAsSlice() ([]any, error) { return r, nil }

func countQuery(t *testing.T, conn *testConn, q string) int64 {
	t.Helper()
	res, err := conn.Query(q)
	require.NoError(t, err, q)
	require.True(t, res.HasNext(), "no row for %q", q)
	row, err := res.Next()
	require.NoError(t, err)
	n, ok := row[0].(int64)
	require.True(t, ok, "count of %q is %T", q, row[0])
	return n
}

func queryRows(t *testing.T, conn *testConn, q string) [][]any {
	t.Helper()
	res, err := conn.Query(q)
	require.NoError(t, err, q)
	return res.rows
}

// bulkSync loads a graph with a complete reach edge set.
func bulkSync(ctx context.Context, c *testConn, assets []asset.Asset, edges []asset.Edge, sigByResource map[string]NodeSignals) error {
	_, err := bulkSyncCopy(ctx, c, assets, edges, newReachOverlay(nil, edges, time.Time{}), sigByResource, true, nil, nil)
	return err
}

// querier is a GraphQuerier over the engine's current graph.
func (c *testConn) querier() GraphQuerier {
	return &nativeQuerier{e: c.eng, snap: c.eng.store.Current(), ctx: context.Background(), timeout: defaultQueryTimeout, depth: graphnative.DefaultMaxPathDepth}
}
