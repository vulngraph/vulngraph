package graphstore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// A relationship whose endpoint the query does not return (the internet
// sentinel matched anonymously) still names that endpoint by its asset id:
// an edge with an empty dst_id points nowhere.
func TestExecCypher_EdgeEndpointNotReturnedIsNamed(t *testing.T) {
	assets, edges, sigs := copyFixture()
	eng := openRegressionEngine(t, assets, edges, sigs)
	var res explore.Result
	require.NoError(t, eng.Read(context.Background(), time.Second, func(gq GraphQuerier) error {
		var err error
		res, err = execCypher(gq, "MATCH (a:Asset)-[r:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN a, r", DefaultBudget)
		return err
	}))
	require.Equal(t, []explore.Edge{{SrcID: "lb-1", DstID: "internet", EdgeType: "ExposedToInternet"}}, res.Edges)
}

// NodeKey names only a stored node: a rel's id, an unknown table or an
// offset past the table's rows is not one.
func TestNodeKey_OnlyStoredNodes(t *testing.T) {
	assets, edges, sigs := copyFixture()
	eng := openRegressionEngine(t, assets, edges, sigs)
	require.NoError(t, eng.Read(context.Background(), time.Second, func(gq GraphQuerier) error {
		res, err := gq.Query("MATCH (a:Asset {id: 'lb-1'})-[r:ExposedToInternet]->() RETURN id(a), id(r)", nil)
		if err != nil {
			return err
		}
		defer res.Close()
		require.True(t, res.HasNext())
		vals, err := res.Next()
		require.NoError(t, err)
		node, rel := vals[0].(explore.ElementID), vals[1].(explore.ElementID)

		key, ok := gq.NodeKey(node)
		require.True(t, ok)
		require.Equal(t, "lb-1", key)
		_, ok = gq.NodeKey(rel)
		require.False(t, ok, "a rel id is not a node")
		_, ok = gq.NodeKey(explore.ElementID{TableID: node.TableID, Offset: 1 << 30})
		require.False(t, ok, "an offset past the table")
		_, ok = gq.NodeKey(explore.ElementID{TableID: 1 << 20})
		require.False(t, ok, "an unknown table")
		return nil
	}))
}
