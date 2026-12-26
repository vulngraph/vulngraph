//go:build integration

package asset

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The page reads return, for every id, exactly the rows its own EdgesOut and
// EdgesIntoTypes return: the same edges, and the same per-id cap.
func TestEdgeBatchesMatchPerIDReads(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	prefix := "edge-batch-" + uuid.NewString()
	defer func() {
		require.NoError(t, ch.Exec(ctx, "DELETE FROM graph_edges WHERE startsWith(src_id,?) OR startsWith(dst_id,?) SETTINGS mutations_sync=1", prefix, prefix))
	}()
	repo := NewCHRepo(ch)
	ids := []string{prefix + "-a", prefix + "-b", prefix + "-c"}
	var edges []Edge
	for i, id := range ids {
		edges = append(edges,
			Edge{SrcID: id, DstID: prefix + "-repo", EdgeType: EdgeTypeDefinedIn, Properties: map[string]string{"confidence": "high"}},
			Edge{SrcID: id, DstID: "internet", EdgeType: EdgeTypeExposedToInternet})
		for j := range 3 + i {
			edges = append(edges, Edge{SrcID: fmt.Sprintf("%s-dep-%d-%d", prefix, i, j), DstID: id, EdgeType: graphschema.DependentEdgeTypes[0]})
		}
	}
	// One id past the dependents cap: the batch keeps exactly its own cap.
	for j := range graphschema.MaxDependentEdges + 5 {
		edges = append(edges, Edge{SrcID: fmt.Sprintf("%s-fan-%04d", prefix, j), DstID: ids[0], EdgeType: "deploys_to"})
	}
	require.NoError(t, repo.UpsertEdges(ctx, edges))

	key := func(e Edge) string { return e.SrcID + "|" + e.DstID + "|" + e.EdgeType }
	sorted := func(es []Edge) []string {
		out := make([]string, len(es))
		for i, e := range es {
			out[i] = key(e)
		}
		slices.Sort(out)
		return out
	}
	types := []string{EdgeTypeDefinedIn, EdgeTypeMentionedIn, EdgeTypeExposedToInternet}
	out, err := repo.EdgesOutTypesBatch(ctx, ids, types)
	require.NoError(t, err)
	var want []Edge
	for _, id := range ids {
		for _, typ := range types {
			one, err := repo.EdgesOut(ctx, id, typ)
			require.NoError(t, err)
			want = append(want, one...)
		}
	}
	require.Equal(t, sorted(want), sorted(out))

	for _, set := range [][]string{graphschema.DependentEdgeTypes, {"deploys_to"}} {
		in, err := repo.EdgesIntoTypesBatch(ctx, ids, set)
		require.NoError(t, err)
		want = nil
		for _, id := range ids {
			one, err := repo.EdgesIntoTypes(ctx, id, set)
			require.NoError(t, err)
			want = append(want, one...)
		}
		require.Equal(t, sorted(want), sorted(in))
	}
}
