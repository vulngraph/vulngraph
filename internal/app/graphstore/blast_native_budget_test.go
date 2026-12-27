package graphstore

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A sentinel the querier walk meets never spends its budget, as in the
// adjacency and ClickHouse walks: a role that reaches the wildcard secret and
// 499 roles counts 499, never a capped 500.
func TestBlastCountNativeSentinelsDoNotSpendTheBudget(t *testing.T) {
	assets := []asset.Asset{
		{ID: "role-seed", Type: "iam_role", Provider: "aws"},
		{ID: secretWildcardID, Type: secretWildcardType},
	}
	edges := []asset.Edge{{SrcID: "role-seed", SrcType: "iam_role", DstID: secretWildcardID, DstType: secretWildcardType, EdgeType: "accesses_secret"}}
	for i := 0; i < blastRadiusCountCap-1; i++ {
		id := fmt.Sprintf("role-%d", i)
		assets = append(assets, asset.Asset{ID: id, Type: "iam_role", Provider: "aws"})
		edges = append(edges, asset.Edge{SrcID: "role-seed", SrcType: "iam_role", DstID: id, DstType: "iam_role", EdgeType: "can_assume"})
	}
	_, conn := openTestDB(t)
	require.NoError(t, bulkSync(t.Context(), conn, assets, edges, nil))
	got, err := blastRadiusCount(conn.querier(), "role-seed", 2)
	require.NoError(t, err)
	require.Equal(t, blastRadiusCountCap-1, got)
	adj, err := buildBlastAdjacency(assets, edges, asset.TargetGates(assets)).count(t.Context(), "role-seed", 2)
	require.NoError(t, err)
	require.Equal(t, got, adj)
}
