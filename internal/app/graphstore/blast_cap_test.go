package graphstore

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A walk that reaches the node budget stops there and says its count is a
// floor, so the score factor and the must-fix reason read "at least 500". A
// sentinel met on the way never spends the budget, so a cut walk reads
// exactly 500, and a cut walk that holds an AWS identity names both gaps.
func TestBlastAdjacency_CappedWalkIsALowerBound(t *testing.T) {
	assets := []asset.Asset{{ID: "i-seed", Type: "ec2_instance", Provider: "aws"}}
	var edges []asset.Edge
	// The internet node is a sentinel by id, met first.
	assets = append(assets, asset.Asset{ID: InternetNodeID, Type: "ec2_instance"})
	edges = append(edges, asset.Edge{SrcID: "i-seed", SrcType: "ec2_instance", DstID: InternetNodeID, DstType: "ec2_instance", EdgeType: "connected_via_sg"})
	for i := 0; i < blastRadiusCountCap+20; i++ {
		id := fmt.Sprintf("i-%d", i)
		assets = append(assets, asset.Asset{ID: id, Type: "ec2_instance", Provider: "aws"})
		edges = append(edges, asset.Edge{SrcID: "i-seed", SrcType: "ec2_instance", DstID: id, DstType: "ec2_instance", EdgeType: "connected_via_sg"})
	}
	n, lowerBound, err := buildBlastAdjacency(assets, edges).measure(context.Background(), "i-seed", 2)
	require.NoError(t, err)
	require.Equal(t, graphschema.BlastNodeBudget, n)
	require.Equal(t, graphschema.BlastBudgetNote, lowerBound)
	require.Equal(t, graphschema.BlastBudgetNote+"; "+graphschema.BlastIdentityAlsoNote, cappedLowerBound(graphschema.BlastLowerBoundNote),
		"a cut walk that holds an AWS identity names both gaps")
	require.Equal(t, graphschema.BlastBudgetNote+"; "+graphschema.BlastUnconfirmedNote, cappedLowerBound(graphschema.BlastUnconfirmedNote),
		"any other gap is named as it is, never as an identity's grants")
}
