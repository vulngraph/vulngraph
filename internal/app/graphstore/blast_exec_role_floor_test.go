package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The engine's walk, which enrichment scores from, names the floor of a
// workload running as an identity the inventory does not hold, as the
// ClickHouse walk and investigate_resource do. Every inventoried principal is
// loaded, so one the adjacency holds is no floor. The declared identity is
// Topo: a workload whose role changes rebuilds the adjacency.
func TestBlastAdjacency_ExecRoleNotInTheInventoryIsAFloor(t *testing.T) {
	require.Subset(t, SyncProjection().MetadataKeys, []string{graphschema.ExecRoleKey})
	const gone, held = "arn:aws:iam::111111111111:role/gone", "arn:aws:iam::111111111111:role/held"
	assets := []asset.Asset{
		{ID: "fn", Type: "lambda_function", Provider: "aws", Metadata: map[string]string{graphschema.ExecRoleKey: gone}},
		{ID: "fn-held", Type: "lambda_function", Provider: "aws", Metadata: map[string]string{graphschema.ExecRoleKey: held}},
		{ID: held, Type: "iam_role", Provider: "aws"},
	}
	adj := buildBlastAdjacency(assets, nil, asset.TargetGates(assets))
	_, lowerBound, err := adj.measure(context.Background(), "fn", 2)
	require.NoError(t, err)
	require.Equal(t, graphschema.BlastExecRoleMissingReason([]string{gone}), lowerBound)
	_, lowerBound, err = adj.measure(context.Background(), "fn-held", 2)
	require.NoError(t, err)
	require.Empty(t, lowerBound)

	digest := func(role string) uint64 {
		t.Helper()
		d, err := computeLoadDigest([]asset.Asset{{ID: "fn", Type: "lambda_function", Metadata: map[string]string{graphschema.ExecRoleKey: role}}},
			nil, reachOverlay{}, nil, true)
		require.NoError(t, err)
		return d.Topo
	}
	require.NotEqual(t, digest(gone), digest(held))
}
