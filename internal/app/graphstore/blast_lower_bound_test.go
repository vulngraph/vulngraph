package graphstore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The engine count of a walk holding an AWS role, as the seed or one the seed
// executes as, is a floor and says so; the ClickHouse walk decides the same
// from the same types (asset.BlastRadiusDir). A walk with no such identity is a
// full measurement.
func TestBlastRadiusMeasure_AWSIdentityIsALowerBound(t *testing.T) {
	s, err := Open(128, 1, "")
	require.NoError(t, err)
	t.Cleanup(s.Close)
	assets := []asset.Asset{
		{ID: "role", Type: "iam_role"}, {ID: "sec", Type: "secretsmanager_secret"},
		{ID: "vm", Type: "ec2_instance"}, {ID: "web", Type: "ec2_instance"}, {ID: "db", Type: "ec2_instance"},
	}
	edges := []asset.Edge{
		{SrcID: "role", SrcType: "iam_role", DstID: "sec", DstType: "secretsmanager_secret", EdgeType: "accesses_secret"},
		{SrcID: "vm", SrcType: "ec2_instance", DstID: "role", DstType: "iam_role", EdgeType: "executes_as"},
		{SrcID: "web", SrcType: "ec2_instance", DstID: "db", DstType: "ec2_instance", EdgeType: "connected_via_sg"},
	}
	require.NoError(t, s.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))

	for seed, want := range map[string]int{"role": 1, "vm": 2} {
		n, lowerBound, err := s.BlastRadiusMeasure(t.Context(), seed, 2)
		require.NoError(t, err, seed)
		assert.Equal(t, want, n, seed)
		assert.Contains(t, lowerBound, "not modelled", seed)
		count, err := s.BlastRadiusCount(t.Context(), seed, 2)
		require.NoError(t, err)
		assert.Equal(t, n, count, "the plain count is the same walk")
	}
	n, lowerBound, err := s.BlastRadiusMeasure(t.Context(), "web", 2)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Empty(t, lowerBound, "no AWS identity in the walk: a full measurement")
}
