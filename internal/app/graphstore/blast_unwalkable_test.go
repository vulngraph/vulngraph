package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func unwalkableFixture() []asset.Asset {
	return []asset.Asset{
		{ID: "subnet-1", Type: "subnet", RiskScore: 5},
		{ID: "eip-1", Type: "elastic_ip", RiskScore: 5},
		{ID: "i-1", Type: "ec2_instance", RiskScore: 5},
	}
}

// A loaded seed whose type the graph cannot walk out of is unmeasured, on
// both the retained-adjacency path and the Cypher path, never a count of 0.
func TestBlastRadiusCount_UnwalkableSeedIsUnmeasured(t *testing.T) {
	s, err := Open(128, 1, "")
	require.NoError(t, err)
	t.Cleanup(s.Close)
	require.NoError(t, s.SyncFromSources(t.Context(), 0, stubAssets{unwalkableFixture()}, stubEdges{}, stubSignals{}))

	_, conn := openTestDB(t)
	require.NoError(t, bulkSync(t.Context(), conn, unwalkableFixture(), nil, nil))

	cases := []struct {
		id       string
		unwalked bool
	}{
		{"subnet-1", true},
		{"eip-1", true},
		{"i-1", false},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			n, err := s.BlastRadiusCount(t.Context(), c.id, 2)
			native := blastSeedWalkable(conn.querier(), c.id)
			if c.unwalked {
				require.ErrorIs(t, err, asset.ErrBlastUnwalkable)
				require.ErrorIs(t, native, asset.ErrBlastUnwalkable)
				return
			}
			require.NoError(t, err)
			require.NoError(t, native)
			require.Zero(t, n)
		})
	}
	require.ErrorIs(t, blastSeedWalkable(conn.querier(), "missing"), ErrBlastSeedMissing)
}
