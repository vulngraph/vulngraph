package graphstore

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The seeded wildcard-secret sentinel is a concept, not an asset: neither
// engine count includes it.
func TestBlastRadiusCount_SentinelsAreNotCounted(t *testing.T) {
	assets := []asset.Asset{
		{ID: "role-1", Type: "iam_role", RiskScore: 5},
		{ID: "sec-1", Type: "secretsmanager_secret", RiskScore: 5},
	}
	edges := []asset.Edge{
		{SrcID: "role-1", SrcType: "iam_role", DstID: secretWildcardID, DstType: secretWildcardType, EdgeType: "accesses_secret"},
		{SrcID: "role-1", SrcType: "iam_role", DstID: "sec-1", DstType: "secretsmanager_secret", EdgeType: "accesses_secret"},
	}
	_, conn := openTestDB(t)
	require.NoError(t, bulkSync(t.Context(), conn, assets, edges, nil))
	present, err := firstStringPresent(conn.querier(), secretWildcardID)
	require.NoError(t, err)
	require.True(t, present, "the sentinel is seeded, so the Cypher walk reaches it")

	native, err := blastRadiusCount(conn.querier(), "role-1", 2)
	require.NoError(t, err)
	require.Equal(t, 1, native)
	// An adjacency holding a sentinel-typed asset row (internet is an
	// always-kept type) counts it by type, whatever its id.
	withRow := append(append([]asset.Asset{}, assets...),
		asset.Asset{ID: secretWildcardID, Type: secretWildcardType}, asset.Asset{ID: "secret:other", Type: secretWildcardType})
	withEdge := append(append([]asset.Edge{}, edges...),
		asset.Edge{SrcID: "role-1", SrcType: "iam_role", DstID: "secret:other", DstType: secretWildcardType, EdgeType: "accesses_secret"})
	adj, err := buildBlastAdjacency(withRow, withEdge, asset.TargetGates(withRow)).count(t.Context(), "role-1", 2)
	require.NoError(t, err)
	require.Equal(t, 1, adj)
}

// A walk that reaches only sentinels (a role that can read every secret) is
// unmeasured on both engine paths, never a measured 0.
func TestBlastRadiusCount_OnlySentinelsIsUnmeasured(t *testing.T) {
	assets := []asset.Asset{{ID: "role-1", Type: "iam_role", RiskScore: 5}}
	edges := []asset.Edge{{SrcID: "role-1", SrcType: "iam_role", DstID: secretWildcardID, DstType: secretWildcardType, EdgeType: "accesses_secret"}}
	_, conn := openTestDB(t)
	require.NoError(t, bulkSync(t.Context(), conn, assets, edges, nil))
	_, err := blastRadiusCount(conn.querier(), "role-1", 2)
	require.ErrorIs(t, err, errOnlySentinels)
	require.ErrorIs(t, onlySentinelsAsUnwalkable(err, "iam_role"), asset.ErrBlastUnwalkable)

	withRow := append(append([]asset.Asset{}, assets...),
		asset.Asset{ID: secretWildcardID, Type: secretWildcardType}, asset.Asset{ID: "secret:other", Type: secretWildcardType})
	withEdge := append(append([]asset.Edge{}, edges...),
		asset.Edge{SrcID: "role-1", SrcType: "iam_role", DstID: "secret:other", DstType: secretWildcardType, EdgeType: "accesses_secret"})
	_, err = buildBlastAdjacency(withRow, withEdge, asset.TargetGates(withRow)).count(t.Context(), "role-1", 2)
	require.ErrorIs(t, err, errOnlySentinels)

	isolated := []asset.Asset{{ID: "lonely", Type: "iam_role"}}
	n, err := buildBlastAdjacency(isolated, nil, asset.TargetGates(isolated)).count(t.Context(), "lonely", 2)
	require.NoError(t, err, "reaching nothing at all counts 0 (BlastRadiusCount has ClickHouse confirm it)")
	require.Zero(t, n)
}

// A seed whose walk crosses a node that lost a walkable neighbour to pruning
// is a lower bound: the engine count hands it to ClickHouse, which holds the
// pruned neighbour, instead of scoring the smaller number.
func TestBlastRadiusCount_PrunedNeighbourDefersToClickHouse(t *testing.T) {
	s, err := Open(128, 1, "")
	require.NoError(t, err)
	t.Cleanup(s.Close)
	assets := []asset.Asset{
		{ID: "i-1", Type: "ec2_instance", RiskScore: 5},
		{ID: "role-1", Type: "iam_role", RiskScore: 5},
		{ID: "i-2", Type: "ec2_instance", RiskScore: 5},
		{ID: "role-2", Type: "iam_role", RiskScore: 5},
	}
	edges := []asset.Edge{
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "role-1", DstType: "iam_role", EdgeType: "has_role"},
		// Pruned at load: its far end is not in the loaded set.
		{SrcID: "i-1", SrcType: "ec2_instance", DstID: "sg-gone", DstType: "security_group", EdgeType: "connected_via_sg"},
		{SrcID: "i-2", SrcType: "ec2_instance", DstID: "role-2", DstType: "iam_role", EdgeType: "has_role"},
	}
	require.NoError(t, s.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))

	_, err = s.BlastRadiusCount(t.Context(), "i-1", 2)
	require.ErrorIs(t, err, ErrBlastSeedMissing, "a walk through a pruned neighbour is a lower bound")
	n, err := s.BlastRadiusCount(t.Context(), "i-2", 2)
	require.NoError(t, err, "a whole walk is the engine's to answer")
	require.Equal(t, 1, n)
}

func firstStringPresent(q GraphQuerier, id string) (bool, error) {
	_, present, err := firstString(q, blastSeedLabelQuery, id)
	return present, err
}

func unwalkableFixture() []asset.Asset {
	return []asset.Asset{
		{ID: "subnet-1", Type: "subnet", RiskScore: 5},
		{ID: "eip-1", Type: "elastic_ip", RiskScore: 5},
		{ID: "i-1", Type: "ec2_instance", RiskScore: 5},
		{ID: "arn:aws:iam::123456789012:root", Type: "iam_user", RiskScore: 5},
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
		{"arn:aws:iam::123456789012:root", true}, // walkable type, account-level principal
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			n, err := s.BlastRadiusCount(t.Context(), c.id, 2)
			typ, native := blastSeedType(conn.querier(), c.id)
			if native == nil {
				native = engineBlastSeed(typ, c.id)
			}
			if c.unwalked {
				require.ErrorIs(t, err, asset.ErrBlastUnwalkable)
				require.ErrorIs(t, native, asset.ErrBlastUnwalkable)
				return
			}
			require.ErrorIs(t, err, ErrBlastSeedMissing, "a zero is confirmed by ClickHouse")
			require.Zero(t, n)
			require.NoError(t, native)
		})
	}
	_, err = blastSeedType(conn.querier(), "missing")
	require.ErrorIs(t, err, ErrBlastSeedMissing)
}
