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
	withRow := append(append([]asset.Asset{}, assets...), asset.Asset{ID: "secret:other", Type: secretWildcardType})
	withEdge := append(append([]asset.Edge{}, edges...),
		asset.Edge{SrcID: "role-1", SrcType: "iam_role", DstID: "secret:other", DstType: secretWildcardType, EdgeType: "accesses_secret"})
	adj, err := buildBlastAdjacency(withRow, withEdge).count(t.Context(), "role-1", 2)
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

	withRow := append(append([]asset.Asset{}, assets...), asset.Asset{ID: "secret:other", Type: secretWildcardType})
	withEdge := append(append([]asset.Edge{}, edges...),
		asset.Edge{SrcID: "role-1", SrcType: "iam_role", DstID: "secret:other", DstType: secretWildcardType, EdgeType: "accesses_secret"})
	_, err = buildBlastAdjacency(withRow, withEdge).count(t.Context(), "role-1", 2)
	require.ErrorIs(t, err, errOnlySentinels)

	isolated := []asset.Asset{{ID: "lonely", Type: "iam_role"}}
	n, err := buildBlastAdjacency(isolated, nil).count(t.Context(), "lonely", 2)
	require.NoError(t, err, "reaching nothing at all is a measured 0")
	require.Zero(t, n)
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
			typ, native := blastSeedType(conn.querier(), c.id)
			if native == nil {
				native = engineBlastSeed(typ)
			}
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
	_, err = blastSeedType(conn.querier(), "missing")
	require.ErrorIs(t, err, ErrBlastSeedMissing)
}
