package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// A seeded or expanded store carries its encryption and public exposure, and a
// seeded or expanded role its trust_entry: left out, a bucket whose exposure
// reads failed (public_tier 3) read public_tier 0, not public.
func TestSeedAndNeighborNodesCarryLabelSignals(t *testing.T) {
	ctx := context.Background()
	assets := []asset.Asset{
		{ID: "bucket-unknown", Type: "s3_bucket", Provider: "aws", Metadata: map[string]string{"public_access": PublicAccessUnknown}},
		{ID: "role-1", Type: "iam_role", Provider: "aws", Metadata: map[string]string{"trust_entry": "public"}},
	}
	edges := []asset.Edge{{SrcID: "bucket-unknown", SrcType: "s3_bucket", DstID: "role-1", DstType: "iam_role", EdgeType: "has_role"}}
	_, wc := openTestDB(t)
	require.NoError(t, bulkSync(ctx, wc, assets, edges, nil))

	byID := func(nodes []explore.Node) map[string]explore.Node {
		out := map[string]explore.Node{}
		for _, n := range nodes {
			out[n.ID] = n
		}
		return out
	}
	assertSignals := func(nodes map[string]explore.Node, what string) {
		t.Helper()
		bucket, role := nodes["bucket-unknown"], nodes["role-1"]
		require.Equal(t, 3, bucket.PublicTier, what+": the bucket's exposure is unknown, not none")
		require.False(t, bucket.Public, what)
		require.Equal(t, explore.EncryptionUnknown, bucket.Encryption, what+": no encryption read is unknown")
		require.Equal(t, "public", role.TrustEntry, what)
	}

	seeds, err := matchSeed(wc.querier(), []string{"bucket-unknown", "role-1"}, nil, "", 10)
	require.NoError(t, err)
	assertSignals(byID(seeds), "seed")

	seeds, err = matchSeed(wc.querier(), nil, []string{"s3_bucket", "iam_role"}, "", 10)
	require.NoError(t, err)
	assertSignals(byID(seeds), "seed by type")

	_, out, _, err := neighbors(wc.querier(), []string{"bucket-unknown"}, nil, string(explore.DirectionOut), DefaultBudget)
	require.NoError(t, err)
	_, in, _, err := neighbors(wc.querier(), []string{"role-1"}, nil, string(explore.DirectionIn), DefaultBudget)
	require.NoError(t, err)
	assertSignals(byID(append(out, in...)), "neighbor")
}
