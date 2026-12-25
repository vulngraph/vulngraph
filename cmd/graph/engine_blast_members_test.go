package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func membersGraph() *stubBlastGraph {
	return &stubBlastGraph{
		built:  true,
		seed:   asset.Asset{ID: "i-1", Type: "ec2_instance", Provider: "aws"},
		seedOK: true,
		edges:  []asset.Edge{{SrcID: "i-1", DstID: "db-1", EdgeType: "connected_via_sg"}},
		nodes:  []asset.Asset{{ID: "db-1", Type: "rds_instance"}},
	}
}

// The adjacency carries no tags or metadata, so the engine walk reads its
// members' rows: a decision's evidence then sees a production database where
// the ClickHouse walk would, not an "unknown environment" member.
func TestEngineBlastProvider_HydratesMemberFacts(t *testing.T) {
	assets := &stubBlastAssets{rows: map[string]asset.Asset{"db-1": {
		ID: "db-1", Type: "rds_instance", Tags: map[string]string{"env": "prod"},
		Metadata: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}, PublicIP: "198.51.100.7",
	}}}
	br, err := (&engineBlastProvider{graph: membersGraph(), assets: assets}).BlastRadius(context.Background(), "i-1", 1)
	require.NoError(t, err)
	require.False(t, br.MemberFactsUnread)
	require.Len(t, br.Assets, 2)
	db := br.Assets[1]
	require.Equal(t, "prod", db.Tags["env"])
	require.Equal(t, asset.PublicAccessPossible, db.Metadata[asset.EdgePropPublicAccess])
	require.Equal(t, "198.51.100.7", db.PublicIP)
	require.Equal(t, asset.EnvProd, asset.ClassifyEnvironment(db).Env)
}

// Rows that cannot be read leave the radius measured but its members' kinds
// unknown, never "unknown environment, not public".
func TestEngineBlastProvider_UnreadMemberFactsAreUnknown(t *testing.T) {
	assets := &stubBlastAssets{rowsErr: errors.New("clickhouse: timeout")}
	br, err := (&engineBlastProvider{graph: membersGraph(), assets: assets}).BlastRadius(context.Background(), "i-1", 1)
	require.NoError(t, err, "the walk itself is measured")
	require.True(t, br.MemberFactsUnread)
	require.Len(t, br.Assets, 2)
}
