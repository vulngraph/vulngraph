package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A loaded seed the graph cannot walk out of (an Elastic IP reached only by
// the DNS records pointing at it) is ClickHouse's to answer, which reports it
// unmeasured; the adjacency's DNS-record neighbours are not its reach.
func TestEngineBlastProvider_UnwalkableSeedDefersToClickHouse(t *testing.T) {
	graph := &stubBlastGraph{
		built:  true,
		seed:   asset.Asset{ID: "eip-1", Type: "elastic_ip"},
		seedOK: true,
		edges:  []asset.Edge{{SrcID: "eip-1", DstID: "rec-1", EdgeType: "dns_points_to"}},
		nodes:  []asset.Asset{{ID: "rec-1", Type: "dns_record"}},
	}
	assets := &stubBlastAssets{err: asset.BlastUnwalkable("elastic_ip", "")}
	p := &engineBlastProvider{graph: graph, assets: assets}

	_, err := p.BlastRadius(context.Background(), "eip-1", 2)
	require.ErrorIs(t, err, asset.ErrBlastUnwalkable)
	assert.Equal(t, 1, assets.calls)
}

// Sentinel nodes the adjacency reaches are kept apart from the counted assets.
func TestEngineBlastProvider_SentinelsAreNotAssets(t *testing.T) {
	graph := &stubBlastGraph{
		built:  true,
		seed:   asset.Asset{ID: "role-1", Type: "iam_role"},
		seedOK: true,
		edges: []asset.Edge{
			{SrcID: "role-1", DstID: "secret:*", EdgeType: "accesses_secret"},
			{SrcID: "role-1", DstID: "b-1", EdgeType: "accesses_secret"},
		},
		nodes: []asset.Asset{{ID: "secret:*", Type: "secret_wildcard"}, {ID: "b-1", Type: "secretsmanager_secret"}},
	}
	p := &engineBlastProvider{graph: graph, assets: &stubBlastAssets{}}

	br, err := p.BlastRadius(context.Background(), "role-1", 1)
	require.NoError(t, err)
	require.Len(t, br.Assets, 2)
	assert.Equal(t, "b-1", br.Assets[1].ID)
	require.Len(t, br.Sentinels, 1)
	assert.Equal(t, "secret:*", br.Sentinels[0].ID)
}
