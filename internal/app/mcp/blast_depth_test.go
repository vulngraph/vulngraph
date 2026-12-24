package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

type depthAssets struct {
	fakeAssets
	depths *[]int
}

func (f depthAssets) BlastRadius(ctx context.Context, id string, depth int) (asset.BlastRadius, error) {
	*f.depths = append(*f.depths, depth)
	return f.fakeAssets.BlastRadius(ctx, id, depth)
}

func getAssetContextText(t *testing.T, assets AssetReader) string {
	t.Helper()
	h := NewHandler(assets, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
	resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"i-1"}}}`)
	require.Nil(t, resp.Error)
	return resultText(t, resp)
}

// get_asset_context walks at the depth every other tool uses.
func TestToolsCall_GetAssetContext_BlastUsesSharedDepth(t *testing.T) {
	var depths []int
	getAssetContextText(t, depthAssets{depths: &depths})
	require.Equal(t, []int{graphschema.BlastDepthBySeed}, depths)
}

func TestToolsCall_GetAssetContext_UnwalkableBlastSaysWhy(t *testing.T) {
	text := getAssetContextText(t, fakeAssets{blastErr: asset.BlastUnwalkable("elastic_ip")})
	require.Contains(t, text, `"blast_radius_known":false`)
	require.Contains(t, text, "the graph does not walk elastic_ip")
	require.NotContains(t, text, `"blast_radius":`)
}

func TestToolsCall_GetAssetContext_StaleBlastSaysWhy(t *testing.T) {
	text := getAssetContextText(t, fakeAssets{blastErr: &asset.BlastStaleError{Why: asset.StaleNoSweep}})
	require.Contains(t, text, `"blast_radius_known":false`)
	require.Contains(t, text, "no full correlation sweep has completed")
	require.NotContains(t, text, `"blast_radius":`)
}
