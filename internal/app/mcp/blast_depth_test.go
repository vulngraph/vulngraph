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
	text := getAssetContextText(t, fakeAssets{blastErr: asset.BlastUnwalkable("elastic_ip", "")})
	require.Contains(t, text, `"blast_radius_known":false`)
	require.Contains(t, text, "an Elastic IP has no blast radius of its own")
	require.NotContains(t, text, `"blast_radius":`)
}

// floorAssets is a walk that holds an AWS identity: its count is a floor.
type floorAssets struct{ fakeAssets }

func (f floorAssets) BlastRadius(ctx context.Context, id string, depth int) (asset.BlastRadius, error) {
	br, err := f.fakeAssets.BlastRadius(ctx, id, depth)
	br.LowerBound = "assume grants are not modelled"
	return br, err
}

// A blast radius that is a floor is never served as a plain small count.
func TestToolsCall_GetAssetContext_LowerBoundSaysSo(t *testing.T) {
	text := getAssetContextText(t, floorAssets{})
	require.Contains(t, text, `"blast_radius_known":true`)
	require.Contains(t, text, `"blast_radius_lower_bound":true`)
	require.Contains(t, text, "assume grants are not modelled")

	full := getAssetContextText(t, fakeAssets{})
	require.Contains(t, full, `"blast_radius_lower_bound":false`)
}

func TestToolsCall_GetAssetContext_StaleBlastSaysWhy(t *testing.T) {
	text := getAssetContextText(t, fakeAssets{blastErr: &asset.BlastStaleError{Why: asset.StaleNoSweep}})
	require.Contains(t, text, `"blast_radius_known":false`)
	require.Contains(t, text, "no full correlation sweep has completed")
	require.NotContains(t, text, `"blast_radius":`)
}
