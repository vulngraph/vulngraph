package mcp

import (
	"context"
	"errors"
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

// podReach is a workload's reach through its pods, as assetctx.WorkloadReach
// returns it: the controller, the pods walked through (Via) and what they reach.
type podReach struct {
	br  asset.BlastRadius
	ok  bool
	dir *asset.Direction
}

func (p podReach) WorkloadReach(_ context.Context, _ asset.Asset, _ int, dir asset.Direction) (asset.BlastRadius, int, bool, error) {
	*p.dir = dir
	return p.br, len(p.br.Via), p.ok, nil
}

// A workload controller row is a sink to the attack walk, so walked as itself
// get_asset_context read it unmeasured while the asset page counted its pods.
// It is the pods' attack walk here too, counted as everywhere else: what the
// pods reach, never the pods.
func TestToolsCall_GetAssetContext_WorkloadIsItsPodsReach(t *testing.T) {
	sink := fakeAssets{blastErr: asset.BlastUnwalkable("k8s_deployment", "")}
	var dir asset.Direction
	reach := podReach{ok: true, dir: &dir, br: asset.BlastRadius{SeedID: "i-1", Via: []string{"pod-1"},
		Assets: []asset.Asset{{ID: "i-1"}, {ID: "pod-1"}, {ID: "role-1"}}}}
	h := NewHandler(sink, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).WithWorkloadReach(reach)
	resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"i-1"}}}`)
	require.Nil(t, resp.Error)
	text := resultText(t, resp)
	require.Contains(t, text, `"blast_radius_known":true`)
	require.Contains(t, text, `"blast_radius":1`)
	require.Contains(t, text, "role-1")
	require.NotContains(t, text, "pod-1", "the reachable list is what the pods reach, never the pods")
	require.Equal(t, asset.DirAttack, dir)

	// A seed row that cannot be read is unmeasured with that reason, never
	// walked as if it were no workload.
	unread := NewHandler(fakeAssets{err: errors.New("ch down")}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).WithWorkloadReach(reach)
	out := map[string]any{}
	_, measured := unread.blastSection(context.Background(), "i-1", out)
	require.False(t, measured)
	require.Equal(t, false, out["blast_radius_known"])
	require.Equal(t, errBlastSeedUnread.Error(), out["blast_radius_reason"])

	reach.ok = false
	h = NewHandler(sink, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).WithWorkloadReach(reach)
	resp = rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"i-1"}}}`)
	require.Contains(t, resultText(t, resp), `"blast_radius_known":false`, "anything else is walked as itself")
}
