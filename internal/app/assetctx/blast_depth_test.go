package assetctx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// depthBlast records the depth each walk asks for.
type depthBlast struct {
	fakeBlast
	depths *[]int
}

func (f depthBlast) BlastRadius(ctx context.Context, seed string, depth int) (asset.BlastRadius, error) {
	*f.depths = append(*f.depths, depth)
	return f.fakeBlast.BlastRadius(ctx, seed, depth)
}

// Every tool sizes a blast radius at the one shared depth, so the same asset
// cannot show two counts.
func TestInvestigate_BlastUsesSharedDepth(t *testing.T) {
	var depths []int
	NewService(depthBlast{fakeBlast: fakeBlast{a: testAsset}, depths: &depths}, assetFindingsByID()).
		Investigate(context.Background(), testAsset, match, 20)
	require.Equal(t, []int{graphschema.BlastDepthBySeed}, depths)
}

// A seed the graph cannot walk out of is unmeasured, with the reason.
func TestInvestigate_UnwalkableBlastSaysWhy(t *testing.T) {
	out := NewService(fakeBlast{err: asset.BlastUnwalkable("package")}, assetFindingsByID()).
		Investigate(context.Background(), testAsset, match, 20)
	require.Equal(t, false, out["blast_radius_known"])
	require.NotContains(t, out, "blast_radius_count")
	require.Contains(t, out["blast_radius_reason"], "the graph does not walk package")
	require.Contains(t, out["investigation_summary"], "blast radius unmeasured")
}

// A walk no current correlation sweep stands behind is unmeasured, with the reason.
func TestInvestigate_StaleBlastSaysWhy(t *testing.T) {
	out := NewService(fakeBlast{err: &asset.BlastStaleError{Why: asset.StaleNewAsset}}, assetFindingsByID()).
		Investigate(context.Background(), testAsset, match, 20)
	require.Equal(t, false, out["blast_radius_known"])
	require.NotContains(t, out, "blast_radius_count")
	require.Contains(t, out["blast_radius_reason"], asset.StaleNewAsset)
}
