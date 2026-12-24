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
	out := NewService(fakeBlast{err: asset.BlastUnwalkable("package", "")}, assetFindingsByID()).
		Investigate(context.Background(), testAsset, match, 20)
	require.Equal(t, false, out["blast_radius_known"])
	require.NotContains(t, out, "blast_radius_count")
	require.Contains(t, out["blast_radius_reason"], "a package has no blast radius of its own")
	require.Contains(t, out["investigation_summary"], "blast radius unmeasured")
}

// floorBlast is a walk that holds an AWS identity: its count is a floor.
type floorBlast struct{ fakeBlast }

func (f floorBlast) BlastRadius(ctx context.Context, seed string, depth int) (asset.BlastRadius, error) {
	br, err := f.fakeBlast.BlastRadius(ctx, seed, depth)
	br.LowerBound = "assume grants are not modelled"
	return br, err
}

// A floor is known, flagged, and summarized as "at least", with what it misses.
func TestInvestigate_LowerBoundBlastSaysSo(t *testing.T) {
	out := NewService(floorBlast{fakeBlast{a: testAsset}}, assetFindingsByID()).
		Investigate(context.Background(), testAsset, match, 20)
	require.Equal(t, true, out["blast_radius_known"])
	require.Equal(t, true, out["blast_radius_lower_bound"])
	require.Equal(t, "assume grants are not modelled", out["blast_radius_lower_bound_reason"])
	require.Contains(t, out["investigation_summary"], "at least 1 assets (assume grants are not modelled)")
}

// A walk no current correlation sweep stands behind is unmeasured, with the reason.
func TestInvestigate_StaleBlastSaysWhy(t *testing.T) {
	out := NewService(fakeBlast{err: &asset.BlastStaleError{Why: asset.StaleNewAsset}}, assetFindingsByID()).
		Investigate(context.Background(), testAsset, match, 20)
	require.Equal(t, false, out["blast_radius_known"])
	require.NotContains(t, out, "blast_radius_count")
	require.Contains(t, out["blast_radius_reason"], asset.StaleNewAsset)
}
