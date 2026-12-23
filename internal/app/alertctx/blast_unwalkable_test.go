package alertctx

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A seed the graph cannot walk out of says why its blast radius is unmeasured,
// instead of the walk-failed reason or a measured zero.
func TestContext_UnwalkableBlastSaysWhy(t *testing.T) {
	blast := fakeBlast{err: fmt.Errorf("BlastRadius: %w", asset.BlastUnwalkable("elastic_ip"))}
	res, err := newSvc(standardStore(), blast, fakeFindings{}).Context(context.Background(), []string{instance.ID})
	require.NoError(t, err)
	require.Len(t, res.Assets, 1)
	b := res.Assets[0].Blast
	assert.False(t, b.Known)
	assert.Zero(t, b.Count)
	assert.Contains(t, b.Reason, "the graph does not walk elastic_ip")
	assert.NotEqual(t, failBlast, b.Reason)
}

type depthBlast struct {
	fakeBlast
	depths chan int
}

func (f depthBlast) BlastRadius(ctx context.Context, seed string, depth int) (asset.BlastRadius, error) {
	f.depths <- depth
	return f.fakeBlast.BlastRadius(ctx, seed, depth)
}

// get_alert_context sizes the blast radius at the depth every other tool uses.
func TestContext_BlastUsesSharedDepth(t *testing.T) {
	blast := depthBlast{depths: make(chan int, 1)}
	store := standardStore()
	_, err := NewService(store, store, blast, fakeFindings{}).Context(context.Background(), []string{instance.ID})
	require.NoError(t, err)
	assert.Equal(t, graphschema.BlastDepth, <-blast.depths)
}
