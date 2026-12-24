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
	blast := fakeBlast{err: fmt.Errorf("BlastRadius: %w", asset.BlastUnwalkable("elastic_ip", ""))}
	res, err := newSvc(standardStore(), blast, fakeFindings{}).Context(context.Background(), []string{instance.ID})
	require.NoError(t, err)
	require.Len(t, res.Assets, 1)
	b := res.Assets[0].Blast
	assert.False(t, b.Known)
	assert.Zero(t, b.Count)
	assert.Contains(t, b.Reason, "an Elastic IP has no blast radius of its own")
	assert.NotEqual(t, failBlast, b.Reason)
}

type fakeRisk map[string]asset.AssetRisk

func (f fakeRisk) RiskByResource(context.Context, []string) (map[string]asset.AssetRisk, error) {
	return f, nil
}

type failedRisk struct{}

func (failedRisk) RiskByResource(context.Context, []string) (map[string]asset.AssetRisk, error) {
	return nil, fmt.Errorf("ch down")
}

// Without a read finding rollup top_reachable is not ranked at all: the stored
// base score is never served as the asset's risk.
func TestContext_UnreadRiskLeavesTopReachableEmpty(t *testing.T) {
	for name, svc := range map[string]*Service{
		"no reader":   newSvc(standardStore(), standardBlast(), fakeFindings{}),
		"read failed": newSvc(standardStore(), standardBlast(), fakeFindings{}).WithRisk(failedRisk{}),
	} {
		t.Run(name, func(t *testing.T) {
			res, err := svc.Context(context.Background(), []string{instance.ID})
			require.NoError(t, err)
			b := res.Assets[0].Blast
			assert.True(t, b.Known)
			assert.Equal(t, 3, b.Count)
			assert.False(t, b.RiskKnown)
			assert.Empty(t, b.TopReachable)
		})
	}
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
	assert.Equal(t, graphschema.BlastDepthBySeed, <-blast.depths)
}

// A walk no current correlation sweep stands behind says why it is
// unmeasured, never a measured zero or the walk-failed reason.
func TestContext_StaleBlastSaysWhy(t *testing.T) {
	blast := fakeBlast{err: fmt.Errorf("BlastRadius: %w", &asset.BlastStaleError{Why: asset.StaleNoSweep})}
	res, err := newSvc(standardStore(), blast, fakeFindings{}).Context(context.Background(), []string{instance.ID})
	require.NoError(t, err)
	b := res.Assets[0].Blast
	assert.False(t, b.Known)
	assert.Zero(t, b.Count)
	assert.Contains(t, b.Reason, asset.StaleNoSweep)
}
