package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeExtractPruner struct {
	digests []string
	cutoff  time.Time
	calls   int
}

func (p *fakeExtractPruner) PruneOrphaned(_ context.Context, digests []string, cutoff time.Time) (int64, error) {
	p.calls++
	p.digests, p.cutoff = digests, cutoff
	return 0, nil
}

func TestExtractPruneRequiresTrustworthyInventory(t *testing.T) {
	p := &fakeExtractPruner{}
	w := &ImageVulnWorker{cursor: &fakeCursor{}, extractCache: p}
	w.pruneOrphaned(context.Background(), nil)
	w.pruneOrphaned(context.Background(), make([]asset.Asset, listImageLimit))
	require.Zero(t, p.calls)
	w.pruneOrphaned(context.Background(), imageAssets("sha256:live"))
	require.Equal(t, 1, p.calls)
	require.Equal(t, []string{"sha256:live"}, p.digests)
	require.WithinDuration(t, time.Now().Add(-imageRescanAfter), p.cutoff, time.Second)
	require.Nil(t, newImageExtractPruner(nil))
}
