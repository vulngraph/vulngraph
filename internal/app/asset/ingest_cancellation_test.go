package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type cancelledHistoryRepo struct {
	Repo
	cancel context.CancelFunc
}

func (r cancelledHistoryRepo) ByIDs(ctx context.Context, _ []string) ([]Asset, error) {
	r.cancel()
	return nil, ctx.Err()
}

func TestCancelledInventoryCannotOverwriteHistory(t *testing.T) {
	for _, mode := range []string{"assets", "assets and edges"} {
		t.Run(mode, func(t *testing.T) {
			repo := newFakeRepo()
			repo.assets["asset"] = Asset{ID: "asset", Name: "original"}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			svc := NewService(cancelledHistoryRepo{repo, cancel})
			assets := []Asset{{ID: "asset", Name: "changed"}}
			var err error
			if mode == "assets" {
				err = svc.IngestAssets(ctx, assets)
			} else {
				err = svc.Ingest(ctx, assets, []Edge{{SrcID: "asset", DstID: "target", EdgeType: "runs_image"}})
			}
			require.ErrorIs(t, err, context.Canceled)
			require.Equal(t, "original", repo.assets["asset"].Name)
			require.Empty(t, repo.edges)
		})
	}
}

// cancelledCarryRepo cancels the caller while the carried facts are read, as
// a sync job's deadline running out mid-read does.
type cancelledCarryRepo struct {
	Repo
	cancel context.CancelFunc
}

func (r cancelledCarryRepo) CarriedFacts(ctx context.Context, _ []string) (map[string]CarriedFacts, error) {
	r.cancel()
	return nil, ctx.Err()
}

// A failed carried-facts read degrades to writing without them, but an
// interrupted caller must fail: the write detaches into its own budget and
// would land, erasing the stored registry facts.
func TestCancelledCarryCannotEraseStoredFacts(t *testing.T) {
	repo := newFakeRepo()
	stored := Asset{ID: "image/sha256:d", Type: "container_image", Metadata: map[string]string{MetaInRegistry: "true", MetaPushedAt: "2026-12-01T00:00:00Z"}}
	repo.assets[stored.ID] = stored
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	svc := NewService(cancelledCarryRepo{repo, cancel})
	err := svc.Ingest(ctx, []Asset{{ID: stored.ID, Type: "container_image", Provider: "kubernetes"}}, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, stored.Metadata, repo.assets[stored.ID].Metadata, "the stored registry facts survive")
}
