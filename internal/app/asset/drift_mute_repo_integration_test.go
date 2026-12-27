//go:build integration

package asset

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
func TestDriftMuteRepo_Lifecycle(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := NewDriftMuteRepo(pool)

	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Microsecond)
	m, err := repo.CreateDriftMute(ctx, DriftMute{
		Kind: DriftKindNewAsset, AssetType: "ebs_volume", AccountID: "111111111111",
		NamePattern: "vol-*", Reason: "autoscaler churn", CreatedBy: "admin@acme.test", ExpiresAt: &expires,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = repo.DeleteDriftMute(ctx, m.ID) })
	require.NotEmpty(t, m.ID)
	require.False(t, m.CreatedAt.IsZero(), "DB default now() populates created_at")
	require.True(t, m.ExpiresAt.Equal(expires))

	forever, err := repo.CreateDriftMute(ctx, DriftMute{AssetType: "ebs_snapshot", CreatedBy: "admin@acme.test"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = repo.DeleteDriftMute(ctx, forever.ID) })
	require.Nil(t, forever.ExpiresAt, "no expiry reads back as none")

	ms, err := repo.ListDriftMutes(ctx)
	require.NoError(t, err)
	var got DriftMute
	for _, x := range ms {
		if x.ID == m.ID {
			got = x
		}
	}
	require.Equal(t, "vol-*", got.NamePattern)
	require.Equal(t, DriftKindNewAsset, got.Kind)
	n, err := repo.CountDriftMutes(ctx)
	require.NoError(t, err)
	require.GreaterOrEqual(t, n, 2)

	require.NoError(t, repo.DeleteDriftMute(ctx, m.ID))
	require.ErrorIs(t, repo.DeleteDriftMute(ctx, m.ID), ErrDriftMuteNotFound)
	require.ErrorIs(t, repo.DeleteDriftMute(ctx, "not-a-uuid"), ErrDriftMuteNotFound)
}
