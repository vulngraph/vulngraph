//go:build integration

package asset

import (
	"context"
	"sync"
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
	_, err = pool.Exec(ctx, "DELETE FROM drift_mutes")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM drift_mutes") })

	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Microsecond)
	m, err := repo.CreateDriftMute(ctx, DriftMute{
		Kind: DriftKindNewAsset, AssetType: "ebs_volume", AccountID: "111111111111",
		NameMask: "vol-#", Reason: "autoscaler churn", CreatedBy: "admin@acme.test", ExpiresAt: expires,
	}, MaxDriftMutes)
	require.NoError(t, err)
	require.NotEmpty(t, m.ID)
	require.False(t, m.CreatedAt.IsZero(), "DB default now() populates created_at")
	require.True(t, m.ExpiresAt.Equal(expires))

	ms, err := repo.ListDriftMutes(ctx)
	require.NoError(t, err)
	require.Len(t, ms, 1)
	require.Equal(t, "vol-#", ms[0].NameMask)
	require.Equal(t, DriftKindNewAsset, ms[0].Kind)

	require.NoError(t, repo.DeleteDriftMute(ctx, m.ID))
	require.ErrorIs(t, repo.DeleteDriftMute(ctx, m.ID), ErrDriftMuteNotFound)
	require.ErrorIs(t, repo.DeleteDriftMute(ctx, "not-a-uuid"), ErrDriftMuteNotFound)
}

// The cap counts unexpired rules only, and concurrent creates cannot both
// pass it: the count and the insert hold one lock.
func TestDriftMuteRepo_CapIsAtomicAndIgnoresExpired(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := NewDriftMuteRepo(pool)
	_, err = pool.Exec(ctx, "DELETE FROM drift_mutes")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM drift_mutes") })

	_, err = pool.Exec(ctx, "INSERT INTO drift_mutes (asset_type, created_by, expires_at) VALUES ('old', 'a', now() - interval '1 hour')")
	require.NoError(t, err)
	listed, err := repo.ListDriftMutes(ctx)
	require.NoError(t, err)
	require.Empty(t, listed, "an expired rule is not listed")

	const maxActive = 3
	var wg sync.WaitGroup
	var mu sync.Mutex
	made := 0
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := repo.CreateDriftMute(ctx, DriftMute{AssetType: "ebs_volume", CreatedBy: "a", ExpiresAt: time.Now().Add(time.Hour)}, maxActive)
			if err == nil {
				mu.Lock()
				made++
				mu.Unlock()
			} else {
				require.ErrorIs(t, err, ErrDriftMuteLimit)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, maxActive, made, "the expired rule did not count, and no create raced past the cap")
	var expired int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM drift_mutes WHERE expires_at <= now()").Scan(&expired))
	require.Zero(t, expired, "creating a rule pruned the expired one")
}
