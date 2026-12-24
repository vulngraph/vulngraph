//go:build integration

package ownerconfig

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db"
)

const pgDSN = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"

// Requires `docker compose up` and applied migrations (graph migrate), including 00051_owner_settings.
func TestPGRepo_OwnerSettingsRoundTrip(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	_, err = pool.Exec(ctx, "DELETE FROM owner_settings")
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), "DELETE FROM owner_settings") })
	repo := NewPGRepo(pool)

	empty, err := repo.Get(ctx)
	require.NoError(t, err, "nothing saved is the empty configuration, not an error")
	require.Empty(t, empty.TagKeys)
	require.Empty(t, empty.Aliases)

	want := Settings{
		TagKeys:   []string{"owned_by"},
		Aliases:   []asset.OwnerAliasGroup{{Canonical: "product-security", Aliases: []string{"prodsec", "security"}}},
		UpdatedBy: "admin@example.com",
	}
	before, saved, err := repo.Put(ctx, want)
	require.NoError(t, err)
	require.Empty(t, before.Aliases, "nothing was saved before")
	require.Equal(t, want.TagKeys, saved.TagKeys)
	require.Equal(t, want.Aliases, saved.Aliases)
	require.False(t, saved.UpdatedAt.IsZero())

	before, _, err = repo.Put(ctx, Settings{UpdatedBy: "admin@example.com"})
	require.NoError(t, err)
	require.Equal(t, want.Aliases, before.Aliases, "the replaced configuration, read under the row lock")
	require.Equal(t, want.TagKeys, before.TagKeys)
	got, err := repo.Get(ctx)
	require.NoError(t, err)
	require.Empty(t, got.TagKeys, "a save replaces the whole configuration")
	require.Empty(t, got.Aliases)
}
