//go:build integration

package repocache

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
func TestPGRepo_PutReplacesAndConnectorDeleteCascades(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	var connectorID string
	name := "it-repocache-" + time.Now().Format("150405.000000")
	require.NoError(t, pool.QueryRow(ctx,
		`INSERT INTO connectors (type, name, config_enc) VALUES ('github', $1, '\x00') RETURNING id`, name).Scan(&connectorID))
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", connectorID)
		require.NoError(t, err)
	})
	repo := NewPGRepo(pool)

	_, found, err := repo.Get(ctx, connectorID, "org/app", "sources")
	require.NoError(t, err)
	require.False(t, found)

	first := Entry{ConnectorID: connectorID, Repo: "org/app", Kind: "sources", TreeSHA: "aaa", DefaultBranch: "main", Version: 1, Payload: []byte("one\x00")}
	require.NoError(t, repo.Put(ctx, first))
	require.NoError(t, repo.Put(ctx, Entry{ConnectorID: connectorID, Repo: "org/app", Kind: "sbom", TreeSHA: "aaa", DefaultBranch: "main", Version: 1, Payload: []byte("pkgs")}))

	got, found, err := repo.Get(ctx, connectorID, "org/app", "sources")
	require.NoError(t, err)
	require.True(t, found)
	require.WithinDuration(t, time.Now(), got.StoredAt, time.Minute)
	got.StoredAt = time.Time{}
	require.Equal(t, first, got)

	second := first
	second.TreeSHA, second.DefaultBranch, second.Version, second.Payload = "bbb", "trunk", 2, []byte("two")
	require.NoError(t, repo.Put(ctx, second))
	got, found, err = repo.Get(ctx, connectorID, "org/app", "sources")
	require.NoError(t, err)
	require.True(t, found)
	got.StoredAt = time.Time{}
	require.Equal(t, second, got)

	_, err = pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", connectorID)
	require.NoError(t, err)
	_, found, err = repo.Get(ctx, connectorID, "org/app", "sbom")
	require.NoError(t, err)
	require.False(t, found, "a deleted connector's entries must not outlive it")
}

// Requires `docker compose up` and applied migrations (graph migrate).
func TestPGRepo_ReconcileListing(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	connector := func(suffix string) string {
		var id string
		name := "it-repocache-listing-" + suffix + "-" + time.Now().Format("150405.000000")
		require.NoError(t, pool.QueryRow(ctx,
			`INSERT INTO connectors (type, name, config_enc) VALUES ('github', $1, '\x00') RETURNING id`, name).Scan(&id))
		t.Cleanup(func() {
			_, err := pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", id)
			require.NoError(t, err)
		})
		return id
	}
	connectorID, otherID := connector("a"), connector("b")
	repo := NewPGRepo(pool)
	keep := time.Now().Add(-time.Hour)
	entry := func(connectorID, name string) Entry {
		return Entry{ConnectorID: connectorID, Repo: name, Kind: "sources", TreeSHA: "aaa", DefaultBranch: "main", Version: 1, Payload: []byte("rows")}
	}
	require.NoError(t, repo.Put(ctx, entry(connectorID, "org/app")))
	require.NoError(t, repo.Put(ctx, entry(connectorID, "org/gone")))
	require.NoError(t, repo.Put(ctx, entry(otherID, "org/gone")))

	// Nothing has left yet, and a repository with no derivation is recorded.
	departed, err := repo.ReconcileListing(ctx, connectorID, []string{"org/app", "org/gone", "org/unread"}, keep)
	require.NoError(t, err)
	require.Empty(t, departed)

	// org/gone and org/unread leave. Applying the same listing twice changes nothing.
	for range 2 {
		departed, err = repo.ReconcileListing(ctx, connectorID, []string{"org/app"}, keep)
		require.NoError(t, err)
		require.Equal(t, []string{"org/gone", "org/unread"}, departed)
	}
	_, found, err := repo.Get(ctx, connectorID, "org/gone", "sources")
	require.NoError(t, err)
	require.False(t, found, "a departed repository's derivation is pruned")
	_, found, err = repo.Get(ctx, connectorID, "org/app", "sources")
	require.NoError(t, err)
	require.True(t, found)
	_, found, err = repo.Get(ctx, otherID, "org/gone", "sources")
	require.NoError(t, err)
	require.True(t, found, "another connector's entries are not this listing's to prune")

	// org/unread is listed again; org/gone stays departed.
	departed, err = repo.ReconcileListing(ctx, connectorID, []string{"org/app", "org/unread"}, keep)
	require.NoError(t, err)
	require.Equal(t, []string{"org/gone"}, departed)

	// Past the retention period the marker is dropped for good.
	departed, err = repo.ReconcileListing(ctx, connectorID, []string{"org/app", "org/unread"}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.Empty(t, departed)
	departed, err = repo.ReconcileListing(ctx, connectorID, []string{"org/app", "org/unread"}, keep)
	require.NoError(t, err)
	require.Empty(t, departed)

	// An empty complete listing: everything left. A nil slice must mean the same.
	departed, err = repo.ReconcileListing(ctx, connectorID, nil, keep)
	require.NoError(t, err)
	require.Equal(t, []string{"org/app", "org/unread"}, departed)
}
