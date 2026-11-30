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
