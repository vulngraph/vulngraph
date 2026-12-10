//go:build integration

package govern

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
func TestPGRepo_LinkNonceIsSingleUse(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := NewPGRepo(pool)

	nonce, err := newLinkNonce()
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM approval_link_nonces WHERE nonce = $1", nonce) })

	spent, err := repo.Spent(ctx, nonce)
	require.NoError(t, err)
	require.False(t, spent)

	first, err := repo.Consume(ctx, nonce, time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.True(t, first)

	first, err = repo.Consume(ctx, nonce, time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.False(t, first, "a replay is refused")

	spent, err = repo.Spent(ctx, nonce)
	require.NoError(t, err)
	require.True(t, spent)
}

// The purge Consume runs keeps a row for linkNoncePurgeMargin past its
// expiry, and removes it after.
func TestPGRepo_LinkNoncePurgeKeepsTheMargin(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, "postgres://graph:graph@localhost:5432/graph?sslmode=disable", db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	repo := NewPGRepo(pool)

	nonces := make([]string, 3)
	for i := range nonces {
		nonces[i], err = newLinkNonce()
		require.NoError(t, err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM approval_link_nonces WHERE nonce = ANY($1)", nonces) })
	recent, old, trigger := nonces[0], nonces[1], nonces[2]

	_, err = repo.Consume(ctx, recent, time.Now().Add(-linkNoncePurgeMargin/2))
	require.NoError(t, err)
	_, err = repo.Consume(ctx, old, time.Now().Add(-2*linkNoncePurgeMargin))
	require.NoError(t, err)
	_, err = repo.Consume(ctx, trigger, time.Now().Add(time.Hour)) // runs the purge
	require.NoError(t, err)

	spent, err := repo.Spent(ctx, recent)
	require.NoError(t, err)
	require.True(t, spent, "a row inside the margin survives the purge")
	spent, err = repo.Spent(ctx, old)
	require.NoError(t, err)
	require.False(t, spent, "a row past the margin is purged")
}
