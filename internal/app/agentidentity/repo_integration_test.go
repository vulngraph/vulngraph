//go:build integration

package agentidentity

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
func TestPGRepo_IdentityAndTokenLifecycle(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, testPGDSN(), db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	email := "agentidentity-it-" + time.Now().Format("150405.000000") + "@example.com"
	user, err := auth.NewPGRepo(pool, nil).CreateUser(ctx, email, "fake-hash", auth.RoleAdmin)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM users WHERE email = $1", email) }) // cascades identities and tokens

	repo := NewPGRepo(pool)
	issuer := "https://it-" + time.Now().Format("150405.000000") + ".example"
	id, err := repo.Create(ctx, Identity{Name: "it", Issuer: issuer, Audience: "vulngraph", Subject: "s1", Scope: ScopeWrite, MaxTTLSeconds: 600, OwnerUserID: user.ID})
	require.NoError(t, err)
	require.True(t, id.Enabled)

	_, err = repo.Create(ctx, Identity{Name: "dup", Issuer: issuer, Audience: "vulngraph", Subject: "s1", Scope: ScopeRead, MaxTTLSeconds: 600, OwnerUserID: user.ID})
	require.ErrorIs(t, err, ErrDuplicate)

	cands, err := repo.Candidates(ctx, issuer)
	require.NoError(t, err)
	require.Len(t, cands, 1)

	now := time.Now()
	hash := hashToken("gpa_" + "a")
	tokenID, err := repo.IssueToken(ctx, id.ID, hash, now, now.Add(time.Hour), 2)
	require.NoError(t, err)
	got, err := repo.Verify(ctx, hash, now)
	require.NoError(t, err)
	require.Equal(t, tokenID, got.TokenID)
	require.Equal(t, email, got.OwnerEmail)
	require.Equal(t, "admin", got.OwnerRole)
	require.Equal(t, ScopeWrite, got.Identity.Scope)

	_, err = repo.Verify(ctx, hash, now.Add(2*time.Hour))
	require.ErrorIs(t, err, ErrNotFound, "an expired token does not authenticate")

	_, err = repo.IssueToken(ctx, id.ID, hashToken("b"), now, now.Add(time.Hour), 2)
	require.NoError(t, err)
	_, err = repo.IssueToken(ctx, id.ID, hashToken("c"), now, now.Add(time.Hour), 2)
	require.ErrorIs(t, err, ErrTooManyTokens)

	// An expired row is reclaimed by the next issue.
	_, err = repo.IssueToken(ctx, id.ID, hashToken("d"), now.Add(2*time.Hour), now.Add(3*time.Hour), 2)
	require.NoError(t, err)
	_, err = repo.Verify(ctx, hash, now)
	require.ErrorIs(t, err, ErrNotFound)

	// Disabling deletes the tokens; enabling does not revive them.
	_, err = repo.SetEnabled(ctx, id.ID, false)
	require.NoError(t, err)
	_, err = repo.Verify(ctx, hashToken("d"), now.Add(2*time.Hour))
	require.ErrorIs(t, err, ErrNotFound)
	cands, err = repo.Candidates(ctx, issuer)
	require.NoError(t, err)
	require.Empty(t, cands)
	_, err = repo.SetEnabled(ctx, id.ID, true)
	require.NoError(t, err)
	_, err = repo.Verify(ctx, hashToken("d"), now.Add(2*time.Hour))
	require.ErrorIs(t, err, ErrNotFound)

	// A disabled owner stops tokens and candidacy.
	_, err = repo.IssueToken(ctx, id.ID, hashToken("e"), now, now.Add(time.Hour), 5)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE users SET disabled_at = now() WHERE id = $1", user.ID)
	require.NoError(t, err)
	_, err = repo.Verify(ctx, hashToken("e"), now)
	require.ErrorIs(t, err, ErrNotFound)
	cands, err = repo.Candidates(ctx, issuer)
	require.NoError(t, err)
	require.Empty(t, cands)
	_, err = pool.Exec(ctx, "UPDATE users SET disabled_at = NULL WHERE id = $1", user.ID)
	require.NoError(t, err)

	// Deleting the identity removes its tokens (cascade).
	deleted, err := repo.Delete(ctx, id.ID)
	require.NoError(t, err)
	require.Equal(t, id.ID, deleted.ID)
	_, err = repo.Verify(ctx, hashToken("e"), now)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = repo.Delete(ctx, id.ID)
	require.ErrorIs(t, err, ErrNotFound)
}

func testPGDSN() string {
	if v := os.Getenv("GRAPH_TEST_PG_DSN"); v != "" {
		return v
	}
	return "postgres://graph:graph@localhost:5432/graph?sslmode=disable"
}
