//go:build integration

package agentidentity

import (
	"context"
	"fmt"
	"os"
	"sync"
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
	tokenID, err := repo.IssueToken(ctx, id.ID, id.RevocationGeneration, hash, now, now.Add(time.Hour), 2)
	require.NoError(t, err)
	got, err := repo.Verify(ctx, hash, now)
	require.NoError(t, err)
	require.Equal(t, tokenID, got.TokenID)
	require.Equal(t, email, got.OwnerEmail)
	require.Equal(t, "admin", got.OwnerRole)
	require.Equal(t, ScopeWrite, got.Identity.Scope)

	_, err = repo.Verify(ctx, hash, now.Add(2*time.Hour))
	require.ErrorIs(t, err, ErrNotFound, "an expired token does not authenticate")

	_, err = repo.IssueToken(ctx, id.ID, id.RevocationGeneration, hashToken("b"), now, now.Add(time.Hour), 2)
	require.NoError(t, err)
	_, err = repo.IssueToken(ctx, id.ID, id.RevocationGeneration, hashToken("c"), now, now.Add(time.Hour), 2)
	require.ErrorIs(t, err, ErrTooManyTokens)

	// An expired row is reclaimed by the next issue.
	_, err = repo.IssueToken(ctx, id.ID, id.RevocationGeneration, hashToken("d"), now.Add(2*time.Hour), now.Add(3*time.Hour), 2)
	require.NoError(t, err)
	_, err = repo.Verify(ctx, hash, now)
	require.ErrorIs(t, err, ErrNotFound)

	// Disabling deletes the tokens; enabling does not revive them.
	disabled, err := repo.SetEnabled(ctx, id.ID, false)
	require.NoError(t, err)
	require.Equal(t, id.RevocationGeneration+1, disabled.RevocationGeneration)
	_, err = repo.Verify(ctx, hashToken("d"), now.Add(2*time.Hour))
	require.ErrorIs(t, err, ErrNotFound)
	cands, err = repo.Candidates(ctx, issuer)
	require.NoError(t, err)
	require.Empty(t, cands)
	enabled, err := repo.SetEnabled(ctx, id.ID, true)
	require.NoError(t, err)
	require.Equal(t, disabled.RevocationGeneration, enabled.RevocationGeneration, "enabling does not bump the generation")
	_, err = repo.Verify(ctx, hashToken("d"), now.Add(2*time.Hour))
	require.ErrorIs(t, err, ErrNotFound)

	// An exchange that chose the identity before the disable cannot issue after it.
	_, err = repo.IssueToken(ctx, id.ID, id.RevocationGeneration, hashToken("stale"), now, now.Add(time.Hour), 5)
	require.ErrorIs(t, err, ErrIdentityChanged)
	id = enabled

	// A disabled owner stops tokens and candidacy.
	_, err = repo.IssueToken(ctx, id.ID, id.RevocationGeneration, hashToken("e"), now, now.Add(time.Hour), 5)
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

// Concurrent exchanges cannot exceed the cap: issuing locks the identity row.
func TestPGRepo_ConcurrentIssueRespectsTheCap(t *testing.T) {
	ctx := context.Background()
	repo, id, cleanup := newIdentity(t, ctx)
	defer cleanup()

	const cap, workers = 5, 40
	var wg sync.WaitGroup
	results := make(chan error, workers)
	now := time.Now()
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := repo.IssueToken(ctx, id.ID, id.RevocationGeneration, hashToken(fmt.Sprint("t", i)), now, now.Add(time.Hour), cap)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	ok := 0
	for err := range results {
		switch {
		case err == nil:
			ok++
		default:
			require.ErrorIs(t, err, ErrTooManyTokens)
		}
	}
	require.Equal(t, cap, ok)
	var n int
	require.NoError(t, repo.pool.QueryRow(ctx, "SELECT count(*) FROM agent_tokens WHERE identity_id = $1", id.ID).Scan(&n))
	require.Equal(t, cap, n)
}

// A disable that races with issuing leaves no live token behind, and enabling
// again does not bring one back.
func TestPGRepo_DisableRacingIssueLeavesNoToken(t *testing.T) {
	ctx := context.Background()
	repo, id, cleanup := newIdentity(t, ctx)
	defer cleanup()

	now := time.Now()
	for round := range 20 {
		var wg sync.WaitGroup
		hash := hashToken(fmt.Sprint("race", round))
		gen := id.RevocationGeneration
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = repo.IssueToken(ctx, id.ID, gen, hash, now, now.Add(time.Hour), 50) }()
		go func() { defer wg.Done(); _, _ = repo.SetEnabled(ctx, id.ID, false) }()
		wg.Wait()
		enabled, err := repo.SetEnabled(ctx, id.ID, true)
		require.NoError(t, err)
		_, err = repo.Verify(ctx, hash, now)
		require.ErrorIs(t, err, ErrNotFound, "round %d: a token issued around a disable must not survive re-enabling", round)
		id = enabled
	}
}

func newIdentity(t *testing.T, ctx context.Context) (*PGRepo, Identity, func()) {
	t.Helper()
	pool, err := db.NewPool(ctx, testPGDSN(), db.MaxConnsWorker)
	require.NoError(t, err)
	email := "agentidentity-it-" + time.Now().Format("150405.000000") + "@example.com"
	user, err := auth.NewPGRepo(pool, nil).CreateUser(ctx, email, "fake-hash", auth.RoleAdmin)
	require.NoError(t, err)
	repo := NewPGRepo(pool)
	id, err := repo.Create(ctx, Identity{Name: "it", Issuer: "https://race-" + time.Now().Format("150405.000000") + ".example", Audience: "a", Subject: "s", Scope: ScopeRead, MaxTTLSeconds: 600, OwnerUserID: user.ID})
	require.NoError(t, err)
	return repo, id, func() {
		_, _ = pool.Exec(ctx, "DELETE FROM users WHERE email = $1", email)
		pool.Close()
	}
}

func testPGDSN() string {
	if v := os.Getenv("GRAPH_TEST_PG_DSN"); v != "" {
		return v
	}
	return "postgres://graph:graph@localhost:5432/graph?sslmode=disable"
}
