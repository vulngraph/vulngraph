//go:build integration

package runtimeevent

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

func TestExpectationPGRepo_Lifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated Postgres")
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	repo := NewExpectationPGRepo(pool)
	owner := fmt.Sprintf("it-%d/deployment/shop/web", time.Now().UnixNano())
	other := owner + "-other"
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM runtime_event_expectations WHERE asset_id IN ($1, $2)", owner, other)
		require.NoError(t, err)
	})
	now := time.Now().UTC().Truncate(time.Microsecond)
	mark := func(assetID, status string, expires time.Duration) Expectation {
		e := Expectation{
			AssetID: assetID, Source: SourceFalco, Rule: "Terminal shell in container", Reason: "release job",
			SetBy: "admin@x.example", AuthorKind: AuthorPerson, Status: status, SetAt: now, ExpiresAt: now.Add(expires),
		}
		if status == StatusProposed {
			e.AuthorKind = AuthorAgent
		} else {
			e.ConfirmedBy, e.ConfirmedAt = "admin@x.example", now
		}
		return e
	}

	_, err = repo.Get(ctx, owner, SourceFalco, "Terminal shell in container")
	require.ErrorIs(t, err, ErrExpectationNotFound)
	require.ErrorIs(t, repo.Delete(ctx, owner, SourceFalco, "Terminal shell in container"), ErrExpectationNotFound)

	proposed, err := repo.Put(ctx, mark(owner, StatusProposed, 24*time.Hour), now)
	require.NoError(t, err)
	require.Equal(t, StatusProposed, proposed.Status)
	require.True(t, proposed.ConfirmedAt.IsZero(), "NULL confirmed_at reads as the zero time")

	_, err = repo.Put(ctx, mark(other, StatusConfirmed, time.Hour), now)
	require.NoError(t, err)

	t.Run("one read for several assets", func(t *testing.T) {
		got, err := repo.ForAssets(ctx, []string{owner, other})
		require.NoError(t, err)
		require.Len(t, got, 2)
		none, err := repo.ForAssets(ctx, []string{owner + "-nope"})
		require.NoError(t, err)
		require.Empty(t, none)
	})

	t.Run("a proposed mark can be re-proposed, and confirmed once", func(t *testing.T) {
		replacement, err := repo.Put(ctx, mark(owner, StatusProposed, 48*time.Hour), now)
		require.NoError(t, err)
		require.True(t, replacement.SetAt.After(proposed.SetAt))
		_, err = repo.Confirm(ctx, owner, SourceFalco, proposed.Rule, "boss@x.example", proposed.SetAt, now)
		require.ErrorIs(t, err, ErrExpectationNotFound)
		confirmed, err := repo.Confirm(ctx, owner, SourceFalco, "Terminal shell in container", "boss@x.example", replacement.SetAt, now)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, confirmed.Status)
		require.Equal(t, "boss@x.example", confirmed.ConfirmedBy)
		require.Equal(t, AuthorAgent, confirmed.AuthorKind)
		require.WithinDuration(t, now.Add(48*time.Hour), confirmed.ExpiresAt, time.Second, "confirming does not extend the expiry")
		_, err = repo.Confirm(ctx, owner, SourceFalco, "Terminal shell in container", "boss@x.example", replacement.SetAt, now)
		require.ErrorIs(t, err, ErrExpectationNotFound, "nothing proposed is left to confirm")
	})

	t.Run("a proposed mark never replaces a live confirmed one", func(t *testing.T) {
		_, err := repo.Put(ctx, mark(owner, StatusProposed, 24*time.Hour), now)
		require.ErrorIs(t, err, ErrConfirmedMarkExists)
		got, err := repo.Get(ctx, owner, SourceFalco, "Terminal shell in container")
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
	})

	t.Run("a proposed mark may replace a lapsed confirmed one", func(t *testing.T) {
		later := now.Add(72 * time.Hour)
		got, err := repo.Put(ctx, mark(owner, StatusProposed, 24*time.Hour), later)
		require.NoError(t, err)
		require.Equal(t, StatusProposed, got.Status)
	})

	t.Run("a person's mark replaces anything", func(t *testing.T) {
		got, err := repo.Put(ctx, mark(owner, StatusConfirmed, 24*time.Hour), now)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, AuthorPerson, got.AuthorKind)
	})

	t.Run("an expired proposal cannot be confirmed", func(t *testing.T) {
		_, err := repo.Put(ctx, mark(other, StatusProposed, time.Hour), now.Add(2*time.Hour))
		require.NoError(t, err)
		_, err = repo.Confirm(ctx, other, SourceFalco, "Terminal shell in container", "boss@x.example", now, now.Add(3*time.Hour))
		require.ErrorIs(t, err, ErrExpectationNotFound)
	})

	t.Run("delete removes the row", func(t *testing.T) {
		require.NoError(t, repo.Delete(ctx, owner, SourceFalco, "Terminal shell in container"))
		_, err := repo.Get(ctx, owner, SourceFalco, "Terminal shell in container")
		require.ErrorIs(t, err, ErrExpectationNotFound)
	})
}
