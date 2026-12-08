//go:build integration

package runtimeevent

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db"
)

const itRule = "Terminal shell in container"

func testPG(t *testing.T, assetIDs ...string) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated Postgres")
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM runtime_event_expectations WHERE asset_id = ANY($1)", assetIDs)
		require.NoError(t, err)
	})
	return pool
}

func itMark(assetID, rule, status string, now time.Time, expires time.Duration) Expectation {
	e := Expectation{
		AssetID: assetID, Source: SourceFalco, Rule: rule, Reason: "release job",
		SetBy: "admin@x.example", AuthorKind: AuthorPerson, Status: status, SetAt: now, ExpiresAt: now.Add(expires),
	}
	if status == StatusProposed {
		e.AuthorKind = AuthorAgent
	} else {
		e.ConfirmedBy, e.ConfirmedAt = "admin@x.example", now
	}
	return e
}

func TestExpectationPGRepo_Lifecycle(t *testing.T) {
	owner := fmt.Sprintf("it-%d/deployment/shop/web", time.Now().UnixNano())
	other := owner + "-other"
	pool := testPG(t, owner, other)
	ctx := context.Background()
	repo := NewExpectationPGRepo(pool)
	now := time.Now().UTC().Truncate(time.Microsecond)
	key := func(e Expectation) MarkKey {
		return MarkKey{AssetID: e.AssetID, Source: e.Source, Rule: e.Rule, Revision: e.Revision}
	}

	_, err := repo.Get(ctx, owner, SourceFalco, itRule)
	require.ErrorIs(t, err, ErrExpectationNotFound)
	missing := MarkKey{AssetID: owner, Source: SourceFalco, Rule: itRule, Revision: "00000000-0000-4000-8000-000000000001"}
	_, err = repo.Remove(ctx, missing)
	require.ErrorIs(t, err, ErrExpectationNotFound)

	proposed, replaced, err := repo.Put(ctx, itMark(owner, itRule, StatusProposed, now, 24*time.Hour), now)
	require.NoError(t, err)
	require.Nil(t, replaced)
	require.Equal(t, StatusProposed, proposed.Status)
	require.NotEmpty(t, proposed.Revision)
	require.True(t, proposed.ConfirmedAt.IsZero(), "NULL confirmed_at reads as the zero time")

	_, _, err = repo.Put(ctx, itMark(other, itRule, StatusConfirmed, now, time.Hour), now)
	require.NoError(t, err)

	t.Run("one read for several assets and only the named rules", func(t *testing.T) {
		got, err := repo.ForAssets(ctx, []string{owner, other}, []RuleKey{{SourceFalco, itRule}})
		require.NoError(t, err)
		require.Len(t, got, 2)
		none, err := repo.ForAssets(ctx, []string{owner, other}, []RuleKey{{SourceFalco, "another rule"}, {SourceTetragon, itRule}})
		require.NoError(t, err)
		require.Empty(t, none, "marks on rules the page does not show are not read")
		none, err = repo.ForAssets(ctx, []string{owner + "-nope"}, []RuleKey{{SourceFalco, itRule}})
		require.NoError(t, err)
		require.Empty(t, none)
	})

	t.Run("every write takes a new revision and reports what it replaced", func(t *testing.T) {
		again, replaced, err := repo.Put(ctx, itMark(owner, itRule, StatusProposed, now, 48*time.Hour), now)
		require.NoError(t, err)
		require.NotNil(t, replaced)
		require.Equal(t, proposed.Revision, replaced.Revision)
		require.NotEqual(t, proposed.Revision, again.Revision)
		proposed = again
	})

	t.Run("a proposal replaced after it was read is not confirmed", func(t *testing.T) {
		read := proposed
		replacement := itMark(owner, itRule, StatusProposed, now, 72*time.Hour)
		replacement.Reason = "something else"
		b, _, err := repo.Put(ctx, replacement, now)
		require.NoError(t, err)

		_, err = repo.Confirm(ctx, key(read), "boss@x.example", now)
		require.ErrorIs(t, err, ErrStaleRevision)
		stored, err := repo.Get(ctx, owner, SourceFalco, itRule)
		require.NoError(t, err)
		require.Equal(t, StatusProposed, stored.Status, "nothing was confirmed")
		require.Empty(t, stored.ConfirmedBy)
		require.Equal(t, b.Revision, stored.Revision)

		_, err = repo.Remove(ctx, key(read))
		require.ErrorIs(t, err, ErrStaleRevision, "a stale clear is refused too")
		_, err = repo.Get(ctx, owner, SourceFalco, itRule)
		require.NoError(t, err)
		proposed = b
	})

	t.Run("confirm names the revision, does not extend the expiry, and rotates the revision", func(t *testing.T) {
		confirmed, err := repo.Confirm(ctx, key(proposed), "boss@x.example", now)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, confirmed.Status)
		require.Equal(t, "boss@x.example", confirmed.ConfirmedBy)
		require.Equal(t, AuthorAgent, confirmed.AuthorKind)
		require.WithinDuration(t, now.Add(72*time.Hour), confirmed.ExpiresAt, time.Second)
		require.NotEqual(t, proposed.Revision, confirmed.Revision)
		_, err = repo.Confirm(ctx, key(proposed), "boss@x.example", now)
		require.ErrorIs(t, err, ErrStaleRevision)
		proposed = confirmed
	})

	t.Run("confirming a mark already confirmed at that revision returns it unchanged", func(t *testing.T) {
		again, err := repo.Confirm(ctx, key(proposed), "someone.else@x.example", now)
		require.NoError(t, err)
		require.Equal(t, proposed.Revision, again.Revision)
		require.Equal(t, "boss@x.example", again.ConfirmedBy)
	})

	t.Run("a proposed mark never replaces a live confirmed one", func(t *testing.T) {
		_, _, err := repo.Put(ctx, itMark(owner, itRule, StatusProposed, now, 24*time.Hour), now)
		require.ErrorIs(t, err, ErrConfirmedMarkExists)
		got, err := repo.Get(ctx, owner, SourceFalco, itRule)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, proposed.Revision, got.Revision, "a refused write leaves the revision")
	})

	t.Run("a proposed mark may replace a lapsed confirmed one", func(t *testing.T) {
		later := now.Add(96 * time.Hour)
		got, _, err := repo.Put(ctx, itMark(owner, itRule, StatusProposed, later, 24*time.Hour), later)
		require.NoError(t, err)
		require.Equal(t, StatusProposed, got.Status)
	})

	t.Run("a person's mark replaces anything", func(t *testing.T) {
		got, _, err := repo.Put(ctx, itMark(owner, itRule, StatusConfirmed, now, 24*time.Hour), now)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, AuthorPerson, got.AuthorKind)
		proposed = got
	})

	t.Run("an expired proposal cannot be confirmed", func(t *testing.T) {
		p, _, err := repo.Put(ctx, itMark(other, "late", StatusProposed, now, time.Hour), now.Add(2*time.Hour))
		require.NoError(t, err)
		_, err = repo.Confirm(ctx, key(p), "boss@x.example", now.Add(3*time.Hour))
		require.ErrorIs(t, err, ErrExpectationNotFound)
	})

	t.Run("remove returns the row it deleted", func(t *testing.T) {
		removed, err := repo.Remove(ctx, key(proposed))
		require.NoError(t, err)
		require.Equal(t, proposed.Revision, removed.Revision)
		require.Equal(t, "release job", removed.Reason)
		_, err = repo.Get(ctx, owner, SourceFalco, itRule)
		require.ErrorIs(t, err, ErrExpectationNotFound)
		_, err = repo.Remove(ctx, key(proposed))
		require.ErrorIs(t, err, ErrExpectationNotFound)
	})
}

func TestExpectationPGRepo_CapAndPrune(t *testing.T) {
	id := fmt.Sprintf("it-%d/deployment/shop/cap", time.Now().UnixNano())
	pool := testPG(t, id)
	ctx := context.Background()
	repo := NewExpectationPGRepo(pool)
	now := time.Now().UTC().Truncate(time.Microsecond)

	_, err := pool.Exec(ctx, `INSERT INTO runtime_event_expectations (asset_id, source, rule, reason, set_by, author_kind, status, expires_at)
		SELECT $1, 'falco', 'rule ' || g, 'r', 's', 'person', 'confirmed', now() + interval '1 day' FROM generate_series(1, $2) g`, id, MaxMarksPerAsset)
	require.NoError(t, err)

	_, _, err = repo.Put(ctx, itMark(id, "one too many", StatusConfirmed, now, time.Hour), now)
	require.ErrorIs(t, err, ErrTooManyMarks)
	_, replaced, err := repo.Put(ctx, itMark(id, "rule 5", StatusConfirmed, now, time.Hour), now)
	require.NoError(t, err, "replacing a stored mark is not adding one")
	require.NotNil(t, replaced)

	t.Run("a write drops proposals lapsed over 30 days and keeps confirmed ones", func(t *testing.T) {
		_, err := pool.Exec(ctx, `UPDATE runtime_event_expectations SET status = 'proposed', author_kind = 'agent', expires_at = $2
			WHERE asset_id = $1 AND rule = 'rule 1'`, id, now.Add(-31*24*time.Hour))
		require.NoError(t, err)
		_, err = pool.Exec(ctx, `UPDATE runtime_event_expectations SET expires_at = $2 WHERE asset_id = $1 AND rule = 'rule 2'`, id, now.Add(-90*24*time.Hour))
		require.NoError(t, err)
		_, err = pool.Exec(ctx, `UPDATE runtime_event_expectations SET status = 'proposed', author_kind = 'agent', expires_at = $2
			WHERE asset_id = $1 AND rule = 'rule 3'`, id, now.Add(-10*24*time.Hour))
		require.NoError(t, err)

		_, _, err = repo.Put(ctx, itMark(id, "one too many", StatusConfirmed, now, time.Hour), now)
		require.NoError(t, err, "pruning made room")
		_, err = repo.Get(ctx, id, SourceFalco, "rule 1")
		require.ErrorIs(t, err, ErrExpectationNotFound, "the proposal lapsed 31 days ago")
		_, err = repo.Get(ctx, id, SourceFalco, "rule 2")
		require.NoError(t, err, "a confirmed mark is never pruned")
		_, err = repo.Get(ctx, id, SourceFalco, "rule 3")
		require.NoError(t, err, "a proposal lapsed 10 days ago is kept")
	})
}

// A person reads a proposal, an agent replaces it, the person clicks Confirm:
// through the real service and SQL, the click is refused and nothing is confirmed.
func TestExpectService_ConfirmIsBoundToTheProposalRead(t *testing.T) {
	id := fmt.Sprintf("it-%d/deployment/shop/race", time.Now().UnixNano())
	pool := testPG(t, id)
	ctx := context.Background()
	repo := NewExpectationPGRepo(pool)
	audit := &fakeAudit{}
	svc := NewExpectService(repo, &fakeAssets{assets: map[string]asset.Asset{id: {ID: id, Type: "k8s_deployment"}}},
		&fakeObserver{unseen: map[string]bool{}}, audit)

	propose := func(reason string, days int) Expectation {
		got, err := svc.Set(ctx, NewExpectation{
			AssetID: id, Source: SourceFalco, Rule: itRule, Reason: reason, SetBy: "mcp:bot@x.example",
			ExpiresAt: time.Now().Add(time.Duration(days) * 24 * time.Hour), Agent: true,
		})
		require.NoError(t, err)
		return got
	}
	read := propose("deploy job opens a shell", 5)
	propose("operators routinely open shells here", 29)

	_, err := svc.Confirm(ctx, MarkKey{AssetID: id, Source: SourceFalco, Rule: itRule, Revision: read.Revision}, "boss@x.example")
	require.ErrorIs(t, err, ErrStaleRevision)
	stored, err := repo.Get(ctx, id, SourceFalco, itRule)
	require.NoError(t, err)
	require.Equal(t, StatusProposed, stored.Status)
	require.Empty(t, stored.ConfirmedBy)
	require.Equal(t, "operators routinely open shells here", stored.Reason)

	require.ErrorIs(t, svc.Clear(ctx, MarkKey{AssetID: id, Source: SourceFalco, Rule: itRule, Revision: read.Revision}), ErrStaleRevision)

	got, err := svc.Confirm(ctx, MarkKey{AssetID: id, Source: SourceFalco, Rule: itRule, Revision: stored.Revision}, "boss@x.example")
	require.NoError(t, err)
	require.Equal(t, StatusConfirmed, got.Status)

	t.Run("an asset id Postgres would choke on is not found, never a 500", func(t *testing.T) {
		rev := "00000000-0000-4000-8000-000000000001"
		for _, bad := range []string{"a\x00b", "a\xffb", ""} {
			_, err := svc.Confirm(ctx, MarkKey{AssetID: bad, Source: SourceFalco, Rule: itRule, Revision: rev}, "x")
			require.ErrorIs(t, err, asset.ErrNotFound)
			require.ErrorIs(t, svc.Clear(ctx, MarkKey{AssetID: bad, Source: SourceFalco, Rule: itRule, Revision: rev}), asset.ErrNotFound)
		}
		_, err := svc.Confirm(ctx, MarkKey{AssetID: id, Source: SourceFalco, Rule: "a\x00b", Revision: rev}, "x")
		require.ErrorIs(t, err, ErrInvalidRule)
	})
}
