//go:build integration

package note

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

const pgDSN = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"

// Requires `docker compose up` and applied migrations (graph migrate).
func TestPGRepo_NoteLifecycle(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	svc := NewService(NewPGRepo(pool))
	subject := "it-" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM notes WHERE subject_id = $1", subject)
		require.NoError(t, err)
	})
	add := func(body string, agent bool, expiry time.Duration) (Note, error) {
		return svc.Add(ctx, NewNote{
			SubjectKind: SubjectFinding, SubjectID: subject, Body: body, Author: "admin@b.example",
			ExpiresAt: time.Now().Add(expiry), Agent: agent,
		})
	}

	none, err := svc.ForSubject(ctx, SubjectFinding, subject)
	require.NoError(t, err)
	require.Empty(t, none)

	first, err := add("public on purpose", false, 24*time.Hour)
	require.NoError(t, err)
	require.NotEmpty(t, first.ID)
	require.False(t, first.CreatedAt.IsZero(), "DB default now() populates the timestamp")
	require.Equal(t, StatusConfirmed, first.Status)

	proposed, err := add("owned by the data team", true, 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, StatusProposed, proposed.Status)
	require.Equal(t, AuthorAgent, proposed.AuthorKind)
	require.True(t, proposed.ConfirmedAt.IsZero())

	list, err := svc.ForSubject(ctx, SubjectFinding, subject)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, proposed.ID, list[0].ID, "newest first")

	other, err := svc.ForSubject(ctx, SubjectAsset, subject)
	require.NoError(t, err)
	require.Empty(t, other, "kind is part of the subject")

	confirmed, err := svc.Confirm(ctx, proposed.ID, "boss@b.example", "")
	require.NoError(t, err)
	require.Equal(t, StatusConfirmed, confirmed.Status)
	require.Equal(t, "boss@b.example", confirmed.ConfirmedBy)
	require.False(t, confirmed.ConfirmedAt.IsZero())
	require.WithinDuration(t, proposed.ExpiresAt, confirmed.ExpiresAt, time.Millisecond, "confirming does not move the expiry")

	// An expired row is kept in the table but never returned, nor confirmable.
	var expiredID string
	require.NoError(t, pool.QueryRow(ctx,
		`INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at)
		 VALUES ('finding', $1, 'old', 'x', 'agent', 'proposed', now() - interval '1 hour') RETURNING id`, subject).Scan(&expiredID))
	list, err = svc.ForSubject(ctx, SubjectFinding, subject)
	require.NoError(t, err)
	require.Len(t, list, 2)
	_, err = svc.Confirm(ctx, expiredID, "boss@b.example", "")
	require.ErrorIs(t, err, ErrNotFound)

	// The cap counts unexpired notes only, and holds under the repo's per-subject lock.
	for i := len(list); i < MaxActivePerSubject; i++ {
		_, err := add("filler", false, 24*time.Hour)
		require.NoError(t, err)
	}
	_, err = add("one too many", false, 24*time.Hour)
	require.ErrorIs(t, err, ErrTooManyNotes)

	require.NoError(t, svc.Delete(ctx, first.ID, "boss@b.example"))
	require.ErrorIs(t, svc.Delete(ctx, first.ID, "boss@b.example"), ErrNotFound)
	_, err = add("fits again", false, 24*time.Hour)
	require.NoError(t, err)
}

func TestPGRepo_NoteCapHoldsUnderConcurrentAdds(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	svc := NewService(NewPGRepo(pool))
	subject := "it-cap-" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM notes WHERE subject_id = $1", subject)
		require.NoError(t, err)
	})

	const attempts = 60
	errs := make([]error, attempts)
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = svc.Add(ctx, NewNote{
				SubjectKind: SubjectAsset, SubjectID: subject, Body: "concurrent", Author: "admin@b.example",
				ExpiresAt: time.Now().Add(24 * time.Hour),
			})
		}()
	}
	wg.Wait()

	stored, refused := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			stored++
		case errors.Is(err, ErrTooManyNotes):
			refused++
		default:
			require.NoError(t, err)
		}
	}
	require.Equal(t, MaxActivePerSubject, stored)
	require.Equal(t, attempts-MaxActivePerSubject, refused)
	list, err := svc.ForSubject(ctx, SubjectAsset, subject)
	require.NoError(t, err)
	require.Len(t, list, MaxActivePerSubject)
}

func TestPGRepo_ConcurrentConfirmsHaveOneWinner(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	svc := NewService(NewPGRepo(pool))
	subject := "it-confirm-" + time.Now().Format("150405.000000")
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM notes WHERE subject_id = $1", subject)
		require.NoError(t, err)
	})
	proposed, err := svc.Add(ctx, NewNote{
		SubjectKind: SubjectAsset, SubjectID: subject, Body: "proposed", Author: "agent", Agent: true,
		ExpiresAt: time.Now().Add(24 * time.Hour),
	})
	require.NoError(t, err)
	require.Equal(t, StatusProposed, proposed.Status)

	const attempts = 20
	got := make([]Note, attempts)
	errs := make([]error, attempts)
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = svc.Confirm(ctx, proposed.ID, fmt.Sprintf("person-%02d@b.example", i), "")
		}()
	}
	wg.Wait()

	stored, err := NewPGRepo(pool).Get(ctx, proposed.ID)
	require.NoError(t, err)
	require.Equal(t, StatusConfirmed, stored.Status)
	require.NotEmpty(t, stored.ConfirmedBy)
	for i := range attempts {
		require.NoError(t, errs[i])
		require.Equal(t, stored.ConfirmedBy, got[i].ConfirmedBy, "every caller sees the one winner")
	}
	again, err := NewPGRepo(pool).Get(ctx, proposed.ID)
	require.NoError(t, err)
	require.Equal(t, stored.ConfirmedBy, again.ConfirmedBy, "a later confirm does not change who confirmed")
}
