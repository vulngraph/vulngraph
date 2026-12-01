//go:build integration

package loadset

import (
	"cmp"
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

var pgDSN = cmp.Or(os.Getenv("GRAPH_TEST_PG_DSN"), "postgres://graph:graph@localhost:5432/graph?sslmode=disable")

// The protocol against real Postgres: the same steps the unit tests run
// against the in-memory repo, plus the two things only the database can show —
// concurrent bumps are not lost, and the reap is one transaction.
func TestPGRepo_MarkerProtocol(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	_, err = pool.Exec(ctx, `DELETE FROM load_set_writes`)
	require.NoError(t, err)
	defer func() { _, _ = pool.Exec(ctx, `DELETE FROM load_set_writes`) }()

	repo := NewPGRepo(pool)
	svc := NewService(repo)
	start, err := svc.State(ctx)
	require.NoError(t, err)
	require.False(t, start.WritesOpen)

	w, err := svc.Begin(ctx, "it:connector", []byte("d1"), 0)
	require.NoError(t, err)
	during, err := svc.State(ctx)
	require.NoError(t, err)
	assert.True(t, during.WritesOpen)
	assert.Equal(t, start.Version, during.Version)
	require.NoError(t, svc.End(ctx, w, []byte("d1")))

	restamp, err := svc.Begin(ctx, "it:connector", []byte("d1"), 0)
	require.NoError(t, err)
	assert.True(t, restamp.Restamp)
	assert.WithinDuration(t, time.Now(), restamp.WrittenAt, time.Minute, "written_at survives the round trip")
	require.NoError(t, svc.End(ctx, restamp, nil))
	after, err := svc.State(ctx)
	require.NoError(t, err)
	assert.Equal(t, loadsetState(start.Version+1, false), after)

	// A write that failed stores no write time: NULL reads back as unknown.
	failed, err := svc.Begin(ctx, "it:failed", []byte("d1"), 0)
	require.NoError(t, err)
	require.NoError(t, svc.End(ctx, failed, nil))
	require.NoError(t, repo.Update(ctx, "it:failed", func(row Row, found bool) Change {
		assert.True(t, found)
		assert.True(t, row.WrittenAt.IsZero())
		return Change{}
	}))
	after, err = svc.State(ctx)
	require.NoError(t, err)

	// Concurrent once-writes: every End bumps exactly once.
	const writers = 16
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			once, beginErr := svc.BeginOnce(ctx)
			if beginErr != nil {
				errs <- beginErr
				return
			}
			errs <- svc.End(ctx, once, nil)
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		require.NoError(t, e)
	}
	bumped, err := svc.State(ctx)
	require.NoError(t, err)
	assert.Equal(t, loadsetState(after.Version+writers, false), bumped)

	// A hold stays open, forgets digests, and is reaped with a bump.
	require.NoError(t, svc.Hold(ctx))
	held, err := svc.State(ctx)
	require.NoError(t, err)
	assert.True(t, held.WritesOpen)
	forgotten, err := svc.Begin(ctx, "it:connector", []byte("d1"), 0)
	require.NoError(t, err)
	assert.False(t, forgotten.Restamp)
	require.NoError(t, svc.End(ctx, forgotten, []byte("d1")))
	require.NoError(t, repo.Reap(ctx, time.Now().Add(time.Hour)))
	reaped, err := svc.State(ctx)
	require.NoError(t, err)
	assert.False(t, reaped.WritesOpen)
	assert.Greater(t, reaped.Version, held.Version)
}

func loadsetState(version uint64, open bool) State { return State{Version: version, WritesOpen: open} }
