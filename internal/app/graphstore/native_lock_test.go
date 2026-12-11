package graphstore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// A slow caller query holds no lock a writer needs: while it runs, the
// swap lock (taken by score and signal refreshes and by a graph swap) is
// free, and the query still finishes on its own snapshot.
func TestSlowQueryDoesNotBlockWriter(t *testing.T) {
	eng, err := openNative(64, 0)
	require.NoError(t, err)
	s := &Service{db: eng}
	done := make(chan error, 1)
	go func() {
		_, err := s.RunCypher(context.Background(), "RETURN levenshtein(repeat('a', 40000), repeat('b', 40000)) AS d", 10, 10)
		done <- err
	}()
	require.Eventually(t, func() bool { return len(eng.cypherSlots) == 1 }, 5*time.Second, time.Millisecond)

	start := time.Now()
	s.mu.Lock()
	waited := time.Since(start)
	s.db = eng // a writer's turn: the query keeps its engine and snapshot
	s.mu.Unlock()
	assert.Less(t, waited, 100*time.Millisecond, "the writer waited for a running query")
	select {
	case err := <-done:
		t.Fatalf("the query finished before the writer took the lock (%v); it must outlast it", err)
	default:
	}
	// Under the race detector the query can outlive the cypher timeout; either
	// way it ended on its own, which is all this test needs of it.
	if err := <-done; err != nil {
		require.ErrorIs(t, err, explore.ErrQueryTimeout)
	}
}

// A query's compile shares its deadline: a context that is already done
// stops the compile, and an interrupted compile is not cached.
func TestNativeCompileHonoursContext(t *testing.T) {
	eng, err := openNative(64, 0)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = eng.plan(ctx, "RETURN 1 AS x", cypherMaxPathDepth, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Interrupted.")
	assert.Zero(t, eng.planCount.Load())
}
