//go:build integration

package ratebudget

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

const pgDSN = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"

// Workers on separate Limiters, as on separate sync tasks, share one bucket
// through Postgres: what they are granted together never exceeds its burst
// plus its rate over the (simulated) time that passed.
func TestPGStore_WorkersShareOneBucket(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	key := "aws/it-" + time.Now().Format("150405.000000") + "/IAM/us-east-1"
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), "DELETE FROM api_rate_budgets WHERE key = $1", key) })

	lim, _ := LimitFor(key)
	clock := newFakeClock()
	start := clock.Now()
	store := NewPGStore(pool)
	const workers, calls = 4, 60
	var wg sync.WaitGroup
	for range workers {
		l := NewWithClock(store, clock)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("worker panicked: %v", r)
				}
			}()
			for range calls {
				if err := l.Wait(ctx, key); err != nil {
					t.Errorf("Wait: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	elapsed := clock.Now().Sub(start).Seconds()
	// Each worker may still hold a lease it did not spend.
	granted := float64(workers * calls)
	assert.LessOrEqual(t, granted, lim.Burst+elapsed*lim.Rate+workers*leaseSize(lim))

	l := NewWithClock(store, clock)
	until := clock.Now().Add(5 * time.Second)
	l.Pause(ctx, key, until)
	other := NewWithClock(store, clock)
	require.NoError(t, other.Wait(ctx, key))
	assert.False(t, clock.Now().Before(until), "a pause one worker records holds another off")
}
