package ratebudget

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// fakeClock is simulated time shared by every worker in a test: Sleep moves
// it forward instead of waiting.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Now()} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

// memStore is Store in memory, with the same lock-and-spend semantics as
// PGStore, counting what it granted.
type memStore struct {
	mu      sync.Mutex
	buckets map[string]State
	granted map[string]float64
	fail    bool
}

func newMemStore() *memStore {
	return &memStore{buckets: map[string]State{}, granted: map[string]float64{}}
}

func (s *memStore) Spend(_ context.Context, key string, lim Limit, want float64, pause, now time.Time) (float64, time.Duration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return 0, 0, errors.New("store down")
	}
	st, ok := s.buckets[key]
	if !ok {
		st = State{Tokens: lim.Burst, RefilledAt: now}
	}
	next, granted, wait := Spend(st, lim, want, pause, now)
	s.buckets[key] = next
	s.granted[key] += granted
	return granted, wait, nil
}

const ec2Key = "aws/123456789012/EC2/eu-west-1"

// Two workers drawing on one key share its budget: together they take no
// longer than one worker alone would at the full rate, and no shorter.
func TestLimiter_WorkersShareOneBudget(t *testing.T) {
	lim := LimitFor(ec2Key)
	const calls = 400
	elapsed := func(shared bool) time.Duration {
		clock := newFakeClock()
		start := clock.Now()
		storeA := newMemStore()
		storeB := storeA
		if !shared {
			storeB = newMemStore()
		}
		a, b := NewWithClock(storeA, clock), NewWithClock(storeB, clock)
		for i := range calls {
			w := a
			if i%2 == 1 {
				w = b
			}
			require.NoError(t, w.Wait(context.Background(), ec2Key))
		}
		return clock.Now().Sub(start)
	}
	// The bucket starts full, and each worker may hold one unspent lease.
	floor := time.Duration((calls - lim.Burst - 2*leaseSize(lim)) / lim.Rate * float64(time.Second))
	assert.GreaterOrEqual(t, elapsed(true), floor, "two workers on one budget run at the budget's rate, not twice it")
	assert.Less(t, elapsed(false), floor, "the floor bites: two separate budgets run twice as fast")
}

// However the workers interleave, what the shared bucket granted never
// exceeds its burst plus its rate over the time that passed.
func TestLimiter_ConcurrentWorkersNeverExceedTheBudget(t *testing.T) {
	lim := LimitFor(ec2Key)
	clock := newFakeClock()
	start := clock.Now()
	store := newMemStore()
	var wg sync.WaitGroup
	for range 6 {
		l := NewWithClock(store, clock)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("worker panicked: %v", r)
				}
			}()
			for range 100 {
				if err := l.Wait(context.Background(), ec2Key); err != nil {
					t.Errorf("Wait: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	store.mu.Lock()
	granted := store.granted[ec2Key]
	store.mu.Unlock()
	assert.GreaterOrEqual(t, granted, 600.0)
	assert.LessOrEqual(t, granted, lim.Burst+clock.Now().Sub(start).Seconds()*lim.Rate+1e-6)
}

// A throttle one worker reports holds every other worker off.
func TestLimiter_PauseHoldsOtherWorkersOff(t *testing.T) {
	clock := newFakeClock()
	store := newMemStore()
	a, b := NewWithClock(store, clock), NewWithClock(store, clock)
	require.NoError(t, b.Wait(context.Background(), ec2Key))
	until := clock.Now().Add(7 * time.Second)
	a.Pause(context.Background(), ec2Key, until)
	require.NoError(t, b.Wait(context.Background(), ec2Key), "a token b leased before the pause is dropped only by the pausing worker")
	for range int(leaseSize(LimitFor(ec2Key))) {
		require.NoError(t, b.Wait(context.Background(), ec2Key))
	}
	assert.False(t, clock.Now().Before(until), "b waited out a's pause once its own lease was spent")
}

// A wait past the collection's deadline is not slept out: it is an
// ErrRateBudget the collector reports as a throttled read.
func TestLimiter_WaitPastTheDeadlineIsARateBudgetError(t *testing.T) {
	clock := newFakeClock()
	l := NewWithClock(newMemStore(), clock)
	l.Pause(context.Background(), ec2Key, clock.Now().Add(time.Hour))
	ctx, cancel := context.WithDeadline(context.Background(), clock.Now().Add(time.Minute))
	defer cancel()
	err := l.Wait(ctx, ec2Key)
	require.ErrorIs(t, err, collect.ErrRateBudget)
}

// A store that cannot be read leaves each worker on a bucket of its own at
// the same limit: still paced, never unlimited.
func TestLimiter_StoreFailureFallsBackToALocalBucket(t *testing.T) {
	lim := LimitFor(ec2Key)
	clock := newFakeClock()
	start := clock.Now()
	store := newMemStore()
	store.fail = true
	l := NewWithClock(store, clock)
	const calls = 200
	for range calls {
		require.NoError(t, l.Wait(context.Background(), ec2Key))
	}
	floor := time.Duration((calls - lim.Burst - leaseSize(lim)) / lim.Rate * float64(time.Second))
	assert.GreaterOrEqual(t, clock.Now().Sub(start), floor)
}
