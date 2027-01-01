package readcache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type observedContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *observedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestHitExpiryAndErrors(t *testing.T) {
	c := New[int](time.Minute, 2)
	calls := 0
	load := func(context.Context) (int, error) { calls++; return calls, nil }
	value, err := c.GetOrLoad(context.Background(), "a", load)
	require.NoError(t, err)
	require.Equal(t, 1, value)
	value, err = c.GetOrLoad(context.Background(), "a", load)
	require.NoError(t, err)
	require.Equal(t, 1, value)
	c.mu.Lock()
	e := c.entries["a"]
	e.expiresAt = time.Now().Add(-time.Second)
	c.entries["a"] = e
	c.mu.Unlock()
	value, err = c.GetOrLoad(context.Background(), "a", load)
	require.NoError(t, err)
	require.Equal(t, 2, value)
	boom := errors.New("failed")
	_, err = c.GetOrLoad(context.Background(), "b", func(context.Context) (int, error) { return 0, boom })
	require.ErrorIs(t, err, boom)
	value, err = c.GetOrLoad(context.Background(), "b", load)
	require.NoError(t, err)
	require.Equal(t, 3, value)
}

func TestSingleflightAndFollowerCancellation(t *testing.T) {
	c := New[int](time.Minute, 64)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	load := func(context.Context) (int, error) {
		calls.Add(1)
		close(started)
		<-release
		return 42, nil
	}
	var wg sync.WaitGroup
	results := make(chan int, 10)
	wg.Add(1)
	go func() { defer wg.Done(); v, _ := c.GetOrLoad(context.Background(), "a", load); results <- v }()
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	startedFollower := make(chan struct{})
	cancelled := make(chan error, 1)
	go func() {
		close(startedFollower)
		_, err := c.GetOrLoad(ctx, "a", load)
		cancelled <- err
	}()
	<-startedFollower
	cancel()
	require.ErrorIs(t, <-cancelled, context.Canceled)
	var waiting []chan struct{}
	for range 9 {
		ctx := &observedContext{Context: context.Background(), waiting: make(chan struct{})}
		waiting = append(waiting, ctx.waiting)
		wg.Add(1)
		go func() { defer wg.Done(); v, _ := c.GetOrLoad(ctx, "a", load); results <- v }()
	}
	for _, ready := range waiting {
		<-ready
	}
	close(release)
	wg.Wait()
	close(results)
	for v := range results {
		require.Equal(t, 42, v)
	}
	require.EqualValues(t, 1, calls.Load())
}

func TestCancelledLeaderIsNotCached(t *testing.T) {
	c := New[int](time.Minute, 2)
	ctx, cancel := context.WithCancel(context.Background())
	_, err := c.GetOrLoad(ctx, "a", func(context.Context) (int, error) {
		cancel()
		return 1, nil
	})
	require.ErrorIs(t, err, context.Canceled)
	v, err := c.GetOrLoad(context.Background(), "a", func(context.Context) (int, error) { return 2, nil })
	require.NoError(t, err)
	require.Equal(t, 2, v)
}

func TestInvalidateDuringLoad(t *testing.T) {
	c := New[int](time.Minute, 2)
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_, _ = c.GetOrLoad(context.Background(), "a", func(context.Context) (int, error) {
			close(started)
			<-release
			return 1, nil
		})
	}()
	<-started
	c.Invalidate()
	value, err := c.GetOrLoad(context.Background(), "a", func(context.Context) (int, error) { return 2, nil })
	require.NoError(t, err)
	require.Equal(t, 2, value)
	close(release)
	<-done
	value, err = c.GetOrLoad(context.Background(), "a", func(context.Context) (int, error) { return 3, nil })
	require.NoError(t, err)
	require.Equal(t, 2, value)
}

func TestBoundEvictsOldest(t *testing.T) {
	c := New[int](time.Minute, 2)
	load := func(context.Context) (int, error) { return 1, nil }
	_, err := c.GetOrLoad(context.Background(), "a", load)
	require.NoError(t, err)
	c.mu.Lock()
	e := c.entries["a"]
	e.expiresAt = e.expiresAt.Add(-time.Second)
	c.entries["a"] = e
	c.mu.Unlock()
	for _, k := range []string{"b", "c"} {
		_, err := c.GetOrLoad(context.Background(), k, load)
		require.NoError(t, err)
	}
	require.Len(t, c.entries, 2)
	require.NotContains(t, c.entries, "a")
}

func TestBoundEvictsExpiredBeforeFresh(t *testing.T) {
	c := New[int](time.Minute, 2)
	load := func(context.Context) (int, error) { return 1, nil }
	for _, k := range []string{"a", "b"} {
		_, err := c.GetOrLoad(context.Background(), k, load)
		require.NoError(t, err)
	}
	c.mu.Lock()
	e := c.entries["b"]
	e.expiresAt = time.Now().Add(-time.Second)
	c.entries["b"] = e
	c.mu.Unlock()
	_, err := c.GetOrLoad(context.Background(), "c", load)
	require.NoError(t, err)
	require.Len(t, c.entries, 2)
	require.Contains(t, c.entries, "a")
	require.NotContains(t, c.entries, "b")
}

func TestScopeKeyIsolation(t *testing.T) {
	base := context.Background()
	a, _ := estatescope.New([]string{"b", "a"})
	b, _ := estatescope.New([]string{"a", "b"})
	different, _ := estatescope.New([]string{"a"})
	key := ScopeKey(estatescope.With(base, a), "a|b", "c")
	require.Equal(t, key, ScopeKey(estatescope.With(base, b), "a|b", "c"))
	require.NotEqual(t, key, ScopeKey(estatescope.With(base, different), "a|b", "c"))
	require.NotEqual(t, key, ScopeKey(base, "a|b", "c"))
	require.NotEqual(t, key, ScopeKey(estatescope.With(base, a), "a", "b|c"))
	require.NotEqual(t, ScopeKey(base), ScopeKey(estatescope.With(base, estatescope.Scope{})))
	require.NotEqual(t, ScopeKey(base, "\xff"), ScopeKey(base, "\xfe"))
}

func TestFollowerRetriesAfterLeaderCancellation(t *testing.T) {
	c := New[int](time.Minute, 2)
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	started := make(chan struct{})
	leader := make(chan error, 1)
	go func() {
		_, err := c.GetOrLoad(ctxA, "a", func(ctx context.Context) (int, error) {
			close(started)
			<-ctx.Done()
			return 0, ctx.Err()
		})
		leader <- err
	}()
	<-started
	ctxB := &observedContext{Context: context.Background(), waiting: make(chan struct{})}
	type result struct {
		value int
		err   error
	}
	follower := make(chan result, 1)
	go func() {
		v, err := c.GetOrLoad(ctxB, "a", func(context.Context) (int, error) { return 42, nil })
		follower <- result{v, err}
	}()
	<-ctxB.waiting
	cancelA()
	require.ErrorIs(t, <-leader, context.Canceled)
	select {
	case got := <-follower:
		require.NoError(t, got.err)
		require.Equal(t, 42, got.value)
	case <-time.After(5 * time.Second):
		t.Fatal("follower did not retry")
	}
}

func TestPanickingLeaderWakesFollower(t *testing.T) {
	c := New[int](time.Minute, 2)
	started, release := make(chan struct{}), make(chan struct{})
	panicked := make(chan any, 1)
	go func() {
		defer func() { panicked <- recover() }()
		_, _ = c.GetOrLoad(context.Background(), "a", func(context.Context) (int, error) {
			close(started)
			<-release
			panic("boom")
		})
	}()
	<-started
	ctx := &observedContext{Context: context.Background(), waiting: make(chan struct{})}
	follower := make(chan error, 1)
	go func() {
		_, err := c.GetOrLoad(ctx, "a", func(context.Context) (int, error) { return 42, nil })
		follower <- err
	}()
	<-ctx.waiting
	close(release)
	require.Equal(t, "boom", <-panicked)
	select {
	case err := <-follower:
		require.ErrorContains(t, err, "loader panicked")
	case <-time.After(5 * time.Second):
		t.Fatal("follower blocked after panic")
	}
}
